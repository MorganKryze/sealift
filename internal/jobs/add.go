package jobs

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Masterminds/semver/v3"

	"github.com/MorganKryze/sealift/archive"
	"github.com/MorganKryze/sealift/internal/osv"
	"github.com/MorganKryze/sealift/internal/runner"
	"github.com/MorganKryze/sealift/internal/store"
	"github.com/MorganKryze/sealift/npm"
	"github.com/MorganKryze/sealift/pip"
	"github.com/MorganKryze/sealift/rank"
	"github.com/MorganKryze/sealift/sbom"
)

const (
	// MaxAddPackages bounds the packages of one add, missing peers included.
	MaxAddPackages = 50
	// maxHiddenFacts bounds the hidden packages whose date and publisher a
	// tree reads; the rest keep "not-available".
	maxHiddenFacts = 200
	// maxTreeCVEs bounds the CVE entries a tree lists.
	maxTreeCVEs = 500
	// maxSetLock bounds a lockfile the set of a project is read from.
	maxSetLock = 64 << 20
)

// errTreeNotReady reports a tree that cannot be resolved without sealift
// installing a tool or a database first.
var errTreeNotReady = errors.New("jobs: pnpm, uv or the CVE database is not ready")

// Pin is a package at an exact version.
type Pin struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// Add is what an add's analysis takes, written to add.json: its packages
// at the versions Check took, and the project's dependencies moved to the
// peer version they need. Alone marks an add with no project before it.
type Add struct {
	Alone    bool  `json:"alone"`
	Packages []Pin `json:"packages"`
	Moves    []Pin `json:"moves,omitempty"`
}

// AddedPackage is a package an add brings: one it names, or a hidden one
// that Via brings.
type AddedPackage struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Via     string `json:"via,omitempty"`
	// Vias is each package whose own resolution holds it, moves first,
	// then named packages in request order: the export signs it under
	// the first one its selection takes.
	Vias      []string  `json:"vias,omitempty"`
	Published string    `json:"published,omitempty"` // RFC 3339 in UTC, empty when not read
	Publisher Publisher `json:"publisher"`
	CVEs      []CVE     `json:"cves"`
}

// PeerConflict is a peer an added package names that the project holds
// outside the range it accepts. Accepting is the newest accepted release
// of the package whose range takes the project's version, "" when none
// does; Needed the newest accepted peer version in the range; Moves the
// peer and the project's dependencies that move with it to Needed.
type PeerConflict struct {
	Dependency     string `json:"dependency"`
	Version        string `json:"version"`
	Peer           string `json:"peer"`
	Range          string `json:"range"`
	ProjectVersion string `json:"projectVersion"`
	Accepting      string `json:"accepting,omitempty"`
	Needed         string `json:"needed,omitempty"`
	Moves          []Pin  `json:"moves,omitempty"`
}

// MissingPeer is a peer that added packages name and the set lacks, at the
// newest accepted version in the range, "" when none is.
type MissingPeer struct {
	Peer    string   `json:"peer"`
	Range   string   `json:"range"`
	Version string   `json:"version,omitempty"`
	AskedBy []string `json:"askedBy"`
}

// Tree is what one package brings to a set: Total counts the packages it
// pulls in, Hidden those the set does not hold, CVEs the known ones of
// the package and its hidden packages.
type Tree struct {
	Total       int            `json:"total"`
	Hidden      []AddedPackage `json:"hidden"`
	CVEs        []CVE          `json:"cves"`
	CVEDatabase string         `json:"cveDatabase"` // RFC 3339 in UTC
	Peers       []PeerConflict `json:"peers"`
	Missing     []MissingPeer  `json:"missing"`
}

// AddResult is what an add's analysis found: the packages it brings, its
// peer conflicts and the count of the set's packages it leaves as they
// were.
type AddResult struct {
	Packages []AddedPackage `json:"packages"`
	// Moved is each version a move takes that the project did not hold,
	// with the probes that hold it: a taken move signs it as its jump,
	// and with the move left out a taken probe that holds it signs it.
	Moved     []AddedPackage `json:"moved,omitempty"`
	Peers     []PeerConflict `json:"peers"`
	Unchanged int            `json:"unchanged"`
	// Held lists the name@version of each package the project held before
	// the add that a CVE of the add names (npm) or that the set keeps
	// (pip), at most maxHeld. A reason check exempts a CVE only on one of
	// them, so an analysis written before the list asks a reason for
	// every CVE.
	Held []string `json:"held,omitempty"`
}

// Set is what an add starts from: a project's direct dependencies or pins
// with their versions, and the name@version of every package its latest
// crossing resolved. An Add only set is empty.
type Set struct {
	Ecosystem store.Ecosystem
	Versions  map[string]string
	Resolved  map[string]bool
	Of        time.Time
	// Damaged holds each crossing left out for a damaged record.
	Damaged []Damaged

	target    store.Target
	pipTarget store.PipTarget
}

// emptySet is the set of an add with no project.
func (s *Service) emptySet(eco store.Ecosystem) Set {
	return Set{Ecosystem: eco, Versions: map[string]string{}, Resolved: map[string]bool{}, target: s.store.Settings().Target, pipTarget: s.addPipTarget()}
}

// addPipTarget is the pip target of an add with no project.
func (s *Service) addPipTarget() store.PipTarget {
	if s.PipTarget == (store.PipTarget{}) {
		return store.DefaultPipTarget
	}
	return s.PipTarget
}

// projectSet is the set of p's latest crossing, which an add to p and an
// update of p start from: its stored files, with the packages and moves
// of each done add, oldest first; and the packages its latest sealed
// crossing holds. Replace files makes a new project, so its set starts
// from the new files. Reading it changes no stored file.
func (s *Service) projectSet(p store.Project) (Set, error) {
	return s.readSet(p, true)
}

// projectVersions is p's set without what its latest analysis resolved:
// what an update resolves.
func (s *Service) projectVersions(p store.Project) (Set, error) {
	return s.readSet(p, false)
}

func (s *Service) readSet(p store.Project, withResolved bool) (Set, error) {
	set := Set{Ecosystem: p.Ecosystem, Versions: map[string]string{}, Resolved: map[string]bool{}, Of: p.CreatedAt, target: p.Target, pipTarget: p.PipTarget}
	if p.Ecosystem == store.Pip {
		stored, err := s.store.ProjectRequirements(p.ID)
		if err != nil {
			return Set{}, err
		}
		files := make([]pip.File, len(stored))
		for i, f := range stored {
			files[i] = pip.File{Name: f.Name, Data: f.Data}
		}
		parsed, problems := pip.ParseFiles(files)
		if len(problems) > 0 {
			return Set{}, fmt.Errorf("jobs: the project's requirements files hold %d %s", len(problems), plural(len(problems), "problem", "problems"))
		}
		for _, pin := range parsed.Requirements {
			set.Versions[pin.Key] = pin.Version
		}
	} else {
		f, err := s.store.ProjectManifest(p.ID)
		if err != nil {
			return Set{}, err
		}
		manifest, err := npm.ParseManifest(f)
		f.Close()
		if err != nil {
			return Set{}, fmt.Errorf("jobs: read the project's package.json: %w", err)
		}
		for _, d := range manifest.Dependencies {
			set.Versions[d.Name] = d.Version
		}
	}

	infos, err := s.store.Analyses(p.ID)
	if err != nil {
		return Set{}, err
	}
	var latest *store.AnalysisInfo
	var adds []Add
	var addIDs []string
	for i := range infos {
		if infos[i].State != store.Done {
			continue
		}
		if latest == nil {
			latest = &infos[i]
			set.Of = infos[i].CreatedAt
		}
		if infos[i].Add == nil {
			continue
		}
		var add Add
		if err := json.Unmarshal(infos[i].Add, &add); err != nil {
			// One damaged crossing must not lock the project out of
			// adds and updates; its packages leave the set.
			slog.Warn("jobs: skip a damaged add.json", "project", p.ID, "analysis", infos[i].ID, "error", err)
			set.Damaged = append(set.Damaged, Damaged{At: infos[i].CreatedAt, Add: true})
			continue
		}
		adds = append(adds, add)
		addIDs = append(addIDs, infos[i].ID)
	}
	sealed, damaged, err := s.sealed(p, addIDs)
	if err != nil {
		return Set{}, err
	}
	for i := range infos {
		if damaged[infos[i].ID] {
			set.Damaged = append(set.Damaged, Damaged{At: infos[i].CreatedAt, Add: true})
		}
	}
	for i := len(adds) - 1; i >= 0; i-- {
		for _, pin := range slices.Concat(adds[i].Packages, adds[i].Moves) {
			if sealed[addIDs[i]][set.key(pin.Name)+"@"+pin.Version] {
				set.Versions[set.key(pin.Name)] = pin.Version
			}
		}
	}
	if p.Ecosystem == store.Pip && withResolved {
		// What an unexported add resolved never crossed: pip's held
		// keys come from the latest sealed crossing only.
		resolved := map[string]bool{}
		crossing, sealedPkgs, err := previousCrossing(s.store, p, time.Now().Add(time.Hour))
		if err != nil {
			slog.Warn("jobs: skip what a damaged crossing resolved", "project", p.ID, "error", err)
		} else if crossing != nil {
			for _, r := range sealedPkgs {
				resolved[r.Name+"@"+r.Version] = true
			}
		}
		set.Resolved = resolved
	} else if withResolved {
		// What an unexported add resolved never crossed: npm's held
		// keys come from the latest sealed crossing too.
		crossing, err := s.latestSealed(p, infos)
		if err != nil {
			slog.Warn("jobs: skip what a damaged crossing resolved", "project", p.ID, "error", err)
		} else if crossing != nil {
			resolved, err := s.resolvedSet(p, *crossing)
			if err != nil {
				// Unread, every package of the add shows as new, and the
				// review says why.
				slog.Warn("jobs: skip what a damaged crossing resolved", "project", p.ID, "export", crossing.ID, "error", err)
				resolved = map[string]bool{}
				for i := range infos {
					d := Damaged{At: infos[i].CreatedAt, Add: infos[i].Add != nil}
					if infos[i].ID == crossing.AnalysisID && !slices.Contains(set.Damaged, d) {
						set.Damaged = append(set.Damaged, d)
					}
				}
			}
			set.Resolved = resolved
		}
	}
	return set, nil
}

// sealed maps each of the analyses ids of p to the name@version its
// latest done export signed: the packages its review lists without a via
// and the versions its updates and jumps move to, so a package left out
// at Review adds nothing to the set, even when another package's tree
// ships it. An export with no review counts every package it ships. An
// add never exported adds nothing.
// An add whose latest done export cannot be read lands in damaged and
// adds nothing.
func (s *Service) sealed(p store.Project, ids []string) (sealed map[string]map[string]bool, damaged map[string]bool, err error) {
	sealed = map[string]map[string]bool{}
	damaged = map[string]bool{}
	if len(ids) == 0 {
		return sealed, damaged, nil
	}
	exports, err := s.store.Exports(p.ID)
	if err != nil {
		return nil, nil, err
	}
	for _, e := range exports {
		if e.State != store.Done || !slices.Contains(ids, e.AnalysisID) || sealed[e.AnalysisID] != nil {
			continue
		}
		f, err := s.store.ExportFile(p.ID, e.ID, "manifest.json")
		if err != nil {
			slog.Warn("jobs: skip an add whose export manifest.json is unreadable", "project", p.ID, "export", e.ID, "error", err)
			sealed[e.AnalysisID] = map[string]bool{}
			damaged[e.AnalysisID] = true
			continue
		}
		var m struct {
			Packages []struct{ Name, Version string } `json:"packages"`
			Review   *struct {
				Added   []archive.ReviewAdded  `json:"added"`
				Updates []archive.ReviewUpdate `json:"updates"`
				Jumps   []archive.ReviewJump   `json:"jumps"`
			} `json:"review"`
		}
		err = json.NewDecoder(io.LimitReader(f, archive.MaxManifestSize+1)).Decode(&m)
		f.Close()
		if err != nil {
			// One damaged crossing must not lock the project out of
			// adds and updates; its packages leave the set.
			slog.Warn("jobs: skip an add whose export manifest.json is damaged", "project", p.ID, "export", e.ID, "error", err)
			sealed[e.AnalysisID] = map[string]bool{}
			damaged[e.AnalysisID] = true
			continue
		}
		var pins []Pin
		if m.Review == nil {
			for _, pkg := range m.Packages {
				pins = append(pins, Pin{pkg.Name, pkg.Version})
			}
		} else {
			for _, a := range m.Review.Added {
				if a.Via == "" {
					pins = append(pins, Pin{a.Name, a.Version})
				}
			}
			for _, u := range m.Review.Updates {
				pins = append(pins, Pin{u.Name, u.To})
			}
			for _, j := range m.Review.Jumps {
				for _, move := range j.Packages {
					pins = append(pins, Pin{move.Name, move.To})
				}
			}
		}
		pkgs := map[string]bool{}
		for _, pin := range pins {
			name := pin.Name
			if p.Ecosystem == store.Pip {
				name = pip.Normalize(name)
			}
			pkgs[name+"@"+pin.Version] = true
		}
		sealed[e.AnalysisID] = pkgs
	}
	return sealed, damaged, nil
}

// Damaged is a crossing the set left out for its damaged record: when it
// ran, and whether it was an add or an update.
type Damaged struct {
	At  time.Time
	Add bool
}

// warnings names each crossing the set left out for its damaged record,
// for the review of an update that starts from the set.
func (set Set) warnings() []string {
	out := []string{}
	for _, d := range set.Damaged {
		kind := "update"
		if d.Add {
			kind = "add"
		}
		out = append(out, fmt.Sprintf("The %s of %s is left out of the project's set: its record is damaged.", kind, d.At.UTC().Format("2006-01-02 15:04 UTC")))
	}
	return out
}

// key is a package's name as the set keys it: normalized for pip.
func (set Set) key(name string) string {
	if set.Ecosystem == store.Pip {
		return pip.Normalize(name)
	}
	return name
}

// resolvedSet reads the name@version of every package the project holds
// after export e: what its analysis resolved for the project before it,
// plus each package e shipped. An npm add's combined lockfile also holds
// what its selection left out, which never crossed.
func (s *Service) resolvedSet(p store.Project, e store.ExportInfo) (map[string]bool, error) {
	resolved := map[string]bool{}
	raw, err := store.ReadRegularFile(filepath.Join(p.Dir, "analyses", e.AnalysisID, "project", "pnpm-lock.yaml"), maxSetLock)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, fmt.Errorf("jobs: read the lockfile of %s: %w", e.AnalysisID, err)
	default:
		pkgs, err := npm.ParseLockfile(bytes.NewReader(raw))
		if err != nil {
			return nil, fmt.Errorf("jobs: parse the lockfile of %s: %w", e.AnalysisID, err)
		}
		for _, pkg := range pkgs {
			resolved[pkg.Key()] = true
		}
	}
	f, err := s.store.ExportFile(p.ID, e.ID, "manifest.json")
	if err != nil {
		return nil, fmt.Errorf("jobs: read the manifest of export %s: %w", e.ID, err)
	}
	defer f.Close()
	var m struct {
		Packages []struct{ Name, Version string } `json:"packages"`
	}
	if err := json.NewDecoder(io.LimitReader(f, archive.MaxManifestSize+1)).Decode(&m); err != nil {
		return nil, fmt.Errorf("jobs: decode the manifest of export %s: %w", e.ID, err)
	}
	for _, pkg := range m.Packages {
		resolved[pkg.Name+"@"+pkg.Version] = true
	}
	return resolved, nil
}

// ageCut is the newest publish time the age rule accepts now.
func (s *Service) ageCut() time.Time {
	return cutOf(s.now, s.store.Settings().MinReleaseAgeDays)
}

// cutOf is the newest publish time the age rule of days accepts at now,
// the system clock when now is nil.
func cutOf(now func() time.Time, days int) time.Time {
	if now == nil {
		now = time.Now
	}
	return now().UTC().Add(-time.Duration(days) * 24 * time.Hour)
}

// tooNew refuses an add's pin the age rule of days does not accept. An
// exact pin is exempt from the resolver's age rule, so the add holds its
// pins to it here, as Check does.
func tooNew(pin string, published time.Time, days int) error {
	return fmt.Errorf("%s is too new for this instance: published %s, and the instance takes releases at least %d days old", pin, published.UTC().Format(time.DateOnly), days)
}

// checkAddAges refuses a pip add whose pin the age rule does not accept,
// dated as a lookup dates it: by its first wheel, before the cut.
func (r *pipRun) checkAddAges() error {
	if r.a.Add == nil {
		return nil
	}
	days := r.a.Settings.MinReleaseAgeDays
	cut := cutOf(r.a.now, days)
	for _, pin := range r.a.Add.Packages {
		files, err := r.a.Index.Files(r.ctx, pin.Name, pin.Version)
		if err != nil {
			r.log(pin.Name + ": " + err.Error())
			return fmt.Errorf("%s %s: the index gave no files for this version, so its release date was not checked", pin.Name, pin.Version)
		}
		published, ok := firstUpload(slices.DeleteFunc(files, func(f pip.IndexFile) bool { return !isWheel(f) }))
		if !ok {
			return fmt.Errorf("%s %s: the index dates no wheel of this version, so the age rule cannot accept it", pin.Name, pin.Version)
		}
		if !published.Before(cut) {
			return tooNew(pin.Name+" "+pin.Version, published, days)
		}
	}
	return nil
}

// resolveTree resolves pin against set with the target's pnpm or uv,
// scans what it brings against the CVE database on disk, and, for npm,
// checks its peers against the set. It installs nothing: errTreeNotReady
// when a tool or the database is missing.
func (s *Service) resolveTree(ctx context.Context, set Set, pin Pin) (Tree, error) {
	ready, _ := s.tools.Ready()
	_, dbDate := s.tools.Scanner()
	if !ready || dbDate.IsZero() {
		return Tree{}, errTreeNotReady
	}
	dir, err := s.store.NewResolveDir()
	if err != nil {
		return Tree{}, err
	}
	defer os.RemoveAll(dir)
	tb := &treeBuild{s: s, set: set, pin: pin, cut: s.ageCut(), dir: dir, packuments: map[string]npm.Packument{}, releases: map[string][]pip.Release{}}
	var tree Tree
	if set.Ecosystem == store.Pip {
		tree, err = tb.pip(ctx)
	} else {
		tree, err = tb.npm(ctx)
	}
	if err != nil {
		return Tree{}, err
	}
	tree.CVEDatabase = dbDate.UTC().Format(time.RFC3339)
	return tree, nil
}

// treeBuild holds what one resolveTree reads, each source read once.
type treeBuild struct {
	s          *Service
	set        Set
	pin        Pin
	cut        time.Time
	dir        string
	packuments map[string]npm.Packument // by name; absent when not read
	releases   map[string][]pip.Release // by normalized name; absent when not read
}

func (tb *treeBuild) packument(ctx context.Context, name string) (npm.Packument, bool) {
	if pk, ok := tb.packuments[name]; ok {
		return pk, true
	}
	pk, err := tb.s.reg.Packument(ctx, name)
	if err != nil {
		return npm.Packument{}, false
	}
	tb.packuments[name] = pk
	return pk, true
}

func (tb *treeBuild) npm(ctx context.Context) (Tree, error) {
	installed, err := tb.s.tools.InstalledPnpm()
	if err != nil || !slices.Contains(installed, tb.set.target.PnpmVer) {
		return Tree{}, errTreeNotReady
	}
	bin, err := tb.s.tools.EnsurePnpm(ctx, tb.set.target.PnpmVer)
	if err != nil {
		return Tree{}, err
	}
	pk, ok := tb.packument(ctx, tb.pin.Name)
	if !ok {
		return Tree{}, fmt.Errorf("jobs: no packument for %s", tb.pin.Name)
	}
	meta := pk.Versions[tb.pin.Version]
	a := &Analysis{Store: tb.s.store, Pnpm: tb.s.pnpm, Trivy: tb.s.trivy, Project: store.Project{Target: tb.set.target}, Settings: tb.s.store.Settings(), pnpmCJS: bin}
	lockRaw, _, err := a.resolve(ctx, buildProbeManifest(tb.pin.Name, tb.pin.Version, meta.PeerDependencies, tb.set.Versions))
	if err != nil {
		return Tree{}, fmt.Errorf("jobs: resolve %s@%s: %w", tb.pin.Name, tb.pin.Version, err)
	}
	parsed, err := npm.ParseLockfile(bytes.NewReader(lockRaw))
	if err != nil {
		return Tree{}, err
	}
	pinnedPeers := map[string]bool{}
	for peer := range meta.PeerDependencies {
		if v, held := tb.set.Versions[peer]; held {
			pinnedPeers[peer+"@"+v] = true
		}
	}
	self := tb.pin.Name + "@" + tb.pin.Version
	var pulled, brought []npm.LockPackage
	for _, p := range platformOf(tb.set.target).Filter(parsed) {
		switch key := p.Key(); {
		case key == self:
			brought = append(brought, p)
		case pinnedPeers[key]:
		default:
			pulled = append(pulled, p)
			if !tb.set.Resolved[key] {
				brought = append(brought, p)
			}
		}
	}
	findings, err := a.scanPackages(ctx, brought, filepath.Join(tb.dir, "tree.trivy.json"))
	if err != nil {
		return Tree{}, err
	}
	index := rank.NewIndex(findings)

	tree := Tree{Total: len(pulled), Hidden: []AddedPackage{}, Peers: []PeerConflict{}, Missing: []MissingPeer{}}
	askers := map[string][]string{} // peer to the packages that name it
	for peer := range meta.PeerDependencies {
		askers[peer] = append(askers[peer], tb.pin.Name)
	}
	slices.SortFunc(brought, func(a, b npm.LockPackage) int { return strings.Compare(a.Key(), b.Key()) })
	for _, p := range brought {
		if p.Key() == self {
			continue
		}
		hidden := AddedPackage{Name: p.Name, Version: p.Version, Via: tb.pin.Name, Publisher: Publisher{State: notAvailable}, CVEs: nonNil(cvesOf(index, []string{p.Key()}))}
		if len(tree.Hidden) < maxHiddenFacts {
			if hpk, ok := tb.packument(ctx, p.Name); ok {
				hmeta := hpk.Versions[p.Version]
				if t, ok := hpk.Published(p.Version); ok {
					hidden.Published = t.UTC().Format(time.RFC3339)
				}
				if name := cleanText(hmeta.NPMUser.Name, publisherLimit); name != "" {
					hidden.Publisher = Publisher{State: "named", Name: name}
				}
				for peer := range hmeta.PeerDependencies {
					askers[peer] = append(askers[peer], p.Name)
				}
			}
		}
		tree.Hidden = append(tree.Hidden, hidden)
	}
	tree.CVEs = tb.withFixPublished(ctx, cvesOf(index, keysOf(brought)))

	for _, peer := range sortedKeys(meta.PeerDependencies) {
		rng := meta.PeerDependencies[peer]
		held, ok := tb.set.Versions[peer]
		if !ok {
			missing := MissingPeer{Peer: peer, Range: cleanText(rng, maxPeerRange), AskedBy: slices.Compact(slices.Sorted(slices.Values(askers[peer])))}
			if ppk, ok := tb.packument(ctx, peer); ok {
				missing.Version = tb.newestAccepted(ppk, func(v string, _ npm.VersionMeta) bool { return satisfies(rng, v) })
			}
			tree.Missing = append(tree.Missing, missing)
			continue
		}
		if satisfies(rng, held) {
			continue
		}
		tree.Peers = append(tree.Peers, tb.conflict(ctx, pk, peer, rng, held))
	}
	return tree, nil
}

// maxPeerRange bounds a peer range a tree repeats, in runes.
const maxPeerRange = 256

// conflict states the conflict of the added package's peer with held, the
// project's version, and the moves that taking the peer version the
// package needs brings.
func (tb *treeBuild) conflict(ctx context.Context, pk npm.Packument, peer, rng, held string) PeerConflict {
	c := PeerConflict{Dependency: tb.pin.Name, Version: tb.pin.Version, Peer: peer, Range: cleanText(rng, maxPeerRange), ProjectVersion: held}
	c.Accepting = tb.newestAccepted(pk, func(_ string, m npm.VersionMeta) bool {
		r, named := m.PeerDependencies[peer]
		return !named || satisfies(r, held)
	})
	ppk, ok := tb.packument(ctx, peer)
	if !ok {
		return c
	}
	c.Needed = tb.newestAccepted(ppk, func(v string, _ npm.VersionMeta) bool { return satisfies(rng, v) })
	if c.Needed == "" {
		return c
	}
	jumpers := []rank.Jumper{{Name: peer, Current: held, Jump: c.Needed, JumpPeers: ppk.Versions[c.Needed].PeerDependencies}}
	for _, name := range sortedKeys(tb.set.Versions) {
		current := tb.set.Versions[name]
		if name == peer || name == tb.pin.Name {
			continue
		}
		dpk, ok := tb.packument(ctx, name)
		if !ok {
			continue
		}
		r, named := dpk.Versions[current].PeerDependencies[peer]
		if !named || satisfies(r, c.Needed) {
			continue
		}
		jump := tb.newestAccepted(dpk, func(_ string, m npm.VersionMeta) bool {
			r, named := m.PeerDependencies[peer]
			return named && satisfies(r, c.Needed)
		})
		if jump != "" {
			jumpers = append(jumpers, rank.Jumper{Name: name, Current: current, Jump: jump, JumpPeers: dpk.Versions[jump].PeerDependencies})
		}
	}
	jumpOf := map[string]string{}
	for _, j := range jumpers {
		jumpOf[j.Name] = j.Jump
	}
	c.Moves = []Pin{{Name: peer, Version: c.Needed}}
	for _, f := range rank.Families(jumpers) {
		if !slices.Contains(f.Members, peer) {
			continue
		}
		c.Moves = c.Moves[:0]
		for _, m := range f.Members {
			c.Moves = append(c.Moves, Pin{Name: m, Version: jumpOf[m]})
		}
	}
	slices.SortFunc(c.Moves, func(a, b Pin) int { return strings.Compare(a.Name, b.Name) })
	return c
}

// newestAccepted is the newest stable release of pk the age rule accepts
// for which keep holds, or "".
func (tb *treeBuild) newestAccepted(pk npm.Packument, keep func(string, npm.VersionMeta) bool) string {
	rules := versionRulesOf(store.NPM)
	var versions []string
	for v := range pk.Versions {
		if rules.valid(v) && !rules.pre(v) {
			versions = append(versions, v)
		}
	}
	slices.SortFunc(versions, func(a, b string) int { return rules.compare(b, a) })
	for _, v := range versions {
		if t, ok := pk.Published(v); ok && !t.After(tb.cut) && keep(v, pk.Versions[v]) {
			return v
		}
	}
	return ""
}

// withFixPublished bounds cves and marks each fix the registry or the
// index publishes; a fix whose source was not read stays unmarked.
func (tb *treeBuild) withFixPublished(ctx context.Context, cves []CVE) []CVE {
	if len(cves) > maxTreeCVEs {
		cves = cves[:maxTreeCVEs]
	}
	for i, c := range cves {
		if c.FixedIn == "" {
			continue
		}
		name := c.Package[:max(strings.LastIndex(c.Package, "@"), 0)]
		var published, read bool
		for _, fixed := range strings.Split(c.FixedIn, ",") {
			fixed = strings.TrimSpace(fixed)
			if tb.set.Ecosystem == store.Pip {
				releases, ok := tb.pipReleases(ctx, name)
				read = read || ok
				published = published || slices.ContainsFunc(releases, func(r pip.Release) bool { return pip.SameVersion(r.Version, fixed) })
				continue
			}
			pk, ok := tb.packument(ctx, name)
			read = read || ok
			_, has := pk.Versions[fixed]
			published = published || has
		}
		if read {
			cves[i].FixPublished = &published
		}
	}
	return nonNil(cves)
}

func (tb *treeBuild) pipReleases(ctx context.Context, name string) ([]pip.Release, bool) {
	key := pip.Normalize(name)
	if r, ok := tb.releases[key]; ok {
		return r, true
	}
	tb.s.mu.Lock()
	index := tb.s.index
	tb.s.mu.Unlock()
	if index == nil {
		return nil, false
	}
	r, err := index.Releases(ctx, key)
	if err != nil {
		return nil, false
	}
	tb.releases[key] = r
	return r, true
}

func (tb *treeBuild) pip(ctx context.Context) (Tree, error) {
	tb.s.mu.Lock()
	uv, index := tb.s.uv, tb.s.index
	tb.s.mu.Unlock()
	installed, err := tb.s.tools.InstalledUv()
	if uv == nil || index == nil || err != nil || !slices.Contains(installed, tb.set.pipTarget.UvVer) {
		return Tree{}, errTreeNotReady
	}
	bin, err := tb.s.tools.EnsureUv(ctx, tb.set.pipTarget.UvVer)
	if err != nil {
		return Tree{}, err
	}
	self := pip.Normalize(tb.pin.Name)
	in := pip.Set{Requirements: []pip.Pin{{Name: tb.pin.Name, Key: self, Version: tb.pin.Version}}}
	exempt := []string{self}
	for _, key := range sortedKeys(tb.set.Versions) {
		if key != self {
			in.Constraints = append(in.Constraints, pip.Pin{Name: key, Key: key, Version: tb.set.Versions[key]})
			exempt = append(exempt, key)
		}
	}
	slices.Sort(exempt)
	res, err := uv.Compile(ctx, runner.CompileInput{
		Bin: bin, Dir: tb.dir, Requirements: in.RequirementsIn(), Constraints: in.ConstraintsTxt(),
		Target: tb.set.pipTarget, Index: index.Index, ExcludeNewer: tb.cut, Exempt: exempt, ExemptUntil: tb.cut.Add(time.Duration(tb.s.store.Settings().MinReleaseAgeDays) * 24 * time.Hour),
	})
	if err != nil {
		return Tree{}, fmt.Errorf("jobs: resolve %s==%s: %w", tb.pin.Name, tb.pin.Version, err)
	}
	var components []sbom.Component
	var brought []runner.Resolved
	total := 0
	for _, p := range res.Set {
		key := pip.Normalize(p.Name) + "@" + p.Version
		if pip.Normalize(p.Name) == self {
			brought = append(brought, p)
			continue
		}
		total++
		if !tb.set.Resolved[key] {
			brought = append(brought, p)
		}
	}
	keys := make([]string, len(brought))
	for i, p := range brought {
		components = append(components, sbom.PyPIComponents(p.Name, p.Version)...)
		keys[i] = pip.Normalize(p.Name) + "@" + p.Version
	}
	findings, err := scanComponents(ctx, tb.s.trivy, components, filepath.Join(tb.dir, "tree.trivy.json"))
	if err != nil {
		return Tree{}, err
	}
	for i := range findings {
		findings[i].Package = pip.Normalize(findings[i].Package)
	}
	idx := rank.NewIndex(findings)
	tree := Tree{Total: total, Hidden: []AddedPackage{}, Peers: []PeerConflict{}, Missing: []MissingPeer{}}
	for i, p := range brought {
		if pip.Normalize(p.Name) == self {
			continue
		}
		hidden := AddedPackage{Name: p.Name, Version: p.Version, Via: tb.pin.Name, Publisher: Publisher{State: notAvailable}, CVEs: nonNil(cvesOf(idx, keys[i:i+1]))}
		if len(tree.Hidden) < maxHiddenFacts {
			if releases, ok := tb.pipReleases(ctx, p.Name); ok {
				for _, r := range releases {
					if pip.SameVersion(r.Version, p.Version) {
						if t, ok := firstUpload(r.Files); ok {
							hidden.Published = t.UTC().Format(time.RFC3339)
						}
					}
				}
			}
		}
		tree.Hidden = append(tree.Hidden, hidden)
	}
	tree.CVEs = tb.withFixPublished(ctx, cvesOf(idx, keys))
	return tree, nil
}

// satisfies reports whether version lies in the npm range rng. A range or
// a version that does not parse satisfies nothing.
func satisfies(rng, version string) bool {
	c, err := semver.NewConstraint(rng)
	if err != nil {
		return false
	}
	v, err := semver.NewVersion(version)
	if err != nil {
		return false
	}
	return c.Check(v)
}

// ErrAddRequest reports an add the caller must fix: an ecosystem, a pin or
// a count the add cannot hold.
var ErrAddRequest = errors.New("jobs: add")

// ErrAddRefused reports an add that names a package Check refuses.
var ErrAddRefused = errors.New("jobs: add refused")

// AddRequest names the packages of an add at the versions Check took,
// missing peers included, and the project's dependencies moved to the
// peer version they need. ProjectID is "" for an add with no project.
type AddRequest struct {
	Ecosystem store.Ecosystem
	ProjectID string
	Packages  []Pin
	Moves     []Pin
}

// addName names an add with no project after its packages: the first as
// typed, then "+<n>" for the others.
func addName(packages []Pin) string {
	if len(packages) == 1 {
		return packages[0].Name
	}
	return fmt.Sprintf("%s +%d", packages[0].Name, len(packages)-1)
}

// checkAdd refuses an add the server cannot take, naming the rule a pin
// breaks before anything is written.
func checkAdd(req AddRequest) error {
	if req.Ecosystem != store.NPM && req.Ecosystem != store.Pip {
		return fmt.Errorf("%w: the ecosystem must be npm or pip", ErrAddRequest)
	}
	switch n := len(req.Packages); {
	case n == 0:
		return fmt.Errorf("%w: an add names at least one package", ErrAddRequest)
	case n > MaxAddPackages:
		return fmt.Errorf("%w: an add holds at most %d packages, missing peers included; this one holds %d", ErrAddRequest, MaxAddPackages, n)
	}
	if len(req.Moves) > MaxAddPackages {
		return fmt.Errorf("%w: an add moves at most %d dependencies; this one moves %d", ErrAddRequest, MaxAddPackages, len(req.Moves))
	}
	if req.Ecosystem == store.Pip && len(req.Moves) > 0 {
		return fmt.Errorf("%w: a pip add moves no dependency", ErrAddRequest)
	}
	if req.ProjectID == "" && len(req.Moves) > 0 {
		return fmt.Errorf("%w: an add with no project moves no dependency", ErrAddRequest)
	}
	seen := map[string]bool{}
	for _, pin := range slices.Concat(req.Packages, req.Moves) {
		name := cleanText(pin.Name, maxLookupName)
		if pin.Version == "" {
			return fmt.Errorf("%w: %s needs an exact version", ErrAddRequest, name)
		}
		if rule := lookupRule(LookupRequest{Ecosystem: req.Ecosystem, Name: pin.Name, Version: pin.Version}); rule != "" {
			return fmt.Errorf("%w: %s: %s", ErrAddRequest, name, rule)
		}
		key := Set{Ecosystem: req.Ecosystem}.key(pin.Name)
		if seen[key] {
			return fmt.Errorf("%w: %s is named twice", ErrAddRequest, name)
		}
		seen[key] = true
	}
	return nil
}

// QueueAdd checks every pin, creates the project of an add with no
// project, reserves the analysis directory, writes add.json there whole,
// then queues an analysis of the add as QueueAnalysis queues an update.
// A project with a job still queued or running answers store.ErrBusy:
// the add starts from its latest crossing. ctx bounds the checks made
// before anything is written; a caller that leaves queues nothing.
func (s *Service) QueueAdd(ctx context.Context, req AddRequest) (store.Project, store.AnalysisInfo, error) {
	if err := checkAdd(req); err != nil {
		return store.Project{}, store.AnalysisInfo{}, err
	}
	var target store.PipTarget
	if req.ProjectID != "" {
		// Read before OSV and the index are asked, so a missing project
		// or one of another ecosystem answers first.
		project, err := s.addProject(req)
		if err != nil {
			return store.Project{}, store.AnalysisInfo{}, err
		}
		target = project.PipTarget
	} else if req.Ecosystem == store.Pip {
		target = s.addPipTarget()
	}
	if err := s.refuseListed(ctx, req, target); err != nil {
		return store.Project{}, store.AnalysisInfo{}, err
	}
	add := Add{Alone: req.ProjectID == "", Packages: req.Packages, Moves: req.Moves}

	if req.ProjectID != "" {
		// Locked before the project is read again, so a delete in between
		// cannot leave NewDir to recreate the project's directory.
		unlock := s.lockProject(req.ProjectID)
		defer unlock()
		s.queueing.RLock()
		defer s.queueing.RUnlock()
		project, err := s.addProject(req)
		if err != nil {
			return store.Project{}, store.AnalysisInfo{}, err
		}
		info, err := s.queueAddLocked(project, add)
		if err != nil {
			return store.Project{}, store.AnalysisInfo{}, err
		}
		return project, info, nil
	}

	s.mu.Lock()
	pipReady := s.uv != nil && s.index != nil
	s.mu.Unlock()
	if req.Ecosystem == store.Pip && !pipReady {
		return store.Project{}, store.AnalysisInfo{}, errors.New("jobs: this server is not set up to analyse pip projects")
	}
	var project store.Project
	var err error
	if req.Ecosystem == store.Pip {
		project, err = s.store.CreatePipProject(addName(req.Packages), []store.RequirementsFile{{Name: "requirements.txt", Data: []byte{}}}, s.addPipTarget())
	} else {
		project, err = s.store.CreateProject(addName(req.Packages), []byte(`{"name":"add","private":true,"dependencies":{}}`))
	}
	if err != nil {
		return store.Project{}, store.AnalysisInfo{}, err
	}
	unlock := s.lockProject(project.ID)
	defer unlock()
	s.queueing.RLock()
	defer s.queueing.RUnlock()
	info, err := s.queueAddLocked(project, add)
	if err != nil {
		// The project was made for this add alone.
		if derr := s.store.DeleteProjectUnguarded(project.ID); derr != nil {
			slog.Warn("jobs: remove the project of an add that failed to queue", "project", project.ID, "error", derr)
		}
		return store.Project{}, store.AnalysisInfo{}, err
	}
	return project, info, nil
}

// addProject reads the project an add names, and refuses one of another
// ecosystem.
func (s *Service) addProject(req AddRequest) (store.Project, error) {
	if len(req.ProjectID) > maxProjectID || !projectIDRE.MatchString(req.ProjectID) {
		return store.Project{}, fmt.Errorf("%w: no project %q", store.ErrNotFound, cleanText(req.ProjectID, shownProjectID))
	}
	project, err := s.store.Project(req.ProjectID)
	if err != nil {
		return store.Project{}, err
	}
	if project.Ecosystem != req.Ecosystem {
		return store.Project{}, fmt.Errorf("%w: the project is a %s project, the add names %s", ErrAddRequest, project.Ecosystem, req.Ecosystem)
	}
	return project, nil
}

// refuseListed refuses an add that names a package, or moves to a
// version, that OSV's malicious-packages list names, and a pip add that
// names a release with no wheel for target. With no client, or when
// OSV or the index does not answer, the add queues: its analysis asks
// again and stops there. A ctx that ends first refuses the add with its
// cause.
func (s *Service) refuseListed(ctx context.Context, req AddRequest, target store.PipTarget) error {
	s.mu.Lock()
	client, index := s.osv, s.index
	s.mu.Unlock()
	asked, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	if req.Ecosystem == store.Pip && index != nil {
		if err := refuseNoWheel(asked, index, target, req.Packages); err != nil {
			return err
		}
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
	}
	if client == nil {
		return nil
	}
	ecosystem := "npm"
	if req.Ecosystem == store.Pip {
		ecosystem = "PyPI"
	}
	var pkgs []osv.Package
	for _, pin := range slices.Concat(req.Packages, req.Moves) {
		pkgs = append(pkgs, osv.Package{Ecosystem: ecosystem, Name: pin.Name, Version: pin.Version})
	}
	listed, err := client.Malicious(asked, pkgs, max(s.store.Settings().ResolveParallelism, 1))
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	if err != nil {
		slog.Warn("jobs: OSV did not answer for an add; its analysis asks again", "error", err)
		return nil
	}
	for _, p := range pkgs {
		if entries := listed[p]; len(entries) > 0 {
			return fmt.Errorf("%w: OSV lists %s@%s as malicious (%s); remove it from the add", ErrAddRefused, p.Name, p.Version, entries[0].ID)
		}
	}
	return nil
}

// refuseNoWheel refuses a pip add that names a release the index lists
// with no wheel for target, worded by what the index publishes. A pip add
// moves nothing (checkAdd), so its packages are all it names. A page that
// does not answer refuses nothing.
func refuseNoWheel(ctx context.Context, index *pip.Client, target store.PipTarget, pins []Pin) error {
	platform := platformOfPip(target)
	for _, pin := range pins {
		files, err := index.Files(ctx, pin.Name, pin.Version)
		if err != nil || len(files) == 0 {
			continue
		}
		if _, kind := pip.ChooseWheel(files, platform); kind != "" {
			return fmt.Errorf("%w: %s==%s: %s, for Python %s on %s %s; remove it from the add",
				ErrAddRefused, pin.Name, pin.Version, blockingDetail[kind], target.Python, target.OS, target.CPU)
		}
	}
	return nil
}

// queueAddLocked queues add on project, whose lock and the queueing lock
// the caller holds: it checks the add against the project's set, then
// reserves the directory, writes add.json whole and submits the job.
func (s *Service) queueAddLocked(project store.Project, add Add) (store.AnalysisInfo, error) {
	s.mu.Lock()
	uv, index := s.uv, s.index
	_, busy := s.byProjectID[project.ID]
	s.mu.Unlock()
	if project.Ecosystem == store.Pip && (uv == nil || index == nil) {
		return store.AnalysisInfo{}, errors.New("jobs: this server is not set up to analyse pip projects")
	}
	if busy {
		return store.AnalysisInfo{}, fmt.Errorf("%w: wait for its analysis or export to end", store.ErrBusy)
	}
	if !add.Alone {
		set, err := s.projectSet(project)
		if err != nil {
			return store.AnalysisInfo{}, err
		}
		for _, pin := range add.Packages {
			if _, held := set.Versions[set.key(pin.Name)]; held {
				return store.AnalysisInfo{}, fmt.Errorf("%w: %s is already in the project; an update moves it", ErrAddRequest, pin.Name)
			}
		}
		for _, pin := range add.Moves {
			if _, held := set.Versions[set.key(pin.Name)]; !held {
				return store.AnalysisInfo{}, fmt.Errorf("%w: %s is not in the project; an add moves only the project's dependencies", ErrAddRequest, pin.Name)
			}
		}
	}
	pending, err := s.store.NewDir("analyses", project.ID)
	if err != nil {
		return store.AnalysisInfo{}, err
	}
	if s.afterNewDir != nil {
		s.afterNewDir()
	}
	createdAt, _ := store.JobCreatedAt(pending.ID())
	raw := mustJSON(add)
	// Written before the submit, so a job that starts at once and a
	// reader of the directory both find it whole.
	if err := s.store.WriteAdd(pending.Path(), raw); err != nil {
		_ = pending.Discard()
		return store.AnalysisInfo{}, fmt.Errorf("jobs: write add.json: %w", err)
	}
	if err := s.seedPending(pending, createdAt, project); err != nil {
		_ = pending.Discard()
		return store.AnalysisInfo{}, err
	}
	settings := s.store.Settings()
	var job Job = &Analysis{
		Store: s.store, Tools: s.tools, Pnpm: s.pnpm, Trivy: s.trivy, Registry: s.reg, OSV: s.osv,
		Project: project, Settings: settings, Review: s.Review, Dir: pending.Path(), ID: pending.ID(), Add: &add, now: s.now,
	}
	if project.Ecosystem == store.Pip {
		job = &PipAnalysis{
			Store: s.store, Tools: s.tools, Uv: uv, Trivy: s.trivy, Index: index, OSV: s.osv,
			Project: project, Settings: settings, Review: s.Review, Dir: pending.Path(), ID: pending.ID(), Add: &add, now: s.now,
		}
	}
	if s.beforeSubmit != nil {
		s.beforeSubmit(pending.Path())
	}
	if _, err := s.queue.SubmitWith(job, func(queueID string) {
		s.track(queueID, "analysis", project.ID, "", pending)
	}); err != nil {
		s.untrackPending(project.ID, "analysis", pending.ID())
		_ = pending.Discard()
		return store.AnalysisInfo{}, err
	}
	return store.AnalysisInfo{ID: pending.ID(), ProjectID: project.ID, State: store.Queued, CreatedAt: createdAt, Add: raw}, nil
}

// stoppedAdd is the add of project's analysis id when that analysis is
// an add that failed, was cancelled or was interrupted.
func (s *Service) stoppedAdd(projectID, id string) (*Add, error) {
	info, err := s.store.AnalysisInfo(projectID, id)
	if err != nil || info.Add == nil || !slices.Contains([]store.State{store.Failed, store.Cancelled, store.Interrupted}, info.State) {
		return nil, err
	}
	var add Add
	if err := json.Unmarshal(info.Add, &add); err != nil {
		slog.Warn("jobs: skip a damaged add.json", "project", projectID, "analysis", id, "error", err)
		return nil, nil
	}
	return &add, nil
}

// runAdd runs the steps of an npm add after prepare-tools: the set before
// the add (none for an add with no project), each added package and move
// alone with the set's peers, then the set with the add, which the after
// figures and the add's result come from.
func (r *run) runAdd(stored npm.Manifest) error {
	set, err := projectSetOf(r.a.Store, r.a.Project)
	if err != nil {
		return err
	}
	before := withVersions(stored, set.Versions)
	beforeKeys := map[string]bool{}
	var beforeIndex rank.Index
	var held []npm.LockPackage // the project's own resolve, none for an add with no project
	if !r.a.Add.Alone {
		pkgs, err := r.stepResolveProject(before)
		if err != nil {
			return err
		}
		held = pkgs
		if beforeIndex, err = r.stepScanProject(pkgs); err != nil {
			return err
		}
		for _, p := range pkgs {
			beforeKeys[p.Key()] = true
		}
	}
	pins := slices.Concat(r.a.Add.Packages, r.a.Add.Moves)
	afterVersions := map[string]string{}
	for _, pin := range pins {
		afterVersions[pin.Name] = pin.Version
	}
	after := withVersions(before, afterVersions)

	var deps []depInfo
	if err := r.runStep("list-candidates", func() error {
		for i, pin := range pins {
			d := r.listOneCandidate(npm.Dependency{Name: pin.Name, Version: pin.Version})
			// Peers and the release date come from this version's metadata:
			// without it, the add would read as having no peer conflict.
			if _, ok := d.packument.Versions[pin.Version]; !ok {
				if d.warning != "" {
					r.log(pin.Name + ": " + d.warning)
				}
				return fmt.Errorf("%s@%s: the registry gave no metadata for this version, so its release date and peers were not checked", pin.Name, pin.Version)
			}
			published, ok := d.packument.Published(pin.Version)
			if !ok {
				return fmt.Errorf("%s@%s: the registry gives no release date for this version, so the age rule cannot accept it", pin.Name, pin.Version)
			}
			if published.After(cutOf(r.a.now, r.a.Settings.MinReleaseAgeDays)) {
				return tooNew(pin.Name+"@"+pin.Version, published, r.a.Settings.MinReleaseAgeDays)
			}
			d.newer, d.warning = nil, ""
			deps = append(deps, d)
			r.progress("list-candidates", i+1, len(pins))
		}
		return nil
	}); err != nil {
		return err
	}
	outcomes, err := r.stepResolveCandidates(deps, after, rank.Index{})
	if err != nil {
		return err
	}
	for _, o := range outcomes {
		if o.err != nil {
			return fmt.Errorf("%s@%s does not resolve with the project: %w", o.task.dep.Name, o.task.version, o.err)
		}
	}
	combinedIndex, err := r.stepScanCandidates(outcomes)
	if err != nil {
		return err
	}
	// OSV may have been silent when QueueAdd asked, so the add stops here
	// on any entering package the read finds listed.
	if err := r.runStep("read-signals", func() error {
		if err := r.readSignalsBounded(held, outcomes); err != nil {
			return err
		}
		for _, o := range outcomes {
			if hits := r.maliciousHits(o.pkgs); len(hits) > 0 {
				return fmt.Errorf("%s; remove it from the add", hits[0].Evidence)
			}
		}
		return nil
	}); err != nil {
		return err
	}
	if err := r.runStep("rank", func() error {
		r.rankAdd(deps, outcomes, combinedIndex, beforeIndex, set)
		return r.a.Store.WriteJSON(filepath.Join(r.a.Dir, "candidates.json"), r.result)
	}); err != nil {
		return err
	}
	return r.runStep("check-combined", func() error {
		return r.checkAdd(after, deps, outcomes, combinedIndex, beforeKeys, set)
	})
}

// withVersions is manifest with the versions of versions, a name it does
// not hold joining its dependencies.
func withVersions(manifest npm.Manifest, versions map[string]string) npm.Manifest {
	out := npm.Manifest{Dependencies: slices.Clone(manifest.Dependencies)}
	held := map[string]bool{}
	for i, d := range out.Dependencies {
		if v, ok := versions[d.Name]; ok {
			out.Dependencies[i].Version = v
		}
		held[d.Name] = true
	}
	for _, name := range sortedKeys(versions) {
		if !held[name] {
			out.Dependencies = append(out.Dependencies, npm.Dependency{Name: name, Version: versions[name], Kind: npm.Prod})
		}
	}
	return out
}

// rankAdd gives each added package and each move its one candidate, the
// pin; a move that leaves its line is a jump, grouped in its family.
func (r *run) rankAdd(deps []depInfo, outcomes []candidateOutcome, combinedIndex, beforeIndex rank.Index, set Set) {
	byDep := groupOutcomesByDep(outcomes)
	rules := versionRulesOf(store.NPM)
	for _, d := range deps {
		o := byDep[d.dep.Name][0]
		keys := keysOf(o.pkgs)
		current := set.Versions[d.dep.Name]
		if slices.ContainsFunc(r.a.Add.Packages, func(p Pin) bool { return p.Name == d.dep.Name }) {
			current = ""
		}
		published := ""
		if t, ok := d.packument.Published(d.dep.Version); ok {
			published = t.UTC().Format(time.RFC3339)
		}
		dr := DependencyResult{Name: d.dep.Name, Current: current, CVEs: []CVE{}, Candidates: []Candidate{{
			Version: d.dep.Version, Vector: Vector(rank.VectorOf(combinedIndex.Set(keys))), CVEs: nonNil(cvesOf(combinedIndex, keys)),
			Signals: []Signal{}, Key: true, Resolved: true, Published: published,
		}}}
		if current != "" && beforeIndex != nil {
			dr.CVEs = nonNil(cvesOf(beforeIndex, []string{d.dep.Name + "@" + current}))
			dr.Vector = Vector(rank.VectorOf(beforeIndex.Set([]string{d.dep.Name + "@" + current})))
		}
		if current != "" && rules.valid(current) && rules.valid(d.dep.Version) && rules.major(current) != rules.major(d.dep.Version) {
			dr.Jump = d.dep.Version
		} else {
			dr.Best = d.dep.Version
		}
		r.result.Dependencies = append(r.result.Dependencies, dr)
	}
	r.setFamilies(deps)
	r.setAdvisories(combinedIndex)
}

// checkAdd resolves the set with the add, writes combined/pnpm-lock.yaml,
// measures the after figures and writes the add's result. Unlike an
// update's combined check, a set that does not resolve fails the add:
// nothing else could be sealed.
func (r *run) checkAdd(after npm.Manifest, deps []depInfo, outcomes []candidateOutcome, probeIndex rank.Index, beforeKeys map[string]bool, set Set) error {
	lockRaw, output, err := r.a.resolve(r.ctx, buildFullManifest(after, nil))
	if err != nil {
		r.log("pnpm: " + output)
		return fmt.Errorf("resolve the project with the add: %w", err)
	}
	if warning := peerWarning(r.projectOutput, output); warning != "" {
		r.log("pnpm: " + output)
		r.warn(warning)
	}
	parsed, err := npm.ParseLockfile(bytes.NewReader(lockRaw))
	if err != nil {
		return fmt.Errorf("parse combined lockfile: %w", err)
	}
	if err := os.MkdirAll(filepath.Join(r.a.Dir, "combined"), 0o770); err != nil {
		return err
	}
	if err := writeNew(filepath.Join(r.a.Dir, "combined", "pnpm-lock.yaml"), lockRaw); err != nil {
		return err
	}
	pkgs := platformOf(r.a.Project.Target).Filter(parsed)
	findings, err := r.a.scanPackages(r.ctx, pkgs, filepath.Join(r.a.Dir, "combined.trivy.json"))
	if err != nil {
		return fmt.Errorf("scan combined: %w", err)
	}
	index := rank.NewIndex(findings)
	vector := Vector(rank.VectorOf(index.Set(keysOf(pkgs))))
	r.result.After = &vector

	tb := &treeBuild{set: set, cut: cutOf(r.a.now, r.a.Settings.MinReleaseAgeDays), packuments: map[string]npm.Packument{}}
	for _, d := range deps {
		tb.packuments[d.dep.Name] = d.packument
	}
	afterVersions := map[string]string{}
	for _, d := range after.Dependencies {
		afterVersions[d.Name] = d.Version
	}
	result := &AddResult{Packages: []AddedPackage{}, Peers: []PeerConflict{}}
	pinned := map[string]bool{}
	for _, d := range deps {
		pinned[d.dep.Name+"@"+d.dep.Version] = true
	}
	for _, pin := range r.a.Add.Packages {
		pk := tb.packuments[pin.Name]
		added := AddedPackage{Name: pin.Name, Version: pin.Version, Publisher: Publisher{State: notAvailable}, CVEs: nonNil(cvesOf(index, []string{pin.Name + "@" + pin.Version}))}
		if t, ok := pk.Published(pin.Version); ok {
			added.Published = t.UTC().Format(time.RFC3339)
		}
		if name := cleanText(pk.Versions[pin.Version].NPMUser.Name, publisherLimit); name != "" {
			added.Publisher = Publisher{State: "named", Name: name}
		}
		result.Packages = append(result.Packages, added)
	}
	// Each conflict the sent versions carry is recorded, whatever Check
	// offered: the server does not trust the client to have taken the
	// accepting version or the moves.
	for _, pin := range slices.Concat(r.a.Add.Packages, r.a.Add.Moves) {
		pk := tb.packuments[pin.Name]
		for _, peer := range sortedKeys(pk.Versions[pin.Version].PeerDependencies) {
			rng := pk.Versions[pin.Version].PeerDependencies[peer]
			held, ok := afterVersions[peer]
			if !ok || satisfies(rng, held) {
				continue
			}
			c := PeerConflict{Dependency: pin.Name, Version: pin.Version, Peer: peer, Range: cleanText(rng, maxPeerRange), ProjectVersion: held}
			c.Accepting = tb.newestAccepted(pk, func(_ string, m npm.VersionMeta) bool {
				r, named := m.PeerDependencies[peer]
				return !named || satisfies(r, held)
			})
			result.Peers = append(result.Peers, c)
		}
	}
	// A move comes first: an added package's probe holds the moved
	// version as its peer, so it holds what the move brings too.
	via, vias := map[string]string{}, map[string][]string{}
	for _, pin := range slices.Concat(r.a.Add.Moves, r.a.Add.Packages) {
		for _, o := range groupOutcomesByDep(outcomes)[pin.Name] {
			for _, p := range o.pkgs {
				if _, ok := via[p.Key()]; !ok {
					via[p.Key()] = pin.Name
				}
				if !slices.Contains(vias[p.Key()], pin.Name) {
					vias[p.Key()] = append(vias[p.Key()], pin.Name)
				}
			}
		}
	}
	for _, p := range pkgs {
		if beforeKeys[p.Key()] && !pinned[p.Key()] {
			result.Unchanged++
		}
	}
	// Each probe is closed, so the export ships the taken probes alone:
	// each key of a probe the project did not hold is recorded with the
	// probes that hold it, and a key only the combined resolve places
	// never ships.
	moves := map[string]bool{}
	for _, pin := range r.a.Add.Moves {
		moves[pin.Name+"@"+pin.Version] = true
	}
	for i, p := range result.Packages {
		result.Packages[i].Vias = vias[p.Name+"@"+p.Version]
	}
	for _, key := range sortedKeys(via) {
		if beforeKeys[key] || pinned[key] && !moves[key] {
			continue
		}
		name := key[:strings.LastIndex(key, "@")]
		p := AddedPackage{Name: name, Version: key[len(name)+1:], Via: via[key], Vias: vias[key], Publisher: Publisher{State: notAvailable}, CVEs: nonNil(cvesOf(probeIndex, []string{key}))}
		if moves[key] {
			result.Moved = append(result.Moved, p)
		} else {
			result.Packages = append(result.Packages, p)
		}
	}
	result.Held = heldKeys(beforeKeys, r.result.Dependencies)
	r.result.Add = result
	return nil
}

// projectSetOf is Service.projectSet for a job, which holds the store
// alone.
func projectSetOf(st *store.Store, p store.Project) (Set, error) {
	return (&Service{store: st}).projectSet(p)
}

// projectPinsOf is projectVersions for a job, which holds no Service.
func projectPinsOf(st *store.Store, p store.Project) (Set, error) {
	return (&Service{store: st}).projectVersions(p)
}

// addFile names the requirements file a pip add's packages join the
// project's files in, within the analysis directory alone.
const addFile = "sealift-add.txt"

// addLines writes the pins of the project's done adds that its files do
// not hold, then this add's when it runs one, as requirements lines.
func (r *pipRun) addLines(stored []store.RequirementsFile) ([]byte, error) {
	read := projectSetOf
	if r.a.Add == nil {
		read = projectPinsOf
	}
	set, err := read(r.a.Store, r.a.Project)
	if err != nil {
		return nil, err
	}
	r.before = set
	if r.a.Add == nil {
		r.warnings = append(r.warnings, set.warnings()...)
	}
	files := make([]pip.File, len(stored))
	for i, f := range stored {
		files[i] = pip.File{Name: f.Name, Data: f.Data}
	}
	parsed, _ := pip.ParseFiles(files)
	inFiles := map[string]bool{}
	for _, p := range parsed.Requirements {
		inFiles[p.Key] = true
	}
	var b strings.Builder
	for _, key := range sortedKeys(set.Versions) {
		if !inFiles[key] {
			fmt.Fprintf(&b, "%s==%s\n", key, set.Versions[key])
		}
	}
	if r.a.Add != nil {
		for _, pin := range r.a.Add.Packages {
			fmt.Fprintf(&b, "%s==%s\n", pin.Name, pin.Version)
		}
	}
	return []byte(b.String()), nil
}

// addResult lists what a pip add brings: its packages, even one its
// latest crossing already resolved at the same version, since the add
// pins it, then each package of the set the project did not hold at
// that version, a package it moves included. Held records the
// name@version of each one it did hold, the only ones a reason check
// exempts. A hidden package names the first named package whose own
// resolution holds it, or the first named package when none is known.
func (r *pipRun) addResult(packages []PipPackage) *AddResult {
	result := &AddResult{Packages: []AddedPackage{}, Peers: []PeerConflict{}}
	added := map[string]bool{}
	for _, pin := range r.a.Add.Packages {
		added[pip.Normalize(pin.Name)] = true
	}
	first := ""
	if len(r.a.Add.Packages) > 0 {
		first = r.a.Add.Packages[0].Name
	}
	var hidden []AddedPackage
	for _, p := range packages {
		key := p.Name + "@" + p.Version
		if !added[p.Name] {
			pinned, ok := r.before.Versions[p.Name]
			if r.before.Resolved[key] || ok && pip.SameVersion(pinned, p.Version) {
				result.Unchanged++
				if len(result.Held) < maxHeld {
					result.Held = append(result.Held, key)
				}
				continue
			}
		}
		pkg := AddedPackage{Name: p.Name, Version: p.Version, Publisher: Publisher{State: notAvailable}, CVEs: []CVE{}}
		if p.Wheel != nil && p.Wheel.UploadedAt != nil {
			pkg.Published = p.Wheel.UploadedAt.UTC().Format(time.RFC3339)
		}
		for _, f := range p.CVEs {
			pkg.CVEs = append(pkg.CVEs, CVE{ID: f.ID, Severity: f.Severity, Package: key, FixedIn: strings.Join(f.FixedVersions, ", ")})
		}
		if added[p.Name] {
			result.Packages = append(result.Packages, pkg)
		} else {
			pkg.Via = first
			if v := r.vias[key]; len(v) > 0 {
				pkg.Via, pkg.Vias = v[0], v
			}
			hidden = append(hidden, pkg)
		}
	}
	result.Packages = append(result.Packages, hidden...)
	return result
}

// maxHeld bounds the held keys an add records in ranking.json. Past it, a
// CVE on a held package asks a reason, as for an analysis written before
// the list.
const maxHeld = 10_000

// heldKeys is the name@version of each package of before that a CVE of
// the add's candidates names, sorted and at most maxHeld: the only held
// keys the reason check reads.
func heldKeys(before map[string]bool, deps []DependencyResult) []string {
	named := map[string]bool{}
	for _, d := range deps {
		for _, c := range d.Candidates {
			for _, cve := range c.CVEs {
				if before[cve.Package] {
					named[cve.Package] = true
				}
			}
		}
	}
	out := sortedKeys(named)
	if len(out) > maxHeld {
		out = out[:maxHeld]
	}
	return out
}

// addedOf lists what an add's selection signs: each package the add names
// at a version the selection takes, and each other key a taken probe
// holds under the first taken one, moves first. A taken move's own
// version is signed as its jump, and a key no taken probe holds stays
// out.
func addedOf(add *AddResult, selection map[string][]string) []archive.ReviewAdded {
	var out []archive.ReviewAdded
	for _, p := range signedOf(add, selection) {
		out = append(out, archive.ReviewAdded{Name: p.Name, Version: p.Version, Via: p.Via})
	}
	return out
}

// signedOf is each package addedOf signs, its Via set to the one it is
// signed under, empty for a named one.
func signedOf(add *AddResult, selection map[string][]string) []AddedPackage {
	var out []AddedPackage
	for i, p := range slices.Concat(add.Packages, add.Moved) {
		taken := slices.Contains(selection[p.Name], p.Version)
		moved := i >= len(add.Packages)
		switch {
		case moved && taken:
		case !moved && taken && p.Via == "":
			out = append(out, p)
		default:
			if via, ok := viaOf(p, selection); ok {
				p.Via = via
				out = append(out, p)
			}
		}
	}
	return out
}

// viaOf is the package a hidden one ships under for selection: the first
// of its vias the selection takes. An analysis written before vias falls
// back to its one via. False when no taken probe holds it.
func viaOf(p AddedPackage, selection map[string][]string) (string, bool) {
	if len(p.Vias) == 0 {
		return p.Via, p.Via != "" && len(selection[p.Via]) > 0
	}
	for _, v := range p.Vias {
		if len(selection[v]) > 0 {
			return v, true
		}
	}
	return "", false
}

// addSelectionProblem refuses a selection of an add that names a package
// the add neither brings nor moves, or a version its analysis did not
// take: a move's current version and an added package's empty one are
// the project's, and an add's export never packs the project.
func addSelectionProblem(r Result, sel map[string][]string) error {
	taken := map[string]bool{}
	for _, d := range r.Dependencies {
		for _, c := range d.Candidates {
			taken[d.Name+"@"+c.Version] = true
		}
	}
	var bad []string
	for _, name := range sortedKeys(sel) {
		for _, v := range sel[name] {
			if !taken[name+"@"+v] {
				bad = append(bad, name+"@"+v)
			}
		}
	}
	if len(bad) > 0 {
		return &ErrInvalidSelection{Bad: bad}
	}
	return nil
}

// latestSealed is the newest done export of p whose analysis, among
// infos, is done, or nil when p never crossed.
func (s *Service) latestSealed(p store.Project, infos []store.AnalysisInfo) (*store.ExportInfo, error) {
	exports, err := s.store.Exports(p.ID)
	if err != nil {
		return nil, err
	}
	done := map[string]*store.AnalysisInfo{}
	for i := range infos {
		if infos[i].State == store.Done {
			done[infos[i].ID] = &infos[i]
		}
	}
	var newest *store.ExportInfo
	for i, e := range exports {
		if e.State == store.Done && done[e.AnalysisID] != nil && (newest == nil || e.CreatedAt.After(newest.CreatedAt) || e.CreatedAt.Equal(newest.CreatedAt) && e.ID > newest.ID) {
			newest = &exports[i]
		}
	}
	if newest == nil {
		return nil, nil
	}
	return newest, nil
}
