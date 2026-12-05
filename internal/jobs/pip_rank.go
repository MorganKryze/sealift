package jobs

import (
	"cmp"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/MorganKryze/sealift/internal/runner"
	"github.com/MorganKryze/sealift/pip"
	"github.com/MorganKryze/sealift/rank"
	"github.com/MorganKryze/sealift/sbom"
)

// pipOrder reads versions as pip does: PEP 440 order, a line is an epoch
// and a first release segment, or a date that never leaves its line.
var pipOrder = rank.Order{
	Compare: pip.CompareVersions,
	Jump: func(from, to string) rank.Jump {
		switch {
		case !pip.SameLine(from, to):
			return rank.OtherMajor
		case pip.SameMinor(from, to):
			return rank.SameMinor
		}
		return rank.SameMajor
	},
}

// Each analysed candidate costs one uv resolve and its share of a scan, so
// an old pin with hundreds of releases, or a project of hundreds of pins,
// stops here; the candidates past it read as not analysed.
const (
	maxCandidatesPerPin      = 30
	maxCandidatesPerAnalysis = 1500
)

// An index page can list hundreds of thousands of releases, and the store
// reads pip-result.json back under 64 MiB: past these, a pin's oldest newer
// releases are left out of its candidates and counted on it.
const (
	maxListedPerPin      = 1000
	maxListedPerAnalysis = 20_000
)

// The reasons a candidate cannot be proposed or chosen.
const (
	blockYanked       = "yanked"
	blockNoWheel      = "no-wheel"
	blockTooRecent    = "too-recent"
	blockUnresolvable = "unresolvable"
)

// PipCandidate is one release of a pinned package newer than its pin.
type PipCandidate struct {
	Version  string       `json:"version"`
	Uploaded string       `json:"uploaded,omitempty"` // YYYY-MM-DD of the file for the target
	Blocks   []string     `json:"blocks,omitempty"`   // "yanked", "no-wheel", "too-recent", "unresolvable"
	Key      bool         `json:"key,omitempty"`
	Analysed bool         `json:"analysed,omitempty"`
	Vector   *rank.Vector `json:"vector,omitempty"` // absent when not analysed
	Fixes    []string     `json:"fixes,omitempty"`  // CVE ids of the pin's own findings it fixes
	Hashes   []string     `json:"hashes,omitempty"` // only for a pin written with --hash
	Missing  int          `json:"missingHashes,omitempty"`
}

// PipPin is one ranked pin with its newer releases and the proposal.
type PipPin struct {
	Name       string         `json:"name"`    // normalized
	Version    string         `json:"version"` // as pinned
	Places     []PipPlace     `json:"places"`
	Hashed     bool           `json:"hashed,omitempty"`
	Candidates []PipCandidate `json:"candidates"`                  // newest first
	LeftOut    int            `json:"candidatesLeftOut,omitempty"` // newer releases past the listing bounds
	Proposed   string         `json:"proposed,omitempty"`
	Jump       string         `json:"jump,omitempty"`
}

// pipTry is one resolve the ranking runs: a pin alone at one version.
type pipTry struct {
	pin     int // index in the ranked pins
	cand    int // index in its candidates; -1 for the pinned version
	version string
	key     bool
	set     []runner.Resolved
	err     error
}

// stepCandidates lists each ranked pin's newer releases, resolves the
// analysed ones alone, scans what they hold and proposes a version per
// pin. An add ranks nothing.
func (r *pipRun) stepCandidates() error {
	pins := r.rankedPins()
	if r.a.Add != nil || len(pins) == 0 {
		return nil
	}
	releases := make([][]pip.Release, len(pins))
	if err := r.runStep("list-candidates", func() error {
		for i := range pins {
			releases[i] = r.listCandidates(&pins[i])
			r.progress("list-candidates", i+1, len(pins))
		}
		return nil
	}); err != nil {
		return err
	}
	var tries []pipTry
	if err := r.runStep("resolve-candidates", func() error {
		var err error
		tries, err = r.resolveCandidates(pins)
		r.alone = map[string][]runner.Resolved{}
		for _, t := range tries {
			if t.err == nil {
				r.alone[pins[t.pin].Name+"@"+t.version] = t.set
			}
		}
		return err
	}); err != nil {
		return err
	}
	var index rank.Index
	if err := r.runStep("scan-candidates", func() error {
		var err error
		index, err = r.scanCandidates(tries)
		return err
	}); err != nil {
		return err
	}
	return r.runStep("rank", func() error {
		r.rank(pins, tries, index)
		cut, start := r.releaseCut().UTC(), r.start.UTC()
		r.result.Pins, r.releases, r.result.ReleaseCut, r.result.PinCut = pins, releases, &cut, &start
		return nil
	})
}

// rankedPins returns each exact pin the target installs, once per package,
// whose package the resolved set holds at the pinned version and which the
// analysis did not leave out, sorted by name.
func (r *pipRun) rankedPins() []PipPin {
	var out []PipPin
	for _, p := range r.pins {
		if slices.ContainsFunc(out, func(q PipPin) bool { return q.Name == p.Key }) ||
			slices.ContainsFunc(r.without, func(m MissingDependency) bool { return pip.Normalize(m.Name) == p.Key }) ||
			!slices.ContainsFunc(r.resolved, func(s runner.Resolved) bool {
				return pip.Normalize(s.Name) == p.Key && pip.SameVersion(s.Version, p.Version)
			}) {
			continue
		}
		out = append(out, PipPin{
			Name: p.Key, Version: p.Version, Places: nonNil(r.placesOf(p.Key)),
			Hashed: len(r.hashesOf(p.Key)) > 0, Candidates: []PipCandidate{},
		})
	}
	slices.SortFunc(out, func(a, b PipPin) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// listCandidates reads the pin's page once and keeps the final releases
// newer than the pin, newest first within the listing bounds, each with
// what blocks it on the target, and returns those releases in the
// candidates' order. A page that does not read leaves the pin with no
// candidate and a warning, so the pin never reads as having no newer
// release.
func (r *pipRun) listCandidates(p *PipPin) []pip.Release {
	releases, err := r.releasesOf(p.Name, p.Version)
	if err != nil {
		msg := fmt.Sprintf("%s: newer releases not listed: %v", p.Name, err)
		r.log(msg)
		r.result.Warnings = append(r.result.Warnings, causeText(r.root, msg))
		return nil
	}
	var newer []pip.Release
	for _, rel := range releases {
		if pip.CompareVersions(rel.Version, p.Version) <= 0 || pip.PreRelease(rel.Version) || !pip.IsExactVersion(rel.Version) {
			continue
		}
		newer = append(newer, rel)
	}
	slices.SortStableFunc(newer, func(a, b pip.Release) int { return pip.CompareVersions(b.Version, a.Version) })
	if keep := min(len(newer), maxListedPerPin, max(0, maxListedPerAnalysis-r.listed)); keep < len(newer) {
		p.LeftOut = len(newer) - keep
		newer = newer[:keep]
	}
	r.listed += len(newer)
	platform := platformOfPip(r.a.Project.PipTarget)
	cut := r.releaseCut()
	for _, rel := range newer {
		c := PipCandidate{Version: rel.Version}
		w, kind := pip.ChooseWheel(rel.Files, platform)
		switch {
		case kind != "":
			c.Blocks = append(c.Blocks, blockNoWheel)
		default:
			if w.Yanked {
				c.Blocks = append(c.Blocks, blockYanked)
			}
			if w.UploadTime.IsZero() || w.UploadTime.After(cut) {
				c.Blocks = append(c.Blocks, blockTooRecent)
			}
			if !w.UploadTime.IsZero() {
				c.Uploaded = w.UploadTime.UTC().Format(time.DateOnly)
			}
		}
		if kind != "" && len(rel.Files) > 0 && !slices.ContainsFunc(rel.Files, func(f pip.IndexFile) bool { return !f.Yanked }) {
			c.Blocks = append([]string{blockYanked}, c.Blocks...)
		}
		p.Candidates = append(p.Candidates, c)
	}
	return newer
}

// storeHashes gives each open candidate of a pin written with --hash its
// release's hashes once the proposal stands: every version the proposal
// landed on first, then the other analysed ones, then the rest, each pass
// by pin name and newest first, so past maxStoredHashes the candidates
// left without are the least likely chosen, and a take-back never loses
// the hashes its pin needs. A blocked candidate is never chosen, so it
// keeps none.
func (r *pipRun) storeHashes(pins []PipPin, releases [][]pip.Release) {
	pass := func(p PipPin, c PipCandidate) int {
		switch {
		case c.Version == p.Proposed || slices.Contains(r.landed[p.Name], c.Version):
			return 0
		case c.Analysed:
			return 1
		}
		return 2
	}
	cut := r.releaseCut()
	for n := range 3 {
		for i, rels := range releases {
			p := &pins[i]
			for j, rel := range rels {
				if c := &p.Candidates[j]; p.Hashed && len(c.Blocks) == 0 && pass(*p, *c) == n {
					c.Hashes, c.Missing = r.storedHashes(rel, cut)
				}
			}
		}
	}
}

// storedHashes returns a release's hashes while the analysis stores fewer
// than maxStoredHashes; past it, none, with every file counted missing, so
// the rewrite drops the pin's options and says so.
func (r *pipRun) storedHashes(rel pip.Release, cut time.Time) ([]string, int) {
	hashes, missing := releaseHashes(rel, cut)
	if r.hashesKept+len(hashes) > maxStoredHashes {
		return nil, len(rel.Files) + rel.LeftOut
	}
	r.hashesKept += len(hashes)
	return hashes, missing
}

// releasesOf reads a project's releases from the page choose-wheels kept,
// so the index serves each page once a run, or from the index when none
// was kept.
func (r *pipRun) releasesOf(name, version string) ([]pip.Release, error) {
	if page, ok := r.indexFiles[name+"@"+version]; ok && page.page != nil {
		return page.page.Releases(), nil
	}
	return r.a.Index.Releases(r.ctx, name)
}

// releaseHashes returns the sha256 of each file of a release that passes
// the gates a chosen wheel passes, sorted, and how many files it leaves
// out: one with no sha256, a yanked one, or one with no upload time or
// uploaded after cut, which a later upload to an old release would be.
// Past 300 files it keeps none, as the rewrite then drops the options.
func releaseHashes(rel pip.Release, cut time.Time) ([]string, int) {
	if total := len(rel.Files) + rel.LeftOut; total > maxPinHashes {
		return nil, total
	}
	hashes := make([]string, 0, len(rel.Files))
	missing := rel.LeftOut
	for _, f := range rel.Files {
		if f.Yanked || f.UploadTime.IsZero() || f.UploadTime.After(cut) {
			missing++
			continue
		}
		hashes = append(hashes, f.Sha256)
	}
	slices.Sort(hashes)
	return slices.Compact(hashes), missing
}

// maxPinHashes is the most files of a release whose hashes a pin keeps.
const maxPinHashes = 300

// maxStoredHashes bounds the sha256 values one analysis stores, about 13 MB
// of pip-result.json, which the store reads back under 64 MiB: the index
// is untrusted, and a hashed pin's every newer release keeps its own.
const maxStoredHashes = 200_000

// resolveCandidates picks the candidates to analyse, key versions first
// across every pin, then each pin's line newest first, within the bounds,
// and resolves each alone with the pinned version of each pin that has one.
func (r *pipRun) resolveCandidates(pins []PipPin) ([]pipTry, error) {
	perPin := make([]int, len(pins))
	total := 0
	var tries []pipTry
	take := func(i, j int, key bool) {
		if perPin[i] >= maxCandidatesPerPin || total >= maxCandidatesPerAnalysis {
			return
		}
		perPin[i]++
		total++
		pins[i].Candidates[j].Key = key
		tries = append(tries, pipTry{pin: i, cand: j, version: pins[i].Candidates[j].Version, key: key})
	}
	keys := make([][]string, len(pins))
	for i := range pins {
		p := &pins[i]
		var open []string
		for _, c := range slices.Backward(p.Candidates) {
			if len(c.Blocks) == 0 {
				open = append(open, c.Version)
			}
		}
		// The pinned version's resolve counts against the bound too: with
		// none, the pin has no counts to compare its candidates with.
		if len(open) == 0 || total >= maxCandidatesPerAnalysis {
			continue
		}
		total++
		tries = append(tries, pipTry{pin: i, cand: -1, version: p.Version, key: true})
		keys[i] = pipOrder.KeyVersions(p.Version, open, r.fixedVersionsOf(p.Name, p.Version))
	}
	for i := range pins {
		for _, v := range keys[i] {
			take(i, slices.IndexFunc(pins[i].Candidates, func(c PipCandidate) bool { return c.Version == v }), true)
		}
	}
	for i := range pins {
		for j, c := range pins[i].Candidates {
			if keys[i] != nil && len(c.Blocks) == 0 && !slices.Contains(keys[i], c.Version) && pip.SameLine(pins[i].Version, c.Version) {
				take(i, j, false)
			}
		}
	}

	dir, err := r.a.Store.NewResolveDir()
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	var mu sync.Mutex
	done := 0
	sem := make(chan struct{}, max(1, r.a.Settings.ResolveParallelism))
	var wg sync.WaitGroup
	for n := range tries {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			t := &tries[n]
			t.set, t.err = r.resolveAlone(filepath.Join(dir, strconv.Itoa(n)), pins[t.pin].Name, t.version)
			mu.Lock()
			done++
			r.progress("resolve-candidates", done, len(tries))
			mu.Unlock()
		}()
	}
	wg.Wait()
	if err := r.ctx.Err(); err != nil {
		return nil, err
	}
	for _, t := range tries {
		if t.err == nil {
			continue
		}
		if t.cand < 0 {
			msg := fmt.Sprintf("%s==%s does not resolve on its own, so no newer version is proposed: %v", pins[t.pin].Name, t.version, t.err)
			r.log(msg)
			r.result.Warnings = append(r.result.Warnings, causeText(r.root, msg))
			continue
		}
		r.log(fmt.Sprintf("%s==%s does not resolve on its own: %v", pins[t.pin].Name, t.version, t.err))
		c := &pins[t.pin].Candidates[t.cand]
		c.Blocks = append(c.Blocks, blockUnresolvable)
	}
	return tries, nil
}

// resolveAlone resolves one pin at one version with no other pin, every
// other package held to the release age and the pin itself exempt.
func (r *pipRun) resolveAlone(dir, name, version string) ([]runner.Resolved, error) {
	if err := os.MkdirAll(dir, 0o770); err != nil {
		return nil, err
	}
	pin := pip.Pin{Name: name, Key: name, Version: version}
	for _, p := range r.pins {
		if p.Key == name {
			pin.Extras = p.Extras
			break
		}
	}
	in := pip.Set{Requirements: []pip.Pin{pin}}
	res, err := r.a.Uv.Compile(r.ctx, runner.CompileInput{
		Bin:          r.uvBin,
		Dir:          dir,
		Requirements: in.RequirementsIn(),
		Target:       r.a.Project.PipTarget,
		Index:        r.a.Index.Index,
		ExcludeNewer: r.releaseCut(),
		Exempt:       []string{name},
		ExemptUntil:  r.start,
	})
	return res.Set, err
}

// candidateScanChunk bounds the packages one candidate report covers. At
// about 4 KiB a finding, 250 packages pass trivyReportLimit only past 64
// findings each on average, and such a report is split again.
const candidateScanChunk = 250

// scanCandidates scans what the resolved candidates hold in two passes, the
// key versions and the pinned ones first, each in reports of at most
// candidateScanChunk packages.
func (r *pipRun) scanCandidates(tries []pipTry) (rank.Index, error) {
	var findings []rank.Finding
	for pass, key := range []bool{true, false} {
		var pkgs [][]sbom.Component
		seen := map[string]bool{}
		for _, t := range tries {
			if t.err != nil || t.key != key {
				continue
			}
			for _, p := range t.set {
				if k := pip.Normalize(p.Name) + "@" + p.Version; !seen[k] {
					seen[k] = true
					pkgs = append(pkgs, sbom.PyPIComponents(p.Name, p.Version))
				}
			}
		}
		reports := 0
		name := map[bool]string{true: "candidates.trivy.key", false: "candidates.trivy.rest"}[key]
		for chunk := range slices.Chunk(pkgs, candidateScanChunk) {
			f, err := r.scanSplit(chunk, name, &reports)
			if err != nil {
				return nil, fmt.Errorf("scan the newer versions: %w", err)
			}
			findings = append(findings, f...)
		}
		r.progress("scan-candidates", pass+1, 2)
	}
	for i := range findings {
		findings[i].Package = pip.Normalize(findings[i].Package)
	}
	return rank.NewIndex(findings), nil
}

// scanSplit scans pkgs into one report, named after name and the count of
// reports so far, or, when that report passes the read limit, each half
// into its own.
func (r *pipRun) scanSplit(pkgs [][]sbom.Component, name string, reports *int) ([]rank.Finding, error) {
	*reports++
	if *reports > 1 {
		name += "." + strconv.Itoa(*reports)
	}
	path := filepath.Join(r.a.Dir, name+".json")
	limit := cmp.Or(r.a.reportLimit, trivyReportLimit)
	findings, err := scanComponentsWithin(r.ctx, r.a.Trivy, slices.Concat(pkgs...), path, limit)
	if err == nil || len(pkgs) < 2 {
		return findings, err
	}
	if info, serr := os.Lstat(path); serr != nil || info.Size() <= limit {
		return nil, err
	}
	if err := os.Remove(path); err != nil {
		return nil, err
	}
	half := len(pkgs) / 2
	first, err := r.scanSplit(pkgs[:half], name, reports)
	if err != nil {
		return nil, err
	}
	rest, err := r.scanSplit(pkgs[half:], name, reports)
	return append(first, rest...), err
}

// rank gives each analysed candidate its counts and the CVEs it fixes, and
// proposes a version per pin.
func (r *pipRun) rank(pins []PipPin, tries []pipTry, index rank.Index) {
	vectorOf := func(set []runner.Resolved) rank.Vector {
		keys := make([]string, len(set))
		for i, p := range set {
			keys[i] = pip.Normalize(p.Name) + "@" + p.Version
		}
		return rank.VectorOf(index.Set(keys))
	}
	currents := make([]*rank.Vector, len(pins))
	for _, t := range tries {
		if t.err != nil {
			continue
		}
		v := vectorOf(t.set)
		if t.cand < 0 {
			currents[t.pin] = &v
			continue
		}
		c := &pins[t.pin].Candidates[t.cand]
		c.Analysed, c.Vector = true, &v
		// The scan keys the package by the version uv resolved, which can
		// be spelled otherwise than the index's file name (2019.2.3 for
		// 2019.02.03). With no such entry, no fix is claimed.
		name := pins[t.pin].Name
		i := slices.IndexFunc(t.set, func(p runner.Resolved) bool { return pip.Normalize(p.Name) == name })
		if i < 0 {
			continue
		}
		own := index.Set([]string{name + "@" + t.set[i].Version})
		for _, f := range r.findingsOfPin(name, pins[t.pin].Version) {
			if _, left := own[f.ID]; !left {
				c.Fixes = append(c.Fixes, f.ID)
			}
		}
	}
	for i := range pins {
		p := &pins[i]
		var open []rank.Candidate
		for _, c := range p.Candidates {
			if c.Analysed && len(c.Blocks) == 0 {
				open = append(open, rank.Candidate{Version: c.Version, Vector: *c.Vector})
			}
		}
		// A pinned version that does not resolve alone has no counts to
		// compare with, and a zero vector would read as no CVE: nothing is
		// proposed. The jump compares candidates only, so it is still named.
		var current rank.Vector
		if currents[i] != nil {
			current = *currents[i]
		}
		best, hasBest, jump, hasJump := pipOrder.Propose(p.Version, current, open, r.a.Review.ProposeOtherMajors)
		if hasBest && currents[i] != nil {
			p.Proposed = best.Version
		}
		if hasJump {
			p.Jump = jump.Version
		}
	}
}

// findingsOfPin returns the scan's findings for a package at a version.
func (r *pipRun) findingsOfPin(name, version string) []PipFinding {
	for _, p := range r.result.Packages {
		if pip.Normalize(p.Name) == name && pip.SameVersion(p.Version, version) {
			return p.CVEs
		}
	}
	return nil
}

// fixedVersionsOf returns every fixing version the scan names for the pin.
func (r *pipRun) fixedVersionsOf(name, version string) []string {
	var fixed []string
	for _, f := range r.findingsOfPin(name, version) {
		fixed = append(fixed, f.FixedVersions...)
	}
	return slices.SortedFunc(slices.Values(slices.Compact(fixed)), func(a, b string) int {
		return cmp.Or(pip.CompareVersions(a, b), strings.Compare(a, b))
	})
}
