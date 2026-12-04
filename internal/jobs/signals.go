package jobs

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Masterminds/semver/v3"
	"go.yaml.in/yaml/v3"

	"github.com/MorganKryze/sealift/internal/osv"
	"github.com/MorganKryze/sealift/internal/policy"
	"github.com/MorganKryze/sealift/internal/popular"
	"github.com/MorganKryze/sealift/internal/store"
	"github.com/MorganKryze/sealift/npm"
	"github.com/MorganKryze/sealift/rank"
)

// SignalKind names one supply-chain signal.
type SignalKind string

// The five signals, in the order a package's worst signal is ranked.
const (
	NewPublisher   SignalKind = "new-publisher"
	ProvenanceGone SignalKind = "provenance-gone"
	LookAlike      SignalKind = "look-alike"
	NewPackage     SignalKind = "new-package"
	InstallScript  SignalKind = "install-script"
)

var kindOrder = []SignalKind{NewPublisher, ProvenanceGone, LookAlike, NewPackage, InstallScript}

// sameFoldRule is the look-alike rule a folded name match records.
const sameFoldRule = "same once - . and _ are ignored"

// Source is where a signal's facts were read.
type Source struct {
	Kind     string `json:"kind"` // registry, popular or project
	Host     string `json:"host,omitempty"`
	List     string `json:"list,omitempty"` // the popular list's version
	Project  string `json:"project,omitempty"`
	Crossing string `json:"crossing,omitempty"` // the crossing's UTC day
}

// Run is a stretch of consecutive earlier versions with one publisher.
type Run struct {
	From       string `json:"from"`
	To         string `json:"to"`
	Count      int    `json:"count"`
	FirstDate  string `json:"firstDate"` // UTC day
	LastDate   string `json:"lastDate"`  // UTC day
	Publisher  string `json:"publisher"`
	Repository string `json:"repository,omitempty"`
	Workflow   string `json:"workflow,omitempty"`
}

// Attested is what an earlier version's attestation said.
type Attested struct {
	Version    string `json:"version"`
	Published  string `json:"published,omitempty"` // RFC 3339, UTC
	Repository string `json:"repository,omitempty"`
	Workflow   string `json:"workflow,omitempty"`
	Ref        string `json:"ref,omitempty"`
	BuiltBy    string `json:"builtBy,omitempty"`
	Statement  string `json:"statement,omitempty"` // sha256 hex of the statement
	LogIndex   int64  `json:"logIndex,omitempty"`
}

// Facts are a signal's raw facts: each kind sets its own fields.
type Facts struct {
	Publisher    string    `json:"publisher,omitempty"`
	Published    string    `json:"published,omitempty"` // RFC 3339, UTC
	Earlier      []Run     `json:"earlier,omitempty"`   // the newest runs, at most maxRuns
	EarlierCount int       `json:"earlierCount,omitempty"`
	Attested     *bool     `json:"attested,omitempty"`
	Repository   string    `json:"repository,omitempty"`
	Before       *Attested `json:"before,omitempty"`
	Like         string    `json:"like,omitempty"`
	Rule         string    `json:"rule,omitempty"`
	Edits        int       `json:"edits,omitempty"`
	Rank         int       `json:"rank,omitempty"`      // npm's list: the name's rank
	Downloads    int64     `json:"downloads,omitempty"` // PyPI's list: the name's count over Period
	Period       string    `json:"period,omitempty"`
	Created      string    `json:"created,omitempty"` // RFC 3339, UTC
	Versions     int       `json:"versions,omitempty"`
	Script       string    `json:"script,omitempty"`
	Command      string    `json:"command,omitempty"`
	Previous     string    `json:"previous,omitempty"`
	NotRead      []string  `json:"notRead,omitempty"`  // facts not read, by name
	Roles        []PipRole `json:"roles,omitempty"`    // pip: the accounts the last sealed crossing did not record
	Recorded     []PipRole `json:"recorded,omitempty"` // pip: the accounts that crossing recorded
}

// PackageSignal is one signal on an entering package.
type PackageSignal struct {
	Kind   SignalKind `json:"kind"`
	Seen   string     `json:"seen"` // UTC day
	Source Source     `json:"source"`
	Facts  Facts      `json:"facts"`
}

// Signalled is an entering package with its signals.
type Signalled struct {
	Name      string          `json:"name"`
	Version   string          `json:"version"`
	Direct    bool            `json:"direct,omitempty"`
	Path      []string        `json:"path,omitempty"`      // from a direct dependency to the parent, at most maxPath names
	Published string          `json:"published,omitempty"` // RFC 3339, UTC
	Dates     []string        `json:"dates,omitempty"`     // earlier versions' UTC days, the newest maxDates
	Signals   []PackageSignal `json:"signals"`
	NotRead   []string        `json:"notRead,omitempty"` // facts not read for this package
}

// Malicious is one OSV malicious-packages entry naming a version a tree
// holds. Held marks a version the project already held: npm's own tree,
// or pip's last sealed crossing.
type Malicious struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	ID        string `json:"id"`
	Published string `json:"published,omitempty"` // RFC 3339, UTC
	Modified  string `json:"modified"`            // RFC 3339, UTC
	Summary   string `json:"summary,omitempty"`
	Held      bool   `json:"held,omitempty"`
}

// SignalsChecked says when and against what the signals were read.
type SignalsChecked struct {
	Day      string   `json:"day"` // UTC day
	Registry string   `json:"registry"`
	OSV      string   `json:"osv"`
	Lists    []string `json:"lists"`
	Count    int      `json:"count,omitempty"` // signalled packages found beyond those kept
}

// Bounds on what a registry can make an analysis hold.
const (
	maxSignalled = 10_000
	maxRuns      = 20
	maxDates     = 500
	maxPath      = 8
	maxAccount   = 100
	maxCommand   = 200
	// maxListedIDs bounds the entries kept for one package: OSV can name
	// one version in any number, and the first already blocks it.
	maxListedIDs = 3
	// maxSignalBytes bounds the kept packages as the store writes them:
	// 10,000 at every other bound would pass the 64 MiB it reads back.
	maxSignalBytes = 16 << 20
)

// errNoOSV stops an analysis on a server given no OSV client.
var errNoOSV = errors.New("this server has no OSV address, so known malware cannot be checked")

// signalReadTimeout bounds the whole read step.
var signalReadTimeout = 2 * time.Minute

var installScripts = []string{"preinstall", "install", "postinstall"}

// entering returns the name@version keys the trees hold and project does
// not, sorted.
func entering(project []npm.LockPackage, trees ...[]npm.LockPackage) []string {
	held := make(map[string]bool, len(project))
	for _, p := range project {
		held[p.Key()] = true
	}
	var keys []string
	for _, tree := range trees {
		for _, p := range tree {
			if !held[p.Key()] {
				keys = append(keys, p.Key())
			}
		}
	}
	slices.Sort(keys)
	return slices.Compact(keys)
}

// orderSignalled sorts by signal count, most first, then by the earliest
// kind each carries, then newest first, then by name and version.
func orderSignalled(s []Signalled) {
	worst := func(x Signalled) int {
		w := len(kindOrder)
		for _, sig := range x.Signals {
			w = min(w, slices.Index(kindOrder, sig.Kind))
		}
		return w
	}
	slices.SortFunc(s, func(a, b Signalled) int {
		return cmp.Or(
			cmp.Compare(len(b.Signals), len(a.Signals)),
			cmp.Compare(worst(a), worst(b)),
			strings.Compare(b.Published, a.Published),
			strings.Compare(a.Name, b.Name),
			strings.Compare(a.Version, b.Version),
		)
	})
}

// keepSignalled keeps the first maxSignalled, within maxSignalBytes as
// they sit indented in the stored result, and counts the rest.
func keepSignalled(s []Signalled) ([]Signalled, int) {
	size := 0
	for i := range s {
		if i == maxSignalled {
			return s[:i], len(s) - i
		}
		// Strings, numbers and slices of them always encode.
		b, _ := json.MarshalIndent(s[i], "    ", "  ")
		if size += len(b); size > maxSignalBytes {
			return s[:i], len(s) - i
		}
	}
	return s, 0
}

// stepReadSignals reads, for each package a candidate's tree holds and the
// project's does not, the registry's facts, and for every package a tree
// holds, the project's included, OSV's malicious entries. A
// document or OSV that does not answer stops the step with the cause: a
// fact not read must never read as no signal. With no OSV client the step
// fails: a server that cannot ask OSV must not read as one OSV cleared.
func (r *run) stepReadSignals(project []npm.LockPackage, outcomes []candidateOutcome) error {
	return r.runStep("read-signals", func() error { return r.readSignalsBounded(project, outcomes) })
}

// readSignalsBounded reads the signals of outcomes within
// signalReadTimeout; it refuses to read with no OSV client.
func (r *run) readSignalsBounded(project []npm.LockPackage, outcomes []candidateOutcome) error {
	if r.a.OSV == nil {
		return errNoOSV
	}
	ctx, cancel := context.WithTimeoutCause(r.ctx, signalReadTimeout,
		fmt.Errorf("the signals read stopped after %s", signalReadTimeout))
	defer cancel()
	// Every read returns context.Cause once ctx ends, so a stop past
	// the bound names it.
	return r.readSignals(ctx, project, outcomes)
}

func (r *run) readSignals(ctx context.Context, project []npm.LockPackage, outcomes []candidateOutcome) error {
	now := time.Now
	if r.a.now != nil {
		now = r.a.now
	}
	day := now().UTC().Format(time.DateOnly)
	list := popular.Of(store.NPM)
	registryHost := hostOf(r.a.Registry.Registry)
	osvURL := cmp.Or(r.a.OSV.URL, osv.DefaultURL)
	checked := &SignalsChecked{Day: day, Registry: registryHost, OSV: hostOf(osvURL), Lists: []string{list.Version()}}

	var trees [][]npm.LockPackage
	lockOf := map[string]int{} // the first outcome whose tree holds the key
	for i, o := range outcomes {
		if o.err != nil {
			continue
		}
		trees = append(trees, o.pkgs)
		for _, p := range o.pkgs {
			if _, ok := lockOf[p.Key()]; !ok {
				lockOf[p.Key()] = i
			}
		}
	}
	keys := entering(project, trees...)
	held := map[string][]string{}
	heldKeys := make(map[string]bool, len(project))
	for _, p := range project {
		held[p.Name] = append(held[p.Name], p.Version)
		heldKeys[p.Key()] = true
	}
	parallel := max(r.a.Settings.ResolveParallelism, 1)

	pkgs := make([]osv.Package, len(keys))
	var names []string
	for i, k := range keys {
		pkgs[i] = npmPackage(k)
		names = append(names, pkgs[i].Name)
	}
	slices.Sort(names)
	names = slices.Compact(names)
	// A version the project held and OSV lists since must block too: the
	// project's tree ships with every selection that keeps it.
	var asked []osv.Package
	for _, k := range entering(nil, append([][]npm.LockPackage{project}, trees...)...) {
		asked = append(asked, npmPackage(k))
	}

	packuments := make([]npm.Packument, len(names))
	if err := limited(ctx, len(names), parallel, func(ctx context.Context, i int) error {
		p, err := r.a.Registry.Packument(ctx, names[i])
		if err != nil {
			return fmt.Errorf("read the registry's document of %s: %w", names[i], err)
		}
		packuments[i] = p
		return nil
	}); err != nil {
		return err
	}
	byName := make(map[string]npm.Packument, len(names))
	for i, n := range names {
		byName[n] = packuments[i]
	}

	listed, err := r.a.OSV.Malicious(ctx, asked, parallel)
	if err != nil {
		return err
	}
	r.malicious = map[string][]Malicious{}
	for _, p := range asked {
		if ms := maliciousOf(p, listed[p], heldKeys[p.Name+"@"+p.Version]); len(ms) > 0 {
			r.result.Malicious = append(r.result.Malicious, ms...)
			r.malicious[p.Name+"@"+p.Version] = ms
		}
	}

	slices.SortFunc(r.result.Malicious, func(a, b Malicious) int {
		return cmp.Or(strings.Compare(a.Name, b.Name), strings.Compare(a.Version, b.Version), strings.Compare(a.ID, b.ID))
	})

	read := signalReader{
		reg: r.a.Registry, rule: r.a.Review.NewPackage, project: r.a.Project.Name,
		day: day, now: now().UTC(), list: list, held: held,
		registry: Source{Kind: "registry", Host: registryHost},
	}
	found := make([]*Signalled, len(pkgs))
	if err := limited(ctx, len(pkgs), parallel, func(ctx context.Context, i int) error {
		s, err := read.one(ctx, pkgs[i].Name, pkgs[i].Version, byName[pkgs[i].Name])
		found[i] = s
		return err
	}); err != nil {
		return err
	}
	var all []Signalled
	paths := map[int]map[string][]string{}
	for _, s := range found {
		if s == nil {
			continue
		}
		i := lockOf[s.Name+"@"+s.Version]
		if _, ok := paths[i]; !ok {
			if paths[i], err = lockPaths(ctx, outcomes[i].lock); err != nil {
				return err
			}
		}
		path, ok := paths[i][s.Name+"@"+s.Version]
		s.Direct = ok && len(path) == 0
		if len(path) > 0 {
			s.Path = path
		}
		all = append(all, *s)
	}
	orderSignalled(all)
	r.result.Signals, checked.Count = keepSignalled(all)
	if r.a.Add == nil {
		r.pin = r.pinFacts(ctx, r.result.Signals, outcomes, byName, parallel)
		if cause := pinsHold(r.a.Pins, r.pin); cause != "" {
			return errors.New(cause)
		}
	}
	r.result.SignalsChecked = checked
	return nil
}

// npmPackage is OSV's name for the name@version key k.
func npmPackage(k string) osv.Package {
	name, version, _ := strings.Cut(k[1:], "@")
	return osv.Package{Ecosystem: "npm", Name: k[:1] + name, Version: version}
}

// maliciousOf records OSV's entries naming p, at most maxListedIDs; held
// marks a version the project already held.
func maliciousOf(p osv.Package, entries []osv.Entry, held bool) []Malicious {
	var out []Malicious
	for _, e := range entries[:min(len(entries), maxListedIDs)] {
		m := Malicious{Name: p.Name, Version: p.Version, ID: e.ID, Modified: e.Modified.UTC().Format(time.RFC3339), Summary: e.Summary, Held: held}
		if !e.Published.IsZero() {
			m.Published = e.Published.UTC().Format(time.RFC3339)
		}
		out = append(out, m)
	}
	return out
}

// maliciousHits is one blocking hit for each package of tree that OSV
// lists, naming the entry and the package.
func (r *run) maliciousHits(tree []npm.LockPackage) []rank.Hit {
	var hits []rank.Hit
	for _, p := range tree {
		for _, m := range r.malicious[p.Key()] {
			hits = append(hits, rank.Hit{Signal: rank.Malicious, Evidence: "OSV lists " + p.Key() + " as malicious (" + m.ID + ")"})
		}
	}
	return hits
}

// limited runs fn for 0 to n-1, at most parallel at once, and returns the
// first error.
func limited(ctx context.Context, n, parallel int, fn func(context.Context, int) error) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	sem := make(chan struct{}, parallel)
	var wg sync.WaitGroup
	for i := range n {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
		}
		if ctx.Err() != nil {
			break
		}
		wg.Go(func() {
			defer func() { <-sem }()
			if err := fn(ctx, i); err != nil {
				cancel(err)
			}
		})
	}
	wg.Wait()
	return context.Cause(ctx)
}

type signalReader struct {
	reg      *npm.Client
	rule     policy.NewPackage
	project  string // the project's name, for a look-alike of a name it holds
	day      string
	now      time.Time
	list     *popular.List
	held     map[string][]string // the project's versions by name
	registry Source
}

// one reads the signals of name@version from its packument, nil when it
// raises none and records nothing as not read.
func (s signalReader) one(ctx context.Context, name, version string, p npm.Packument) (*Signalled, error) {
	meta, ok := p.Versions[version]
	if !ok {
		return nil, fmt.Errorf("the registry's document of %s lists no version %s", name, version)
	}
	// The earlier versions and the version before follow from this date,
	// so a document that does not give it has not answered.
	published, dated := dateOf(p, version)
	if !dated {
		return nil, fmt.Errorf("the registry's document of %s gives no date for %s", name, version)
	}
	out := &Signalled{Name: name, Version: version, Published: instant(published)}
	var earlier []string // versions dated strictly before this one, oldest first
	undated := false
	for v := range p.Versions {
		if at, ok := dateOf(p, v); !ok {
			undated = true
		} else if at.Before(published) {
			earlier = append(earlier, v)
		}
	}
	if undated {
		// An undated version may come before this one, and the runs and the
		// dates leave it out.
		out.NotRead = append(out.NotRead, "dates of earlier versions")
	}
	slices.SortFunc(earlier, func(a, b string) int {
		at, _ := dateOf(p, a)
		bt, _ := dateOf(p, b)
		return cmp.Or(at.Compare(bt), strings.Compare(a, b))
	})
	for _, v := range earlier[max(len(earlier)-maxDates, 0):] {
		at, _ := dateOf(p, v)
		out.Dates = append(out.Dates, at.UTC().Format(time.DateOnly))
	}
	heldUndated := s.heldUndated(name, p)
	before := versionBefore(earlier, s.held[name], heldUndated)
	add := func(kind SignalKind, src Source, f Facts) {
		out.Signals = append(out.Signals, PackageSignal{Kind: kind, Seen: s.day, Source: src, Facts: f})
	}

	if pub := cut(meta.NPMUser.Name, maxAccount); pub != "" {
		runs := runsOf(earlier, p)
		var publishers []string // of the earlier versions, and of the held ones the registry does not date
		for _, r := range runs {
			publishers = append(publishers, r.Publisher)
		}
		// A held version the registry does not date is a run of its own
		// with no dates, last, so the record says who published before.
		for _, v := range heldUndated {
			by := cut(p.Versions[v].NPMUser.Name, maxAccount)
			publishers = append(publishers, by)
			runs = append(runs, Run{From: v, To: v, Count: 1, Publisher: by})
		}
		if len(publishers) > 0 && !slices.Contains(publishers, pub) {
			add(NewPublisher, s.registry, Facts{Publisher: pub, Published: out.Published,
				Earlier: runs[max(len(runs)-maxRuns, 0):], EarlierCount: len(runs)})
		}
	}

	if before != "" {
		if err := s.provenance(ctx, name, version, meta, before, p, add, out); err != nil {
			return nil, err
		}
	}

	isNew, created := s.isNew(p)
	{
		f := popular.Fold(store.NPM, name)
		var others []string
		for n := range s.held {
			if n != name && popular.Fold(store.NPM, n) == f {
				others = append(others, n)
			}
		}
		slices.Sort(others)
		switch {
		case len(others) > 0:
			add(LookAlike, Source{Kind: "project", Project: s.project}, Facts{Like: others[0], Rule: sameFoldRule})
		default:
			if like, ok := s.list.SameFold(name); ok {
				add(LookAlike, s.listSource(), s.standing(Facts{Like: like.Name, Rule: sameFoldRule}, like))
			} else if like, edits, ok := s.list.Near(name); ok && isNew {
				add(LookAlike, s.listSource(), s.standing(Facts{Like: like.Name, Edits: edits}, like))
			}
		}
	}
	if isNew {
		f := Facts{Versions: len(p.Versions)}
		if !created.IsZero() {
			f.Created = instant(created)
		}
		add(NewPackage, s.registry, f)
	}

	if before != "" {
		prev := p.Versions[before]
		for _, script := range installScripts {
			raw, has := meta.Scripts[script]
			if _, had := prev.Scripts[script]; !has || had {
				continue
			}
			var command string
			_ = json.Unmarshal(raw, &command)
			add(InstallScript, s.registry, Facts{Script: script, Command: cut(command, maxCommand), Previous: before})
		}
	}

	if len(out.Signals) == 0 && len(out.NotRead) == 0 {
		return nil, nil
	}
	if out.Signals == nil {
		out.Signals = []PackageSignal{}
	}
	return out, nil
}

// heldUndated is the versions of name the project held that the registry
// lists with no date.
func (s signalReader) heldUndated(name string, p npm.Packument) []string {
	var out []string
	for _, v := range s.held[name] {
		if _, listed := p.Versions[v]; !listed {
			continue
		}
		if _, ok := dateOf(p, v); !ok {
			out = append(out, v)
		}
	}
	return out
}

// versionBefore is the newest held version among the earlier ones, else
// the highest held version with no date, else the newest earlier version.
func versionBefore(earlier, held, heldUndated []string) string {
	for i := len(earlier) - 1; i >= 0; i-- {
		if slices.Contains(held, earlier[i]) {
			return earlier[i]
		}
	}
	var undated *semver.Version
	for _, v := range heldUndated {
		if sv, err := semver.NewVersion(v); err == nil && (undated == nil || sv.GreaterThan(undated)) {
			undated = sv
		}
	}
	if undated != nil {
		return undated.Original()
	}
	if len(earlier) == 0 {
		return ""
	}
	return earlier[len(earlier)-1]
}

// provenance raises Provenance gone when this version carries no
// attestation and the one before did, or both do and name different
// repositories. A statement that does not answer is recorded as not read.
func (s signalReader) provenance(ctx context.Context, name, version string, meta npm.VersionMeta, before string, p npm.Packument, add func(SignalKind, Source, Facts), out *Signalled) error {
	prev := p.Versions[before]
	if !prev.HasProvenance() {
		return nil
	}
	b := &Attested{Version: before}
	if at, ok := dateOf(p, before); ok {
		b.Published = instant(at)
	}
	prevAtt, prevErr := s.reg.Attestation(ctx, name, before)
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	if prevErr == nil {
		b.Repository, b.Workflow, b.Ref, b.BuiltBy = prevAtt.Repository, prevAtt.Workflow, prevAtt.Ref, prevAtt.BuiltBy
		b.Statement, b.LogIndex = prevAtt.Statement, prevAtt.LogIndex
	}
	if !meta.HasProvenance() {
		f := Facts{Attested: new(bool), Before: b}
		if prevErr != nil {
			f.NotRead = []string{notReadOf("attestation", before)}
		}
		add(ProvenanceGone, s.registry, f)
		return nil
	}
	att, err := s.reg.Attestation(ctx, name, version)
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	if prevErr != nil {
		out.NotRead = append(out.NotRead, notReadOf("attestation", before))
	}
	if err != nil {
		out.NotRead = append(out.NotRead, notReadOf("attestation", version))
	}
	if prevErr != nil || err != nil || att.Repository == prevAtt.Repository {
		return nil
	}
	attested := true
	add(ProvenanceGone, s.registry, Facts{Attested: &attested, Repository: att.Repository, Before: b})
	return nil
}

// isNew applies the policy's new-package rule, 0 turning a half off.
func (s signalReader) isNew(p npm.Packument) (bool, time.Time) {
	rule := s.rule
	created, ok := p.Created()
	young := rule.Days > 0 && ok && created.After(s.now.Add(-time.Duration(rule.Days)*24*time.Hour))
	few := rule.Versions > 0 && len(p.Versions) < rule.Versions
	if !ok {
		created = time.Time{}
	}
	return young || few, created
}

func (s signalReader) listSource() Source {
	return Source{Kind: "popular", List: s.list.Version()}
}

// standing adds a list name's rank, and its count and period where the
// list gives counts.
func (s signalReader) standing(f Facts, n popular.Name) Facts {
	f.Rank = n.Rank
	if n.Downloads > 0 {
		f.Downloads, f.Period = n.Downloads, s.list.Period
	}
	return f
}

// runsOf folds the earlier versions, oldest first, into runs of one
// publisher.
func runsOf(earlier []string, p npm.Packument) []Run {
	var runs []Run
	for _, v := range earlier {
		at, _ := dateOf(p, v)
		d := at.UTC().Format(time.DateOnly)
		pub := cut(p.Versions[v].NPMUser.Name, maxAccount)
		if n := len(runs); n > 0 && runs[n-1].Publisher == pub {
			runs[n-1].To, runs[n-1].LastDate = v, d
			runs[n-1].Count++
			continue
		}
		runs = append(runs, Run{From: v, To: v, Count: 1, FirstDate: d, LastDate: d, Publisher: pub})
	}
	return runs
}

// lockPaths reads lock, a pnpm 9.0 lockfile, and returns for each key it
// reaches from a direct dependency, within maxPath names, the shortest
// path of names to its parent, the first in name order on a tie: empty
// for a direct dependency. A lock it cannot read reaches nothing.
func lockPaths(ctx context.Context, lock []byte) (map[string][]string, error) {
	if ctx.Err() != nil {
		return nil, context.Cause(ctx)
	}
	var raw struct {
		Importers map[string]struct {
			Dependencies         map[string]struct{ Version string } `yaml:"dependencies"`
			OptionalDependencies map[string]struct{ Version string } `yaml:"optionalDependencies"`
		} `yaml:"importers"`
		Snapshots map[string]struct {
			Dependencies         map[string]string `yaml:"dependencies"`
			OptionalDependencies map[string]string `yaml:"optionalDependencies"`
		} `yaml:"snapshots"`
	}
	paths := map[string][]string{}
	if len(lock) == 0 || yaml.Unmarshal(lock, &raw) != nil {
		return paths, nil
	}
	bare := func(v string) string { v, _, _ = strings.Cut(v, "("); return v }
	children := map[string][]string{}
	for key, s := range raw.Snapshots {
		k := bare(key)
		for _, deps := range []map[string]string{s.Dependencies, s.OptionalDependencies} {
			for n, v := range deps {
				children[k] = append(children[k], n+"@"+bare(v))
			}
		}
	}
	type node struct {
		key  string
		path []string
	}
	var queue []node
	for _, imp := range raw.Importers {
		for _, deps := range []map[string]struct{ Version string }{imp.Dependencies, imp.OptionalDependencies} {
			for n, v := range deps {
				queue = append(queue, node{key: n + "@" + bare(v.Version), path: []string{}})
			}
		}
	}
	slices.SortFunc(queue, func(a, b node) int { return strings.Compare(a.key, b.key) })
	for steps := 0; len(queue) > 0; steps++ {
		if steps%1024 == 0 && ctx.Err() != nil {
			return nil, context.Cause(ctx)
		}
		n := queue[0]
		queue = queue[1:]
		if _, seen := paths[n.key]; seen {
			continue
		}
		paths[n.key] = n.path
		next := slices.Clone(children[n.key])
		slices.Sort(next)
		at := strings.LastIndex(n.key, "@")
		path := append(slices.Clone(n.path), n.key[:at])
		if len(path) > maxPath {
			continue
		}
		for _, c := range next {
			queue = append(queue, node{key: c, path: path})
		}
	}
	return paths, nil
}

// dateOf is when the registry dates version. A null date decodes to the
// zero time without error, so it reads as no date.
func dateOf(p npm.Packument, version string) (time.Time, bool) {
	at, ok := p.Published(version)
	return at, ok && !at.IsZero()
}

// instant writes t as an RFC 3339 instant in UTC, to the second.
func instant(t time.Time) string {
	return t.UTC().Truncate(time.Second).Format(time.RFC3339)
}

// cut keeps s's printable characters, at most n of them.
func cut(s string, n int) string {
	var b strings.Builder
	count := 0
	for _, r := range s {
		if r == utf8.RuneError || !unicode.IsPrint(r) {
			continue
		}
		if count == n {
			break
		}
		b.WriteRune(r)
		count++
	}
	return b.String()
}

// cutBytes keeps s's printable characters, at most n bytes of them, cut
// on a character boundary.
func cutBytes(s string, n int) string {
	var b strings.Builder
	for _, r := range s {
		if r == utf8.RuneError || !unicode.IsPrint(r) {
			continue
		}
		if b.Len()+utf8.RuneLen(r) > n {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

// maxNotReadBytes is the signed review's bound on a notRead entry.
const maxNotReadBytes = 256

// notReadOf names what was not read of version, within maxNotReadBytes:
// an npm version may take the whole bound.
func notReadOf(what, version string) string {
	return cutBytes(what+" of "+version, maxNotReadBytes)
}
