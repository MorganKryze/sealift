package jobs

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Masterminds/semver/v3"
	"go.yaml.in/yaml/v3"

	"github.com/MorganKryze/sealift/archive"
	"github.com/MorganKryze/sealift/internal/store"
	"github.com/MorganKryze/sealift/npm"
)

// PinReason names, by name, one hidden dependency an update holds at the
// version its pin chose.
const PinReason ReasonKind = "pin"

// maxPins bounds the pins one analysis holds.
const maxPins = 20

// maxAskers bounds the packages read for the ranges that ask for one
// hidden dependency.
const maxAskers = 100

// ErrPin reports a pin request the server will not queue.
var ErrPin = errors.New("jobs: cannot pin these dependencies")

// PinOffer is the version Pin offers for a hidden dependency, or the cause
// it offers none.
type PinOffer struct {
	Version string   `json:"version,omitempty"`
	Held    string   `json:"held,omitempty"`  // the version the project held; absent when it held none
	CVEs    []string `json:"cves,omitempty"`  // the held version's CVEs fixed above Version
	Cause   string   `json:"cause,omitempty"` // when no version fits
}

// PinChoice is one hidden dependency an analysis holds at To in every
// resolve, where the resolve took From.
type PinChoice struct {
	Name   string   `json:"name"`
	From   string   `json:"from"`
	To     string   `json:"to"`
	Path   []string `json:"path,omitempty"`
	Reason string   `json:"reason"`
}

// PinRequest is one pin a queue request names.
type PinRequest struct{ Name, Version, Reason string }

// pinInput is what an offer reads: the registry's documents of the
// signalled packages and of the packages that ask for them, and the rule
// a release's age meets.
type pinInput struct {
	packuments map[string]npm.Packument
	askers     map[string][]string // by name, the name@version keys whose dependencies name it, sorted
	held       map[string][]string // the project's versions by name
	rooted     map[string]bool     // names a resolved tree's root names
	now        time.Time
	minDays    int
}

// pinOffers is the offer for each hidden signalled package, by
// name@version; nil when none is hidden.
func pinOffers(r Result, in pinInput) map[string]PinOffer {
	out := map[string]PinOffer{}
	for _, s := range r.Signals {
		if !s.Direct && len(s.Path) > 0 {
			out[s.Name+"@"+s.Version] = offerOf(r, s, in)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func offerOf(r Result, s Signalled, in pinInput) PinOffer {
	var o PinOffer
	o.Held = newest(in.held[s.Name])
	// An override holds a name wherever it sits, the root included.
	if in.rooted[s.Name] {
		o.Cause = "a pin would also change " + s.Name + " where a resolved tree names it as a direct dependency"
		return o
	}
	p, ok := in.packuments[s.Name]
	if !ok {
		o.Cause = "the registry's document of " + s.Name + " was not read"
		return o
	}
	at, ok := dateOf(p, s.Version)
	if !ok {
		o.Cause = fmt.Sprintf("the registry gives no date for %s %s", s.Name, s.Version)
		return o
	}
	earlier := map[string]bool{}
	for v, meta := range p.Versions {
		if t, dated := dateOf(p, v); dated && t.Before(at) && meta.NPMUser.Name != "" {
			earlier[meta.NPMUser.Name] = true
		}
	}
	if len(earlier) == 0 {
		o.Cause = "the registry names no publisher of an earlier version of " + s.Name
		return o
	}
	ranges, cause := askingRanges(s.Name, in)
	if cause != "" {
		o.Cause = cause
		return o
	}
	cutoff := in.now.AddDate(0, 0, -in.minDays)
	var best *semver.Version
	for v, meta := range p.Versions {
		t, dated := dateOf(p, v)
		if v == s.Version || !earlier[meta.NPMUser.Name] || !dated || t.After(cutoff) || !npm.IsExactVersion(v) {
			continue
		}
		sv, err := semver.StrictNewVersion(v)
		if err != nil || slices.ContainsFunc(ranges, func(c *semver.Constraints) bool { return !c.Check(sv) }) {
			continue
		}
		if best == nil || sv.GreaterThan(best) {
			best = sv
		}
	}
	if best == nil {
		o.Cause = fmt.Sprintf("no version of %s by an earlier publisher is %d days old and accepted by every range that asks for it", s.Name, in.minDays)
		return o
	}
	o.Version = best.Original()
	o.CVEs = fixedAbove(r, s.Name, o.Held, best)
	return o
}

// askingRanges reads, from each asking package's own version, the range
// it asks name with, or words why one cannot be read.
func askingRanges(name string, in pinInput) ([]*semver.Constraints, string) {
	keys := in.askers[name]
	switch {
	case len(keys) == 0:
		return nil, "no package in the resolved trees asks for " + name
	case len(keys) > maxAskers:
		return nil, fmt.Sprintf("more than %d packages ask for %s", maxAskers, name)
	}
	var out []*semver.Constraints
	for _, k := range keys {
		at := strings.LastIndex(k, "@")
		an, av := k[:at], k[at+1:]
		p, ok := in.packuments[an]
		if !ok {
			return nil, "the registry's document of " + an + " was not read"
		}
		meta, ok := p.Versions[av]
		if !ok {
			return nil, fmt.Sprintf("the registry's document of %s lists no version %s", an, av)
		}
		rng, ok := meta.Dependencies[name]
		if !ok {
			rng, ok = meta.OptionalDependencies[name]
		}
		if !ok {
			rng, ok = meta.PeerDependencies[name]
		}
		if !ok {
			return nil, fmt.Sprintf("%s %s names no range for %s", an, av, name)
		}
		c, err := semver.NewConstraint(cmp.Or(strings.TrimSpace(rng), "*"))
		if err != nil {
			return nil, fmt.Sprintf("%s %s asks for %s with a range sealift cannot read", an, av, name)
		}
		out = append(out, c)
	}
	return out, ""
}

// pinsHold words why a pin no longer fits the trees in read, or "": the
// trees still ask for each pinned name, never at a root, and every range
// that asks for it accepts the pinned version.
func pinsHold(pins []PinChoice, in pinInput) string {
	for _, p := range pins {
		var cause string
		if in.rooted[p.Name] {
			cause = "a resolved tree names " + p.Name + " as a direct dependency"
		} else {
			var ranges []*semver.Constraints
			ranges, cause = askingRanges(p.Name, in)
			to, err := semver.StrictNewVersion(p.To)
			if err != nil {
				cause = "sealift cannot read the pinned version"
			}
			for i, c := range ranges {
				if cause == "" && !c.Check(to) {
					cause = fmt.Sprintf("%s asks for %s with a range %s does not meet", in.askers[p.Name][i], p.Name, p.To)
				}
			}
		}
		if cause != "" {
			return fmt.Sprintf("the pin of %s at %s no longer holds: %s; start an update", p.Name, p.To, cause)
		}
	}
	return ""
}

// fixedAbove is the ids of the CVEs held carries that no fix at or below
// pin closes, sorted.
func fixedAbove(r Result, name, held string, pin *semver.Version) []string {
	if held == "" {
		return nil
	}
	var ids []string
	for _, d := range r.Dependencies {
		for _, c := range d.CVEs {
			if c.Package != name+"@"+held || c.FixedIn == "" {
				continue
			}
			closed := false
			for f := range strings.SplitSeq(c.FixedIn, ",") {
				if v, err := semver.NewVersion(strings.TrimSpace(f)); err == nil && !v.GreaterThan(pin) {
					closed = true
				}
			}
			if !closed {
				ids = append(ids, c.ID)
			}
		}
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}

// newest is the highest of versions by SemVer, "" when none reads as one.
func newest(versions []string) string {
	var best *semver.Version
	for _, v := range versions {
		if sv, err := semver.StrictNewVersion(v); err == nil && (best == nil || sv.GreaterThan(best)) {
			best = sv
		}
	}
	if best == nil {
		return ""
	}
	return best.Original()
}

// pinFacts gathers what the offers of the hidden signalled packages read:
// the packages that ask for each in the project's and the candidates'
// trees, and their registry documents. A document that does not answer is
// left out, and the offer then names it as its cause.
func (r *run) pinFacts(ctx context.Context, signalled []Signalled, outcomes []candidateOutcome, byName map[string]npm.Packument, parallel int) pinInput {
	in := pinInput{packuments: maps.Clone(byName), askers: map[string][]string{}, held: map[string][]string{}, rooted: map[string]bool{}, minDays: r.a.Settings.MinReleaseAgeDays}
	in.now = time.Now()
	if r.a.now != nil {
		in.now = r.a.now()
	}
	hidden := map[string]bool{}
	for _, s := range signalled {
		if !s.Direct && len(s.Path) > 0 {
			hidden[s.Name] = true
		}
	}
	// A pin is read again in the new trees: they must still ask for it,
	// with ranges its version meets.
	for _, p := range r.a.Pins {
		hidden[p.Name] = true
	}
	if len(hidden) == 0 {
		return in
	}
	askers := map[string]map[string]bool{}
	locks := [][]byte{}
	if project, err := readAllRegular(filepath.Join(r.a.Dir, "project", "pnpm-lock.yaml")); err == nil {
		locks = append(locks, project)
		held, _ := lockHeld(project)
		in.held = held
	} else if !errors.Is(err, os.ErrNotExist) {
		r.log("pin offers: read the project's lockfile: " + err.Error())
	}
	for _, o := range outcomes {
		if o.err == nil {
			locks = append(locks, o.lock)
		}
	}
	for _, lock := range locks {
		addAskers(lock, hidden, askers, in.rooted)
	}
	var missing []string
	for name, keys := range askers {
		in.askers[name] = slices.Sorted(maps.Keys(keys))
		if len(keys) > maxAskers {
			continue
		}
		for k := range keys {
			an := k[:strings.LastIndex(k, "@")]
			if _, ok := in.packuments[an]; !ok {
				missing = append(missing, an)
			}
		}
	}
	slices.Sort(missing)
	missing = slices.Compact(missing)
	read := make([]*npm.Packument, len(missing))
	_ = limited(ctx, len(missing), parallel, func(ctx context.Context, i int) error {
		if p, err := r.a.Registry.Packument(ctx, missing[i]); err == nil {
			read[i] = &p
		}
		return nil
	})
	for i, p := range read {
		if p != nil {
			in.packuments[missing[i]] = *p
		}
	}
	return in
}

// addAskers adds, for each name of names, the snapshot keys of lock whose
// dependencies name it, and marks in rooted each one an importer names.
func addAskers(lock []byte, names map[string]bool, askers map[string]map[string]bool, rooted map[string]bool) {
	var raw struct {
		Importers map[string]struct {
			Dependencies         map[string]any `yaml:"dependencies"`
			DevDependencies      map[string]any `yaml:"devDependencies"`
			OptionalDependencies map[string]any `yaml:"optionalDependencies"`
		} `yaml:"importers"`
		Snapshots map[string]struct {
			Dependencies         map[string]string `yaml:"dependencies"`
			OptionalDependencies map[string]string `yaml:"optionalDependencies"`
		} `yaml:"snapshots"`
	}
	if len(lock) == 0 || yaml.Unmarshal(lock, &raw) != nil {
		return
	}
	for _, imp := range raw.Importers {
		for _, deps := range []map[string]any{imp.Dependencies, imp.DevDependencies, imp.OptionalDependencies} {
			for n := range deps {
				if names[n] {
					rooted[n] = true
				}
			}
		}
	}
	for key, s := range raw.Snapshots {
		k, _, _ := strings.Cut(key, "(")
		for _, deps := range []map[string]string{s.Dependencies, s.OptionalDependencies} {
			for n := range deps {
				if !names[n] {
					continue
				}
				if askers[n] == nil {
					askers[n] = map[string]bool{}
				}
				askers[n][k] = true
			}
		}
	}
}

// lockHeld is the versions lock holds, by name.
func lockHeld(lock []byte) (map[string][]string, error) {
	pkgs, err := npm.ParseLockfile(strings.NewReader(string(lock)))
	if err != nil {
		return nil, err
	}
	held := map[string][]string{}
	for _, p := range pkgs {
		held[p.Name] = append(held[p.Name], p.Version)
	}
	return held, nil
}

// pinOverrides is the version each pin holds, by its bare name; nil when
// there is no pin.
func pinOverrides(pins []PinChoice) map[string]string {
	if len(pins) == 0 {
		return nil
	}
	out := make(map[string]string, len(pins))
	for _, p := range pins {
		out[p.Name] = p.To
	}
	return out
}

// heldAtPins refuses a lockfile that holds a pinned name at a version
// other than its pin's: a pnpm that ignores the override would otherwise
// ship the version the review says was held back.
func heldAtPins(lock []byte, pins []PinChoice) error {
	if len(pins) == 0 {
		return nil
	}
	held, err := lockHeld(lock)
	if err != nil {
		return fmt.Errorf("read the lockfile for the pins: %w", err)
	}
	for _, p := range pins {
		versions := slices.Sorted(slices.Values(held[p.Name]))
		for _, v := range versions {
			if v != p.To {
				return fmt.Errorf("pnpm did not hold %s at %s: the lockfile holds %s %s", p.Name, p.To, p.Name, v)
			}
		}
	}
	return nil
}

// AnalyseWithPins queues an update of project that holds each pinned
// hidden dependency at the version the analysis analysisID offers, with
// the pins that analysis already held. Only names, versions and reasons
// cross from the request: the offers come from that analysis' record.
func (s *Service) AnalyseWithPins(projectID, analysisID string, pins []PinRequest) (store.AnalysisInfo, error) {
	if pins == nil {
		pins = []PinRequest{}
	}
	return s.queueAnalysis(projectID, analysisID, nil, pins)
}

// pinsFor is the pins an analysis retrying retry holds: the retried
// analysis' own, with req's added when req is not nil.
func (s *Service) pinsFor(project store.Project, retry string, req []PinRequest) ([]PinChoice, error) {
	if retry == "" {
		if req != nil {
			return nil, fmt.Errorf("%w: a request that pins dependencies names the analysis it retries", ErrPin)
		}
		return nil, nil
	}
	info, err := s.store.AnalysisInfo(project.ID, retry)
	if err != nil {
		return nil, err
	}
	list, err := pinsOf(info)
	if err == nil && req != nil {
		list, err = choosePins(project.Ecosystem, info, list, req)
	}
	if err != nil || len(list) == 0 {
		return nil, err
	}
	named, err := namedBy(project)
	if err != nil {
		return nil, err
	}
	// A bare-name override would hold the project's own dependency too.
	for _, p := range list {
		if named[p.Name] {
			return nil, fmt.Errorf("%w: the project names %s itself, and a pin holds a hidden dependency only", ErrPin, p.Name)
		}
	}
	// The offers and each pin's From come from the trees of the files the
	// retried analysis read.
	if !filesRead(project, info.ID) {
		return nil, fmt.Errorf("%w: the project's files changed since analysis %s, whose pins hold for its files alone; start an update", ErrPin, info.ID)
	}
	return list, nil
}

// filesRead reports whether project's stored package.json is the one the
// analysis id read.
func filesRead(project store.Project, id string) bool {
	stored := filepath.Join(project.Dir, "package.json")
	if read, err := readAllRegular(filepath.Join(project.Dir, "analyses", id, "package.json")); err == nil {
		now, err := readAllRegular(stored)
		return err == nil && bytes.Equal(read, now)
	}
	// An analysis stopped before it read the files keeps no copy: it would
	// have read the file stored when it was queued.
	created, err := store.JobCreatedAt(id)
	fi, serr := os.Stat(stored)
	return err == nil && serr == nil && !fi.ModTime().After(created)
}

// namedBy is the names project's package.json lists, of every kind.
func namedBy(project store.Project) (map[string]bool, error) {
	raw, err := readAllRegular(filepath.Join(project.Dir, "package.json"))
	if err != nil {
		return nil, fmt.Errorf("jobs: read package.json: %w", err)
	}
	var doc struct {
		Dependencies         map[string]json.RawMessage `json:"dependencies"`
		DevDependencies      map[string]json.RawMessage `json:"devDependencies"`
		OptionalDependencies map[string]json.RawMessage `json:"optionalDependencies"`
		PeerDependencies     map[string]json.RawMessage `json:"peerDependencies"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("jobs: parse package.json: %w", err)
	}
	named := map[string]bool{}
	for _, deps := range []map[string]json.RawMessage{doc.Dependencies, doc.DevDependencies, doc.OptionalDependencies, doc.PeerDependencies} {
		for n := range deps {
			named[n] = true
		}
	}
	return named, nil
}

// pinsOf reads the pins an analysis held from its pins.json, nil when it
// held none.
func pinsOf(info store.AnalysisInfo) ([]PinChoice, error) {
	if len(info.Pins) == 0 {
		return nil, nil
	}
	var list []PinChoice
	if err := json.Unmarshal(info.Pins, &list); err != nil {
		return nil, fmt.Errorf("%w: read the pins of analysis %s: %w", ErrPin, info.ID, err)
	}
	if len(list) > maxPins {
		return nil, fmt.Errorf("%w: analysis %s holds more than %d pins", ErrPin, info.ID, maxPins)
	}
	for _, p := range list {
		if !npm.ValidName(p.Name) || !npm.IsExactVersion(p.From) || !npm.IsExactVersion(p.To) || reasonProblem(p.Reason) != "" {
			return nil, fmt.Errorf("%w: analysis %s holds a pin an analysis could not have recorded", ErrPin, info.ID)
		}
	}
	return list, nil
}

func choosePins(eco store.Ecosystem, retried store.AnalysisInfo, carried []PinChoice, req []PinRequest) ([]PinChoice, error) {
	switch {
	case eco != store.NPM:
		return nil, fmt.Errorf("%w: a pip project has no Pin", ErrPin)
	case retried.Add != nil:
		return nil, fmt.Errorf("%w: analysis %s is an add, whose hidden packages go back to Check", ErrPin, retried.ID)
	case len(req) == 0:
		return nil, fmt.Errorf("%w: the request names at least one pin", ErrPin)
	case len(req) > maxPins:
		return nil, fmt.Errorf("%w: at most %d pins, the request names %d", ErrPin, maxPins, len(req))
	}
	var r Result
	if len(retried.Result) == 0 || json.Unmarshal(retried.Result, &r) != nil {
		return nil, fmt.Errorf("%w: analysis %s recorded no offer to pin", ErrPin, retried.ID)
	}
	byName := map[string]PinChoice{}
	for _, p := range carried {
		byName[p.Name] = p
	}
	seen := map[string]bool{}
	for _, q := range req {
		// The request's own text stays out of every problem but a name
		// and a version the npm rules passed.
		if !npm.ValidName(q.Name) || !npm.IsExactVersion(q.Version) {
			return nil, fmt.Errorf("%w: the request holds a name or a version npm refuses", ErrPin)
		}
		if seen[q.Name] {
			return nil, fmt.Errorf("%w: the request pins %s twice", ErrPin, q.Name)
		}
		seen[q.Name] = true
		if problem := reasonProblem(q.Reason); problem != "" {
			return nil, fmt.Errorf("%w: the reason for %s %s", ErrPin, q.Name, problem)
		}
		if slices.ContainsFunc(r.Signals, func(s Signalled) bool { return s.Name == q.Name && s.Direct }) {
			return nil, fmt.Errorf("%w: %s is a direct dependency, which Keep holds", ErrPin, q.Name)
		}
		choice, ok := pinOffered(r, q)
		if !ok {
			return nil, fmt.Errorf("%w: analysis %s does not offer %s %s", ErrPin, retried.ID, q.Name, q.Version)
		}
		choice.Reason = strings.TrimSpace(q.Reason)
		byName[q.Name] = choice
	}
	list := slices.SortedFunc(maps.Values(byName), func(a, b PinChoice) int { return strings.Compare(a.Name, b.Name) })
	if len(list) > maxPins {
		return nil, fmt.Errorf("%w: at most %d pins, with those analysis %s held the request makes %d", ErrPin, maxPins, retried.ID, len(list))
	}
	return list, nil
}

// pinOffered is the pin r offers for q: a hidden signalled package of that
// name whose offer is q's version.
func pinOffered(r Result, q PinRequest) (PinChoice, bool) {
	for _, s := range r.Signals {
		if s.Name != q.Name || s.Direct || len(s.Path) == 0 {
			continue
		}
		if o, ok := r.PinOffers[s.Name+"@"+s.Version]; ok && o.Version == q.Version && o.Version != s.Version {
			return PinChoice{Name: s.Name, From: s.Version, To: q.Version, Path: slices.Clone(s.Path)}, true
		}
	}
	return PinChoice{}, false
}

// reasonProblem words what the reason rules refuse in text, or "".
func reasonProblem(text string) string {
	if utf8.RuneCountInString(text) > maxReasonTextRunes {
		return fmt.Sprintf("is longer than %d characters before trimming", maxReasonTextRunes)
	}
	if err := archive.CheckReason(strings.TrimSpace(text)); err != nil {
		return err.Error()
	}
	return ""
}

// pinNeeds asks one reason for each pin r holds, whatever the selection:
// every resolve held it.
func pinNeeds(r Result, covered coverage, c *ReviewCheck) {
	for _, p := range r.Pins {
		_, ok := covered[PinReason][p.Name]
		c.need(ReasonNeed{Kind: PinReason, Dependencies: []string{p.Name}, Version: p.To, From: p.From, Covered: ok},
			fmt.Sprintf("%s held at %s in place of %s needs a reason", p.Name, p.To, p.From))
	}
}

// signedPins is each pin with the reason that covers it, sorted by name.
func signedPins(pins []PinChoice, reasonFor func(ReasonKind, string) (int, string)) []archive.ReviewPin {
	var out []archive.ReviewPin
	for _, p := range pins {
		_, text := reasonFor(PinReason, p.Name)
		out = append(out, archive.ReviewPin{Name: p.Name, From: p.From, To: p.To, Path: slices.Clone(p.Path), Reason: text})
	}
	slices.SortFunc(out, func(a, b archive.ReviewPin) int { return strings.Compare(a.Name, b.Name) })
	return out
}
