package jobs

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/MorganKryze/sealift/internal/runner"
	"github.com/MorganKryze/sealift/pip"
	"github.com/MorganKryze/sealift/rank"
	"github.com/MorganKryze/sealift/sbom"
)

// PipProposal is the set the analysis proposes: every proposed version
// resolved at once with the other pins as the files write them.
type PipProposal struct {
	Packages  []PipPackage   `json:"packages"`            // as Packages holds the pinned set; empty when no proposal stands
	TakenBack []PipTakenBack `json:"takenBack,omitempty"` // by name
	Cause     string         `json:"cause,omitempty"`     // uv's, when no proposal could stand
}

// PipTakenBack is a proposal the proposed set could not resolve with.
type PipTakenBack struct {
	Name     string `json:"name"`
	From     string `json:"from"`               // the version the ranking proposed
	To       string `json:"to"`                 // the version that stands, the pinned one at worst
	Conflict string `json:"conflict,omitempty"` // the pin uv's cause names beside it
}

// PipNoWheelFix tells why a CVE with fixing versions has no fix the target
// can install: no release from the lowest of them on has a wheel for it.
type PipNoWheelFix struct {
	Version   string   `json:"version"`         // the lowest fixing release
	Publishes string   `json:"publishes"`       // "source-only", "other-platforms", "requires-python", "no-files"
	Files     []string `json:"files,omitempty"` // the lowest fixing release's file names, sorted
	// For requires-python, the wheel's Requires-Python and the lowest
	// Python that installs it, empty when the specifier names none.
	RequiresPython string `json:"requiresPython,omitempty"`
	LowestPython   string `json:"lowestPython,omitempty"`
}

const (
	// maxNoWheelFiles bounds the file names a CVE with no fix for the
	// target lists: a release can publish hundreds of wheels.
	maxNoWheelFiles = 20
	// maxCauseRunes bounds uv's cause a proposal that cannot stand keeps.
	maxCauseRunes = 2000
)

// stepProposal resolves every proposed version at once with the other
// pins. While the set does not resolve, it takes back one proposal, the
// one uv's cause names first, else the one uploaded last, to the next open
// candidate of the pin's line, down to the pinned version. After twice as
// many tries as there were proposals, nothing is proposed and uv's cause
// is kept. A set that resolves gets its wheels, its scan and its vias. A
// resolve that fails for another cause, such as an index that does not
// answer, fails the step: no proposal is taken back for it.
func (r *pipRun) stepProposal() error {
	proposal := map[string]string{}
	r.landed = map[string][]string{}
	for _, p := range r.result.Pins {
		if p.Proposed != "" {
			proposal[p.Name] = p.Proposed
			r.landed[p.Name] = []string{p.Proposed}
		}
	}
	if len(proposal) == 0 {
		return nil
	}
	return r.runStep("resolve-proposal", func() error {
		dir, err := r.a.Store.NewResolveDir()
		if err != nil {
			return err
		}
		defer os.RemoveAll(dir)
		tries := 2 * len(proposal)
		var taken []PipTakenBack
		for n := 0; len(proposal) > 0; n++ {
			r.progress("resolve-proposal", n+1, tries+1)
			set, err := r.resolveProposal(filepath.Join(dir, strconv.Itoa(n)), proposal)
			if err == nil {
				return r.keepProposal(dir, set, proposal, taken)
			}
			if cerr := r.ctx.Err(); cerr != nil {
				return cerr
			}
			if !errors.As(err, new(setConflict)) {
				return fmt.Errorf("resolve the proposed set: %w", err)
			}
			msg := err.Error()
			cause := cleanText(causeText(r.root, msg), maxCauseRunes)
			r.log("the proposed set does not resolve: " + cause)
			if n == tries {
				for i := range r.result.Pins {
					r.result.Pins[i].Proposed = ""
				}
				r.result.Proposed = &PipProposal{Packages: []PipPackage{}, Cause: cause}
				return nil
			}
			name := r.takeBackFirst(msg, proposal)
			pin := &r.result.Pins[slices.IndexFunc(r.result.Pins, func(p PipPin) bool { return p.Name == name })]
			to := stepBack(*pin, proposal[name])
			conflict := r.conflictOf(msg, name)
			r.log(fmt.Sprintf("took back %s==%s for %s", name, proposal[name], to))
			if i := slices.IndexFunc(taken, func(t PipTakenBack) bool { return t.Name == name }); i >= 0 {
				taken[i].To, taken[i].Conflict = to, cmp.Or(conflict, taken[i].Conflict)
			} else {
				taken = append(taken, PipTakenBack{Name: name, From: proposal[name], To: to, Conflict: conflict})
			}
			pin.Proposed = ""
			delete(proposal, name)
			if to != pin.Version {
				pin.Proposed, proposal[name] = to, to
				r.landed[name] = append(r.landed[name], to)
			}
		}
		// Every proposal went back to its pinned version: the pins as
		// written stand, and they resolved at resolve.
		r.result.Proposed = &PipProposal{Packages: []PipPackage{}, TakenBack: sortedTakenBack(taken)}
		return nil
	})
}

func sortedTakenBack(taken []PipTakenBack) []PipTakenBack {
	slices.SortFunc(taken, func(a, b PipTakenBack) int { return strings.Compare(a.Name, b.Name) })
	return taken
}

// takeBackFirst names the proposal uv's cause names first, else the one
// whose release was uploaded last, ties by name.
func (r *pipRun) takeBackFirst(msg string, proposal map[string]string) string {
	msg = strings.ToLower(msg)
	best, at := "", -1
	for _, name := range slices.Sorted(maps.Keys(proposal)) {
		if i := mentionAt(msg, name); i >= 0 && (at < 0 || i < at) {
			best, at = name, i
		}
	}
	if best != "" {
		return best
	}
	uploaded := func(name string) string {
		for _, p := range r.result.Pins {
			if p.Name == name {
				for _, c := range p.Candidates {
					if c.Version == proposal[name] {
						return c.Uploaded
					}
				}
			}
		}
		return ""
	}
	for _, name := range slices.Sorted(maps.Keys(proposal)) {
		if best == "" || uploaded(name) > uploaded(best) {
			best = name
		}
	}
	return best
}

// conflictOf names the first pin other than name that msg names, empty
// when it names none.
func (r *pipRun) conflictOf(msg, name string) string {
	msg = strings.ToLower(msg)
	best, at := "", -1
	for _, p := range slices.Concat(r.set.Requirements, r.set.Constraints) {
		if i := mentionAt(msg, p.Key); p.Key != name && i >= 0 && (at < 0 || i < at || i == at && p.Key < best) {
			best, at = p.Key, i
		}
	}
	return best
}

// stepBack returns the next open candidate of the pin's line below from,
// or the pinned version when there is none.
func stepBack(pin PipPin, from string) string {
	for _, c := range pin.Candidates {
		if len(c.Blocks) == 0 && pip.CompareVersions(c.Version, from) < 0 && pip.SameLine(pin.Version, c.Version) {
			return c.Version
		}
	}
	return pin.Version
}

// uvNoSolution opens uv's answer to a set it finds no solution for.
const uvNoSolution = "No solution found when resolving dependencies"

// setConflict is a proposed set that does not resolve: uv finds no
// solution, or a pin comes back at another version. Any other failure,
// such as an index that does not answer, is no proposal's doing.
type setConflict struct{ err error }

func (c setConflict) Error() string { return c.err.Error() }
func (c setConflict) Unwrap() error { return c.err }

// resolveProposal resolves the files' pins with each proposed version in
// place of its pin, as resolve does, and checks every pin came back at the
// version asked.
func (r *pipRun) resolveProposal(dir string, proposal map[string]string) ([]runner.Resolved, error) {
	if err := os.MkdirAll(dir, 0o770); err != nil {
		return nil, err
	}
	moved := func(p pip.Pin) pip.Pin {
		if v, ok := proposal[p.Key]; ok {
			p.Version, p.Hashes = v, nil
		}
		return p
	}
	var input pip.Set
	for _, p := range r.set.Constraints {
		input.Constraints = append(input.Constraints, moved(p))
	}
	for _, p := range r.set.Requirements {
		_, proposed := proposal[p.Key]
		if r.blocked(p.Key) && !proposed {
			input.Constraints = append(input.Constraints, p)
		} else {
			input.Requirements = append(input.Requirements, moved(p))
		}
	}
	slices.SortStableFunc(input.Constraints, func(a, b pip.Pin) int { return strings.Compare(a.Key, b.Key) })
	pins := make([]pip.Pin, len(r.pins))
	exempt := make([]string, len(r.pins))
	for i, p := range r.pins {
		pins[i], exempt[i] = moved(p), p.Key
	}
	slices.Sort(exempt)
	res, err := r.a.Uv.Compile(r.ctx, runner.CompileInput{
		Bin:          r.uvBin,
		Dir:          dir,
		Requirements: input.RequirementsIn(),
		Constraints:  input.ConstraintsTxt(),
		Target:       r.a.Project.PipTarget,
		Index:        r.a.Index.Index,
		ExcludeNewer: r.releaseCut(),
		Exempt:       slices.Compact(exempt),
		ExemptUntil:  r.start,
	})
	for _, line := range strings.Split(strings.TrimRight(res.Output, "\n"), "\n") {
		if line != "" {
			r.log("uv: " + line)
		}
	}
	if err != nil {
		if strings.Contains(res.Output, uvNoSolution) {
			return nil, setConflict{err}
		}
		return nil, err
	}
	// A blocked pin joins the set at its version, as at resolve. A package
	// choose-wheels blocked that no pin names stays out unless uv holds it:
	// the proposed set may no longer need it.
	set := slices.Clone(res.Set)
	for _, b := range r.blocking {
		_, proposed := proposal[b.Name]
		pinned := slices.ContainsFunc(r.pins, func(p pip.Pin) bool { return p.Key == b.Name })
		if pinned && !proposed && !slices.ContainsFunc(set, func(p runner.Resolved) bool { return p.Name == b.Name }) {
			set = append(set, runner.Resolved{Name: b.Name, Version: b.Version})
		}
	}
	slices.SortStableFunc(set, func(a, b runner.Resolved) int { return strings.Compare(a.Name, b.Name) })
	// A blocked package the proposal moves or drops is cured, which is no
	// conflict; a blocked pin it does not move went in as a constraint, so
	// pinsHeld still finds it at its version.
	if err := r.pinsHeld(set, pins); err != nil {
		return nil, setConflict{err}
	}
	return set, nil
}

// keepProposal chooses the proposed set's wheels, scans it, and records it
// with the vias of the packages no file pins.
func (r *pipRun) keepProposal(dir string, set []runner.Resolved, proposal map[string]string, taken []PipTakenBack) error {
	choices, err := r.chooseWheels("resolve-proposal", set)
	if err != nil {
		return err
	}
	components := make([]sbom.Component, 0, len(set))
	for _, p := range set {
		components = append(components, sbom.PyPIComponents(p.Name, p.Version)...)
	}
	findings, err := scanComponents(r.ctx, r.a.Trivy, components, filepath.Join(r.a.Dir, "proposal.trivy.json"))
	if err != nil {
		return fmt.Errorf("scan the proposed set: %w", err)
	}
	for i := range findings {
		findings[i].Package = pip.Normalize(findings[i].Package)
	}
	index := rank.NewIndex(findings)
	vias := r.viasOf(dir, set, proposal)
	advisories := r.result.Advisories
	if advisories == nil {
		advisories = map[string]Advisory{}
	}
	pkgs := make([]PipPackage, 0, len(set))
	for i, p := range set {
		pkg := PipPackage{
			Name:     p.Name,
			Version:  p.Version,
			Files:    nonNil(r.set.FilesOf(p.Name)),
			Declared: r.declaredOf(p.Name),
			PinnedAt: r.placesOf(p.Name),
			CVEs:     pipFindingsOf(r.root, index.Set([]string{p.Name + "@" + p.Version}), advisories, r.logDropped),
			Previous: r.previousOf(p),
		}
		if c := choices[i]; c.blocking == nil {
			w := pipWheelOf(c.file)
			pkg.Wheel = &w
			if c.file.Yanked {
				pkg.Yanked = &PipYanked{Reason: yankedReason(r.root, c.file.YankedReason)}
			}
		} else {
			r.log(fmt.Sprintf("the proposed set's %s==%s has no wheel the target can install: %s", p.Name, p.Version, c.blocking.Detail))
		}
		if len(pkg.Files) == 0 {
			pkg.Via = vias[pip.Normalize(p.Name)]
		}
		pkgs = append(pkgs, pkg)
	}
	if len(advisories) > 0 {
		r.result.Advisories = advisories
	}
	if err := r.markNoWheelFixes(pkgs); err != nil {
		return err
	}
	r.result.Proposed = &PipProposal{Packages: pkgs, TakenBack: sortedTakenBack(taken)}
	return nil
}

// previousOf is the proposed package as the previous crossing held it, nil
// with no previous crossing or none of that name.
func (r *pipRun) previousOf(p runner.Resolved) *PipPrevious {
	if r.result.Previous == nil {
		return nil
	}
	for _, q := range r.result.Packages {
		if q.Name == p.Name && q.Previous != nil {
			prev := *q.Previous
			prev.MajorJump = pipMajorJump(prev.Version, p.Version)
			return &prev
		}
	}
	for _, q := range r.result.Removed {
		if q.Name == p.Name {
			return &PipPrevious{Version: q.Version, CVEs: q.CVEs, MajorJump: pipMajorJump(q.Version, p.Version)}
		}
	}
	return nil
}

// viasOf maps each package of set to the pins, in file order, whose own
// resolution at the version set holds holds it. A pin the ranking did not
// resolve alone at that version is resolved alone here; one that fails is
// logged and names nothing.
func (r *pipRun) viasOf(dir string, set []runner.Resolved, proposal map[string]string) map[string][]string {
	order := slices.Clone(r.pins)
	fileAt := func(f string) int { return slices.Index(r.files, f) }
	slices.SortStableFunc(order, func(a, b pip.Pin) int { return cmp.Or(cmp.Compare(fileAt(a.File), fileAt(b.File)), a.Line-b.Line) })
	type own struct {
		key, version string
		set          []runner.Resolved
		err          error
	}
	var owns []own
	for _, p := range order {
		if slices.ContainsFunc(owns, func(o own) bool { return o.key == p.Key }) ||
			!slices.ContainsFunc(set, func(s runner.Resolved) bool { return pip.Normalize(s.Name) == p.Key }) {
			continue
		}
		version := cmp.Or(proposal[p.Key], p.Version)
		o := own{key: p.Key, version: version}
		var ran bool
		if o.set, ran = r.alone[p.Key+"@"+version]; !ran {
			o.err = errNotResolved
		}
		owns = append(owns, o)
	}
	sem := make(chan struct{}, max(1, r.a.Settings.ResolveParallelism))
	var wg sync.WaitGroup
	for i := range owns {
		if owns[i].err == nil {
			continue
		}
		sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-sem }()
			o := &owns[i]
			o.set, o.err = r.resolveAlone(filepath.Join(dir, "via", strconv.Itoa(i)), o.key, o.version)
		})
	}
	wg.Wait()
	vias := map[string][]string{}
	for _, o := range owns {
		if o.err != nil {
			r.log(fmt.Sprintf("%s==%s does not resolve on its own, so it is no package's via: %v", o.key, o.version, o.err))
			continue
		}
		for _, p := range o.set {
			if n := pip.Normalize(p.Name); n != o.key && !slices.Contains(vias[n], o.key) {
				vias[n] = append(vias[n], o.key)
			}
		}
	}
	return vias
}

var errNotResolved = errors.New("not resolved yet")

// markNoWheelFixes marks each CVE of pkgs whose fixing versions, from the
// lowest of them on, publish no file the target can install.
func (r *pipRun) markNoWheelFixes(pkgs []PipPackage) error {
	platform := platformOfPip(r.a.Project.PipTarget)
	read := map[string][]pip.Release{}
	for i := range pkgs {
		p := &pkgs[i]
		for j := range p.CVEs {
			f := &p.CVEs[j]
			lowest := lowestFix(f.FixedVersions, p.Version)
			if lowest == "" {
				continue
			}
			name := pip.Normalize(p.Name)
			releases, ok := read[name]
			if !ok {
				var err error
				releases, err = r.releasesOf(name, p.Version)
				if errors.Is(err, pip.ErrNotFound) {
					releases, err = nil, nil
				}
				if err != nil {
					return fmt.Errorf("read the releases of %s for its fixes: %w", name, err)
				}
				read[name] = releases
			}
			f.NoWheelFix = noWheelFix(releases, lowest, platform)
		}
	}
	return nil
}

// lowestFix returns the lowest exact version of fixed above current, empty
// with none: a fix for an older line, such as 3.0.4 for 3.1.2, fixes
// nothing the package can move to.
func lowestFix(fixed []string, current string) string {
	lowest := ""
	for _, v := range fixed {
		if pip.IsExactVersion(v) && pip.CompareVersions(v, current) > 0 && (lowest == "" || pip.CompareVersions(v, lowest) < 0) {
			lowest = v
		}
	}
	return lowest
}

// noWheelFix is nil when a final release from lowest on has a wheel for
// platform; else what the index publishes for lowest.
func noWheelFix(releases []pip.Release, lowest string, platform pip.Platform) *PipNoWheelFix {
	fix := &PipNoWheelFix{Version: lowest, Publishes: string(pip.NoFiles)}
	for _, rel := range releases {
		if pip.CompareVersions(rel.Version, lowest) < 0 || pip.PreRelease(rel.Version) {
			continue
		}
		_, kind := pip.ChooseWheel(rel.Files, platform)
		if kind == "" {
			return nil
		}
		if pip.SameVersion(rel.Version, lowest) {
			fix.Publishes = string(kind)
			fix.RequiresPython, fix.LowestPython = pip.NeedsPython(rel.Files, platform)
			for _, f := range rel.Files {
				fix.Files = append(fix.Files, f.Filename)
			}
			slices.Sort(fix.Files)
			fix.Files = slices.Compact(fix.Files)
			fix.Files = fix.Files[:min(len(fix.Files), maxNoWheelFiles)]
		}
	}
	return fix
}
