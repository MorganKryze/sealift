package jobs

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/MorganKryze/sealift/internal/runner"
	"github.com/MorganKryze/sealift/internal/store"
	"github.com/MorganKryze/sealift/pip"
)

// platformOfPip is the pip target as the wheel tags and markers see it.
func platformOfPip(t store.PipTarget) pip.Platform {
	return pip.Platform{Python: t.Python, OS: t.OS, CPU: t.CPU, Glibc: t.Glibc}
}

// stepCheckPins reads the index page of every requirement the target
// installs, before uv runs, and records each one with no wheel the target
// can install or none its hashes list. uv stops at the first such package,
// so sealift finds them all itself; stepResolve gives uv their lines as
// constraints, which hold each version without requiring it. A constraint
// is left to choose-wheels: it installs only when something requires it.
func (r *pipRun) stepCheckPins() error {
	return r.runStep("check-pins", func() error {
		if err := r.checkAddAges(); err != nil {
			return err
		}
		r.pins = r.targetPins()
		var pkgs []runner.Resolved
		for _, p := range r.pins {
			if p.Constraint {
				continue
			}
			if !slices.ContainsFunc(pkgs, func(q runner.Resolved) bool { return q.Name == p.Key }) {
				pkgs = append(pkgs, runner.Resolved{Name: p.Key, Version: p.Version})
			}
		}
		choices, err := r.chooseWheels("check-pins", pkgs)
		if err != nil {
			return err
		}
		for _, c := range choices {
			if c.blocking != nil {
				r.block(*c.blocking)
			}
			if c.missing != nil {
				r.notOnIndex = append(r.notOnIndex, *c.missing)
			}
		}
		return nil
	})
}

// stepChooseWheels records, for every package of the resolved set, the
// wheel the target's installer prefers, with the index's sha256, its upload
// time and whether the index has yanked it. A package with none stays in
// the set without a wheel and joins blocking. A pin's wheel uploaded within
// the minimum release age gets a warning.
func (r *pipRun) stepChooseWheels(resolved []runner.Resolved) error {
	return r.runStep("choose-wheels", func() error {
		choices, err := r.chooseWheels("choose-wheels", resolved)
		if err != nil {
			return err
		}
		days := r.a.Settings.MinReleaseAgeDays
		cut := r.releaseCut()
		r.wheels = make(map[string]PipWheel, len(choices))
		r.yanked = map[string]PipYanked{}
		for i, c := range choices {
			pkg := resolved[i]
			if c.blocking != nil {
				if !r.blocked(pkg.Name) {
					r.block(*c.blocking)
				}
				continue
			}
			f := c.file
			r.wheels[pkg.Name] = pipWheelOf(f)
			if f.Yanked {
				r.yanked[pkg.Name] = PipYanked{Reason: yankedReason(r.root, f.YankedReason)}
			}
			if f.UploadTime.After(cut) {
				r.warnings = append(r.warnings, causeText(r.root, fmt.Sprintf("%s==%s was uploaded on %s, within the %d-day minimum release age",
					pkg.Name, pkg.Version, f.UploadTime.UTC().Format(time.DateOnly), days)))
			}
		}
		return nil
	})
}

// pipWheelOf records a chosen file as the index lists it.
func pipWheelOf(f pip.IndexFile) PipWheel {
	w := PipWheel{File: f.Filename, URL: f.URL, Sha256: f.Sha256, Size: f.Size}
	if !f.UploadTime.IsZero() {
		uploaded := f.UploadTime.UTC()
		w.UploadedAt = &uploaded
	}
	return w
}

// yankedReasonLimit bounds, in runes, the yank reason recorded from the
// index.
const yankedReasonLimit = 200

// yankedReason cleans the index's reason for a yanked release, which comes
// from outside: each whitespace character turns into a space, every other
// character a signed reason may not hold is dropped, credentials and data
// paths go as in a cause, and the rest is trimmed and cut to
// yankedReasonLimit runes. It is empty when the index gives no reason.
func yankedReason(root, s string) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case reasonRune(r):
			return r
		case unicode.IsSpace(r):
			return ' '
		}
		return -1
	}, s)
	s = strings.TrimSpace(causeText(root, s))
	if runes := []rune(s); len(runes) > yankedReasonLimit {
		s = strings.TrimSpace(string(runes[:yankedReasonLimit]))
	}
	return s
}

// reasonRune reports whether a signed reason may hold r, as the archive's
// reason rule reads it: a printable character or one of three no-break
// spaces.
func reasonRune(r rune) bool {
	return unicode.IsPrint(r) || r == '\u00a0' || r == '\u202f' || r == '\u3000'
}

// wheelChoice is the wheel chosen for one package, or why there is none.
type wheelChoice struct {
	file     pip.IndexFile // zero when blocked
	blocking *PipBlocking
	missing  *MissingDependency // a pin the index does not hold
}

// indexPage is what the index answers for one version of a project.
type indexPage struct {
	files   []pip.IndexFile
	unknown bool      // the index does not know the project
	named   bool      // a file or the page's versions list names the version
	page    *pip.Page // nil when the index does not know the project
}

// chooseWheels chooses a wheel for each package, in order. A page read
// once in this run is not read again. A package no pin of the target fixes
// chooses among the files uploaded before the minimum release age, the
// files uv resolved it from, so a wheel added to an old release later is
// never recorded.
func (r *pipRun) chooseWheels(step string, pkgs []runner.Resolved) ([]wheelChoice, error) {
	var unread []runner.Resolved
	for _, p := range pkgs {
		if _, ok := r.indexFiles[p.Name+"@"+p.Version]; !ok {
			unread = append(unread, p)
		}
	}
	r.readSealed()
	fetched, err := fetchIndexFiles(r.ctx, r.a.Index, unread, r.a.Settings.ResolveParallelism, r.readsSignalsOf, func(done int) {
		r.progress(step, done, len(unread))
	})
	if err != nil {
		return nil, err
	}
	if r.indexFiles == nil {
		r.indexFiles = make(map[string]indexPage, len(fetched))
	}
	for i, p := range unread {
		r.indexFiles[p.Name+"@"+p.Version] = fetched[i]
	}
	host := hostOf(r.a.Index.Index)
	platform := platformOfPip(r.a.Project.PipTarget)
	cut := r.releaseCut()
	choices := make([]wheelChoice, len(pkgs))
	for i, p := range pkgs {
		page := r.indexFiles[p.Name+"@"+p.Version]
		files := page.files
		pinned := slices.ContainsFunc(r.pins, func(pin pip.Pin) bool { return pin.Key == p.Name })
		if !page.named && pinned && host != "" {
			choices[i] = notOnIndex(p, host, page.unknown)
			continue
		}
		heldBack := false
		if !pinned {
			// uv drops a file with no upload time as well.
			old := slices.DeleteFunc(slices.Clone(files), func(f pip.IndexFile) bool {
				return f.UploadTime.IsZero() || !f.UploadTime.Before(cut)
			})
			heldBack, files = len(old) < len(files), old
		}
		// A pin's hashes hold for its pinned version only: a proposed
		// version takes the index's.
		var hashes []string
		if slices.ContainsFunc(r.pins, func(pin pip.Pin) bool { return pin.Key == p.Name && pip.SameVersion(pin.Version, p.Version) }) {
			hashes = r.hashesOf(p.Name)
		}
		file, blocking := chooseWheel(p, files, platform, hashes, r.set.FilesOf(p.Name))
		if blocking != nil && heldBack {
			blocking.Detail += fmt.Sprintf(", counting only the files uploaded more than %d days ago", r.a.Settings.MinReleaseAgeDays)
		}
		choices[i] = wheelChoice{file: file, blocking: blocking}
	}
	return choices, nil
}

// notOnIndex is the choice for a pin the index at host does not hold:
// blocked as missing, and recorded as a dependency the set names.
func notOnIndex(p runner.Resolved, host string, unknown bool) wheelChoice {
	detail := "not on " + host + ", which names no file of this version"
	if unknown {
		detail = "not on " + host + ", which does not know this project"
	}
	return wheelChoice{
		blocking: &PipBlocking{Name: p.Name, Version: p.Version, Kind: missingPin, Detail: detail, Registry: host},
		missing:  &MissingDependency{Name: p.Name, Version: p.Version, Registry: host, Unknown: unknown, Direct: true},
	}
}

// readsSignalsOf is false for a package the last sealed crossing held at
// this version: read-signals never reads its page, so choose-wheels keeps
// its files only. A crossing that cannot be read keeps every page, and
// scan warns of it.
// The caller reads the crossing first (readSealed): pages are fetched in
// parallel.
func (r *pipRun) readsSignalsOf(p runner.Resolved) bool {
	v, ok := r.sealed[p.Name]
	return !ok || !pip.SameVersion(v, p.Version)
}

// readSealed reads, once, the versions the last sealed crossing held.
func (r *pipRun) readSealed() {
	if r.sealed != nil {
		return
	}
	r.sealed = map[string]string{}
	if previous, earlier, err := r.readCrossing(); err == nil && previous != nil {
		for _, e := range earlier {
			r.sealed[e.Name] = e.Version
		}
	}
}

// fetchIndexFiles reads the index's files of each package, parallel pages
// at a time, and keeps the whole page of those keep accepts, every page
// when keep is nil. A project the index does not know gets no files. It
// never fetches a file itself, only the pages that list them.
func fetchIndexFiles(ctx context.Context, c *pip.Client, pkgs []runner.Resolved, parallel int, keep func(runner.Resolved) bool, onDone func(done int)) ([]indexPage, error) {
	parallel = max(parallel, 1)
	files := make([]indexPage, len(pkgs))
	errs := make([]error, len(pkgs))
	sem := make(chan struct{}, parallel)
	var wg sync.WaitGroup
	var mu sync.Mutex
	done := 0
	for i, p := range pkgs {
		sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-sem }()
			var page indexPage
			pg, err := c.Page(ctx, p.Name)
			if err == nil {
				if keep == nil || keep(p) {
					page.page = pg
				}
				page.files, page.named, err = pg.ReleaseFiles(p.Version)
			}
			if errors.Is(err, pip.ErrNotFound) {
				page, err = indexPage{unknown: true}, nil
			}
			if err != nil {
				err = fmt.Errorf("read the index page of %s==%s: %w", p.Name, p.Version, err)
			}
			files[i], errs[i] = page, err
			// Held while onDone runs, so the job's events go out one at a time.
			mu.Lock()
			defer mu.Unlock()
			done++
			onDone(done)
		})
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	for _, err := range errs {
		if err != nil {
			return nil, err
		}
	}
	return files, nil
}

// chooseWheel picks the wheel of pkg the target's installer prefers. With
// hashes, it picks among the wheels they list, as pip does in
// hash-checking mode, and blocks the package when they list none the
// target can install. pinnedIn names the files that pin it.
func chooseWheel(pkg runner.Resolved, files []pip.IndexFile, p pip.Platform, hashes, pinnedIn []string) (pip.IndexFile, *PipBlocking) {
	best, kind := pip.ChooseWheel(files, p)
	if kind == pip.RequiresPython {
		spec, python := pip.NeedsPython(files, p)
		return pip.IndexFile{}, &PipBlocking{
			Name: pkg.Name, Version: pkg.Version, Kind: string(kind), RequiresPython: spec, LowestPython: python,
			Detail: fmt.Sprintf("wheels that need Python %s, and the target runs %s", spec, p.Python),
		}
	}
	if kind != "" {
		return pip.IndexFile{}, &PipBlocking{Name: pkg.Name, Version: pkg.Version, Kind: string(kind), Detail: blockingDetail[kind]}
	}
	if len(hashes) == 0 || slices.Contains(hashes, best.Sha256) {
		return best, nil
	}
	listed := slices.DeleteFunc(slices.Clone(files), func(f pip.IndexFile) bool { return !slices.Contains(hashes, f.Sha256) })
	if w, kind := pip.ChooseWheel(listed, p); kind == "" {
		return w, nil
	}
	return pip.IndexFile{}, &PipBlocking{
		Name: pkg.Name, Version: pkg.Version, Kind: hashMismatch,
		Detail: fmt.Sprintf("the --hash options in %s list no wheel the target can install, such as %s",
			strings.Join(pinnedIn, ", "), best.Filename),
	}
}

const (
	hashMismatch = "hash-mismatch"
	// missingPin marks a pin whose project the index does not know, or
	// whose version it names in no file and no versions list.
	missingPin = "missing"
)

var blockingDetail = map[pip.Blocking]string{
	pip.SourceOnly:     "source distribution only",
	pip.OtherPlatforms: "wheels for other platforms only",
	pip.NoFiles:        "no files on the index",
}

// hashesOf returns the hashes every pin of key allows, empty when no pin
// of key carries one. The parser gives every pin of a key the same list.
func (r *pipRun) hashesOf(key string) []string {
	for _, p := range slices.Concat(r.set.Requirements, r.set.Constraints) {
		if p.Key == key && len(p.Hashes) > 0 {
			return p.Hashes
		}
	}
	return nil
}

// block records b, with the places that pin its package, and logs it.
func (r *pipRun) block(b PipBlocking) {
	b.PinnedAt = r.placesOf(b.Name)
	r.log(r.describeBlocking(b))
	r.blocking = append(r.blocking, b)
}

// blocked reports whether blocking already holds the package name.
func (r *pipRun) blocked(name string) bool {
	return slices.ContainsFunc(r.blocking, func(b PipBlocking) bool { return b.Name == name })
}

// placesOf lists each file and line that pins key, sorted by file then
// line, or nil when no pin names it.
func (r *pipRun) placesOf(key string) []PipPlace {
	var places []PipPlace
	for _, p := range slices.Concat(r.set.Requirements, r.set.Constraints) {
		if p.Key == key {
			places = append(places, PipPlace{File: p.File, Line: p.Line})
		}
	}
	slices.SortFunc(places, func(a, b PipPlace) int {
		return cmp.Or(strings.Compare(a.File, b.File), cmp.Compare(a.Line, b.Line))
	})
	return places
}

// declaredOf returns the spelling the first pin of key writes, or "" when
// it is the normalized name, no file pins it, or the spelling is not a
// valid pip name: it is shown as written, so it is checked again here.
func (r *pipRun) declaredOf(key string) string {
	for _, p := range slices.Concat(r.set.Requirements, r.set.Constraints) {
		if p.Key == key && p.Name != key && pip.ValidName(p.Name) {
			return p.Name
		}
	}
	return ""
}

// sortedBlocking returns blocking sorted by name, never nil.
func sortedBlocking(blocking []PipBlocking) []PipBlocking {
	sorted := slices.Clone(nonNil(blocking))
	slices.SortStableFunc(sorted, func(a, b PipBlocking) int { return strings.Compare(a.Name, b.Name) })
	return sorted
}

// describeBlocking names a blocked package, the files that pin it, and why.
func (r *pipRun) describeBlocking(b PipBlocking) string {
	name := b.Name + "==" + b.Version
	if files := r.set.FilesOf(b.Name); len(files) > 0 {
		name += " (" + strings.Join(files, ", ") + ")"
	}
	return name + ": " + b.Detail
}

// writeFailedResult writes pip-result.json for an analysis that fails
// after finding blocking packages. It lists no package: no scan stands
// behind them, so no list can read as a clean scan.
func (r *pipRun) writeFailedResult(blocking []PipBlocking) error {
	result := PipResult{
		Target:   r.a.Project.PipTarget,
		Files:    nonNil(r.files),
		Packages: []PipPackage{},
		Blocking: sortedBlocking(blocking),
		Warnings: nonNil(r.warnings),
		Without:  r.without,
		Missing:  r.missingPins(),
	}
	return r.a.Store.WriteJSON(r.resultPath(), result)
}

// uvBlockingRE finds the package uv names as having no wheel the target
// can install, as uv words it after "Because".
var uvBlockingRE = regexp.MustCompile(`(\S+)==(\S+) has no (usable wheels|wheels with a matching [A-Za-z ]+ tag)`)

// blockingFromUv reads, from uv's output, the package that stopped the
// resolution for want of a wheel. uv stops at the first such package, so
// it names at most one.
func blockingFromUv(output string) (PipBlocking, bool) {
	m := uvBlockingRE.FindStringSubmatch(output)
	if m == nil || !pip.ValidName(m[1]) || !pip.IsExactVersion(m[2]) {
		return PipBlocking{}, false
	}
	kind := pip.OtherPlatforms
	if m[3] == "usable wheels" {
		kind = pip.SourceOnly
	}
	return PipBlocking{Name: pip.Normalize(m[1]), Version: m[2], Kind: string(kind), Detail: blockingDetail[kind]}, true
}

// missingPins is what check-pins found not on the index, sorted by name,
// with the offer to analyse without it; nil when it found none.
func (r *pipRun) missingPins() *Missing {
	if len(r.notOnIndex) == 0 {
		return nil
	}
	deps := slices.Clone(r.notOnIndex)
	slices.SortFunc(deps, func(a, b MissingDependency) int { return cmp.Compare(a.Name, b.Name) })
	m := &Missing{Count: len(deps), Direct: r.direct() + len(r.without)}
	m.Dependencies = deps[:min(len(deps), maxMissingRecorded)]
	// An add goes back to Check: leaving out a pin of the set belongs to
	// an update.
	m.Offered = r.a.Add == nil && offered(*m, len(r.without))
	return m
}

// direct counts the projects the set's requirements pin.
func (r *pipRun) direct() int {
	keys := map[string]bool{}
	for _, p := range r.set.Requirements {
		keys[p.Key] = true
	}
	return len(keys)
}

// dropPins is reqs without each pin list leaves out at its version, and
// the entries of list it dropped. An entry for a version no pin holds
// drops nothing: the index answered for that version alone.
func dropPins(reqs []pip.Pin, list []MissingDependency) ([]pip.Pin, []MissingDependency) {
	pins := func(p pip.Pin, w MissingDependency) bool {
		return p.Key == w.Name && pip.SameVersion(p.Version, w.Version)
	}
	var dropped []MissingDependency
	for _, w := range list {
		if slices.ContainsFunc(reqs, func(p pip.Pin) bool { return pins(p, w) }) {
			dropped = append(dropped, w)
		}
	}
	return slices.DeleteFunc(slices.Clone(reqs), func(p pip.Pin) bool {
		return slices.ContainsFunc(dropped, func(w MissingDependency) bool { return pins(p, w) })
	}), dropped
}

var (
	uvNoVersionRE = regexp.MustCompile(`there is no version of ([A-Za-z0-9._-]+)==([^\s,]+)`)
	uvNotFoundRE  = regexp.MustCompile(`(\S+) was not found in the package registry`)
)

// uvNamed reads from uv's output the package it found no version of, or
// did not find on the index, and the version asked, in the words of uv
// 0.13. ok is false when the output names no package pip's name rule
// accepts.
func uvNamed(output string) (name, version string, ok bool) {
	if m := uvNoVersionRE.FindStringSubmatch(output); m != nil {
		name, version = m[1], m[2]
	} else if m := uvNotFoundRE.FindStringSubmatch(output); m != nil {
		name = m[1]
		asked := regexp.MustCompile(`(?:depends? on|require) ` + regexp.QuoteMeta(name) + `==([^\s,]+)`)
		if v := asked.FindStringSubmatch(output); v != nil {
			version = v[1]
		}
	}
	if !pip.ValidName(name) || len(version) > maxMissingVersion || !printable(version) {
		return "", "", false
	}
	return pip.Normalize(name), version, true
}
