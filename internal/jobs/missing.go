package jobs

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/MorganKryze/sealift/internal/store"
	"github.com/MorganKryze/sealift/npm"
	"github.com/MorganKryze/sealift/pip"
)

// MissingDependency is one dependency the registry does not hold.
type MissingDependency struct {
	Name     string `json:"name"`
	Version  string `json:"version"`           // the pin; for one not direct, the version or range the tool asked
	Registry string `json:"registry"`          // host[:port] of the registry or index asked, no user information
	Unknown  bool   `json:"unknown,omitempty"` // the registry knows no package of that name
	Direct   bool   `json:"direct"`            // named by the project's set: only these can be left out
	AskedBy  string `json:"askedBy,omitempty"` // for one not direct, the package the tool says asked for it
}

// Missing is what a failed resolve found the registry lacks, as status.json
// records it.
type Missing struct {
	Dependencies []MissingDependency `json:"dependencies"` // at most maxMissingRecorded
	Count        int                 `json:"count"`        // every one found
	Direct       int                 `json:"direct"`       // the dependencies the set names, those left out included
	Offered      bool                `json:"offered"`      // Analyse without may take them
}

// Bounds on what an analysis leaves out and records: past them the
// registry, not the project, is the likelier cause.
const (
	MaxWithout         = 10
	maxMissingRecorded = 50
	maxMissingVersion  = 64
	maxRegistryHost    = 261 // a 253-byte host name and a port
	maxAskedBy         = 280
)

// missingReadTimeout bounds the registry read after a failed resolve; tests
// set it.
var missingReadTimeout = 2 * time.Minute

// offered reports whether an analysis without m's dependencies, beside
// the carried ones the analysis already left out, may be asked: 1 to
// MaxWithout in all, each named by the set, and fewer than half of the set.
func offered(m Missing, carried int) bool {
	all := m.Count + carried
	if m.Count < 1 || all > MaxWithout || 2*all >= m.Direct || len(m.Dependencies) != m.Count {
		return false
	}
	for _, d := range m.Dependencies {
		if !d.Direct {
			return false
		}
	}
	return true
}

// hostOf is the host, and port when given, of a registry address, without
// its user information; registry.npmjs.org for an empty address, and empty
// when the address does not parse.
func hostOf(address string) string {
	if address == "" {
		address = npm.DefaultRegistry
	}
	u, err := url.Parse(address)
	if err != nil || u.Host == "" || len(u.Host) > maxRegistryHost {
		return ""
	}
	return u.Host
}

// pnpmPointsAtMissing reports whether pnpm's output carries one of the
// codes it gives a version or a package the registry does not hold.
func pnpmPointsAtMissing(output string) bool {
	return strings.Contains(output, "ERR_PNPM_NO_MATCHING_VERSION") || strings.Contains(output, "ERR_PNPM_FETCH_404")
}

var (
	pnpmNoVersion = regexp.MustCompile(`No matching version found for ((?:@[^\s/@]+/)?[^\s@]+)@(\S+) while fetching`)
	pnpmFailed    = regexp.MustCompile(`Failed to resolve ((?:@[^\s/@]+/)?[^\s@]+)@(\S+)`)
	pnpmNotInReg  = regexp.MustCompile(`(?m)^\s*(?:help: )?((?:@[^\s/@]+/)?[^\s@]+) is not in the npm registry`)
	pnpmAskedBy   = regexp.MustCompile(`This error happened while installing the dependencies of ((?:@[^\s/@]+/)?[^\s@]+@\S+)`)
)

// pnpmNamed reads from pnpm's output the package it found missing, the
// version or range it asked and the package that asked for it, in the
// words of pnpm 10 and 12. ok is false when the output names no package
// npm's name rule accepts.
func pnpmNamed(output string) (name, spec, askedBy string, ok bool) {
	switch {
	case strings.Contains(output, "ERR_PNPM_NO_MATCHING_VERSION"):
		if m := pnpmNoVersion.FindStringSubmatch(output); m != nil {
			name, spec = m[1], m[2]
		}
	case strings.Contains(output, "ERR_PNPM_FETCH_404"):
		if m := pnpmFailed.FindStringSubmatch(output); m != nil {
			name, spec = m[1], m[2]
		} else if m := pnpmNotInReg.FindStringSubmatch(output); m != nil {
			name = m[1]
		}
	}
	if !npm.ValidName(name) || len(spec) > maxMissingVersion || !printable(spec) {
		return "", "", "", false
	}
	if m := pnpmAskedBy.FindStringSubmatch(output); m != nil && len(m[1]) <= maxAskedBy && printable(m[1]) {
		if i := strings.LastIndex(m[1], "@"); i > 0 && npm.ValidName(m[1][:i]) {
			askedBy = m[1]
		}
	}
	return name, spec, askedBy, true
}

// printable reports whether s holds only printable ASCII with no space.
func printable(s string) bool {
	for i := range len(s) {
		if s[i] <= ' ' || s[i] > '~' {
			return false
		}
	}
	return true
}

// findMissing reads the registry for every dependency m names, after pnpm
// failed with output, and records each one the registry does not hold.
// Only the registry's answer makes a dependency missing: a read that fails,
// runs past missingReadTimeout or answers past the client's bound gives
// nil, and the failure stays pnpm's alone. When the registry holds every
// dependency, the package pnpm names is recorded as not named by the set.
func (r *run) findMissing(m npm.Manifest, output string) *Missing {
	if !pnpmPointsAtMissing(output) || r.a.Registry == nil {
		return nil
	}
	for _, d := range m.Dependencies {
		if !npm.ValidName(d.Name) || !npm.IsExactVersion(d.Version) || len(d.Version) > maxMissingVersion {
			return nil
		}
	}
	host := hostOf(r.a.Registry.Registry)
	if host == "" {
		return nil
	}

	ctx, cancel := context.WithTimeout(r.ctx, missingReadTimeout)
	defer cancel()
	slots := make(chan struct{}, max(r.a.Settings.ResolveParallelism, 1))
	found := make([]*MissingDependency, len(m.Dependencies))
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		readErr error
	)
	for i, d := range m.Dependencies {
		wg.Go(func() {
			select {
			case slots <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-slots }()
			if ctx.Err() != nil {
				return
			}
			doc, err := r.a.Registry.Packument(ctx, d.Name)
			switch {
			case errors.Is(err, npm.ErrNotFound):
				found[i] = &MissingDependency{Name: d.Name, Version: d.Version, Registry: host, Unknown: true, Direct: true}
			case err != nil:
				mu.Lock()
				readErr = cmp.Or(readErr, err)
				mu.Unlock()
				cancel()
			default:
				if _, ok := doc.Versions[d.Version]; !ok {
					found[i] = &MissingDependency{Name: d.Name, Version: d.Version, Registry: host, Direct: true}
				}
			}
		})
	}
	wg.Wait()
	if err := cmp.Or(readErr, ctx.Err()); err != nil {
		r.log(fmt.Sprintf("could not ask %s which dependency it lacks: %v", host, err))
		return nil
	}

	var deps []MissingDependency
	for _, f := range found {
		if f != nil {
			deps = append(deps, *f)
		}
	}
	if len(deps) == 0 {
		name, spec, askedBy, ok := pnpmNamed(output)
		if !ok {
			return nil
		}
		deps = []MissingDependency{{Name: name, Version: spec, Registry: host, AskedBy: askedBy}}
	}
	slices.SortFunc(deps, func(a, b MissingDependency) int { return cmp.Compare(a.Name, b.Name) })
	missing := &Missing{Count: len(deps), Direct: len(m.Dependencies) + len(r.result.Without)}
	missing.Dependencies = deps[:min(len(deps), maxMissingRecorded)]
	// An add stops on its own Back to Check: leaving out a pin of the set
	// belongs to an update.
	missing.Offered = r.a.Add == nil && offered(*missing, len(r.result.Without))
	return missing
}

// ErrWithout reports a request to leave out dependencies the server will
// not take.
var ErrWithout = errors.New("jobs: cannot analyse without these dependencies")

// ErrLeftOut reports an export whose left-out dependency the registry now
// holds, or whose registry is no longer the one the analysis asked: the
// review would sign a gap the registry no longer answers for.
var ErrLeftOut = errors.New("jobs: the registry no longer answers as the analysis found")

// stillMissing checks, before an export signs list, that each entry was
// found missing on host and that holds still finds it missing there. The
// first entry that fails the check refuses the export, and so does a
// failed read: an export never signs a gap it could not confirm.
func stillMissing(ctx context.Context, host string, list []MissingDependency, holds func(context.Context, MissingDependency) (bool, error)) error {
	for _, w := range list {
		if w.Registry != host {
			return fmt.Errorf("%w: the analysis found %s %s missing on %s, and the registry is now %s; analyse again",
				ErrLeftOut, w.Name, w.Version, w.Registry, cmp.Or(host, "an address with no host"))
		}
	}
	ctx, cancel := context.WithTimeout(ctx, missingReadTimeout)
	defer cancel()
	for _, w := range list {
		held, err := holds(ctx, w)
		if err != nil {
			// The client's error may carry the registry's address with its
			// credentials: the cause names the host alone.
			return fmt.Errorf("jobs: could not ask %s whether it still lacks %s %s", host, w.Name, w.Version)
		}
		if held {
			return fmt.Errorf("%w: %s %s is now on %s; analyse again", ErrLeftOut, w.Name, w.Version, host)
		}
	}
	return nil
}

// stillMissingOnNPM is stillMissing against the npm registry reg.
func stillMissingOnNPM(ctx context.Context, reg *npm.Client, list []MissingDependency) error {
	if len(list) == 0 {
		return nil
	}
	if err := checkWithout(store.NPM, list); err != nil {
		return err
	}
	if reg == nil {
		return errors.New("jobs: this server has no registry to ask again")
	}
	return stillMissing(ctx, hostOf(reg.Registry), list, func(ctx context.Context, w MissingDependency) (bool, error) {
		doc, err := reg.Packument(ctx, w.Name)
		if errors.Is(err, npm.ErrNotFound) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		_, ok := doc.Versions[w.Version]
		return ok, nil
	})
}

// stillMissingOnIndex is stillMissing against the pip index idx: a pin it
// names in a file or its versions list is held.
func stillMissingOnIndex(ctx context.Context, idx *pip.Client, list []MissingDependency) error {
	if len(list) == 0 {
		return nil
	}
	if err := checkWithout(store.Pip, list); err != nil {
		return err
	}
	if idx == nil {
		return errors.New("jobs: this server has no index to ask again")
	}
	return stillMissing(ctx, hostOf(idx.Index), list, func(ctx context.Context, w MissingDependency) (bool, error) {
		_, named, err := idx.ReleaseFiles(ctx, w.Name, w.Version)
		if errors.Is(err, pip.ErrNotFound) {
			return false, nil
		}
		return named, err
	})
}

// AnalyseWithout queues an update of project that leaves out the
// dependencies names, each found missing under an offer by the analysis
// analysisID retries, or left out by it. Only names cross from the
// request: the facts come from that analysis' record.
func (s *Service) AnalyseWithout(projectID, analysisID string, names []string) (store.AnalysisInfo, error) {
	if names == nil {
		names = []string{}
	}
	return s.queueAnalysis(projectID, analysisID, names, nil)
}

// withoutOf is the list an analysis retrying retried leaves out when asked
// to leave out names: its own left-out list, and each name it found
// missing under an offer, sorted by name. An npm analysis records what it
// found in its failure, a pip one in its result.
func withoutOf(eco store.Ecosystem, retried store.AnalysisInfo, names []string) ([]MissingDependency, error) {
	switch {
	case len(names) == 0:
		return nil, fmt.Errorf("%w: the request names at least one dependency", ErrWithout)
	case len(names) > MaxWithout:
		return nil, fmt.Errorf("%w: at most %d dependencies can be left out, the request names %d", ErrWithout, MaxWithout, len(names))
	case retried.Add != nil:
		return nil, fmt.Errorf("%w: analysis %s is an add, which goes back to Check", ErrWithout, retried.ID)
	}
	list, err := leftOut(eco, retried)
	if err != nil {
		return nil, err
	}
	found := map[string]MissingDependency{}
	for _, d := range list {
		found[d.Name] = d
	}
	var m Missing
	var recorded bool
	if eco == store.Pip {
		var result struct {
			Missing *Missing `json:"missing"`
		}
		if json.Unmarshal(retried.PipResult, &result) == nil && result.Missing != nil {
			m, recorded = *result.Missing, true
		}
	} else if retried.Failure != nil && retried.Failure.Missing != "" {
		recorded = json.Unmarshal([]byte(retried.Failure.Missing), &m) == nil
	}
	// The record's own offer is checked again: the server never takes a
	// record's word for its bounds.
	if recorded && m.Offered && offered(m, 0) {
		for _, d := range m.Dependencies {
			found[d.Name] = d
		}
	}
	for _, name := range names {
		if !validName(eco, name) {
			return nil, fmt.Errorf("%w: the request holds a name %s refuses", ErrWithout, eco)
		}
		d, ok := found[name]
		if !ok {
			return nil, fmt.Errorf("%w: analysis %s did not find %s missing", ErrWithout, retried.ID, name)
		}
		// The record's entry wins over a left-out one of the same name: it
		// is the registry's answer for the version the set pinned last.
		list = append(slices.DeleteFunc(list, func(w MissingDependency) bool { return w.Name == name }), d)
	}
	slices.SortFunc(list, func(a, b MissingDependency) int { return cmp.Compare(a.Name, b.Name) })
	if len(list) > MaxWithout {
		return nil, fmt.Errorf("%w: at most %d dependencies can be left out, with those analysis %s left out the request makes %d", ErrWithout, MaxWithout, retried.ID, len(list))
	}
	return list, checkWithout(eco, list)
}

// validName reports whether name passes the ecosystem's name rule; a pip
// name must also be in the normalized form the analyses record.
func validName(eco store.Ecosystem, name string) bool {
	if eco == store.Pip {
		return pip.ValidName(name) && pip.Normalize(name) == name
	}
	return npm.ValidName(name)
}

// exactVersion reports whether version is an exact version by the
// ecosystem's rule.
func exactVersion(eco store.Ecosystem, version string) bool {
	if eco == store.Pip {
		return pip.IsExactVersion(version)
	}
	return npm.IsExactVersion(version)
}

// leftOut reads the list an analysis left out from its without.json, nil
// when it left none out.
func leftOut(eco store.Ecosystem, info store.AnalysisInfo) ([]MissingDependency, error) {
	if len(info.Without) == 0 {
		return nil, nil
	}
	var list []MissingDependency
	if err := json.Unmarshal(info.Without, &list); err != nil {
		return nil, fmt.Errorf("jobs: read the dependencies analysis %s left out: %w", info.ID, err)
	}
	if err := checkWithout(eco, list); err != nil {
		return nil, fmt.Errorf("jobs: read the dependencies analysis %s left out: %w", info.ID, err)
	}
	return list, nil
}

// checkWithout refuses a left-out list past its bounds or with an entry an
// analysis could not have recorded.
func checkWithout(eco store.Ecosystem, list []MissingDependency) error {
	if len(list) > MaxWithout {
		return fmt.Errorf("%w: more than %d dependencies left out", ErrWithout, MaxWithout)
	}
	for _, d := range list {
		if !validName(eco, d.Name) || !exactVersion(eco, d.Version) || len(d.Version) > maxMissingVersion ||
			!d.Direct || d.Registry == "" || len(d.Registry) > maxRegistryHost || !printable(d.Registry) {
			return fmt.Errorf("%w: a left-out entry is not a pin of the set with its registry", ErrWithout)
		}
	}
	return nil
}

// withoutFor is the list a new analysis of project leaves out: names taken
// against the analysis retry retries, or that analysis' own list on a
// plain retry, or none for a new update. Each entry is one the project's
// set still pins at the version recorded.
func (s *Service) withoutFor(project store.Project, retry string, names []string) ([]MissingDependency, error) {
	if retry == "" {
		if names != nil {
			return nil, fmt.Errorf("%w: a request that leaves dependencies out names the analysis it retries", ErrWithout)
		}
		return nil, nil
	}
	info, err := s.store.AnalysisInfo(project.ID, retry)
	if err != nil {
		return nil, err
	}
	var list []MissingDependency
	if names == nil {
		if list, err = leftOut(project.Ecosystem, info); err != nil || len(list) == 0 {
			return nil, err
		}
	} else if list, err = withoutOf(project.Ecosystem, info, names); err != nil {
		return nil, err
	}
	pinned, size, err := s.pinnedOf(project, list)
	if err != nil {
		return nil, err
	}
	// The registry answered for the version it was asked about: an entry
	// the set has since moved leaves nothing out, and a request naming
	// one is refused.
	for _, w := range list {
		if slices.Contains(names, w.Name) && !slices.Contains(pinned, w) {
			return nil, fmt.Errorf("%w: the set no longer pins %s %s, which analysis %s found missing; start an update", ErrWithout, w.Name, w.Version, retry)
		}
	}
	// A carried list meets the bound again: a new file may have shrunk the
	// set since the analysis it comes from.
	if len(pinned) > 0 && 2*len(pinned) >= size {
		return nil, fmt.Errorf("%w: %d left out must be fewer than half of the %d dependencies the set names", ErrWithout, len(pinned), size)
	}
	return pinned, nil
}

// pinnedOf is the entries of list the project's set pins at the version
// recorded, and the number of dependencies the set names.
func (s *Service) pinnedOf(project store.Project, list []MissingDependency) ([]MissingDependency, int, error) {
	if project.Ecosystem == store.Pip {
		set, err := projectPinsOf(s.store, project)
		if err != nil {
			return nil, 0, err
		}
		var pinned []MissingDependency
		for _, w := range list {
			if v, ok := set.Versions[w.Name]; ok && pip.SameVersion(v, w.Version) {
				pinned = append(pinned, w)
			}
		}
		return pinned, len(set.Versions), nil
	}
	set, err := setOf(s.store, project)
	if err != nil {
		return nil, 0, err
	}
	_, pinned := dropWithout(set, list)
	return pinned, len(set.Dependencies), nil
}

// setOf is the project's set as a manifest: its stored package.json with
// what its adds brought and moved.
func setOf(st *store.Store, p store.Project) (npm.Manifest, error) {
	raw, err := readAllRegular(filepath.Join(p.Dir, "package.json"))
	if err != nil {
		return npm.Manifest{}, fmt.Errorf("jobs: read package.json: %w", err)
	}
	m, err := npm.ParseManifest(bytes.NewReader(raw))
	if err != nil {
		return npm.Manifest{}, fmt.Errorf("jobs: parse package.json: %w", err)
	}
	set, err := projectPinsOf(st, p)
	if err != nil {
		return npm.Manifest{}, err
	}
	m.Dependencies = withVersions(m, set.Versions).Dependencies
	return m, nil
}

// dropWithout is m without each dependency of list that m pins at the
// version list records, and the entries of list it dropped. An entry for
// a version m no longer pins drops nothing: the registry's answer was for
// that version alone.
func dropWithout(m npm.Manifest, list []MissingDependency) (npm.Manifest, []MissingDependency) {
	pins := func(d npm.Dependency, w MissingDependency) bool { return d.Name == w.Name && d.Version == w.Version }
	var dropped []MissingDependency
	for _, w := range list {
		if slices.ContainsFunc(m.Dependencies, func(d npm.Dependency) bool { return pins(d, w) }) {
			dropped = append(dropped, w)
		}
	}
	m.Dependencies = slices.DeleteFunc(slices.Clone(m.Dependencies), func(d npm.Dependency) bool {
		return slices.ContainsFunc(dropped, func(w MissingDependency) bool { return pins(d, w) })
	})
	return m, dropped
}
