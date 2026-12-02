package jobs

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/MorganKryze/sealift/npm"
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
	Direct       int                 `json:"direct"`       // the dependencies the set names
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

// offered reports whether an analysis without m's dependencies may be
// asked: 1 to MaxWithout of them, each named by the set, and fewer than
// half of the set.
func offered(m Missing) bool {
	if m.Count < 1 || m.Count > MaxWithout || 2*m.Count >= m.Direct || len(m.Dependencies) != m.Count {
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
	missing := &Missing{Count: len(deps), Direct: len(m.Dependencies)}
	missing.Dependencies = deps[:min(len(deps), maxMissingRecorded)]
	// An add stops on its own Back to Check: leaving out a pin of the set
	// belongs to an update.
	missing.Offered = r.a.Add == nil && offered(*missing)
	return missing
}
