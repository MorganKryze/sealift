package jobs

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MorganKryze/sealift/internal/piptest"
	"github.com/MorganKryze/sealift/internal/runner"
	"github.com/MorganKryze/sealift/internal/store"
	"github.com/MorganKryze/sealift/npm"
	"github.com/MorganKryze/sealift/pip"
)

// pnpm's own words, captured on pnpm 10.34.5 (the default target's) and on
// pnpm 12.23.0 with "pnpm install --lockfile-only" against a local
// registry, with the package names changed.
const (
	pnpm10NoVersion = " ERR_PNPM_NO_MATCHING_VERSION  No matching version found for xlsx@0.20.3 while fetching it from https://registry.npmjs.org/\n\n" +
		"This error happened while installing a direct dependency of /data/cache/resolve-1\n\n" +
		"The latest release of xlsx is \"0.18.5\". Published at 3/24/2022\n\n" +
		"If you need the full list of all 1 published versions run \"pnpm view xlsx versions\".\n"
	pnpm12Unknown = "Error: ERR_PNPM_FETCH_404\n\n  × installing dependencies\n" +
		"  ╰─▶ Failed to resolve dependency tree: GET https://registry.npmjs.org/left-padd: Not Found - 404\n\n" +
		"      Failed to resolve left-padd@1.3.0\n" +
		"  help: left-padd is not in the npm registry, or you have no permission to fetch it.\n\n" +
		"        No authorization header was set for the request.\n"
	pnpm10Range = "Progress: resolved 1, reused 0, downloaded 0, added 0\n" +
		" ERR_PNPM_NO_MATCHING_VERSION  No matching version found for left-pad@^9.0.0 while fetching it from https://registry.npmjs.org/\n\n" +
		"This error happened while installing the dependencies of pad-all@1.0.0\n\n" +
		"The latest release of left-pad is \"1.3.0\". Published at 1/1/2020\n\n" +
		"If you need the full list of all 1 published versions run \"pnpm view left-pad versions\".\n"
	pnpm12Range = "Error: ERR_PNPM_NO_MATCHING_VERSION\n\n  × installing dependencies\n" +
		"  ╰─▶ Failed to resolve dependency tree: No matching version found for left-pad@^9.0.0 while fetching it from https://registry.npmjs.org/\n\n" +
		"      Failed to resolve left-pad@^9.0.0\n" +
		"      This error happened while installing the dependencies of pad-all@1.0.0\n" +
		"  help: The latest release of left-pad is \"1.3.0\". Published at 1/1/2020\n\n" +
		"        If you need the full list of all 1 published versions run \"pnpm view left-pad versions\".\n"
	pnpm10UnknownOfADependency = "Progress: resolved 1, reused 0, downloaded 0, added 0\n" +
		" ERR_PNPM_FETCH_404  GET https://registry.npmjs.org/ghost-pad: Not Found - 404\n\n" +
		"This error happened while installing the dependencies of pad-all@1.0.0\n\n" +
		"ghost-pad is not in the npm registry, or you have no permission to fetch it.\n\n" +
		"No authorization header was set for the request.\n"
)

// outputPnpm fails every resolve whose manifest names one of failing with
// output, pnpm's raw words, and resolves the others as fakePnpm does.
type outputPnpm struct {
	output  string
	failing []string
	inner   fakePnpm

	mu        sync.Mutex
	manifests []string
}

func (p *outputPnpm) Resolve(ctx context.Context, in runner.ResolveInput) (runner.ResolveResult, error) {
	p.mu.Lock()
	p.manifests = append(p.manifests, string(in.Manifest))
	p.mu.Unlock()
	for _, name := range p.failing {
		if strings.Contains(string(in.Manifest), `"`+name+`"`) {
			return runner.ResolveResult{Output: p.output}, errors.New("pnpm install: exit status 1")
		}
	}
	return p.inner.Resolve(ctx, in)
}

// countingRegistry serves packuments and counts what it is asked: every
// path, and the most requests it held at once.
type countingRegistry struct {
	docs   map[string]string // name to packument; a name absent answers 404
	status map[string]int    // name to the status answered instead
	hold   time.Duration     // how long each request is held
	block  bool              // hold each request until the client leaves

	mu       sync.Mutex
	paths    []string
	inFlight int
	most     int
}

func (c *countingRegistry) serve(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/")
		c.mu.Lock()
		c.paths = append(c.paths, name)
		c.inFlight++
		c.most = max(c.most, c.inFlight)
		c.mu.Unlock()
		defer func() {
			c.mu.Lock()
			c.inFlight--
			c.mu.Unlock()
		}()
		if c.block {
			<-r.Context().Done()
			return
		}
		time.Sleep(c.hold)
		if code, ok := c.status[name]; ok {
			w.WriteHeader(code)
			return
		}
		doc, ok := c.docs[name]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(doc))
	}))
	t.Cleanup(srv.Close)
	return srv
}

// packumentOf is a packument listing versions.
func packumentOf(name string, versions ...string) string {
	vs := map[string]any{}
	for _, v := range versions {
		vs[v] = map[string]string{"version": v}
	}
	data, _ := json.Marshal(map[string]any{"name": name, "versions": vs})
	return string(data)
}

// manifestOf is a package.json naming deps, each "name@version".
func manifestOf(deps ...string) string {
	m := map[string]string{}
	for _, d := range deps {
		i := strings.LastIndex(d, "@")
		m[d[:i]] = d[i+1:]
	}
	data, _ := json.Marshal(map[string]any{"name": "demo", "dependencies": m})
	return string(data)
}

// missingCase is one analysis that stops on a resolve pnpm fails.
type missingCase struct {
	deps     []string // the project's set, each "name@version"
	failing  []string // names whose presence makes pnpm fail
	output   string   // what pnpm says then
	registry *countingRegistry
	address  func(srv string) string // the registry address; the server's own when nil
	parallel int
}

// runMissing runs c's analysis to its end and reads back what it recorded.
func runMissing(t *testing.T, c missingCase) (*Missing, store.AnalysisInfo) {
	t.Helper()
	st, proj, pending := newAnalysisProject(t, manifestOf(c.deps...))
	srv := c.registry.serve(t)
	address := srv.URL
	if c.address != nil {
		address = c.address(srv.URL)
	}
	settings := st.Settings()
	if c.parallel > 0 {
		settings.ResolveParallelism = c.parallel
	}
	a := &Analysis{
		Store: st, Tools: newTestToolsManager(t, st),
		Pnpm:     &outputPnpm{output: c.output, failing: c.failing},
		Trivy:    &fakeTrivy{db: map[string][]fakeFinding{}},
		Registry: &npm.Client{Registry: address, Attempts: 1},
		OSV:      quietOSV(t),
		Project:  proj, Settings: settings, Dir: pending.Path(), ID: pending.ID(),
	}
	if err := a.Run(context.Background(), func(Event) {}); err == nil {
		t.Fatal("Run succeeded, want the resolve to stop it")
	}
	info, err := st.AnalysisInfo(proj.ID, a.ID)
	if err != nil {
		t.Fatalf("AnalysisInfo: %v", err)
	}
	if info.Failure == nil || info.Failure.Step != "resolve-project" {
		t.Fatalf("Failure = %+v, want the resolve-project step", info.Failure)
	}
	if !strings.Contains(info.Failure.Message, "resolve project: pnpm install: exit status 1") {
		t.Errorf("Failure.Message = %q, want pnpm's cause as before", info.Failure.Message)
	}
	if len(info.Failure.Missing) == 0 {
		return nil, info
	}
	var m Missing
	if err := json.Unmarshal([]byte(info.Failure.Missing), &m); err != nil {
		t.Fatalf("decode missing: %v", err)
	}
	return &m, info
}

func TestNamesAPinTheRegistryListsNoVersionFor(t *testing.T) {
	reg := &countingRegistry{docs: map[string]string{
		"xlsx":   packumentOf("xlsx", "0.18.5"),
		"react":  packumentOf("react", "18.2.0"),
		"lodash": packumentOf("lodash", "4.17.21"),
	}}
	var host string
	m, _ := runMissing(t, missingCase{
		deps: []string{"xlsx@0.20.3", "react@18.2.0", "lodash@4.17.21"}, failing: []string{"xlsx"}, output: pnpm10NoVersion, registry: reg,
		address: func(srv string) string { host = strings.TrimPrefix(srv, "http://"); return srv },
	})
	want := Missing{Dependencies: []MissingDependency{{Name: "xlsx", Version: "0.20.3", Registry: host, Direct: true}}, Count: 1, Direct: 3, Offered: true}
	if m == nil || !equalMissing(*m, want) {
		t.Fatalf("missing = %+v, want %+v", m, want)
	}
}

func TestNamesAPackageTheRegistryDoesNotKnow(t *testing.T) {
	reg := &countingRegistry{docs: map[string]string{
		"react":  packumentOf("react", "18.2.0"),
		"lodash": packumentOf("lodash", "4.17.21"),
	}}
	var host string
	m, _ := runMissing(t, missingCase{
		deps: []string{"left-padd@1.3.0", "react@18.2.0", "lodash@4.17.21"}, failing: []string{"left-padd"}, output: pnpm12Unknown, registry: reg,
		address: func(srv string) string { host = strings.TrimPrefix(srv, "http://"); return srv },
	})
	want := Missing{Dependencies: []MissingDependency{{Name: "left-padd", Version: "1.3.0", Registry: host, Unknown: true, Direct: true}}, Count: 1, Direct: 3, Offered: true}
	if m == nil || !equalMissing(*m, want) {
		t.Fatalf("missing = %+v, want %+v", m, want)
	}
}

func TestRecordsTheRegistrysHostWithoutCredentials(t *testing.T) {
	reg := &countingRegistry{docs: map[string]string{
		"react":  packumentOf("react", "18.2.0"),
		"lodash": packumentOf("lodash", "4.17.21"),
	}}
	var host string
	m, info := runMissing(t, missingCase{
		deps: []string{"left-padd@1.3.0", "react@18.2.0", "lodash@4.17.21"}, failing: []string{"left-padd"}, output: pnpm12Unknown, registry: reg,
		address: func(srv string) string {
			host = strings.TrimPrefix(srv, "http://")
			return "http://alice:s3cr3t@" + host + "/"
		},
	})
	if m == nil || len(m.Dependencies) != 1 || m.Dependencies[0].Registry != host {
		t.Fatalf("missing = %+v, want left-padd on %s", m, host)
	}
	if strings.Contains(info.Failure.Missing, "s3cr3t") || strings.Contains(info.Failure.Missing, "alice") {
		t.Errorf("the record carries the credentials: %s", info.Failure.Missing)
	}
	for address, want := range map[string]string{
		"":                                      "registry.npmjs.org",
		"https://registry.npmjs.org":            "registry.npmjs.org",
		"https://bob:pw@nexus.example:8443/r/x": "nexus.example:8443",
		"://bad":                                "",
	} {
		if got := hostOf(address); got != want {
			t.Errorf("hostOf(%q) = %q, want %q", address, got, want)
		}
	}
}

func TestOffersNothingWhenTheRegistryHoldsEveryDependencyTheSetNames(t *testing.T) {
	for name, output := range map[string]string{"pnpm 10": pnpm10Range, "pnpm 12": pnpm12Range} {
		t.Run(name, func(t *testing.T) {
			reg := &countingRegistry{docs: map[string]string{
				"pad-all": packumentOf("pad-all", "1.0.0"),
				"react":   packumentOf("react", "18.2.0"),
				"lodash":  packumentOf("lodash", "4.17.21"),
			}}
			m, _ := runMissing(t, missingCase{
				deps: []string{"pad-all@1.0.0", "react@18.2.0", "lodash@4.17.21"}, failing: []string{"pad-all"}, output: output, registry: reg,
			})
			if m == nil {
				t.Fatal("no record, want the package pnpm named")
			}
			if m.Offered {
				t.Errorf("Offered = true for a dependency of a dependency, want false")
			}
			for _, d := range m.Dependencies {
				if d.Direct {
					t.Errorf("%s recorded as named by the set, want not", d.Name)
				}
			}
			if len(reg.paths) != 3 {
				t.Errorf("registry asked %v, want each of the set's 3 dependencies", reg.paths)
			}
		})
	}
}

func TestNamesThePackagePnpmAskedForAndTheOneThatAsked(t *testing.T) {
	cases := map[string]struct {
		output string
		want   MissingDependency
	}{
		"pnpm 10, a range":                {pnpm10Range, MissingDependency{Name: "left-pad", Version: "^9.0.0", AskedBy: "pad-all@1.0.0"}},
		"pnpm 12, a range":                {pnpm12Range, MissingDependency{Name: "left-pad", Version: "^9.0.0", AskedBy: "pad-all@1.0.0"}},
		"pnpm 10, an unknown package":     {pnpm10UnknownOfADependency, MissingDependency{Name: "ghost-pad", AskedBy: "pad-all@1.0.0"}},
		"pnpm 12, a pin of the set":       {pnpm12Unknown, MissingDependency{Name: "left-padd", Version: "1.3.0"}},
		"pnpm 10, a pin of the set":       {pnpm10NoVersion, MissingDependency{Name: "xlsx", Version: "0.20.3"}},
		"words that name no package":      {"Error: ERR_PNPM_FETCH_404\n", MissingDependency{}},
		"a name npm refuses":              {" ERR_PNPM_NO_MATCHING_VERSION  No matching version found for ../x@1.0.0 while fetching it from https://r.test/\n", MissingDependency{}},
		"a spec with a control character": {" ERR_PNPM_NO_MATCHING_VERSION  No matching version found for a@1\x1b[31m while fetching it from https://r.test/\n", MissingDependency{}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			n, spec, askedBy, ok := pnpmNamed(c.output)
			if ok != (c.want.Name != "") {
				t.Fatalf("ok = %v, want %v", ok, c.want.Name != "")
			}
			if n != c.want.Name || spec != c.want.Version || askedBy != c.want.AskedBy {
				t.Errorf("pnpmNamed = %q %q %q, want %q %q %q", n, spec, askedBy, c.want.Name, c.want.Version, c.want.AskedBy)
			}
		})
	}

	reg := &countingRegistry{docs: map[string]string{
		"pad-all": packumentOf("pad-all", "1.0.0"),
		"react":   packumentOf("react", "18.2.0"),
		"lodash":  packumentOf("lodash", "4.17.21"),
	}}
	var host string
	m, _ := runMissing(t, missingCase{
		deps: []string{"pad-all@1.0.0", "react@18.2.0", "lodash@4.17.21"}, failing: []string{"pad-all"}, output: pnpm12Range, registry: reg,
		address: func(srv string) string { host = strings.TrimPrefix(srv, "http://"); return srv },
	})
	want := Missing{Dependencies: []MissingDependency{{Name: "left-pad", Version: "^9.0.0", Registry: host, AskedBy: "pad-all@1.0.0"}}, Count: 1, Direct: 3}
	if m == nil || !equalMissing(*m, want) {
		t.Fatalf("missing = %+v, want %+v", m, want)
	}
}

func TestKeepsPnpmsWordsAndOffersNothingWhenTheRegistryReadFails(t *testing.T) {
	for name, status := range map[string]map[string]int{
		"a server error": {"react": http.StatusInternalServerError},
		"a refusal":      {"react": http.StatusForbidden},
	} {
		t.Run(name, func(t *testing.T) {
			reg := &countingRegistry{status: status, docs: map[string]string{
				"xlsx":   packumentOf("xlsx", "0.18.5"),
				"lodash": packumentOf("lodash", "4.17.21"),
			}}
			m, info := runMissing(t, missingCase{
				deps: []string{"xlsx@0.20.3", "react@18.2.0", "lodash@4.17.21"}, failing: []string{"xlsx"}, output: pnpm10NoVersion, registry: reg,
			})
			if m != nil || info.Failure.Missing != "" {
				t.Errorf("missing = %+v, want no record when the registry read fails", m)
			}
		})
	}
}

func TestStopsTheRegistryReadAfterItsTimeAndOffersNothing(t *testing.T) {
	defer func(d time.Duration) { missingReadTimeout = d }(missingReadTimeout)
	missingReadTimeout = 50 * time.Millisecond
	reg := &countingRegistry{block: true}
	done := make(chan *Missing, 1)
	go func() {
		m, _ := runMissing(t, missingCase{
			deps: []string{"xlsx@0.20.3", "react@18.2.0", "lodash@4.17.21"}, failing: []string{"xlsx"}, output: pnpm10NoVersion, registry: reg,
		})
		done <- m
	}()
	select {
	case m := <-done:
		if m != nil {
			t.Errorf("missing = %+v, want no record after the read's time", m)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the analysis still ran after 10s, want the read stopped at its time")
	}
}

func TestReadsAtMostTheResolveParallelismOfDocumentsAtOnce(t *testing.T) {
	deps := []string{"xlsx@0.20.3"}
	docs := map[string]string{"xlsx": packumentOf("xlsx", "0.18.5")}
	for i := range 11 {
		name := fmt.Sprintf("dep-%d", i)
		deps = append(deps, name+"@1.0.0")
		docs[name] = packumentOf(name, "1.0.0")
	}
	reg := &countingRegistry{docs: docs, hold: 40 * time.Millisecond}
	m, _ := runMissing(t, missingCase{deps: deps, failing: []string{"xlsx"}, output: pnpm10NoVersion, registry: reg, parallel: 2})
	if m == nil || m.Count != 1 {
		t.Fatalf("missing = %+v, want xlsx", m)
	}
	if len(reg.paths) != 12 {
		t.Errorf("registry asked %d documents, want 12", len(reg.paths))
	}
	if reg.most > 2 {
		t.Errorf("registry held %d requests at once, want at most 2", reg.most)
	}
}

func TestReadsOnlyTheConfiguredRegistryAfterTheNameCheck(t *testing.T) {
	reg := &countingRegistry{docs: map[string]string{
		"xlsx":         packumentOf("xlsx", "0.18.5"),
		"@scope/react": packumentOf("@scope/react", "18.2.0"),
		"lodash":       packumentOf("lodash", "4.17.21"),
	}}
	m, _ := runMissing(t, missingCase{
		deps: []string{"xlsx@0.20.3", "@scope/react@18.2.0", "lodash@4.17.21"}, failing: []string{"xlsx"}, output: pnpm10NoVersion, registry: reg,
	})
	if m == nil || m.Count != 1 {
		t.Fatalf("missing = %+v, want xlsx", m)
	}
	got := slices.Sorted(slices.Values(reg.paths))
	if want := []string{"@scope/react", "lodash", "xlsx"}; !slices.Equal(got, want) {
		t.Errorf("registry asked %v, want %v", got, want)
	}

	st, proj, pending := newAnalysisProject(t, manifestOf("xlsx@0.20.3"))
	checked := &countingRegistry{}
	srv := checked.serve(t)
	r := newMissingRun(t, &Analysis{Store: st, Project: proj, Settings: st.Settings(), Dir: pending.Path(), Registry: &npm.Client{Registry: srv.URL, Attempts: 1}})
	for _, deps := range [][]npm.Dependency{
		{{Name: "../../etc", Version: "1.0.0"}, {Name: "xlsx", Version: "0.20.3"}},
		{{Name: "xlsx", Version: "0.20.3/../../x"}},
	} {
		if got := r.findMissing(npm.Manifest{Dependencies: deps}, pnpm10NoVersion); got != nil {
			t.Errorf("findMissing(%v) = %+v, want nil", deps, got)
		}
	}
	if len(checked.paths) != 0 {
		t.Errorf("registry asked %v for a set with a name npm refuses, want nothing", checked.paths)
	}
}

func TestOffersNothingPast10OrHalfTheSet(t *testing.T) {
	cases := []struct {
		name          string
		missing, rest int
		offered       bool
	}{
		{"one of three", 1, 2, true},
		{"two of five", 2, 3, true},
		{"two of four, half the set", 2, 2, false},
		{"one of one", 1, 0, false},
		{"ten of twenty-one", 10, 11, true},
		{"eleven of twenty-four", 11, 13, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var deps, failing []string
			docs := map[string]string{}
			for i := range c.missing {
				name := fmt.Sprintf("gone-%02d", i)
				deps, failing = append(deps, name+"@1.0.0"), append(failing, name)
			}
			for i := range c.rest {
				name := fmt.Sprintf("held-%02d", i)
				deps = append(deps, name+"@1.0.0")
				docs[name] = packumentOf(name, "1.0.0")
			}
			reg := &countingRegistry{docs: docs}
			m, _ := runMissing(t, missingCase{deps: deps, failing: failing, output: pnpm12Unknown, registry: reg})
			if m == nil || m.Count != c.missing || m.Direct != c.missing+c.rest {
				t.Fatalf("missing = %+v, want %d of %d", m, c.missing, c.missing+c.rest)
			}
			if m.Offered != c.offered {
				t.Errorf("Offered = %v, want %v", m.Offered, c.offered)
			}
		})
	}
}

func TestRecordsAtMost50AndCountsTheRest(t *testing.T) {
	var deps []string
	for i := range 60 {
		deps = append(deps, fmt.Sprintf("gone-%02d@1.0.0", i))
	}
	m, _ := runMissing(t, missingCase{deps: deps, failing: []string{"gone-00"}, output: pnpm12Unknown, registry: &countingRegistry{}})
	if m == nil || len(m.Dependencies) != 50 || m.Count != 60 || m.Direct != 60 || m.Offered {
		t.Fatalf("missing = %d recorded, count %d, direct %d, offered %v; want 50, 60, 60, false", len(m.Dependencies), m.Count, m.Direct, m.Offered)
	}
	if m.Dependencies[0].Name != "gone-00" || m.Dependencies[49].Name != "gone-49" {
		t.Errorf("recorded %s to %s, want gone-00 to gone-49 by name", m.Dependencies[0].Name, m.Dependencies[49].Name)
	}
}

func TestKeepsTheAddsBackToCheckAndMakesNoOffer(t *testing.T) {
	st, proj, pending := newAnalysisProject(t, manifestOf("xlsx@0.20.3", "react@18.2.0", "lodash@4.17.21"))
	reg := &countingRegistry{docs: map[string]string{
		"xlsx":   packumentOf("xlsx", "0.18.5"),
		"react":  packumentOf("react", "18.2.0"),
		"lodash": packumentOf("lodash", "4.17.21"),
	}}
	srv := reg.serve(t)
	r := newMissingRun(t, &Analysis{
		Store: st, Project: proj, Settings: st.Settings(), Dir: pending.Path(), Add: &Add{},
		Registry: &npm.Client{Registry: srv.URL, Attempts: 1},
		OSV:      quietOSV(t),
	})
	m := r.findMissing(npm.Manifest{Dependencies: []npm.Dependency{
		{Name: "xlsx", Version: "0.20.3"}, {Name: "react", Version: "18.2.0"}, {Name: "lodash", Version: "4.17.21"},
	}}, pnpm10NoVersion)
	if m == nil || m.Count != 1 || m.Dependencies[0].Name != "xlsx" {
		t.Fatalf("missing = %+v, want xlsx named", m)
	}
	if m.Offered {
		t.Error("Offered = true for an add's analysis, want false")
	}
}

// newMissingRun is a run of a, outside Run, for findMissing alone.
func newMissingRun(t *testing.T, a *Analysis) *run {
	t.Helper()
	logFile, err := os.Create(filepath.Join(t.TempDir(), "log.txt"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { logFile.Close() })
	return &run{
		stepLog: stepLog{ctx: context.Background(), root: a.Store.Root(), emit: func(Event) {}, logFile: logFile},
		a:       a,
		result:  &Result{},
	}
}

func equalMissing(a, b Missing) bool {
	return a.Count == b.Count && a.Direct == b.Direct && a.Offered == b.Offered && slices.Equal(a.Dependencies, b.Dependencies)
}

var xlsxLeftOut = []MissingDependency{{Name: "xlsx", Version: "0.20.3", Registry: "registry.npmjs.org", Direct: true}}

func TestResolvesAndScansTheSetWithoutTheLeftOutDependency(t *testing.T) {
	st, proj, pending := newAnalysisProject(t, manifestOf("xlsx@0.20.3", "react@18.2.0", "lodash@4.17.21"))
	reg := &countingRegistry{docs: map[string]string{"react": packumentOf("react", "18.2.0"), "lodash": packumentOf("lodash", "4.17.21")}}
	srv := reg.serve(t)
	pnpm := &outputPnpm{output: pnpm10NoVersion, failing: []string{"xlsx"}}
	trivy := &fakeTrivy{db: map[string][]fakeFinding{}}
	a := &Analysis{
		Store: st, Tools: newTestToolsManager(t, st), Pnpm: pnpm, Trivy: trivy,
		Registry: &npm.Client{Registry: srv.URL, Attempts: 1},
		OSV:      quietOSV(t),
		Project:  proj, Settings: st.Settings(), Dir: pending.Path(), ID: pending.ID(), Without: xlsxLeftOut,
	}
	if err := a.Run(context.Background(), func(Event) {}); err != nil {
		t.Fatalf("Run: %v, want the set without xlsx resolved", err)
	}
	if len(pnpm.manifests) == 0 {
		t.Fatal("pnpm never ran")
	}
	for _, m := range pnpm.manifests {
		if strings.Contains(m, "xlsx") {
			t.Errorf("pnpm read %s, want no xlsx", m)
		}
	}
	var result Result
	if err := st.ReadJSON(filepath.Join(strings.TrimSuffix(a.Dir, ".tmp"), "ranking.json"), &result); err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, d := range result.Dependencies {
		names = append(names, d.Name)
	}
	if slices.Sort(names); !slices.Equal(names, []string{"lodash", "react"}) {
		t.Errorf("ranked %v, want lodash and react", names)
	}
	if slices.Contains(reg.paths, "xlsx") {
		t.Errorf("registry asked for xlsx: %v", reg.paths)
	}
}

func TestRecordsEachLeftOutDependencyWithItsHost(t *testing.T) {
	st, proj, pending := newAnalysisProject(t, manifestOf("xlsx@0.20.3", "left-padd@1.3.0", "react@18.2.0", "lodash@4.17.21", "zod@3.23.8"))
	without := []MissingDependency{
		{Name: "left-padd", Version: "1.3.0", Registry: "nexus.example:8443", Unknown: true, Direct: true},
		{Name: "xlsx", Version: "0.20.3", Registry: "nexus.example:8443", Direct: true},
	}
	a := &Analysis{
		Store: st, Tools: newTestToolsManager(t, st), Pnpm: &fakePnpm{}, Trivy: &fakeTrivy{db: map[string][]fakeFinding{}},
		Registry: &npm.Client{Registry: registryServer(t, nil).URL, Attempts: 1},
		OSV:      quietOSV(t),
		Project:  proj, Settings: st.Settings(), Dir: pending.Path(), ID: pending.ID(), Without: without,
	}
	if err := a.Run(context.Background(), func(Event) {}); err != nil {
		t.Fatalf("Run: %v", err)
	}
	var result Result
	if err := st.ReadJSON(filepath.Join(strings.TrimSuffix(a.Dir, ".tmp"), "ranking.json"), &result); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(result.Without, without) {
		t.Errorf("Without = %+v, want %+v", result.Without, without)
	}
}

// missingFixture is a project of five dependencies whose earlier analysis
// stopped on xlsx, which the registry lacks.
type missingFixture struct {
	svc     *Service
	st      *store.Store
	project store.Project
	failed  string // the analysis that stopped on xlsx
}

const missingProject = `{"name":"shop","dependencies":{"xlsx":"0.20.3","react":"18.2.0","lodash":"4.17.21","zod":"3.23.8","dayjs":"1.11.13"}}`

func newMissingFixture(t *testing.T) missingFixture {
	t.Helper()
	svc, st := newTestService(t)
	p, err := st.CreateProject("shop", []byte(missingProject))
	if err != nil {
		t.Fatal(err)
	}
	f := missingFixture{svc: svc, st: st, project: p, failed: "20261201T100000Z"}
	f.writeAnalysis(t, f.failed, "failed", `{"dependencies":[{"name":"xlsx","version":"0.20.3","registry":"registry.npmjs.org","direct":true}],"count":1,"direct":5,"offered":true}`, "")
	return f
}

// writeAnalysis writes an ended analysis as the store keeps it: missing
// goes to status.json, without to without.json, each when not empty.
func (f missingFixture) writeAnalysis(t *testing.T, id, state, missing, without string) {
	t.Helper()
	dir := filepath.Join(f.project.Dir, "analyses", id)
	if err := os.MkdirAll(dir, 0o770); err != nil {
		t.Fatal(err)
	}
	status := `{"state":"` + state + `","steps":[{"name":"resolve-project","state":"` + state + `","error":"resolve project: pnpm install: exit status 1"}]`
	if missing != "" {
		status += `,"missing":` + missing
	}
	if err := os.WriteFile(filepath.Join(dir, "status.json"), []byte(status+"}"), 0o664); err != nil {
		t.Fatal(err)
	}
	if without != "" {
		if err := os.WriteFile(filepath.Join(dir, "without.json"), []byte(without), 0o664); err != nil {
			t.Fatal(err)
		}
	}
}

// submitted records the left-out list each queued analysis holds as it is
// submitted, read from its pending directory.
func (f missingFixture) submitted(t *testing.T) *[][]MissingDependency {
	t.Helper()
	var got [][]MissingDependency
	f.svc.beforeSubmit = func(dir string) {
		raw, err := os.ReadFile(filepath.Join(dir, "without.json"))
		if errors.Is(err, os.ErrNotExist) {
			got = append(got, nil)
			return
		}
		var list []MissingDependency
		if err != nil || json.Unmarshal(raw, &list) != nil {
			t.Errorf("without.json unreadable at submit: %v", err)
		}
		got = append(got, list)
	}
	return &got
}

func (f missingFixture) analyses(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(f.project.Dir, "analyses"))
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, e := range entries {
		ids = append(ids, e.Name())
	}
	return ids
}

func TestRefusesToLeaveOutADependencyTheRetriedAnalysisDidNotFindMissing(t *testing.T) {
	f := newMissingFixture(t)
	f.writeAnalysis(t, "20261201T110000Z", "failed", `{"dependencies":[{"name":"zod","version":"3.23.8","registry":"registry.npmjs.org","direct":true},{"name":"react","version":"18.2.0","registry":"registry.npmjs.org","direct":true},{"name":"dayjs","version":"1.11.13","registry":"registry.npmjs.org","direct":true}],"count":3,"direct":5,"offered":true}`, "")
	f.writeAnalysis(t, "20261201T120000Z", "failed", `{"dependencies":[{"name":"left-pad","version":"^9.0.0","registry":"registry.npmjs.org","direct":false,"askedBy":"pad-all@1.0.0"}],"count":1,"direct":5,"offered":false}`, "")
	before := f.analyses(t)
	cases := []struct {
		name, retry string
		names       []string
		cause       string
	}{
		{"a name the record does not hold", f.failed, []string{"react"}, "did not find react missing"},
		{"a name npm refuses", f.failed, []string{"../x"}, "a name npm refuses"},
		{"a record claiming an offer past half the set", "20261201T110000Z", []string{"zod"}, "did not find zod missing"},
		{"a dependency of a dependency", "20261201T120000Z", []string{"left-pad"}, "did not find left-pad missing"},
		{"no retried analysis", "", []string{"xlsx"}, "names the analysis it retries"},
		{"no name", f.failed, []string{}, "names at least one dependency"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := f.svc.AnalyseWithout(f.project.ID, c.retry, c.names)
			if !errors.Is(err, ErrWithout) || !strings.Contains(err.Error(), c.cause) {
				t.Errorf("err = %v, want %q", err, c.cause)
			}
		})
	}
	if after := f.analyses(t); !slices.Equal(before, after) {
		t.Errorf("analyses %v after the refusals, want %v: nothing queued", after, before)
	}
}

func TestRefusesMoreThan10OrHalfTheSetWithTheCause(t *testing.T) {
	f := newMissingFixture(t)
	f.writeAnalysis(t, "20261201T110000Z", "failed",
		`{"dependencies":[{"name":"zod","version":"3.23.8","registry":"registry.npmjs.org","direct":true}],"count":1,"direct":5,"offered":true}`,
		`[{"name":"xlsx","version":"0.20.3","registry":"registry.npmjs.org","direct":true},{"name":"dayjs","version":"1.11.13","registry":"registry.npmjs.org","direct":true}]`)
	var eleven []string
	for i := range 11 {
		eleven = append(eleven, fmt.Sprintf("dep-%d", i))
	}
	before := f.analyses(t)
	for name, c := range map[string]struct {
		retry string
		names []string
		cause string
	}{
		"eleven names":                        {f.failed, eleven, "at most 10 dependencies can be left out"},
		"three of five with the earlier ones": {"20261201T110000Z", []string{"zod"}, "fewer than half of the 5 dependencies the set names"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := f.svc.AnalyseWithout(f.project.ID, c.retry, c.names)
			if !errors.Is(err, ErrWithout) || !strings.Contains(err.Error(), c.cause) {
				t.Errorf("err = %v, want %q", err, c.cause)
			}
		})
	}
	if after := f.analyses(t); !slices.Equal(before, after) {
		t.Errorf("analyses %v after the refusals, want %v", after, before)
	}
}

func TestWritesTheLeftOutListWholeBeforeTheJobStarts(t *testing.T) {
	f := newMissingFixture(t)
	got := f.submitted(t)
	info, err := f.svc.AnalyseWithout(f.project.ID, f.failed, []string{"xlsx"})
	if err != nil {
		t.Fatalf("AnalyseWithout: %v", err)
	}
	waitForTerminal(t, f.svc, f.project.ID, "analysis", info.ID)
	if len(*got) != 1 || !slices.Equal((*got)[0], xlsxLeftOut) {
		t.Fatalf("without.json at submit = %+v, want %+v", *got, xlsxLeftOut)
	}
	ended, err := f.st.AnalysisInfo(f.project.ID, info.ID)
	if err != nil {
		t.Fatal(err)
	}
	var kept []MissingDependency
	if err := json.Unmarshal(ended.Without, &kept); err != nil || !slices.Equal(kept, xlsxLeftOut) {
		t.Errorf("kept without.json = %s (%v), want xlsx", ended.Without, err)
	}
}

func TestKeepsTheProjectsStoredFilesByteForByte(t *testing.T) {
	f := newMissingFixture(t)
	hashes := func() map[string]string {
		out := map[string]string{}
		err := filepath.WalkDir(f.project.Dir, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(f.project.Dir, path)
			if d.IsDir() && (rel == "analyses" || rel == "exports") {
				return filepath.SkipDir
			}
			if !d.IsDir() {
				data, rerr := os.ReadFile(path)
				if rerr != nil {
					return rerr
				}
				out[rel] = fmt.Sprintf("%x", sha256.Sum256(data))
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	before := hashes()
	info, err := f.svc.AnalyseWithout(f.project.ID, f.failed, []string{"xlsx"})
	if err != nil {
		t.Fatalf("AnalyseWithout: %v", err)
	}
	waitForTerminal(t, f.svc, f.project.ID, "analysis", info.ID)
	if after := hashes(); !maps.Equal(before, after) {
		t.Errorf("the project's files changed:\nbefore %v\nafter  %v", before, after)
	}
	if _, ok := before["package.json"]; !ok {
		t.Fatal("the walk missed package.json")
	}
}

func TestRetriesAnAnalysisWithTheSameDependenciesLeftOut(t *testing.T) {
	f := newMissingFixture(t)
	f.writeAnalysis(t, "20261201T110000Z", "cancelled", "", `[{"name":"xlsx","version":"0.20.3","registry":"registry.npmjs.org","direct":true}]`)
	got := f.submitted(t)
	info, err := f.svc.RetryAnalysis(f.project.ID, "20261201T110000Z")
	if err != nil {
		t.Fatalf("RetryAnalysis: %v", err)
	}
	waitForTerminal(t, f.svc, f.project.ID, "analysis", info.ID)
	if len(*got) != 1 || !slices.Equal((*got)[0], xlsxLeftOut) {
		t.Fatalf("without.json at submit = %+v, want %+v", *got, xlsxLeftOut)
	}
}

func TestStartsAnUpdateFromNewFilesWithNoneLeftOut(t *testing.T) {
	f := newMissingFixture(t)
	f.writeAnalysis(t, "20261201T110000Z", "failed", "", `[{"name":"xlsx","version":"0.20.3","registry":"registry.npmjs.org","direct":true}]`)
	got := f.submitted(t)
	info, err := f.svc.QueueAnalysis(f.project.ID)
	if err != nil {
		t.Fatalf("QueueAnalysis: %v", err)
	}
	waitForTerminal(t, f.svc, f.project.ID, "analysis", info.ID)
	if len(*got) != 1 || (*got)[0] != nil {
		t.Fatalf("without.json at submit = %+v, want none", *got)
	}
}

func TestAsksAReasonBeforeExportingAnAnalysisThatLeftADependencyOut(t *testing.T) {
	r := Result{
		Dependencies: []DependencyResult{{Name: "react", Current: "18.2.0", Candidates: []Candidate{{Version: "18.3.1"}}}},
		Without:      xlsxLeftOut,
	}
	svc, p, id := doneNpmAnalysis(t, r)
	for _, req := range []ExportRequest{
		{Selection: map[string][]string{"react": {"18.3.1"}}},
		{IncludeProject: true},
	} {
		_, queueErr := svc.QueueExport(p.ID, id, req)
		check, checkErr := svc.CheckExport(p.ID, id, req)
		var invalid *ErrInvalidReasons
		if !errors.As(queueErr, &invalid) || !slices.Equal(invalid.Problems, []string{"xlsx 0.20.3 is not on registry.npmjs.org and needs a reason"}) {
			t.Errorf("QueueExport(%+v) = %v, want it refused for want of xlsx's reason", req, queueErr)
		}
		want := []ReasonNeed{{Kind: MissingReason, Dependencies: []string{"xlsx"}, Version: "0.20.3"}}
		if checkErr != nil || check.Ready() || !reflect.DeepEqual(check.Needs, want) {
			t.Errorf("CheckExport(%+v) = %+v, %v, want the need %+v and Seal closed", req, check.Needs, checkErr, want)
		}
	}
	if entries, _ := os.ReadDir(filepath.Join(p.Dir, "exports")); len(entries) != 0 {
		t.Errorf("exports holds %d entries, want none", len(entries))
	}
}

func TestLeavesNothingOutWhenTheSetPinsAnotherVersion(t *testing.T) {
	st, proj, pending := newAnalysisProject(t, manifestOf("xlsx@0.21.0", "react@18.2.0", "lodash@4.17.21"))
	pnpm := &outputPnpm{}
	a := &Analysis{
		Store: st, Tools: newTestToolsManager(t, st), Pnpm: pnpm, Trivy: &fakeTrivy{db: map[string][]fakeFinding{}},
		Registry: &npm.Client{Registry: registryServer(t, nil).URL, Attempts: 1},
		OSV:      quietOSV(t),
		Project:  proj, Settings: st.Settings(), Dir: pending.Path(), ID: pending.ID(), Without: xlsxLeftOut,
	}
	if err := a.Run(context.Background(), func(Event) {}); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(pnpm.manifests) == 0 || !strings.Contains(pnpm.manifests[0], `"xlsx"`) || !strings.Contains(pnpm.manifests[0], "0.21.0") {
		t.Errorf("the project resolve read %v, want xlsx 0.21.0 in it", pnpm.manifests)
	}
	var result Result
	if err := st.ReadJSON(filepath.Join(strings.TrimSuffix(a.Dir, ".tmp"), "ranking.json"), &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Without) != 0 {
		t.Errorf("Without = %+v, want none: the set pins xlsx 0.21.0, not the 0.20.3 left out", result.Without)
	}
	if !slices.ContainsFunc(result.Dependencies, func(d DependencyResult) bool { return d.Name == "xlsx" }) {
		t.Errorf("ranked %+v, want xlsx among them", result.Dependencies)
	}
}

// moveXlsx pins xlsx at 0.21.0 in f's stored package.json, as a new file
// would, so the set no longer pins the 0.20.3 the earlier analyses found
// missing.
func (f missingFixture) moveXlsx(t *testing.T) {
	t.Helper()
	moved := strings.Replace(missingProject, `"xlsx":"0.20.3"`, `"xlsx":"0.21.0"`, 1)
	if err := os.WriteFile(filepath.Join(f.project.Dir, "package.json"), []byte(moved), 0o664); err != nil {
		t.Fatal(err)
	}
}

func TestLeavesNothingOutWhenTheSetNoLongerPinsTheLeftOutVersion(t *testing.T) {
	f := newMissingFixture(t)
	f.writeAnalysis(t, "20261201T110000Z", "cancelled", "", `[{"name":"xlsx","version":"0.20.3","registry":"registry.npmjs.org","direct":true}]`)
	f.moveXlsx(t)
	got := f.submitted(t)
	info, err := f.svc.RetryAnalysis(f.project.ID, "20261201T110000Z")
	if err != nil {
		t.Fatalf("RetryAnalysis: %v", err)
	}
	waitForTerminal(t, f.svc, f.project.ID, "analysis", info.ID)
	if len(*got) != 1 || (*got)[0] != nil {
		t.Fatalf("without.json at submit = %+v, want none: the set pins xlsx 0.21.0", *got)
	}
}

func TestRefusesToLeaveOutAVersionTheSetNoLongerPins(t *testing.T) {
	f := newMissingFixture(t)
	f.writeAnalysis(t, "20261201T110000Z", "failed", "", `[{"name":"xlsx","version":"0.20.3","registry":"registry.npmjs.org","direct":true}]`)
	f.moveXlsx(t)
	before := f.analyses(t)
	for _, retry := range []string{f.failed, "20261201T110000Z"} {
		_, err := f.svc.AnalyseWithout(f.project.ID, retry, []string{"xlsx"})
		if !errors.Is(err, ErrWithout) || !strings.Contains(fmt.Sprint(err), "the set no longer pins xlsx 0.20.3") {
			t.Errorf("AnalyseWithout(%s) = %v, want it refused: the set pins xlsx 0.21.0", retry, err)
		}
	}
	if after := f.analyses(t); !slices.Equal(before, after) {
		t.Errorf("analyses %v after the refusals, want %v: nothing queued", after, before)
	}
}

func TestRefusesARetryThatLeavesOutHalfTheSetOrMoreWithTheCause(t *testing.T) {
	f := newMissingFixture(t)
	f.writeAnalysis(t, "20261201T110000Z", "cancelled", "",
		`[{"name":"dayjs","version":"1.11.13","registry":"registry.npmjs.org","direct":true},{"name":"xlsx","version":"0.20.3","registry":"registry.npmjs.org","direct":true}]`)
	shrunk := `{"name":"shop","dependencies":{"xlsx":"0.20.3","react":"18.2.0","dayjs":"1.11.13"}}`
	if err := os.WriteFile(filepath.Join(f.project.Dir, "package.json"), []byte(shrunk), 0o664); err != nil {
		t.Fatal(err)
	}
	before := f.analyses(t)
	_, err := f.svc.RetryAnalysis(f.project.ID, "20261201T110000Z")
	if !errors.Is(err, ErrWithout) || !strings.Contains(fmt.Sprint(err), "fewer than half of the 3 dependencies the set names") {
		t.Errorf("RetryAnalysis = %v, want it refused: two of three left out", err)
	}
	if after := f.analyses(t); !slices.Equal(before, after) {
		t.Errorf("analyses %v after the refusal, want %v: nothing queued", after, before)
	}
}

func TestRefusesToLeaveOutADependencyOfAStoppedAdd(t *testing.T) {
	f := newMissingFixture(t)
	crossing(t, f.project, "20261201T110000Z", &Add{Packages: zod()})
	stopped(t, f.project, "20261201T110000Z", store.Failed)
	before := f.analyses(t)
	_, err := f.svc.AnalyseWithout(f.project.ID, "20261201T110000Z", []string{"zod"})
	if !errors.Is(err, ErrWithout) || !strings.Contains(fmt.Sprint(err), "is an add, which goes back to Check") {
		t.Errorf("AnalyseWithout = %v, want it refused: an add goes back to Check", err)
	}
	if after := f.analyses(t); !slices.Equal(before, after) {
		t.Errorf("analyses %v after the refusal, want %v: nothing queued", after, before)
	}
}

func TestRefusesARetryWhoseStoredLeftOutListBreaksItsBounds(t *testing.T) {
	var eleven []string
	for i := range 11 {
		eleven = append(eleven, fmt.Sprintf(`{"name":"dep-%d","version":"1.0.0","registry":"registry.npmjs.org","direct":true}`, i))
	}
	for name, without := range map[string]string{
		"an entry the set does not name": `[{"name":"xlsx","version":"0.20.3","registry":"registry.npmjs.org","direct":false}]`,
		"a range version":                `[{"name":"xlsx","version":"^0.20.3","registry":"registry.npmjs.org","direct":true}]`,
		"eleven entries":                 "[" + strings.Join(eleven, ",") + "]",
	} {
		t.Run(name, func(t *testing.T) {
			f := newMissingFixture(t)
			f.writeAnalysis(t, "20261201T110000Z", "cancelled", "", without)
			before := f.analyses(t)
			_, err := f.svc.RetryAnalysis(f.project.ID, "20261201T110000Z")
			if !errors.Is(err, ErrWithout) {
				t.Errorf("RetryAnalysis = %v, want it refused: the stored list breaks its bounds", err)
			}
			if after := f.analyses(t); !slices.Equal(before, after) {
				t.Errorf("analyses %v after the refusal, want %v: nothing queued", after, before)
			}
		})
	}
}

func TestCountsTheAddsPackagesInTheHalfTheSetBound(t *testing.T) {
	f := newMissingFixture(t)
	three := `{"name":"shop","dependencies":{"xlsx":"0.20.3","react":"18.2.0","dayjs":"1.11.13"}}`
	if err := os.WriteFile(filepath.Join(f.project.Dir, "package.json"), []byte(three), 0o664); err != nil {
		t.Fatal(err)
	}
	crossing(t, f.project, "20261130T100000Z", &Add{Packages: []Pin{{"lodash", "4.17.21"}, {"zod", "3.23.8"}}})
	f.writeAnalysis(t, "20261201T110000Z", "failed",
		`{"dependencies":[{"name":"dayjs","version":"1.11.13","registry":"registry.npmjs.org","direct":true},{"name":"xlsx","version":"0.20.3","registry":"registry.npmjs.org","direct":true}],"count":2,"direct":5,"offered":true}`, "")
	got := f.submitted(t)
	info, err := f.svc.AnalyseWithout(f.project.ID, "20261201T110000Z", []string{"dayjs", "xlsx"})
	if err != nil {
		t.Fatalf("AnalyseWithout = %v, want two of the five the file and the add name taken", err)
	}
	waitForTerminal(t, f.svc, f.project.ID, "analysis", info.ID)
	if len(*got) != 1 || len((*got)[0]) != 2 {
		t.Errorf("without.json at submit = %+v, want dayjs and xlsx", *got)
	}
}

func TestTakesTheRecordsVersionOverAStaleLeftOutOne(t *testing.T) {
	f := newMissingFixture(t)
	f.moveXlsx(t)
	f.writeAnalysis(t, "20261201T110000Z", "failed",
		`{"dependencies":[{"name":"xlsx","version":"0.21.0","registry":"registry.npmjs.org","direct":true}],"count":1,"direct":5,"offered":true}`,
		`[{"name":"xlsx","version":"0.20.3","registry":"registry.npmjs.org","direct":true}]`)
	got := f.submitted(t)
	info, err := f.svc.AnalyseWithout(f.project.ID, "20261201T110000Z", []string{"xlsx"})
	if err != nil {
		t.Fatalf("AnalyseWithout = %v, want xlsx 0.21.0 taken from the record", err)
	}
	waitForTerminal(t, f.svc, f.project.ID, "analysis", info.ID)
	want := []MissingDependency{{Name: "xlsx", Version: "0.21.0", Registry: "registry.npmjs.org", Direct: true}}
	if len(*got) != 1 || !slices.Equal((*got)[0], want) {
		t.Errorf("without.json at submit = %+v, want %+v", *got, want)
	}
}

// uv's words, captured with uv 0.13.10 ("uv pip compile" against a local
// simple index): gamma 1.0.0 asks beta==2.0.0, which the index lists at
// 1.0.0 only; alpha 1.0.0 asks ghost==1.2.3, which the index does not know.
const (
	uvNoVersion = "error: No solution found when resolving dependencies\n" +
		"  cause: Because there is no version of beta==2.0.0 and all versions of gamma depend on beta==2.0.0, we can conclude that all versions of gamma cannot be used.\n" +
		"         And because you require gamma==1.0.0, we can conclude that your requirements are unsatisfiable.\n"
	uvNotFound = "error: No solution found when resolving dependencies\n" +
		"  cause: Because ghost was not found in the package registry and all versions of alpha depend on ghost==1.2.3, we can conclude that all versions of alpha cannot be used.\n" +
		"         And because you require alpha==1.0.0, we can conclude that your requirements are unsatisfiable.\n"
)

// uvStops runs a pip analysis pinning alpha and gamma, which uv stops on
// with output, and reads back what status.json recorded.
func uvStops(t *testing.T, output string) (*Missing, string) {
	t.Helper()
	ix := piptest.NewIndex(t)
	for _, name := range []string{"alpha", "gamma"} {
		ix.Add(piptest.Dist{Name: name, Version: "1.0.0", Tag: "py3-none-any", Uploaded: released})
	}
	a, st := newPipAnalysis(t, ix.URL, store.DefaultPipTarget, reqFile("requirements.txt", "alpha==1.0.0\ngamma==1.0.0\n"))
	a.Uv = &fakeUv{output: output, err: errors.New("uv pip compile: exit status 1")}
	if err := a.Run(context.Background(), func(Event) {}); err == nil {
		t.Fatal("Run succeeded, want uv to stop it")
	}
	status, _ := readStatus(t, st, a)
	return status.Missing, hostOfURL(t, ix.URL)
}

func TestNamesThePackageUvFoundNoVersionOf(t *testing.T) {
	if name, version, ok := uvNamed(uvNoVersion); name != "beta" || version != "2.0.0" || !ok {
		t.Errorf("uvNamed = %q, %q, %v, want beta 2.0.0", name, version, ok)
	}
	m, host := uvStops(t, uvNoVersion)
	want := &Missing{Dependencies: []MissingDependency{{Name: "beta", Version: "2.0.0", Registry: host}}, Count: 1, Direct: 2}
	if !reflect.DeepEqual(m, want) {
		t.Errorf("missing = %+v, want %+v, with no offer", m, want)
	}
}

func TestNamesAPackageUvDidNotFindOnTheIndex(t *testing.T) {
	if name, version, ok := uvNamed(uvNotFound); name != "ghost" || version != "1.2.3" || !ok {
		t.Errorf("uvNamed = %q, %q, %v, want ghost 1.2.3", name, version, ok)
	}
	if _, _, ok := uvNamed("error: No solution found when resolving dependencies\n  cause: Because ../x was not found in the package registry\n"); ok {
		t.Error("uvNamed took a name pip refuses")
	}
	m, host := uvStops(t, uvNotFound)
	want := &Missing{Dependencies: []MissingDependency{{Name: "ghost", Version: "1.2.3", Registry: host, Unknown: true}}, Count: 1, Direct: 2}
	if !reflect.DeepEqual(m, want) {
		t.Errorf("missing = %+v, want %+v, with no offer", m, want)
	}
}

// pipMissingFixture is a pip project of three pins whose analysis
// 20261201T100000Z found ghost 1.0.0 not on the index, under an offer.
func pipMissingFixture(t *testing.T) missingFixture {
	t.Helper()
	svc, st := newTestService(t)
	t.Cleanup(holdWorker(t, svc))
	svc.SetPip(&fakeUv{}, &pip.Client{Index: "http://127.0.0.1:1/simple/"})
	p, err := st.CreatePipProject("tools", []store.RequirementsFile{reqFile("requirements.txt", "ghost==1.0.0\nnumpy==1.0.0\nrequests==1.0.0\n")}, store.DefaultPipTarget)
	if err != nil {
		t.Fatal(err)
	}
	f := missingFixture{svc: svc, st: st, project: p, failed: "20261201T100000Z"}
	f.writeAnalysis(t, f.failed, "done", "", "")
	result := `{"target":{},"files":["requirements.txt"],"packages":[],"blocking":[],"warnings":[],` +
		`"missing":{"dependencies":[{"name":"ghost","version":"1.0.0","registry":"pypi.org","unknown":true,"direct":true}],"count":1,"direct":3,"offered":true}}`
	if err := os.WriteFile(filepath.Join(p.Dir, "analyses", f.failed, "pip-result.json"), []byte(result), 0o664); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestQueuesAPipAnalysisWithoutAPinTheRetriedOneFoundMissing(t *testing.T) {
	f := pipMissingFixture(t)
	got := f.submitted(t)
	if _, err := f.svc.AnalyseWithout(f.project.ID, f.failed, []string{"ghost"}); err != nil {
		t.Fatalf("AnalyseWithout: %v", err)
	}
	if len(*got) != 1 || !slices.Equal((*got)[0], ghostLeftOut) {
		t.Errorf("without.json at submit = %+v, want %+v", *got, ghostLeftOut)
	}
}

func TestRefusesAPipPinTheRetriedAnalysisDidNotFindMissing(t *testing.T) {
	f := pipMissingFixture(t)
	before := f.analyses(t)
	for name, c := range map[string]struct {
		names []string
		cause string
	}{
		"a pin the index holds": {[]string{"numpy"}, "did not find numpy missing"},
		"a name pip refuses":    {[]string{"../x"}, "a name pip refuses"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := f.svc.AnalyseWithout(f.project.ID, f.failed, c.names)
			if !errors.Is(err, ErrWithout) || !strings.Contains(fmt.Sprint(err), c.cause) {
				t.Errorf("err = %v, want %q", err, c.cause)
			}
		})
	}
	if after := f.analyses(t); !slices.Equal(before, after) {
		t.Errorf("analyses %v after the refusals, want %v: nothing queued", after, before)
	}
}

func TestAsksAReasonBeforeExportingAPipAnalysisThatLeftAPinOut(t *testing.T) {
	f := pipMissingFixture(t)
	result := `{"target":{},"files":["requirements.txt"],"packages":[{"name":"numpy","version":"1.0.0","files":["requirements.txt"],"cves":[],` +
		`"wheel":{"file":"numpy-1.0.0-py3-none-any.whl","url":"https://files.example/numpy-1.0.0-py3-none-any.whl","sha256":"` + strings.Repeat("a", 64) + `","size":1}}],"blocking":[],"warnings":[],` +
		`"without":[{"name":"ghost","version":"1.0.0","registry":"pypi.org","unknown":true,"direct":true}]}`
	if err := os.WriteFile(filepath.Join(f.project.Dir, "analyses", f.failed, "pip-result.json"), []byte(result), 0o664); err != nil {
		t.Fatal(err)
	}
	_, queueErr := f.svc.QueueExport(f.project.ID, f.failed, ExportRequest{})
	check, checkErr := f.svc.CheckExport(f.project.ID, f.failed, ExportRequest{})
	var invalid *ErrInvalidReasons
	if !errors.As(queueErr, &invalid) || !slices.Equal(invalid.Problems, []string{"ghost 1.0.0 is not on pypi.org and needs a reason"}) {
		t.Errorf("QueueExport = %v, want it refused for want of ghost's reason", queueErr)
	}
	want := []ReasonNeed{{Kind: MissingReason, Dependencies: []string{"ghost"}, Version: "1.0.0"}}
	if checkErr != nil || check.Ready() || !reflect.DeepEqual(check.Needs, want) {
		t.Errorf("CheckExport = %+v, %v, want the need %+v and Seal closed", check.Needs, checkErr, want)
	}
}

func TestOffersNothingWhenTheCarriedListBringsTheLeftOutToHalfTheSet(t *testing.T) {
	st, proj, pending := newAnalysisProject(t, manifestOf("xlsx@0.20.3", "react@18.2.0", "lodash@4.17.21", "ghost@1.0.0"))
	reg := &countingRegistry{docs: map[string]string{
		"xlsx":   packumentOf("xlsx", "0.18.5"),
		"react":  packumentOf("react", "18.2.0"),
		"lodash": packumentOf("lodash", "4.17.21"),
	}}
	srv := reg.serve(t)
	r := newMissingRun(t, &Analysis{
		Store: st, Project: proj, Settings: st.Settings(), Dir: pending.Path(),
		Registry: &npm.Client{Registry: srv.URL, Attempts: 1},
		OSV:      quietOSV(t),
	})
	r.result.Without = []MissingDependency{{Name: "ghost", Version: "1.0.0", Registry: "registry.npmjs.org", Direct: true}}
	m := r.findMissing(npm.Manifest{Dependencies: []npm.Dependency{
		{Name: "xlsx", Version: "0.20.3"}, {Name: "react", Version: "18.2.0"}, {Name: "lodash", Version: "4.17.21"},
	}}, pnpm10NoVersion)
	if m == nil || m.Count != 1 || m.Dependencies[0].Name != "xlsx" {
		t.Fatalf("missing = %+v, want xlsx named", m)
	}
	if m.Direct != 4 || m.Offered {
		t.Errorf("direct %d, offered %v; want 4, false: ghost carried and xlsx make half of the four", m.Direct, m.Offered)
	}
}

func TestRefusesToLeaveOutAPipVersionTheSetNoLongerPins(t *testing.T) {
	f := pipMissingFixture(t)
	if err := os.WriteFile(filepath.Join(f.project.Dir, "requirements", "requirements.txt"), []byte("ghost==2.0.0\nnumpy==1.0.0\nrequests==1.0.0\n"), 0o664); err != nil {
		t.Fatal(err)
	}
	before := f.analyses(t)
	_, err := f.svc.AnalyseWithout(f.project.ID, f.failed, []string{"ghost"})
	if !errors.Is(err, ErrWithout) || !strings.Contains(fmt.Sprint(err), "the set no longer pins ghost 1.0.0") {
		t.Errorf("AnalyseWithout = %v, want it refused: the set pins ghost 2.0.0", err)
	}
	if after := f.analyses(t); !slices.Equal(before, after) {
		t.Errorf("analyses %v after the refusal, want %v: nothing queued", after, before)
	}
}

func TestQueueAnalysisWritesWithoutJSONBeforeTheQueuedStatus(t *testing.T) {
	f := newMissingFixture(t)
	seeded := false
	f.svc.beforeSeed = func(dir string) {
		seeded = true
		if _, err := os.Stat(filepath.Join(dir, "without.json")); err != nil {
			t.Errorf("without.json before the queued status: %v, want it written", err)
		}
		if _, err := os.Stat(filepath.Join(dir, "status.json")); !os.IsNotExist(err) {
			t.Errorf("status.json before without.json: %v, want it absent", err)
		}
	}
	info, err := f.svc.AnalyseWithout(f.project.ID, f.failed, []string{"xlsx"})
	if err != nil {
		t.Fatalf("AnalyseWithout: %v", err)
	}
	waitForTerminal(t, f.svc, f.project.ID, "analysis", info.ID)
	if !seeded {
		t.Fatal("the analysis never seeded its status")
	}
}

func TestARestartKeepsAQueuedLeaveOutAndStartAgainLeavesTheSameOut(t *testing.T) {
	f := newMissingFixture(t)
	// The queued directory as a crash at submit would leave it, under an id of its own.
	const dropped = "20261201T120000Z"
	snapshot := filepath.Join(t.TempDir(), "queued")
	submitted := false
	f.svc.beforeSubmit = func(dir string) {
		submitted = true
		if err := os.CopyFS(snapshot, os.DirFS(dir)); err != nil {
			t.Errorf("copy the queued directory: %v", err)
		}
	}
	info, err := f.svc.AnalyseWithout(f.project.ID, f.failed, []string{"xlsx"})
	if err != nil {
		t.Fatalf("AnalyseWithout: %v", err)
	}
	waitForTerminal(t, f.svc, f.project.ID, "analysis", info.ID)
	if !submitted {
		t.Fatal("the analysis was never submitted")
	}
	if err := os.CopyFS(filepath.Join(f.project.Dir, "analyses", dropped+".tmp"), os.DirFS(snapshot)); err != nil {
		t.Fatalf("plant the queued directory: %v", err)
	}

	if _, err := f.st.RemoveOrphanDirs(); err != nil {
		t.Fatalf("RemoveOrphanDirs: %v", err)
	}
	kept, err := f.st.AnalysisInfo(f.project.ID, dropped)
	if err != nil {
		t.Fatalf("the sweep dropped the queued analysis: %v", err)
	}
	if kept.State != store.Interrupted || !kept.NeverStarted {
		t.Errorf("kept analysis = %s, neverStarted %v, want interrupted and never started", kept.State, kept.NeverStarted)
	}
	var list []MissingDependency
	if err := json.Unmarshal(kept.Without, &list); err != nil || !slices.Equal(list, xlsxLeftOut) {
		t.Fatalf("kept without.json = %s (%v), want xlsx", kept.Without, err)
	}

	got := f.submitted(t)
	again, err := f.svc.RetryAnalysis(f.project.ID, dropped)
	if err != nil {
		t.Fatalf("RetryAnalysis: %v", err)
	}
	waitForTerminal(t, f.svc, f.project.ID, "analysis", again.ID)
	if len(*got) != 1 || !slices.Equal((*got)[0], xlsxLeftOut) {
		t.Errorf("Start again submitted without.json %+v, want %+v", *got, xlsxLeftOut)
	}
}

func TestRetriesAPipAnalysisAtTheNewPythonAndKeepsWhatItLeftOut(t *testing.T) {
	f := pipMissingFixture(t)
	left, err := json.Marshal(ghostLeftOut)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.project.Dir, "analyses", f.failed, "without.json"), left, 0o664); err != nil {
		t.Fatal(err)
	}
	var python string
	got := f.submitted(t)
	keep := f.svc.beforeSubmit
	f.svc.beforeSubmit = func(dir string) {
		keep(dir)
		var status statusFile
		raw, err := os.ReadFile(filepath.Join(dir, "status.json"))
		if err != nil || json.Unmarshal(raw, &status) != nil || status.PipTarget == nil {
			t.Errorf("status.json unreadable at submit: %v", err)
			return
		}
		python = status.PipTarget.Python
	}
	if err := f.svc.SetPipPython(f.project.ID, "3.11.2", "3.11.5"); err != nil {
		t.Fatalf("SetPipPython: %v", err)
	}
	if _, err := f.svc.RetryAnalysis(f.project.ID, f.failed); err != nil {
		t.Fatalf("RetryAnalysis: %v", err)
	}
	if python != "3.11.5" {
		t.Errorf("status.json python at submit = %q, want 3.11.5", python)
	}
	if len(*got) != 1 || !slices.Equal((*got)[0], ghostLeftOut) {
		t.Errorf("without.json at submit = %+v, want %+v", *got, ghostLeftOut)
	}
}
