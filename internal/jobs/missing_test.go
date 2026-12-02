package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MorganKryze/sealift/internal/runner"
	"github.com/MorganKryze/sealift/internal/store"
	"github.com/MorganKryze/sealift/npm"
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
	start := time.Now()
	m, _ := runMissing(t, missingCase{
		deps: []string{"xlsx@0.20.3", "react@18.2.0", "lodash@4.17.21"}, failing: []string{"xlsx"}, output: pnpm10NoVersion, registry: reg,
	})
	if m != nil {
		t.Errorf("missing = %+v, want no record after the read's time", m)
	}
	if took := time.Since(start); took > 10*time.Second {
		t.Errorf("the analysis took %s, want the read stopped at its time", took)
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
