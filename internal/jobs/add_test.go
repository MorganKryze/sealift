package jobs

import (
	"context"
	"encoding/json"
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
	"github.com/MorganKryze/sealift/internal/tools"
	"github.com/MorganKryze/sealift/npm"
	"github.com/MorganKryze/sealift/pip"
)

// The registry's dates: old ones pass the 14-day age at lookupNow, young
// ones do not.
const (
	oldDate   = "2025-01-01T00:00:00Z"
	youngDate = "2026-05-30T00:00:00Z"
)

// release is one version of a fake packument.
type release struct {
	version, time, user string
	peers               map[string]string
}

func packumentJSON(name string, releases ...release) string {
	versions, times := map[string]any{}, map[string]string{}
	for _, r := range releases {
		meta := map[string]any{"version": r.version}
		if r.user != "" {
			meta["_npmUser"] = map[string]string{"name": r.user}
		}
		if r.peers != nil {
			meta["peerDependencies"] = r.peers
		}
		versions[r.version] = meta
		times[r.version] = r.time
	}
	raw, _ := json.Marshal(map[string]any{"name": name, "versions": versions, "time": times})
	return string(raw)
}

// treePnpm resolves a probe as pnpm would, from trees: each name@version
// the manifest names brings the packages its tree lists. With block set,
// it waits for the cancel.
type treePnpm struct {
	trees map[string][]string
	block bool

	mu        sync.Mutex
	manifests []string
}

func (f *treePnpm) Resolve(ctx context.Context, in runner.ResolveInput) (runner.ResolveResult, error) {
	f.mu.Lock()
	f.manifests = append(f.manifests, string(in.Manifest))
	f.mu.Unlock()
	if f.block {
		<-ctx.Done()
		return runner.ResolveResult{Output: "killed"}, ctx.Err()
	}
	var doc struct {
		Dependencies map[string]string `json:"dependencies"`
	}
	if err := json.Unmarshal(in.Manifest, &doc); err != nil {
		return runner.ResolveResult{}, err
	}
	keys := map[string]bool{}
	for name, version := range doc.Dependencies {
		keys[name+"@"+version] = true
		for _, k := range f.trees[name+"@"+version] {
			keys[k] = true
		}
	}
	return runner.ResolveResult{Lockfile: []byte(lockfileOf(slices.Sorted(func(yield func(string) bool) {
		for k := range keys {
			if !yield(k) {
				return
			}
		}
	})))}, nil
}

func lockfileOf(keys []string) string {
	var sb strings.Builder
	sb.WriteString("lockfileVersion: '9.0'\npackages:\n")
	for _, k := range keys {
		sb.WriteString("  " + k + ":\n    resolution: {integrity: sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==}\n")
	}
	return sb.String()
}

// treeFixture is a service with fake pnpm, uv, Trivy, registry and index.
type treeFixture struct {
	svc   *Service
	st    *store.Store
	pnpm  *treePnpm
	trivy *fakeTrivy
	uv    *fakeUv
}

func newTreeFixture(t *testing.T, docs map[string]string, index *fakeIndex) *treeFixture {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	q := NewQueue(testLogger())
	t.Cleanup(q.Close)
	tm := tools.NewManager(st, nil, nil)
	tm.GitHubAPI = unroutable
	tm.NPMRegistry = unroutable
	f := &treeFixture{st: st, pnpm: &treePnpm{}, trivy: &fakeTrivy{}, uv: &fakeUv{}}
	client := &npm.Client{Registry: registryServer(t, docs).URL, Attempts: 1}
	f.svc = NewService(st, q, tm, f.pnpm, f.trivy, client)
	if index != nil {
		srv := httptest.NewServer(index)
		t.Cleanup(srv.Close)
		f.svc.SetPip(f.uv, &pip.Client{Index: srv.URL + "/simple"})
	}
	f.svc.now = func() time.Time { return lookupNow }
	return f
}

// ready puts the target's pnpm and uv, the pinned Trivy and a CVE
// database of 2026-05-31 on the volume.
func (f *treeFixture) ready(t *testing.T) {
	t.Helper()
	root := f.st.Root()
	files := []string{
		filepath.Join(root, "tools", "pnpm", f.st.Settings().Target.PnpmVer, "package", "bin", "pnpm.cjs"),
		filepath.Join(root, "tools", "uv", store.DefaultPipTarget.UvVer, "uv"),
		filepath.Join(root, "trivy-cache", "db", "metadata.json"),
	}
	for _, path := range files {
		if err := os.MkdirAll(filepath.Dir(path), 0o770); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(`{"UpdatedAt":"2026-05-31T06:00:00Z"}`), 0o664); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(root, "tools", "trivy"), 0o770); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "tools", "trivy", tools.PinnedTrivy.Version), filepath.Join(root, "tools", "trivy", "current")); err != nil {
		t.Fatal(err)
	}
}

// crossing writes a done analysis of project, id, holding the lockfile
// of keys and, for an add, its add.json.
func crossing(t *testing.T, p store.Project, id string, add *Add, keys ...string) {
	t.Helper()
	dir := filepath.Join(p.Dir, "analyses", id)
	lock := filepath.Join(dir, "project", "pnpm-lock.yaml")
	if add != nil {
		lock = filepath.Join(dir, "combined", "pnpm-lock.yaml")
	}
	if err := os.MkdirAll(filepath.Dir(lock), 0o770); err != nil {
		t.Fatal(err)
	}
	writes := map[string]string{filepath.Join(dir, "status.json"): `{"state":"done"}`, lock: lockfileOf(keys)}
	if add != nil {
		raw, _ := json.Marshal(add)
		writes[filepath.Join(dir, "add.json")] = string(raw)
	}
	for path, body := range writes {
		if err := os.WriteFile(path, []byte(body), 0o664); err != nil {
			t.Fatal(err)
		}
	}
}

// reactShop is a registry and a project on react 18 with react-dom: the
// fixture of the peer tests. drei 10 needs react 19, drei 9.2 accepts 18
// but is too young, drei 9.1 accepts 18; drei and its hidden stdlib ask
// for three, which the project lacks.
func reactShop(t *testing.T) (*treeFixture, store.Project) {
	t.Helper()
	docs := map[string]string{
		"drei": packumentJSON("drei",
			release{"9.1.0", oldDate, "pmndrs", map[string]string{"react": "^18.0.0", "three": ">=0.150.0"}},
			release{"9.2.0", youngDate, "pmndrs", map[string]string{"react": "^18.0.0", "three": ">=0.150.0"}},
			release{"10.0.0", "2025-06-01T00:00:00Z", "pmndrs", map[string]string{"react": "^19.0.0", "three": ">=0.150.0"}}),
		"react": packumentJSON("react",
			release{"18.3.1", oldDate, "react-bot", nil},
			release{"19.0.0", oldDate, "react-bot", nil},
			release{"19.1.0", youngDate, "react-bot", nil}),
		"react-dom": packumentJSON("react-dom",
			release{"18.3.1", oldDate, "react-bot", map[string]string{"react": "^18.3.1"}},
			release{"19.0.0", oldDate, "react-bot", map[string]string{"react": "^19.0.0"}}),
		"lodash": packumentJSON("lodash", release{"4.17.21", oldDate, "jdalton", nil}),
		"three": packumentJSON("three",
			release{"0.160.0", oldDate, "mrdoob", nil},
			release{"0.170.0", youngDate, "mrdoob", nil}),
		"stdlib": packumentJSON("stdlib", release{"1.0.0", oldDate, "pmndrs", map[string]string{"three": ">=0.128.0"}}),
		"tiny": packumentJSON("tiny",
			release{"2.0.0", oldDate, "tiny-author", nil},
			release{"2.0.5", oldDate, "tiny-author", nil}),
		"loose-envify": packumentJSON("loose-envify", release{"1.4.0", oldDate, "zertosh", nil}),
	}
	f := newTreeFixture(t, docs, nil)
	f.ready(t)
	f.pnpm.trees = map[string][]string{
		"drei@10.0.0":      {"stdlib@1.0.0", "tiny@2.0.0", "loose-envify@1.4.0"},
		"react@18.3.1":     {"loose-envify@1.4.0"},
		"react-dom@18.3.1": {"loose-envify@1.4.0"},
	}
	p, err := f.st.CreateProject("shop", []byte(`{"name":"shop","dependencies":{"lodash":"4.17.21","react":"18.3.1","react-dom":"18.3.1"}}`))
	if err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	crossing(t, p, "20260401T100000Z", nil, "lodash@4.17.21", "react@18.3.1", "react-dom@18.3.1", "loose-envify@1.4.0")
	return f, p
}

func lookupTree(t *testing.T, f *treeFixture, req LookupRequest) Lookup {
	t.Helper()
	got := lookup(t, f.svc, req)
	if got.State != LookupFound {
		t.Fatalf("state = %q, want found", got.State)
	}
	if got.Tree == nil {
		t.Fatal("the lookup answered no tree")
	}
	return got
}

func TestTreeResolvesAnAddedPackageAgainstTheProjectAndListsOnlyWhatTheProjectLacks(t *testing.T) {
	f, p := reactShop(t)
	got := lookupTree(t, f, LookupRequest{Ecosystem: store.NPM, ProjectID: p.ID, Name: "drei"})
	var hidden []string
	for _, h := range got.Tree.Hidden {
		hidden = append(hidden, h.Name+"@"+h.Version+" via "+h.Via+" by "+h.Publisher.Name)
	}
	want := []string{"stdlib@1.0.0 via drei by pmndrs", "tiny@2.0.0 via drei by tiny-author"}
	if !slices.Equal(hidden, want) {
		t.Fatalf("hidden = %q, want %q (loose-envify is the project's)", hidden, want)
	}
	if got.Tree.Hidden[0].Published != oldDate {
		t.Errorf("published = %q, want %q", got.Tree.Hidden[0].Published, oldDate)
	}
	probe := f.pnpm.manifests[0]
	if !strings.Contains(probe, `"react":"18.3.1"`) {
		t.Errorf("the probe %s does not hold the project's react", probe)
	}
}

func TestTreeCountsThePackagesAnAddedPackagePullsIn(t *testing.T) {
	f, p := reactShop(t)
	got := lookupTree(t, f, LookupRequest{Ecosystem: store.NPM, ProjectID: p.ID, Name: "drei"})
	// stdlib, tiny and loose-envify; the project's react the probe pins
	// is no package drei pulls in.
	if got.Tree.Total != 3 {
		t.Fatalf("total = %d, want 3", got.Tree.Total)
	}
}

func TestTreeListsEachCVEWithItsFixAndWhetherTheRegistryPublishesIt(t *testing.T) {
	f, p := reactShop(t)
	f.trivy.db = map[string][]fakeFinding{"tiny@2.0.0": {
		{id: "CVE-2026-1", severity: "HIGH", fixed: "2.0.5"},
		{id: "CVE-2026-2", severity: "MEDIUM", fixed: "2.9.9"},
		{id: "CVE-2026-3", severity: "LOW"},
	}}
	got := lookupTree(t, f, LookupRequest{Ecosystem: store.NPM, ProjectID: p.ID, Name: "drei"})
	type row struct {
		id, fixed string
		published string
	}
	var rows []row
	for _, c := range got.Tree.CVEs {
		published := "unknown"
		if c.FixPublished != nil {
			published = map[bool]string{true: "published", false: "not published"}[*c.FixPublished]
		}
		rows = append(rows, row{c.ID, c.FixedIn, published})
	}
	want := []row{{"CVE-2026-1", "2.0.5", "published"}, {"CVE-2026-2", "2.9.9", "not published"}, {"CVE-2026-3", "", "unknown"}}
	if !slices.Equal(rows, want) {
		t.Fatalf("cves = %+v, want %+v", rows, want)
	}
	if len(got.Tree.Hidden[1].CVEs) != 3 {
		t.Errorf("tiny's own cves = %d, want 3", len(got.Tree.Hidden[1].CVEs))
	}
}

func TestTreeAnswersTheCVEDatabasesDateWithTheTree(t *testing.T) {
	f, p := reactShop(t)
	got := lookupTree(t, f, LookupRequest{Ecosystem: store.NPM, ProjectID: p.ID, Name: "drei"})
	if got.Tree.CVEDatabase != "2026-05-31T06:00:00Z" {
		t.Fatalf("cveDatabase = %q, want the database's date", got.Tree.CVEDatabase)
	}
}

func TestPeerConflictStatesTheProjectVersionTheNewestReleaseThatAcceptsItAndTheMoves(t *testing.T) {
	f, p := reactShop(t)
	got := lookupTree(t, f, LookupRequest{Ecosystem: store.NPM, ProjectID: p.ID, Name: "drei"})
	want := []PeerConflict{{
		Dependency: "drei", Version: "10.0.0", Peer: "react", Range: "^19.0.0", ProjectVersion: "18.3.1",
		Accepting: "9.1.0", Needed: "19.0.0",
		Moves: []Pin{{Name: "react", Version: "19.0.0"}, {Name: "react-dom", Version: "19.0.0"}},
	}}
	gotJSON, _ := json.Marshal(got.Tree.Peers)
	wantJSON, _ := json.Marshal(want)
	if string(gotJSON) != string(wantJSON) {
		t.Fatalf("peers = %s, want %s (9.2.0 accepts react 18 but is too young)", gotJSON, wantJSON)
	}
}

func TestPeerMissingNamesThePackagesThatAskForIt(t *testing.T) {
	f, p := reactShop(t)
	got := lookupTree(t, f, LookupRequest{Ecosystem: store.NPM, ProjectID: p.ID, Name: "drei"})
	want := []MissingPeer{{Peer: "three", Range: ">=0.150.0", Version: "0.160.0", AskedBy: []string{"drei", "stdlib"}}}
	gotJSON, _ := json.Marshal(got.Tree.Missing)
	wantJSON, _ := json.Marshal(want)
	if string(gotJSON) != string(wantJSON) {
		t.Fatalf("missing = %s, want %s", gotJSON, wantJSON)
	}
}

func TestPeerFindsNoRowForPip(t *testing.T) {
	index := &fakeIndex{files: []pipFile{{name: "demo-1.0-py3-none-any.whl", upload: oldDate}}}
	f := newTreeFixture(t, nil, index)
	f.ready(t)
	f.uv.set = []runner.Resolved{{Name: "demo", Version: "1.0"}, {Name: "idna", Version: "3.7"}}
	got := lookupTree(t, f, LookupRequest{Ecosystem: store.Pip, Name: "demo"})
	if len(got.Tree.Peers) != 0 || len(got.Tree.Missing) != 0 {
		t.Fatalf("peers = %+v, missing = %+v, want none for pip", got.Tree.Peers, got.Tree.Missing)
	}
	if got.Tree.Total != 1 || len(got.Tree.Hidden) != 1 || got.Tree.Hidden[0].Name != "idna" {
		t.Fatalf("tree = %+v, want idna pulled in", got.Tree)
	}
	if got.Tree.Hidden[0].Publisher.State != notAvailable {
		t.Errorf("idna's publisher = %+v, want not available", got.Tree.Hidden[0].Publisher)
	}
	if calls := f.uv.Calls(); len(calls) != 1 || !strings.Contains(string(calls[0].Requirements), "demo==1.0") {
		t.Errorf("uv calls = %d, want one resolving demo==1.0", len(calls))
	}
}

func TestSetStartsAddToAProjectFromItsLatestCrossingAnAddIncluded(t *testing.T) {
	f, p := reactShop(t)
	crossing(t, p, "20260402T100000Z", &Add{Packages: []Pin{{Name: "zod", Version: "3.23.8"}}}, "lodash@4.17.21", "react@18.3.1", "zod@3.23.8")
	crossing(t, p, "20260403T100000Z", &Add{
		Packages: []Pin{{Name: "chalk", Version: "5.3.0"}},
		Moves:    []Pin{{Name: "react", Version: "19.0.0"}},
	}, "lodash@4.17.21", "react@19.0.0", "zod@3.23.8", "chalk@5.3.0")
	set, err := f.svc.projectSet(p)
	if err != nil {
		t.Fatalf("projectSet: %v", err)
	}
	want := map[string]string{"chalk": "5.3.0", "lodash": "4.17.21", "react": "19.0.0", "react-dom": "18.3.1", "zod": "3.23.8"}
	gotJSON, _ := json.Marshal(set.Versions)
	wantJSON, _ := json.Marshal(want)
	if string(gotJSON) != string(wantJSON) {
		t.Fatalf("versions = %s, want %s", gotJSON, wantJSON)
	}
	if !set.Resolved["chalk@5.3.0"] || set.Resolved["react@18.3.1"] {
		t.Errorf("resolved = %v, want the latest add's set", set.Resolved)
	}
	if want := time.Date(2026, 4, 3, 10, 0, 0, 0, time.UTC); !set.Of.Equal(want) {
		t.Errorf("of = %v, want %v", set.Of, want)
	}
}

func TestSetOfAnUpdateAfterAnAddIsTheProjectFileAlone(t *testing.T) {
	f, p := reactShop(t)
	crossing(t, p, "20260402T100000Z", &Add{Packages: []Pin{{Name: "zod", Version: "3.23.8"}}}, "zod@3.23.8")
	crossing(t, p, "20260403T100000Z", nil, "lodash@4.17.21")
	set, err := f.svc.projectSet(p)
	if err != nil {
		t.Fatalf("projectSet: %v", err)
	}
	if _, held := set.Versions["zod"]; held || len(set.Versions) != 3 {
		t.Fatalf("versions = %v, want the project's file alone", set.Versions)
	}
}

func TestLookupKeepsTheRegistryFactsWhenTheToolsAreNotReady(t *testing.T) {
	docs := map[string]string{"zod": packumentJSON("zod", release{"3.23.8", oldDate, "colinhacks", nil})}
	f := newTreeFixture(t, docs, nil)
	got := lookup(t, f.svc, LookupRequest{Ecosystem: store.NPM, Name: "zod"})
	if got.State != LookupFound || got.Version != "3.23.8" || got.Publisher.Name != "colinhacks" {
		t.Fatalf("lookup = %+v, want zod's registry facts", got)
	}
	if got.Tree != nil {
		t.Fatalf("tree = %+v, want none: pnpm, Trivy and the database are not on the volume", got.Tree)
	}
	if len(f.pnpm.manifests) != 0 {
		t.Errorf("pnpm ran %d times, want none", len(f.pnpm.manifests))
	}
}

func TestLookupAnswersALookupsTreeWithinTheLookupsTime(t *testing.T) {
	docs := map[string]string{"zod": packumentJSON("zod", release{"3.23.8", oldDate, "colinhacks", nil})}
	f := newTreeFixture(t, docs, nil)
	f.ready(t)
	f.pnpm.block = true
	f.svc.lookupLimit = 200 * time.Millisecond
	got, err := f.svc.Lookup(context.Background(), LookupRequest{Ecosystem: store.NPM, Name: "zod"})
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	if got.State != LookupFound || got.Publisher.Name != "colinhacks" || got.Tree != nil {
		t.Fatalf("lookup = %+v, want the registry facts and no tree past the lookup's time", got)
	}
	if len(f.pnpm.manifests) != 1 {
		t.Errorf("pnpm ran %d times, want once", len(f.pnpm.manifests))
	}
}
