package jobs

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/MorganKryze/sealift/archive"
	"github.com/MorganKryze/sealift/internal/osv"
	"github.com/MorganKryze/sealift/internal/policy"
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
// it waits for the cancel. A manifest that names both keys of a pair in
// both brings the packages it lists too, and loses the ones drop lists,
// as pnpm dedupes a version away.
type treePnpm struct {
	trees map[string][]string
	both  map[[2]string][]string
	drop  map[[2]string][]string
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
	for pair, brought := range f.both {
		if keys[pair[0]] && keys[pair[1]] {
			for _, k := range brought {
				keys[k] = true
			}
		}
	}
	for pair, gone := range f.drop {
		if keys[pair[0]] && keys[pair[1]] {
			for _, k := range gone {
				delete(keys, k)
			}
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
	f.svc.SetOSV(quietOSV(t))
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
	if add != nil {
		seal(t, p, id, id, slices.Concat(add.Packages, add.Moves)...)
		return
	}
	seal(t, p, id, id)
}

func TestPipAddAsksAReasonForAMoveAnEarlierUnexportedAddMade(t *testing.T) {
	wheel := func(name string) []pipFile { return []pipFile{{name: name + "-py3-none-any.whl", upload: oldDate}} }
	index := &fakeIndex{files: wheel("requests-2.32.3"), pages: map[string][]pipFile{
		"httpx": wheel("httpx-0.28.1"), "rich": wheel("rich-13.9.4"), "urllib3": append(wheel("urllib3-1.26.0"), wheel("urllib3-2.2.0")...),
	}}
	f := newTreeFixture(t, nil, index)
	f.ready(t)
	p, err := f.st.CreatePipProject("tools", []store.RequirementsFile{{Name: "requirements.txt", Data: []byte("requests==2.32.3\n")}}, store.DefaultPipTarget)
	if err != nil {
		t.Fatalf("CreatePipProject: %v", err)
	}
	pipCrossing(t, p, "20260401T100000Z", nil, "requests@2.32.3", "urllib3@1.26.0")
	f.trivy.db = map[string][]fakeFinding{"urllib3@2.2.0": {{id: "CVE-2099-0042", severity: "CRITICAL"}}}
	f.uv.set = []runner.Resolved{{Name: "httpx", Version: "0.28.1"}, {Name: "requests", Version: "2.32.3"}, {Name: "urllib3", Version: "2.2.0"}}
	if _, first := queueAdd(t, f, AddRequest{Ecosystem: store.Pip, ProjectID: p.ID, Packages: []Pin{{"httpx", "0.28.1"}}}); first.State != store.Done {
		t.Fatalf("first add state = %s (%+v), want done", first.State, first.Failure)
	}
	// The first add is never exported: its move to urllib3 2.2.0 never
	// crossed, so the next add brings it.
	f.uv.set = []runner.Resolved{{Name: "requests", Version: "2.32.3"}, {Name: "rich", Version: "13.9.4"}, {Name: "urllib3", Version: "2.2.0"}}
	_, info := queueAdd(t, f, AddRequest{Ecosystem: store.Pip, ProjectID: p.ID, Packages: []Pin{{"rich", "13.9.4"}}})
	if info.State != store.Done {
		t.Fatalf("state = %s (%+v), want done", info.State, info.Failure)
	}
	var r PipResult
	if err := json.Unmarshal(info.PipResult, &r); err != nil || r.Add == nil {
		t.Fatalf("pip-result.json holds no add: %s", info.PipResult)
	}
	if got := CheckPipReasons(r, nil); !slices.ContainsFunc(got, func(s string) bool { return strings.Contains(s, "urllib3 2.2.0 keeps CVE-2099-0042") }) {
		t.Errorf("problems = %q, want urllib3 2.2.0's CVE to ask a reason: no export carried it", got)
	}
	review := PipReviewOf(r, nil)
	if want := []archive.ReviewAdded{{Name: "rich", Version: "13.9.4"}, {Name: "urllib3", Version: "2.2.0", Via: "rich"}}; !reflect.DeepEqual(review.Added, want) {
		t.Errorf("added = %+v, want %+v", review.Added, want)
	}
}

func TestPipAddCountsAPackageHeldWhenOnlyTheSealedCrossingResolvedIt(t *testing.T) {
	r := &pipRun{a: &PipAnalysis{Add: &Add{Packages: []Pin{{"rich", "13.9.4"}}}}, before: Set{Ecosystem: store.Pip, Versions: map[string]string{}, Resolved: map[string]bool{"idna@3.10": true}}}
	got := r.addResult([]PipPackage{{Name: "idna", Version: "3.10"}, {Name: "rich", Version: "13.9.4"}})
	if got.Unchanged != 1 || !slices.Equal(got.Held, []string{"idna@3.10"}) {
		t.Errorf("add = %+v, want idna 3.10 held", got)
	}
}

func TestPipAddCountsAPackageHeldWhenOnlyTheProjectPinsIt(t *testing.T) {
	r := &pipRun{a: &PipAnalysis{Add: &Add{Packages: []Pin{{"rich", "13.9.4"}}}}, before: Set{Ecosystem: store.Pip, Versions: map[string]string{"idna": "3.10"}, Resolved: map[string]bool{}}}
	got := r.addResult([]PipPackage{{Name: "idna", Version: "3.10"}, {Name: "rich", Version: "13.9.4"}})
	if got.Unchanged != 1 || !slices.Equal(got.Held, []string{"idna@3.10"}) {
		t.Errorf("add = %+v, want idna 3.10 held", got)
	}
}

// seal writes a done export id of p's analysis that carries pins.
func seal(t *testing.T, p store.Project, id, analysisID string, pins ...Pin) {
	t.Helper()
	dir := filepath.Join(p.Dir, "exports", id)
	if err := os.MkdirAll(dir, 0o770); err != nil {
		t.Fatal(err)
	}
	if pins == nil {
		pins = []Pin{}
	}
	raw, _ := json.Marshal(map[string]any{"analysisId": analysisID, "createdAt": time.Now().UTC(), "packages": pins})
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), raw, 0o664); err != nil {
		t.Fatal(err)
	}
}

// unseal removes every export of p.
func unseal(t *testing.T, p store.Project) {
	t.Helper()
	if err := os.RemoveAll(filepath.Join(p.Dir, "exports")); err != nil {
		t.Fatal(err)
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
			release{"9.3.0-rc.1", oldDate, "pmndrs", map[string]string{"react": "^18.0.0", "three": ">=0.150.0"}},
			release{"10.0.0", "2025-06-01T00:00:00Z", "pmndrs", map[string]string{"react": "^19.0.0", "three": ">=0.150.0"}}),
		"react": packumentJSON("react",
			release{"18.3.1", oldDate, "react-bot", nil},
			release{"19.0.0", oldDate, "react-bot", nil},
			release{"19.1.0", youngDate, "react-bot", nil}),
		"react-dom": packumentJSON("react-dom",
			release{"18.3.1", oldDate, "react-bot", map[string]string{"react": "^18.3.1"}},
			release{"19.0.0", oldDate, "react-bot", map[string]string{"react": "^19.0.0"}}),
		"lodash": packumentJSON("lodash", release{"4.17.21", oldDate, "jdalton", nil}, release{"4.17.22", oldDate, "jdalton", nil}),
		// The packages a probe brings, which an add's signals read.
		"js-tokens":   packumentJSON("js-tokens", release{"4.0.0", oldDate, "lydell", nil}),
		"scheduler":   packumentJSON("scheduler", release{"0.25.0", oldDate, "react-bot", nil}),
		"ansi-styles": packumentJSON("ansi-styles", release{"6.2.1", oldDate, "sindresorhus", nil}),
		"three": packumentJSON("three",
			release{"0.160.0", oldDate, "mrdoob", nil},
			release{"0.170.0", youngDate, "mrdoob", nil}),
		"stdlib": packumentJSON("stdlib", release{"1.0.0", oldDate, "pmndrs", map[string]string{"three": ">=0.128.0"}}),
		"tiny": packumentJSON("tiny",
			release{"2.0.0", oldDate, "tiny-author", nil},
			release{"2.0.5", oldDate, "tiny-author", nil}),
		"loose-envify": packumentJSON("loose-envify", release{"1.4.0", oldDate, "zertosh", nil}),
		"zod":          packumentJSON("zod", release{"3.23.8", oldDate, "colinhacks", nil}),
		"fiber":        packumentJSON("fiber", release{"1.0.0", oldDate, "pmndrs", map[string]string{"react": "^19.0.0"}}),
		"wild":         packumentJSON("wild", release{"1.0.0", oldDate, "wild-author", map[string]string{"react": "^19.0.0 \x1b[2J" + strings.Repeat("x", 300)}}),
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

func TestSetReadsWhatAnNpmProjectHoldsFromItsLatestSealedCrossing(t *testing.T) {
	f, p := reactShop(t)
	crossing(t, p, "20260402T100000Z", nil, "lodash@4.17.21", "react@18.3.1")
	crossing(t, p, "20260403T100000Z", &Add{Packages: zod()}, "lodash@4.17.21", "react@18.3.1", "zod@3.23.8", "tiny@1.0.0")
	if err := os.RemoveAll(filepath.Join(p.Dir, "exports", "20260403T100000Z")); err != nil {
		t.Fatal(err)
	}
	set, err := f.svc.projectSet(p)
	if err != nil {
		t.Fatalf("projectSet: %v", err)
	}
	if !set.Resolved["react@18.3.1"] || set.Resolved["zod@3.23.8"] || set.Resolved["tiny@1.0.0"] {
		t.Errorf("resolved = %v, want the sealed crossing's: the unexported add never crossed", set.Resolved)
	}
}

func TestSetReadsWhatAnNpmAddShippedNotItsWholeCombinedResolve(t *testing.T) {
	f, p := reactShop(t)
	id := "20260402T100000Z"
	crossing(t, p, id, &Add{Packages: zod(), Moves: []Pin{{"react", "19.0.0"}}}, "lodash@4.17.21", "react@19.0.0", "scheduler@0.25.0", "zod@3.23.8")
	project := filepath.Join(p.Dir, "analyses", id, "project", "pnpm-lock.yaml")
	if err := os.MkdirAll(filepath.Dir(project), 0o770); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(project, []byte(lockfileOf([]string{"lodash@4.17.21", "react@18.3.1"})), 0o664); err != nil {
		t.Fatal(err)
	}
	// The export left the react move out: it shipped zod alone.
	seal(t, p, id, id, zod()...)
	set, err := f.svc.projectSet(p)
	if err != nil {
		t.Fatalf("projectSet: %v", err)
	}
	if set.Resolved["react@19.0.0"] || set.Resolved["scheduler@0.25.0"] || !set.Resolved["zod@3.23.8"] || !set.Resolved["lodash@4.17.21"] {
		t.Errorf("resolved = %v, want what the project held and what the export shipped, without the move it left out", set.Resolved)
	}
}

func TestSetOfAnUpdateAfterAnAddKeepsTheAddedPackages(t *testing.T) {
	f, p := reactShop(t)
	crossing(t, p, "20260402T100000Z", &Add{Packages: zod(), Moves: []Pin{{"react", "19.0.0"}}}, "zod@3.23.8")
	crossing(t, p, "20260403T100000Z", nil, "lodash@4.17.21")
	set, err := f.svc.projectSet(p)
	if err != nil {
		t.Fatalf("projectSet: %v", err)
	}
	if set.Versions["zod"] != "3.23.8" || set.Versions["react"] != "19.0.0" || len(set.Versions) != 4 {
		t.Fatalf("versions = %v, want the project's file with the add's zod and react", set.Versions)
	}
	if !set.Resolved["lodash@4.17.21"] || set.Resolved["zod@3.23.8"] {
		t.Errorf("resolved = %v, want the update's", set.Resolved)
	}
}

func TestSetLeavesOutAnAddNeverSealed(t *testing.T) {
	f, p := reactShop(t)
	crossing(t, p, "20260402T100000Z", &Add{Packages: zod(), Moves: []Pin{{"react", "19.0.0"}}})
	unseal(t, p)
	set, err := f.svc.projectSet(p)
	if err != nil {
		t.Fatalf("projectSet: %v", err)
	}
	if _, ok := set.Versions["zod"]; ok || set.Versions["react"] != "18.3.1" {
		t.Fatalf("versions = %v, want the project's file alone", set.Versions)
	}
}

func TestSetTakesWhatTheLatestDoneExportOfAnAddSealed(t *testing.T) {
	f, p := reactShop(t)
	crossing(t, p, "20260402T100000Z", &Add{Packages: []Pin{{"zod", "3.23.8"}, {"chalk", "5.3.0"}}})
	unseal(t, p)
	seal(t, p, "20260402T110000Z", "20260402T100000Z", Pin{"zod", "3.23.8"}, Pin{"chalk", "5.3.0"})
	seal(t, p, "20260402T120000Z", "20260402T100000Z", Pin{"chalk", "5.3.0"})
	failed := filepath.Join(p.Dir, "exports", "20260402T130000Z")
	if err := os.MkdirAll(failed, 0o770); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(failed, "status.json"), []byte(`{"state":"failed","analysisId":"20260402T100000Z"}`), 0o664); err != nil {
		t.Fatal(err)
	}
	set, err := f.svc.projectSet(p)
	if err != nil {
		t.Fatalf("projectSet: %v", err)
	}
	if _, ok := set.Versions["zod"]; ok || set.Versions["chalk"] != "5.3.0" {
		t.Fatalf("versions = %v, want chalk alone: zod was left out of the latest export", set.Versions)
	}
}

func TestAddAllowsAPackageAnEarlierAddNeverSealed(t *testing.T) {
	f, p := reactShop(t)
	crossing(t, p, "20260402T100000Z", &Add{Packages: zod()})
	seal(t, p, "20260402T100000Z", "20260402T100000Z")
	ended := f.ended()
	_, info, err := f.svc.QueueAdd(context.Background(), AddRequest{Ecosystem: store.NPM, ProjectID: p.ID, Packages: zod()})
	if err != nil {
		t.Fatalf("QueueAdd: %v", err)
	}
	f.wait(t, ended, p.ID, info.ID)
}

func TestUpdateWarnsOfACrossingADamagedAddLeftOutOfTheSet(t *testing.T) {
	const want = "The add of 2026-04-02 10:00 UTC is left out of the project's set: its record is damaged."
	t.Run("npm", func(t *testing.T) {
		f, p := reactShop(t)
		crossing(t, p, "20260402T100000Z", &Add{Packages: zod()})
		if err := os.WriteFile(filepath.Join(p.Dir, "analyses", "20260402T100000Z", "add.json"), []byte("{"), 0o664); err != nil {
			t.Fatal(err)
		}
		info := updateOf(t, f, p)
		var r Result
		if err := json.Unmarshal(info.Result, &r); err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(r.Warnings, want) {
			t.Fatalf("warnings = %q, want %q", r.Warnings, want)
		}
	})
	t.Run("pip", func(t *testing.T) {
		index := &fakeIndex{files: []pipFile{{name: "demo-1.0-py3-none-any.whl", upload: oldDate}}}
		f := newTreeFixture(t, nil, index)
		f.ready(t)
		p, err := f.st.CreatePipProject("tools", []store.RequirementsFile{{Name: "requirements.txt", Data: []byte("demo==1.0\n")}}, store.DefaultPipTarget)
		if err != nil {
			t.Fatal(err)
		}
		pipCrossing(t, p, "20260402T100000Z", &Add{Packages: []Pin{{"idna", "3.7"}}}, "demo@1.0", "idna@3.7")
		if err := os.WriteFile(filepath.Join(p.Dir, "analyses", "20260402T100000Z", "add.json"), []byte("{"), 0o664); err != nil {
			t.Fatal(err)
		}
		f.uv.set = []runner.Resolved{{Name: "demo", Version: "1.0"}}
		info := updateOf(t, f, p)
		var r PipResult
		if err := json.Unmarshal(info.PipResult, &r); err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(r.Warnings, want) {
			t.Fatalf("warnings = %q (%s, %+v), want %q", r.Warnings, info.State, info.Failure, want)
		}
	})
}

func TestUpdateWarnsOfACrossingWhoseExportManifestIsDamaged(t *testing.T) {
	const want = "The add of 2026-04-02 10:00 UTC is left out of the project's set: its record is damaged."
	f, p := reactShop(t)
	crossing(t, p, "20260402T100000Z", &Add{Packages: zod()})
	unseal(t, p)
	seal(t, p, "20260402T110000Z", "20260402T100000Z", zod()...)
	if err := os.WriteFile(filepath.Join(p.Dir, "exports", "20260402T110000Z", "manifest.json"), []byte(`{"analysisId":"20260402T100000Z","createdAt":"2026-04-02T11:00:00Z","packages":[{"name":"zod","version":"3.23.8"}],"review":{"added":"zod"}}`), 0o664); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(p.Dir, "exports", "20260402T110000Z", "status.json"), []byte(`{"state":"done","analysisId":"20260402T100000Z"}`), 0o664); err != nil {
		t.Fatal(err)
	}
	set, err := f.svc.projectSet(p)
	if err != nil {
		t.Fatalf("projectSet: %v, want the damaged crossing skipped", err)
	}
	if _, ok := set.Versions["zod"]; ok {
		t.Errorf("versions = %v, want zod left out", set.Versions)
	}
	info := updateOf(t, f, p)
	var r Result
	if err := json.Unmarshal(info.Result, &r); err != nil {
		t.Fatalf("result of %s (%+v): %v", info.State, info.Failure, err)
	}
	if !slices.Contains(r.Warnings, want) {
		t.Fatalf("warnings = %q, want %q", r.Warnings, want)
	}
}

func TestUpdateWarnsOfACrossingWhoseExportManifestCannotBeRead(t *testing.T) {
	const want = "The add of 2026-04-02 10:00 UTC is left out of the project's set: its record is damaged."
	f, p := reactShop(t)
	crossing(t, p, "20260402T100000Z", &Add{Packages: zod()})
	dir := filepath.Join(p.Dir, "exports", "20260402T100000Z")
	if err := os.Remove(filepath.Join(dir, "manifest.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "status.json"), []byte(`{"state":"done","analysisId":"20260402T100000Z"}`), 0o664); err != nil {
		t.Fatal(err)
	}
	set, err := f.svc.projectSet(p)
	if err != nil {
		t.Fatalf("projectSet: %v, want the unreadable crossing skipped", err)
	}
	if _, ok := set.Versions["zod"]; ok {
		t.Errorf("versions = %v, want zod left out", set.Versions)
	}
	if !slices.Contains(set.warnings(), want) {
		t.Errorf("warnings = %q, want %q", set.warnings(), want)
	}
}

func TestSetReadsWhatAnNpmProjectHoldsFromItsLatestDoneExportOnly(t *testing.T) {
	f, p := reactShop(t)
	crossing(t, p, "20260402T100000Z", nil, "lodash@4.17.21", "react@18.3.1")
	crossing(t, p, "20260403T100000Z", &Add{Packages: zod()}, "lodash@4.17.21", "react@18.3.1", "zod@3.23.8")
	if err := os.WriteFile(filepath.Join(p.Dir, "exports", "20260403T100000Z", "status.json"), []byte(`{"state":"failed","analysisId":"20260403T100000Z"}`), 0o664); err != nil {
		t.Fatal(err)
	}
	set, err := f.svc.projectSet(p)
	if err != nil {
		t.Fatalf("projectSet: %v", err)
	}
	if !set.Resolved["react@18.3.1"] || set.Resolved["zod@3.23.8"] {
		t.Errorf("resolved = %v, want the done crossing's: a failed export never crossed", set.Resolved)
	}
}

// updateOf queues an update of p and waits for it to end.
func updateOf(t *testing.T, f *treeFixture, p store.Project) store.AnalysisInfo {
	t.Helper()
	ended := f.ended()
	info, err := f.svc.QueueAnalysis(p.ID)
	if err != nil {
		t.Fatalf("QueueAnalysis: %v", err)
	}
	return f.wait(t, ended, p.ID, info.ID)
}

func TestUpdateAfterTwoAddsResolvesTheProjectWithBothAdds(t *testing.T) {
	f, p := reactShop(t)
	crossing(t, p, "20260402T100000Z", &Add{Packages: zod()}, "zod@3.23.8")
	crossing(t, p, "20260403T100000Z", &Add{Packages: []Pin{{"chalk", "5.3.0"}}, Moves: []Pin{{"react", "19.0.0"}}}, "chalk@5.3.0")
	info := updateOf(t, f, p)
	if info.State != store.Done || info.Add != nil {
		t.Fatalf("update = %s, add %s (%+v), want a done update", info.State, info.Add, info.Failure)
	}
	if len(f.pnpm.manifests) == 0 {
		t.Fatal("pnpm never ran")
	}
	var doc struct{ Dependencies map[string]string }
	if err := json.Unmarshal([]byte(f.pnpm.manifests[0]), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Dependencies["zod"] != "3.23.8" || doc.Dependencies["chalk"] != "5.3.0" || doc.Dependencies["react"] != "19.0.0" {
		t.Fatalf("the update resolved %v, want both adds' packages and the move", doc.Dependencies)
	}
	set, err := f.svc.projectSet(p)
	if err != nil || set.Versions["zod"] != "3.23.8" || set.Versions["chalk"] != "5.3.0" {
		t.Fatalf("set after the update = %v (%v), want both adds kept", set.Versions, err)
	}
}

func TestUpdateOfAnAddOnlyProjectResolvesItsAddedPackages(t *testing.T) {
	f, _ := reactShop(t)
	p, info := queueAdd(t, f, AddRequest{Ecosystem: store.NPM, Packages: zod()})
	resultOf(t, info)
	seal(t, p, info.ID, info.ID, zod()...)
	if update := updateOf(t, f, p); update.State != store.Done {
		t.Fatalf("update = %s (%+v), want done from the add's zod", update.State, update.Failure)
	}
}

func TestReplacingTheFilesAfterAnAddStartsTheSetFromTheNewFiles(t *testing.T) {
	f, p := reactShop(t)
	crossing(t, p, "20260402T100000Z", &Add{Packages: zod()}, "zod@3.23.8")
	// Replace files makes a new project from the new file, under the name.
	replaced, err := f.st.CreateProject(p.Name, []byte(`{"name":"shop","dependencies":{"lodash":"4.17.21"}}`))
	if err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	set, err := f.svc.projectSet(replaced)
	if err != nil {
		t.Fatalf("projectSet: %v", err)
	}
	if len(set.Versions) != 1 || set.Versions["lodash"] != "4.17.21" {
		t.Fatalf("versions = %v, want the new file alone", set.Versions)
	}
}

func TestUpdateOfAPipProjectKeepsItsAddedPins(t *testing.T) {
	index := &fakeIndex{files: []pipFile{{name: "demo-1.0-py3-none-any.whl", upload: oldDate}}}
	f := newTreeFixture(t, nil, index)
	f.ready(t)
	p, err := f.st.CreatePipProject("tools", []store.RequirementsFile{{Name: "requirements.txt", Data: []byte("demo==1.0\n")}}, store.DefaultPipTarget)
	if err != nil {
		t.Fatalf("CreatePipProject: %v", err)
	}
	pipCrossing(t, p, "20260402T100000Z", &Add{Packages: []Pin{{"idna", "3.7"}}}, "demo@1.0", "idna@3.7")
	f.uv.set = []runner.Resolved{{Name: "demo", Version: "1.0"}, {Name: "idna", Version: "3.7"}}
	updateOf(t, f, p)
	calls := f.uv.Calls()
	if len(calls) == 0 || !strings.Contains(fmt.Sprintf("%s", calls[0]), "idna==3.7") {
		t.Fatalf("uv requirements = %q, want the add's idna", calls)
	}
}

// stopped marks the crossing id of p as ended in state.
func stopped(t *testing.T, p store.Project, id string, state store.State) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(p.Dir, "analyses", id, "status.json"), []byte(`{"state":"`+string(state)+`"}`), 0o664); err != nil {
		t.Fatal(err)
	}
}

func TestRetryOfAStoppedAddQueuesTheAddAgainWithItsMoves(t *testing.T) {
	for _, state := range []store.State{store.Failed, store.Cancelled, store.Interrupted} {
		t.Run(string(state), func(t *testing.T) {
			f, p := reactShop(t)
			add := Add{Packages: zod(), Moves: []Pin{{"react", "19.0.0"}, {"react-dom", "19.0.0"}}}
			crossing(t, p, "20260402T100000Z", &add)
			stopped(t, p, "20260402T100000Z", state)
			ended := f.ended()
			queued, err := f.svc.RetryAnalysis(p.ID, "20260402T100000Z")
			if err != nil {
				t.Fatalf("RetryAnalysis: %v", err)
			}
			var got Add
			if err := json.Unmarshal(queued.Add, &got); err != nil || !reflect.DeepEqual(got, add) {
				t.Fatalf("queued add = %s, want %+v", queued.Add, add)
			}
			r := resultOf(t, f.wait(t, ended, p.ID, queued.ID))
			if len(r.Add.Packages) == 0 || r.Add.Packages[0].Name != "zod" {
				t.Fatalf("add = %+v, want zod brought again", r.Add)
			}
		})
	}
}

func TestRetryOfAStoppedUpdateQueuesAnUpdateWhenTheNewestIsAStoppedAdd(t *testing.T) {
	f, p := reactShop(t)
	crossing(t, p, "20260402T100000Z", nil)
	stopped(t, p, "20260402T100000Z", store.Failed)
	crossing(t, p, "20260403T100000Z", &Add{Packages: zod()})
	stopped(t, p, "20260403T100000Z", store.Cancelled)
	ended := f.ended()
	queued, err := f.svc.RetryAnalysis(p.ID, "20260402T100000Z")
	if err != nil {
		t.Fatalf("RetryAnalysis: %v", err)
	}
	if queued.Add != nil {
		t.Fatalf("queued add = %s, want an update", queued.Add)
	}
	if info := f.wait(t, ended, p.ID, queued.ID); info.Add != nil {
		t.Fatalf("ran add %s, want an update", info.Add)
	}
}

func TestAFailedAddLeavesAnAnalysisRequestAnUpdate(t *testing.T) {
	f, p := reactShop(t)
	crossing(t, p, "20260402T100000Z", &Add{Packages: zod()})
	stopped(t, p, "20260402T100000Z", store.Failed)
	if info := updateOf(t, f, p); info.State != store.Done || info.Add != nil {
		t.Fatalf("analysis = %s, add %s (%+v), want a done update", info.State, info.Add, info.Failure)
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

// queueAdd queues req and waits for its analysis to end.
func queueAdd(t *testing.T, f *treeFixture, req AddRequest) (store.Project, store.AnalysisInfo) {
	t.Helper()
	ended := f.ended()
	p, info, err := f.svc.QueueAdd(context.Background(), req)
	if err != nil {
		t.Fatalf("QueueAdd: %v", err)
	}
	return p, f.wait(t, ended, p.ID, info.ID)
}

// ended makes the service send the id of each job it finalizes.
func (f *treeFixture) ended() chan string {
	ch := make(chan string, 8)
	f.svc.afterFinalize = func(id string) { ch <- id }
	return ch
}

// wait reads ended until the analysis id of project ends, then reads it.
func (f *treeFixture) wait(t *testing.T, ended chan string, projectID, id string) store.AnalysisInfo {
	t.Helper()
	timeout := time.After(60 * time.Second)
	for {
		select {
		case got := <-ended:
			if got != id {
				continue
			}
			done, err := f.st.AnalysisInfo(projectID, id)
			if err != nil {
				t.Fatalf("AnalysisInfo: %v", err)
			}
			return done
		case <-timeout:
			t.Fatal("the analysis did not end within 60 s")
		}
	}
}

func resultOf(t *testing.T, info store.AnalysisInfo) Result {
	t.Helper()
	if info.State != store.Done {
		t.Fatalf("state = %s (%+v), want done", info.State, info.Failure)
	}
	var r Result
	if err := json.Unmarshal(info.Result, &r); err != nil {
		t.Fatal(err)
	}
	if r.Add == nil {
		t.Fatal("the result holds no add")
	}
	return r
}

func zod() []Pin { return []Pin{{Name: "zod", Version: "3.23.8"}} }

func TestAddNamesAnAddOnlyCrossingAfterItsPackages(t *testing.T) {
	cases := map[string][]Pin{
		"zod":            zod(),
		"zod +2":         {{"zod", "3.23.8"}, {"chalk", "5.3.0"}, {"ms", "2.1.3"}},
		"@scope/name +1": {{"@scope/name", "1.0.0"}, {"zod", "3.23.8"}},
	}
	for want, pins := range cases {
		if got := addName(pins); got != want {
			t.Errorf("addName(%v) = %q, want %q", pins, got, want)
		}
	}
	f, _ := reactShop(t)
	first, _ := queueAdd(t, f, AddRequest{Ecosystem: store.NPM, Packages: zod()})
	second, _ := queueAdd(t, f, AddRequest{Ecosystem: store.NPM, Packages: zod()})
	if first.Name != "zod" || second.Name != "zod" || first.ID == second.ID {
		t.Fatalf("projects %q (%s) and %q (%s), want two named zod", first.Name, first.ID, second.Name, second.ID)
	}
}

func TestQueueAddCreatesAProjectForAddOnlyAndANewCrossingForAddToAProject(t *testing.T) {
	f, p := reactShop(t)
	alone, _ := queueAdd(t, f, AddRequest{Ecosystem: store.NPM, Packages: zod()})
	if alone.ID == p.ID || alone.Ecosystem != store.NPM {
		t.Fatalf("add only went to %+v, want a project of its own", alone)
	}
	to, info := queueAdd(t, f, AddRequest{Ecosystem: store.NPM, ProjectID: p.ID, Packages: zod()})
	infos, _ := f.st.Analyses(p.ID)
	if to.ID != p.ID || len(infos) != 2 || infos[0].ID != info.ID || infos[0].Add == nil {
		t.Fatalf("project %s holds %d analyses, want the crossing and the add on top", to.ID, len(infos))
	}
}

func TestQueueAddRefusesAnAddOfMoreThan50PackagesWithItsCause(t *testing.T) {
	f, _ := reactShop(t)
	pins := make([]Pin, 51)
	for i := range pins {
		pins[i] = Pin{Name: "pkg" + string(rune('a'+i%26)) + string(rune('a'+i/26)), Version: "1.0.0"}
	}
	_, _, err := f.svc.QueueAdd(context.Background(), AddRequest{Ecosystem: store.NPM, Packages: pins})
	if !errors.Is(err, ErrAddRequest) || !strings.Contains(err.Error(), "an add holds at most 50 packages, missing peers included; this one holds 51") {
		t.Fatalf("err = %v, want the bound named", err)
	}
	if projects, _ := f.st.Projects(); len(projects) != 1 {
		t.Errorf("projects = %d, want the shop alone", len(projects))
	}
}

func TestQueueAddRefusesAMalformedPinWithItsRule(t *testing.T) {
	f, _ := reactShop(t)
	for pin, rule := range map[Pin]string{
		{"Bad Name", "1.0.0"}: "Bad Name: An npm name is at most 214 characters",
		{"zod", "^3.0.0"}:     "zod: An npm version is exact",
		{"zod", ""}:           "zod needs an exact version",
	} {
		_, _, err := f.svc.QueueAdd(context.Background(), AddRequest{Ecosystem: store.NPM, Packages: []Pin{pin}})
		if !errors.Is(err, ErrAddRequest) || !strings.Contains(err.Error(), rule) {
			t.Errorf("QueueAdd(%v) = %v, want %q", pin, err, rule)
		}
	}
}

func TestQueueAddAnswersBusyWhileTheProjectIsBusy(t *testing.T) {
	f, p := reactShop(t)
	f.pnpm.block = true
	if _, _, err := f.svc.QueueAdd(context.Background(), AddRequest{Ecosystem: store.NPM, ProjectID: p.ID, Packages: zod()}); err != nil {
		t.Fatalf("first QueueAdd: %v", err)
	}
	_, _, err := f.svc.QueueAdd(context.Background(), AddRequest{Ecosystem: store.NPM, ProjectID: p.ID, Packages: zod()})
	if !errors.Is(err, store.ErrBusy) {
		t.Fatalf("err = %v, want store.ErrBusy", err)
	}
}

func TestQueueAddKeepsTheProjectsStoredFilesByteForByte(t *testing.T) {
	f, p := reactShop(t)
	stored := func() map[string]string {
		sums := map[string]string{}
		entries, _ := os.ReadDir(p.Dir)
		for _, e := range entries {
			if e.Type().IsRegular() {
				data, _ := os.ReadFile(filepath.Join(p.Dir, e.Name()))
				sums[e.Name()] = fmt.Sprintf("%x", sha256.Sum256(data))
			}
		}
		return sums
	}
	before := stored()
	_, info := queueAdd(t, f, AddRequest{Ecosystem: store.NPM, ProjectID: p.ID, Packages: zod(), Moves: []Pin{{"react", "19.0.0"}, {"react-dom", "19.0.0"}}})
	resultOf(t, info)
	if after := stored(); !maps.Equal(before, after) || len(before) < 2 {
		t.Fatalf("stored files = %v, then %v", before, after)
	}
}

func TestAddAnalysesAddOnlyFromAnEmptySetWithNoBefore(t *testing.T) {
	f, _ := reactShop(t)
	f.trivy.db = map[string][]fakeFinding{"zod@3.23.8": {{id: "CVE-2026-9", severity: "HIGH"}}}
	p, info := queueAdd(t, f, AddRequest{Ecosystem: store.NPM, Packages: zod()})
	r := resultOf(t, info)
	if r.Before != (Vector{}) || r.After == nil || *r.After != (Vector{0, 1, 0, 0, 0}) {
		t.Fatalf("before %v, after %v; want none before and the add after", r.Before, r.After)
	}
	if len(r.Dependencies) != 1 || r.Dependencies[0].Current != "" || r.Dependencies[0].Best != "3.23.8" {
		t.Fatalf("dependencies = %+v, want zod new at 3.23.8", r.Dependencies)
	}
	if _, err := os.Stat(filepath.Join(p.Dir, "analyses", info.ID, "project", "pnpm-lock.yaml")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("an add only resolved a set before it: %v", err)
	}
	var add Add
	if err := json.Unmarshal(info.Add, &add); err != nil || !add.Alone {
		t.Errorf("add.json = %s, want alone", info.Add)
	}
	if len(r.Add.Held) != 0 {
		t.Errorf("held = %v, want none for an add with no project", r.Add.Held)
	}
}

func TestAddAnalysesAnAddToAProjectWithTheSetBeforeAndTheAddAfter(t *testing.T) {
	f, p := reactShop(t)
	f.trivy.db = map[string][]fakeFinding{
		"zod@3.23.8":     {{id: "CVE-2026-9", severity: "HIGH"}},
		"lodash@4.17.21": {{id: "CVE-2021-23337", severity: "MEDIUM", fixed: "4.17.22"}},
	}
	_, info := queueAdd(t, f, AddRequest{Ecosystem: store.NPM, ProjectID: p.ID, Packages: zod()})
	r := resultOf(t, info)
	if r.Before != (Vector{0, 0, 1, 0, 0}) || r.After == nil || *r.After != (Vector{0, 1, 1, 0, 0}) {
		t.Fatalf("before %v, after %v; want lodash's CVE before, zod's joining after", r.Before, r.After)
	}
	if r.Add.Unchanged != 4 || len(r.Add.Packages) != 1 || r.Add.Packages[0].Publisher.Name != "colinhacks" || len(r.Add.Packages[0].CVEs) != 1 {
		t.Fatalf("add = %+v, want zod with its CVE and 4 packages unchanged", r.Add)
	}
	if len(r.Add.Held) != 0 {
		t.Errorf("held = %v, want none: no CVE of the add names a package the project held", r.Add.Held)
	}
}

func TestAddCarriesTheMovedDependenciesAsMajorJumpsWithTheirFamily(t *testing.T) {
	f, p := reactShop(t)
	_, info := queueAdd(t, f, AddRequest{Ecosystem: store.NPM, ProjectID: p.ID,
		Packages: []Pin{{"drei", "10.0.0"}, {"three", "0.160.0"}},
		Moves:    []Pin{{"react", "19.0.0"}, {"react-dom", "19.0.0"}}})
	r := resultOf(t, info)
	family := map[string]string{}
	for _, d := range r.Dependencies {
		if d.Name == "react" || d.Name == "react-dom" {
			if d.Current != "18.3.1" || d.Jump != "19.0.0" {
				t.Errorf("%s = %+v, want a jump from 18.3.1 to 19.0.0", d.Name, d)
			}
			family[d.Name] = d.Family
		}
	}
	if family["react"] == "" || family["react"] != family["react-dom"] {
		t.Fatalf("families = %v, want react and react-dom in one", family)
	}
	if len(r.Add.Peers) != 0 {
		t.Errorf("peers = %+v, want none once react moves", r.Add.Peers)
	}
}

func TestAddRecordsAPeerConflictNoReleaseResolves(t *testing.T) {
	f, p := reactShop(t)
	_, info := queueAdd(t, f, AddRequest{Ecosystem: store.NPM, ProjectID: p.ID, Packages: []Pin{{"fiber", "1.0.0"}}})
	r := resultOf(t, info)
	want := []PeerConflict{{Dependency: "fiber", Version: "1.0.0", Peer: "react", Range: "^19.0.0", ProjectVersion: "18.3.1"}}
	if !slices.EqualFunc(r.Add.Peers, want, func(a, b PeerConflict) bool { return fmt.Sprint(a) == fmt.Sprint(b) }) {
		t.Fatalf("peers = %+v, want %+v", r.Add.Peers, want)
	}
}

func TestAddWritesEachAddedPackagesLockfileWhereTheExportReadsIt(t *testing.T) {
	f, p := reactShop(t)
	_, info := queueAdd(t, f, AddRequest{Ecosystem: store.NPM, ProjectID: p.ID, Packages: zod()})
	resultOf(t, info)
	e := &Export{Analysis: AnalysisRef{Dir: filepath.Join(p.Dir, "analyses", info.ID)}}
	pkgs, err := e.readLockfile(e.candidateLockfilePath("zod", "3.23.8"))
	if err != nil || len(pkgs) == 0 || !slices.ContainsFunc(pkgs, func(l npm.LockPackage) bool { return l.Key() == "zod@3.23.8" }) {
		t.Fatalf("the export's lockfile of zod: %v, %v", pkgs, err)
	}
}

func TestAddFailsAPipAddWhosePinsTheResolverRefusesWithItsCause(t *testing.T) {
	index := &fakeIndex{files: []pipFile{{name: "demo-1.0-py3-none-any.whl", upload: oldDate}}}
	f := newTreeFixture(t, nil, index)
	f.ready(t)
	f.uv.err = errors.New("uv pip compile: no solution for demo==1.0")
	_, info := queueAdd(t, f, AddRequest{Ecosystem: store.Pip, Packages: []Pin{{"demo", "1.0"}}})
	if info.State != store.Failed || info.Failure == nil || !strings.Contains(info.Failure.Message, "no solution for demo==1.0") {
		t.Fatalf("state %s, failure %+v; want the resolver's cause", info.State, info.Failure)
	}
}

func TestAddLeavesAnUpdatesResultAsA080AnalysisWroteIt(t *testing.T) {
	for name, v := range map[string]any{"npm": Result{}, "pip": PipResult{}} {
		raw, _ := json.Marshal(v)
		if strings.Contains(string(raw), `"add"`) {
			t.Errorf("an %s update's result holds an add key: %s", name, raw)
		}
	}
}

func TestQueueAddRefusesAnNpmAddOfADependencyTheProjectHolds(t *testing.T) {
	f, p := reactShop(t)
	_, _, err := f.svc.QueueAdd(context.Background(), AddRequest{Ecosystem: store.NPM, ProjectID: p.ID, Packages: []Pin{{"react", "19.0.0"}, {"zod", "3.23.8"}}})
	if !errors.Is(err, ErrAddRequest) || !strings.Contains(err.Error(), "react is already in the project; an update moves it") {
		t.Fatalf("err = %v, want react refused as held", err)
	}
	if infos, _ := f.st.Analyses(p.ID); len(infos) != 1 {
		t.Errorf("analyses = %d, want the crossing alone", len(infos))
	}
}

func TestQueueAddRefusesAMoveOfAPackageTheProjectDoesNotHold(t *testing.T) {
	f, p := reactShop(t)
	_, _, err := f.svc.QueueAdd(context.Background(), AddRequest{Ecosystem: store.NPM, ProjectID: p.ID, Packages: zod(), Moves: []Pin{{"tiny", "2.0.5"}}})
	if !errors.Is(err, ErrAddRequest) || !strings.Contains(err.Error(), "tiny is not in the project; an add moves only the project's dependencies") {
		t.Fatalf("err = %v, want the move of tiny refused", err)
	}
	_, _, err = f.svc.QueueAdd(context.Background(), AddRequest{Ecosystem: store.NPM, Packages: zod(), Moves: []Pin{{"react", "19.0.0"}}})
	if !errors.Is(err, ErrAddRequest) || !strings.Contains(err.Error(), "an add with no project moves no dependency") {
		t.Fatalf("err = %v, want a move refused with no project", err)
	}
	if infos, _ := f.st.Analyses(p.ID); len(infos) != 1 {
		t.Errorf("analyses = %d, want the crossing alone", len(infos))
	}
	if projects, _ := f.st.Projects(); len(projects) != 1 {
		t.Errorf("projects = %d, want the shop alone", len(projects))
	}
}

func TestAddFailsWhenTheRegistryGivesNoMetadataForAPin(t *testing.T) {
	f, p := reactShop(t)
	_, info := queueAdd(t, f, AddRequest{Ecosystem: store.NPM, ProjectID: p.ID, Packages: []Pin{{"ghost", "1.0.0"}}})
	want := "ghost@1.0.0: the registry gave no metadata for this version, so its release date and peers were not checked"
	if info.State != store.Failed || info.Failure == nil || !strings.Contains(info.Failure.Message, want) {
		t.Fatalf("state %s, failure %+v; want %q", info.State, info.Failure, want)
	}
}

func TestAddRefusesAPinOrAMoveTheAgeRuleDoesNotAccept(t *testing.T) {
	f, p := reactShop(t)
	for _, req := range []struct {
		add  AddRequest
		want string
	}{
		{AddRequest{Ecosystem: store.NPM, ProjectID: p.ID, Packages: []Pin{{"drei", "9.2.0"}, {"three", "0.160.0"}}}, "drei@9.2.0 is too new for this instance: published 2026-05-30, and the instance takes releases at least 14 days old"},
		{AddRequest{Ecosystem: store.NPM, ProjectID: p.ID, Packages: zod(), Moves: []Pin{{"react", "19.1.0"}}}, "react@19.1.0 is too new for this instance"},
	} {
		_, info := queueAdd(t, f, req.add)
		if info.State != store.Failed || info.Failure == nil || !strings.Contains(info.Failure.Message, req.want) {
			t.Errorf("state %s, failure %+v; want %q", info.State, info.Failure, req.want)
		}
	}

	index := &fakeIndex{files: []pipFile{{name: "demo-1.0-py3-none-any.whl", upload: youngDate}}}
	pf := newTreeFixture(t, nil, index)
	pf.ready(t)
	pf.uv.set = []runner.Resolved{{Name: "demo", Version: "1.0"}}
	_, info := queueAdd(t, pf, AddRequest{Ecosystem: store.Pip, Packages: []Pin{{"demo", "1.0"}}})
	want := "demo 1.0 is too new for this instance: published 2026-05-30, and the instance takes releases at least 14 days old"
	if info.State != store.Failed || info.Failure == nil || !strings.Contains(info.Failure.Message, want) {
		t.Fatalf("pip: state %s, failure %+v; want %q", info.State, info.Failure, want)
	}
	if calls := pf.uv.Calls(); len(calls) != 0 {
		t.Errorf("uv ran %d times, want none for a refused pin", len(calls))
	}
}

func TestAddRecordsEveryPeerConflictItsVersionsCarryWhateverCheckOffered(t *testing.T) {
	f, p := reactShop(t)
	for _, c := range []struct {
		add  AddRequest
		want PeerConflict
	}{
		{
			AddRequest{Ecosystem: store.NPM, ProjectID: p.ID, Packages: []Pin{{"drei", "10.0.0"}, {"three", "0.160.0"}}},
			PeerConflict{Dependency: "drei", Version: "10.0.0", Peer: "react", Range: "^19.0.0", ProjectVersion: "18.3.1", Accepting: "9.1.0"},
		},
		{
			AddRequest{Ecosystem: store.NPM, ProjectID: p.ID, Packages: zod(), Moves: []Pin{{"react-dom", "19.0.0"}}},
			PeerConflict{Dependency: "react-dom", Version: "19.0.0", Peer: "react", Range: "^19.0.0", ProjectVersion: "18.3.1", Accepting: "18.3.1"},
		},
	} {
		_, info := queueAdd(t, f, c.add)
		r := resultOf(t, info)
		got, _ := json.Marshal(r.Add.Peers)
		want, _ := json.Marshal([]PeerConflict{c.want})
		if string(got) != string(want) {
			t.Errorf("peers = %s, want %s", got, want)
		}
	}
}

func TestAddWithNoProjectTakesTheDeploymentsPipTarget(t *testing.T) {
	index := &fakeIndex{files: []pipFile{{name: "demo-1.0-py3-none-any.whl", upload: oldDate}}}
	f := newTreeFixture(t, nil, index)
	f.ready(t)
	target := store.PipTarget{Python: "3.12.4", OS: "linux", CPU: "x86_64", Glibc: "2.36", UvVer: "0.13.8"}
	f.svc.PipTarget = target
	uvDir := filepath.Join(f.st.Root(), "tools", "uv")
	if err := os.Rename(filepath.Join(uvDir, store.DefaultPipTarget.UvVer), filepath.Join(uvDir, target.UvVer)); err != nil {
		t.Fatal(err)
	}
	f.uv.set = []runner.Resolved{{Name: "demo", Version: "1.0"}}
	lookupTree(t, f, LookupRequest{Ecosystem: store.Pip, Name: "demo"})
	if calls := f.uv.Calls(); len(calls) != 1 || calls[0].Target != target {
		t.Fatalf("uv calls = %+v, want one for the deployment's target %+v", calls, target)
	}
	p, _ := queueAdd(t, f, AddRequest{Ecosystem: store.Pip, Packages: []Pin{{"demo", "1.0"}}})
	if p.PipTarget != target {
		t.Fatalf("the add's project targets %+v, want %+v", p.PipTarget, target)
	}
}

func TestLookupReadsTheProjectsSetAfterTheRuleAndSkipsADamagedLockfile(t *testing.T) {
	f, p := reactShop(t)
	lock := filepath.Join(p.Dir, "analyses", "20260401T100000Z", "project", "pnpm-lock.yaml")
	if err := os.WriteFile(lock, []byte("packages: [\n\t{ not yaml"), 0o664); err != nil {
		t.Fatal(err)
	}
	got, err := f.svc.Lookup(context.Background(), LookupRequest{Ecosystem: store.NPM, ProjectID: p.ID, Name: "Bad Name"})
	if err != nil || got.State != LookupMalformed {
		t.Fatalf("lookup = %+v, %v; want the name's rule before the set is read", got, err)
	}
	got, err = f.svc.Lookup(context.Background(), LookupRequest{Ecosystem: store.NPM, ProjectID: p.ID, Name: "zod"})
	if err != nil || got.State != LookupFound || got.Publisher.Name != "colinhacks" {
		t.Fatalf("lookup = %+v, %v; want zod's registry facts", got, err)
	}
	if got.Tree == nil {
		t.Errorf("tree = nil, want one: a damaged lockfile is skipped")
	}
}

func TestQueueAddWritesAddJSONWholeBeforeItSubmitsTheJob(t *testing.T) {
	f, p := reactShop(t)
	var seen *Add
	f.svc.beforeSubmit = func(dir string) {
		raw, err := os.ReadFile(filepath.Join(dir, "add.json"))
		var add Add
		if err == nil && json.Unmarshal(raw, &add) == nil {
			seen = &add
		}
	}
	queueAdd(t, f, AddRequest{Ecosystem: store.NPM, ProjectID: p.ID, Packages: zod()})
	if seen == nil || len(seen.Packages) != 1 || seen.Packages[0] != zod()[0] {
		t.Fatalf("add.json at the submit = %+v, want zod whole", seen)
	}
}

// A crash between the two first writes of an add must never leave a queued
// status.json without its add.json: the start would keep it, and Start
// again would queue an update in its place. With add.json first, the crash
// leaves no status.json, and the start removes the directory.
func TestQueueAddWritesAddJSONBeforeTheQueuedStatus(t *testing.T) {
	f, p := reactShop(t)
	crashed := t.TempDir()
	var copied string
	f.svc.beforeSeed = func(dir string) {
		copied = filepath.Join(crashed, "projects", p.ID, "analyses", filepath.Base(dir))
		if err := os.CopyFS(copied, os.DirFS(dir)); err != nil {
			t.Errorf("copy the pending directory: %v", err)
		}
	}
	queueAdd(t, f, AddRequest{Ecosystem: store.NPM, ProjectID: p.ID, Packages: zod()})
	if copied == "" {
		t.Fatal("the add never seeded its status")
	}
	if _, err := os.Stat(filepath.Join(copied, "add.json")); err != nil {
		t.Errorf("add.json before the queued status: %v, want it written", err)
	}
	if _, err := os.Stat(filepath.Join(copied, "status.json")); !os.IsNotExist(err) {
		t.Errorf("status.json before add.json: %v, want it absent", err)
	}

	s, err := store.Open(crashed)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if _, err := s.RemoveOrphanDirs(); err != nil {
		t.Fatalf("RemoveOrphanDirs: %v", err)
	}
	entries, err := os.ReadDir(filepath.Dir(copied))
	if err != nil {
		t.Fatalf("read analyses: %v", err)
	}
	if len(entries) != 0 {
		t.Errorf("the start kept %d directories of a crashed add, want none", len(entries))
	}
}

func TestQueueAddRefusesAMoveThatBreaksARuleWithTheRule(t *testing.T) {
	f, p := reactShop(t)
	many := make([]Pin, 51)
	for i := range many {
		many[i] = Pin{Name: fmt.Sprintf("dep%d", i), Version: "1.0.0"}
	}
	project := strings.Repeat("x", 300)
	for _, c := range []struct {
		req  AddRequest
		want string
	}{
		{AddRequest{Ecosystem: store.NPM, ProjectID: p.ID, Packages: zod(), Moves: many}, "an add moves at most 50 dependencies; this one moves 51"},
		{AddRequest{Ecosystem: store.NPM, ProjectID: p.ID, Packages: zod(), Moves: []Pin{{"Bad Name", "1.0.0"}}}, "Bad Name: An npm name is at most 214 characters"},
		{AddRequest{Ecosystem: store.NPM, ProjectID: p.ID, Packages: zod(), Moves: []Pin{{"react", "^19.0.0"}}}, "react: An npm version is exact"},
		{AddRequest{Ecosystem: store.NPM, ProjectID: p.ID, Packages: zod(), Moves: []Pin{{"react", "19.0.0"}, {"react", "19.0.0"}}}, "react is named twice"},
		{AddRequest{Ecosystem: store.Pip, Packages: []Pin{{"demo", "1.0"}}, Moves: []Pin{{"idna", "3.7"}}}, "a pip add moves no dependency"},
		{AddRequest{Ecosystem: store.NPM, ProjectID: project, Packages: zod()}, fmt.Sprintf("no project %q", cleanText(project, shownProjectID))},
	} {
		_, _, err := f.svc.QueueAdd(context.Background(), c.req)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("QueueAdd(moves %d) = %v, want %q", len(c.req.Moves), err, c.want)
		}
	}
	if infos, _ := f.st.Analyses(p.ID); len(infos) != 1 {
		t.Errorf("analyses = %d, want the crossing alone", len(infos))
	}
}

// pipCrossing writes a done pip analysis of project, id, whose result
// holds pkgs (name@version) and, for an add, its add.json.
func pipCrossing(t *testing.T, p store.Project, id string, add *Add, pkgs ...string) {
	t.Helper()
	dir := filepath.Join(p.Dir, "analyses", id)
	if err := os.MkdirAll(dir, 0o770); err != nil {
		t.Fatal(err)
	}
	var result PipResult
	for _, key := range pkgs {
		name, version, _ := strings.Cut(key, "@")
		result.Packages = append(result.Packages, PipPackage{Name: name, Version: version})
	}
	raw, _ := json.Marshal(result)
	writes := map[string][]byte{"status.json": []byte(`{"state":"done"}`), "pip-result.json": raw}
	if add != nil {
		writes["add.json"], _ = json.Marshal(add)
	}
	for name, body := range writes {
		if err := os.WriteFile(filepath.Join(dir, name), body, 0o664); err != nil {
			t.Fatal(err)
		}
	}
	if add != nil {
		seal(t, p, id, id, slices.Concat(add.Packages, add.Moves)...)
	}
}

func TestAddAnalysesAPipAddWithTheEarlierAddsAndWhatItBrings(t *testing.T) {
	wheel := func(name string) []pipFile { return []pipFile{{name: name + "-py3-none-any.whl", upload: oldDate}} }
	index := &fakeIndex{files: wheel("demo-1.0"), pages: map[string][]pipFile{"idna": wheel("idna-3.7"), "certifi": wheel("certifi-2024.2.2")}}
	f := newTreeFixture(t, nil, index)
	f.ready(t)
	p, err := f.st.CreatePipProject("tools", []store.RequirementsFile{{Name: "requirements.txt", Data: []byte("demo==1.0\n")}}, store.DefaultPipTarget)
	if err != nil {
		t.Fatalf("CreatePipProject: %v", err)
	}
	pipCrossing(t, p, "20260401T100000Z", nil, "demo@1.0")
	pipCrossing(t, p, "20260402T100000Z", &Add{Packages: []Pin{{"idna", "3.7"}}}, "demo@1.0", "idna@3.7")

	_, _, err = f.svc.QueueAdd(context.Background(), AddRequest{Ecosystem: store.Pip, ProjectID: p.ID, Packages: []Pin{{"idna", "3.8"}}})
	if !errors.Is(err, ErrAddRequest) || !strings.Contains(err.Error(), "idna is already in the project; an update moves it") {
		t.Fatalf("err = %v, want idna refused as held by the earlier add", err)
	}

	f.uv.set = []runner.Resolved{{Name: "certifi", Version: "2024.2.2"}, {Name: "demo", Version: "1.0"}, {Name: "idna", Version: "3.7"}}
	_, info := queueAdd(t, f, AddRequest{Ecosystem: store.Pip, ProjectID: p.ID, Packages: []Pin{{"certifi", "2024.2.2"}}})
	if info.State != store.Done {
		t.Fatalf("state = %s (%+v), want done", info.State, info.Failure)
	}
	var r PipResult
	if err := json.Unmarshal(info.PipResult, &r); err != nil || r.Add == nil {
		t.Fatalf("pip-result.json holds no add: %s", info.PipResult)
	}
	if len(r.Add.Packages) != 1 || r.Add.Packages[0].Name != "certifi" || r.Add.Packages[0].Published != oldDate || r.Add.Unchanged != 2 {
		t.Fatalf("add = %+v, want certifi brought and demo and idna unchanged", r.Add)
	}
	calls := f.uv.Calls()
	if len(calls) != 1 || !strings.Contains(string(calls[0].Requirements), "idna==3.7") || !strings.Contains(string(calls[0].Requirements), "certifi==2024.2.2") {
		t.Fatalf("uv requirements = %q, want the earlier add's idna and certifi", calls)
	}
}

func TestPipAddSignsAndPinsAPackageTheProjectResolvedBeforeAtTheSameVersion(t *testing.T) {
	wheel := func(name string) []pipFile { return []pipFile{{name: name + "-py3-none-any.whl", upload: oldDate}} }
	index := &fakeIndex{files: wheel("requests-2.32.3"), pages: map[string][]pipFile{"idna": wheel("idna-3.10"), "punycode": wheel("punycode-1.0")}}
	f := newTreeFixture(t, nil, index)
	f.ready(t)
	p, err := f.st.CreatePipProject("tools", []store.RequirementsFile{{Name: "requirements.txt", Data: []byte("requests==2.32.3\n")}}, store.DefaultPipTarget)
	if err != nil {
		t.Fatalf("CreatePipProject: %v", err)
	}
	// requests already brings idna 3.10, so the add names a package the
	// project resolves at the same version; punycode is new.
	pipCrossing(t, p, "20260401T100000Z", nil, "idna@3.10", "requests@2.32.3")
	f.uv.set = []runner.Resolved{{Name: "idna", Version: "3.10"}, {Name: "punycode", Version: "1.0"}, {Name: "requests", Version: "2.32.3"}}
	_, info := queueAdd(t, f, AddRequest{Ecosystem: store.Pip, ProjectID: p.ID, Packages: []Pin{{"idna", "3.10"}}})
	if info.State != store.Done {
		t.Fatalf("state = %s (%+v), want done", info.State, info.Failure)
	}
	var r PipResult
	if err := json.Unmarshal(info.PipResult, &r); err != nil || r.Add == nil {
		t.Fatalf("pip-result.json holds no add: %s", info.PipResult)
	}
	review := PipReviewOf(r, nil)
	if want := []archive.ReviewAdded{{Name: "idna", Version: "3.10"}, {Name: "punycode", Version: "1.0", Via: "idna"}}; !reflect.DeepEqual(review.Added, want) {
		t.Fatalf("added = %+v, want %+v: the add names idna, which brings punycode", review.Added, want)
	}
	set := sealSigned(t, f, p, info.ID, review, Pin{"idna", "3.10"}, Pin{"punycode", "1.0"}, Pin{"requests", "2.32.3"})
	if _, hidden := set.Versions["punycode"]; hidden || set.Versions["idna"] != "3.10" {
		t.Errorf("versions = %v, want idna 3.10 pinned by the add, and no punycode", set.Versions)
	}
}

func TestPipAddSignsAndAsksReasonsForAPackageTheProjectHeldAtAnotherVersion(t *testing.T) {
	wheel := func(name string) []pipFile { return []pipFile{{name: name + "-py3-none-any.whl", upload: oldDate}} }
	index := &fakeIndex{files: wheel("requests-2.32.3"), pages: map[string][]pipFile{
		"httpx": wheel("httpx-0.28.1"), "urllib3": append(wheel("urllib3-1.26.0"), wheel("urllib3-2.2.0")...),
	}}
	f := newTreeFixture(t, nil, index)
	f.ready(t)
	p, err := f.st.CreatePipProject("tools", []store.RequirementsFile{{Name: "requirements.txt", Data: []byte("requests==2.32.3\n")}}, store.DefaultPipTarget)
	if err != nil {
		t.Fatalf("CreatePipProject: %v", err)
	}
	pipCrossing(t, p, "20260401T100000Z", nil, "requests@2.32.3", "urllib3@1.26.0")
	// The add's resolution moves the project's urllib3 to 2.2.0, whose
	// CVE no version fixes.
	f.uv.set = []runner.Resolved{{Name: "httpx", Version: "0.28.1"}, {Name: "requests", Version: "2.32.3"}, {Name: "urllib3", Version: "2.2.0"}}
	f.trivy.db = map[string][]fakeFinding{"urllib3@2.2.0": {{id: "CVE-2099-0042", severity: "CRITICAL"}}}
	_, info := queueAdd(t, f, AddRequest{Ecosystem: store.Pip, ProjectID: p.ID, Packages: []Pin{{"httpx", "0.28.1"}}})
	if info.State != store.Done {
		t.Fatalf("state = %s (%+v), want done", info.State, info.Failure)
	}
	var r PipResult
	if err := json.Unmarshal(info.PipResult, &r); err != nil || r.Add == nil {
		t.Fatalf("pip-result.json holds no add: %s", info.PipResult)
	}
	if got := CheckPipReasons(r, nil); !slices.ContainsFunc(got, func(s string) bool { return strings.Contains(s, "urllib3 2.2.0 keeps CVE-2099-0042") }) {
		t.Errorf("problems = %q, want urllib3 2.2.0's CVE to ask a reason: the project held 1.26.0", got)
	}
	review := PipReviewOf(r, nil)
	if want := []archive.ReviewAdded{{Name: "httpx", Version: "0.28.1"}, {Name: "urllib3", Version: "2.2.0", Via: "httpx"}}; !reflect.DeepEqual(review.Added, want) {
		t.Errorf("added = %+v, want %+v", review.Added, want)
	}
	if review.Unchanged != 1 || r.Add.Unchanged != 1 {
		t.Errorf("unchanged = %d and %d, want 1: only requests 2.32.3 was the project's", review.Unchanged, r.Add.Unchanged)
	}
	if want := []string{"requests@2.32.3"}; !slices.Equal(r.Add.Held, want) {
		t.Errorf("held = %q, want %q", r.Add.Held, want)
	}
}

// sealSigned replaces p's exports with one of analysisID that ships pins
// and signs review, and returns the project's set that reads it.
func sealSigned(t *testing.T, f *treeFixture, p store.Project, analysisID string, review archive.Review, pins ...Pin) Set {
	t.Helper()
	raw, _ := json.Marshal(review)
	var signed map[string]any
	if err := json.Unmarshal(raw, &signed); err != nil {
		t.Fatal(err)
	}
	unseal(t, p)
	sealReviewed(t, p, "20260402T110000Z", analysisID, pins, signed)
	set, err := f.svc.projectSet(p)
	if err != nil {
		t.Fatalf("projectSet: %v", err)
	}
	return set
}

func TestPipAddOfSeveralPackagesSignsEachHiddenOneWithTheNamedPackageThatPullsIt(t *testing.T) {
	wheel := func(name string) []pipFile { return []pipFile{{name: name + "-py3-none-any.whl", upload: oldDate}} }
	index := &fakeIndex{files: wheel("demo-1.0"), pages: map[string][]pipFile{
		"httpx": wheel("httpx-0.28.1"), "rich": wheel("rich-13.9.4"), "anyio": wheel("anyio-4.7.0"),
		"pygments": wheel("pygments-2.18.0"), "sniffio": wheel("sniffio-1.3.1"),
	}}
	f := newTreeFixture(t, nil, index)
	f.ready(t)
	p, err := f.st.CreatePipProject("tools", []store.RequirementsFile{{Name: "requirements.txt", Data: []byte("demo==1.0\n")}}, store.DefaultPipTarget)
	if err != nil {
		t.Fatalf("CreatePipProject: %v", err)
	}
	pipCrossing(t, p, "20260401T100000Z", nil, "demo@1.0")
	// Each named package's own resolution: rich pulls pygments, httpx
	// pulls anyio, and both pull sniffio.
	own := map[string][]runner.Resolved{
		"rich":  {{Name: "pygments", Version: "2.18.0"}, {Name: "rich", Version: "13.9.4"}, {Name: "sniffio", Version: "1.3.1"}},
		"httpx": {{Name: "anyio", Version: "4.7.0"}, {Name: "httpx", Version: "0.28.1"}, {Name: "sniffio", Version: "1.3.1"}},
	}
	f.uv.setOf = func(in runner.CompileInput) []runner.Resolved {
		req := string(in.Requirements)
		for name, set := range own {
			if req == name+"=="+set[slices.IndexFunc(set, func(r runner.Resolved) bool { return r.Name == name })].Version+"\n" {
				return set
			}
		}
		return []runner.Resolved{{Name: "anyio", Version: "4.7.0"}, {Name: "demo", Version: "1.0"}, {Name: "httpx", Version: "0.28.1"}, {Name: "pygments", Version: "2.18.0"}, {Name: "rich", Version: "13.9.4"}, {Name: "sniffio", Version: "1.3.1"}}
	}
	_, info := queueAdd(t, f, AddRequest{Ecosystem: store.Pip, ProjectID: p.ID, Packages: []Pin{{"rich", "13.9.4"}, {"httpx", "0.28.1"}}})
	if info.State != store.Done {
		t.Fatalf("state = %s (%+v), want done", info.State, info.Failure)
	}
	var r PipResult
	if err := json.Unmarshal(info.PipResult, &r); err != nil || r.Add == nil {
		t.Fatalf("pip-result.json holds no add: %s", info.PipResult)
	}
	review := PipReviewOf(r, nil)
	want := []archive.ReviewAdded{
		{Name: "httpx", Version: "0.28.1"}, {Name: "rich", Version: "13.9.4"},
		{Name: "anyio", Version: "4.7.0", Via: "httpx"}, {Name: "pygments", Version: "2.18.0", Via: "rich"}, {Name: "sniffio", Version: "1.3.1", Via: "rich"},
	}
	if !reflect.DeepEqual(review.Added, want) {
		t.Fatalf("added = %+v, want %+v", review.Added, want)
	}
	if err := archive.CheckReview(review, archive.Pip); err != nil {
		t.Errorf("the import would keep this review out: %v", err)
	}
	set := sealSigned(t, f, p, info.ID, review, Pin{"anyio", "4.7.0"}, Pin{"demo", "1.0"}, Pin{"httpx", "0.28.1"}, Pin{"pygments", "2.18.0"}, Pin{"rich", "13.9.4"}, Pin{"sniffio", "1.3.1"})
	for _, hidden := range []string{"anyio", "pygments", "sniffio"} {
		if _, ok := set.Versions[hidden]; ok {
			t.Errorf("versions = %v, want no %s pinned", set.Versions, hidden)
		}
	}
	if set.Versions["httpx"] != "0.28.1" || set.Versions["rich"] != "13.9.4" {
		t.Errorf("versions = %v, want httpx and rich pinned by the add", set.Versions)
	}
}

func TestNPMAddRecordsNothingOnlyTheCombinedResolvePlaces(t *testing.T) {
	f, p := reactShop(t)
	// Only the combined resolve, which holds zod and tiny together,
	// brings stray: no probe of one added package holds it, and each
	// probe is closed, so no export ships it.
	f.pnpm.both = map[[2]string][]string{{"tiny@2.0.5", "zod@3.23.8"}: {"stray@1.0.0"}}
	_, info := queueAdd(t, f, AddRequest{Ecosystem: store.NPM, ProjectID: p.ID, Packages: []Pin{{"zod", "3.23.8"}, {"tiny", "2.0.5"}}})
	r := resultOf(t, info)
	if slices.ContainsFunc(r.Add.Packages, func(a AddedPackage) bool { return a.Name == "stray" }) {
		t.Errorf("add = %+v, want stray unrecorded", r.Add.Packages)
	}
	added := ReviewOf(r, request(map[string][]string{"zod": {"3.23.8"}, "tiny": {"2.0.5"}}), nil).Added
	if slices.ContainsFunc(added, func(a archive.ReviewAdded) bool { return a.Name == "stray" }) {
		t.Errorf("added = %+v, want stray unsigned", added)
	}
}

func TestNPMAddSignsAndPinsAPackageTheProjectResolvedBeforeAtTheSameVersion(t *testing.T) {
	f, p := reactShop(t)
	// react already brings loose-envify 1.4.0; the add names it, and its
	// tree brings js-tokens, which the project lacks.
	f.pnpm.trees["loose-envify@1.4.0"] = []string{"js-tokens@4.0.0"}
	_, info := queueAdd(t, f, AddRequest{Ecosystem: store.NPM, ProjectID: p.ID, Packages: []Pin{{"loose-envify", "1.4.0"}}})
	if info.State != store.Done {
		t.Fatalf("state = %s (%+v), want done", info.State, info.Failure)
	}
	var r Result
	if err := json.Unmarshal(info.Result, &r); err != nil || r.Add == nil {
		t.Fatalf("result.json holds no add: %s", info.Result)
	}
	if r.Add.Unchanged != 3 {
		t.Errorf("unchanged = %d, want 3: lodash, react and react-dom, since the add names loose-envify", r.Add.Unchanged)
	}
	review := ReviewOf(r, request(map[string][]string{"loose-envify": {"1.4.0"}}), nil)
	want := []archive.ReviewAdded{{Name: "loose-envify", Version: "1.4.0"}, {Name: "js-tokens", Version: "4.0.0", Via: "loose-envify"}}
	if !reflect.DeepEqual(review.Added, want) {
		t.Fatalf("added = %+v, want %+v", review.Added, want)
	}
	set := sealSigned(t, f, p, info.ID, review, Pin{"js-tokens", "4.0.0"}, Pin{"loose-envify", "1.4.0"})
	if _, hidden := set.Versions["js-tokens"]; hidden || set.Versions["loose-envify"] != "1.4.0" {
		t.Errorf("versions = %v, want loose-envify 1.4.0 pinned by the add, and no js-tokens", set.Versions)
	}
}

func TestTreeListsAtMost500CVEs(t *testing.T) {
	f, p := reactShop(t)
	findings := make([]fakeFinding, 501)
	for i := range findings {
		findings[i] = fakeFinding{id: fmt.Sprintf("CVE-2026-%d", 1000+i), severity: "LOW"}
	}
	f.trivy.db = map[string][]fakeFinding{"tiny@2.0.0": findings}
	got := lookupTree(t, f, LookupRequest{Ecosystem: store.NPM, ProjectID: p.ID, Name: "drei"})
	if len(got.Tree.CVEs) != 500 {
		t.Fatalf("cves = %d, want the bound of 500", len(got.Tree.CVEs))
	}
}

func TestTreeReadsTheFactsOfAtMost200HiddenPackages(t *testing.T) {
	docs := map[string]string{"big": packumentJSON("big", release{"1.0.0", oldDate, "big-author", nil})}
	var tree []string
	for i := range 201 {
		name := fmt.Sprintf("h%03d", i)
		docs[name] = packumentJSON(name, release{"1.0.0", oldDate, "hidden-author", nil})
		tree = append(tree, name+"@1.0.0")
	}
	f := newTreeFixture(t, docs, nil)
	f.ready(t)
	f.pnpm.trees = map[string][]string{"big@1.0.0": tree}
	got := lookupTree(t, f, LookupRequest{Ecosystem: store.NPM, Name: "big"})
	if len(got.Tree.Hidden) != 201 {
		t.Fatalf("hidden = %d, want 201", len(got.Tree.Hidden))
	}
	last, bound := got.Tree.Hidden[200], got.Tree.Hidden[199]
	if bound.Published != oldDate || bound.Publisher.Name != "hidden-author" {
		t.Errorf("the 200th hidden package = %+v, want its facts", bound)
	}
	if last.Published != "" || last.Publisher.State != notAvailable {
		t.Errorf("the 201st hidden package = %+v, want its facts not read", last)
	}
}

func TestPeerConflictKeepsItsRangePrintableAndCut(t *testing.T) {
	f, p := reactShop(t)
	got := lookupTree(t, f, LookupRequest{Ecosystem: store.NPM, ProjectID: p.ID, Name: "wild"})
	if len(got.Tree.Peers) != 1 {
		t.Fatalf("peers = %+v, want wild's conflict with react", got.Tree.Peers)
	}
	rng, raw := got.Tree.Peers[0].Range, "^19.0.0 \x1b[2J"+strings.Repeat("x", 300)
	if strings.ContainsRune(rng, 0x1b) || rng != cleanText(raw, maxPeerRange) || utf8.RuneCountInString(rng) >= utf8.RuneCountInString(raw) {
		t.Fatalf("range = %q (%d runes), want it printable and cut at %d", rng, utf8.RuneCountInString(rng), maxPeerRange)
	}
}

func TestPeerOffersNoPreReleaseTheDeveloperDidNotName(t *testing.T) {
	f, p := reactShop(t)
	got := lookupTree(t, f, LookupRequest{Ecosystem: store.NPM, ProjectID: p.ID, Name: "drei"})
	if len(got.Tree.Peers) != 1 || got.Tree.Peers[0].Accepting != "9.1.0" {
		t.Fatalf("peers = %+v, want 9.1.0 accepting react 18, past 9.3.0-rc.1", got.Tree.Peers)
	}
}

func TestLookupResolvesNoTreeWhenOneToolIsNotReady(t *testing.T) {
	docs := map[string]string{"zod": packumentJSON("zod", release{"3.23.8", oldDate, "colinhacks", nil})}
	npmZod, pipDemo := LookupRequest{Ecosystem: store.NPM, Name: "zod"}, LookupRequest{Ecosystem: store.Pip, Name: "demo"}
	for _, c := range []struct {
		missing string
		path    func(root string, target store.Target) string
		without []LookupRequest
	}{
		{"the CVE database", func(root string, _ store.Target) string { return filepath.Join(root, "trivy-cache", "db") }, []LookupRequest{npmZod, pipDemo}},
		{"the target's pnpm", func(root string, target store.Target) string {
			return filepath.Join(root, "tools", "pnpm", target.PnpmVer)
		}, []LookupRequest{npmZod}},
		{"the target's uv", func(root string, _ store.Target) string {
			return filepath.Join(root, "tools", "uv", store.DefaultPipTarget.UvVer)
		}, []LookupRequest{pipDemo}},
	} {
		t.Run(c.missing, func(t *testing.T) {
			index := &fakeIndex{files: []pipFile{{name: "demo-1.0-py3-none-any.whl", upload: oldDate}}}
			f := newTreeFixture(t, docs, index)
			f.ready(t)
			f.uv.set = []runner.Resolved{{Name: "demo", Version: "1.0"}}
			var installs atomic.Int32
			tools := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				installs.Add(1)
				http.NotFound(w, r)
			}))
			t.Cleanup(tools.Close)
			f.svc.tools.NPMRegistry, f.svc.tools.GitHubAPI, f.svc.tools.PipIndex = tools.URL, tools.URL, tools.URL
			if err := os.RemoveAll(c.path(f.st.Root(), f.st.Settings().Target)); err != nil {
				t.Fatal(err)
			}
			for _, req := range c.without {
				if got := lookup(t, f.svc, req); got.State != LookupFound || got.Tree != nil {
					t.Errorf("%s lookup = %s with tree %+v, want found with no tree", req.Ecosystem, got.State, got.Tree)
				}
			}
			if len(f.pnpm.manifests) != 0 || len(f.uv.Calls()) != 0 || installs.Load() != 0 {
				t.Errorf("pnpm ran %d times, uv %d, installs %d; want none without %s", len(f.pnpm.manifests), len(f.uv.Calls()), installs.Load(), c.missing)
			}
		})
	}
}

func TestSetLeavesOutAnAddThatDidNotFinish(t *testing.T) {
	f, p := reactShop(t)
	for id, state := range map[string]string{"20260402T100000Z": "failed", "20260403T100000Z": "interrupted"} {
		crossing(t, p, id, &Add{Packages: []Pin{{Name: "zod", Version: "3.23.8"}}}, "zod@3.23.8")
		status := filepath.Join(p.Dir, "analyses", id, "status.json")
		if err := os.WriteFile(status, []byte(`{"state":"`+state+`"}`), 0o664); err != nil {
			t.Fatal(err)
		}
	}
	set, err := f.svc.projectSet(p)
	if err != nil {
		t.Fatalf("projectSet: %v", err)
	}
	if _, held := set.Versions["zod"]; held || set.Resolved["zod@3.23.8"] || !set.Resolved["lodash@4.17.21"] {
		t.Fatalf("set = %v, %v; want the done crossing's alone", set.Versions, set.Resolved)
	}
}

func TestSetAppliesTheAddsOldestFirst(t *testing.T) {
	f, p := reactShop(t)
	crossing(t, p, "20260402T100000Z", &Add{Packages: []Pin{{Name: "zod", Version: "3.22.0"}}}, "zod@3.22.0")
	crossing(t, p, "20260403T100000Z", &Add{Packages: []Pin{{Name: "chalk", Version: "5.3.0"}}, Moves: []Pin{{Name: "zod", Version: "3.23.8"}}}, "zod@3.23.8", "chalk@5.3.0")
	set, err := f.svc.projectSet(p)
	if err != nil {
		t.Fatalf("projectSet: %v", err)
	}
	if set.Versions["zod"] != "3.23.8" || set.Versions["chalk"] != "5.3.0" {
		t.Fatalf("versions = %v, want the later add's zod 3.23.8", set.Versions)
	}
}

func TestSetOfTheNextAddReadsTheLockfileAnAddWrote(t *testing.T) {
	f, p := reactShop(t)
	_, info := queueAdd(t, f, AddRequest{Ecosystem: store.NPM, ProjectID: p.ID, Packages: zod()})
	seal(t, p, info.ID, info.ID, zod()...)
	set, err := f.svc.projectSet(p)
	if err != nil {
		t.Fatalf("projectSet: %v", err)
	}
	if !set.Resolved["zod@3.23.8"] || !set.Resolved["lodash@4.17.21"] || set.Versions["zod"] != "3.23.8" {
		t.Fatalf("set = %v, %v; want the add's resolved set", set.Versions, set.Resolved)
	}
}

func TestQueueAddWaitsForTheProjectsLockBeforeReadingIt(t *testing.T) {
	f, p := reactShop(t)
	unlock := f.svc.lockProject(p.ID)
	errs := make(chan error, 1)
	go func() {
		_, _, err := f.svc.QueueAdd(context.Background(), AddRequest{Ecosystem: store.NPM, ProjectID: p.ID, Packages: zod()})
		errs <- err
	}()
	for waiting := false; !waiting; {
		f.svc.mu.Lock()
		waiting = f.svc.projectLocks[p.ID].holders == 2
		f.svc.mu.Unlock()
		runtime.Gosched()
	}
	// A delete that took the lock first removes the project meanwhile.
	if err := f.st.DeleteProjectUnguarded(p.ID); err != nil {
		t.Fatalf("delete: %v", err)
	}
	unlock()
	if err := <-errs; !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("err = %v, want store.ErrNotFound", err)
	}
	if _, err := os.Stat(p.Dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the project's directory is back: %v", err)
	}
}

func TestSetSkipsADamagedAddOrLockfileOfAnEarlierCrossing(t *testing.T) {
	f, p := reactShop(t)
	crossing(t, p, "20260402T100000Z", &Add{Packages: []Pin{{"chalk", "5.3.0"}}}, "chalk@5.3.0")
	crossing(t, p, "20260403T100000Z", &Add{Packages: zod()}, "zod@3.23.8")
	if err := os.WriteFile(filepath.Join(p.Dir, "analyses", "20260402T100000Z", "add.json"), []byte("{"), 0o664); err != nil {
		t.Fatal(err)
	}
	damaged := filepath.Join(p.Dir, "analyses", "20260403T100000Z", "project", "pnpm-lock.yaml")
	if err := os.MkdirAll(filepath.Dir(damaged), 0o770); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(damaged, []byte("packages: ["), 0o664); err != nil {
		t.Fatal(err)
	}
	set, err := f.svc.projectSet(p)
	if err != nil {
		t.Fatalf("projectSet: %v", err)
	}
	if set.Versions["zod"] != "3.23.8" || len(set.Resolved) != 0 {
		t.Fatalf("set = %v, %v; want zod kept and nothing resolved", set.Versions, set.Resolved)
	}
	_, info := queueAdd(t, f, AddRequest{Ecosystem: store.NPM, ProjectID: p.ID, Packages: []Pin{{"lodash-es", "4.17.21"}}})
	if info.State == store.Queued {
		t.Fatalf("the add did not run: %+v", info)
	}
}

func TestQueueAddLeavesNoProjectWhenAnAddOnlyFailsToQueue(t *testing.T) {
	f, _ := reactShop(t)
	f.svc.queue.Close()
	before, _ := f.st.Projects()
	if _, _, err := f.svc.QueueAdd(context.Background(), AddRequest{Ecosystem: store.NPM, Packages: zod()}); err == nil {
		t.Fatal("QueueAdd on a closed queue: no error")
	}
	if after, _ := f.st.Projects(); len(after) != len(before) {
		t.Fatalf("projects = %d, want %d", len(after), len(before))
	}
}

func TestAddNamesTheMoveThatBringsAPackageAsItsVia(t *testing.T) {
	f, p := reactShop(t)
	f.pnpm.trees["react@19.0.0"] = []string{"scheduler@0.25.0"}
	_, info := queueAdd(t, f, AddRequest{Ecosystem: store.NPM, ProjectID: p.ID,
		Packages: []Pin{{"fiber", "1.0.0"}},
		Moves:    []Pin{{"react", "19.0.0"}, {"react-dom", "19.0.0"}}})
	r := resultOf(t, info)
	for _, pkg := range r.Add.Packages {
		if pkg.Name == "scheduler" {
			if pkg.Via != "react" {
				t.Fatalf("scheduler's via = %q, want react, the move that brings it", pkg.Via)
			}
			return
		}
	}
	t.Fatalf("packages = %+v, want scheduler", r.Add.Packages)
}

func TestSetAppliesTwoAddsOfTheSameSecondInTheirIDOrder(t *testing.T) {
	f, p := reactShop(t)
	crossing(t, p, "20260402T100000Z", &Add{Packages: zod(), Moves: []Pin{{"react", "19.0.0"}}}, "zod@3.23.8")
	crossing(t, p, "20260402T100000Z-000001", &Add{Packages: []Pin{{"chalk", "5.3.0"}}, Moves: []Pin{{"react", "19.1.0"}}}, "chalk@5.3.0")
	set, err := f.svc.projectSet(p)
	if err != nil {
		t.Fatalf("projectSet: %v", err)
	}
	if set.Versions["react"] != "19.1.0" || set.Versions["zod"] != "3.23.8" || set.Versions["chalk"] != "5.3.0" {
		t.Fatalf("versions = %v, want the second add's react over the first's", set.Versions)
	}
	if !set.Resolved["chalk@5.3.0"] || set.Resolved["zod@3.23.8"] {
		t.Errorf("resolved = %v, want the second add's lockfile", set.Resolved)
	}
}

func TestAddKeepsInHeldOnlyTheProjectsPackagesACVEOfTheAddNames(t *testing.T) {
	f, p := reactShop(t)
	f.trivy.db = map[string][]fakeFinding{
		"loose-envify@1.4.0": {{id: "CVE-2026-11", severity: "LOW"}},
		"stdlib@1.0.0":       {{id: "CVE-2026-12", severity: "LOW"}},
		"lodash@4.17.21":     {{id: "CVE-2021-23337", severity: "MEDIUM", fixed: "4.17.22"}},
	}
	_, info := queueAdd(t, f, AddRequest{Ecosystem: store.NPM, ProjectID: p.ID,
		Packages: []Pin{{"drei", "10.0.0"}, {"three", "0.160.0"}},
		Moves:    []Pin{{"react", "19.0.0"}, {"react-dom", "19.0.0"}}})
	r := resultOf(t, info)
	if want := []string{"loose-envify@1.4.0"}; !slices.Equal(r.Add.Held, want) {
		t.Errorf("held = %v, want %v: the one held package a CVE of drei's tree names", r.Add.Held, want)
	}
}

func TestHeldKeysHoldsAtMostTheirBound(t *testing.T) {
	before := map[string]bool{"react@18.3.1": true}
	var cves []CVE
	for i := range maxHeld + 1 {
		key := fmt.Sprintf("p%d@1.0.0", i)
		before[key] = true
		cves = append(cves, CVE{ID: "CVE-2026-1", Package: key})
	}
	cves = append(cves, CVE{ID: "CVE-2026-2", Package: "a-new@1.0.0"})
	got := heldKeys(before, []DependencyResult{{Name: "zod", Candidates: []Candidate{{Version: "3.23.8", CVEs: cves}}}})
	if len(got) != maxHeld || !slices.IsSorted(got) || slices.Contains(got, "react@18.3.1") || slices.Contains(got, "a-new@1.0.0") {
		t.Errorf("held = %d keys, sorted %v, want %d sorted keys without react or a-new", len(got), slices.IsSorted(got), maxHeld)
	}
}

// sealReviewed writes a done export id of p's analysis that ships pins
// and signs review.
func sealReviewed(t *testing.T, p store.Project, id, analysisID string, pins []Pin, review map[string]any) {
	t.Helper()
	dir := filepath.Join(p.Dir, "exports", id)
	if err := os.MkdirAll(dir, 0o770); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]any{"analysisId": analysisID, "createdAt": time.Now().UTC(), "packages": pins, "review": review})
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), raw, 0o664); err != nil {
		t.Fatal(err)
	}
}

func TestSetTakesAMoveInsideItsLineThatTheSignedReviewListsInUpdates(t *testing.T) {
	f, p := reactShop(t)
	crossing(t, p, "20260402T100000Z", &Add{Packages: []Pin{{"zod", "3.23.8"}}, Moves: []Pin{{"react", "18.3.2"}}})
	unseal(t, p)
	sealReviewed(t, p, "20260402T110000Z", "20260402T100000Z",
		[]Pin{{"zod", "3.23.8"}, {"react", "18.3.2"}},
		map[string]any{
			"added":   []any{map[string]any{"name": "zod", "version": "3.23.8"}},
			"updates": []any{map[string]any{"name": "react", "from": "18.3.1", "to": "18.3.2"}},
		})
	set, err := f.svc.projectSet(p)
	if err != nil {
		t.Fatalf("projectSet: %v", err)
	}
	if set.Versions["react"] != "18.3.2" || set.Versions["zod"] != "3.23.8" {
		t.Errorf("versions = %v, want react moved to 18.3.2 and zod added", set.Versions)
	}
}

func TestSetTakesThePackagesTheSignedReviewListsNotAPackageAnotherTreeShips(t *testing.T) {
	f, p := reactShop(t)
	crossing(t, p, "20260402T100000Z", &Add{Packages: []Pin{{"zod", "3.23.8"}, {"tiny", "2.0.5"}}, Moves: []Pin{{"react", "19.0.0"}}})
	unseal(t, p)
	// tiny was left out at Review, but zod's tree ships the same version.
	sealReviewed(t, p, "20260402T110000Z", "20260402T100000Z",
		[]Pin{{"zod", "3.23.8"}, {"tiny", "2.0.5"}, {"react", "19.0.0"}},
		map[string]any{
			"added": []any{map[string]any{"name": "zod", "version": "3.23.8"}, map[string]any{"name": "tiny", "version": "2.0.5", "via": "zod"}},
			"jumps": []any{map[string]any{"packages": []any{map[string]any{"name": "react", "from": "18.3.1", "to": "19.0.0"}}, "reason": "Moves with drei."}},
		})
	set, err := f.svc.projectSet(p)
	if err != nil {
		t.Fatalf("projectSet: %v", err)
	}
	if _, ok := set.Versions["tiny"]; ok || set.Versions["zod"] != "3.23.8" || set.Versions["react"] != "19.0.0" {
		t.Fatalf("versions = %v, want zod and react 19.0.0 from the signed lists, and no tiny", set.Versions)
	}
}

// addExportRun seals an add of zod and chalk, chalk bringing ansi-styles,
// with react moved to 19.0.0, for selection, and returns the archive's
// bytes and the manifest the import reads.
func addExportRun(t *testing.T, selection map[string][]string) ([]byte, archive.Manifest) {
	t.Helper()
	exp, exportDir := addExport(t, selection)
	if err := exp.Run(context.Background(), noopEmit); err != nil {
		t.Fatalf("Run: %v", err)
	}
	data := readFile(t, filepath.Join(exportDir, "packages_npm.tar.gz"))
	m, err := archive.ParseManifest(readFile(t, filepath.Join(exportDir, "manifest.json")))
	if err != nil {
		t.Fatal(err)
	}
	return data, m
}

// addExport builds an add's export: zod; chalk with ansi-styles; react's
// move with scheduler and loose-envify; and stray, which only the
// combined resolve places, so no probe ships it.
func addExport(t *testing.T, selection map[string][]string) (*Export, string) {
	t.Helper()
	h := newTestHarness(t)
	h.extra = map[string][]byte{}
	pkgs := map[string][]npm.LockPackage{}
	for _, c := range []struct{ dep, name, version string }{
		{"zod@3.23.8", "zod", "3.23.8"}, {"chalk@5.3.0", "chalk", "5.3.0"}, {"chalk@5.3.0", "ansi-styles", "6.2.1"}, {"react@19.0.0", "react", "19.0.0"},
		{"react@19.0.0", "scheduler", "0.25.0"}, {"react@19.0.0", "loose-envify", "1.4.0"}, {"combined", "stray", "1.0.0"},
	} {
		body := makeTarball(t, tarFile{"package/package.json", fmt.Sprintf(`{"name":%q,"version":%q}`, c.name, c.version)})
		h.extra[fmt.Sprintf("/%s/-/%s-%s.tgz", c.name, c.name, c.version)] = body
		pkgs[c.dep] = append(pkgs[c.dep], npm.LockPackage{Name: c.name, Version: c.version, Integrity: sriOf(body)})
	}
	analysisDir := filepath.Join(t.TempDir(), "analyses", "20261201T080000Z")
	h.buildAnalysis(analysisDir)
	// An add scans the project it starts from beside its lockfile.
	if err := os.WriteFile(filepath.Join(analysisDir, "project.trivy.json"), []byte(`{"SchemaVersion": 2, "Results": []}`), 0o664); err != nil {
		t.Fatal(err)
	}
	for dep, list := range pkgs {
		if dep == "combined" {
			writeLockfile(t, filepath.Join(analysisDir, "combined", "pnpm-lock.yaml"), slices.Concat(pkgs["zod@3.23.8"], pkgs["chalk@5.3.0"], list)...)
			continue
		}
		writeLockfile(t, filepath.Join(analysisDir, "candidates", dep, "pnpm-lock.yaml"), list...)
	}
	candidate := func(name, current, version string) DependencyResult {
		return DependencyResult{Name: name, Current: current, Best: version, CVEs: []CVE{}, Candidates: []Candidate{{Version: version, CVEs: []CVE{}, Key: true, Resolved: true}}}
	}
	react := candidate("react", "18.3.1", "19.0.0")
	react.Jump, react.Best = "19.0.0", ""
	exportDir := filepath.Join(t.TempDir(), "exports", "20261201T090000Z.tmp")
	exp := h.newExport(t, analysisDir, exportDir, false)
	exp.Project.Name = "zod +1"
	exp.Analysis.Result = Result{
		Dependencies: []DependencyResult{candidate("zod", "", "3.23.8"), candidate("chalk", "", "5.3.0"), react},
		Add: &AddResult{Packages: []AddedPackage{
			{Name: "zod", Version: "3.23.8"}, {Name: "chalk", Version: "5.3.0"}, {Name: "ansi-styles", Version: "6.2.1", Via: "chalk"},
			{Name: "scheduler", Version: "0.25.0", Via: "react", Vias: []string{"react"}}, {Name: "loose-envify", Version: "1.4.0", Via: "react", Vias: []string{"react"}},
		}, Moved: []AddedPackage{{Name: "react", Version: "19.0.0", Via: "react", Vias: []string{"react"}}}, Peers: []PeerConflict{}},
	}
	exp.Request = request(selection)
	if len(selection["react"]) > 0 {
		exp.Request = request(selection, jumpReason("drei needs react 19.", "react"))
	}
	if problems := CheckReasons(exp.Analysis.Result, exp.Request, askReasons()); len(problems) > 0 {
		t.Fatalf("CheckReasons = %q, want the add sealed", problems)
	}
	return exp, exportDir
}

func TestAddExportWithNoCombinedLockfileRefusesAtThePackageListWithItsCause(t *testing.T) {
	exp, _ := addExport(t, map[string][]string{"zod": {"3.23.8"}, "react": {"19.0.0"}})
	if err := os.Remove(filepath.Join(exp.Analysis.Dir, "combined", "pnpm-lock.yaml")); err != nil {
		t.Fatal(err)
	}
	_, err := exp.packageList(context.Background(), noopEmit)
	if err == nil || !strings.Contains(err.Error(), "combined resolve") || !strings.Contains(err.Error(), "analyse the project again") {
		t.Errorf("packageList = %v, want the missing combined resolve named with its remedy", err)
	}
	if _, err := exp.combinedKeys(npm.Platform{}); err == nil {
		t.Error("combinedKeys = nil error, want the missing combined lockfile refused, never read as empty")
	}
}

func TestAddSignsAVersionOnlyItsProbeShipsAsHiddenWithItsViaAndAsksItsCVE(t *testing.T) {
	f, p := reactShop(t)
	// zod's probe takes lodash 4.17.22 beside the project's 4.17.21; the
	// combined resolve dedupes it away, yet the export packs the probe.
	f.pnpm.trees["zod@3.23.8"] = []string{"lodash@4.17.22"}
	f.pnpm.drop = map[[2]string][]string{{"zod@3.23.8", "stdlib@1.0.0"}: {"lodash@4.17.22"}}
	f.trivy.db = map[string][]fakeFinding{"lodash@4.17.22": {{id: "CVE-2026-31", severity: "HIGH"}}}
	_, info := queueAdd(t, f, AddRequest{Ecosystem: store.NPM, ProjectID: p.ID, Packages: []Pin{{"zod", "3.23.8"}, {"stdlib", "1.0.0"}}})
	r := resultOf(t, info)
	req := request(map[string][]string{"zod": {"3.23.8"}, "stdlib": {"1.0.0"}})
	want := archive.ReviewAdded{Name: "lodash", Version: "4.17.22", Via: "zod"}
	if got := ReviewOf(r, req, nil); !slices.Contains(got.Added, want) {
		t.Errorf("added = %+v, want %+v", got.Added, want)
	}
	if got := CheckReasons(r, req, askReasons()); !slices.Contains(got, "zod 3.23.8 keeps CVE-2026-31, which no version fixes, and needs a reason") {
		t.Errorf("problems = %q, want lodash 4.17.22's CVE asked on zod", got)
	}
}

func TestAddExportPacksTheAddedTreesAndTheMovesAndNothingTheAddRemoved(t *testing.T) {
	data, m := addExportRun(t, map[string][]string{"zod": {"3.23.8"}, "react": {"19.0.0"}})
	var names []string
	for _, k := range exportArchiveKeys(readArchive(t, data)) {
		if strings.HasSuffix(k, ".tgz") {
			names = append(names, filepath.Base(k))
		}
	}
	slices.Sort(names)
	if want := []string{"loose-envify-1.4.0.tgz", "react-19.0.0.tgz", "scheduler-0.25.0.tgz", "zod-3.23.8.tgz"}; !slices.Equal(names, want) {
		t.Errorf("archive holds %v, want %v: the taken probes alone, so neither chalk's tree nor stray, which only the combined resolve places", names, want)
	}
	want := []archive.ReviewAdded{{Name: "zod", Version: "3.23.8"}, {Name: "scheduler", Version: "0.25.0", Via: "react"}, {Name: "loose-envify", Version: "1.4.0", Via: "react"}}
	if m.Review == nil || !reflect.DeepEqual(m.Review.Added, want) || len(m.Review.Jumps) != 1 {
		t.Errorf("review = %+v (%q), want zod named, the taken move's tree under react and react itself as its jump", m.Review, m.ReviewProblem)
	}
}

func TestAddExportShipsALeftOutMovesVersionATakenProbeHoldsSignedUnderIt(t *testing.T) {
	exp, exportDir := addExport(t, map[string][]string{"zod": {"3.23.8"}})
	// zod's probe holds the moved react as its peer, with scheduler; only
	// react's own probe holds loose-envify.
	probe := filepath.Join(exp.Analysis.Dir, "candidates", "zod@3.23.8", "pnpm-lock.yaml")
	held, err := npm.ParseLockfile(strings.NewReader(string(readFile(t, probe))))
	if err != nil {
		t.Fatal(err)
	}
	moved, err := npm.ParseLockfile(strings.NewReader(string(readFile(t, filepath.Join(exp.Analysis.Dir, "candidates", "react@19.0.0", "pnpm-lock.yaml")))))
	if err != nil {
		t.Fatal(err)
	}
	moved = slices.DeleteFunc(moved, func(p npm.LockPackage) bool { return p.Name == "loose-envify" })
	writeLockfile(t, probe, append(held, moved...)...)
	a := exp.Analysis.Result.Add
	a.Moved[0].Vias = []string{"react", "zod"}
	a.Moved[0].CVEs = []CVE{{ID: "CVE-2026-51", Severity: "HIGH", Package: "react@19.0.0"}}
	a.Packages[3].Vias = []string{"react", "zod"}
	if got := CheckReasons(exp.Analysis.Result, exp.Request, askReasons()); !slices.Contains(got, "zod 3.23.8 keeps CVE-2026-51, which no version fixes, and needs a reason") {
		t.Errorf("problems = %q, want react 19.0.0's CVE asked on zod", got)
	}
	exp.Request.Reasons = append(exp.Request.Reasons, cveReason("react 19.0.0 is the peer zod needs.", "zod"))
	if err := exp.Run(context.Background(), noopEmit); err != nil {
		t.Fatalf("Run: %v, want zod's probe shipped whole", err)
	}
	var names []string
	for _, k := range exportArchiveKeys(readArchive(t, readFile(t, filepath.Join(exportDir, "packages_npm.tar.gz")))) {
		if strings.HasSuffix(k, ".tgz") {
			names = append(names, filepath.Base(k))
		}
	}
	slices.Sort(names)
	if want := []string{"react-19.0.0.tgz", "scheduler-0.25.0.tgz", "zod-3.23.8.tgz"}; !slices.Equal(names, want) {
		t.Errorf("archive holds %v, want %v: zod's probe whole, loose-envify left with the move", names, want)
	}
	m, err := archive.ParseManifest(readFile(t, filepath.Join(exportDir, "manifest.json")))
	if err != nil {
		t.Fatal(err)
	}
	want := []archive.ReviewAdded{{Name: "zod", Version: "3.23.8"}, {Name: "scheduler", Version: "0.25.0", Via: "zod"}, {Name: "react", Version: "19.0.0", Via: "zod"}}
	if m.Review == nil || !reflect.DeepEqual(m.Review.Added, want) || len(m.Review.Jumps) != 0 {
		t.Errorf("review = %+v, want react and scheduler signed under zod, no jump", m.Review)
	}
}

func TestAddExportSealsTheSameAddTwiceToTheSameSHA256(t *testing.T) {
	selection := map[string][]string{"zod": {"3.23.8"}, "chalk": {"5.3.0"}, "react": {"19.0.0"}}
	first, m1 := addExportRun(t, selection)
	second, m2 := addExportRun(t, selection)
	if sha256.Sum256(first) != sha256.Sum256(second) || m1.Archive.SHA256 != m2.Archive.SHA256 {
		t.Errorf("two seals of the same add gave %s and %s", m1.Archive.SHA256, m2.Archive.SHA256)
	}
	if m1.Review == nil || len(m1.Review.Added) != 5 {
		t.Errorf("review = %+v, want the five packages the add brings besides the move", m1.Review)
	}
}

func TestQueueExportRefusesASelectionOutsideTheAdd(t *testing.T) {
	f, p := reactShop(t)
	_, info := queueAdd(t, f, AddRequest{Ecosystem: store.NPM, ProjectID: p.ID,
		Packages: []Pin{{"drei", "10.0.0"}, {"three", "0.160.0"}},
		Moves:    []Pin{{"react", "19.0.0"}, {"react-dom", "19.0.0"}}})
	for name, sel := range map[string]map[string][]string{
		"a move's current version":         {"drei": {"10.0.0"}, "react": {"18.3.1"}},
		"an added package's empty version": {"drei": {""}, "three": {"0.160.0"}},
		"a package the project held":       {"drei": {"10.0.0"}, "lodash": {"4.17.21"}},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := f.svc.QueueExport(p.ID, info.ID, ExportRequest{Selection: sel})
			var invalid *ErrInvalidSelection
			if !errors.As(err, &invalid) || len(invalid.Bad) != 1 {
				t.Fatalf("QueueExport = %v, want one bad entry in an invalid selection", err)
			}
		})
	}
	r := resultOf(t, info)
	if err := addSelectionProblem(r, map[string][]string{"drei": {"10.0.0"}, "three": {"0.160.0"}, "react": {"19.0.0"}, "react-dom": {"19.0.0"}}); err != nil {
		t.Errorf("addSelectionProblem = %v, want the add's packages and moves accepted", err)
	}
	if err := addSelectionProblem(r, map[string][]string{"react": {"18.3.1"}}); err == nil || !strings.Contains(err.Error(), "react@18.3.1") {
		t.Errorf("addSelectionProblem = %v, want react@18.3.1 named", err)
	}
}

func TestAddSignsAPackageATakenProbeNeedsUnderItWhateverTookItFirst(t *testing.T) {
	for name, c := range map[string]struct {
		packages []Pin
		moves    []Pin
		first    string
	}{
		"a named package left out": {packages: []Pin{{"stdlib", "1.0.0"}, {"zod", "3.23.8"}}, first: "stdlib@1.0.0"},
		"a move left out":          {packages: []Pin{{"zod", "3.23.8"}}, moves: []Pin{{"react", "19.0.0"}}, first: "react@19.0.0"},
	} {
		t.Run(name, func(t *testing.T) {
			f, p := reactShop(t)
			f.pnpm.trees[c.first] = []string{"ansi-styles@6.2.1", "scheduler@0.25.0"}
			f.pnpm.trees["zod@3.23.8"] = []string{"ansi-styles@6.2.1"}
			f.trivy.db = map[string][]fakeFinding{"ansi-styles@6.2.1": {{id: "CVE-2026-41", severity: "HIGH"}}}
			_, info := queueAdd(t, f, AddRequest{Ecosystem: store.NPM, ProjectID: p.ID, Packages: c.packages, Moves: c.moves})
			r := resultOf(t, info)
			req := request(map[string][]string{"zod": {"3.23.8"}})
			added := ReviewOf(r, req, nil).Added
			if want := (archive.ReviewAdded{Name: "ansi-styles", Version: "6.2.1", Via: "zod"}); !slices.Contains(added, want) {
				t.Errorf("added = %+v, want %+v", added, want)
			}
			if slices.ContainsFunc(added, func(a archive.ReviewAdded) bool { return a.Name == "scheduler" }) {
				t.Errorf("added = %+v, want scheduler, which only the left-out one needs, unsigned", added)
			}
			if got := CheckReasons(r, req, askReasons()); !slices.Contains(got, "zod 3.23.8 keeps CVE-2026-41, which no version fixes, and needs a reason") {
				t.Errorf("problems = %q, want ansi-styles' CVE asked on zod", got)
			}
		})
	}
}

func TestAddExportShipsAPackageATakenProbeSharesWithALeftOutOne(t *testing.T) {
	exp, exportDir := addExport(t, map[string][]string{"zod": {"3.23.8"}})
	probe := filepath.Join(exp.Analysis.Dir, "candidates", "zod@3.23.8", "pnpm-lock.yaml")
	held, err := npm.ParseLockfile(strings.NewReader(string(readFile(t, probe))))
	if err != nil {
		t.Fatal(err)
	}
	chalk, err := npm.ParseLockfile(strings.NewReader(string(readFile(t, filepath.Join(exp.Analysis.Dir, "candidates", "chalk@5.3.0", "pnpm-lock.yaml")))))
	if err != nil {
		t.Fatal(err)
	}
	ansi := chalk[slices.IndexFunc(chalk, func(p npm.LockPackage) bool { return p.Name == "ansi-styles" })]
	writeLockfile(t, probe, append(held, ansi)...)
	exp.Analysis.Result.Add.Packages[2].Vias = []string{"chalk", "zod"}
	if err := exp.Run(context.Background(), noopEmit); err != nil {
		t.Fatalf("Run: %v", err)
	}
	var names []string
	for _, k := range exportArchiveKeys(readArchive(t, readFile(t, filepath.Join(exportDir, "packages_npm.tar.gz")))) {
		if strings.HasSuffix(k, ".tgz") {
			names = append(names, filepath.Base(k))
		}
	}
	slices.Sort(names)
	if want := []string{"ansi-styles-6.2.1.tgz", "zod-3.23.8.tgz"}; !slices.Equal(names, want) {
		t.Errorf("archive holds %v, want %v: zod installs offline", names, want)
	}
	m, err := archive.ParseManifest(readFile(t, filepath.Join(exportDir, "manifest.json")))
	if err != nil {
		t.Fatal(err)
	}
	if m.Review == nil || !slices.Contains(m.Review.Added, archive.ReviewAdded{Name: "ansi-styles", Version: "6.2.1", Via: "zod"}) {
		t.Errorf("review = %+v, want ansi-styles signed under zod", m.Review)
	}
}

func TestAddSignsALeftOutMovesVersionATakenProbeHoldsUnderItAndAsksItsCVE(t *testing.T) {
	f, p := reactShop(t)
	f.pnpm.trees["zod@3.23.8"] = []string{"react@19.0.0", "scheduler@0.25.0"}
	f.pnpm.trees["react@19.0.0"] = []string{"scheduler@0.25.0", "js-tokens@4.0.0"}
	f.trivy.db = map[string][]fakeFinding{
		"react@19.0.0":     {{id: "CVE-2026-51", severity: "HIGH"}},
		"scheduler@0.25.0": {{id: "CVE-2026-52", severity: "HIGH"}},
	}
	_, info := queueAdd(t, f, AddRequest{Ecosystem: store.NPM, ProjectID: p.ID, Packages: []Pin{{"zod", "3.23.8"}}, Moves: []Pin{{"react", "19.0.0"}}})
	r := resultOf(t, info)

	req := request(map[string][]string{"zod": {"3.23.8"}})
	added := ReviewOf(r, req, nil).Added
	for _, want := range []archive.ReviewAdded{{Name: "react", Version: "19.0.0", Via: "zod"}, {Name: "scheduler", Version: "0.25.0", Via: "zod"}} {
		if !slices.Contains(added, want) {
			t.Errorf("added = %+v, want %+v", added, want)
		}
	}
	if slices.ContainsFunc(added, func(a archive.ReviewAdded) bool { return a.Name == "js-tokens" }) {
		t.Errorf("added = %+v, want js-tokens, which only the left-out move's probe holds, unsigned", added)
	}
	if got, want := CheckReasons(r, req, askReasons()), "zod 3.23.8 keeps CVE-2026-51 and CVE-2026-52, which no version fixes, and needs a reason"; !slices.Contains(got, want) {
		t.Errorf("problems = %q, want %q", got, want)
	}

	taken := request(map[string][]string{"zod": {"3.23.8"}, "react": {"19.0.0"}}, jumpReason("zod needs react 19.", "react"))
	added = ReviewOf(r, taken, nil).Added
	if slices.ContainsFunc(added, func(a archive.ReviewAdded) bool { return a.Name == "react" }) {
		t.Errorf("added = %+v, want the taken move signed as its jump, not as an added package", added)
	}
	for _, want := range []archive.ReviewAdded{{Name: "scheduler", Version: "0.25.0", Via: "react"}, {Name: "js-tokens", Version: "4.0.0", Via: "react"}} {
		if !slices.Contains(added, want) {
			t.Errorf("added = %+v, want %+v: a taken move comes first", added, want)
		}
	}
}

func TestSetReadsNothingAsHeldFromAnExportManifestPastTheBound(t *testing.T) {
	f, p := reactShop(t)
	crossing(t, p, "20260402T100000Z", &Add{Packages: zod()}, "lodash@4.17.21", "react@18.3.1", "zod@3.23.8")
	path := filepath.Join(p.Dir, "exports", "20260402T100000Z", "manifest.json")
	// Valid JSON past the bound: only the bounded read refuses it.
	padded := append(bytes.Repeat([]byte(" "), archive.MaxManifestSize), readFile(t, path)...)
	if err := os.WriteFile(path, padded, 0o664); err != nil {
		t.Fatal(err)
	}
	set, err := f.svc.projectSet(p)
	if err != nil {
		t.Fatalf("projectSet: %v, want the oversized manifest skipped", err)
	}
	if set.Resolved["zod@3.23.8"] {
		t.Errorf("resolved = %v, want nothing read from a manifest past %d bytes", set.Resolved, archive.MaxManifestSize)
	}
}

func TestAddSignsNothingATakenProbeHoldsThatTheProjectHeld(t *testing.T) {
	f, p := reactShop(t)
	// react 19's probe holds loose-envify 1.4.0, which the project's
	// react 18 already pulled in.
	f.pnpm.trees["react@19.0.0"] = []string{"loose-envify@1.4.0", "scheduler@0.25.0"}
	_, info := queueAdd(t, f, AddRequest{Ecosystem: store.NPM, ProjectID: p.ID, Packages: []Pin{{"zod", "3.23.8"}}, Moves: []Pin{{"react", "19.0.0"}}})
	r := resultOf(t, info)
	req := request(map[string][]string{"zod": {"3.23.8"}, "react": {"19.0.0"}}, jumpReason("zod needs react 19.", "react"))
	want := []archive.ReviewAdded{{Name: "zod", Version: "3.23.8"}, {Name: "scheduler", Version: "0.25.0", Via: "react"}}
	if got := ReviewOf(r, req, nil).Added; !reflect.DeepEqual(got, want) {
		t.Errorf("added = %+v, want %+v: loose-envify is the project's", got, want)
	}
}

func TestAddSignsANamedPackageLeftOutUnderATakenProbeThatHoldsIt(t *testing.T) {
	f, p := reactShop(t)
	f.pnpm.trees["zod@3.23.8"] = []string{"stdlib@1.0.0"}
	_, info := queueAdd(t, f, AddRequest{Ecosystem: store.NPM, ProjectID: p.ID, Packages: []Pin{{"zod", "3.23.8"}, {"stdlib", "1.0.0"}}})
	r := resultOf(t, info)
	added := ReviewOf(r, request(map[string][]string{"zod": {"3.23.8"}}), nil).Added
	if want := (archive.ReviewAdded{Name: "stdlib", Version: "1.0.0", Via: "zod"}); !slices.Contains(added, want) {
		t.Errorf("added = %+v, want %+v", added, want)
	}
}

func TestAddExportShipsANamedPackageLeftOutThatATakenProbeHolds(t *testing.T) {
	exp, exportDir := addExport(t, map[string][]string{"zod": {"3.23.8"}})
	probe := filepath.Join(exp.Analysis.Dir, "candidates", "zod@3.23.8", "pnpm-lock.yaml")
	held, err := npm.ParseLockfile(strings.NewReader(string(readFile(t, probe))))
	if err != nil {
		t.Fatal(err)
	}
	chalk, err := npm.ParseLockfile(strings.NewReader(string(readFile(t, filepath.Join(exp.Analysis.Dir, "candidates", "chalk@5.3.0", "pnpm-lock.yaml")))))
	if err != nil {
		t.Fatal(err)
	}
	named := chalk[slices.IndexFunc(chalk, func(p npm.LockPackage) bool { return p.Name == "chalk" })]
	writeLockfile(t, probe, append(held, named)...)
	exp.Analysis.Result.Add.Packages[1].Vias = []string{"chalk", "zod"}
	if err := exp.Run(context.Background(), noopEmit); err != nil {
		t.Fatalf("Run: %v, want zod's probe shipped whole", err)
	}
	m, err := archive.ParseManifest(readFile(t, filepath.Join(exportDir, "manifest.json")))
	if err != nil {
		t.Fatal(err)
	}
	if m.Review == nil || !slices.Contains(m.Review.Added, archive.ReviewAdded{Name: "chalk", Version: "5.3.0", Via: "zod"}) {
		t.Errorf("review = %+v, want chalk signed under zod", m.Review)
	}
}

func TestAddExportShipsATakenProbeThatHoldsAPackageTheProjectHeld(t *testing.T) {
	exp, exportDir := addExport(t, map[string][]string{"zod": {"3.23.8"}, "react": {"19.0.0"}})
	moved, err := npm.ParseLockfile(strings.NewReader(string(readFile(t, filepath.Join(exp.Analysis.Dir, "candidates", "react@19.0.0", "pnpm-lock.yaml")))))
	if err != nil {
		t.Fatal(err)
	}
	loose := moved[slices.IndexFunc(moved, func(p npm.LockPackage) bool { return p.Name == "loose-envify" })]
	writeLockfile(t, filepath.Join(exp.Analysis.Dir, "project", "pnpm-lock.yaml"), loose)
	a := exp.Analysis.Result.Add
	a.Packages = slices.DeleteFunc(a.Packages, func(p AddedPackage) bool { return p.Name == "loose-envify" })
	if err := exp.Run(context.Background(), noopEmit); err != nil {
		t.Fatalf("Run: %v, want the held loose-envify shipped unsigned", err)
	}
	m, err := archive.ParseManifest(readFile(t, filepath.Join(exportDir, "manifest.json")))
	if err != nil {
		t.Fatal(err)
	}
	if m.Review == nil || slices.ContainsFunc(m.Review.Added, func(a archive.ReviewAdded) bool { return a.Name == "loose-envify" }) {
		t.Errorf("review = %+v, want loose-envify, the project's, unsigned", m.Review)
	}
}

func TestSetLeavesOutAndWarnsOfAnAddWhoseExportManifestIsPastTheBound(t *testing.T) {
	const want = "The add of 2026-04-02 10:00 UTC is left out of the project's set: its record is damaged."
	f, p := reactShop(t)
	crossing(t, p, "20260402T100000Z", &Add{Packages: zod()}, "lodash@4.17.21", "react@18.3.1", "zod@3.23.8")
	path := filepath.Join(p.Dir, "exports", "20260402T100000Z", "manifest.json")
	padded := append(bytes.Repeat([]byte(" "), archive.MaxManifestSize), readFile(t, path)...)
	if err := os.WriteFile(path, padded, 0o664); err != nil {
		t.Fatal(err)
	}
	set, err := f.svc.projectSet(p)
	if err != nil {
		t.Fatalf("projectSet: %v", err)
	}
	if _, ok := set.Versions["zod"]; ok {
		t.Errorf("versions = %v, want zod left out", set.Versions)
	}
	if got := set.warnings(); !slices.Equal(got, []string{want}) {
		t.Errorf("warnings = %q, want %q once", got, want)
	}
}

func TestSetWarnsOfACrossingWhoseHeldPackagesCannotBeRead(t *testing.T) {
	const want = "The update of 2026-04-02 10:00 UTC is left out of the project's set: its record is damaged."
	f, p := reactShop(t)
	crossing(t, p, "20260402T100000Z", nil, "lodash@4.17.21", "react@18.3.1")
	path := filepath.Join(p.Dir, "exports", "20260402T100000Z", "manifest.json")
	padded := append(bytes.Repeat([]byte(" "), archive.MaxManifestSize), readFile(t, path)...)
	if err := os.WriteFile(path, padded, 0o664); err != nil {
		t.Fatal(err)
	}
	set, err := f.svc.projectSet(p)
	if err != nil {
		t.Fatalf("projectSet: %v", err)
	}
	if got := set.warnings(); !slices.Contains(got, want) {
		t.Errorf("warnings = %q, want %q", got, want)
	}
}

func TestAddReadsTheSignalsOfEachPackageTheAddSigns(t *testing.T) {
	f, p := reactShop(t)
	f.svc.Review.NewPackage = policy.NewPackage{Days: 30, Versions: 3}
	var asked []string
	f.svc.SetOSV(&osv.Client{URL: fakeMalware(t, nil, nil, &asked).URL})
	f.pnpm.trees["zod@3.23.8"] = []string{"tiny@2.0.0", "loose-envify@1.4.0"}
	_, info := queueAdd(t, f, AddRequest{Ecosystem: store.NPM, ProjectID: p.ID, Packages: zod()})
	r := resultOf(t, info)
	// QueueAdd asks about zod first, then the analysis asks about every
	// package the trees hold, what the project held included.
	slices.Sort(asked)
	if asked = slices.Compact(asked); !slices.Equal(asked, []string{"lodash@4.17.21", "loose-envify@1.4.0", "react-dom@18.3.1", "react@18.3.1", "tiny@2.0.0", "zod@3.23.8"}) {
		t.Errorf("OSV asked about %q, want every package the trees hold", asked)
	}
	var signalled []string
	for _, s := range r.Signals {
		signalled = append(signalled, s.Name+"@"+s.Version)
	}
	slices.Sort(signalled)
	if !slices.Equal(signalled, []string{"tiny@2.0.0", "zod@3.23.8"}) || r.SignalsChecked == nil {
		t.Errorf("signalled %q, checked %+v; want both new packages and the read stamped", signalled, r.SignalsChecked)
	}
}

func TestQueueAddRefusesAnAddThatNamesAPackageOSVLists(t *testing.T) {
	f, p := reactShop(t)
	before, err := f.st.Analyses(p.ID)
	if err != nil {
		t.Fatal(err)
	}
	f.svc.SetOSV(&osv.Client{URL: fakeMalware(t, map[string]string{"zod@3.23.8": "MAL-2026-9", "react@19.0.0": "MAL-2026-10"}, nil, nil).URL})
	for _, c := range []struct {
		req     AddRequest
		pin, id string
	}{
		{AddRequest{Ecosystem: store.NPM, ProjectID: p.ID, Packages: zod()}, "zod@3.23.8", "MAL-2026-9"},
		{AddRequest{Ecosystem: store.NPM, Packages: zod()}, "zod@3.23.8", "MAL-2026-9"},
		// The move's version enters the tree as an added package does.
		{AddRequest{Ecosystem: store.NPM, ProjectID: p.ID, Packages: []Pin{{"tiny", "2.0.0"}}, Moves: []Pin{{"react", "19.0.0"}}}, "react@19.0.0", "MAL-2026-10"},
	} {
		_, _, err := f.svc.QueueAdd(context.Background(), c.req)
		if !errors.Is(err, ErrAddRefused) || !strings.Contains(err.Error(), c.pin) || !strings.Contains(err.Error(), c.id) {
			t.Errorf("QueueAdd(%+v) = %v, want refused naming %s and %s", c.req, err, c.pin, c.id)
		}
	}
	projects, err := f.st.Projects()
	if err != nil {
		t.Fatal(err)
	}
	analyses, err := f.st.Analyses(p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(projects) != 1 || len(analyses) != len(before) {
		t.Errorf("projects %d, analyses %d; want the shop alone and nothing queued", len(projects), len(analyses))
	}
}

func TestAddStopsItsAnalysisWhenOSVDoesNotAnswer(t *testing.T) {
	f, p := reactShop(t)
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }))
	t.Cleanup(down.Close)
	f.svc.SetOSV(&osv.Client{URL: down.URL})
	_, info := queueAdd(t, f, AddRequest{Ecosystem: store.NPM, ProjectID: p.ID, Packages: zod()})
	if info.State != store.Failed || info.Failure == nil || info.Failure.Step != "read-signals" || !strings.Contains(info.Failure.Message, "OSV") {
		t.Errorf("analysis = %s %+v, want failed at read-signals naming OSV", info.State, info.Failure)
	}
}

func TestAddCannotBeSealedWhenOSVListsAPackageOnlyItsAnalysisReads(t *testing.T) {
	for _, c := range []struct {
		name     string
		packages []Pin
		listed   string
	}{
		{"the named package", zod(), "zod@3.23.8"},
		// Each package resolves on its own, so the listed tiny sits in the
		// tree of the second package alone, by order and by name.
		{"a package only the second tree holds", []Pin{{"ansi-styles", "6.2.1"}, {"zod", "3.23.8"}}, "tiny@2.0.0"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f, p := reactShop(t)
			f.pnpm.trees["zod@3.23.8"] = []string{"tiny@2.0.0"}
			listed := fakeMalware(t, map[string]string{c.listed: "MAL-2026-9"}, nil, nil)
			target, err := url.Parse(listed.URL)
			if err != nil {
				t.Fatal(err)
			}
			proxy := httputil.NewSingleHostReverseProxy(target)
			// The pre-check asks about the named packages alone and finds
			// OSV silent; the analysis asks about them and the hidden tiny
			// together.
			front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost {
					body, _ := io.ReadAll(r.Body)
					if !bytes.Contains(body, []byte("tiny")) {
						w.WriteHeader(http.StatusServiceUnavailable)
						return
					}
					r.Body = io.NopCloser(bytes.NewReader(body))
				}
				proxy.ServeHTTP(w, r)
			}))
			t.Cleanup(front.Close)
			f.svc.SetOSV(&osv.Client{URL: front.URL})
			_, info := queueAdd(t, f, AddRequest{Ecosystem: store.NPM, ProjectID: p.ID, Packages: c.packages})
			if info.State != store.Failed || info.Failure == nil || !strings.Contains(info.Failure.Message, c.listed) || !strings.Contains(info.Failure.Message, "MAL-2026-9") {
				t.Errorf("analysis = %s %+v, want failed naming %s and MAL-2026-9", info.State, info.Failure, c.listed)
			}
		})
	}
}

func TestPipAddNeverAsksOSVAboutItsPackagesAsNpm(t *testing.T) {
	index := &fakeIndex{pages: map[string][]pipFile{"httpx": {{name: "httpx-0.28.1-py3-none-any.whl", upload: oldDate}}}}
	f := newTreeFixture(t, nil, index)
	f.ready(t)
	// The fake names every npm query as listed, and records each query's
	// ecosystem and name.
	var mu sync.Mutex
	var asked []string
	listing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			fmt.Fprintf(w, `{"id":%q,"modified":"2025-01-03T00:00:00Z"}`, strings.TrimPrefix(r.URL.Path, "/v1/vulns/"))
			return
		}
		var body struct {
			Queries []struct {
				Package struct{ Name, Ecosystem string } `json:"package"`
			} `json:"queries"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		var results []string
		mu.Lock()
		for _, q := range body.Queries {
			asked = append(asked, q.Package.Ecosystem+" "+q.Package.Name)
			if q.Package.Ecosystem == "npm" {
				results = append(results, `{"vulns":[{"id":"MAL-2026-9"}]}`)
			} else {
				results = append(results, `{}`)
			}
		}
		mu.Unlock()
		fmt.Fprintf(w, `{"results":[%s]}`, strings.Join(results, ","))
	}))
	t.Cleanup(listing.Close)
	f.svc.SetOSV(&osv.Client{URL: listing.URL})
	f.uv.set = []runner.Resolved{{Name: "httpx", Version: "0.28.1"}}
	_, info := queueAdd(t, f, AddRequest{Ecosystem: store.Pip, Packages: []Pin{{"httpx", "0.28.1"}}})
	if info.State != store.Done {
		t.Errorf("state = %s (%+v), want done", info.State, info.Failure)
	}
	mu.Lock()
	defer mu.Unlock()
	if slices.ContainsFunc(asked, func(q string) bool { return strings.HasPrefix(q, "npm ") }) {
		t.Errorf("OSV asked %q, want no npm query for a pip add", asked)
	}
}

func TestQueueAddQueuesNothingWhenItsCallerLeavesDuringTheMalwareCheck(t *testing.T) {
	f, _ := reactShop(t)
	reached := make(chan struct{}, 1)
	stalled := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		// The server sees the client leave only once the body is read.
		_, _ = io.Copy(io.Discard, r.Body)
		select {
		case reached <- struct{}{}:
		default:
		}
		<-r.Context().Done()
	}))
	t.Cleanup(stalled.Close)
	f.svc.SetOSV(&osv.Client{URL: stalled.URL})
	before, err := f.st.Projects()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { <-reached; cancel() }()
	_, _, err = f.svc.QueueAdd(ctx, AddRequest{Ecosystem: store.NPM, Packages: zod()})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("QueueAdd = %v, want the caller's cancel", err)
	}
	if after, err := f.st.Projects(); err != nil || len(after) != len(before) {
		t.Errorf("projects %d, then %d (%v); want no project made for the add", len(before), len(after), err)
	}
}
