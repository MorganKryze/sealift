package api

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MorganKryze/sealift/internal/jobs"
	"github.com/MorganKryze/sealift/internal/osv"
	"github.com/MorganKryze/sealift/internal/store"
	"github.com/MorganKryze/sealift/internal/tools"
	"github.com/MorganKryze/sealift/npm"
)

// hostLog records the host of every request a client sends.
type hostLog struct {
	mu    sync.Mutex
	hosts []string
}

func (l *hostLog) RoundTrip(r *http.Request) (*http.Response, error) {
	l.mu.Lock()
	l.hosts = append(l.hosts, r.URL.Host)
	l.mu.Unlock()
	return http.DefaultTransport.RoundTrip(r)
}

// newLookupServer serves the API with an npm registry on httptest that
// holds zod 3.0.0, published long before any minimum release age.
func newLookupServer(t *testing.T) (*httptest.Server, *hostLog, string) {
	t.Helper()
	return newLookupServerWith(t, nil, zodDoc)
}

// zodDoc is the registry's document of zod: 3.0.0 alone, by colinhacks.
const zodDoc = `{"name":"zod","versions":{"3.0.0":{"version":"3.0.0","license":"MIT","_npmUser":{"name":"colinhacks"}}},"time":{"3.0.0":"2021-05-01T00:00:00Z"}}`

// listingOSV answers that OSV's malicious-packages list names every
// package it is asked about as MAL-2026-9.
func listingOSV(t *testing.T) *osv.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_, _ = io.WriteString(w, `{"id":"MAL-2026-9","summary":"Malicious code in zod (npm)","published":"2026-02-02T00:00:00Z","modified":"2026-02-03T00:00:00Z"}`)
			return
		}
		_, _ = io.WriteString(w, `{"results":[{"vulns":[{"id":"MAL-2026-9"}]}]}`)
	}))
	t.Cleanup(srv.Close)
	return &osv.Client{URL: srv.URL}
}

// quietOSV answers that OSV's malicious-packages list names nothing.
func quietOSV(t *testing.T) *osv.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var batch struct {
			Queries []json.RawMessage `json:"queries"`
		}
		if err := json.NewDecoder(r.Body).Decode(&batch); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		results := strings.Repeat(`{},`, len(batch.Queries))
		_, _ = io.WriteString(w, `{"results":[`+strings.TrimSuffix(results, ",")+`]}`)
	}))
	t.Cleanup(srv.Close)
	return &osv.Client{URL: srv.URL}
}

// newLookupServerWith is newLookupServer whose service asks OSV through
// client, none when nil, and whose registry serves doc as zod's document.
func newLookupServerWith(t *testing.T, client *osv.Client, doc string) (*httptest.Server, *hostLog, string) {
	t.Helper()
	registry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/zod" {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, doc)
	}))
	t.Cleanup(registry.Close)
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	seedToolsReady(t, st)
	q := jobs.NewQueue(nil)
	tm := tools.NewManager(st, &http.Client{Timeout: time.Second}, nil)
	tm.GitHubAPI = unroutable
	tm.NPMRegistry = unroutable
	hosts := &hostLog{}
	svc := jobs.NewService(st, q, tm, fakePnpm{}, fakeTrivy{}, &npm.Client{Registry: registry.URL, HTTP: &http.Client{Transport: hosts}, Attempts: 1})
	if client != nil {
		svc.SetOSV(client)
	}
	srv := httptest.NewServer(Routes(NewHandlers(st, svc, tm), testStatic()))
	t.Cleanup(srv.Close)
	t.Cleanup(q.Close)
	u, _ := url.Parse(registry.URL)
	return srv, hosts, u.Host
}

func postLookup(t *testing.T, srv *httptest.Server, body string) (int, map[string]any) {
	t.Helper()
	resp, err := http.Post(srv.URL+"/api/lookups", "application/json", bytes.NewBufferString(body))
	if err != nil {
		t.Fatalf("POST /api/lookups: %v", err)
	}
	defer resp.Body.Close()
	var out map[string]any
	data, _ := io.ReadAll(resp.Body)
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatalf("decode %s: %v", data, err)
	}
	return resp.StatusCode, out
}

func TestLookupPackageAnswersALookup(t *testing.T) {
	srv, _, _ := newLookupServer(t)
	status, got := postLookup(t, srv, `{"ecosystem":"npm","name":"zod"}`)
	if status != http.StatusOK {
		t.Fatalf("status %d, body %v", status, got)
	}
	want := map[string]any{
		"name": "zod", "ecosystem": "npm", "state": "found", "version": "3.0.0", "accepted": "3.0.0",
		"published": "2021-05-01T00:00:00Z",
		"publisher": map[string]any{"state": "named", "name": "colinhacks"},
		"licence":   map[string]any{"state": "stated", "expression": "MIT"},
		"majors":    []any{"3.0.0"},
	}
	for k, v := range want {
		if g, _ := json.Marshal(got[k]); string(g) != mustJSON(t, v) {
			t.Errorf("%s = %s, want %s", k, g, mustJSON(t, v))
		}
	}
	if _, ok := got["rule"]; ok {
		t.Errorf("a found lookup carries a rule: %v", got["rule"])
	}

	status, got = postLookup(t, srv, `{"ecosystem":"npm","name":"../zod"}`)
	if status != http.StatusOK || got["state"] != "malformed" || !strings.HasPrefix(got["rule"].(string), "An npm name") {
		t.Errorf("a malformed name = %d %v, want 200 malformed with its rule", status, got)
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestLookupPackageRefusesAnEcosystemOtherThanNpmOrPipWithItsCause(t *testing.T) {
	srv, hosts, _ := newLookupServer(t)
	for _, body := range []string{`{"ecosystem":"cargo","name":"serde"}`, `{"name":"zod"}`} {
		status, got := postLookup(t, srv, body)
		if status != http.StatusBadRequest || !strings.Contains(got["detail"].(string), "npm or pip") {
			t.Errorf("%s = %d %v, want 400 naming npm or pip", body, status, got)
		}
	}
	if len(hosts.hosts) != 0 {
		t.Errorf("the registry got %d requests, want 0", len(hosts.hosts))
	}
}

func TestLookupPackageAnswers404ForAnUnknownProject(t *testing.T) {
	srv, hosts, _ := newLookupServer(t)
	status, got := postLookup(t, srv, `{"ecosystem":"npm","project":"no-such-project","name":"zod"}`)
	if status != http.StatusNotFound {
		t.Errorf("status %d %v, want 404", status, got)
	}
	if len(hosts.hosts) != 0 {
		t.Errorf("the registry got %d requests, want 0", len(hosts.hosts))
	}
}

func TestLookupPackageSendsLookupsToTheConfiguredRegistryOnly(t *testing.T) {
	srv, hosts, registry := newLookupServer(t)
	for _, name := range []string{"zod", "evil.example/zod", "@evil.example/../x", "http://evil.example/x"} {
		postLookup(t, srv, `{"ecosystem":"npm","name":`+mustJSON(t, name)+`}`)
	}
	hosts.mu.Lock()
	defer hosts.mu.Unlock()
	if len(hosts.hosts) != 1 || hosts.hosts[0] != registry {
		t.Errorf("requests went to %v, want one to %s", hosts.hosts, registry)
	}
}

func TestLookupPackageKeepsTheContractsVersion1(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "api", "openapi.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	spec := string(b)
	if !strings.Contains(spec, "\ninfo:\n  title: sealift\n  version: \"1\"\n") {
		t.Error("api/openapi.yaml no longer says version \"1\"")
	}
	if !strings.Contains(spec, "\n  /lookups:\n    post:\n      operationId: lookupPackage\n") {
		t.Error("api/openapi.yaml has no POST /lookups")
	}
}

func TestLookupPackageAnswersTheTreeInTheContractsFields(t *testing.T) {
	fixed := true
	l := jobs.Lookup{Name: "drei", Version: "10.0.0", Ecosystem: store.NPM, State: jobs.LookupFound, Tree: &jobs.Tree{
		Total:       3,
		Hidden:      []jobs.AddedPackage{{Name: "tiny", Version: "2.0.0", Via: "drei", Publisher: jobs.Publisher{State: "named", Name: "tiny-author"}, CVEs: []jobs.CVE{}}},
		CVEs:        []jobs.CVE{{ID: "CVE-2026-1", Severity: "HIGH", Package: "tiny@2.0.0", FixedIn: "2.0.5", FixPublished: &fixed}},
		CVEDatabase: "2026-05-31T06:00:00Z",
		Peers:       []jobs.PeerConflict{{Dependency: "drei", Version: "10.0.0", Peer: "react", Range: "^19.0.0", ProjectVersion: "18.3.1", Accepting: "9.1.0"}},
		Missing:     []jobs.MissingPeer{{Peer: "three", Range: ">=0.150.0", AskedBy: []string{"drei"}}},
	}}
	raw, err := json.Marshal(LookupPackage200JSONResponse(lookupToAPI(l)))
	if err != nil {
		t.Fatal(err)
	}
	var answer struct {
		Tree *struct {
			Total  int `json:"total"`
			Hidden []struct {
				Name, Via string
			} `json:"hidden"`
			CVEs []struct {
				ID           string `json:"id"`
				FixPublished *bool  `json:"fixPublished"`
			} `json:"cves"`
			CVEDatabase string `json:"cveDatabase"`
			Peers       []struct {
				Peer, Accepting string
			} `json:"peers"`
			Missing []struct{ Peer string } `json:"missing"`
		} `json:"tree"`
	}
	if err := json.Unmarshal(raw, &answer); err != nil || answer.Tree == nil {
		t.Fatalf("answer %s holds no tree", raw)
	}
	tree := answer.Tree
	if tree.Total != 3 || len(tree.Hidden) != 1 || tree.Hidden[0].Via != "drei" || len(tree.CVEs) != 1 || tree.CVEs[0].FixPublished == nil ||
		tree.CVEDatabase == "" || len(tree.Peers) != 1 || tree.Peers[0].Accepting != "9.1.0" || len(tree.Missing) != 1 {
		t.Fatalf("tree = %s, want total, hidden, cves, the database's date, peers and missing", raw)
	}
}

func TestLookupPackageAnswersARefusedLookupWithItsEntries(t *testing.T) {
	srv, _, _ := newLookupServerWith(t, listingOSV(t), zodDoc)
	status, got := postLookup(t, srv, `{"ecosystem":"npm","name":"zod"}`)
	if status != http.StatusOK || got["state"] != "refused" {
		t.Fatalf("status %d, body %v; want 200 refused", status, got)
	}
	want := map[string]any{"kind": "malicious", "entries": []any{map[string]any{
		"name": "zod", "version": "3.0.0", "id": "MAL-2026-9", "published": "2026-02-02T00:00:00Z",
		"modified": "2026-02-03T00:00:00Z", "summary": "Malicious code in zod (npm)",
	}}}
	if g, _ := json.Marshal(got["refused"]); string(g) != mustJSON(t, want) {
		t.Errorf("refused = %s, want %s", g, mustJSON(t, want))
	}
	if _, err := time.Parse(time.RFC3339, got["checkedAt"].(string)); err != nil {
		t.Errorf("checkedAt = %v, want an RFC 3339 instant", got["checkedAt"])
	}
	if _, ok := got["tree"]; ok {
		t.Errorf("a refused lookup carries a tree: %v", got["tree"])
	}
}

func TestQueueAddAnswers400WithThePackageAndTheCause(t *testing.T) {
	srv, _, _ := newLookupServerWith(t, listingOSV(t), zodDoc)
	resp, err := http.Post(srv.URL+"/api/adds", "application/json",
		bytes.NewBufferString(`{"ecosystem":"npm","packages":[{"name":"zod","version":"3.0.0"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), "zod@3.0.0") || !strings.Contains(string(body), "MAL-2026-9") {
		t.Errorf("POST /api/adds = %d %s, want 400 naming zod@3.0.0 and MAL-2026-9", resp.StatusCode, body)
	}
}

func TestLookupPackageAnswersTheSignalsALookupRead(t *testing.T) {
	doc := `{"name":"zod","versions":{` +
		`"3.0.0":{"version":"3.0.0","license":"MIT","_npmUser":{"name":"colinhacks"}},` +
		`"3.1.0":{"version":"3.1.0","license":"MIT","_npmUser":{"name":"mallory"}}},` +
		`"time":{"3.0.0":"2021-05-01T00:00:00Z","3.1.0":"2021-06-01T00:00:00Z"}}`
	srv, _, _ := newLookupServerWith(t, quietOSV(t), doc)
	status, got := postLookup(t, srv, `{"ecosystem":"npm","name":"zod"}`)
	if status != http.StatusOK || got["state"] != "found" || got["version"] != "3.1.0" {
		t.Fatalf("status %d, body %v; want 200 found 3.1.0", status, got)
	}
	var answer struct {
		Signals *[]struct {
			Kind   string `json:"kind"`
			Source struct{ Kind string }
			Facts  struct {
				Publisher string
				Earlier   []struct{ Publisher string }
			}
		} `json:"signals"`
		CheckedAt string `json:"checkedAt"`
	}
	raw, _ := json.Marshal(got)
	if err := json.Unmarshal(raw, &answer); err != nil || answer.Signals == nil {
		t.Fatalf("answer %s holds no signals", raw)
	}
	found := false
	for _, s := range *answer.Signals {
		found = found || s.Kind == "new-publisher" && s.Source.Kind == "registry" && s.Facts.Publisher == "mallory" &&
			len(s.Facts.Earlier) == 1 && s.Facts.Earlier[0].Publisher == "colinhacks"
	}
	if !found {
		t.Errorf("signals = %s, want new-publisher naming mallory after colinhacks, from the registry", raw)
	}
	if _, err := time.Parse(time.RFC3339, answer.CheckedAt); err != nil {
		t.Errorf("checkedAt = %q, want an RFC 3339 instant", answer.CheckedAt)
	}
}

func TestLookupToAPIStatesWhatARefusedPipReleaseHolds(t *testing.T) {
	got := lookupToAPI(jobs.Lookup{State: jobs.LookupRefused, Refused: &jobs.Refusal{Kind: "no-wheel", Python: "3.11.2", Platform: "linux x86_64", Files: "other-platforms"}})
	if got.Refused == nil || got.Refused.Files == nil || *got.Refused.Files != LookupRefusalFilesOtherPlatforms {
		t.Errorf("refused = %+v, want files other-platforms", got.Refused)
	}
}

func TestLookupToAPINamesThePythonARefusedPipReleaseNeeds(t *testing.T) {
	got := lookupToAPI(jobs.Lookup{State: jobs.LookupRefused, Refused: &jobs.Refusal{Kind: "no-wheel", Python: "3.11.2", Platform: "linux x86_64",
		Files: "requires-python", RequiresPython: ">=3.11.5", LowestPython: "3.11.5"}})
	r := got.Refused
	if r == nil || r.Files == nil || *r.Files != LookupRefusalFilesRequiresPython || deref(r.RequiresPython) != ">=3.11.5" || deref(r.LowestPython) != "3.11.5" {
		t.Errorf("refused = %+v, want files requires-python, requiresPython >=3.11.5 and lowestPython 3.11.5", r)
	}
	if other := lookupToAPI(jobs.Lookup{State: jobs.LookupRefused, Refused: &jobs.Refusal{Kind: "no-wheel", Files: "other-platforms"}}); other.Refused.RequiresPython != nil || other.Refused.LowestPython != nil {
		t.Errorf("refused = %+v, want no Python named for other platforms", other.Refused)
	}
}
