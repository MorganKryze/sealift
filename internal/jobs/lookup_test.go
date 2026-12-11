package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MorganKryze/sealift/internal/osv"
	"github.com/MorganKryze/sealift/internal/store"
	"github.com/MorganKryze/sealift/internal/tools"
	"github.com/MorganKryze/sealift/npm"
	"github.com/MorganKryze/sealift/pip"
)

// lookupNow is the injected clock: with the default 14-day minimum
// release age, the cut falls on 2026-05-18T00:00:00Z.
var lookupNow = time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

const lookupCut = "2026-05-18T00:00:00Z"

// npmVersion is one version a fake registry publishes.
type npmVersion struct {
	time, user string
	license    any
}

// fakeRegistry serves one packument per name and counts the requests.
// A name it does not hold answers 404. hold, when set, runs before each
// answer; status, when set, is the answer.
type fakeRegistry struct {
	packages map[string]map[string]npmVersion
	hits     atomic.Int32
	hold     func(r *http.Request)
	status   int
}

func (f *fakeRegistry) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.hits.Add(1)
	if f.hold != nil {
		f.hold(r)
	}
	if f.status != 0 {
		w.WriteHeader(f.status)
		return
	}
	name := strings.TrimPrefix(r.URL.Path, "/")
	versions, ok := f.packages[name]
	if !ok {
		http.NotFound(w, r)
		return
	}
	doc := map[string]any{"name": name}
	metas, times := map[string]any{}, map[string]string{}
	for v, meta := range versions {
		m := map[string]any{"version": v}
		if meta.user != "" {
			m["_npmUser"] = map[string]string{"name": meta.user}
		}
		if meta.license != nil {
			m["license"] = meta.license
		}
		metas[v] = m
		if meta.time != "" {
			times[v] = meta.time
		}
	}
	doc["versions"], doc["time"] = metas, times
	_ = json.NewEncoder(w).Encode(doc)
}

// pipFile is one file of a fake index's page, with the provenance the
// index serves for it: provenance "" leaves the key out, "null" sets it
// to null, anything else is the repository served at the file's
// provenance address. key, when set, is the page's provenance value as
// raw JSON; answer, when set, is the provenance answer.
type pipFile struct {
	name, upload, provenance, metadata string
	key, answer                        string
	yanked                             bool
	requiresPython                     string
}

// fakeIndex serves the simple page of "demo", each file's core metadata
// and its provenance. provenanceStatus, when set, answers the provenance
// with that status.
type fakeIndex struct {
	files            []pipFile
	pages            map[string][]pipFile // the files of other projects, by name
	provenanceStatus int
	hits             atomic.Int32
	holdProvenance   bool
	// provenanceReached, when set, runs as a held provenance arrives.
	provenanceReached func()
	roles             string // the JSON API's ownership of demo, none when ""
}

func (f *fakeIndex) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.hits.Add(1)
	switch {
	case r.URL.Path == "/pypi/demo/json" && f.roles != "":
		fmt.Fprintf(w, `{"info":{"name":"demo"},"ownership":%s}`, f.roles)
	case r.URL.Path == "/simple/demo/" || f.pages[strings.Trim(strings.TrimPrefix(r.URL.Path, "/simple/"), "/")] != nil:
		files := f.files
		if r.URL.Path != "/simple/demo/" {
			files = f.pages[strings.Trim(strings.TrimPrefix(r.URL.Path, "/simple/"), "/")]
		}
		var entries []string
		for _, file := range files {
			e := fmt.Sprintf(`{"filename":%q,"url":"/files/%s","hashes":{"sha256":"%s"},"upload-time":%q`, file.name, file.name, strings.Repeat("a", 64), file.upload)
			switch {
			case file.key != "":
				e += `,"provenance":` + file.key
			case file.provenance == "":
			case file.provenance == "null":
				e += `,"provenance":null`
			default:
				e += fmt.Sprintf(`,"provenance":"/provenance/%s"`, file.name)
			}
			if file.metadata != "" {
				e += `,"core-metadata":true`
			}
			if file.yanked {
				e += `,"yanked":true`
			}
			if file.requiresPython != "" {
				e += fmt.Sprintf(`,"requires-python":%q`, file.requiresPython)
			}
			entries = append(entries, e+"}")
		}
		w.Header().Set("Content-Type", "application/vnd.pypi.simple.v1+json")
		fmt.Fprintf(w, `{"meta":{"api-version":"1.1"},"files":[%s]}`, strings.Join(entries, ","))
	case strings.HasPrefix(r.URL.Path, "/provenance/"):
		if f.holdProvenance {
			if f.provenanceReached != nil {
				f.provenanceReached()
			}
			<-r.Context().Done()
			return
		}
		if f.provenanceStatus != 0 {
			w.WriteHeader(f.provenanceStatus)
			return
		}
		name := strings.TrimPrefix(r.URL.Path, "/provenance/")
		for _, file := range f.files {
			switch {
			case file.name != name:
			case file.answer != "":
				fmt.Fprint(w, file.answer)
			default:
				fmt.Fprintf(w, `{"version":1,"attestation_bundles":[{"publisher":{"kind":"GitHub","repository":%q},"attestations":[]}]}`, file.provenance)
			}
		}
	case strings.HasSuffix(r.URL.Path, ".metadata"):
		name := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/files/"), ".metadata")
		for _, file := range f.files {
			if file.name == name {
				fmt.Fprint(w, file.metadata)
			}
		}
	default:
		http.NotFound(w, r)
	}
}

// newLookupService builds a Service whose registry and index are fakes on
// httptest, with the clock at lookupNow.
func newLookupService(t *testing.T, reg *fakeRegistry, index *fakeIndex) (*Service, *store.Store) {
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
	client := &npm.Client{Registry: unroutable, Attempts: 1}
	if reg != nil {
		srv := httptest.NewServer(reg)
		t.Cleanup(srv.Close)
		client.Registry = srv.URL
	}
	svc := NewService(st, q, tm, noopPnpm{}, noopTrivy{}, client)
	if index != nil {
		srv := httptest.NewServer(index)
		t.Cleanup(srv.Close)
		svc.SetPip(nil, &pip.Client{Index: srv.URL + "/simple"})
	}
	svc.now = func() time.Time { return lookupNow }
	return svc, st
}

func lookup(t *testing.T, svc *Service, req LookupRequest) Lookup {
	t.Helper()
	got, err := svc.Lookup(context.Background(), req)
	if err != nil {
		t.Fatalf("Lookup(%+v): %v", req, err)
	}
	return got
}

// holdSlots sets the resolve parallelism to 1 and takes the one slot
// until the test ends.
func holdSlots(t *testing.T, svc *Service, st *store.Store) {
	t.Helper()
	set := st.Settings()
	set.ResolveParallelism = 1
	if err := st.UseSettings(set); err != nil {
		t.Fatalf("UseSettings: %v", err)
	}
	if err := svc.lookups.acquire(context.Background(), 1); err != nil {
		t.Fatalf("acquire: %v", err)
	}
	t.Cleanup(svc.lookups.release)
}

func TestLookupTakesTheNewestVersionAtLeastTheMinimumReleaseAgeOld(t *testing.T) {
	reg := &fakeRegistry{packages: map[string]map[string]npmVersion{"zod": {
		"1.0.0": {time: "2026-01-01T00:00:00Z", user: "colin", license: "MIT"},
		"1.1.0": {time: lookupCut, user: "colin", license: "MIT"},
		"1.2.0": {time: "2026-05-18T00:00:01Z", user: "colin", license: "MIT"},
	}}}
	svc, _ := newLookupService(t, reg, nil)
	got := lookup(t, svc, LookupRequest{Ecosystem: store.NPM, Name: "zod"})
	if got.State != LookupFound || got.Version != "1.1.0" || got.Accepted != "1.1.0" {
		t.Fatalf("lookup = %+v, want found 1.1.0, published exactly at the cut", got)
	}
	if got.Published != lookupCut {
		t.Errorf("published = %q, want %q", got.Published, lookupCut)
	}
}

func TestLookupLooksUpANamedVersion(t *testing.T) {
	reg := &fakeRegistry{packages: map[string]map[string]npmVersion{"zod": {
		"1.0.0": {time: "2026-01-01T00:00:00Z", user: "colin"},
		"1.1.0": {time: "2026-02-01T00:00:00Z", user: "colin"},
	}}}
	svc, _ := newLookupService(t, reg, nil)
	got := lookup(t, svc, LookupRequest{Ecosystem: store.NPM, Name: "zod", Version: "1.0.0"})
	if got.State != LookupFound || got.Version != "1.0.0" || got.Published != "2026-01-01T00:00:00Z" {
		t.Fatalf("lookup = %+v, want found 1.0.0 published 2026-01-01", got)
	}
	got = lookup(t, svc, LookupRequest{Ecosystem: store.NPM, Name: "zod", Version: "1.9.9"})
	if got.State != LookupUnknown || got.Accepted != "1.1.0" {
		t.Errorf("an unpublished version = %+v, want unknown with 1.1.0 accepted", got)
	}
}

func TestLookupListsTheNewestAcceptedVersionOfEachMajor(t *testing.T) {
	reg := &fakeRegistry{packages: map[string]map[string]npmVersion{"react": {
		"1.0.0":      {time: "2025-01-01T00:00:00Z"},
		"1.5.0":      {time: "2025-02-01T00:00:00Z"},
		"2.0.0":      {time: "2025-03-01T00:00:00Z"},
		"2.3.0":      {time: "2025-04-01T00:00:00Z"},
		"2.4.0-rc.1": {time: "2025-04-02T00:00:00Z"},
		"3.0.0":      {time: "2026-05-30T00:00:00Z"},
	}}}
	svc, _ := newLookupService(t, reg, nil)
	got := lookup(t, svc, LookupRequest{Ecosystem: store.NPM, Name: "react"})
	if strings.Join(got.Majors, " ") != "2.3.0 1.5.0" {
		t.Errorf("majors = %v, want [2.3.0 1.5.0]", got.Majors)
	}

	many := map[string]npmVersion{}
	for major := 1; major <= 25; major++ {
		many[fmt.Sprintf("%d.0.0", major)] = npmVersion{time: "2025-01-01T00:00:00Z"}
	}
	reg.packages["many"] = many
	got = lookup(t, svc, LookupRequest{Ecosystem: store.NPM, Name: "many"})
	if len(got.Majors) != 20 || got.Majors[0] != "25.0.0" || got.Majors[19] != "6.0.0" {
		t.Errorf("majors = %v, want the 20 newest, 25.0.0 first", got.Majors)
	}
}

func TestLookupOpensANamedVersionYoungerThanTheAgeAsTooNewWithTheNewestItAccepts(t *testing.T) {
	reg := &fakeRegistry{packages: map[string]map[string]npmVersion{"vite": {
		"6.4.0":  {time: "2026-01-01T00:00:00Z"},
		"7.1.12": {time: "2026-05-01T00:00:00Z"},
		"7.1.13": {time: "2026-05-25T00:00:00Z", user: "evan"},
		"8.0.0":  {time: "2026-04-01T00:00:00Z"},
	}}}
	svc, _ := newLookupService(t, reg, nil)
	got := lookup(t, svc, LookupRequest{Ecosystem: store.NPM, Name: "vite", Version: "7.1.13"})
	if got.State != LookupTooNew || got.Version != "7.1.13" || got.Published != "2026-05-25T00:00:00Z" || got.Accepted != "7.1.12" {
		t.Fatalf("lookup = %+v, want too-new 7.1.13 with 7.1.12 accepted", got)
	}
}

func TestLookupTakesAPreReleaseOnlyWhenNamed(t *testing.T) {
	reg := &fakeRegistry{packages: map[string]map[string]npmVersion{"next": {
		"14.0.0":      {time: "2026-01-01T00:00:00Z"},
		"15.0.0-rc.1": {time: "2026-02-01T00:00:00Z"},
	}}}
	svc, _ := newLookupService(t, reg, nil)
	if got := lookup(t, svc, LookupRequest{Ecosystem: store.NPM, Name: "next"}); got.Version != "14.0.0" || strings.Join(got.Majors, " ") != "14.0.0" {
		t.Errorf("a name alone = %+v, want 14.0.0 and no pre-release major", got)
	}
	if got := lookup(t, svc, LookupRequest{Ecosystem: store.NPM, Name: "next", Version: "15.0.0-rc.1"}); got.State != LookupFound || got.Version != "15.0.0-rc.1" {
		t.Errorf("a named pre-release = %+v, want found", got)
	}

	index := &fakeIndex{files: []pipFile{
		{name: "demo-1.0-py3-none-any.whl", upload: "2026-01-01T00:00:00Z"},
		{name: "demo-2.0rc1-py3-none-any.whl", upload: "2026-02-01T00:00:00Z"},
		{name: "demo-1.1.dev1-py3-none-any.whl", upload: "2026-02-02T00:00:00Z"},
	}}
	svc, _ = newLookupService(t, nil, index)
	if got := lookup(t, svc, LookupRequest{Ecosystem: store.Pip, Name: "demo"}); got.Version != "1.0" {
		t.Errorf("a pip name alone = %+v, want 1.0", got)
	}
	if got := lookup(t, svc, LookupRequest{Ecosystem: store.Pip, Name: "demo", Version: "2.0rc1"}); got.State != LookupFound || got.Version != "2.0rc1" {
		t.Errorf("a named pip pre-release = %+v, want found", got)
	}
}

func TestLookupAnswersUnknownForANameWithNoPackage(t *testing.T) {
	svc, _ := newLookupService(t, &fakeRegistry{}, &fakeIndex{})
	if got := lookup(t, svc, LookupRequest{Ecosystem: store.NPM, Name: "no-such-thing"}); got.State != LookupUnknown {
		t.Errorf("npm = %+v, want unknown", got)
	}
	if got := lookup(t, svc, LookupRequest{Ecosystem: store.Pip, Name: "no-such-thing"}); got.State != LookupUnknown {
		t.Errorf("pip = %+v, want unknown", got)
	}
}

func TestLookupAnswersMalformedNamingTheRuleBeforeAnyRequest(t *testing.T) {
	reg, index := &fakeRegistry{}, &fakeIndex{}
	svc, _ := newLookupService(t, reg, index)
	tests := []struct {
		req  LookupRequest
		rule string
	}{
		{LookupRequest{Ecosystem: store.NPM, Name: "../etc/passwd"}, "An npm name"},
		{LookupRequest{Ecosystem: store.NPM, Name: strings.Repeat("a", 215)}, "An npm name"},
		{LookupRequest{Ecosystem: store.NPM, Name: "zod", Version: "^3.0.0"}, "An npm version"},
		{LookupRequest{Ecosystem: store.NPM, Name: "zod", Version: "1.0.0-" + strings.Repeat("a", 60)}, "An npm version"},
		{LookupRequest{Ecosystem: store.Pip, Name: "-demo"}, "A PyPI name"},
		{LookupRequest{Ecosystem: store.Pip, Name: strings.Repeat("a", 215)}, "A PyPI name"},
		{LookupRequest{Ecosystem: store.Pip, Name: "demo", Version: "1.*"}, "A pip version"},
	}
	for _, tt := range tests {
		got := lookup(t, svc, tt.req)
		if got.State != LookupMalformed || !strings.HasPrefix(got.Rule, tt.rule) {
			t.Errorf("Lookup(%.40s %.20s) = %q %q, want malformed naming %q", tt.req.Name, tt.req.Version, got.State, got.Rule, tt.rule)
		}
	}
	if n := reg.hits.Load() + index.hits.Load(); n != 0 {
		t.Errorf("the registry and the index got %d requests, want 0", n)
	}
}

func TestLookupNamesTheNpmPublisherFromTheRegistry(t *testing.T) {
	reg := &fakeRegistry{packages: map[string]map[string]npmVersion{
		"zod":  {"3.0.0": {time: "2026-01-01T00:00:00Z", user: "colinhacks", license: "MIT"}},
		"bare": {"1.0.0": {time: "2026-01-01T00:00:00Z"}},
	}}
	svc, _ := newLookupService(t, reg, nil)
	got := lookup(t, svc, LookupRequest{Ecosystem: store.NPM, Name: "zod"})
	if got.Publisher != (Publisher{State: "named", Name: "colinhacks"}) || got.Licence != (Licence{State: "stated", Expression: "MIT"}) {
		t.Errorf("zod = %+v %+v, want colinhacks and MIT", got.Publisher, got.Licence)
	}
	got = lookup(t, svc, LookupRequest{Ecosystem: store.NPM, Name: "bare"})
	if got.Publisher.State != "not-available" || got.Publisher.Name != "" {
		t.Errorf("a version with no _npmUser = %+v, want not-available", got.Publisher)
	}
}

func TestLookupNamesTheAttestedRepositoryForPipAndNoAttestationWhenTheIndexHoldsNone(t *testing.T) {
	index := &fakeIndex{files: []pipFile{
		{name: "demo-1.0.tar.gz", upload: "2026-01-01T00:00:00Z", provenance: "wrong/sdist"},
		{name: "demo-1.0-py3-none-any.whl", upload: "2026-01-01T00:00:00Z", provenance: "octo/demo", metadata: "Metadata-Version: 2.4\nLicense-Expression: Apache-2.0\n\n"},
		{name: "demo-2.0-py3-none-any.whl", upload: "2026-02-01T00:00:00Z", provenance: "null", metadata: "Metadata-Version: 2.1\nLicense: BSD\n\n"},
	}}
	svc, _ := newLookupService(t, nil, index)
	got := lookup(t, svc, LookupRequest{Ecosystem: store.Pip, Name: "demo", Version: "1.0"})
	if got.Publisher != (Publisher{State: "named", Name: "octo/demo"}) || got.Licence != (Licence{State: "stated", Expression: "Apache-2.0"}) {
		t.Errorf("1.0 = %+v %+v, want octo/demo from the wheel and Apache-2.0", got.Publisher, got.Licence)
	}
	got = lookup(t, svc, LookupRequest{Ecosystem: store.Pip, Name: "demo"})
	if got.Version != "2.0" || got.Publisher != (Publisher{State: "no-attestation"}) || got.Licence != (Licence{State: "stated", Expression: "BSD"}) {
		t.Errorf("2.0 = %+v, want no-attestation and BSD", got)
	}
}

func TestLookupSaysNotAvailableWhenTheIndexDoesNotAnswerNeverNoAttestation(t *testing.T) {
	index := &fakeIndex{provenanceStatus: http.StatusInternalServerError, files: []pipFile{
		{name: "demo-1.0-py3-none-any.whl", upload: "2026-01-01T00:00:00Z", provenance: "octo/demo"},
	}}
	svc, _ := newLookupService(t, nil, index)
	got := lookup(t, svc, LookupRequest{Ecosystem: store.Pip, Name: "demo"})
	if got.State != LookupFound || got.Publisher.State != "not-available" {
		t.Errorf("a failed provenance read = %+v, want found with the publisher not-available", got)
	}
	if got.Licence.State != "not-available" {
		t.Errorf("an index serving no core metadata = %+v, want the licence not-available", got.Licence)
	}

	index.files[0].provenance = ""
	if got := lookup(t, svc, LookupRequest{Ecosystem: store.Pip, Name: "demo"}); got.Publisher.State != "not-available" {
		t.Errorf("a page without the provenance key = %+v, want not-available", got.Publisher)
	}

	down, _ := newLookupService(t, nil, nil)
	down.SetPip(nil, &pip.Client{Index: unroutable + "/simple"})
	got = lookup(t, down, LookupRequest{Ecosystem: store.Pip, Name: "demo"})
	if got.State != LookupNotAvailable || got.Publisher.State != "not-available" || got.Licence.State != "not-available" {
		t.Errorf("an index that does not answer = %+v, want every fact not-available", got)
	}
}

func TestLookupSaysNotAvailableForAProvenanceWithNoRepositoryOrAKeyThatIsNoAddress(t *testing.T) {
	tests := []struct{ name, key, answer string }{
		{"bundles that name no repository", "", `{"version":1,"attestation_bundles":[{"publisher":{"kind":"GitHub"},"attestations":[]}]}`},
		{"no bundle", "", `{"version":1,"attestation_bundles":[]}`},
		{"a number for the key", "42", ""},
		{"an object for the key", `{"url":"/provenance/demo"}`, ""},
		{"an empty address", `""`, ""},
	}
	for _, tt := range tests {
		index := &fakeIndex{files: []pipFile{
			{name: "demo-1.0-py3-none-any.whl", upload: "2026-01-01T00:00:00Z", provenance: "octo/demo", key: tt.key, answer: tt.answer},
		}}
		svc, _ := newLookupService(t, nil, index)
		if got := lookup(t, svc, LookupRequest{Ecosystem: store.Pip, Name: "demo"}); got.State != LookupFound || got.Publisher != (Publisher{State: "not-available"}) {
			t.Errorf("%s = %s %+v, want found with the publisher not-available", tt.name, got.State, got.Publisher)
		}
	}
}

func TestLookupLogsWhyAReadGaveNoAnswerByKindWithoutItsAddress(t *testing.T) {
	logged := captureWarnings(t)
	wheel := func(f pipFile) []pipFile {
		f.name, f.upload = "demo-1.0-py3-none-any.whl", "2026-01-01T00:00:00Z"
		return []pipFile{f}
	}
	tests := []struct {
		name  string
		index *fakeIndex
		limit time.Duration
		want  string
	}{
		{"a provenance address off the index's host", &fakeIndex{files: wheel(pipFile{key: `"http://127.0.0.1:1/provenance/demo"`})}, 0, "step=provenance kind=address-refused"},
		{"a provenance status", &fakeIndex{provenanceStatus: http.StatusServiceUnavailable, files: wheel(pipFile{provenance: "octo/demo"})}, 0, "step=provenance kind=status code=503"},
		{"a provenance over its bound", &fakeIndex{files: wheel(pipFile{provenance: "octo/demo", answer: strings.Repeat(" ", 2<<20)})}, 0, "step=provenance kind=too-large"},
		{"a provenance past the time", &fakeIndex{holdProvenance: true, files: wheel(pipFile{provenance: "octo/demo"})}, 500 * time.Millisecond, "step=provenance kind=timeout"},
		{"a core metadata answer that is not one", &fakeIndex{files: wheel(pipFile{provenance: "null", metadata: "<html></html>\n"})}, 0, "step=metadata kind=unreadable"},
	}
	for _, tt := range tests {
		svc, _ := newLookupService(t, nil, tt.index)
		svc.lookupLimit = tt.limit
		_, _ = svc.Lookup(context.Background(), LookupRequest{Ecosystem: store.Pip, Name: "demo"})
		if want := "ecosystem=pip name=demo " + tt.want; !strings.Contains(logged(), want) {
			t.Errorf("%s: the log holds no %q:\n%s", tt.name, want, logged())
		}
	}

	down, _ := newLookupService(t, nil, nil)
	down.SetPip(nil, &pip.Client{Index: unroutable + "/simple"})
	_, _ = down.Lookup(context.Background(), LookupRequest{Ecosystem: store.Pip, Name: "demo"})
	if want := "ecosystem=pip name=demo step=page kind=unreachable"; !strings.Contains(logged(), want) {
		t.Errorf("an index that does not answer: the log holds no %q:\n%s", want, logged())
	}

	reg := &fakeRegistry{status: http.StatusInternalServerError}
	svc, st := newLookupService(t, reg, nil)
	svc.reg.Registry = strings.Replace(svc.reg.Registry, "http://", "http://alice:s3cret@", 1)
	_, _ = svc.Lookup(context.Background(), LookupRequest{Ecosystem: store.NPM, Name: "zod"})
	if want := "ecosystem=npm name=zod step=packument kind=status code=500"; !strings.Contains(logged(), want) {
		t.Errorf("a registry status: the log holds no %q:\n%s", want, logged())
	}

	holdSlots(t, svc, st)
	svc.lookupLimit = 100 * time.Millisecond
	_, _ = svc.Lookup(context.Background(), LookupRequest{Ecosystem: store.NPM, Name: "zod"})
	if want := "ecosystem=npm name=zod step=slot kind=timeout"; !strings.Contains(logged(), want) {
		t.Errorf("a slot wait past the time: the log holds no %q:\n%s", want, logged())
	}

	for _, secret := range []string{"s3cret", "alice", "127.0.0.1", "http"} {
		if strings.Contains(logged(), secret) {
			t.Errorf("the log holds %q:\n%s", secret, logged())
		}
	}
}

func TestLookupSaysNotAvailableForALicenceAnswerThatIsNotCoreMetadata(t *testing.T) {
	index := &fakeIndex{files: []pipFile{
		{name: "demo-1.0-py3-none-any.whl", upload: "2026-01-01T00:00:00Z", provenance: "null", metadata: "<html><body>Please sign in</body></html>\n"},
	}}
	svc, _ := newLookupService(t, nil, index)
	if got := lookup(t, svc, LookupRequest{Ecosystem: store.Pip, Name: "demo"}); got.Licence != (Licence{State: "not-available"}) {
		t.Errorf("a sign-in page at the metadata's address = %+v, want not-available", got.Licence)
	}
}

func TestLookupSaysNotStatedForAVersionWithNoLicence(t *testing.T) {
	reg := &fakeRegistry{packages: map[string]map[string]npmVersion{"bare": {"1.0.0": {time: "2026-01-01T00:00:00Z", user: "a"}}}}
	index := &fakeIndex{files: []pipFile{
		{name: "demo-1.0-py3-none-any.whl", upload: "2026-01-01T00:00:00Z", provenance: "null", metadata: "Metadata-Version: 2.1\nName: demo\n\n"},
	}}
	svc, _ := newLookupService(t, reg, index)
	if got := lookup(t, svc, LookupRequest{Ecosystem: store.NPM, Name: "bare"}); got.Licence != (Licence{State: "not-stated"}) {
		t.Errorf("npm = %+v, want not-stated", got.Licence)
	}
	if got := lookup(t, svc, LookupRequest{Ecosystem: store.Pip, Name: "demo"}); got.Licence != (Licence{State: "not-stated"}) {
		t.Errorf("pip = %+v, want not-stated", got.Licence)
	}
}

func TestLookupKeepsRegistryTextsPrintableAndCut(t *testing.T) {
	reg := &fakeRegistry{packages: map[string]map[string]npmVersion{"loud": {"1.0.0": {
		time:    "2026-01-01T00:00:00Z",
		user:    "a\x1b[31mb\u202e" + strings.Repeat("u", 300),
		license: "MIT\nOR\u200b" + strings.Repeat("L", 500),
	}}}}
	svc, _ := newLookupService(t, reg, nil)
	got := lookup(t, svc, LookupRequest{Ecosystem: store.NPM, Name: "loud"})
	for _, text := range []string{got.Publisher.Name, got.Licence.Expression} {
		for _, r := range text {
			if r < 0x20 || r == 0x7f || r == '\u202e' || r == '\u200b' {
				t.Errorf("%q keeps the control or format character %U", text[:20], r)
			}
		}
	}
	if n := len([]rune(got.Publisher.Name)); n > 103 || !strings.HasPrefix(got.Publisher.Name, "a[31mb") {
		t.Errorf("publisher = %d runes %q, want at most 100 and the dots", n, got.Publisher.Name[:10])
	}
	if n := len([]rune(got.Licence.Expression)); n > 203 || !strings.HasPrefix(got.Licence.Expression, "MIT OR") {
		t.Errorf("licence = %d runes %q, want at most 200 and the dots", n, got.Licence.Expression[:10])
	}

	answer, err := json.Marshal(map[string]any{"version": 1, "attestation_bundles": []any{
		map[string]any{"publisher": map[string]string{"kind": "GitHub", "repository": "a\x1b[31mb\u202e" + strings.Repeat("r", 300)}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	index := &fakeIndex{files: []pipFile{
		{name: "demo-1.0-py3-none-any.whl", upload: "2026-01-01T00:00:00Z", provenance: "octo/demo", answer: string(answer)},
	}}
	svc, _ = newLookupService(t, nil, index)
	repo := lookup(t, svc, LookupRequest{Ecosystem: store.Pip, Name: "demo"}).Publisher
	for _, r := range repo.Name {
		if r < 0x20 || r == 0x7f || r == '\u202e' {
			t.Errorf("the attested repository %q keeps the control or format character %U", repo.Name[:20], r)
		}
	}
	if n := len([]rune(repo.Name)); repo.State != "named" || n > 103 || !strings.HasPrefix(repo.Name, "a[31mb") {
		t.Errorf("attested repository = %s, %d runes %.10q, want named, at most 100 and the dots", repo.State, n, repo.Name)
	}
}

// blockingJob holds the queue until release closes.
type blockingJob struct{ started, release chan struct{} }

func (j blockingJob) Kind() string { return "analysis" }

func (j blockingJob) Run(ctx context.Context, _ func(Event)) error {
	close(j.started)
	select {
	case <-j.release:
	case <-ctx.Done():
	}
	return nil
}

func TestLookupAnswersALookupWhileAnAnalysisRuns(t *testing.T) {
	reg := &fakeRegistry{packages: map[string]map[string]npmVersion{"zod": {"1.0.0": {time: "2026-01-01T00:00:00Z"}}}}
	svc, _ := newLookupService(t, reg, nil)
	job := blockingJob{started: make(chan struct{}), release: make(chan struct{})}
	defer close(job.release)
	if _, err := svc.queue.Submit(job); err != nil {
		t.Fatalf("Submit: %v", err)
	}
	<-job.started

	// The test's own timeout stops a lookup that waits behind the analysis.
	if got := lookup(t, svc, LookupRequest{Ecosystem: store.NPM, Name: "zod"}); got.State != LookupFound {
		t.Errorf("lookup = %+v, want found", got)
	}
}

func TestLookupRunsAtMostTheResolveParallelismOfLookupsAtOnce(t *testing.T) {
	var mu sync.Mutex
	inFlight, most := 0, 0
	arrived := make(chan struct{}, 16)
	release := make(chan struct{})
	reg := &fakeRegistry{packages: map[string]map[string]npmVersion{}}
	for i := range 5 {
		reg.packages[fmt.Sprintf("p%d", i)] = map[string]npmVersion{"1.0.0": {time: "2026-01-01T00:00:00Z"}}
	}
	reg.hold = func(*http.Request) {
		mu.Lock()
		inFlight++
		most = max(most, inFlight)
		mu.Unlock()
		arrived <- struct{}{}
		<-release
		mu.Lock()
		inFlight--
		mu.Unlock()
	}
	svc, st := newLookupService(t, reg, nil)
	set := st.Settings()
	set.ResolveParallelism = 2
	if err := st.UseSettings(set); err != nil {
		t.Fatalf("UseSettings: %v", err)
	}

	var wg sync.WaitGroup
	results := make([]Lookup, 5)
	for i := range 5 {
		wg.Go(func() {
			results[i], _ = svc.Lookup(context.Background(), LookupRequest{Ecosystem: store.NPM, Name: fmt.Sprintf("p%d", i)})
		})
	}
	// One held lookup is let go at a time, only once two hold the
	// registry, so a third reaching it at once would raise most above 2.
	<-arrived
	<-arrived
	for range 3 {
		release <- struct{}{}
		<-arrived
	}
	release <- struct{}{}
	release <- struct{}{}
	wg.Wait()
	mu.Lock()
	seen := most
	mu.Unlock()
	if seen != 2 {
		t.Errorf("%d lookups reached the registry at once, want 2", seen)
	}
	for i, got := range results {
		if got.State != LookupFound {
			t.Errorf("lookup %d = %+v, want found", i, got)
		}
	}
}

func TestLookupStopsALookupAfterItsTimeWithNotAvailable(t *testing.T) {
	reg := &fakeRegistry{
		packages: map[string]map[string]npmVersion{"slow": {"1.0.0": {time: "2026-01-01T00:00:00Z"}}},
		hold:     func(r *http.Request) { <-r.Context().Done() },
	}
	index := &fakeIndex{holdProvenance: true, files: []pipFile{
		{name: "demo-1.0-py3-none-any.whl", upload: "2026-01-01T00:00:00Z", provenance: "octo/demo"},
	}}
	svc, _ := newLookupService(t, reg, index)
	svc.lookupLimit = 100 * time.Millisecond
	// The registry holds every request until the lookup's time ends.
	got := lookup(t, svc, LookupRequest{Ecosystem: store.NPM, Name: "slow"})
	if got.State != LookupNotAvailable || got.Publisher.State != "not-available" || got.Licence.State != "not-available" {
		t.Errorf("a registry past the time = %+v, want not-available", got)
	}
	// The page must answer before the time ends, so the time starts only
	// once the provenance is held: the lookup's deadline and the caller's
	// end its context alike.
	svc.lookupLimit = time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	index.provenanceReached = cancel
	got, err := svc.Lookup(ctx, LookupRequest{Ecosystem: store.Pip, Name: "demo"})
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	if got.State != LookupFound || got.Version != "1.0" || got.Publisher.State != "not-available" {
		t.Errorf("a provenance past the time = %+v, want found 1.0 with the publisher not-available", got)
	}
}

func TestLookupStopsAWaitForASlotAfterItsTimeWithNotAvailable(t *testing.T) {
	reg := &fakeRegistry{packages: map[string]map[string]npmVersion{"zod": {"1.0.0": {time: "2026-01-01T00:00:00Z"}}}}
	svc, st := newLookupService(t, reg, nil)
	holdSlots(t, svc, st)
	svc.lookupLimit = 100 * time.Millisecond
	// The slot stays taken, so only the lookup's own time ends its wait.
	got := lookup(t, svc, LookupRequest{Ecosystem: store.NPM, Name: "zod"})
	if got.State != LookupNotAvailable || got.Publisher.State != "not-available" || got.Licence.State != "not-available" {
		t.Errorf("a lookup with no free slot = %+v, want not-available", got)
	}
	if n := reg.hits.Load(); n != 0 {
		t.Errorf("the registry got %d requests, want 0", n)
	}
}

func TestAcceptedVersionsHoldsTheAgeAndTheNamedMajor(t *testing.T) {
	dates := map[string]time.Time{
		"1.0.0": time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		"2.0.0": time.Date(2026, 5, 30, 0, 0, 0, 0, time.UTC),
	}
	published := func(v string) (time.Time, bool) { t, ok := dates[v]; return t, ok }
	cut := time.Date(2026, 5, 18, 0, 0, 0, 0, time.UTC)
	taken, majors, tooNew := acceptedVersions(store.NPM, []string{"2.0.0", "1.0.0", "0.9.0"}, published, cut, "")
	if taken != "1.0.0" || strings.Join(majors, " ") != "1.0.0" || tooNew {
		t.Errorf("a name alone = %q %v %v, want 1.0.0, a version with no date left out", taken, majors, tooNew)
	}
	taken, _, tooNew = acceptedVersions(store.NPM, []string{"2.0.0"}, published, cut, "")
	if taken != "" || !tooNew {
		t.Errorf("a name whose every release is young = %q %v, want none taken and too new", taken, tooNew)
	}
	taken, _, tooNew = acceptedVersions(store.NPM, []string{"2.0.0", "1.0.0"}, published, cut, "2.0.0")
	if taken != "" || !tooNew {
		t.Errorf("a named young version alone in its major = %q %v, want none taken and too new", taken, tooNew)
	}
}

func TestLookupDatesAPipReleaseByTheWheelsTheAnalysisKeeps(t *testing.T) {
	index := &fakeIndex{files: []pipFile{
		{name: "demo-1.0.tar.gz", upload: "2026-01-01T00:00:00Z"},
		{name: "demo-1.0-py3-none-any.whl", upload: "2026-05-30T00:00:00Z"},
		{name: "demo-0.9-py3-none-any.whl", upload: lookupCut},
		{name: "demo-0.8-py3-none-any.whl", upload: "2026-05-17T23:59:59Z"},
	}}
	svc, _ := newLookupService(t, nil, index)
	got := lookup(t, svc, LookupRequest{Ecosystem: store.Pip, Name: "demo"})
	if got.State != LookupFound || got.Version != "0.8" {
		t.Errorf("lookup = %+v, want found 0.8: the 1.0 wheel is young and 0.9 sits on the cut", got)
	}
	got = lookup(t, svc, LookupRequest{Ecosystem: store.Pip, Name: "demo", Version: "1.0"})
	if got.State != LookupTooNew {
		t.Errorf("named 1.0 = %+v, want too-new", got)
	}
}

func TestLookupRefusesAProjectOfTheOtherEcosystemWithTheCause(t *testing.T) {
	svc, st := newLookupService(t, nil, nil)
	p, err := st.CreateProject("demo", []byte(`{"name":"demo"}`))
	if err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	_, err = svc.Lookup(context.Background(), LookupRequest{Ecosystem: store.Pip, ProjectID: p.ID, Name: "demo"})
	if !errors.Is(err, ErrLookupRequest) || !strings.Contains(err.Error(), "npm project") {
		t.Errorf("a pip lookup on an npm project = %v, want a request error naming npm", err)
	}
}

func TestLookupCutsAnOverLongProjectIdInItsError(t *testing.T) {
	svc, _ := newLookupService(t, nil, nil)
	id := strings.Repeat("p", 256)
	_, err := svc.Lookup(context.Background(), LookupRequest{Ecosystem: store.NPM, ProjectID: id, Name: "zod"})
	if !errors.Is(err, store.ErrNotFound) || len(err.Error()) > 200 {
		t.Errorf("an over-long project id = %d bytes %.80v, want not found, cut", len(err.Error()), err)
	}
}

func TestLookupLeavesOutAPipReleaseWhoseEveryFileIsYankedUnlessNamed(t *testing.T) {
	index := &fakeIndex{files: []pipFile{
		{name: "demo-2.0-py3-none-any.whl", upload: "2026-02-01T00:00:00Z", yanked: true},
		{name: "demo-1.0-py3-none-any.whl", upload: "2026-01-01T00:00:00Z"},
	}}
	svc, _ := newLookupService(t, nil, index)
	if got := lookup(t, svc, LookupRequest{Ecosystem: store.Pip, Name: "demo"}); got.Version != "1.0" {
		t.Errorf("a name alone = %+v, want 1.0, the yanked 2.0 left out", got)
	}
	if got := lookup(t, svc, LookupRequest{Ecosystem: store.Pip, Name: "demo", Version: "2.0"}); got.State != LookupFound || got.Version != "2.0" {
		t.Errorf("named 2.0 = %+v, want found", got)
	}
}

func TestLookupStopsAPackageTheProjectHoldsWithAPlainSentence(t *testing.T) {
	f, p := reactShop(t)
	got, err := f.svc.Lookup(context.Background(), LookupRequest{Ecosystem: store.NPM, ProjectID: p.ID, Name: "react"})
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	if got.State != LookupMalformed || got.Rule != "react is already in the project. Update moves it." {
		t.Errorf("lookup = %+v, want react stopped as held, in a sentence", got)
	}
}

// signalLookupService is a lookup service whose registry holds zod 1.0.0
// by colin and 1.1.0 by mallory, both past the age rule, and whose OSV is
// osvURL.
func signalLookupService(t *testing.T, osvURL string) *Service {
	t.Helper()
	reg := &fakeRegistry{packages: map[string]map[string]npmVersion{"zod": {
		"1.0.0": {time: "2026-01-01T00:00:00Z", user: "colin", license: "MIT"},
		"1.1.0": {time: "2026-02-01T00:00:00Z", user: "mallory", license: "MIT"},
	}}}
	svc, _ := newLookupService(t, reg, nil)
	svc.SetOSV(&osv.Client{URL: osvURL})
	return svc
}

func TestLookupReadsTheSignalsOfTheVersionALookupTakes(t *testing.T) {
	var asked []string
	svc := signalLookupService(t, fakeMalware(t, nil, nil, &asked).URL)
	got := lookup(t, svc, LookupRequest{Ecosystem: store.NPM, Name: "zod"})
	if got.State != LookupFound || got.Version != "1.1.0" {
		t.Fatalf("lookup = %+v, want found 1.1.0", got)
	}
	var kinds []SignalKind
	for _, s := range got.Signals {
		kinds = append(kinds, s.Kind)
	}
	if !slices.Contains(kinds, NewPublisher) || got.Signals[0].Facts.Publisher != "mallory" {
		t.Errorf("signals = %+v, want New publisher naming mallory", got.Signals)
	}
	if !slices.Equal(asked, []string{"zod@1.1.0"}) {
		t.Errorf("OSV asked about %q, want the version the lookup takes", asked)
	}
}

func TestLookupRefusesAtCheckAPackageOSVListsWithItsIDAndDate(t *testing.T) {
	svc := signalLookupService(t, fakeMalware(t, map[string]string{"zod@1.1.0": "MAL-2026-9"}, nil, nil).URL)
	got := lookup(t, svc, LookupRequest{Ecosystem: store.NPM, Name: "zod"})
	if got.State != LookupRefused || got.Refused == nil || got.Refused.Kind != "malicious" || got.Tree != nil {
		t.Fatalf("lookup = %+v, want refused as malicious with no tree", got)
	}
	want := []Malicious{{Name: "zod", Version: "1.1.0", ID: "MAL-2026-9", Published: "2025-01-02T03:04:05Z", Modified: "2025-01-03T00:00:00Z", Summary: "Malicious code in a package (npm)"}}
	if !slices.Equal(got.Refused.Entries, want) {
		t.Errorf("entries = %+v, want %+v", got.Refused.Entries, want)
	}
}

func TestLookupLeavesTheFactsNotAvailableWhenOSVDoesNotAnswer(t *testing.T) {
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }))
	t.Cleanup(down.Close)
	got := lookup(t, signalLookupService(t, down.URL), LookupRequest{Ecosystem: store.NPM, Name: "zod"})
	if got.State != LookupFound || got.Signals != nil || got.Refused != nil || got.CheckedAt != "" {
		t.Errorf("lookup = %+v, want found with no signals, no refusal and no check time", got)
	}
	reg := &fakeRegistry{packages: map[string]map[string]npmVersion{"zod": {"1.0.0": {time: "2026-01-01T00:00:00Z", user: "colin"}}}}
	svc, _ := newLookupService(t, reg, nil)
	if got := lookup(t, svc, LookupRequest{Ecosystem: store.NPM, Name: "zod"}); got.Signals != nil || got.CheckedAt != "" {
		t.Errorf("lookup with no OSV client = %+v, want its facts not available", got)
	}
}

func TestLookupSaysWhenTheFactsWereChecked(t *testing.T) {
	got := lookup(t, signalLookupService(t, noOSV(t)), LookupRequest{Ecosystem: store.NPM, Name: "zod", Version: "1.0.0"})
	if got.CheckedAt != "2026-06-01T00:00:00Z" || got.Signals == nil {
		t.Errorf("checked at %q, signals %v; want lookupNow and the (possibly empty) signals read", got.CheckedAt, got.Signals)
	}
}

func TestLookupInAProjectNamesTheProjectsPackageItLooksLike(t *testing.T) {
	f := newTreeFixture(t, map[string]string{"reactdom": packumentJSON("reactdom", release{"1.0.0", oldDate, "mallory", nil})}, nil)
	f.ready(t)
	p, err := f.st.CreateProject("shop", []byte(`{"name":"shop","dependencies":{"react-dom":"18.3.1"}}`))
	if err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	crossing(t, p, "20260401T100000Z", nil, "react-dom@18.3.1")
	got := lookup(t, f.svc, LookupRequest{Ecosystem: store.NPM, ProjectID: p.ID, Name: "reactdom"})
	i := slices.IndexFunc(got.Signals, func(s PackageSignal) bool { return s.Kind == LookAlike })
	if i < 0 {
		t.Fatalf("signals = %+v, want a look-alike", got.Signals)
	}
	if s := got.Signals[i]; s.Source != (Source{Kind: "project", Project: "shop"}) || s.Facts.Like != "react-dom" || s.Facts.Rule != sameFoldRule {
		t.Errorf("look-alike = %+v, want react-dom, which the project shop holds, by the same-fold rule", s)
	}
}

func TestLookupLeavesTheFactsNotAvailableWhenTheRegistryLeavesAnEarlierVersionUndated(t *testing.T) {
	// Undated, colin's 1.0.0 may come before mallory's 1.1.0, so New
	// publisher cannot be read.
	reg := &fakeRegistry{packages: map[string]map[string]npmVersion{"zod": {
		"1.0.0": {user: "colin", license: "MIT"},
		"1.1.0": {time: "2026-02-01T00:00:00Z", user: "mallory", license: "MIT"},
	}}}
	svc, _ := newLookupService(t, reg, nil)
	svc.SetOSV(quietOSV(t))
	got := lookup(t, svc, LookupRequest{Ecosystem: store.NPM, Name: "zod", Version: "1.1.0"})
	if got.State != LookupFound || got.Signals != nil || got.CheckedAt != "" {
		t.Errorf("lookup = %s, signals %+v, checked at %q; want found with its facts not available", got.State, got.Signals, got.CheckedAt)
	}
}

func TestLookupLeavesTheFactsNotAvailableWhenAnAttestationDoesNotAnswer(t *testing.T) {
	for _, silent := range []string{"1.0.0", "2.0.0"} {
		t.Run(silent, func(t *testing.T) {
			// 1.0.0 and 2.0.0 both carry an attestation, so a repository
			// change between them cannot be read without both statements.
			reg := newSignalRegistry(t, attestedPackument("https://github.com/a/pkg", "https://github.com/evil/pkg"))
			reg.attestationRepos["pkg@1.0.0"] = "https://github.com/a/pkg"
			reg.attestationRepos["pkg@2.0.0"] = "https://github.com/evil/pkg"
			reg.fail["/-/npm/v1/attestations/pkg@"+silent] = http.StatusInternalServerError
			svc, _ := newLookupService(t, nil, nil)
			svc.reg.Registry = reg.URL
			svc.SetOSV(quietOSV(t))
			got := lookup(t, svc, LookupRequest{Ecosystem: store.NPM, Name: "pkg", Version: "2.0.0"})
			if got.State != LookupFound || got.Signals != nil || got.CheckedAt != "" {
				t.Errorf("lookup = %s, signals %+v, checked at %q; want found with its facts not available", got.State, got.Signals, got.CheckedAt)
			}
		})
	}
}

func TestLookupLeavesTheFactsNotAvailableWhenAnAttestationStallsPastTheLookupsTime(t *testing.T) {
	reg := newSignalRegistry(t, attestedPackument("https://github.com/a/pkg", "https://github.com/evil/pkg"))
	reg.attestationRepos["pkg@1.0.0"] = "https://github.com/a/pkg"
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/-/npm/v1/attestations/pkg@2.0.0") {
			<-r.Context().Done()
			return
		}
		reg.Config.Handler.ServeHTTP(w, r)
	}))
	t.Cleanup(front.Close)
	svc, _ := newLookupService(t, nil, nil)
	svc.reg.Registry = front.URL
	svc.SetOSV(quietOSV(t))
	svc.lookupLimit = 200 * time.Millisecond
	got := lookup(t, svc, LookupRequest{Ecosystem: store.NPM, Name: "pkg", Version: "2.0.0"})
	if got.State != LookupFound || got.Signals != nil || got.CheckedAt != "" {
		t.Errorf("lookup = %s, signals %+v, checked at %q; want found with its facts not available", got.State, got.Signals, got.CheckedAt)
	}
}

func TestLookupRefusesAPipPackageWithNoWheelForTheTarget(t *testing.T) {
	index := &fakeIndex{files: []pipFile{
		{name: "demo-1.0.tar.gz", upload: "2026-01-01T00:00:00Z"},
		{name: "demo-1.0-cp311-cp311-win_amd64.whl", upload: "2026-01-01T00:00:00Z"},
	}}
	svc, _ := newLookupService(t, nil, index)
	got := lookup(t, svc, LookupRequest{Ecosystem: store.Pip, Name: "demo", Version: "1.0"})
	want := Refusal{Kind: "no-wheel", Python: "3.11.2", Platform: "linux x86_64", Files: "other-platforms"}
	if got.State != LookupRefused || got.Refused == nil || !reflect.DeepEqual(*got.Refused, want) || got.Tree != nil {
		t.Errorf("lookup = %+v, refused %+v; want refused with no wheel for Python 3.11.2 on linux x86_64", got, got.Refused)
	}
	if got := lookup(t, svc, LookupRequest{Ecosystem: store.Pip, Name: "demo"}); got.State != LookupRefused || got.Version != "1.0" {
		t.Errorf("a name alone = %+v, want 1.0 taken and refused", got)
	}
}

func TestLookupInAPipProjectChecksTheWheelAgainstTheProjectsTarget(t *testing.T) {
	target := store.DefaultPipTarget
	target.Python = "3.12.4"
	for _, tt := range []struct {
		name, wheel string
		want        LookupState
	}{
		{"a wheel for the default target only", "demo-1.0-cp311-cp311-manylinux_2_17_x86_64.manylinux2014_x86_64.whl", LookupRefused},
		{"a wheel for the project's target only", "demo-1.0-cp312-cp312-manylinux_2_17_x86_64.manylinux2014_x86_64.whl", LookupFound},
	} {
		t.Run(tt.name, func(t *testing.T) {
			index := &fakeIndex{files: []pipFile{{name: "demo-1.0.tar.gz", upload: "2026-01-01T00:00:00Z"}, {name: tt.wheel, upload: "2026-01-01T00:00:00Z"}}}
			svc, st := newLookupService(t, nil, index)
			p, err := st.CreatePipProject("Data tools", []store.RequirementsFile{reqFile("requirements.txt", "requests==2.32.3\n")}, target)
			if err != nil {
				t.Fatal(err)
			}
			got := lookup(t, svc, LookupRequest{Ecosystem: store.Pip, ProjectID: p.ID, Name: "demo", Version: "1.0"})
			if got.State != tt.want {
				t.Fatalf("lookup = %s, refused %+v; want %s for Python 3.12.4", got.State, got.Refused, tt.want)
			}
			if tt.want == LookupRefused && (got.Refused == nil || got.Refused.Python != "3.12.4") {
				t.Errorf("refused = %+v, want no wheel for the project's Python 3.12.4", got.Refused)
			}
		})
	}
}

func TestLookupOffersTheBinaryPackageWhenTheIndexHoldsItWithAWheel(t *testing.T) {
	for _, tt := range []struct {
		name  string
		files []pipFile
		want  string
	}{
		{"a wheel for the target", []pipFile{{name: "demo_binary-1.0-cp311-cp311-manylinux_2_17_x86_64.manylinux2014_x86_64.whl", upload: "2026-01-01T00:00:00Z"}}, "demo-binary"},
		{"a source distribution only", []pipFile{{name: "demo_binary-1.0.tar.gz", upload: "2026-01-01T00:00:00Z"}}, ""},
		{"another version", []pipFile{{name: "demo_binary-1.1-py3-none-any.whl", upload: "2026-01-01T00:00:00Z"}}, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			index := &fakeIndex{
				files: []pipFile{{name: "demo-1.0.tar.gz", upload: "2026-01-01T00:00:00Z"}},
				pages: map[string][]pipFile{"demo-binary": tt.files},
			}
			svc, _ := newLookupService(t, nil, index)
			got := lookup(t, svc, LookupRequest{Ecosystem: store.Pip, Name: "demo", Version: "1.0"})
			if got.Refused == nil || got.Refused.Alternative != tt.want {
				t.Errorf("refused = %+v, want the alternative %q", got.Refused, tt.want)
			}
		})
	}
}

func TestLookupOfANameLeftOnlyWithNPMsSecurityHolderAsksOSVAndRefusesIt(t *testing.T) {
	reg := &fakeRegistry{packages: map[string]map[string]npmVersion{"velnoric": {
		"0.0.0-stage":    {time: "2026-01-01T00:00:00Z", user: "mallory"},
		"0.0.1-security": {time: "2026-02-01T00:00:00Z", user: "npm"},
	}}}
	svc, _ := newLookupService(t, reg, nil)
	var asked []string
	svc.SetOSV(&osv.Client{URL: fakeMalware(t, map[string]string{"velnoric@0.0.1-security": "MAL-2026-21146"}, nil, &asked).URL})
	got := lookup(t, svc, LookupRequest{Ecosystem: store.NPM, Name: "velnoric"})
	if got.State != LookupRefused || got.Refused == nil || got.Refused.Kind != "malicious" || got.Version != "0.0.1-security" {
		t.Fatalf("lookup = %+v, want 0.0.1-security refused as malicious", got)
	}
	if len(got.Refused.Entries) != 1 || got.Refused.Entries[0].ID != "MAL-2026-21146" || got.CheckedAt == "" {
		t.Errorf("refusal = %+v, checked %q; want MAL-2026-21146 with a check time", got.Refused, got.CheckedAt)
	}
	if !slices.Equal(asked, []string{"velnoric@0.0.1-security"}) {
		t.Errorf("OSV asked about %q, want the security holder", asked)
	}
}

func TestLookupOfANameLeftOnlyWithNPMsSecurityHolderOSVDoesNotListStaysNotAvailable(t *testing.T) {
	reg := &fakeRegistry{packages: map[string]map[string]npmVersion{"velnoric": {
		"0.0.1-security": {time: "2026-02-01T00:00:00Z", user: "npm"},
	}}}
	svc, _ := newLookupService(t, reg, nil)
	svc.SetOSV(&osv.Client{URL: fakeMalware(t, nil, nil, nil).URL})
	got := lookup(t, svc, LookupRequest{Ecosystem: store.NPM, Name: "velnoric"})
	if got.State != LookupNotAvailable || got.Version != "" || got.Refused != nil || got.Signals != nil {
		t.Errorf("lookup = %+v, want not available with no version and nothing read", got)
	}
}

func TestLookupOfANameLeftOnlyWithNPMsSecurityHolderStaysNotAvailableWhenOSVDoesNotAnswer(t *testing.T) {
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }))
	t.Cleanup(down.Close)
	for _, tt := range []struct {
		name   string
		client *osv.Client
	}{
		{"OSV answers 503", &osv.Client{URL: down.URL}},
		{"no OSV client", nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			reg := &fakeRegistry{packages: map[string]map[string]npmVersion{"velnoric": {
				"0.0.1-security": {time: "2026-02-01T00:00:00Z", user: "npm"},
			}}}
			svc, _ := newLookupService(t, reg, nil)
			if tt.client != nil {
				svc.SetOSV(tt.client)
			}
			got := lookup(t, svc, LookupRequest{Ecosystem: store.NPM, Name: "velnoric"})
			if got.State != LookupNotAvailable || got.Version != "" || got.Refused != nil || got.Signals != nil || got.CheckedAt != "" {
				t.Errorf("lookup = %+v, want not available with no version, nothing read and no check time", got)
			}
		})
	}
}

func TestLookupNamesThePythonARefusedPipReleaseNeeds(t *testing.T) {
	svc, _ := newLookupService(t, nil, &fakeIndex{files: []pipFile{
		{name: "demo-3.0.2-py3-none-any.whl", upload: "2026-01-01T00:00:00Z", requiresPython: ">=3.11.5"},
		{name: "demo-3.0.2.tar.gz", upload: "2026-01-01T00:00:00Z", requiresPython: ">=3.11.5"},
	}})
	got := lookup(t, svc, LookupRequest{Ecosystem: store.Pip, Name: "demo", Version: "3.0.2"})
	want := Refusal{Kind: "no-wheel", Python: "3.11.2", Platform: "linux x86_64", Files: "requires-python", RequiresPython: ">=3.11.5", LowestPython: "3.11.5"}
	if got.State != LookupRefused || got.Refused == nil || !reflect.DeepEqual(*got.Refused, want) {
		t.Errorf("lookup = %+v, refused %+v; want refused %+v", got, got.Refused, want)
	}
}

func TestLookupSaysWhetherARefusedPipReleaseHasWheelsOrOnlyASourceDistribution(t *testing.T) {
	for _, tt := range []struct{ file, want string }{
		{"demo-1.0.tar.gz", "source-only"},
		{"demo-1.0-cp311-cp311-win_amd64.whl", "other-platforms"},
	} {
		svc, _ := newLookupService(t, nil, &fakeIndex{files: []pipFile{{name: tt.file, upload: "2026-01-01T00:00:00Z"}}})
		got := lookup(t, svc, LookupRequest{Ecosystem: store.Pip, Name: "demo", Version: "1.0"})
		if got.Refused == nil || got.Refused.Files != tt.want {
			t.Errorf("%s: refused %+v, want files %q", tt.file, got.Refused, tt.want)
		}
	}
}
