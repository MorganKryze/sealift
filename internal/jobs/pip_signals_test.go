package jobs

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MorganKryze/sealift/archive"
	"github.com/MorganKryze/sealift/internal/osv"
	"github.com/MorganKryze/sealift/internal/policy"
	"github.com/MorganKryze/sealift/internal/runner"
	"github.com/MorganKryze/sealift/internal/store"
	"github.com/MorganKryze/sealift/pip"
)

// pipRel is one release of a fake index: provenance "" leaves the page's
// key out, "null" sets it to null, anything else is the repository its
// PEP 740 provenance names.
type pipRel struct{ version, upload, provenance string }

// fakeSignalIndex serves the JSON simple page, the PEP 740 provenance
// and the JSON API's ownership of each project, in the shapes pypi.org
// served them for sampleproject on 2026-12-03, other fields dropped.
// roles holds each project's ownership as raw JSON; a project with none
// answers a document with no ownership, as a mirror of the files does.
type fakeSignalIndex struct {
	*httptest.Server
	projects   map[string][]pipRel
	roles      map[string]string
	pageStatus int
	mu         sync.Mutex
	paths      []string
}

func newFakeSignalIndex(t *testing.T, projects map[string][]pipRel) *fakeSignalIndex {
	t.Helper()
	f := &fakeSignalIndex{projects: projects, roles: map[string]string{}}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.paths = append(f.paths, r.URL.Path)
		f.mu.Unlock()
		switch {
		case strings.HasPrefix(r.URL.Path, "/simple/"):
			if f.pageStatus != 0 {
				w.WriteHeader(f.pageStatus)
				return
			}
			rels, ok := f.projects[strings.Trim(strings.TrimPrefix(r.URL.Path, "/simple/"), "/")]
			if !ok {
				http.NotFound(w, r)
				return
			}
			var files []string
			for _, rel := range rels {
				file := wheelOf(strings.Trim(strings.TrimPrefix(r.URL.Path, "/simple/"), "/"), rel.version)
				e := fmt.Sprintf(`{"filename":%q,"url":"/files/%s","hashes":{"sha256":"%s"},"upload-time":%q`, file, file, strings.Repeat("a", 64), rel.upload)
				switch rel.provenance {
				case "":
				case "null":
					e += `,"provenance":null`
				default:
					e += fmt.Sprintf(`,"provenance":"/provenance/%s?repo=%s"`, file, rel.provenance)
				}
				files = append(files, e+"}")
			}
			w.Header().Set("Content-Type", "application/vnd.pypi.simple.v1+json")
			fmt.Fprintf(w, `{"meta":{"api-version":"1.1"},"files":[%s]}`, strings.Join(files, ","))
		case strings.HasPrefix(r.URL.Path, "/provenance/"):
			fmt.Fprintf(w, `{"version":1,"attestation_bundles":[{"publisher":{"kind":"GitHub","repository":%q},"attestations":[]}]}`, r.URL.Query().Get("repo"))
		case strings.HasPrefix(r.URL.Path, "/pypi/"):
			name := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/pypi/"), "/json")
			if own, ok := f.roles[name]; ok {
				fmt.Fprintf(w, `{"info":{"name":%q},"ownership":%s}`, name, own)
				return
			}
			fmt.Fprintf(w, `{"info":{"name":%q}}`, name)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.Close)
	return f
}

func (f *fakeSignalIndex) asked() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.paths)
}

func wheelOf(name, version string) string {
	return strings.ReplaceAll(name, "-", "_") + "-" + version + "-py3-none-any.whl"
}

// oldRels is three releases of 2020 with no provenance key: not new, and
// nothing to compare.
func oldRels(versions ...string) []pipRel {
	var out []pipRel
	for i, v := range versions {
		out = append(out, pipRel{version: v, upload: fmt.Sprintf("2020-0%d-01T00:00:00Z", i+1)})
	}
	return out
}

func ownership(roles ...string) string {
	var out []string
	for _, r := range roles {
		role, user, _ := strings.Cut(r, " ")
		out = append(out, fmt.Sprintf(`{"role":%q,"user":%q}`, role, user))
	}
	return `{"roles":[` + strings.Join(out, ",") + `]}`
}

// enteringPkg is a package of the set, its chosen wheel as the fake index
// names it.
func enteringPkg(name, version string) PipPackage {
	return PipPackage{Name: name, Version: version, Files: []string{"requirements.txt"}, CVEs: []PipFinding{},
		Wheel: &PipWheel{File: wheelOf(name, version)}}
}

// pipSignalRun is a pip run of the project "Data tools" in st, its result
// holding pkgs compared with the previous crossing, as scan builds it.
func pipSignalRun(t *testing.T, st *store.Store, project store.Project, index *fakeSignalIndex, osvURL string, pkgs ...PipPackage) *pipRun {
	t.Helper()
	previous, earlier, err := previousCrossing(st, project, signalsNow)
	if err != nil {
		t.Fatal(err)
	}
	result := &PipResult{Packages: pkgs, Previous: previous}
	for i, p := range result.Packages {
		if j := slices.IndexFunc(earlier, func(e runner.Resolved) bool { return e.Name == p.Name }); j >= 0 {
			result.Packages[i].Previous = &PipPrevious{Version: earlier[j].Version, CVEs: []PipFinding{}}
		}
	}
	a := &PipAnalysis{
		Store: st, Dir: t.TempDir(), Index: &pip.Client{Index: index.URL + "/simple"}, OSV: &osv.Client{URL: osvURL},
		Project: project, Settings: store.Settings{ResolveParallelism: 2}, Review: policy.DefaultReview(),
		now: func() time.Time { return signalsNow },
	}
	r := &pipRun{stepLog: stepLog{ctx: context.Background(), emit: func(Event) {}}, a: a, result: result}
	// choose-wheels reads the page of each package with a wheel; the read
	// of signals reuses those pages.
	var chosen []runner.Resolved
	for _, p := range pkgs {
		if p.Wheel != nil {
			chosen = append(chosen, runner.Resolved{Name: p.Name, Version: p.Version})
		}
	}
	pages, err := fetchIndexFiles(context.Background(), a.Index, chosen, 2, nil, func(int) {})
	if err != nil {
		t.Fatal(err)
	}
	r.indexFiles = map[string]indexPage{}
	for i, p := range chosen {
		r.indexFiles[p.Name+"@"+p.Version] = pages[i]
	}
	index.mu.Lock()
	index.paths = nil
	index.mu.Unlock()
	return r
}

func pipSignalStore(t *testing.T) (*store.Store, store.Project) {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return st, newPipProject(t, st, "Data tools")
}

func pipSignalled(r *pipRun, name string) *Signalled {
	for i := range r.result.Signals {
		if r.result.Signals[i].Name == name {
			return &r.result.Signals[i]
		}
	}
	return nil
}

func TestPipReadSignalsReadsOnlyWhatThePreviousSealedCrossingDidNotHold(t *testing.T) {
	st, project := pipSignalStore(t)
	sealedCrossing(t, st, project.ID, signalsNow.Add(-48*time.Hour), store.Done, sealedPkg("requests", "2.32.3"), sealedPkg("idna", "3.9"))
	index := newFakeSignalIndex(t, map[string][]pipRel{
		"requests": oldRels("2.32.1", "2.32.2", "2.32.3"), "idna": oldRels("3.8", "3.9", "3.10"), "certifi": oldRels("2024.1.1", "2024.2.2", "2024.8.30"),
	})
	var asked []string
	r := pipSignalRun(t, st, project, index, fakeMalware(t, nil, nil, &asked).URL,
		enteringPkg("certifi", "2024.8.30"), enteringPkg("idna", "3.10"), enteringPkg("requests", "2.32.3"))
	if err := r.stepReadSignals(); err != nil {
		t.Fatal(err)
	}
	slices.Sort(asked)
	// OSV is asked about every package the set ships, a held one included:
	// a version listed after it crossed must still block the seal.
	if !slices.Equal(asked, []string{"certifi@2024.8.30", "idna@3.10", "requests@2.32.3"}) {
		t.Errorf("OSV asked about %q, want every package the set ships", asked)
	}
	for _, p := range index.asked() {
		if strings.Contains(p, "requests") {
			t.Errorf("the index was asked %s, want nothing read for a package the crossing held", p)
		}
	}
	if r.result.SignalsChecked == nil || r.result.SignalsChecked.Day != "2026-12-03" || r.result.SignalsChecked.Registry != strings.TrimPrefix(index.URL, "http://") {
		t.Errorf("checked = %+v, want the day and the index's host", r.result.SignalsChecked)
	}
}

func TestPipReadSignalsNamesAnAccountWithARoleTheLastSealedCrossingDidNotRecord(t *testing.T) {
	st, project := pipSignalStore(t)
	sealed := sealedPkg("demo", "1.0")
	sealed.Roles = []PipRole{{Role: "Owner", User: "alice"}}
	sealedCrossing(t, st, project.ID, signalsNow.Add(-48*time.Hour), store.Done, sealed)
	// A later crossing whose export failed recorded mallory: it was never
	// sealed, so it is no baseline.
	unsealed := sealedPkg("demo", "1.0")
	unsealed.Roles = []PipRole{{Role: "Owner", User: "alice"}, {Role: "Maintainer", User: "mallory"}}
	sealedCrossing(t, st, project.ID, signalsNow.Add(-24*time.Hour), store.Failed, unsealed)
	index := newFakeSignalIndex(t, map[string][]pipRel{"demo": oldRels("0.9", "1.0", "2.0")})
	index.roles["demo"] = ownership("Owner alice", "Maintainer mallory")
	r := pipSignalRun(t, st, project, index, noOSV(t), enteringPkg("demo", "2.0"))
	if err := r.stepReadSignals(); err != nil {
		t.Fatal(err)
	}
	s := signalOf(pipSignalled(r, "demo"), NewPublisher)
	if s == nil {
		t.Fatalf("signals = %+v, want New publisher on demo", r.result.Signals)
	}
	want := Facts{Roles: []PipRole{{Role: "Maintainer", User: "mallory"}}, Recorded: []PipRole{{Role: "Owner", User: "alice"}}}
	if !slices.Equal(s.Facts.Roles, want.Roles) || !slices.Equal(s.Facts.Recorded, want.Recorded) {
		t.Errorf("facts = %+v, want mallory new against alice as the last sealed crossing recorded", s.Facts)
	}
	if s.Source != (Source{Kind: "project", Project: "Data tools", Crossing: "2026-12-01"}) {
		t.Errorf("source = %+v, want the project and the day of its last sealed crossing", s.Source)
	}
}

func TestPipReadSignalsNamesNoNewPublisherOnAFirstCrossing(t *testing.T) {
	st, project := pipSignalStore(t)
	index := newFakeSignalIndex(t, map[string][]pipRel{"demo": oldRels("0.9", "1.0", "2.0")})
	index.roles["demo"] = ownership("Owner mallory")
	r := pipSignalRun(t, st, project, index, noOSV(t), enteringPkg("demo", "2.0"))
	if err := r.stepReadSignals(); err != nil {
		t.Fatal(err)
	}
	if s := pipSignalled(r, "demo"); s != nil {
		t.Errorf("demo = %+v, want no signal on a first crossing", s)
	}
	if got := r.result.Packages[0].Roles; !slices.Equal(got, []PipRole{{Role: "Owner", User: "mallory"}}) {
		t.Errorf("roles kept = %+v, want mallory, for the next crossing", got)
	}
}

func TestPipReadSignalsRecordsRolesNotReadAndKeepsTheLastSealedOnesWhenTheIndexServesNone(t *testing.T) {
	st, project := pipSignalStore(t)
	sealed := sealedPkg("demo", "1.0")
	sealed.Roles = []PipRole{{Role: "Owner", User: "alice"}}
	sealedCrossing(t, st, project.ID, signalsNow.Add(-48*time.Hour), store.Done, sealed)
	index := newFakeSignalIndex(t, map[string][]pipRel{"demo": oldRels("0.9", "1.0", "2.0", "3.0")})
	r := pipSignalRun(t, st, project, index, noOSV(t), enteringPkg("demo", "2.0"))
	if err := r.stepReadSignals(); err != nil {
		t.Fatal(err)
	}
	s := pipSignalled(r, "demo")
	if s == nil || len(s.Signals) != 0 || !slices.Equal(s.NotRead, []string{"roles"}) {
		t.Errorf("demo = %+v, want its roles not read and no signal", s)
	}
	if got := r.result.Packages[0].Roles; !slices.Equal(got, sealed.Roles) {
		t.Fatalf("roles kept = %+v, want alice carried from the last sealed crossing", got)
	}
	// Once this crossing is sealed, the next one still compares with alice.
	sealedCrossing(t, st, project.ID, signalsNow.Add(-24*time.Hour), store.Done, r.result.Packages...)
	index.roles["demo"] = ownership("Owner alice", "Maintainer mallory")
	r = pipSignalRun(t, st, project, index, noOSV(t), enteringPkg("demo", "3.0"))
	if err := r.stepReadSignals(); err != nil {
		t.Fatal(err)
	}
	p := signalOf(pipSignalled(r, "demo"), NewPublisher)
	if p == nil || !slices.Equal(p.Facts.Roles, []PipRole{{Role: "Maintainer", User: "mallory"}}) || !slices.Equal(p.Facts.Recorded, sealed.Roles) {
		t.Errorf("signal = %+v, want New publisher mallory against alice", p)
	}
}

func TestPipReadSignalsRecordsTheUploadTimeNotReadWhenThePageGivesNone(t *testing.T) {
	st, project := pipSignalStore(t)
	index := newFakeSignalIndex(t, map[string][]pipRel{"demo": {{version: "0.9"}, {version: "1.0"}, {version: "2.0"}}})
	index.roles["demo"] = ownership("Owner alice")
	r := pipSignalRun(t, st, project, index, noOSV(t), enteringPkg("demo", "2.0"))
	if err := r.stepReadSignals(); err != nil {
		t.Fatal(err)
	}
	s := pipSignalled(r, "demo")
	if s == nil || !slices.Equal(s.NotRead, []string{"upload time of 2.0"}) || s.Published != "" || len(s.Signals) != 0 {
		t.Errorf("demo = %+v, want its upload time not read, no date and no signal", s)
	}
}

func TestPipReadSignalsNamesProvenanceGoneWhenTheReleaseBeforeHadAPEP740Provenance(t *testing.T) {
	st, project := pipSignalStore(t)
	rels := oldRels("0.9", "1.0", "2.0")
	rels[1].provenance, rels[2].provenance = "pypa/demo", "null"
	index := newFakeSignalIndex(t, map[string][]pipRel{"demo": rels})
	index.roles["demo"] = ownership("Owner alice")
	r := pipSignalRun(t, st, project, index, noOSV(t), enteringPkg("demo", "2.0"))
	if err := r.stepReadSignals(); err != nil {
		t.Fatal(err)
	}
	s := signalOf(pipSignalled(r, "demo"), ProvenanceGone)
	if s == nil || s.Facts.Attested == nil || *s.Facts.Attested || s.Facts.Before == nil {
		t.Fatalf("signals = %+v, want Provenance gone with no provenance on 2.0", r.result.Signals)
	}
	if b := *s.Facts.Before; b.Version != "1.0" || b.Repository != "pypa/demo" || b.Published != "2020-02-01T00:00:00Z" {
		t.Errorf("before = %+v, want 1.0 of 2020-02-01 attested by pypa/demo", b)
	}
	// Both attested by other repositories.
	rels[2].provenance = "evil/demo"
	index.projects["demo"] = rels
	r = pipSignalRun(t, st, project, index, noOSV(t), enteringPkg("demo", "2.0"))
	if err := r.stepReadSignals(); err != nil {
		t.Fatal(err)
	}
	if s := signalOf(pipSignalled(r, "demo"), ProvenanceGone); s == nil || s.Facts.Repository != "evil/demo" || s.Facts.Before.Repository != "pypa/demo" {
		t.Errorf("signal = %+v, want evil/demo against pypa/demo", s)
	}
}

func TestPipReadSignalsNamesANewPackageFromItsFirstUploadAndItsReleaseCount(t *testing.T) {
	st, project := pipSignalStore(t)
	index := newFakeSignalIndex(t, map[string][]pipRel{"fresh": {
		{version: "0.1", upload: "2026-11-20T08:00:00Z"}, {version: "0.2", upload: "2026-11-25T08:00:00Z"},
	}})
	index.roles["fresh"] = ownership("Owner bob")
	r := pipSignalRun(t, st, project, index, noOSV(t), enteringPkg("fresh", "0.2"))
	if err := r.stepReadSignals(); err != nil {
		t.Fatal(err)
	}
	s := signalOf(pipSignalled(r, "fresh"), NewPackage)
	if s == nil || s.Facts.Created != "2026-11-20T08:00:00Z" || s.Facts.Versions != 2 {
		t.Errorf("signal = %+v, want New package first uploaded 2026-11-20 with 2 releases", s)
	}
	if got := pipSignalled(r, "fresh"); got.Published != "2026-11-25T08:00:00Z" || !slices.Equal(got.Dates, []string{"2026-11-20"}) || !got.Direct {
		t.Errorf("fresh = %+v, want published 2026-11-25, one earlier day, direct", got)
	}
}

func TestPipReadSignalsNamesALookAlikeOnceDotsDashesAndUnderscoresAreIgnoredAfterPEP503(t *testing.T) {
	st, project := pipSignalStore(t)
	index := newFakeSignalIndex(t, map[string][]pipRel{
		"pythondateutil": oldRels("1.0", "1.1", "1.2"), "python-dateutil": oldRels("2.8.0", "2.8.2", "2.9.0"),
		"typingextensions": oldRels("1.0", "1.1", "1.2"),
	})
	sealedCrossing(t, st, project.ID, signalsNow.Add(-48*time.Hour), store.Done, sealedPkg("python-dateutil", "2.9.0"))
	held := enteringPkg("python-dateutil", "2.9.0")
	r := pipSignalRun(t, st, project, index, noOSV(t), enteringPkg("pythondateutil", "1.2"), held)
	if err := r.stepReadSignals(); err != nil {
		t.Fatal(err)
	}
	if s := signalOf(pipSignalled(r, "pythondateutil"), LookAlike); s == nil || s.Facts.Like != "python-dateutil" || s.Facts.Rule != sameFoldRule || s.Source.Kind != "project" {
		t.Errorf("pythondateutil = %+v, want like python-dateutil, which the set holds", s)
	}
	other, _ := pipSignalStore(t)
	r = pipSignalRun(t, other, project, index, noOSV(t), enteringPkg("Python.DateUtil", "2.9.0"), enteringPkg("typingextensions", "1.2"))
	if err := r.stepReadSignals(); err != nil {
		t.Fatal(err)
	}
	if s := signalOf(pipSignalled(r, "typingextensions"), LookAlike); s == nil || s.Facts.Like != "typing-extensions" || s.Source.Kind != "popular" || s.Facts.Rank == 0 {
		t.Errorf("typingextensions = %+v, want like typing-extensions on the popular list, with its rank", s)
	}
	if s := signalOf(pipSignalled(r, "Python.DateUtil"), LookAlike); s != nil {
		t.Errorf("Python.DateUtil = %+v, want none: PEP 503 makes it python-dateutil itself", s)
	}
}

func TestPipReadSignalsStopsTheAnalysisWithItsCauseWhenOSVDoesNotAnswer(t *testing.T) {
	st, project := pipSignalStore(t)
	index := newFakeSignalIndex(t, map[string][]pipRel{"demo": oldRels("0.9", "1.0", "2.0")})
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(down.Close)
	r := pipSignalRun(t, st, project, index, down.URL, enteringPkg("demo", "2.0"))
	err := r.stepReadSignals()
	if err == nil || r.result.SignalsChecked != nil {
		t.Fatalf("err = %v, checked %+v; want the step stopped", err, r.result.SignalsChecked)
	}
	if last := r.steps[len(r.steps)-1]; last.Name != "read-signals" || last.State != string(store.Failed) || !strings.Contains(last.Error, "503") {
		t.Errorf("step = %+v, want read-signals failed with OSV's answer", last)
	}
}

func TestPipReadSignalsReadsNoPageChooseWheelsAlreadyRead(t *testing.T) {
	st, project := pipSignalStore(t)
	index := newFakeSignalIndex(t, map[string][]pipRel{"demo": oldRels("0.9", "1.0", "2.0")})
	r := pipSignalRun(t, st, project, index, noOSV(t), enteringPkg("demo", "2.0"))
	if err := r.stepReadSignals(); err != nil {
		t.Fatal(err)
	}
	for _, p := range index.asked() {
		if strings.HasPrefix(p, "/simple/") {
			t.Errorf("the index was asked %s again, want the page choose-wheels read", p)
		}
	}
}

func TestPipReadSignalsKeepsTheRolesOfAPackageHeldAtTheSameVersion(t *testing.T) {
	st, project := pipSignalStore(t)
	sealed := sealedPkg("demo", "2.0")
	sealed.Roles = []PipRole{{Role: "Owner", User: "alice"}}
	sealedCrossing(t, st, project.ID, signalsNow.Add(-48*time.Hour), store.Done, sealed)
	index := newFakeSignalIndex(t, map[string][]pipRel{"demo": oldRels("0.9", "1.0", "2.0")})
	index.roles["demo"] = ownership("Owner mallory")
	r := pipSignalRun(t, st, project, index, noOSV(t), enteringPkg("demo", "2.0"))
	if err := r.stepReadSignals(); err != nil {
		t.Fatal(err)
	}
	if got := r.result.Packages[0].Roles; !slices.Equal(got, sealed.Roles) {
		t.Errorf("roles = %+v, want alice carried from the last sealed crossing", got)
	}
	if asked := index.asked(); len(asked) != 0 {
		t.Errorf("the index was asked %q, want nothing read for a held package", asked)
	}
}

func TestPipReadSignalsKeepsTheRolesOfAPackageOnlyTheProposedSetHoldsAtTheLastSealedVersion(t *testing.T) {
	st, project := pipSignalStore(t)
	sealed := sealedPkg("demo", "2.0")
	sealed.Roles = []PipRole{{Role: "Owner", User: "alice"}}
	sealedCrossing(t, st, project.ID, signalsNow.Add(-48*time.Hour), store.Done, sealed)
	index := newFakeSignalIndex(t, map[string][]pipRel{"demo": oldRels("0.9", "1.0", "2.0")})
	index.roles["demo"] = ownership("Owner mallory")
	r := pipSignalRun(t, st, project, index, noOSV(t), enteringPkg("demo", "1.0"))
	proposed := enteringPkg("demo", "2.0")
	proposed.Previous = &PipPrevious{Version: "2.0", CVEs: []PipFinding{}}
	r.result.Proposed = &PipProposal{Packages: []PipPackage{proposed}}
	if err := r.stepReadSignals(); err != nil {
		t.Fatal(err)
	}
	if got := r.result.Proposed.Packages[0].Roles; !slices.Equal(got, sealed.Roles) {
		t.Errorf("the proposed demo 2.0 has roles %+v, want alice carried from the last sealed crossing", got)
	}
	if got := r.result.Packages[0].Roles; len(got) != 1 || got[0].User != "mallory" {
		t.Errorf("the pinned demo 1.0 has roles %+v, want mallory as the index serves them", got)
	}
}

func TestPipReadSignalsRecordsWhatOSVLists(t *testing.T) {
	st, project := pipSignalStore(t)
	index := newFakeSignalIndex(t, map[string][]pipRel{"demo": oldRels("0.9", "1.0", "2.0")})
	r := pipSignalRun(t, st, project, index, fakeMalware(t, map[string]string{"demo@2.0": "MAL-2026-3"}, nil, nil).URL, enteringPkg("demo", "2.0"))
	if err := r.stepReadSignals(); err != nil {
		t.Fatal(err)
	}
	if len(r.result.Malicious) != 1 || r.result.Malicious[0].ID != "MAL-2026-3" || r.result.Malicious[0].Version != "2.0" {
		t.Errorf("malicious = %+v, want demo 2.0 listed as MAL-2026-3", r.result.Malicious)
	}
}

func TestQueueAddRefusesAPipAddWithNoWheelForTheTarget(t *testing.T) {
	index := &fakeIndex{files: []pipFile{{name: "demo-1.0.tar.gz", upload: "2026-01-01T00:00:00Z"}}}
	svc, st := newLookupService(t, nil, index)
	svc.SetPip(&fakeUv{}, svc.index)
	svc.SetOSV(quietOSV(t))
	_, _, err := svc.QueueAdd(context.Background(), AddRequest{Ecosystem: store.Pip, Packages: []Pin{{"demo", "1.0"}}})
	if !errors.Is(err, ErrAddRefused) || !strings.Contains(err.Error(), "demo==1.0") || !strings.Contains(err.Error(), "source distribution only, for Python 3.11.2 on linux x86_64") {
		t.Errorf("QueueAdd = %v, want refused naming demo==1.0 and its cause", err)
	}
	if projects, err := st.Projects(); err != nil || len(projects) != 0 {
		t.Errorf("projects = %d (%v), want none made", len(projects), err)
	}
}

func TestQueueAddToAPipProjectRefusesAReleaseWithNoWheelForTheProjectsTarget(t *testing.T) {
	// The wheel installs on the default target, Python 3.11.2, and not on
	// the project's.
	index := &fakeIndex{files: []pipFile{
		{name: "demo-1.0.tar.gz", upload: "2026-01-01T00:00:00Z"},
		{name: "demo-1.0-cp311-cp311-manylinux_2_17_x86_64.manylinux2014_x86_64.whl", upload: "2026-01-01T00:00:00Z"},
	}}
	svc, st := newLookupService(t, nil, index)
	svc.SetPip(&fakeUv{}, svc.index)
	svc.SetOSV(quietOSV(t))
	target := store.DefaultPipTarget
	target.Python = "3.12.4"
	p, err := st.CreatePipProject("Data tools", []store.RequirementsFile{reqFile("requirements.txt", "requests==2.32.3\n")}, target)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = svc.QueueAdd(context.Background(), AddRequest{Ecosystem: store.Pip, ProjectID: p.ID, Packages: []Pin{{"demo", "1.0"}}})
	if !errors.Is(err, ErrAddRefused) || !strings.Contains(err.Error(), "for Python 3.12.4 on linux x86_64") {
		t.Errorf("QueueAdd = %v, want refused for the project's Python 3.12.4", err)
	}
	if infos, err := st.Analyses(p.ID); err != nil || len(infos) != 0 {
		t.Errorf("analyses = %d (%v), want none queued", len(infos), err)
	}
}

func TestQueueAddWordsANoWheelRefusalByWhatTheIndexPublishes(t *testing.T) {
	index := &fakeIndex{files: []pipFile{{name: "demo-1.0-cp311-cp311-win_amd64.whl", upload: "2026-01-01T00:00:00Z"}}}
	svc, _ := newLookupService(t, nil, index)
	svc.SetPip(&fakeUv{}, svc.index)
	svc.SetOSV(quietOSV(t))
	_, _, err := svc.QueueAdd(context.Background(), AddRequest{Ecosystem: store.Pip, Packages: []Pin{{"demo", "1.0"}}})
	if !errors.Is(err, ErrAddRefused) || !strings.Contains(err.Error(), "demo==1.0: wheels for other platforms only, for Python 3.11.2 on linux x86_64") {
		t.Errorf("QueueAdd = %v, want refused for wheels of other platforms only", err)
	}
}

func TestQueueAddAnswersAMissingProjectBeforeAnyWheelCheck(t *testing.T) {
	index := &fakeIndex{files: []pipFile{{name: "demo-1.0.tar.gz", upload: "2026-01-01T00:00:00Z"}}}
	svc, _ := newLookupService(t, nil, index)
	svc.SetPip(&fakeUv{}, svc.index)
	svc.SetOSV(quietOSV(t))
	_, _, err := svc.QueueAdd(context.Background(), AddRequest{Ecosystem: store.Pip, ProjectID: "20260101T000000Z-abcdef", Packages: []Pin{{"demo", "1.0"}}})
	if !errors.Is(err, store.ErrNotFound) {
		t.Errorf("QueueAdd = %v, want not found", err)
	}
	if n := index.hits.Load(); n != 0 {
		t.Errorf("the index was asked %d times, want none for a project that does not exist", n)
	}
}

func TestQueueAddAnswersAPipAddToAnNpmProjectWithTheEcosystemMismatch(t *testing.T) {
	index := &fakeIndex{files: []pipFile{{name: "demo-1.0.tar.gz", upload: "2026-01-01T00:00:00Z"}}}
	svc, st := newLookupService(t, nil, index)
	svc.SetPip(&fakeUv{}, svc.index)
	svc.SetOSV(quietOSV(t))
	p, err := st.CreateProject("shop", []byte(`{"name":"shop","dependencies":{"lodash":"4.17.21"}}`))
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = svc.QueueAdd(context.Background(), AddRequest{Ecosystem: store.Pip, ProjectID: p.ID, Packages: []Pin{{"demo", "1.0"}}})
	if !errors.Is(err, ErrAddRequest) || !strings.Contains(err.Error(), "the project is a npm project, the add names pip") {
		t.Errorf("QueueAdd = %v, want the ecosystem mismatch", err)
	}
	if n := index.hits.Load(); n != 0 {
		t.Errorf("the index was asked %d times, want none for a project of another ecosystem", n)
	}
}

func TestLookupReadsTheSignalsOfThePipVersionALookupTakes(t *testing.T) {
	index := &fakeIndex{files: []pipFile{{name: "demo-1.0-py3-none-any.whl", upload: "2026-01-01T00:00:00Z"}}, roles: ownership("Owner alice")}
	svc, _ := newLookupService(t, nil, index)
	svc.Review = policy.DefaultReview()
	var asked []string
	svc.SetOSV(&osv.Client{URL: fakeMalware(t, nil, nil, &asked).URL})
	got := lookup(t, svc, LookupRequest{Ecosystem: store.Pip, Name: "demo"})
	if got.State != LookupFound || got.Version != "1.0" {
		t.Fatalf("lookup = %+v, want found 1.0", got)
	}
	if !slices.Equal(asked, []string{"demo@1.0"}) {
		t.Errorf("OSV asked about %q, want demo 1.0", asked)
	}
	if got.CheckedAt == "" || slices.IndexFunc(got.Signals, func(s PackageSignal) bool { return s.Kind == NewPackage }) < 0 {
		t.Errorf("signals = %+v, checked %q; want New package, a project of one release, and the read time", got.Signals, got.CheckedAt)
	}
}

func TestLookupLeavesThePipFactsNotAvailableWhenTheIndexServesNoRoles(t *testing.T) {
	index := &fakeIndex{files: []pipFile{{name: "demo-1.0-py3-none-any.whl", upload: "2026-01-01T00:00:00Z"}}}
	svc, _ := newLookupService(t, nil, index)
	svc.Review = policy.DefaultReview()
	svc.SetOSV(quietOSV(t))
	got := lookup(t, svc, LookupRequest{Ecosystem: store.Pip, Name: "demo"})
	if got.State != LookupFound || got.Signals != nil || got.CheckedAt != "" {
		t.Errorf("lookup = %s, signals %+v, checked at %q; want found with its facts not available", got.State, got.Signals, got.CheckedAt)
	}
}

func TestLookupRefusesAPipVersionOSVListsAsMalicious(t *testing.T) {
	index := &fakeIndex{files: []pipFile{{name: "demo-1.0-py3-none-any.whl", upload: "2026-01-01T00:00:00Z"}}}
	svc, _ := newLookupService(t, nil, index)
	svc.SetOSV(&osv.Client{URL: fakeMalware(t, map[string]string{"demo@1.0": "MAL-2026-4"}, nil, nil).URL})
	got := lookup(t, svc, LookupRequest{Ecosystem: store.Pip, Name: "demo"})
	if got.State != LookupRefused || got.Refused == nil || got.Refused.Kind != "malicious" || len(got.Refused.Entries) != 1 || got.Refused.Entries[0].ID != "MAL-2026-4" {
		t.Errorf("lookup = %+v, refused %+v; want refused as MAL-2026-4", got, got.Refused)
	}
}

func TestPipReadSignalsNamesALookAlikeOfAPackageTheSetNoLongerHolds(t *testing.T) {
	st, project := pipSignalStore(t)
	sealedCrossing(t, st, project.ID, signalsNow.Add(-48*time.Hour), store.Done, sealedPkg("acme-tools", "1.0"))
	index := newFakeSignalIndex(t, map[string][]pipRel{"acmetools": oldRels("0.9", "1.0", "1.1")})
	r := pipSignalRun(t, st, project, index, noOSV(t), enteringPkg("acmetools", "1.1"))
	r.result.Removed = []PipRemoved{{Name: "acme-tools", Version: "1.0", CVEs: []PipFinding{}}}
	if err := r.stepReadSignals(); err != nil {
		t.Fatal(err)
	}
	s := signalOf(pipSignalled(r, "acmetools"), LookAlike)
	if s == nil || s.Facts.Like != "acme-tools" || s.Source != (Source{Kind: "project", Project: "Data tools"}) {
		t.Errorf("acmetools = %+v, want like acme-tools, which the last sealed crossing held", s)
	}
}

func TestLookupInAPipProjectNamesThePackageItLooksLike(t *testing.T) {
	for _, tt := range []struct {
		name, requirements string
		sealed             []PipPackage
	}{
		{"in the project's requirements", "acme-tools==1.0\n", nil},
		{"in the project's last sealed crossing", "requests==2.32.3\n", []PipPackage{sealedPkg("requests", "2.32.3"), sealedPkg("acme-tools", "1.0")}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			index := newFakeSignalIndex(t, map[string][]pipRel{"acmetools": oldRels("0.9", "1.0", "1.1")})
			index.roles["acmetools"] = ownership("Owner bob")
			svc, st := newLookupService(t, nil, nil)
			svc.SetPip(nil, &pip.Client{Index: index.URL + "/simple"})
			svc.SetOSV(quietOSV(t))
			p, err := st.CreatePipProject("Data tools", []store.RequirementsFile{reqFile("requirements.txt", tt.requirements)}, store.DefaultPipTarget)
			if err != nil {
				t.Fatal(err)
			}
			if tt.sealed != nil {
				sealedCrossing(t, st, p.ID, lookupNow.Add(-48*time.Hour), store.Done, tt.sealed...)
			}
			got := lookup(t, svc, LookupRequest{Ecosystem: store.Pip, ProjectID: p.ID, Name: "acmetools"})
			i := slices.IndexFunc(got.Signals, func(s PackageSignal) bool { return s.Kind == LookAlike })
			if got.State != LookupFound || got.CheckedAt == "" || i < 0 {
				t.Fatalf("lookup = %s, signals %+v, checked at %q; want found with a look-alike", got.State, got.Signals, got.CheckedAt)
			}
			if s := got.Signals[i]; s.Facts.Like != "acme-tools" || s.Source != (Source{Kind: "project", Project: "Data tools"}) {
				t.Errorf("look-alike = %+v, want acme-tools, which the project Data tools holds", s)
			}
		})
	}
}

func TestPipReadSignalsComparesProvenanceWithTheVersionTheLastSealedCrossingHeld(t *testing.T) {
	for _, tt := range []struct {
		name        string
		held, later string // the provenance of 1.0, held, and of 1.5, the release just before 2.0
		gone        bool
	}{
		{"the held version attested", "pypa/demo", "", true},
		{"the release just before attested", "", "pypa/demo", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			st, project := pipSignalStore(t)
			sealedCrossing(t, st, project.ID, signalsNow.Add(-48*time.Hour), store.Done, sealedPkg("demo", "1.0"))
			rels := oldRels("0.9", "1.0", "1.5", "2.0")
			rels[1].provenance, rels[2].provenance, rels[3].provenance = tt.held, tt.later, "null"
			index := newFakeSignalIndex(t, map[string][]pipRel{"demo": rels})
			index.roles["demo"] = ownership("Owner alice")
			r := pipSignalRun(t, st, project, index, noOSV(t), enteringPkg("demo", "2.0"))
			if err := r.stepReadSignals(); err != nil {
				t.Fatal(err)
			}
			s := signalOf(pipSignalled(r, "demo"), ProvenanceGone)
			switch {
			case !tt.gone && s != nil:
				t.Errorf("signal = %+v, want none: 1.0, which the crossing held, had no provenance", s)
			case tt.gone && (s == nil || s.Facts.Before == nil || s.Facts.Before.Version != "1.0" || s.Facts.Before.Repository != "pypa/demo"):
				t.Errorf("signal = %+v, want Provenance gone against 1.0, which the crossing held", s)
			}
		})
	}
}

func TestPipReadSignalsTreatsAnEmptyRolesListAsNotReadAndKeepsTheLastSealedOnes(t *testing.T) {
	st, project := pipSignalStore(t)
	sealed := sealedPkg("demo", "1.0")
	sealed.Roles = []PipRole{{Role: "Owner", User: "alice"}}
	sealedCrossing(t, st, project.ID, signalsNow.Add(-48*time.Hour), store.Done, sealed)
	index := newFakeSignalIndex(t, map[string][]pipRel{"demo": oldRels("0.9", "1.0", "2.0", "3.0")})
	index.roles["demo"] = `{"roles":[]}`
	r := pipSignalRun(t, st, project, index, noOSV(t), enteringPkg("demo", "2.0"))
	if err := r.stepReadSignals(); err != nil {
		t.Fatal(err)
	}
	s := pipSignalled(r, "demo")
	if s == nil || len(s.Signals) != 0 || !slices.Equal(s.NotRead, []string{"roles"}) {
		t.Errorf("demo = %+v, want its roles not read and no signal", s)
	}
	if got := r.result.Packages[0].Roles; !slices.Equal(got, sealed.Roles) {
		t.Fatalf("roles kept = %+v, want alice carried from the last sealed crossing", got)
	}
	sealedCrossing(t, st, project.ID, signalsNow.Add(-24*time.Hour), store.Done, r.result.Packages...)
	index.roles["demo"] = ownership("Owner alice", "Maintainer mallory")
	r = pipSignalRun(t, st, project, index, noOSV(t), enteringPkg("demo", "3.0"))
	if err := r.stepReadSignals(); err != nil {
		t.Fatal(err)
	}
	if p := signalOf(pipSignalled(r, "demo"), NewPublisher); p == nil || !slices.Equal(p.Facts.Roles, []PipRole{{Role: "Maintainer", User: "mallory"}}) {
		t.Errorf("signal = %+v, want New publisher mallory against alice", p)
	}
}

func TestPipReadSignalsRecordsNoEarlierRolesForAVersionChangeTheLastSealedCrossingRecordedNoneFor(t *testing.T) {
	st, project := pipSignalStore(t)
	// A crossing sealed before roles were recorded.
	sealedCrossing(t, st, project.ID, signalsNow.Add(-48*time.Hour), store.Done, sealedPkg("demo", "1.0"))
	index := newFakeSignalIndex(t, map[string][]pipRel{"demo": oldRels("0.9", "1.0", "2.0")})
	index.roles["demo"] = ownership("Owner mallory")
	r := pipSignalRun(t, st, project, index, noOSV(t), enteringPkg("demo", "2.0"))
	if err := r.stepReadSignals(); err != nil {
		t.Fatal(err)
	}
	s := pipSignalled(r, "demo")
	if s == nil || len(s.Signals) != 0 || !slices.Equal(s.NotRead, []string{"roles: no earlier record"}) {
		t.Errorf("demo = %+v, want no earlier roles recorded as not read and no signal", s)
	}
	if got := r.result.Packages[0].Roles; !slices.Equal(got, []PipRole{{Role: "Owner", User: "mallory"}}) {
		t.Errorf("roles kept = %+v, want mallory, for the next crossing", got)
	}
}

func TestPipReadSignalsMarksDirectOnlyThePackagesARequirementsFileNames(t *testing.T) {
	st, project := pipSignalStore(t)
	index := newFakeSignalIndex(t, map[string][]pipRel{
		"demo": {{version: "0.9"}, {version: "1.0"}, {version: "2.0"}},
		"dep":  {{version: "0.9"}, {version: "1.0"}, {version: "2.0"}},
	})
	dep := enteringPkg("dep", "2.0")
	dep.Files = nil
	r := pipSignalRun(t, st, project, index, noOSV(t), enteringPkg("demo", "2.0"), dep)
	if err := r.stepReadSignals(); err != nil {
		t.Fatal(err)
	}
	if s := pipSignalled(r, "demo"); s == nil || !s.Direct {
		t.Errorf("demo = %+v, want it direct: requirements.txt names it", s)
	}
	if s := pipSignalled(r, "dep"); s == nil || s.Direct {
		t.Errorf("dep = %+v, want it not direct: no requirements file names it", s)
	}
}

func TestPipReadSignalsFailsItsStepWithTheCauseWhenTheResultCannotBeWritten(t *testing.T) {
	st, project := pipSignalStore(t)
	index := newFakeSignalIndex(t, map[string][]pipRel{"demo": oldRels("0.9", "1.0", "2.0")})
	r := pipSignalRun(t, st, project, index, noOSV(t), enteringPkg("demo", "2.0"))
	blocker := filepath.Join(t.TempDir(), "blocker")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	r.a.Dir = filepath.Join(blocker, "analysis")
	if err := r.stepReadSignals(); err == nil {
		t.Fatal("stepReadSignals = nil, want the failed write")
	}
	last := r.steps[len(r.steps)-1]
	if last.Name != "read-signals" || last.State != string(store.Failed) || !strings.Contains(last.Error, "write the analysis result") {
		t.Errorf("step = %+v, want read-signals failed naming the result's write", last)
	}
}

func TestPipChooseWheelsKeepsOnlyThePagesOfPackagesTheLastSealedCrossingDidNotHold(t *testing.T) {
	st, project := pipSignalStore(t)
	sealedCrossing(t, st, project.ID, signalsNow.Add(-48*time.Hour), store.Done, sealedPkg("requests", "2.32.3"), sealedPkg("idna", "3.9"))
	index := newFakeSignalIndex(t, map[string][]pipRel{
		"requests": oldRels("2.32.1", "2.32.2", "2.32.3"), "idna": oldRels("3.8", "3.9", "3.10"),
	})
	a := &PipAnalysis{Store: st, Index: &pip.Client{Index: index.URL + "/simple"}, Project: project, Settings: store.Settings{ResolveParallelism: 2}}
	r := &pipRun{stepLog: stepLog{ctx: context.Background(), emit: func(Event) {}}, a: a, createdAt: signalsNow, start: signalsNow}
	if err := r.stepChooseWheels([]runner.Resolved{{Name: "idna", Version: "3.10"}, {Name: "requests", Version: "2.32.3"}}); err != nil {
		t.Fatal(err)
	}
	if r.indexFiles["idna@3.10"].page == nil {
		t.Error("idna 3.10's page was dropped, want it kept for the signals read")
	}
	if r.indexFiles["requests@2.32.3"].page != nil {
		t.Error("requests 2.32.3's page was kept, want it dropped: the last sealed crossing held that version")
	}
	if _, ok := r.wheels["requests"]; !ok {
		t.Error("requests has no wheel, want its wheel chosen from the page's files")
	}
}

func TestPipRunReadsThePreviousCrossingOncePerRun(t *testing.T) {
	st, project := pipSignalStore(t)
	sealedCrossing(t, st, project.ID, signalsNow.Add(-48*time.Hour), store.Done, sealedPkg("idna", "3.9"))
	a := &PipAnalysis{Store: st, Project: project}
	r := &pipRun{stepLog: stepLog{ctx: context.Background(), emit: func(Event) {}}, a: a, createdAt: signalsNow, start: signalsNow}
	r.readSealed()
	sealedCrossing(t, st, project.ID, signalsNow.Add(-24*time.Hour), store.Done, sealedPkg("idna", "3.10"))
	_, earlier := r.previousCrossing()
	if len(earlier) != 1 || earlier[0].Version != "3.9" {
		t.Errorf("scan compares with %+v, want idna 3.9: the crossing choose-wheels read", earlier)
	}
}

func TestPipReadSignalsSealsANonASCIIRepositoryOf300Characters(t *testing.T) {
	st, project := pipSignalStore(t)
	rels := oldRels("0.9", "1.0", "2.0")
	long := strings.Repeat("é", 300)
	rels[1].provenance, rels[2].provenance = url.QueryEscape(long), url.QueryEscape("é"+long)
	index := newFakeSignalIndex(t, map[string][]pipRel{"demo": rels})
	index.roles["demo"] = ownership("Owner alice")
	r := pipSignalRun(t, st, project, index, noOSV(t), enteringPkg("demo", "2.0"))
	if err := r.stepReadSignals(); err != nil {
		t.Fatal(err)
	}
	s := signalOf(pipSignalled(r, "demo"), ProvenanceGone)
	if s == nil || s.Facts.Before == nil {
		t.Fatalf("signals = %+v, want Provenance gone against 1.0", r.result.Signals)
	}
	if got := s.Facts.Repository; len(got) != 254 || !strings.HasPrefix("é"+long, got) {
		t.Errorf("repository is %d bytes, want the first 254 bytes of the index's, cut between characters", len(got))
	}
	review := archive.Review{Signals: []archive.ReviewSignalled{{Name: "demo", Version: "2.0", Reason: "We read the new repository.", Signals: signedSignals([]PackageSignal{*s})}}}
	if err := archive.CheckReview(review, archive.Pip); err != nil {
		t.Errorf("the import keeps out the signed signal: %v", err)
	}
}

func TestNotReadFitsTheSignedTextBoundForAnyBoundedVersion(t *testing.T) {
	versions := []string{"1.0.0", "1.0.0-" + strings.Repeat("a", 250), strings.Repeat("9", 128)}
	for _, v := range versions {
		for _, what := range []string{"attestation", "provenance", "upload time"} {
			got := notReadOf(what, v)
			if len(got) > 256 || !strings.HasPrefix(what+" of "+v, got) {
				t.Errorf("notReadOf(%q, %d-byte version) = %d bytes, want a prefix of at most 256", what, len(v), len(got))
			}
		}
	}
}

func TestPipReadSignalsRecordsAHeldPackageOSVListsAsHeld(t *testing.T) {
	st, project := pipSignalStore(t)
	sealedCrossing(t, st, project.ID, signalsNow.Add(-48*time.Hour), store.Done, sealedPkg("requests", "2.32.3"))
	index := newFakeSignalIndex(t, map[string][]pipRel{"requests": oldRels("2.32.1", "2.32.2", "2.32.3"), "demo": oldRels("0.9", "1.0", "2.0")})
	listed := map[string]string{"requests@2.32.3": "MAL-2026-4", "demo@2.0": "MAL-2026-3"}
	r := pipSignalRun(t, st, project, index, fakeMalware(t, listed, nil, nil).URL, enteringPkg("demo", "2.0"), enteringPkg("requests", "2.32.3"))
	if err := r.stepReadSignals(); err != nil {
		t.Fatal(err)
	}
	want := []Malicious{
		{Name: "demo", Version: "2.0", ID: "MAL-2026-3"},
		{Name: "requests", Version: "2.32.3", ID: "MAL-2026-4", Held: true},
	}
	var got []Malicious
	for _, m := range r.result.Malicious {
		got = append(got, Malicious{Name: m.Name, Version: m.Version, ID: m.ID, Held: m.Held})
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("malicious = %+v, want %+v", got, want)
	}
	if words := pipCheckOf(*r.result, nil).Refusals; len(words) != 2 || words[1] != "OSV malicious packages lists requests 2.32.3 as MAL-2026-4: change its pin and analyse again" {
		t.Errorf("refusals = %q, want the held package refused with its next step", words)
	}
}

func TestPipReadSignalsReadsTheSignalsOfAPackageOnlyTheProposedSetHolds(t *testing.T) {
	st, project := pipSignalStore(t)
	index := newFakeSignalIndex(t, map[string][]pipRel{"demo": oldRels("0.9", "1.0", "2.0")})
	r := pipSignalRun(t, st, project, index, fakeMalware(t, map[string]string{"demo@2.0": "MAL-2026-3"}, nil, nil).URL, enteringPkg("demo", "1.0"))
	r.result.Proposed = &PipProposal{Packages: []PipPackage{enteringPkg("demo", "2.0")}}
	// keepProposal's choose-wheels reads the proposed packages' pages.
	pages, err := fetchIndexFiles(context.Background(), r.a.Index, resolved("demo", "2.0"), 1, nil, func(int) {})
	if err != nil {
		t.Fatal(err)
	}
	r.indexFiles["demo@2.0"] = pages[0]
	if err := r.stepReadSignals(); err != nil {
		t.Fatal(err)
	}
	if len(r.result.Malicious) != 1 || r.result.Malicious[0].Version != "2.0" {
		t.Errorf("malicious = %+v, want demo 2.0, which only the proposed set holds, listed", r.result.Malicious)
	}
}
