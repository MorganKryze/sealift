package jobs

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MorganKryze/sealift/internal/osv"
	"github.com/MorganKryze/sealift/internal/piptest"
	"github.com/MorganKryze/sealift/internal/runner"
	"github.com/MorganKryze/sealift/internal/store"
	"github.com/MorganKryze/sealift/npm"
)

// selectionFixture is a done pip analysis of attrs==23.1.0 and
// zipp==3.19.0 proposing attrs 23.1.1 and zipp 3.19.1, with zipp 3.19.2
// open and zipp 3.20.0 too recent, and a service that resolves its chosen
// sets with the analysis's uv, which errOf may fail.
type selectionFixture struct {
	svc      *Service
	st       *store.Store
	a        *PipAnalysis
	uv       *fakeUv
	result   PipResult
	done     chan store.SelectionInfo
	mu       sync.Mutex
	errOf    func(runner.CompileInput) error
	asked    []string
	analysis string
}

func newSelectionFixture(t *testing.T) *selectionFixture {
	t.Helper()
	return newSelectionFixtureOf(t, "attrs==23.1.0\nzipp==3.19.0\n")
}

// newSelectionFixtureOf is newSelectionFixture with the requirements file
// as text, which pins attrs at 23.1.0 and zipp at 3.19.0.
func newSelectionFixtureOf(t *testing.T, text string) *selectionFixture {
	t.Helper()
	f := &selectionFixture{done: make(chan store.SelectionInfo, 4)}
	newer := []piptest.Dist{
		{Name: "attrs", Version: "23.1.1", Tag: "py3-none-any", Uploaded: released},
		{Name: "zipp", Version: "3.19.1", Tag: "py3-none-any", Uploaded: released},
		{Name: "zipp", Version: "3.19.2", Tag: "py3-none-any", Uploaded: released},
		{Name: "zipp", Version: "3.20.0", Tag: "py3-none-any", Uploaded: time.Now()},
	}
	rows := [][5]string{{"attrs", "23.1.0", "CVE-2099-0001", "LOW", "23.1.1"}, {"zipp", "3.19.0", "CVE-2024-5569", "LOW", "3.19.1"}}
	a, st, uv := twoPinRunOf(t, text, newer, rows, func(in runner.CompileInput) error {
		f.mu.Lock()
		errOf := f.errOf
		f.mu.Unlock()
		if errOf != nil {
			return errOf(in)
		}
		return nil
	})
	rankedRun(t, a, st)
	f.a, f.st, f.uv, f.analysis = a, st, uv, a.ID
	f.result, _ = readPipResult(t, st, a)
	if got := proposalOf(f.result); got["attrs"] != "23.1.1" || got["zipp"] != "3.19.1" {
		t.Fatalf("proposal = %v, want attrs 23.1.1 and zipp 3.19.1", got)
	}
	q := NewQueue(testLogger())
	t.Cleanup(q.Close)
	f.svc = NewService(st, q, a.Tools, noopPnpm{}, a.Trivy, &npm.Client{})
	f.svc.SetPip(uv, a.Index)
	f.svc.SetOSV(&osv.Client{URL: fakeMalware(t, nil, nil, &f.asked).URL})
	f.svc.selectionDone = func(info store.SelectionInfo) { f.done <- info }
	return f
}

func (f *selectionFixture) setErrOf(fn func(runner.CompileInput) error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.errOf = fn
}

// wait returns the record a background resolve wrote last.
func (f *selectionFixture) wait(t *testing.T) store.SelectionInfo {
	t.Helper()
	select {
	case info := <-f.done:
		return info
	case <-time.After(30 * time.Second):
		t.Fatal("the chosen set's resolve never ended")
		return store.SelectionInfo{}
	}
}

func (f *selectionFixture) resolve(t *testing.T, sel map[string]string) store.SelectionInfo {
	t.Helper()
	info, _, kept, err := f.svc.ResolveSelection(f.a.Project.ID, f.analysis, sel)
	if err != nil {
		t.Fatalf("ResolveSelection(%v): %v", sel, err)
	}
	if kept || info.State != store.SelectionRunning {
		t.Fatalf("ResolveSelection(%v) = %+v, kept %t; want a running set", sel, info, kept)
	}
	return f.wait(t)
}

// chosenCalls lists the uv calls that resolved a whole set holding line.
func chosenCalls(uv *fakeUv, line string) []runner.CompileInput {
	var out []runner.CompileInput
	for _, in := range uv.Calls() {
		if _, _, alone := aloneOf(in); !alone && strings.Contains(string(in.Requirements), line) {
			out = append(out, in)
		}
	}
	return out
}

func TestResolveSelectionRefusesWhatTheAnalysisCannotResolve(t *testing.T) {
	f := newSelectionFixture(t)
	for _, tc := range []struct {
		name string
		sel  map[string]string
		want string
	}{
		{"refuses a package that is not a ranked pin", map[string]string{"requests": "2.32.3"}, "requests is not a ranked pin of this analysis"},
		{"refuses a version that is neither pinned nor a candidate", map[string]string{"zipp": "9.9.9"}, "zipp 9.9.9 is neither its pinned version 3.19.0 nor one of its candidates"},
		{"refuses a blocked candidate, naming its block", map[string]string{"zipp": "3.20.0"}, "zipp 3.20.0 cannot be chosen: too-recent"},
		{"refuses a name that is not a package name", map[string]string{"../zipp": "3.19.2"}, `"../zipp" is not a package name`},
		{"refuses a selection of 1,000 names before reading any", thousandNames(), "the selection names 1000 packages; this analysis ranks 2 pins"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, _, err := f.svc.ResolveSelection(f.a.Project.ID, f.analysis, tc.sel)
			var refused *ErrSelectionRefused
			if !errors.As(err, &refused) || refused.Cause != tc.want {
				t.Errorf("err = %v, want the refusal %q", err, tc.want)
			}
		})
	}
	if _, err := os.Stat(filepath.Join(f.st.Root(), "projects", f.a.Project.ID, "selections")); !os.IsNotExist(err) {
		t.Errorf("a refused selection left a record: stat err = %v", err)
	}
}

func TestResolveSelectionRefusesAnAnalysisThatRecordedNoReleaseCut(t *testing.T) {
	for _, tc := range []struct {
		name string
		drop func(*PipResult)
	}{
		{"with no release cut", func(r *PipResult) { r.ReleaseCut = nil }},
		{"with no pin cut", func(r *PipResult) { r.PinCut = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSelectionFixture(t)
			res := f.result
			tc.drop(&res)
			path := filepath.Join(f.st.Root(), "projects", f.a.Project.ID, "analyses", f.analysis, "pip-result.json")
			if err := f.st.WriteJSON(path, res); err != nil {
				t.Fatal(err)
			}
			_, _, _, err := f.svc.ResolveSelection(f.a.Project.ID, f.analysis, map[string]string{"attrs": "23.1.0", "zipp": "3.19.2"})
			var refused *ErrSelectionRefused
			if want := "this analysis did not record its release cut; analyse again to choose versions"; !errors.As(err, &refused) || refused.Cause != want {
				t.Errorf("err = %v, want the refusal %q", err, want)
			}
			if n := len(chosenCalls(f.uv, "zipp==3.19.2")); n != 0 {
				t.Errorf("uv resolved the chosen set %d times, want none", n)
			}
			if _, err := os.Stat(filepath.Join(f.st.Root(), "projects", f.a.Project.ID, "selections")); !os.IsNotExist(err) {
				t.Errorf("a refused selection left a record: stat err = %v", err)
			}
		})
	}
}

func thousandNames() map[string]string {
	out := map[string]string{}
	for i := range 1000 {
		out[fmt.Sprintf("pkg%d", i)] = "1.0"
	}
	return out
}

func TestResolveSelectionWritesTheRecordWholeBeforeItsResolveStarts(t *testing.T) {
	f := newSelectionFixture(t)
	key := SelectionKey(map[string]string{"zipp": "3.19.2"})
	var seen []store.SelectionInfo
	f.setErrOf(func(in runner.CompileInput) error {
		if _, _, alone := aloneOf(in); !alone {
			rec, err := f.st.Selection(f.a.Project.ID, f.analysis, key)
			if err != nil {
				t.Errorf("the record when uv starts: %v", err)
			}
			seen = append(seen, rec)
		}
		return nil
	})
	got := f.resolve(t, map[string]string{"attrs": "23.1.0", "zipp": "3.19.2"})
	if len(seen) == 0 || seen[0].State != store.SelectionRunning {
		t.Errorf("records seen as uv started = %+v, want one running", seen)
	}
	if got.State != store.SelectionResolved || got.Ended == nil {
		t.Errorf("record at the end = %+v, want resolved with its end", got)
	}
}

func TestResolveSelectionResolvesTheSameSelectionOnce(t *testing.T) {
	f := newSelectionFixture(t)
	first := f.resolve(t, map[string]string{"attrs": "23.1.0", "zipp": "3.19.2"})
	again, _, kept, err := f.svc.ResolveSelection(f.a.Project.ID, f.analysis, map[string]string{"attrs": "23.1.0", "zipp": "3.19.2"})
	if err != nil || !kept || again.Key != first.Key || again.State != store.SelectionResolved {
		t.Errorf("asked again: %+v, kept %t, %v; want the kept resolved set", again, kept, err)
	}
	if n := len(chosenCalls(f.uv, "zipp==3.19.2")); n != 1 {
		t.Errorf("uv resolved the chosen set %d times, want once", n)
	}
	pkgs, err := f.svc.SelectionSet(f.a.Project.ID, f.analysis, first.Key)
	if err != nil {
		t.Fatalf("SelectionSet: %v", err)
	}
	if i := slices.IndexFunc(pkgs, func(p PipPackage) bool { return p.Name == "zipp" }); i < 0 || pkgs[i].Version != "3.19.2" || pkgs[i].Wheel == nil {
		t.Errorf("kept set = %+v, want zipp 3.19.2 with its wheel", pkgs)
	}
}

func TestResolveSelectionAnswersAKeptSetWithItsPackages(t *testing.T) {
	f := newSelectionFixture(t)
	first := f.resolve(t, map[string]string{"attrs": "23.1.0", "zipp": "3.19.2"})
	again, set, kept, err := f.svc.ResolveSelection(f.a.Project.ID, f.analysis, map[string]string{"attrs": "23.1.0", "zipp": "3.19.2"})
	if err != nil || !kept || again.Key != first.Key || set == nil {
		t.Fatalf("asked again: %+v, set %v, kept %t, %v; want the kept set with its packages", again, set, kept, err)
	}
	if i := slices.IndexFunc(set.Packages, func(p PipPackage) bool { return p.Name == "zipp" }); i < 0 || set.Packages[i].Version != "3.19.2" || set.Packages[i].Wheel == nil {
		t.Errorf("kept set = %+v, want zipp 3.19.2 with its wheel", set.Packages)
	}
}

func TestResolveSelectionAnswersAnErrorForAKeptSetThatDoesNotRead(t *testing.T) {
	f := newSelectionFixture(t)
	chosen := map[string]string{"zipp": "3.19.2"}
	ended := time.Date(2026, time.December, 5, 9, 1, 0, 0, time.UTC)
	if err := f.st.WriteSelection(f.a.Project.ID, f.analysis, store.SelectionInfo{Key: SelectionKey(chosen), Selection: chosen, State: store.SelectionResolved, Started: ended.Add(-time.Minute), Ended: &ended}); err != nil {
		t.Fatal(err)
	}
	info, set, kept, err := f.svc.ResolveSelection(f.a.Project.ID, f.analysis, map[string]string{"attrs": "23.1.0", "zipp": "3.19.2"})
	if err == nil {
		t.Errorf("asked again: %+v, set %v, kept %t; want the error of the set that does not read", info, set, kept)
	}
}

func TestResolveSelectionKeysASelectionByItsCheckedContentNotItsOrder(t *testing.T) {
	f := newSelectionFixture(t)
	got := f.resolve(t, map[string]string{"Zipp": "3.19.2", "attrs": "23.1.0"})
	want := SelectionKey(map[string]string{"zipp": "3.19.2"})
	if got.Key != want || len(got.Selection) != 1 || got.Selection["zipp"] != "3.19.2" {
		t.Errorf("record = %+v, want key %s for zipp 3.19.2 alone", got, want)
	}
	again, _, kept, err := f.svc.ResolveSelection(f.a.Project.ID, f.analysis, map[string]string{"attrs": "23.1.0", "zipp": "3.19.2"})
	if err != nil || !kept || again.Key != want {
		t.Errorf("the same content written otherwise: %+v, kept %t, %v; want the kept set", again, kept, err)
	}
}

// queuedEarlier moves the fixture's analysis to the id of a job queued an
// hour before its run started, as a job waiting behind another is.
func (f *selectionFixture) queuedEarlier(t *testing.T) {
	t.Helper()
	at, err := store.JobCreatedAt(f.analysis)
	if err != nil {
		t.Fatal(err)
	}
	earlier := at.Add(-time.Hour).Format("20060102T150405Z")
	dir := filepath.Join(f.st.Root(), "projects", f.a.Project.ID, "analyses")
	if err := os.Rename(filepath.Join(dir, f.analysis), filepath.Join(dir, earlier)); err != nil {
		t.Fatal(err)
	}
	f.analysis = earlier
}

func TestResolveSelectionResolvesWithTheAnalysissIndexTargetAndCut(t *testing.T) {
	f := newSelectionFixture(t)
	f.queuedEarlier(t)
	set := f.st.Settings()
	set.MinReleaseAgeDays = 30
	if err := f.st.UseSettings(set); err != nil {
		t.Fatal(err)
	}
	f.resolve(t, map[string]string{"attrs": "23.1.0", "zipp": "3.19.2"})
	calls := chosenCalls(f.uv, "zipp==3.19.2")
	if len(calls) != 1 {
		t.Fatalf("%d resolves of the chosen set, want 1", len(calls))
	}
	in := calls[0]
	// The analysis held its pins to its run's start and the rest 7 days
	// earlier, whenever it was queued.
	started := f.result.ReleaseCut.Add(7 * 24 * time.Hour)
	if f.result.PinCut == nil || !f.result.PinCut.Equal(started) {
		t.Errorf("pip-result.json records the pin cut %v, want %s", f.result.PinCut, started)
	}
	if in.Index != f.a.Index.Index || in.Target != f.result.Target || !in.ExcludeNewer.Equal(*f.result.ReleaseCut) || !in.ExemptUntil.Equal(started) {
		t.Errorf("resolved with index %q, target %+v, cut %s, exempt until %s; want %q, %+v, %s, %s",
			in.Index, in.Target, in.ExcludeNewer, in.ExemptUntil, f.a.Index.Index, f.result.Target, f.result.ReleaseCut, started)
	}
	if !strings.Contains(string(in.Requirements), "attrs==23.1.0") {
		t.Errorf("requirements = %q, want attrs at its pinned version", in.Requirements)
	}
}

func TestResolveSelectionKeepsTheAnalysisDirectoryUnchanged(t *testing.T) {
	f := newSelectionFixture(t)
	dir := filepath.Join(f.st.Root(), "projects", f.a.Project.ID, "analyses", f.analysis)
	snapshot := func() map[string][32]byte {
		out := map[string][32]byte{}
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			data, err := os.ReadFile(path)
			out[path] = sha256.Sum256(data)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	before := snapshot()
	f.resolve(t, map[string]string{"attrs": "23.1.0", "zipp": "3.19.2"})
	after := snapshot()
	if len(before) != len(after) {
		t.Errorf("the analysis held %d files, now %d", len(before), len(after))
	}
	for path, sum := range before {
		if after[path] != sum {
			t.Errorf("%s changed", path)
		}
	}
}

func TestResolveSelectionKeepsTheCauseOfASetThatDoesNotResolveAndThePinsItNames(t *testing.T) {
	f := newSelectionFixture(t)
	f.setErrOf(func(in runner.CompileInput) error {
		if _, _, alone := aloneOf(in); !alone && strings.Contains(string(in.Requirements), "zipp==3.19.2") {
			return errors.New("No solution found when resolving dependencies:\n  Because zipp==3.19.2 depends on attrs>=24 and you require attrs==23.1.0, we can conclude that your requirements are unsatisfiable")
		}
		return nil
	})
	got := f.resolve(t, map[string]string{"attrs": "23.1.0", "zipp": "3.19.2"})
	if got.State != store.SelectionFailed || !strings.Contains(got.Cause, "you require attrs==23.1.0") || !slices.Equal(got.Pins, []string{"attrs", "zipp"}) {
		t.Errorf("record = %+v, want failed with uv's cause naming attrs and zipp", got)
	}
	if _, err := f.svc.SelectionSet(f.a.Project.ID, f.analysis, got.Key); !errors.Is(err, ErrSelectionNotResolved) {
		t.Errorf("SelectionSet of a failed set: err = %v, want ErrSelectionNotResolved", err)
	}
}

func TestResolveSelectionRefusesThe51stSetWithItsCause(t *testing.T) {
	f := newSelectionFixture(t)
	for i := range 49 {
		info := store.SelectionInfo{Key: fmt.Sprintf("%064x", i), Selection: map[string]string{}, State: store.SelectionResolved}
		if err := f.st.WriteSelection(f.a.Project.ID, f.analysis, info); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, _, err := f.svc.ResolveSelection(f.a.Project.ID, f.analysis, map[string]string{"attrs": "23.1.0", "zipp": "3.19.1"}); err != nil {
		t.Fatalf("the 50th set: err = %v, want it kept", err)
	}
	f.wait(t)
	_, _, _, err := f.svc.ResolveSelection(f.a.Project.ID, f.analysis, map[string]string{"attrs": "23.1.0", "zipp": "3.19.2"})
	if !errors.Is(err, ErrSelectionLimit) || !strings.Contains(err.Error(), "this analysis keeps 50 chosen sets; analyse again to choose more") {
		t.Errorf("err = %v, want the limit with its cause", err)
	}
}

func TestResolveSelectionMakesNoRecordForTheProposalOrThePinsAsWritten(t *testing.T) {
	f := newSelectionFixture(t)
	for _, sel := range []map[string]string{{"attrs": "23.1.1", "zipp": "3.19.1"}, {}, {"attrs": "23.1.0", "zipp": "3.19.0"}, {"zipp": "3.19.1"}} {
		info, set, kept, err := f.svc.ResolveSelection(f.a.Project.ID, f.analysis, sel)
		if err != nil || !kept || info.State != store.SelectionResolved || set != nil {
			t.Errorf("ResolveSelection(%v) = %+v, set %v, kept %t, %v; want it resolved with nothing to resolve and no set", sel, info, set, kept, err)
		}
	}
	if _, err := os.Stat(filepath.Join(f.st.Root(), "projects", f.a.Project.ID, "selections")); !os.IsNotExist(err) {
		t.Errorf("a record was made: stat err = %v", err)
	}
}

func TestResolveSelectionReadsTheSignalsOfAPackageOnlyTheChosenSetHolds(t *testing.T) {
	f := newSelectionFixture(t)
	f.asked = nil
	f.svc.now = func() time.Time { return signalsNow }
	got := f.resolve(t, map[string]string{"attrs": "23.1.0", "zipp": "3.19.2"})
	_, set, err := f.svc.Selection(f.a.Project.ID, f.analysis, got.Key)
	if err != nil || set == nil {
		t.Fatalf("Selection: %v, %v", set, err)
	}
	if !slices.ContainsFunc(f.asked, func(s string) bool { return strings.Contains(s, "zipp") && strings.Contains(s, "3.19.2") }) {
		t.Errorf("OSV was asked %v, want zipp 3.19.2", f.asked)
	}
	if slices.ContainsFunc(f.asked, func(s string) bool { return strings.Contains(s, "attrs") }) {
		t.Errorf("OSV was asked %v, want nothing of attrs, which the analysis read", f.asked)
	}
	if c := set.ChosenChecked; c == nil || c.Day != signalsNow.Format(time.DateOnly) || c.Registry != hostOf(f.a.Index.Index) {
		t.Errorf("chosen read = %+v, want the resolve's read of zipp 3.19.2 against the analysis's index", c)
	}
}

func TestResolveSelectionKeepsASignalledPinAtItsPinnedVersion(t *testing.T) {
	f := newSelectionFixture(t)
	got := f.resolve(t, map[string]string{"attrs": "23.1.0", "zipp": "3.19.1"})
	pkgs, err := f.svc.SelectionSet(f.a.Project.ID, f.analysis, got.Key)
	if err != nil {
		t.Fatalf("SelectionSet: %v", err)
	}
	i := slices.IndexFunc(pkgs, func(p PipPackage) bool { return p.Name == "attrs" })
	if i < 0 || pkgs[i].Version != "23.1.0" {
		t.Errorf("kept set = %+v, want attrs kept at 23.1.0 where the proposal moves it", pkgs)
	}
}

func TestResolveSelectionStopsAResolveAfterItsTimeLimitAndSaysSo(t *testing.T) {
	f := newSelectionFixture(t)
	f.svc.selectionLimit = 50 * time.Millisecond
	f.uv.mu.Lock()
	f.uv.block, f.uv.started = true, make(chan struct{})
	f.uv.mu.Unlock()
	got := f.resolve(t, map[string]string{"attrs": "23.1.0", "zipp": "3.19.2"})
	if got.State != store.SelectionFailed || !strings.Contains(got.Cause, "stopped after its time limit of 50ms") {
		t.Errorf("record = %+v, want failed after the time limit, saying so", got)
	}
}

// withAnalysisReads rewrites the fixture's pip-result.json as if its
// signals step had read attrs 23.1.0 and zipp 3.19.0: roles, a signal and
// an OSV entry each, and an overflow beyond the signals kept.
func (f *selectionFixture) withAnalysisReads(t *testing.T) PipResult {
	t.Helper()
	res := f.result
	res.Packages = slices.Clone(res.Packages)
	for i, p := range res.Packages {
		res.Packages[i].Roles = []PipRole{{Role: "Owner", User: p.Name + "-owner"}}
	}
	res.Signals, res.Malicious = nil, nil
	for _, p := range res.Packages {
		res.Signals = append(res.Signals, Signalled{Name: p.Name, Version: p.Version, Signals: []PackageSignal{{Kind: NewPackage, Seen: "2026-11-01"}}})
		res.Malicious = append(res.Malicious, Malicious{Name: p.Name, Version: p.Version, ID: "MAL-2026-" + p.Name, Modified: "2026-11-01T00:00:00Z"})
	}
	res.SignalsChecked = &SignalsChecked{Day: "2026-11-01", Registry: "pypi.example", OSV: "osv.example", Lists: []string{"pypi-2026-11"}, Count: 3}
	path := filepath.Join(f.st.Root(), "projects", f.a.Project.ID, "analyses", f.analysis, "pip-result.json")
	if err := f.st.WriteJSON(path, res); err != nil {
		t.Fatal(err)
	}
	return res
}

func TestResolveSelectionCarriesTheAnalysissReadsForThePackagesItHeld(t *testing.T) {
	f := newSelectionFixture(t)
	res := f.withAnalysisReads(t)
	got := f.resolve(t, map[string]string{"attrs": "23.1.0", "zipp": "3.19.2"})
	_, set, err := f.svc.Selection(f.a.Project.ID, f.analysis, got.Key)
	if err != nil || set == nil {
		t.Fatalf("Selection: %v, %v", set, err)
	}
	i := slices.IndexFunc(set.Packages, func(p PipPackage) bool { return p.Name == "attrs" })
	if i < 0 || set.Packages[i].Version != "23.1.0" || !slices.Equal(set.Packages[i].Roles, []PipRole{{Role: "Owner", User: "attrs-owner"}}) {
		t.Errorf("kept set = %+v, want attrs 23.1.0 with the roles the analysis read", set.Packages)
	}
	isAttrs := func(name, version string) bool { return name == "attrs" && version == "23.1.0" }
	if !slices.ContainsFunc(set.Signals, func(s Signalled) bool { return isAttrs(s.Name, s.Version) }) {
		t.Errorf("signals = %+v, want the analysis's signal of attrs 23.1.0", set.Signals)
	}
	if !slices.ContainsFunc(set.Malicious, func(m Malicious) bool { return isAttrs(m.Name, m.Version) && m.ID == "MAL-2026-attrs" }) {
		t.Errorf("OSV entries = %+v, want the analysis's MAL-2026-attrs", set.Malicious)
	}
	if slices.ContainsFunc(set.Signals, func(s Signalled) bool { return s.Name == "zipp" && s.Version == "3.19.0" }) ||
		slices.ContainsFunc(set.Malicious, func(m Malicious) bool { return m.Version == "3.19.0" }) {
		t.Errorf("signals %+v, OSV entries %+v; want nothing of zipp 3.19.0, which the set does not hold", set.Signals, set.Malicious)
	}
	if c := set.SignalsChecked; c == nil || c.Day != res.SignalsChecked.Day || c.Registry != res.SignalsChecked.Registry || c.Count != res.SignalsChecked.Count {
		t.Errorf("signals checked = %+v, want the analysis's read %+v for the signals it carries", c, res.SignalsChecked)
	}
	if set.ChosenChecked == nil {
		t.Errorf("the kept set records no read of zipp 3.19.2, which only it holds")
	}
	kept := f.resolve(t, map[string]string{"attrs": "23.1.1", "zipp": "3.19.0"})
	if _, set, err := f.svc.Selection(f.a.Project.ID, f.analysis, kept.Key); err != nil || set == nil ||
		set.SignalsChecked == nil || set.SignalsChecked.Day != res.SignalsChecked.Day || set.ChosenChecked != nil {
		t.Errorf("a set of packages the analysis read: %+v, %v; want the analysis's read and no other", set, err)
	}
}

func TestChosenSignalsNamesALookAlikeOfAPackageTheAnalysisRead(t *testing.T) {
	st, project := pipSignalStore(t)
	index := newFakeSignalIndex(t, map[string][]pipRel{"de-mo": oldRels("1.0", "2.0")})
	r := pipSignalRun(t, st, project, index, noOSV(t), enteringPkg("de-mo", "2.0"))
	held := enteringPkg("demo", "1.0")
	out, err := r.chosenSignals(PipResult{Packages: []PipPackage{held}}, []PipPackage{held, enteringPkg("de-mo", "2.0")})
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(out.Signals, func(s Signalled) bool { return s.Name == "de-mo" })
	if i < 0 || !slices.ContainsFunc(out.Signals[i].Signals, func(s PackageSignal) bool {
		return s.Kind == LookAlike && s.Facts.Like == "demo" && s.Source.Kind == "project"
	}) {
		t.Errorf("signals = %+v, want de-mo named a look-alike of demo, which the set holds", out.Signals)
	}
}

func TestResolveSelectionKeepsTheAdvisoryOfACVEOnlyTheChosenSetHolds(t *testing.T) {
	f := newSelectionFixture(t)
	f.a.Trivy.(*sbomTrivy).rows = append(f.a.Trivy.(*sbomTrivy).rows, [5]string{"zipp", "3.19.2", "CVE-2099-0002", "HIGH", "3.19.3"})
	if _, ok := f.result.Advisories["CVE-2099-0002"]; ok {
		t.Fatal("the analysis holds the advisory of CVE-2099-0002, want it only in the chosen set")
	}
	got := f.resolve(t, map[string]string{"attrs": "23.1.0", "zipp": "3.19.2"})
	_, set, err := f.svc.Selection(f.a.Project.ID, f.analysis, got.Key)
	if err != nil || set == nil {
		t.Fatalf("Selection: %v, %v", set, err)
	}
	if a, ok := set.Advisories["CVE-2099-0002"]; !ok || a.Title != "test finding" {
		t.Errorf("advisories = %+v, want CVE-2099-0002's, which only zipp 3.19.2 has", set.Advisories)
	}
	if _, ok := set.Advisories["CVE-2099-0001"]; !ok {
		t.Errorf("advisories = %+v, want attrs 23.1.0's CVE-2099-0001 too", set.Advisories)
	}
	if _, ok := set.Advisories["CVE-2024-5569"]; ok {
		t.Errorf("advisories = %+v, want none for zipp 3.19.0, which the set does not hold", set.Advisories)
	}
}

func TestResolveSelectionHoldsOffAProjectDeleteAndACachePurgeUntilItEnds(t *testing.T) {
	f := newSelectionFixture(t)
	started, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	f.setErrOf(func(in runner.CompileInput) error {
		if _, _, alone := aloneOf(in); !alone {
			once.Do(func() { close(started) })
			<-release
		}
		return nil
	})
	id := f.a.Project.ID
	if _, _, _, err := f.svc.ResolveSelection(id, f.analysis, map[string]string{"attrs": "23.1.0", "zipp": "3.19.2"}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(30 * time.Second):
		t.Fatal("the chosen set's resolve never started")
	}
	if !f.svc.HasJob(id) {
		t.Error("HasJob = false while a chosen set resolves, want true")
	}
	if err := f.svc.DeleteProject(id); !errors.Is(err, store.ErrBusy) {
		t.Errorf("DeleteProject while a chosen set resolves: %v, want ErrBusy", err)
	}
	if purged, err := f.svc.PurgeIfIdle(); purged || err != nil {
		t.Errorf("PurgeIfIdle while a chosen set resolves = %t, %v; want nothing purged", purged, err)
	}
	close(release)
	if got := f.wait(t); got.State != store.SelectionResolved {
		t.Errorf("record = %+v, want resolved", got)
	}
	if f.svc.HasJob(id) {
		t.Error("HasJob = true once the chosen set's record is written, want false")
	}
	if err := f.svc.DeleteProject(id); err != nil {
		t.Fatalf("DeleteProject once the resolve ended: %v", err)
	}
	if _, err := os.Stat(filepath.Join(f.st.Root(), "projects", id)); !os.IsNotExist(err) {
		t.Errorf("the project's directory after its delete: stat err = %v, want none", err)
	}
}

func TestResolveSelectionResolvesAgainASetTheSweepMarkedInterrupted(t *testing.T) {
	f := newSelectionFixture(t)
	first := f.resolve(t, map[string]string{"attrs": "23.1.0", "zipp": "3.19.2"})
	first.State, first.Ended = store.SelectionInterrupted, nil
	if err := f.st.WriteSelection(f.a.Project.ID, f.analysis, first); err != nil {
		t.Fatal(err)
	}
	if got := f.resolve(t, map[string]string{"attrs": "23.1.0", "zipp": "3.19.2"}); got.Key != first.Key || got.State != store.SelectionResolved {
		t.Errorf("resolved again: %+v, want the set resolved under its key", got)
	}
	if n := len(chosenCalls(f.uv, "zipp=="+first.Selection["zipp"])); n != 2 {
		t.Errorf("uv resolved the chosen set %d times, want twice", n)
	}
}

func TestResolveSelectionResolvesAgainASetThatFailedOnAnotherCauseThanAConflict(t *testing.T) {
	f := newSelectionFixture(t)
	f.setErrOf(func(in runner.CompileInput) error {
		if _, _, alone := aloneOf(in); !alone {
			return errors.New("Failed to fetch: `https://pypi.org/simple/zipp/`: connection reset by peer")
		}
		return nil
	})
	first := f.resolve(t, map[string]string{"attrs": "23.1.0", "zipp": "3.19.2"})
	if first.State != store.SelectionFailed || first.Conflict || !strings.Contains(first.Cause, "connection reset") {
		t.Fatalf("record = %+v, want failed on the index's cause, no conflict", first)
	}
	f.setErrOf(nil)
	if got := f.resolve(t, map[string]string{"attrs": "23.1.0", "zipp": "3.19.2"}); got.Key != first.Key || got.State != store.SelectionResolved {
		t.Errorf("asked again: %+v, want the set resolved under its key", got)
	}
}

func TestResolveSelectionKeepsAConflictFailedWithItsCause(t *testing.T) {
	f := newSelectionFixture(t)
	f.setErrOf(func(in runner.CompileInput) error {
		if _, _, alone := aloneOf(in); !alone {
			return errors.New("No solution found when resolving dependencies:\n  Because zipp==3.19.2 depends on attrs>=24 and you require attrs==23.1.0, we can conclude that your requirements are unsatisfiable")
		}
		return nil
	})
	first := f.resolve(t, map[string]string{"attrs": "23.1.0", "zipp": "3.19.2"})
	if first.State != store.SelectionFailed || !first.Conflict {
		t.Fatalf("record = %+v, want failed on a conflict", first)
	}
	got, _, kept, err := f.svc.ResolveSelection(f.a.Project.ID, f.analysis, map[string]string{"attrs": "23.1.0", "zipp": "3.19.2"})
	if err != nil || !kept || got.State != store.SelectionFailed || !strings.Contains(got.Cause, "you require attrs==23.1.0") {
		t.Errorf("asked again: %+v, kept %t, err %v; want the kept conflict with uv's cause", got, kept, err)
	}
	if n := len(chosenCalls(f.uv, "zipp==3.19.2")); n != 1 {
		t.Errorf("uv resolved the conflicting set %d times, want once", n)
	}
}

func TestResolveSelectionAnswersASetStillResolvingAsNotKept(t *testing.T) {
	f := newSelectionFixture(t)
	started, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	f.setErrOf(func(in runner.CompileInput) error {
		if _, _, alone := aloneOf(in); !alone {
			once.Do(func() { close(started) })
			<-release
		}
		return nil
	})
	sel := map[string]string{"zipp": "3.19.2"}
	if _, _, _, err := f.svc.ResolveSelection(f.a.Project.ID, f.analysis, sel); err != nil {
		t.Fatal(err)
	}
	<-started
	got, _, kept, err := f.svc.ResolveSelection(f.a.Project.ID, f.analysis, sel)
	if err != nil || kept || got.State != store.SelectionRunning {
		t.Errorf("asked while it resolves: %+v, kept %t, err %v; want the running record, not kept", got, kept, err)
	}
	close(release)
	f.wait(t)
}

func TestResolveSelectionStartsItsTimeLimitWhenTheSetIsQueued(t *testing.T) {
	f := newSelectionFixture(t)
	f.svc.selectionLimit = 50 * time.Millisecond
	f.svc.selectionSlot <- struct{}{}
	defer func() { <-f.svc.selectionSlot }()
	got := f.resolve(t, map[string]string{"attrs": "23.1.0", "zipp": "3.19.2"})
	if got.State != store.SelectionFailed || !strings.Contains(got.Cause, "time limit of 50ms") {
		t.Errorf("record = %+v, want failed on its time limit while it waited for the pool", got)
	}
}

func TestResolveSelectionEndsWithTheServiceAndReadsInterrupted(t *testing.T) {
	f := newSelectionFixture(t)
	f.svc.selectionSlot <- struct{}{}
	defer func() { <-f.svc.selectionSlot }()
	info, _, _, err := f.svc.ResolveSelection(f.a.Project.ID, f.analysis, map[string]string{"attrs": "23.1.0", "zipp": "3.19.2"})
	if err != nil {
		t.Fatal(err)
	}
	f.svc.Close()
	if got := f.wait(t); got.Key != info.Key || got.State != store.SelectionInterrupted {
		t.Errorf("record = %+v, want interrupted once the service closed", got)
	}
}

func TestAdvisoriesOfKeepsTheAdvisoryOfACVEThePreviousVersionNamed(t *testing.T) {
	all := map[string]Advisory{
		"CVE-2024-5569": {Title: "zipp loops on a crafted name"},
		"CVE-2099-0002": {Title: "not held"},
	}
	pkgs := []PipPackage{{
		Name: "zipp", Version: "3.19.1", CVEs: []PipFinding{},
		Previous: &PipPrevious{Version: "3.19.0", CVEs: []PipFinding{{ID: "CVE-2024-5569", Severity: "LOW", FixedVersions: []string{"3.19.1"}}}},
	}}
	got := advisoriesOf(pkgs, all)
	if len(got) != 1 || got["CVE-2024-5569"].Title != "zipp loops on a crafted name" {
		t.Errorf("advisoriesOf = %+v, want the advisory of the CVE zipp 3.19.0 named, alone", got)
	}
}

func TestResolveSelectionComparesWithTheAnalysissCrossingNotALaterExport(t *testing.T) {
	f := newSelectionFixture(t)
	later := f.result.PinCut.Add(time.Second).UTC()
	// The export is sealed after the analysis and before now, where a run
	// started at the clock would find it.
	time.Sleep(time.Until(later.Add(10 * time.Millisecond)))
	exportID, _ := sealedCrossing(t, f.st, f.a.Project.ID, later, store.Done, sealedPkg("zipp", "3.19.2"))
	run := selectionRun{project: f.a.Project, analysis: store.AnalysisInfo{ID: f.analysis}, result: f.result}
	r := f.svc.chosenRun(context.Background(), run, t.TempDir())
	previous, earlier, err := r.readCrossing()
	if err != nil {
		t.Fatalf("readCrossing: %v", err)
	}
	if previous != nil && previous.ExportID == exportID {
		t.Errorf("the chosen set compares with export %s, sealed after its analysis; earlier = %v", exportID, earlier)
	}
}

func TestResolveSelectionMovesEveryPinItDoesNotNameAsTheProposalDoes(t *testing.T) {
	f := newSelectionFixture(t)
	got := f.resolve(t, map[string]string{"zipp": "3.19.2"})
	if want := map[string]string{"attrs": "23.1.1", "zipp": "3.19.2"}; !maps.Equal(got.Selection, want) {
		t.Errorf("selection = %v, want %v: attrs at its proposal", got.Selection, want)
	}
	calls := chosenCalls(f.uv, "zipp==3.19.2")
	if len(calls) != 1 || !strings.Contains(string(calls[0].Requirements), "attrs==23.1.1") {
		t.Errorf("resolves = %+v, want one with attrs at its proposal", calls)
	}
}

func TestResolveSelectionKeepsAPinNamedAtItsPinnedVersion(t *testing.T) {
	f := newSelectionFixture(t)
	got := f.resolve(t, map[string]string{"attrs": "23.1.0"})
	if want := map[string]string{"zipp": "3.19.1"}; !maps.Equal(got.Selection, want) {
		t.Errorf("selection = %v, want %v: attrs kept, zipp at its proposal", got.Selection, want)
	}
}
