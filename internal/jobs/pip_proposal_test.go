package jobs

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MorganKryze/sealift/internal/piptest"
	"github.com/MorganKryze/sealift/internal/runner"
	"github.com/MorganKryze/sealift/internal/store"
	"github.com/MorganKryze/sealift/pip"
)

// honoured is main with each package an input pins at another version
// moved to it, as uv answers a set it can resolve.
func honoured(main []runner.Resolved, in runner.CompileInput) []runner.Resolved {
	out := slices.Clone(main)
	for _, line := range strings.Split(string(in.Requirements)+string(in.Constraints), "\n") {
		spec, _, _ := strings.Cut(line, ";")
		name, version, ok := strings.Cut(strings.TrimSpace(spec), "==")
		if !ok {
			continue
		}
		if i := strings.IndexByte(name, '['); i >= 0 {
			name = name[:i]
		}
		for j := range out {
			if out[j].Name == name {
				out[j].Version = version
			}
		}
	}
	return out
}

// proposalCalls lists the set resolves after the first one: the proposed
// sets uv was asked for, as name==version requirement lines.
func proposalCalls(uv *fakeUv) [][]string {
	var out [][]string
	for _, in := range uv.Calls() {
		if _, _, ok := aloneOf(in); ok || !strings.Contains(string(in.Requirements)+string(in.Constraints), "==") {
			continue
		}
		out = append(out, strings.Fields(strings.ReplaceAll(string(in.Requirements)+string(in.Constraints), "\n", " ")))
	}
	if len(out) == 0 {
		return nil
	}
	return out[1:]
}

func proposedPackage(t *testing.T, res PipResult, name string) PipPackage {
	t.Helper()
	if res.Proposed == nil {
		t.Fatalf("no proposed set")
	}
	for _, p := range res.Proposed.Packages {
		if p.Name == name {
			return p
		}
	}
	t.Fatalf("the proposed set holds no %s: %+v", name, res.Proposed.Packages)
	return PipPackage{}
}

func TestPipProposal(t *testing.T) {
	t.Run("resolves every proposed version at once and scans the set", func(t *testing.T) {
		a, st, uv := rankScenario(t, nil)
		pins := rankedRun(t, a, st)
		calls := proposalCalls(uv)
		if len(calls) != 1 {
			t.Fatalf("proposed sets resolved = %v, want one", calls)
		}
		for _, want := range []string{"requests[socks]==2.32.3", "django==4.2.10", "certifi==2024.8.30", "urllib3==1.26.19"} {
			if !slices.Contains(calls[0], want) {
				t.Errorf("the proposed set's input %v lacks %s", calls[0], want)
			}
		}
		res, _ := readPipResult(t, st, a)
		for name, version := range map[string]string{"requests": "2.32.3", "django": "4.2.10", "certifi": "2024.8.30", "urllib3": "1.26.19"} {
			p := proposedPackage(t, res, name)
			if p.Version != version || p.Wheel == nil || pins[name].Proposed != version {
				t.Errorf("%s in the proposed set = %+v (pin proposes %q), want %s with its wheel", name, p, pins[name].Proposed, version)
			}
		}
		if u := proposedPackage(t, res, "urllib3"); len(u.CVEs) != 1 || u.CVEs[0].ID != "CVE-2025-50181" {
			t.Errorf("urllib3 1.26.19's CVEs = %+v, want the one its scan finds", u.CVEs)
		}
		if scanned := a.Trivy.(*sbomTrivy).scanned["proposal.trivy.json"]; !slices.Contains(scanned, "django@4.2.10") {
			t.Errorf("proposal scan = %v, want the proposed set", scanned)
		}
		if len(res.Proposed.TakenBack) != 0 || res.Proposed.Cause != "" {
			t.Errorf("proposed = %+v, want nothing taken back", res.Proposed)
		}
		status, _ := readStatus(t, st, a)
		names := stepNames(status.Steps)
		if i := slices.Index(names, "resolve-proposal:done"); i < 0 || names[i-1] != "rank:done" || names[i+1] != "read-signals:done" {
			t.Errorf("steps = %v, want resolve-proposal between rank and read-signals", names)
		}
	})

	t.Run("records via the first pin in file order whose resolution holds the package", func(t *testing.T) {
		a, st, uv := rankScenario(t, func(ix *piptest.Index) {
			ix.Add(piptest.Dist{Name: "idna", Version: "3.7", Tag: "py3-none-any", Uploaded: released})
			ix.Add(piptest.Dist{Name: "sqlparse", Version: "0.5.0", Tag: "py3-none-any", Uploaded: released})
		})
		main := resolved("certifi", "2023.7.22", "django", "4.2.8", "idna", "3.7", "requests", "2.31.0", "sqlparse", "0.5.0", "urllib3", "1.26.18")
		uv.setOf = func(in runner.CompileInput) []runner.Resolved {
			if name, version, ok := aloneOf(in); ok {
				switch name {
				case "requests":
					return resolved(name, version, "idna", "3.7")
				case "django":
					return resolved(name, version, "idna", "3.7", "sqlparse", "0.5.0")
				}
				return resolved(name, version)
			}
			return honoured(main, in)
		}
		rankedRun(t, a, st)
		res, _ := readPipResult(t, st, a)
		if got := proposedPackage(t, res, "idna").Via; !slices.Equal(got, []string{"requests", "django"}) {
			t.Errorf("idna via %v, want requests (line 2) before django (line 4)", got)
		}
		if got := proposedPackage(t, res, "sqlparse").Via; !slices.Equal(got, []string{"django"}) {
			t.Errorf("sqlparse via %v, want django alone", got)
		}
		if got := proposedPackage(t, res, "django").Via; got != nil {
			t.Errorf("django, a pin, via %v, want none", got)
		}
	})

	t.Run("reads each via from the pin's resolution at the version the set holds", func(t *testing.T) {
		a, st, uv := rankScenario(t, func(ix *piptest.Index) {
			ix.Add(piptest.Dist{Name: "idna", Version: "3.7", Tag: "py3-none-any", Uploaded: released})
			ix.Add(piptest.Dist{Name: "chardet", Version: "5.2.0", Tag: "py3-none-any", Uploaded: released})
		})
		main := resolved("certifi", "2023.7.22", "chardet", "5.2.0", "django", "4.2.8", "idna", "3.7", "requests", "2.31.0", "urllib3", "1.26.18")
		uv.setOf = func(in runner.CompileInput) []runner.Resolved {
			if name, version, ok := aloneOf(in); ok {
				switch {
				case name == "requests" && version == "2.31.0":
					return resolved(name, version, "chardet", "5.2.0")
				case name == "requests":
					return resolved(name, version, "idna", "3.7")
				}
				return resolved(name, version)
			}
			return honoured(main, in)
		}
		pins := rankedRun(t, a, st)
		res, _ := readPipResult(t, st, a)
		if pins["requests"].Proposed != "2.32.3" {
			t.Fatalf("requests proposes %q, want 2.32.3", pins["requests"].Proposed)
		}
		if got := proposedPackage(t, res, "idna").Via; !slices.Equal(got, []string{"requests"}) {
			t.Errorf("idna via %v, want requests, whose resolution at 2.32.3 holds it", got)
		}
		if got := proposedPackage(t, res, "chardet").Via; got != nil {
			t.Errorf("chardet via %v, want none: only requests 2.31.0, the pinned version, holds it", got)
		}
	})

	t.Run("takes back the proposal uv names and records the conflict", func(t *testing.T) {
		a, st, uv := rankScenario(t, nil)
		alone := uv.errOf
		uv.errOf = func(in runner.CompileInput) error {
			req := string(in.Requirements)
			if strings.Contains(req, "django==4.2.10") && strings.Contains(req, "certifi==2024.8.30") {
				return errors.New("No solution found when resolving dependencies:\n  Because django==4.2.10 depends on certifi<2024 and you require certifi==2024.8.30, we can conclude that your requirements are unsatisfiable")
			}
			return alone(in)
		}
		pins := rankedRun(t, a, st)
		res, _ := readPipResult(t, st, a)
		want := []PipTakenBack{{Name: "django", From: "4.2.10", To: "4.2.9", Conflict: "certifi"}}
		if !slices.Equal(res.Proposed.TakenBack, want) || pins["django"].Proposed != "4.2.9" || pins["certifi"].Proposed != "2024.8.30" {
			t.Errorf("taken back %+v, django proposes %q, certifi %q; want %+v", res.Proposed.TakenBack, pins["django"].Proposed, pins["certifi"].Proposed, want)
		}
		if p := proposedPackage(t, res, "django"); p.Version != "4.2.9" {
			t.Errorf("django in the proposed set at %s, want 4.2.9", p.Version)
		}
	})

	t.Run("steps back to the next open candidate, down to the pinned version", func(t *testing.T) {
		a, st, uv := rankScenario(t, nil)
		alone := uv.errOf
		uv.errOf = func(in runner.CompileInput) error {
			if _, _, ok := aloneOf(in); !ok && strings.Contains(string(in.Requirements), "django==4.2.") && !strings.Contains(string(in.Requirements), "django==4.2.8") {
				return errors.New("No solution found when resolving dependencies:\n  Because django>=4.2.9 depends on urllib3>=2 and you require urllib3==1.26.19, we can conclude that your requirements are unsatisfiable")
			}
			return alone(in)
		}
		pins := rankedRun(t, a, st)
		var django []string
		for _, call := range proposalCalls(uv) {
			for _, line := range call {
				if v, ok := strings.CutPrefix(line, "django=="); ok {
					django = append(django, v)
				}
			}
		}
		if !slices.Equal(django, []string{"4.2.10", "4.2.9", "4.2.8"}) {
			t.Errorf("django in the proposed sets = %v, want 4.2.10, then 4.2.9, then the pinned 4.2.8", django)
		}
		res, _ := readPipResult(t, st, a)
		want := []PipTakenBack{{Name: "django", From: "4.2.10", To: "4.2.8", Conflict: "urllib3"}}
		if !slices.Equal(res.Proposed.TakenBack, want) || pins["django"].Proposed != "" {
			t.Errorf("taken back %+v, django proposes %q; want %+v and no proposal", res.Proposed.TakenBack, pins["django"].Proposed, want)
		}
		if p := proposedPackage(t, res, "django"); p.Version != "4.2.8" {
			t.Errorf("django in the proposed set at %s, want the pinned 4.2.8", p.Version)
		}
	})

	t.Run("steps back over every blocked candidate", func(t *testing.T) {
		a, st, uv := rankScenario(t, func(ix *piptest.Index) {
			ix.Add(piptest.Dist{Name: "requests", Version: "2.32.2.post1", Tag: "py3-none-any", Uploaded: time.Now().Add(-24 * time.Hour)})
		})
		alone := uv.errOf
		uv.errOf = func(in runner.CompileInput) error {
			if _, _, ok := aloneOf(in); !ok && strings.Contains(string(in.Requirements), "requests[socks]==2.32.3") {
				return errors.New("No solution found when resolving dependencies:\n  Because requests==2.32.3 depends on certifi>=2025 and you require certifi==2024.8.30, we can conclude that your requirements are unsatisfiable")
			}
			return alone(in)
		}
		pins := rankedRun(t, a, st)
		var below []string
		for _, c := range pins["requests"].Candidates {
			if pip.CompareVersions(c.Version, "2.32.3") < 0 {
				below = append(below, c.Version+" "+strings.Join(c.Blocks, ","))
			}
		}
		if want := []string{"2.32.2.post1 too-recent", "2.32.2 no-wheel", "2.32.1 no-wheel", "2.32.0 yanked"}; !slices.Equal(below, want) {
			t.Fatalf("requests' candidates below 2.32.3 = %q, want %q", below, want)
		}
		var tried []string
		for _, call := range proposalCalls(uv) {
			for _, line := range call {
				if v, ok := strings.CutPrefix(line, "requests[socks]=="); ok {
					tried = append(tried, v)
				}
			}
		}
		if !slices.Equal(tried, []string{"2.32.3", "2.31.0"}) {
			t.Errorf("requests in the proposed sets = %v, want 2.32.3, then the pinned 2.31.0", tried)
		}
		res, _ := readPipResult(t, st, a)
		want := []PipTakenBack{{Name: "requests", From: "2.32.3", To: "2.31.0", Conflict: "certifi"}}
		if !slices.Equal(res.Proposed.TakenBack, want) || pins["requests"].Proposed != "" {
			t.Errorf("taken back %+v, requests proposes %q; want %+v and no proposal", res.Proposed.TakenBack, pins["requests"].Proposed, want)
		}
	})
}

// twoPinRun is an update pinning attrs and zipp, each with a CVE its newer
// releases fix, uv answering every set with the versions it is asked for.
func twoPinRun(t *testing.T, newer []piptest.Dist, rows [][5]string, errOf func(runner.CompileInput) error) (*PipAnalysis, *store.Store, *fakeUv) {
	t.Helper()
	return twoPinRunOf(t, "attrs==23.1.0\nzipp==3.19.0\n", newer, rows, errOf)
}

// twoPinRunOf is twoPinRun with the requirements file as text, which pins
// attrs at 23.1.0 and zipp at 3.19.0.
func twoPinRunOf(t *testing.T, text string, newer []piptest.Dist, rows [][5]string, errOf func(runner.CompileInput) error) (*PipAnalysis, *store.Store, *fakeUv) {
	t.Helper()
	a, st := newPipAnalysis(t, newCountingIndex(t).URL(), store.DefaultPipTarget, reqFile("requirements.txt", text))
	a.Settings.MinReleaseAgeDays = 7
	main := resolved("attrs", "23.1.0", "zipp", "3.19.0")
	uv := &fakeUv{setOf: func(in runner.CompileInput) []runner.Resolved {
		if name, version, ok := aloneOf(in); ok {
			return resolved(name, version)
		}
		return honoured(main, in)
	}, errOf: errOf}
	a.Uv = uv
	ix := serveWheels(t, a, main)
	for _, d := range newer {
		ix.Add(d)
	}
	a.Trivy = &sbomTrivy{rows: rows}
	return a, st, uv
}

func TestPipProposalTakesBackTheNewestProposalWhenUvNamesNone(t *testing.T) {
	newer := []piptest.Dist{
		{Name: "attrs", Version: "23.1.1", Tag: "py3-none-any", Uploaded: released},
		{Name: "zipp", Version: "3.19.1", Tag: "py3-none-any", Uploaded: released.Add(10 * 24 * time.Hour)},
	}
	rows := [][5]string{{"attrs", "23.1.0", "CVE-2099-0001", "LOW", "23.1.1"}, {"zipp", "3.19.0", "CVE-2024-5569", "LOW", "3.19.1"}}
	a, st, _ := twoPinRun(t, newer, rows, func(in runner.CompileInput) error {
		if req := string(in.Requirements); strings.Contains(req, "attrs==23.1.1") && strings.Contains(req, "zipp==3.19.1") {
			return errors.New("No solution found when resolving dependencies")
		}
		return nil
	})
	pins := rankedRun(t, a, st)
	res, _ := readPipResult(t, st, a)
	want := []PipTakenBack{{Name: "zipp", From: "3.19.1", To: "3.19.0"}}
	if !slices.Equal(res.Proposed.TakenBack, want) || pins["attrs"].Proposed != "23.1.1" || pins["zipp"].Proposed != "" {
		t.Errorf("taken back %+v, attrs proposes %q, zipp %q; want zipp, uploaded last, taken back", res.Proposed.TakenBack, pins["attrs"].Proposed, pins["zipp"].Proposed)
	}
}

func TestPipProposalGivesUpAfterTheTries(t *testing.T) {
	var newer []piptest.Dist
	var rows [][5]string
	for _, v := range []string{"3.19.1", "3.19.2", "3.19.3"} {
		newer = append(newer, piptest.Dist{Name: "zipp", Version: v, Tag: "py3-none-any", Uploaded: released})
	}
	for _, v := range []string{"3.19.0", "3.19.1", "3.19.2"} {
		rows = append(rows, [5]string{"zipp", v, "CVE-2024-5569", "LOW", "3.19.3"})
	}
	cause := "No solution found when resolving dependencies:\n  Because zipp==3.19.x depends on more-itertools>=99, we can conclude that your requirements are unsatisfiable."
	a, st, uv := twoPinRun(t, newer, rows, func(in runner.CompileInput) error {
		if _, _, ok := aloneOf(in); !ok && strings.Contains(string(in.Requirements), "zipp==3.19.") && !strings.Contains(string(in.Requirements), "zipp==3.19.0") {
			return errors.New(cause)
		}
		return nil
	})
	pins := rankedRun(t, a, st)
	res, _ := readPipResult(t, st, a)

	t.Run("proposes nothing and says uv's cause after the tries run out", func(t *testing.T) {
		var tried []string
		for _, call := range proposalCalls(uv) {
			tried = append(tried, strings.Join(call, " "))
		}
		if !slices.Equal(tried, []string{"attrs==23.1.0 zipp==3.19.3", "attrs==23.1.0 zipp==3.19.2", "attrs==23.1.0 zipp==3.19.1"}) {
			t.Errorf("proposed sets = %q, want 3.19.3, then two tries for the one proposal", tried)
		}
		if res.Proposed == nil || !strings.Contains(res.Proposed.Cause, "more-itertools>=99") {
			t.Errorf("proposed = %+v, want uv's cause", res.Proposed)
		}
	})

	t.Run("never ends done with a proposed set that does not resolve", func(t *testing.T) {
		if status, _ := readStatus(t, st, a); status.State != store.Done {
			t.Errorf("state = %s, want done", status.State)
		}
		if len(res.Proposed.Packages) != 0 || len(res.Proposed.TakenBack) != 0 {
			t.Errorf("proposed = %+v, want no set and nothing taken back", res.Proposed)
		}
		for _, p := range pins {
			if p.Proposed != "" {
				t.Errorf("%s proposes %s, want nothing proposed", p.Name, p.Proposed)
			}
		}
	})
}

// epsScenario is rankScenario with django 4.2.8 pulling in eps 1.0, which
// publishes an sdist only; moved answers the proposed set's eps once django
// moves to 4.2.10.
func epsScenario(t *testing.T, moved func(set []runner.Resolved) []runner.Resolved) (*PipAnalysis, *store.Store) {
	t.Helper()
	a, st, uv := rankScenario(t, func(ix *piptest.Index) {
		ix.Add(piptest.Dist{Name: "eps", Version: "1.0", Uploaded: released})
		ix.Add(piptest.Dist{Name: "eps", Version: "1.1", Tag: "py3-none-any", Uploaded: released})
	})
	main := resolved("certifi", "2023.7.22", "django", "4.2.8", "eps", "1.0", "requests", "2.31.0", "urllib3", "1.26.18")
	uv.setOf = func(in runner.CompileInput) []runner.Resolved {
		if name, version, ok := aloneOf(in); ok {
			return resolved(name, version)
		}
		set := honoured(main, in)
		if strings.Contains(string(in.Requirements), "django==4.2.10") {
			set = moved(set)
		}
		return set
	}
	return a, st
}

func TestPipProposalLeavesOutABlockedPackageItNoLongerHolds(t *testing.T) {
	a, st := epsScenario(t, func(set []runner.Resolved) []runner.Resolved {
		return slices.DeleteFunc(set, func(p runner.Resolved) bool { return p.Name == "eps" })
	})
	pins := rankedRun(t, a, st)
	res, _ := readPipResult(t, st, a)
	if !slices.ContainsFunc(res.Blocking, func(b PipBlocking) bool { return b.Name == "eps" }) || pins["django"].Proposed != "4.2.10" {
		t.Fatalf("blocking = %+v, django proposes %q; want eps blocked and django 4.2.10 proposed", res.Blocking, pins["django"].Proposed)
	}
	if res.Proposed == nil || slices.ContainsFunc(res.Proposed.Packages, func(p PipPackage) bool { return p.Name == "eps" }) {
		t.Errorf("proposed = %+v, want a set without eps, which django 4.2.10 no longer pulls in", res.Proposed)
	}
}

func TestPipProposalFailsWhenUvCannotRunTheSetsResolve(t *testing.T) {
	a, st, uv := rankScenario(t, nil)
	alone := uv.errOf
	var sets atomic.Int32
	uv.errOf = func(in runner.CompileInput) error {
		// The first set resolve is resolve's, of the pins as written.
		if _, _, ok := aloneOf(in); !ok && sets.Add(1) > 1 {
			return errors.New("Failed to fetch: `https://alice:s3cret@pypi.example/simple/django/`\n  Caused by: connection reset by peer")
		}
		return alone(in)
	}
	if err := a.Run(context.Background(), func(Event) {}); err == nil {
		t.Fatal("Run ended with no error, want the index failure")
	}
	status, _ := readStatus(t, st, a)
	last := status.Steps[len(status.Steps)-1]
	if status.State != store.Failed || last.Name != "resolve-proposal" || last.State != "failed" {
		t.Fatalf("state %s, steps %v; want the analysis failed at resolve-proposal", status.State, stepNames(status.Steps))
	}
	if !strings.Contains(last.Error, "connection reset by peer") || strings.Contains(last.Error, "s3cret") {
		t.Errorf("the step's cause = %q, want uv's failure with no credentials", last.Error)
	}
	if n := sets.Load(); n != 2 {
		t.Errorf("set resolves = %d, want 2: a failure is no conflict, so nothing is taken back and tried again", n)
	}
}

func TestPipProposalStandsWhenItCuresABlock(t *testing.T) {
	t.Run("a pin whose hash the index does not publish", func(t *testing.T) {
		a, st := newPipAnalysis(t, newCountingIndex(t).URL(), store.DefaultPipTarget,
			reqFile("requirements.txt", "attrs==23.1.0 --hash=sha256:"+strings.Repeat("0", 64)+"\nzipp==3.19.0\n"))
		a.Settings.MinReleaseAgeDays = 7
		main := resolved("attrs", "23.1.0", "zipp", "3.19.0")
		a.Uv = &fakeUv{setOf: func(in runner.CompileInput) []runner.Resolved {
			if name, version, ok := aloneOf(in); ok {
				return resolved(name, version)
			}
			return honoured(main, in)
		}}
		ix := serveWheels(t, a, main)
		ix.Add(piptest.Dist{Name: "attrs", Version: "23.1.1", Tag: "py3-none-any", Uploaded: released})
		a.Trivy = &sbomTrivy{rows: [][5]string{{"attrs", "23.1.0", "CVE-2099-0001", "LOW", "23.1.1"}}}
		pins := rankedRun(t, a, st)
		res, _ := readPipResult(t, st, a)
		if !slices.ContainsFunc(res.Blocking, func(b PipBlocking) bool { return b.Name == "attrs" && b.Kind == "hash-mismatch" }) {
			t.Fatalf("blocking = %+v, want attrs blocked for its hashes", res.Blocking)
		}
		if res.Proposed == nil || len(res.Proposed.TakenBack) != 0 || pins["attrs"].Proposed != "23.1.1" {
			t.Fatalf("proposed = %+v, attrs proposes %q; want 23.1.1 proposed and nothing taken back", res.Proposed, pins["attrs"].Proposed)
		}
		if p := proposedPackage(t, res, "attrs"); p.Version != "23.1.1" || p.Wheel == nil {
			t.Errorf("attrs in the proposed set = %+v, want 23.1.1 with its wheel", p)
		}
	})

	t.Run("a pulled-in package the proposal moves to a release with a wheel", func(t *testing.T) {
		a, st := epsScenario(t, func(set []runner.Resolved) []runner.Resolved {
			for i := range set {
				if set[i].Name == "eps" {
					set[i].Version = "1.1"
				}
			}
			return set
		})
		pins := rankedRun(t, a, st)
		res, _ := readPipResult(t, st, a)
		if len(res.Proposed.TakenBack) != 0 {
			t.Errorf("taken back %+v, want nothing: the proposed set resolves", res.Proposed.TakenBack)
		}
		for name, want := range map[string]string{"requests": "2.32.3", "django": "4.2.10", "certifi": "2024.8.30", "urllib3": "1.26.19"} {
			if pins[name].Proposed != want {
				t.Errorf("%s proposes %q, want %s", name, pins[name].Proposed, want)
			}
		}
		if p := proposedPackage(t, res, "eps"); p.Version != "1.1" || p.Wheel == nil {
			t.Errorf("eps in the proposed set = %+v, want 1.1 with its wheel", p)
		}
	})
}

func TestPipProposalComparesItsSetWithThePreviousCrossing(t *testing.T) {
	a, st, uv := rankScenario(t, func(ix *piptest.Index) {
		ix.Add(piptest.Dist{Name: "idna", Version: "3.7", Tag: "py3-none-any", Uploaded: released})
		ix.Add(piptest.Dist{Name: "chardet", Version: "5.2.0", Tag: "py3-none-any", Uploaded: released})
	})
	main := resolved("certifi", "2023.7.22", "django", "4.2.8", "idna", "3.7", "requests", "2.31.0", "urllib3", "1.26.18")
	uv.setOf = func(in runner.CompileInput) []runner.Resolved {
		if name, version, ok := aloneOf(in); ok {
			return resolved(name, version)
		}
		set := honoured(main, in)
		if strings.Contains(string(in.Requirements), "django==4.2.10") {
			set = append(set, resolved("chardet", "5.2.0")...)
		}
		return set
	}
	idna := sealedPkg("idna", "3.7")
	idna.Roles = []PipRole{{Role: "Owner", User: "alice"}}
	sealedCrossing(t, st, a.Project.ID, time.Now().Add(-48*time.Hour), store.Done, sealedPkg("chardet", "5.0.0"), sealedPkg("django", "4.2.8"), idna)
	rankedRun(t, a, st)
	res, _ := readPipResult(t, st, a)
	for name, want := range map[string]string{"django": "4.2.8", "chardet": "5.0.0", "idna": "3.7"} {
		if p := proposedPackage(t, res, name); p.Previous == nil || p.Previous.Version != want || p.Previous.MajorJump {
			t.Errorf("%s %s in the proposed set has previous %+v, want the crossing's %s, no jump", name, p.Version, p.Previous, want)
		}
	}
	if got := proposedPackage(t, res, "idna").Roles; !slices.Equal(got, idna.Roles) {
		t.Errorf("idna's roles in the proposed set = %+v, want those the pinned set holds at 3.7: %+v", got, idna.Roles)
	}
}

func TestPipProposalKeepsUvsCauseWithNoCredentialsOrDataPaths(t *testing.T) {
	var newer []piptest.Dist
	var rows [][5]string
	for _, v := range []string{"3.19.1", "3.19.2", "3.19.3"} {
		newer = append(newer, piptest.Dist{Name: "zipp", Version: v, Tag: "py3-none-any", Uploaded: released})
	}
	for _, v := range []string{"3.19.0", "3.19.1", "3.19.2"} {
		rows = append(rows, [5]string{"zipp", v, "CVE-2024-5569", "LOW", "3.19.3"})
	}
	var root string
	a, st, _ := twoPinRun(t, newer, rows, func(in runner.CompileInput) error {
		if _, _, ok := aloneOf(in); !ok && strings.Contains(string(in.Requirements), "zipp==3.19.") && !strings.Contains(string(in.Requirements), "zipp==3.19.0") {
			return fmt.Errorf("No solution found when resolving dependencies:\n  Because zipp==3.19.x depends on more-itertools>=99 and more-itertools was not found at https://alice:s3cret@index.example/simple/more-itertools/ (cache %s/cache/uv), we can conclude that your requirements are unsatisfiable", root)
		}
		return nil
	})
	root = st.Root()
	rankedRun(t, a, st)
	res, _ := readPipResult(t, st, a)
	if res.Proposed == nil {
		t.Fatal("no proposed set, want uv's cause")
	}
	cause := res.Proposed.Cause
	if !strings.Contains(cause, "index.example/simple/more-itertools/") || !strings.Contains(cause, "(cache cache/uv)") {
		t.Errorf("cause = %q, want uv's words with the index and the cache under the data directory", cause)
	}
	if strings.Contains(cause, "alice") || strings.Contains(cause, "s3cret") || strings.Contains(cause, root) {
		t.Errorf("cause = %q, want no credentials and no path from %s", cause, root)
	}
}

func TestPipProposalRecordsAFixWithNoWheelForTheTarget(t *testing.T) {
	// orjson 3.9.15 fixes CVE-2024-27454; the files below are the shapes
	// its releases take on pypi.org (read on 2026-12-04).
	mac := "cp312-cp312-macosx_10_15_x86_64.macosx_11_0_arm64.macosx_10_15_universal2"
	long := "orjson-3.9.15-" + mac + ".whl"
	// 25 macOS wheels and the sdist: the wheels sort first, cp310 to cp334.
	var many []piptest.Dist
	var first20 []string
	for n := 10; n < 35; n++ {
		tag := fmt.Sprintf("cp3%d-cp3%d-macosx_11_0_arm64", n, n)
		many = append(many, piptest.Dist{Name: "orjson", Version: "3.9.15", Tag: tag, Uploaded: released})
		if n < 30 {
			first20 = append(first20, "orjson-3.9.15-"+tag+".whl")
		}
	}
	for _, tc := range []struct {
		name  string
		later []piptest.Dist
		want  *PipNoWheelFix
	}{
		{"records a CVE whose fixing releases publish no wheel for the target, with the files in full",
			[]piptest.Dist{{Name: "orjson", Version: "3.9.15", Tag: mac, Uploaded: released}, {Name: "orjson", Version: "3.10.0", Tag: mac, Uploaded: released}},
			&PipNoWheelFix{Version: "3.9.15", Publishes: "other-platforms", Files: []string{long, "orjson-3.9.15.tar.gz"}}},
		{"lists the first 20 file names of a fixing release that publishes more",
			many, &PipNoWheelFix{Version: "3.9.15", Publishes: "other-platforms", Files: first20}},
		{"records a fix whose generic wheel needs a newer Python, with the Python it needs",
			[]piptest.Dist{{Name: "orjson", Version: "3.9.15", Tag: "py3-none-any", RequiresPython: ">=3.11.5", Uploaded: released}},
			&PipNoWheelFix{Version: "3.9.15", Publishes: "requires-python", Files: []string{"orjson-3.9.15-py3-none-any.whl", "orjson-3.9.15.tar.gz"}, RequiresPython: ">=3.11.5", LowestPython: "3.11.5"}},
		{"counts a fix with a wheel for the target as a fix",
			[]piptest.Dist{{Name: "orjson", Version: "3.10.0", Tag: "py3-none-any", Uploaded: released}}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, st := newPipAnalysis(t, newCountingIndex(t).URL(), store.DefaultPipTarget, reqFile("requirements.txt", "orjson==3.9.10\n"))
			main := resolved("orjson", "3.9.10")
			a.Uv = &fakeUv{setOf: func(in runner.CompileInput) []runner.Resolved { return honoured(main, in) }}
			ix := serveWheels(t, a, main)
			ix.Add(piptest.Dist{Name: "orjson", Version: "3.9.15", Uploaded: released})
			for _, d := range tc.later {
				ix.Add(d)
			}
			a.Trivy = &sbomTrivy{rows: [][5]string{{"orjson", "3.9.10", "CVE-2024-27454", "MEDIUM", "3.9.15"}}}
			if err := a.Run(context.Background(), func(Event) {}); err != nil {
				t.Fatalf("Run: %v", err)
			}
			res, _ := readPipResult(t, st, a)
			if len(res.Packages) != 1 || len(res.Packages[0].CVEs) != 1 {
				t.Fatalf("packages = %+v, want orjson with its CVE", res.Packages)
			}
			got := res.Packages[0].CVEs[0].NoWheelFix
			if fmt.Sprint(got) != fmt.Sprint(tc.want) {
				t.Errorf("noWheelFix = %+v, want %+v", got, tc.want)
			}
		})
	}
}
