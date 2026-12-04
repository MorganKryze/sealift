package jobs

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/MorganKryze/sealift/archive"
	"github.com/MorganKryze/sealift/internal/piptest"
	"github.com/MorganKryze/sealift/internal/policy"
	"github.com/MorganKryze/sealift/internal/store"
)

// checkAddResult is an npm add of a and b, which share a hidden package
// keeping a CVE without fix, of x, which conflicts with two peers, and a
// move of react across its major.
func checkAddResult() Result {
	noFix := CVE{ID: "CVE-2026-90", Severity: "HIGH", Package: "shared@2.0.0"}
	named := func(name, version string) DependencyResult {
		return DependencyResult{Name: name, Candidates: []Candidate{{Version: version}}}
	}
	return Result{
		Dependencies: []DependencyResult{
			named("a", "1.0.0"), named("b", "1.0.0"), named("x", "3.0.0"),
			{Name: "react", Current: "18.3.1", Candidates: []Candidate{{Version: "19.0.0"}}},
		},
		Add: &AddResult{
			Packages: []AddedPackage{
				{Name: "a", Version: "1.0.0"}, {Name: "b", Version: "1.0.0"}, {Name: "x", Version: "3.0.0"},
				{Name: "shared", Version: "2.0.0", Via: "a", Vias: []string{"a", "b"}, CVEs: []CVE{noFix}},
			},
			Moved: []AddedPackage{{Name: "react", Version: "19.0.0", Via: "react", Vias: []string{"react"}}},
			Peers: []PeerConflict{
				{Dependency: "x", Version: "3.0.0", Peer: "p1", Range: "^2", ProjectVersion: "1.0.0"},
				{Dependency: "x", Version: "3.0.0", Peer: "p2", Range: "^5", ProjectVersion: "4.0.0"},
			},
		},
	}
}

// doneNpmAnalysis stores r as a done analysis of a new npm project, with
// the queue's worker held so a queued export never runs.
func doneNpmAnalysis(t *testing.T, r Result) (*Service, store.Project, string) {
	t.Helper()
	svc, st := newTestService(t)
	t.Cleanup(holdWorker(t, svc))
	project, err := st.CreateProject("check", []byte(`{"name":"check"}`))
	if err != nil {
		t.Fatal(err)
	}
	id := writeDoneAnalysis(t, st, project)
	if err := st.WriteJSON(filepath.Join(project.Dir, "analyses", id, "ranking.json"), r); err != nil {
		t.Fatal(err)
	}
	return svc, project, id
}

// reasonsFor gives one reason per kind and dependencies the check asks.
func reasonsFor(needs []ReasonNeed) []Reason {
	var out []Reason
	for _, n := range needs {
		r := Reason{Kind: n.Kind, Dependencies: n.Dependencies, Text: "Checked by hand."}
		if !slices.ContainsFunc(out, func(o Reason) bool { return reflect.DeepEqual(o, r) }) {
			out = append(out, r)
		}
	}
	return out
}

// assertCheckMatchesExport checks that the reasons the check asks are
// exactly the ones the export requires: given all, the export queues;
// short of any one, it refuses.
func assertCheckMatchesExport(t *testing.T, svc *Service, projectID, analysisID string, sel map[string][]string) ReviewCheck {
	t.Helper()
	check, err := svc.CheckExport(projectID, analysisID, ExportRequest{Selection: sel})
	if err != nil {
		t.Fatalf("CheckExport: %v", err)
	}
	if check.Ready() || len(check.Refusals) > 0 {
		t.Fatalf("check = %+v, want reasons asked and nothing refused", check)
	}
	reasons := reasonsFor(check.Needs)
	for i := range reasons {
		short := slices.Delete(slices.Clone(reasons), i, i+1)
		_, err := svc.QueueExport(projectID, analysisID, ExportRequest{Selection: sel, Reasons: short})
		var invalid *ErrInvalidReasons
		if !errors.As(err, &invalid) {
			t.Errorf("QueueExport without %+v = %v, want the reason required", reasons[i], err)
		}
	}
	full, err := svc.CheckExport(projectID, analysisID, ExportRequest{Selection: sel, Reasons: reasons})
	if err != nil || !full.Ready() {
		t.Fatalf("CheckExport with the reasons asked = %+v, %v, want ready", full, err)
	}
	if _, err := svc.QueueExport(projectID, analysisID, ExportRequest{Selection: sel, Reasons: reasons}); err != nil {
		t.Errorf("QueueExport with the reasons the check asked = %v, want it queued", err)
	}
	return check
}

func TestCheckAsksTheSharedHiddenCVEUnderTheViaTheExportSignsIt(t *testing.T) {
	r := checkAddResult()
	svc, p, id := doneNpmAnalysis(t, r)
	check := assertCheckMatchesExport(t, svc, p.ID, id, map[string][]string{"a": {"1.0.0"}, "b": {"1.0.0"}})
	want := []ReasonNeed{{Kind: CVEWithoutFixReason, Dependencies: []string{"a"}, Version: "1.0.0", CVEs: []string{"CVE-2026-90"}}}
	if !reflect.DeepEqual(check.Needs, want) {
		t.Errorf("needs = %+v, want %+v", check.Needs, want)
	}
	hidden := archive.ReviewAdded{Name: "shared", Version: "2.0.0", Via: "a"}
	if !slices.Contains(check.Review.Added, hidden) {
		t.Errorf("signed = %+v, want %+v", check.Review.Added, hidden)
	}

	check = assertCheckMatchesExport(t, svc, p.ID, id, map[string][]string{"b": {"1.0.0"}})
	want[0].Dependencies = []string{"b"}
	if !reflect.DeepEqual(check.Needs, want) {
		t.Errorf("with a removed, needs = %+v, want %+v", check.Needs, want)
	}
	hidden.Via = "b"
	if !slices.Contains(check.Review.Added, hidden) {
		t.Errorf("with a removed, signed = %+v, want %+v", check.Review.Added, hidden)
	}
}

func TestCheckAsksAMajorJumpAndOnePeerReasonForTwoPeers(t *testing.T) {
	svc, p, id := doneNpmAnalysis(t, checkAddResult())
	check := assertCheckMatchesExport(t, svc, p.ID, id, map[string][]string{"react": {"19.0.0"}, "x": {"3.0.0"}})
	want := []ReasonNeed{
		{Kind: PeerMismatchReason, Dependencies: []string{"x"}, Version: "3.0.0", Peer: "p1", PeerVersion: "1.0.0"},
		{Kind: PeerMismatchReason, Dependencies: []string{"x"}, Version: "3.0.0", Peer: "p2", PeerVersion: "4.0.0"},
		{Kind: MajorJumpReason, Dependencies: []string{"react"}, Version: "19.0.0", From: "18.3.1"},
	}
	if !reflect.DeepEqual(check.Needs, want) {
		t.Errorf("needs = %+v, want %+v", check.Needs, want)
	}
	if len(check.Review.Peers) != 2 || len(check.Review.Jumps) != 1 {
		t.Errorf("signed peers %+v and jumps %+v, want two peers and react's jump", check.Review.Peers, check.Review.Jumps)
	}
}

func TestCheckRefusesWithTheExportsCauseUnderRefuse(t *testing.T) {
	svc, p, id := doneNpmAnalysis(t, checkAddResult())
	svc.Review = policy.Review{MajorJump: policy.Refuse, CVEWithoutFix: policy.Refuse, PeerMismatch: policy.Refuse, Yanked: policy.Refuse}
	sel := map[string][]string{"a": {"1.0.0"}, "react": {"19.0.0"}, "x": {"3.0.0"}}
	check, err := svc.CheckExport(p.ID, id, ExportRequest{Selection: sel})
	if err != nil {
		t.Fatal(err)
	}
	if check.Ready() || len(check.Needs) != 0 || len(check.Refusals) != 4 {
		t.Fatalf("check = %+v, want four refusals and no need", check)
	}
	_, err = svc.QueueExport(p.ID, id, ExportRequest{Selection: sel})
	for _, cause := range check.Refusals {
		if err == nil || !strings.Contains(err.Error(), cause) {
			t.Errorf("QueueExport = %v, want it refused with %q", err, cause)
		}
	}
}

func TestCheckNamesAReasonThatCoversNothing(t *testing.T) {
	svc, p, id := doneNpmAnalysis(t, checkAddResult())
	req := ExportRequest{Selection: map[string][]string{"b": {"1.0.0"}}, Reasons: []Reason{
		cveReason("Checked.", "b"), jumpReason("Checked.", "b"),
	}}
	check, err := svc.CheckExport(p.ID, id, req)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"reason 2 (major-jump) covers nothing the selection takes"}
	if check.Ready() || !slices.Equal(check.ReasonProblems, want) || !check.Needs[0].Covered {
		t.Errorf("check = %+v, want b's need covered and %q", check, want)
	}
	if _, err := svc.QueueExport(p.ID, id, req); err == nil || !strings.Contains(err.Error(), want[0]) {
		t.Errorf("QueueExport = %v, want %q", err, want[0])
	}
}

func TestCheckReturnsTheExportsRefusalOfAnUnknownVersion(t *testing.T) {
	svc, p, id := doneNpmAnalysis(t, checkAddResult())
	req := ExportRequest{Selection: map[string][]string{"a": {"9.9.9"}}}
	_, checkErr := svc.CheckExport(p.ID, id, req)
	_, queueErr := svc.QueueExport(p.ID, id, req)
	var a, b *ErrInvalidSelection
	if !errors.As(checkErr, &a) || !errors.As(queueErr, &b) || !slices.Equal(a.Bad, b.Bad) {
		t.Errorf("CheckExport = %v, QueueExport = %v, want the same invalid selection", checkErr, queueErr)
	}
	if entries, _ := os.ReadDir(filepath.Join(p.Dir, "exports")); len(entries) != 0 {
		t.Errorf("exports holds %d entries, want none", len(entries))
	}
}

// checkPipAdd stores a pip add whose hidden package keeps a CVE without
// fix on a yanked release.
func checkPipAdd(t *testing.T) pipFixture {
	t.Helper()
	f := donePipAnalysis(t, piptest.NewIndex(t))
	res := f.ref.Result
	res.Packages = clonePipPackages(res.Packages)
	for i := range res.Packages {
		res.Packages[i].CVEs, res.Packages[i].Yanked, res.Packages[i].Previous = nil, nil, nil
	}
	res.Previous, res.Removed = nil, nil
	hidden := &res.Packages[len(res.Packages)-1]
	hidden.CVEs = []PipFinding{{ID: "CVE-2026-91", Severity: "HIGH"}}
	hidden.Yanked = &PipYanked{Reason: "broken"}
	res.Add = &AddResult{Packages: []AddedPackage{
		{Name: res.Packages[0].Name, Version: res.Packages[0].Version},
		{Name: hidden.Name, Version: hidden.Version, Via: res.Packages[0].Name},
	}}
	if err := f.st.WriteJSON(filepath.Join(f.ref.Dir, "pip-result.json"), res); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(holdWorker(t, f.svc))
	return f
}

func TestCheckAsksAPipHiddenPackagesReasonsUnderItsOwnName(t *testing.T) {
	f := checkPipAdd(t)
	check := assertCheckMatchesExport(t, f.svc, f.project.ID, f.ref.ID, nil)
	var res PipResult
	if err := f.st.ReadJSON(filepath.Join(f.ref.Dir, "pip-result.json"), &res); err != nil {
		t.Fatal(err)
	}
	hidden := res.Packages[len(res.Packages)-1]
	want := []ReasonNeed{
		{Kind: CVEWithoutFixReason, Dependencies: []string{hidden.Name}, Version: hidden.Version, CVEs: []string{"CVE-2026-91"}},
		{Kind: YankedReason, Dependencies: []string{hidden.Name}, Version: hidden.Version},
	}
	if !reflect.DeepEqual(check.Needs, want) {
		t.Errorf("needs = %+v, want %+v", check.Needs, want)
	}
	if len(check.Review.Added) != 2 || check.Review.Added[1].Via == "" {
		t.Errorf("signed = %+v, want the hidden package under its via", check.Review.Added)
	}
}

func TestCheckRefusesAPipAddWithTheExportsCauseUnderRefuse(t *testing.T) {
	f := checkPipAdd(t)
	f.svc.Review = policy.Review{MajorJump: policy.AskReason, CVEWithoutFix: policy.Refuse, Yanked: policy.Refuse, PeerMismatch: policy.AskReason}
	_, checkErr := f.svc.CheckExport(f.project.ID, f.ref.ID, ExportRequest{})
	_, queueErr := f.svc.QueueExport(f.project.ID, f.ref.ID, ExportRequest{})
	if checkErr == nil || queueErr == nil || checkErr.Error() != queueErr.Error() || !errors.Is(checkErr, ErrPipNotExportable) {
		t.Errorf("CheckExport = %v, QueueExport = %v, want the same refusal", checkErr, queueErr)
	}
}

// Shipping the project tree asks reasons for the CVEs its lockfile keeps:
// the check reads them as the queue does, so the reasons it asks queue.
func TestCheckAsksTheProjectTreesReasonsAsTheQueueDoes(t *testing.T) {
	svc, st := newTestService(t)
	t.Cleanup(holdWorker(t, svc))
	svc.Review = policy.DefaultReview()
	project, err := st.CreateProject("left-pad", []byte(`{"name":"left-pad","dependencies":{"express":"4.17.1"}}`))
	if err != nil {
		t.Fatal(err)
	}
	ranking := `{"target":{"os":"linux","cpu":"x64","libc":"glibc","node":"22.17.1","pnpmVer":"10.34.5"},"before":[0,0,0,0,0],"after":[0,0,0,0,0],"dependencies":[{"name":"express","current":"4.17.1","vector":[0,0,0,0,0],"cves":[],"candidates":[]}],"warnings":[]}`
	scan := `{"SchemaVersion": 2, "Results": [{"Vulnerabilities": [
    {"VulnerabilityID": "CVE-2025-0300", "PkgName": "qs", "InstalledVersion": "6.0.0", "Severity": "HIGH", "Title": "t"}
  ]}]}`
	lock := "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      express:\n        specifier: 4.17.1\n        version: 4.17.1\nsnapshots:\n  express@4.17.1:\n    dependencies:\n      qs: 6.0.0\n  qs@6.0.0: {}\n"
	const id = "20260917T101502Z"
	analysisDir := filepath.Join(st.Root(), "projects", project.ID, "analyses", id)
	if err := os.MkdirAll(filepath.Join(analysisDir, "project"), 0o770); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{"status.json": `{"state":"done"}`, "ranking.json": ranking, "project.trivy.json": scan, "project/pnpm-lock.yaml": lock} {
		if err := os.WriteFile(filepath.Join(analysisDir, name), []byte(data), 0o664); err != nil {
			t.Fatal(err)
		}
	}
	req := ExportRequest{Selection: map[string][]string{}, IncludeProject: true}
	check, err := svc.CheckExport(project.ID, id, req)
	if err != nil {
		t.Fatalf("CheckExport: %v", err)
	}
	want := []ReasonNeed{{Kind: CVEWithoutFixReason, Dependencies: []string{"express"}, Version: "4.17.1", CVEs: []string{"CVE-2025-0300"}}}
	if !reflect.DeepEqual(check.Needs, want) {
		t.Fatalf("needs = %+v, want %+v", check.Needs, want)
	}
	req.Reasons = reasonsFor(check.Needs)
	if _, err := svc.QueueExport(project.ID, id, req); err != nil {
		t.Errorf("QueueExport with the reasons the check asked = %v, want it queued", err)
	}
}

func TestCheckNamesAPipReasonThatCoversNothing(t *testing.T) {
	f := checkPipAdd(t)
	first := f.ref.Result.Packages[0].Name
	req := ExportRequest{Reasons: []Reason{jumpReason("Checked.", first)}}
	check, err := f.svc.CheckExport(f.project.ID, f.ref.ID, req)
	if err != nil {
		t.Fatal(err)
	}
	if check.Ready() || len(check.ReasonProblems) != 1 || !strings.Contains(check.ReasonProblems[0], "covers nothing") {
		t.Fatalf("reason problems = %q, want the jump reason named as covering nothing", check.ReasonProblems)
	}
	if _, err := f.svc.QueueExport(f.project.ID, f.ref.ID, req); err == nil || !strings.Contains(err.Error(), check.ReasonProblems[0]) {
		t.Errorf("QueueExport = %v, want %q", err, check.ReasonProblems[0])
	}
}

// expressUpdate is an npm update of express 4.17.1 that asks no reason
// of its own.
func expressUpdate() Result {
	return Result{Dependencies: []DependencyResult{{Name: "express", Current: "4.17.1", Candidates: []Candidate{{Version: "4.20.0"}}}}}
}

// analysisWith stores r as a done npm analysis, with each of files at its
// path under the analysis directory.
func analysisWith(t *testing.T, r Result, files map[string]string) (*Service, store.Project, string) {
	t.Helper()
	svc, p, id := doneNpmAnalysis(t, r)
	for name, body := range files {
		path := filepath.Join(p.Dir, "analyses", id, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o770); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o664); err != nil {
			t.Fatal(err)
		}
	}
	return svc, p, id
}

// assertQueueRefuses checks that the export refuses req with want among
// its problems.
func assertQueueRefuses(t *testing.T, svc *Service, projectID, analysisID string, req ExportRequest, want string) {
	t.Helper()
	_, err := svc.QueueExport(projectID, analysisID, req)
	var invalid *ErrInvalidReasons
	if !errors.As(err, &invalid) || !slices.Contains(invalid.Problems, want) {
		t.Errorf("QueueExport = %v, want the problem %q", err, want)
	}
}

func TestCheckAndExportRefuseAListedPackageWhenTheAnalysisRecordsNoSignal(t *testing.T) {
	r := expressUpdate()
	r.Malicious = []Malicious{{Name: "evil", Version: "1.0.0", ID: "MAL-2026-1", Modified: "2026-12-01T00:00:00Z"}}
	svc, p, id := analysisWith(t, r, map[string]string{
		"candidates/express@4.20.0/pnpm-lock.yaml": lockfileOf([]string{"express@4.20.0", "evil@1.0.0"}),
	})
	req := ExportRequest{Selection: map[string][]string{"express": {"4.20.0"}}}
	want := "OSV malicious packages lists evil 1.0.0 as MAL-2026-1: select versions whose trees do not hold it"
	check, err := svc.CheckExport(p.ID, id, req)
	if err != nil || !slices.Equal(check.Refusals, []string{want}) || check.Ready() {
		t.Errorf("CheckExport = %+v, %v, want the refusal %q", check, err, want)
	}
	assertQueueRefuses(t, svc, p.ID, id, req, want)
}

func TestCheckAndExportReadTheProjectLockfileWhenTheProjectTreeShips(t *testing.T) {
	r := expressUpdate()
	r.Signals = []Signalled{signalledAt("left-pad", "1.3.1", "", InstallScript)}
	r.Malicious = []Malicious{{Name: "evil", Version: "1.0.0", ID: "MAL-2026-1", Modified: "2026-12-01T00:00:00Z"}}
	svc, p, id := analysisWith(t, r, map[string]string{
		"project/pnpm-lock.yaml": lockfileOf([]string{"express@4.17.1", "evil@1.0.0", "left-pad@1.3.1"}),
	})
	req := ExportRequest{Selection: map[string][]string{}, IncludeProject: true}
	check, err := svc.CheckExport(p.ID, id, req)
	if err != nil {
		t.Fatalf("CheckExport: %v", err)
	}
	refusal := "OSV malicious packages lists evil 1.0.0 as MAL-2026-1: select versions whose trees do not hold it"
	need := ReasonNeed{Kind: SignalReason, Dependencies: []string{"left-pad@1.3.1"}, Version: "1.3.1"}
	if !slices.Equal(check.Refusals, []string{refusal}) || !reflect.DeepEqual(check.Needs, []ReasonNeed{need}) {
		t.Errorf("refusals %q, needs %+v; want %q and %+v from the project's lockfile", check.Refusals, check.Needs, refusal, need)
	}
	assertQueueRefuses(t, svc, p.ID, id, req, refusal)
	assertQueueRefuses(t, svc, p.ID, id, req, "left-pad 1.3.1 has Install script, and needs a reason")
}

// A candidate's lockfile lists the optional builds for every platform, and
// the archive packs only the project target's: a build for another
// platform asks nothing and refuses nothing.
func TestCheckAsksNothingOfAPackageTheTargetsPlatformLeavesOut(t *testing.T) {
	r := expressUpdate()
	r.Signals = []Signalled{
		signalledAt("@esbuild/darwin-arm64", "0.25.0", "", NewPackage),
		signalledAt("@esbuild/linux-x64", "0.25.0", "", NewPackage),
	}
	r.Malicious = []Malicious{{Name: "@esbuild/win32-x64", Version: "0.25.0", ID: "MAL-2026-2", Modified: "2026-12-01T00:00:00Z"}}
	lock := "lockfileVersion: '9.0'\npackages:\n" +
		"  express@4.20.0:\n    resolution: {integrity: sha512-abc}\n" +
		"  '@esbuild/darwin-arm64@0.25.0':\n    resolution: {integrity: sha512-abd}\n    cpu: [arm64]\n    os: [darwin]\n" +
		"  '@esbuild/linux-x64@0.25.0':\n    resolution: {integrity: sha512-abe}\n    cpu: [x64]\n    os: [linux]\n" +
		"  '@esbuild/win32-x64@0.25.0':\n    resolution: {integrity: sha512-abf}\n    cpu: [x64]\n    os: [win32]\n"
	svc, p, id := analysisWith(t, r, map[string]string{"candidates/express@4.20.0/pnpm-lock.yaml": lock})
	req := ExportRequest{Selection: map[string][]string{"express": {"4.20.0"}}}
	check, err := svc.CheckExport(p.ID, id, req)
	if err != nil {
		t.Fatalf("CheckExport: %v", err)
	}
	want := []ReasonNeed{{Kind: SignalReason, Dependencies: []string{"@esbuild/linux-x64@0.25.0"}, Version: "0.25.0"}}
	if len(check.Refusals) > 0 || !reflect.DeepEqual(check.Needs, want) {
		t.Errorf("refusals %q, needs %+v; want no refusal and the linux build's need alone", check.Refusals, check.Needs)
	}
	req.Reasons = reasonsFor(want)
	if _, err := svc.QueueExport(p.ID, id, req); err != nil {
		t.Errorf("QueueExport with the linux build's reason = %v, want it queued", err)
	}
}

// An analysis reads signals and asks OSV only of the builds its own
// target's platform installs, so an export after the project moved to
// another platform would ship builds nothing checked.
func TestCheckAndExportRefuseAnAnalysisOfAnotherPlatform(t *testing.T) {
	lock := "lockfileVersion: '9.0'\npackages:\n" +
		"  express@4.20.0:\n    resolution: {integrity: sha512-abc}\n" +
		"  '@esbuild/linux-arm64@0.25.0':\n    resolution: {integrity: sha512-abd}\n    cpu: [arm64]\n    os: [linux]\n"
	checked := &SignalsChecked{Day: "2026-12-03", Registry: "registry.npmjs.org", OSV: "api.osv.dev", Lists: []string{"npm-2026-11"}}
	for _, tc := range []struct {
		name    string
		checked *SignalsChecked
		move    func(*store.Target)
		refusal string
	}{
		{"another cpu", checked, func(t *store.Target) { t.CPU = "arm64" },
			"the project's target platform changed after the analysis, from linux/x64 glibc to linux/arm64 glibc: analyse again"},
		{"another libc", checked, func(t *store.Target) { t.Libc = "musl" },
			"the project's target platform changed after the analysis, from linux/x64 glibc to linux/x64 musl: analyse again"},
		{"another node on the same platform", checked, func(t *store.Target) { t.Node = "24.1.0" }, ""},
		{"an analysis from before the signals", nil, func(t *store.Target) { t.CPU = "arm64" }, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := expressUpdate()
			r.Target = store.DefaultSettings.Target
			r.SignalsChecked = tc.checked
			svc, p, id := analysisWith(t, r, map[string]string{"candidates/express@4.20.0/pnpm-lock.yaml": lock})
			moved := r.Target
			tc.move(&moved)
			if err := svc.store.SetProjectTarget(p.ID, moved); err != nil {
				t.Fatal(err)
			}
			req := ExportRequest{Selection: map[string][]string{"express": {"4.20.0"}}}
			_, checkErr := svc.CheckExport(p.ID, id, req)
			_, queueErr := svc.QueueExport(p.ID, id, req)
			if tc.refusal == "" {
				if checkErr != nil || queueErr != nil {
					t.Errorf("CheckExport = %v, QueueExport = %v, want both to take the request", checkErr, queueErr)
				}
				return
			}
			for op, err := range map[string]error{"CheckExport": checkErr, "QueueExport": queueErr} {
				if !errors.Is(err, ErrTargetChanged) || err.Error() != "jobs: "+tc.refusal {
					t.Errorf("%s = %v, want %q", op, err, tc.refusal)
				}
			}
		})
	}
}

func TestCheckAndExportRefuseTheSealOfAHeldListedPackageNamingTheProjectsTree(t *testing.T) {
	r := expressUpdate()
	r.Malicious = []Malicious{{Name: "evil", Version: "1.0.0", ID: "MAL-2026-1", Modified: "2026-12-01T00:00:00Z", Held: true}}
	svc, p, id := analysisWith(t, r, map[string]string{
		"project/pnpm-lock.yaml":                   lockfileOf([]string{"express@4.17.1", "evil@1.0.0"}),
		"candidates/express@4.20.0/pnpm-lock.yaml": lockfileOf([]string{"express@4.20.0", "evil@1.0.0"}),
	})
	for _, c := range []struct {
		name string
		req  ExportRequest
		want string
	}{
		{"the project's tree ships", ExportRequest{Selection: map[string][]string{}, IncludeProject: true},
			"OSV malicious packages lists evil 1.0.0 as MAL-2026-1, and the project's own tree holds it: replace package.json and analyse again"},
		{"a candidate's tree ships", ExportRequest{Selection: map[string][]string{"express": {"4.20.0"}}},
			"OSV malicious packages lists evil 1.0.0 as MAL-2026-1: select versions whose trees do not hold it"},
	} {
		t.Run(c.name, func(t *testing.T) {
			check, err := svc.CheckExport(p.ID, id, c.req)
			if err != nil || len(check.Refusals) == 0 || check.Refusals[0] != c.want || check.Ready() {
				t.Errorf("CheckExport = %+v, %v, want the refusal %q first", check, err, c.want)
			}
			assertQueueRefuses(t, svc, p.ID, id, c.req, c.want)
		})
	}
}
