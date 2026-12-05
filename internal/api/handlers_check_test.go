package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/MorganKryze/sealift/archive"
	"github.com/MorganKryze/sealift/internal/jobs"
	"github.com/MorganKryze/sealift/internal/policy"
	"github.com/MorganKryze/sealift/internal/store"
	"github.com/MorganKryze/sealift/internal/tools"
)

// checkAddAnalysis stores a done npm add of a and b, which share a hidden
// package keeping a CVE without fix, and returns its project's id.
func checkAddAnalysis(t *testing.T, srv *httptest.Server, h *Handlers) string {
	t.Helper()
	project, resp := createProject(t, srv, `{"name":"check","dependencies":{"left-pad":"1.3.0"}}`)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("CreateProject status = %d", resp.StatusCode)
	}
	ranking := `{"target":{"os":"linux","cpu":"x64","libc":"glibc","node":"22.17.1","pnpmVer":"10.34.5"},"before":[0,0,0,0,0],"dependencies":[` +
		`{"name":"a","current":"","vector":[0,0,0,0,0],"cves":[],"candidates":[{"version":"1.0.0","vector":[0,0,0,0,0],"cves":[],"signals":[],"key":true,"resolved":true}]},` +
		`{"name":"b","current":"","vector":[0,0,0,0,0],"cves":[],"candidates":[{"version":"1.0.0","vector":[0,0,0,0,0],"cves":[],"signals":[],"key":true,"resolved":true}]}],"warnings":[],` +
		`"add":{"packages":[{"name":"a","version":"1.0.0","publisher":{},"cves":[]},{"name":"b","version":"1.0.0","publisher":{},"cves":[]},` +
		`{"name":"shared","version":"2.0.0","via":"a","vias":["a","b"],"publisher":{},"cves":[{"id":"CVE-2026-90","severity":"HIGH","package":"shared@2.0.0","fixedIn":""}]}],"peers":[],"unchanged":0}}`
	dir := filepath.Join(h.Store.Root(), "projects", project.Id, "analyses", "20260917T101502Z")
	if err := os.MkdirAll(dir, 0o770); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"status.json": `{"state":"done"}`, "ranking.json": ranking, "project.trivy.json": emptyProjectScan} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o664); err != nil {
			t.Fatal(err)
		}
	}
	return project.Id
}

func postJSON(t *testing.T, url string, v any, out any) int {
	t.Helper()
	body, _ := json.Marshal(v)
	resp, err := http.Post(url, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	return resp.StatusCode
}

func TestReviewCheckAnswersTheNeedsAndTheSignedListsAndWritesNothing(t *testing.T) {
	srv, h := newTestServer(t)
	id := checkAddAnalysis(t, srv, h)
	base := fmt.Sprintf("%s/api/projects/%s/analyses/20260917T101502Z/", srv.URL, id)
	req := ExportRequest{Selection: map[string][]string{"a": {"1.0.0"}, "b": {"1.0.0"}}}

	var check ReviewCheck
	if status := postJSON(t, base+"review-check", req, &check); status != http.StatusOK {
		t.Fatalf("status = %d, want 200", status)
	}
	want := ReasonNeed{Kind: "cve-without-fix", Dependencies: []string{"a"}, Version: "1.0.0", Cves: &[]string{"CVE-2026-90"}}
	if check.Ready || len(check.Needs) != 1 || !reflect.DeepEqual(check.Needs[0], want) {
		t.Errorf("check = %+v, want one need %+v", check, want)
	}
	if !slices.ContainsFunc(check.Signed.Added, func(a SignedAdded) bool { return a.Name == "shared" && a.Via != nil && *a.Via == "a" }) {
		t.Errorf("signed = %+v, want shared under a", check.Signed.Added)
	}
	if exports, err := h.Store.Exports(id); err != nil || len(exports) != 0 {
		t.Errorf("Exports = %v, %v, want none", exports, err)
	}

	req.Reasons = &[]Reason{{Kind: ReasonKind(want.Kind), Dependencies: []string{"a"}, Text: "Checked by hand."}}
	if status := postJSON(t, base+"review-check", req, &check); status != http.StatusOK || !check.Ready || !check.Needs[0].Covered {
		t.Errorf("with the reason, status %d check %+v, want ready", status, check)
	}
}

func TestReviewCheckWordsTheExportsRefusalAsItsCause(t *testing.T) {
	srv, h := newTestServer(t)
	id := checkAddAnalysis(t, srv, h)
	base := fmt.Sprintf("%s/api/projects/%s/analyses/20260917T101502Z/", srv.URL, id)
	req := ExportRequest{Selection: map[string][]string{"a": {"9.9.9"}}}
	var check ReviewCheck
	if status := postJSON(t, base+"review-check", req, &check); status != http.StatusOK {
		t.Fatalf("status = %d, want 200", status)
	}
	var problem Problem
	if status := postJSON(t, base+"exports", req, &problem); status != http.StatusBadRequest {
		t.Fatalf("export status = %d, want 400", status)
	}
	if check.Ready || !slices.Equal(check.Refusals, []string{*problem.Detail}) {
		t.Errorf("refusals = %q, want the export's %q", check.Refusals, *problem.Detail)
	}
	if status := postJSON(t, fmt.Sprintf("%s/api/projects/%s/analyses/20990101T000000Z/review-check", srv.URL, id), req, &problem); status != http.StatusNotFound {
		t.Errorf("unknown analysis status = %d, want 404", status)
	}
}

func TestReviewCheckWordsAConflictOfTheExportAsItsCause(t *testing.T) {
	srv, h := newTestServer(t)
	id := checkAddAnalysis(t, srv, h)
	status := filepath.Join(h.Store.Root(), "projects", id, "analyses", "20260917T101502Z", "status.json")
	if err := os.WriteFile(status, []byte(`{"state":"running"}`), 0o664); err != nil {
		t.Fatal(err)
	}
	base := fmt.Sprintf("%s/api/projects/%s/analyses/20260917T101502Z/", srv.URL, id)
	req := ExportRequest{Selection: map[string][]string{"a": {"1.0.0"}}}
	var problem Problem
	if code := postJSON(t, base+"exports", req, &problem); code != http.StatusConflict {
		t.Fatalf("export status = %d, want 409", code)
	}
	var check ReviewCheck
	if code := postJSON(t, base+"review-check", req, &check); code != http.StatusOK {
		t.Fatalf("status = %d, want 200", code)
	}
	if check.Ready || !slices.Equal(check.Refusals, []string{*problem.Detail}) || len(check.Needs) != 0 {
		t.Errorf("check = %+v, want the export's %q as its one refusal", check, *problem.Detail)
	}
}

// notSetUpForPip is the export's cause on a server with no package index.
const notSetUpForPip = "this server is not set up to export pip projects"

func TestQueueExportAnswers409WithoutTheIndex(t *testing.T) {
	h, srv, project, analysis := donePipServer(t, policy.DefaultReview())
	markYanked(t, h, project, analysis.ID)
	h.Service.SetPip(nil, nil)

	status, body := postExport(t, srv, project.ID, analysis.ID, `{"selection":{}}`)
	if p := decodeProblem(t, body); status != http.StatusConflict || deref(p.Detail) != notSetUpForPip {
		t.Errorf("an export with no index answered %d %s, want 409 saying %q", status, body, notSetUpForPip)
	}
	if exports, err := h.Store.Exports(project.ID); err != nil || len(exports) != 0 {
		t.Errorf("Exports = %v, %v, want none", exports, err)
	}
}

func TestReviewCheckGivesTheMissingIndexAsItsOneRefusal(t *testing.T) {
	h, srv, project, analysis := donePipServer(t, policy.DefaultReview())
	markYanked(t, h, project, analysis.ID)
	h.Service.SetPip(nil, nil)

	var check ReviewCheck
	url := fmt.Sprintf("%s/api/projects/%s/analyses/%s/review-check", srv.URL, project.ID, analysis.ID)
	if status := postJSON(t, url, ExportRequest{Selection: map[string][]string{}}, &check); status != http.StatusOK {
		t.Fatalf("status = %d, want 200", status)
	}
	if check.Ready || !slices.Equal(check.Refusals, []string{notSetUpForPip}) || len(check.Needs) != 0 || len(check.ReasonProblems) != 0 {
		t.Errorf("check = %+v, want %q as its one refusal", check, notSetUpForPip)
	}
}

func TestReviewCheckFlagsTheSignedMovesThatJumpAMajor(t *testing.T) {
	check := jobs.ReviewCheck{Review: archive.Review{
		Jumps:   []archive.ReviewJump{{Packages: []archive.ReviewMove{{Name: "react", From: "18.3.1", To: "19.0.0"}}}},
		Updates: []archive.ReviewUpdate{{Name: "qs", From: "6.0.0", To: "6.0.1"}},
	}}
	got := reviewCheckToAPI(check, true).Signed.Moves
	want := []SignedMove{{Name: "react", From: "18.3.1", To: "19.0.0", Jump: true}, {Name: "qs", From: "6.0.0", To: "6.0.1"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("moves = %+v, want %+v", got, want)
	}
}

// TestReviewCheckAnswersToolsMissingLikeTheExport asks the check of an
// analysis that does not exist while Trivy is still being prepared: the
// service would answer 404, so a 409 tools-missing proves the check refused
// before it asked the service, as the export does.
func TestReviewCheckAnswersToolsMissingLikeTheExport(t *testing.T) {
	srv, h := newTestServer(t)
	id := checkAddAnalysis(t, srv, h)
	h.Ready = fixedReadiness{Items: []tools.Item{
		{Name: "trivy", Version: "0.70.0", State: tools.ItemPreparing},
		{Name: "trivy-db", State: tools.ItemReady},
		{Name: "pnpm", Version: "10.34.5", State: tools.ItemReady},
	}}
	base := fmt.Sprintf("%s/api/projects/%s/analyses/20990101T000000Z/", srv.URL, id)
	req := ExportRequest{Selection: map[string][]string{"a": {"1.0.0"}}}

	var check, export Problem
	if status := postJSON(t, base+"review-check", req, &check); status != http.StatusConflict {
		t.Fatalf("check status = %d, want 409", status)
	}
	if status := postJSON(t, base+"exports", req, &export); status != http.StatusConflict {
		t.Fatalf("export status = %d, want 409", status)
	}
	if check.Type == nil || *check.Type != "tools-missing" {
		t.Errorf("check type = %v, want tools-missing", check.Type)
	}
	if check.Missing == nil || !slices.Equal(*check.Missing, []string{"trivy"}) {
		t.Errorf("check missing = %v, want [trivy]", check.Missing)
	}
	if got, want := refusalOf(check), refusalOf(export); !reflect.DeepEqual(got, want) {
		t.Errorf("check refused %+v, the export %+v", got, want)
	}
}

// refusal is what a client reads of a refused request.
type refusal struct {
	Status       int
	Type, Detail string
	Missing      []string
}

func refusalOf(p Problem) refusal {
	r := refusal{Status: p.Status}
	if p.Type != nil {
		r.Type = *p.Type
	}
	if p.Detail != nil {
		r.Detail = *p.Detail
	}
	if p.Missing != nil {
		r.Missing = *p.Missing
	}
	return r
}

// answered writes a handler's answer as the server would and reads it back.
func answered(t *testing.T, visit func(http.ResponseWriter) error) refusal {
	t.Helper()
	rec := httptest.NewRecorder()
	if err := visit(rec); err != nil {
		t.Fatal(err)
	}
	var p Problem
	if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
		t.Fatalf("decode %s: %v", rec.Body, err)
	}
	if p.Status != rec.Code {
		t.Errorf("problem status %d, answer status %d", p.Status, rec.Code)
	}
	return refusalOf(p)
}

func TestExportAndCheckRefuseTheSameEarlyCasesInOrder(t *testing.T) {
	srv, h := newTestServer(t)
	id := checkAddAnalysis(t, srv, h)
	ready := h.Ready
	preparing := fixedReadiness{Items: []tools.Item{{Name: "trivy", State: tools.ItemPreparing}}}
	fits := &ExportRequest{Selection: map[string][]string{"a": {"1.0.0"}}}
	tooLong := &ExportRequest{Selection: map[string][]string{strings.Repeat("a", maxNameBytes+1): {"1.0.0"}}}
	toolsMissing := refusal{Status: http.StatusConflict, Type: "tools-missing", Detail: "the start has not prepared every tool yet; missing lists what it waits for", Missing: []string{"trivy"}}
	noBody := refusal{Status: http.StatusBadRequest, Type: "about:blank", Detail: "an export request body is required"}

	for _, tc := range []struct {
		name  string
		ready Readiness
		body  *ExportRequest
		want  refusal
	}{
		{"no body", ready, nil, noBody},
		{"no body while the tools are prepared", preparing, nil, noBody},
		{"tools not ready", preparing, fits, toolsMissing},
		{"a body past its bounds", ready, tooLong, refusal{Status: http.StatusBadRequest, Type: "about:blank", Detail: "a dependency name in the export selection is longer than 214 bytes"}},
		{"tools not ready with a body past its bounds", preparing, tooLong, toolsMissing},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h.Ready = tc.ready
			ctx := context.Background()
			export, err := h.QueueExport(ctx, QueueExportRequestObject{ProjectId: id, AnalysisId: "20260917T101502Z", Body: tc.body})
			if err != nil {
				t.Fatal(err)
			}
			check, err := h.CheckReview(ctx, CheckReviewRequestObject{ProjectId: id, AnalysisId: "20260917T101502Z", Body: tc.body})
			if err != nil {
				t.Fatal(err)
			}
			gotExport := answered(t, export.VisitQueueExportResponse)
			gotCheck := answered(t, check.VisitCheckReviewResponse)
			if !reflect.DeepEqual(gotExport, tc.want) {
				t.Errorf("export refused %+v, want %+v", gotExport, tc.want)
			}
			if !reflect.DeepEqual(gotCheck, tc.want) {
				t.Errorf("check refused %+v, want %+v", gotCheck, tc.want)
			}
		})
	}
}

func TestNoBodyRefusalKeepsEachRoutesTitle(t *testing.T) {
	srv, h := newTestServer(t)
	id := checkAddAnalysis(t, srv, h)
	ctx := context.Background()
	titleOf := func(visit func(http.ResponseWriter) error) string {
		t.Helper()
		rec := httptest.NewRecorder()
		if err := visit(rec); err != nil {
			t.Fatal(err)
		}
		var p Problem
		if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
			t.Fatalf("decode %s: %v", rec.Body, err)
		}
		return p.Title
	}
	export, err := h.QueueExport(ctx, QueueExportRequestObject{ProjectId: id, AnalysisId: "20260917T101502Z"})
	if err != nil {
		t.Fatal(err)
	}
	check, err := h.CheckReview(ctx, CheckReviewRequestObject{ProjectId: id, AnalysisId: "20260917T101502Z"})
	if err != nil {
		t.Fatal(err)
	}
	if got := titleOf(export.VisitQueueExportResponse); got != "queue export" {
		t.Errorf("export title %q, want %q", got, "queue export")
	}
	if got := titleOf(check.VisitCheckReviewResponse); got != "check review" {
		t.Errorf("check title %q, want %q", got, "check review")
	}
}

// checkSignalAnalysis stores a done npm update of left-pad 1.3.0 to 1.3.1,
// whose candidate tree holds left-pad and the @corp packages, with the
// signals and the OSV entries given as ranking.json stores them, and
// returns its project's id.
func checkSignalAnalysis(t *testing.T, srv *httptest.Server, h *Handlers, signals, malicious string) string {
	t.Helper()
	project, resp := createProject(t, srv, `{"name":"signals","dependencies":{"left-pad":"1.3.0"}}`)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("CreateProject status = %d", resp.StatusCode)
	}
	ranking := `{"target":{"os":"linux","cpu":"x64","libc":"glibc","node":"22.17.1","pnpmVer":"10.34.5"},"before":[0,0,0,0,0],"after":[0,0,0,0,0],` +
		`"dependencies":[{"name":"left-pad","current":"1.3.0","vector":[0,0,0,0,0],"cves":[],"candidates":[{"version":"1.3.1","vector":[0,0,0,0,0],"cves":[],"signals":[],"key":true,"resolved":true}]}],"warnings":[],` +
		`"signals":` + signals + `,"malicious":` + malicious +
		`,"signalsChecked":{"day":"2026-12-03","registry":"registry.npmjs.org","osv":"api.osv.dev","lists":["npm-2026-11"]}}`
	dir := filepath.Join(h.Store.Root(), "projects", project.Id, "analyses", "20260917T101502Z")
	candidate := filepath.Join(dir, "candidates", "left-pad@1.3.1")
	if err := os.MkdirAll(candidate, 0o770); err != nil {
		t.Fatal(err)
	}
	lockfile := "lockfileVersion: '9.0'\npackages:\n" +
		"  left-pad@1.3.1:\n    resolution: {integrity: sha512-abc123}\n" +
		"  '@corp/a@1.0.0':\n    resolution: {integrity: sha512-abc124}\n" +
		"  '@corp/b@2.0.0':\n    resolution: {integrity: sha512-abc125}\n"
	files := map[string]string{
		"status.json": `{"state":"done"}`, "ranking.json": ranking, "project.trivy.json": emptyProjectScan,
		filepath.Join("candidates", "left-pad@1.3.1", "pnpm-lock.yaml"): lockfile,
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o664); err != nil {
			t.Fatal(err)
		}
	}
	return project.Id
}

func signalJSON(name, version, kind, publisher string) string {
	return fmt.Sprintf(`{"name":%q,"version":%q,"signals":[{"kind":%q,"seen":"2026-12-03","source":{"kind":"registry","host":"registry.npmjs.org"},"facts":{"publisher":%q}}]}`,
		name, version, kind, publisher)
}

func TestReviewCheckAnswersTheSameSignalNeedsAsTheExportAsks(t *testing.T) {
	srv, h := newTestServer(t)
	id := checkSignalAnalysis(t, srv, h, "["+signalJSON("left-pad", "1.3.1", "install-script", "")+"]",
		`[{"name":"@corp/b","version":"2.0.0","id":"MAL-2026-7","modified":"2026-12-01T00:00:00Z"}]`)
	base := fmt.Sprintf("%s/api/projects/%s/analyses/20260917T101502Z/", srv.URL, id)
	req := ExportRequest{Selection: map[string][]string{"left-pad": {"1.3.1"}}}

	var check ReviewCheck
	if status := postJSON(t, base+"review-check", req, &check); status != http.StatusOK {
		t.Fatalf("status = %d, want 200", status)
	}
	want := ReasonNeed{Kind: "signal", Dependencies: []string{"left-pad@1.3.1"}, Version: "1.3.1"}
	if check.Ready || len(check.Needs) != 1 || !reflect.DeepEqual(check.Needs[0], want) {
		t.Errorf("needs = %+v, want %+v", check.Needs, want)
	}
	refusal := "OSV malicious packages lists @corp/b 2.0.0 as MAL-2026-7: select versions whose trees do not hold it"
	if !slices.Equal(check.Refusals, []string{refusal}) {
		t.Errorf("refusals = %q, want %q", check.Refusals, refusal)
	}
	var problem Problem
	if status := postJSON(t, base+"exports", req, &problem); status != http.StatusBadRequest {
		t.Fatalf("export status = %d, want 400", status)
	}
	if want := refusal + "; left-pad 1.3.1 has Install script, and needs a reason"; problem.Detail == nil || *problem.Detail != want {
		t.Errorf("export detail = %v, want %q", problem.Detail, want)
	}

	req.Reasons = &[]Reason{{Kind: "signal", Dependencies: []string{"left-pad@1.3.1"}, Text: "Read its install script."}}
	if status := postJSON(t, base+"review-check", req, &check); status != http.StatusOK || check.Ready || !check.Needs[0].Covered {
		t.Errorf("with the reason, status %d check %+v, want the need covered and the refusal kept", status, check)
	}
}

func TestReviewCheckAnswersTheGroupOfANeed(t *testing.T) {
	srv, h := newTestServer(t)
	id := checkSignalAnalysis(t, srv, h,
		"["+signalJSON("@corp/a", "1.0.0", "new-publisher", "mallory")+","+signalJSON("@corp/b", "2.0.0", "new-publisher", "mallory")+"]", "[]")
	base := fmt.Sprintf("%s/api/projects/%s/analyses/20260917T101502Z/", srv.URL, id)
	req := ExportRequest{Selection: map[string][]string{"left-pad": {"1.3.1"}}}
	var check ReviewCheck
	if status := postJSON(t, base+"review-check", req, &check); status != http.StatusOK {
		t.Fatalf("status = %d, want 200", status)
	}
	group := "@corp mallory"
	want := ReasonNeed{Kind: "signal", Dependencies: []string{"@corp/a@1.0.0", "@corp/b@2.0.0"}, Group: &group}
	if len(check.Needs) != 1 || !reflect.DeepEqual(check.Needs[0], want) {
		t.Errorf("needs = %+v, want %+v", check.Needs, want)
	}
}

func TestExportAndCheckRefuseAnAnalysisOfAnotherPlatform(t *testing.T) {
	srv, h := newTestServer(t)
	id := checkSignalAnalysis(t, srv, h, "[]", "[]")
	moved := store.DefaultSettings.Target
	moved.CPU = "arm64"
	if err := h.Store.SetProjectTarget(id, moved); err != nil {
		t.Fatal(err)
	}
	base := fmt.Sprintf("%s/api/projects/%s/analyses/20260917T101502Z/", srv.URL, id)
	req := ExportRequest{Selection: map[string][]string{"left-pad": {"1.3.1"}}}
	want := "the project's target platform changed after the analysis, from linux/x64 glibc to linux/arm64 glibc: analyse again"

	var problem Problem
	if code := postJSON(t, base+"exports", req, &problem); code != http.StatusConflict || problem.Detail == nil || *problem.Detail != want {
		t.Errorf("export status %d detail %v, want 409 and %q", code, problem.Detail, want)
	}
	var check ReviewCheck
	if code := postJSON(t, base+"review-check", req, &check); code != http.StatusOK || check.Ready || !slices.Equal(check.Refusals, []string{want}) {
		t.Errorf("check status %d %+v, want 200 with the one refusal %q", code, check, want)
	}
}

func TestReviewCheckAnswersSetNotResolvedAsANeedNoReasonCovers(t *testing.T) {
	check := jobs.ReviewCheck{
		Needs:    []jobs.ReasonNeed{{Kind: jobs.SetNotResolvedNeed, Dependencies: []string{"zipp"}}},
		Refusals: []string{"the set with zipp 3.19.2 is resolving: check again once it resolves"},
	}
	got := reviewCheckToAPI(check, false)
	if len(got.Needs) != 1 || got.Needs[0].Kind != "set-not-resolved" || got.Needs[0].Covered || got.Ready {
		t.Errorf("needs = %+v, ready %t; want one uncovered set-not-resolved need, not ready", got.Needs, got.Ready)
	}
	if !slices.Equal(got.Refusals, check.Refusals) {
		t.Errorf("refusals = %v, want %v", got.Refusals, check.Refusals)
	}
}

func TestReviewCheckContractNamesEveryNeedKindTheCheckAnswers(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "api", "openapi.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	spec := string(b)
	start := strings.Index(spec, "\n    ReasonNeed:\n")
	end := strings.Index(spec, "\n    ReviewSigned:\n")
	if start < 0 || end < start {
		t.Fatal("api/openapi.yaml has no ReasonNeed schema before ReviewSigned")
	}
	need := strings.Join(strings.Fields(spec[start:end]), " ")
	kinds := []jobs.ReasonKind{
		jobs.MajorJumpReason, jobs.CVEWithoutFixReason, jobs.YankedReason, jobs.PeerMismatchReason,
		jobs.MissingReason, jobs.SignalReason, jobs.PinReason, jobs.SetNotResolvedNeed,
	}
	for _, kind := range kinds {
		if !strings.Contains(need, string(kind)) {
			t.Errorf("the contract's ReasonNeed names no kind %q, which review-check answers", kind)
		}
	}
}
