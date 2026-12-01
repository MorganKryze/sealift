package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/MorganKryze/sealift/archive"
	"github.com/MorganKryze/sealift/internal/jobs"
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
