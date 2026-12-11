package api

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/MorganKryze/sealift/internal/jobs"
	"github.com/MorganKryze/sealift/internal/piptest"
	"github.com/MorganKryze/sealift/internal/store"
	"github.com/MorganKryze/sealift/pip"
)

// selectionServer is a done pip analysis of requests==2.32.3, whose index
// also lists requests 2.32.4, behind a test server.
func selectionServer(t *testing.T) (*Handlers, *httptest.Server, store.Project, string) {
	t.Helper()
	q := jobs.NewQueue(nil)
	h := newTestHandlersWithTrivy(t, q)
	t.Cleanup(q.Close)
	srv := httptest.NewServer(Routes(h, testStatic()))
	t.Cleanup(srv.Close)
	ix := piptest.NewIndex(t)
	released := time.Date(2024, time.September, 1, 0, 0, 0, 0, time.UTC)
	for _, v := range []string{"2.32.3", "2.32.4"} {
		ix.Add(piptest.Dist{Name: "requests", Version: v, Tag: "py3-none-any", Uploaded: released})
	}
	allowPipAnalyses(t, h)
	h.Tools.PipIndex = ix.URL
	h.Tools.Arch = "amd64"
	h.Service.SetPip(fakeUv{}, &pip.Client{Index: ix.URL})
	h.Service.SetOSV(quietOSV(t))
	project, err := h.Store.CreatePipProject("Data tools", []store.RequirementsFile{{Name: "requirements.txt", Data: []byte("requests==2.32.3\n")}}, store.DefaultPipTarget)
	if err != nil {
		t.Fatal(err)
	}
	analysis, err := h.Service.QueueAnalysis(project.ID)
	if err != nil {
		t.Fatalf("QueueAnalysis: %v", err)
	}
	waitForTerminalState(t, h, project.ID, "analysis", analysis.ID)
	return h, srv, project, analysis.ID
}

func postSelection(t *testing.T, srv *httptest.Server, projectID, analysisID, body string) (int, []byte) {
	t.Helper()
	resp, err := http.Post(srv.URL+"/api/projects/"+projectID+"/analyses/"+analysisID+"/selections", "application/json", bytes.NewBufferString(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= http.StatusBadRequest {
		t.Logf("POST selections answered %d: %s", resp.StatusCode, data)
	}
	return resp.StatusCode, data
}

func getSelection(t *testing.T, srv *httptest.Server, projectID, analysisID, key string) (int, PipSelection) {
	t.Helper()
	resp, err := http.Get(srv.URL + "/api/projects/" + projectID + "/analyses/" + analysisID + "/selections/" + key)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	// A failed test then shows the problem body, the cause of a 500.
	if resp.StatusCode != http.StatusOK {
		t.Logf("GET selection answered %d: %s", resp.StatusCode, data)
	}
	var out PipSelection
	_ = json.Unmarshal(data, &out)
	return resp.StatusCode, out
}

func TestResolveSelectionAnswers202WithARunningSetThen200WithTheKeptSet(t *testing.T) {
	_, srv, project, analysisID := selectionServer(t)
	status, data := postSelection(t, srv, project.ID, analysisID, `{"selection":{"requests":"2.32.4"}}`)
	var first PipSelection
	if err := json.Unmarshal(data, &first); err != nil || status != http.StatusAccepted || first.State != "running" {
		t.Fatalf("POST = %d %s, want 202 with a running set", status, data)
	}
	var got PipSelection
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if status, got = getSelection(t, srv, project.ID, analysisID, first.Key); got.State != "running" {
			break
		}
	}
	if status != http.StatusOK || got.State != "resolved" || got.Set == nil || len(got.Set.Packages) != 1 || got.Set.Packages[0].Version != "2.32.4" {
		t.Fatalf("GET = %d %+v, want the resolved set with requests 2.32.4", status, got)
	}
	status, data = postSelection(t, srv, project.ID, analysisID, `{"selection":{"Requests":"2.32.4"}}`)
	var again PipSelection
	if err := json.Unmarshal(data, &again); err != nil || status != http.StatusOK || again.Key != first.Key || again.State != "resolved" {
		t.Errorf("POST again = %d %s, want 200 with the kept set", status, data)
	}
	// A Review opened again reads the set from this answer alone: without
	// it, the page shows the proposal's wheels and advisories.
	if again.Set == nil || len(again.Set.Packages) != 1 || again.Set.Packages[0].Version != "2.32.4" {
		t.Errorf("POST again = %s, want the kept set with requests 2.32.4", data)
	}
}

func TestResolveSelectionAnswersAProblemForAKeptSetThatDoesNotRead(t *testing.T) {
	h, srv, project, analysisID := selectionServer(t)
	sel := map[string]string{"requests": "2.32.4"}
	ended := time.Date(2026, time.December, 5, 9, 1, 0, 0, time.UTC)
	if err := h.Store.WriteSelection(project.ID, analysisID, store.SelectionInfo{Key: jobs.SelectionKey(sel), Selection: sel, State: store.SelectionResolved, Started: ended.Add(-time.Minute), Ended: &ended}); err != nil {
		t.Fatal(err)
	}
	status, data := postSelection(t, srv, project.ID, analysisID, `{"selection":{"requests":"2.32.4"}}`)
	if status < http.StatusBadRequest {
		t.Errorf("POST = %d %s, want a problem rather than the record without its set", status, data)
	}
}

func TestGetSelectionAnswersTheSetsAdvisoriesAndTheReadOfItsOwnPackages(t *testing.T) {
	h, srv, project, analysisID := selectionServer(t)
	sel := map[string]string{"requests": "2.32.4"}
	key := jobs.SelectionKey(sel)
	started := time.Date(2026, time.December, 5, 9, 0, 0, 0, time.UTC)
	ended := started.Add(time.Minute)
	if err := h.Store.WriteSelection(project.ID, analysisID, store.SelectionInfo{Key: key, Selection: sel, State: store.SelectionResolved, Started: started, Ended: &ended}); err != nil {
		t.Fatal(err)
	}
	set := jobs.PipSelectionSet{
		Packages: []jobs.PipPackage{
			{Name: "idna", Version: "3.10", Files: []string{}, CVEs: []jobs.PipFinding{}},
			{Name: "requests", Version: "2.32.4", Files: []string{"requirements.txt"}, CVEs: []jobs.PipFinding{{ID: "CVE-2024-47081", Severity: "MEDIUM", FixedVersions: []string{"2.32.4"}}}},
		},
		Advisories:     map[string]jobs.Advisory{"CVE-2024-47081": {Title: "requests: .netrc credentials leak", Summary: "Requests sends netrc credentials to the wrong host.", Published: "2025-06-09T18:15:00Z"}},
		SignalsChecked: &jobs.SignalsChecked{Day: "2026-11-01", Registry: "pypi.org", OSV: "osv.dev", Lists: []string{"2026-11-01"}},
		ChosenChecked:  &jobs.SignalsChecked{Day: "2026-12-05", Registry: "pypi.org", OSV: "osv.dev", Lists: []string{"2026-12-05"}, Count: 7},
	}
	if err := h.Store.WriteSelectionSet(project.ID, analysisID, key, set); err != nil {
		t.Fatal(err)
	}
	status, got := getSelection(t, srv, project.ID, analysisID, key)
	if status != http.StatusOK || got.Set == nil {
		t.Fatalf("GET = %d %+v, want 200 with the kept set", status, got)
	}
	var adv Advisory
	if got.Set.Advisories != nil {
		adv = (*got.Set.Advisories)["CVE-2024-47081"]
	}
	if adv.Summary == nil || *adv.Summary != "Requests sends netrc credentials to the wrong host." || adv.Published == nil || !adv.Published.Equal(time.Date(2025, time.June, 9, 18, 15, 0, 0, time.UTC)) {
		t.Errorf("advisories = %+v, want the summary and date of CVE-2024-47081", got.Set.Advisories)
	}
	if c := got.Set.SignalsChecked; c == nil || c.Day != "2026-11-01" {
		t.Errorf("signalsChecked = %+v, want the analysis's read of 2026-11-01", c)
	}
	if c := got.Set.ChosenChecked; c == nil || c.Day != "2026-12-05" || c.Count == nil || *c.Count != 7 {
		t.Errorf("chosenChecked = %+v, want the set's own read of 2026-12-05 with its count of 7", c)
	}
}

func TestResolveSelectionAnswers400WithTheCauseForAVersionThatIsNotACandidate(t *testing.T) {
	_, srv, project, analysisID := selectionServer(t)
	status, data := postSelection(t, srv, project.ID, analysisID, `{"selection":{"requests":"9.0.0"}}`)
	if status != http.StatusBadRequest || !strings.Contains(string(data), "requests 9.0.0 is neither its pinned version 2.32.3 nor one of its candidates") {
		t.Errorf("POST = %d %s, want 400 naming the version", status, data)
	}
}

func TestResolveSelectionAnswers404ForAnotherProjectsAnalysis(t *testing.T) {
	h, srv, _, analysisID := selectionServer(t)
	other, err := h.Store.CreatePipProject("Other tools", []store.RequirementsFile{{Name: "requirements.txt", Data: []byte("requests==2.32.3\n")}}, store.DefaultPipTarget)
	if err != nil {
		t.Fatal(err)
	}
	if status, data := postSelection(t, srv, other.ID, analysisID, `{"selection":{"requests":"2.32.4"}}`); status != http.StatusNotFound {
		t.Errorf("POST = %d %s, want 404", status, data)
	}
	if status, _ := getSelection(t, srv, other.ID, analysisID, strings.Repeat("a", 64)); status != http.StatusNotFound {
		t.Errorf("GET = %d, want 404", status)
	}
}

func TestResolveSelectionRefusesANameLongerThanItsBoundBeforeTheService(t *testing.T) {
	_, srv, project, analysisID := selectionServer(t)
	status, data := postSelection(t, srv, project.ID, analysisID, `{"selection":{"`+strings.Repeat("a", maxNameBytes+1)+`":"1.0"}}`)
	if status != http.StatusBadRequest || !strings.Contains(string(data), "longer than 214 bytes") {
		t.Errorf("POST = %d %s, want 400 naming the bound", status, data)
	}
}
