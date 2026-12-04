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
	return resp.StatusCode, data
}

func getSelection(t *testing.T, srv *httptest.Server, projectID, analysisID, key string) (int, PipSelection) {
	t.Helper()
	resp, err := http.Get(srv.URL + "/api/projects/" + projectID + "/analyses/" + analysisID + "/selections/" + key)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out PipSelection
	_ = json.NewDecoder(resp.Body).Decode(&out)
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
