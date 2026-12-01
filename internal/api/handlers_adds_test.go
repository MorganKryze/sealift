package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MorganKryze/sealift/internal/jobs"
	"github.com/MorganKryze/sealift/internal/store"
)

func postAdd(t *testing.T, srv *httptest.Server, body string) (int, map[string]any) {
	t.Helper()
	resp, err := http.Post(srv.URL+"/api/adds", "application/json", bytes.NewBufferString(body))
	if err != nil {
		t.Fatalf("POST /api/adds: %v", err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func TestQueueAddQueuesAnAddAndAnswersItsProjectAndAnalysis(t *testing.T) {
	srv, _ := newTestServer(t)
	status, body := postAdd(t, srv, `{"ecosystem":"npm","packages":[{"name":"zod","version":"3.23.8"},{"name":"chalk","version":"5.3.0"}]}`)
	if status != http.StatusCreated {
		t.Fatalf("status = %d (%v), want 201", status, body)
	}
	project, _ := body["project"].(map[string]any)
	analysis, _ := body["analysis"].(map[string]any)
	add, _ := analysis["add"].(map[string]any)
	if project["name"] != "zod +1" || analysis["projectId"] != project["id"] || analysis["state"] != "queued" || add["alone"] != true {
		t.Fatalf("answer = %v, want the project zod +1 and its queued add", body)
	}
}

func TestQueueAddAnswers404ForAnUnknownProjectAnd400ForAnotherEcosystemWithTheCause(t *testing.T) {
	srv, h := newTestServer(t)
	if status, body := postAdd(t, srv, `{"ecosystem":"npm","project":"nope","packages":[{"name":"zod","version":"3.23.8"}]}`); status != http.StatusNotFound {
		t.Errorf("unknown project: %d (%v), want 404", status, body)
	}
	p, err := h.Store.CreateProject("shop", []byte(`{"name":"shop","dependencies":{"zod":"3.23.8"}}`))
	if err != nil {
		t.Fatal(err)
	}
	status, body := postAdd(t, srv, `{"ecosystem":"pip","project":"`+p.ID+`","packages":[{"name":"requests","version":"2.32.3"}]}`)
	if detail, _ := body["detail"].(string); status != http.StatusBadRequest || !strings.Contains(detail, "the project is a npm project, the add names pip") {
		t.Errorf("another ecosystem: %d (%v), want 400 with the cause", status, body)
	}
	status, body = postAdd(t, srv, `{"ecosystem":"npm","packages":[{"name":"zod","version":"^3"}]}`)
	if detail, _ := body["detail"].(string); status != http.StatusBadRequest || !strings.Contains(detail, "An npm version is exact") {
		t.Errorf("malformed pin: %d (%v), want 400 with the rule", status, body)
	}
}

func TestQueueAddAnswers400ForAnNpmAddToAPipProjectWithTheCause(t *testing.T) {
	srv, h := newTestServer(t)
	p, err := h.Store.CreatePipProject("tool", []store.RequirementsFile{{Name: "requirements.txt", Data: []byte("idna==3.7\n")}}, store.PipTarget{Python: "3.12.4", OS: "linux", CPU: "x86_64", Glibc: "2.31", UvVer: "0.13.7"})
	if err != nil {
		t.Fatal(err)
	}
	status, body := postAdd(t, srv, `{"ecosystem":"npm","project":"`+p.ID+`","packages":[{"name":"zod","version":"3.23.8"}]}`)
	if detail, _ := body["detail"].(string); status != http.StatusBadRequest || !strings.Contains(detail, "the project is a pip project, the add names npm") {
		t.Errorf("npm add to a pip project: %d (%v), want 400 with the cause", status, body)
	}
}

func TestQueueAddKeepsTheContractsVersion1(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "api", "openapi.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	spec := string(b)
	if !strings.Contains(spec, "\ninfo:\n  title: sealift\n  version: \"1\"\n") {
		t.Error("api/openapi.yaml no longer says version \"1\"")
	}
	if !strings.Contains(spec, "\n  /adds:\n    post:\n      operationId: queueAdd\n") {
		t.Error("api/openapi.yaml has no POST /adds")
	}
}

func TestQueueAddToAProjectAnswersItsEarlierCrossingsAndExports(t *testing.T) {
	srv, h := newTestServer(t)
	p, err := h.Store.CreateProject("shop", []byte(`{"name":"shop","dependencies":{"lodash":"4.17.21"}}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{filepath.Join(p.Dir, "analyses", "20260401T100000Z"), filepath.Join(p.Dir, "exports", "20260401T110000Z")} {
		if err := os.MkdirAll(dir, 0o770); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "status.json"), []byte(`{"state":"done","analysisId":"20260401T100000Z"}`), 0o664); err != nil {
			t.Fatal(err)
		}
	}
	status, body := postAdd(t, srv, `{"ecosystem":"npm","project":"`+p.ID+`","packages":[{"name":"zod","version":"3.23.8"}]}`)
	if status != http.StatusCreated {
		t.Fatalf("status = %d (%v), want 201", status, body)
	}
	project, _ := body["project"].(map[string]any)
	analyses, _ := project["analyses"].([]any)
	exports, _ := project["exports"].([]any)
	if len(analyses) != 2 || len(exports) != 1 {
		t.Fatalf("project = %v, want the add and the earlier crossing, and the export", project)
	}
	if first, _ := analyses[0].(map[string]any); first["state"] != "queued" {
		t.Errorf("first analysis = %v, want the queued add", first)
	}
}

func TestQueueAddAnswers409WhileTheProjectIsBusy(t *testing.T) {
	q := jobs.NewQueue(nil)
	h := newTestHandlers(t, q)
	t.Cleanup(q.Close)
	srv := httptest.NewServer(Routes(h, testStatic()))
	t.Cleanup(srv.Close)
	hold := holdJob{started: make(chan struct{}), release: make(chan struct{})}
	if _, err := q.Submit(hold); err != nil {
		t.Fatalf("Submit: %v", err)
	}
	<-hold.started
	defer close(hold.release)
	p, err := h.Store.CreateProject("shop", []byte(`{"name":"shop","dependencies":{"lodash":"4.17.21"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.Service.QueueAnalysis(p.ID); err != nil {
		t.Fatalf("QueueAnalysis: %v", err)
	}
	status, body := postAdd(t, srv, `{"ecosystem":"npm","project":"`+p.ID+`","packages":[{"name":"zod","version":"3.23.8"}]}`)
	if status != http.StatusConflict {
		t.Fatalf("status = %d (%v), want 409", status, body)
	}
}

func TestQueueAnalysisWithRetryQueuesTheStoppedAddAgain(t *testing.T) {
	q := jobs.NewQueue(nil)
	h := newTestHandlers(t, q)
	t.Cleanup(q.Close)
	srv := httptest.NewServer(Routes(h, testStatic()))
	t.Cleanup(srv.Close)
	hold := holdJob{started: make(chan struct{}), release: make(chan struct{})}
	if _, err := q.Submit(hold); err != nil {
		t.Fatalf("Submit: %v", err)
	}
	<-hold.started
	defer close(hold.release)
	p, err := h.Store.CreateProject("shop", []byte(`{"name":"shop","dependencies":{"lodash":"4.17.21"}}`))
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(p.Dir, "analyses", "20260401T100000Z")
	if err := os.MkdirAll(dir, 0o770); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"status.json": `{"state":"failed"}`, "add.json": `{"packages":[{"name":"zod","version":"3.23.8"}]}`} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o664); err != nil {
			t.Fatal(err)
		}
	}
	resp, err := http.Post(srv.URL+"/api/projects/"+p.ID+"/analyses?retry=20260401T100000Z", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	if add, _ := out["add"].(map[string]any); resp.StatusCode != http.StatusAccepted || add == nil {
		t.Fatalf("answer = %d %v, want 202 with the add queued again", resp.StatusCode, out)
	}
}

func TestQueueAddListsAnAddThatEndedBeforeTheReadOnce(t *testing.T) {
	srv, h := newTestServer(t)
	p, err := h.Store.CreateProject("shop", []byte(`{"name":"shop","dependencies":{"lodash":"4.17.21"}}`))
	if err != nil {
		t.Fatal(err)
	}
	h.afterQueueAdd = func(projectID, id string) {
		for {
			if _, _, live := h.Service.LiveState(projectID, "analysis", id); !live {
				if _, err := h.Store.AnalysisInfo(projectID, id); err == nil {
					return
				}
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	status, body := postAdd(t, srv, `{"ecosystem":"npm","project":"`+p.ID+`","packages":[{"name":"zod","version":"3.23.8"}]}`)
	if status != http.StatusCreated {
		t.Fatalf("status = %d (%v), want 201", status, body)
	}
	project, _ := body["project"].(map[string]any)
	analyses, _ := project["analyses"].([]any)
	if first, _ := analyses[0].(map[string]any); len(analyses) != 1 || first["state"] != "queued" {
		t.Fatalf("analyses = %v, want the add once, as queued", analyses)
	}
}
