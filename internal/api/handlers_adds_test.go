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
