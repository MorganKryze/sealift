package api

import (
	"bytes"
	"encoding/json"
	"fmt"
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

func putPipPython(t *testing.T, base, id, body string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPut, fmt.Sprintf("%s/api/projects/%s/pip-target", base, id), bytes.NewReader([]byte(body)))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("PUT pip-target: %v", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(data)
}

func TestSetPipPythonStoresOnlyThePython(t *testing.T) {
	srv, h := newTestServer(t)
	p, err := h.Store.CreatePipProject("tools", []store.RequirementsFile{{Name: "requirements.txt", Data: []byte("idna==3.7\n")}}, store.DefaultPipTarget)
	if err != nil {
		t.Fatal(err)
	}
	code, body := putPipPython(t, srv.URL, p.ID, `{"python":"3.11.5","current":"3.11.2"}`)
	if code != http.StatusOK {
		t.Fatalf("PUT = %d %s, want 200", code, body)
	}
	var got Project
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		t.Fatal(err)
	}
	if got.PipTarget == nil || got.PipTarget.Python != "3.11.5" {
		t.Fatalf("answered pipTarget = %+v, want python 3.11.5", got.PipTarget)
	}
	stored, err := h.Store.Project(p.ID)
	if err != nil {
		t.Fatal(err)
	}
	want := store.DefaultPipTarget
	want.Python = "3.11.5"
	if stored.PipTarget != want {
		t.Fatalf("stored target = %+v, want %+v", stored.PipTarget, want)
	}
}

func TestSetPipPythonRefusesBadRequests(t *testing.T) {
	srv, h := newTestServer(t)
	pip, err := h.Store.CreatePipProject("tools", []store.RequirementsFile{{Name: "requirements.txt", Data: []byte("idna==3.7\n")}}, store.DefaultPipTarget)
	if err != nil {
		t.Fatal(err)
	}
	npm, err := h.Store.CreateProject("demo", []byte(`{"name":"demo"}`))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct{ name, id, body string }{
		{"npm project", npm.ID, `{"python":"3.11.5","current":"3.11.2"}`},
		{"version without patch", pip.ID, `{"python":"3.11","current":"3.11.2"}`},
		{"no current python", pip.ID, `{"python":"3.11.5"}`},
		{"python 2", pip.ID, `{"python":"2.7.18","current":"3.11.2"}`},
		{"current over 16 bytes", pip.ID, `{"python":"3.11.5","current":"3.11.2222222222222"}`},
	}
	for _, c := range cases {
		if code, body := putPipPython(t, srv.URL, c.id, c.body); code != http.StatusBadRequest {
			t.Errorf("%s: PUT = %d %s, want 400", c.name, code, body)
		}
	}
	stored, _ := h.Store.Project(pip.ID)
	if stored.PipTarget != store.DefaultPipTarget {
		t.Fatalf("target after refusals = %+v, want it unchanged", stored.PipTarget)
	}
}

func TestSetPipPythonAnswers409WhileAJobIsQueued(t *testing.T) {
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
	ix := piptest.NewIndex(t)
	ix.Add(piptest.Dist{Name: "idna", Version: "3.7", Tag: "py3-none-any", Uploaded: time.Date(2024, time.September, 1, 0, 0, 0, 0, time.UTC)})
	allowPipAnalyses(t, h)
	h.Tools.PipIndex = ix.URL
	h.Tools.Arch = "amd64"
	h.Service.SetPip(fakeUv{}, &pip.Client{Index: ix.URL})
	h.Service.SetOSV(quietOSV(t))
	p, err := h.Store.CreatePipProject("tools", []store.RequirementsFile{{Name: "requirements.txt", Data: []byte("idna==3.7\n")}}, store.DefaultPipTarget)
	if err != nil {
		t.Fatal(err)
	}
	info, err := h.Service.QueueAnalysis(p.ID)
	if err != nil {
		t.Fatalf("QueueAnalysis: %v", err)
	}
	code, body := putPipPython(t, srv.URL, p.ID, `{"python":"3.11.5","current":"3.11.2"}`)
	if code != http.StatusConflict || !strings.Contains(body, info.ID) {
		t.Fatalf("PUT with a queued analysis = %d %s, want 409 naming %s", code, body, info.ID)
	}
	stored, _ := h.Store.Project(p.ID)
	if stored.PipTarget != store.DefaultPipTarget {
		t.Fatalf("target after a refused change = %+v, want it unchanged", stored.PipTarget)
	}
	close(hold.release)
	waitForTerminalState(t, h, p.ID, "analysis", info.ID)
}

func TestSetPipPythonAnswers409WhenTheCurrentPythonMoved(t *testing.T) {
	srv, h := newTestServer(t)
	p, err := h.Store.CreatePipProject("tools", []store.RequirementsFile{{Name: "requirements.txt", Data: []byte("idna==3.7\n")}}, store.DefaultPipTarget)
	if err != nil {
		t.Fatal(err)
	}
	if code, body := putPipPython(t, srv.URL, p.ID, `{"python":"3.12.0","current":"3.11.2"}`); code != http.StatusOK {
		t.Fatalf("first PUT = %d %s, want 200", code, body)
	}
	code, body := putPipPython(t, srv.URL, p.ID, `{"python":"3.11.5","current":"3.11.2"}`)
	if code != http.StatusConflict || !strings.Contains(body, "3.12.0") {
		t.Fatalf("stale PUT = %d %s, want 409 naming 3.12.0", code, body)
	}
	stored, _ := h.Store.Project(p.ID)
	if stored.PipTarget.Python != "3.12.0" {
		t.Fatalf("Python after a stale PUT = %q, want 3.12.0 kept", stored.PipTarget.Python)
	}
}

func TestSetPipPythonAnswers200ToTheSamePutTwice(t *testing.T) {
	srv, h := newTestServer(t)
	p, err := h.Store.CreatePipProject("tools", []store.RequirementsFile{{Name: "requirements.txt", Data: []byte("idna==3.7\n")}}, store.DefaultPipTarget)
	if err != nil {
		t.Fatal(err)
	}
	for _, attempt := range []string{"first", "replayed"} {
		code, body := putPipPython(t, srv.URL, p.ID, `{"python":"3.11.5","current":"3.11.2"}`)
		if code != http.StatusOK {
			t.Fatalf("%s PUT = %d %s, want 200", attempt, code, body)
		}
	}
	stored, _ := h.Store.Project(p.ID)
	want := store.DefaultPipTarget
	want.Python = "3.11.5"
	if stored.PipTarget != want {
		t.Fatalf("stored target after a replayed PUT = %+v, want %+v", stored.PipTarget, want)
	}
}
