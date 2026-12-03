package api

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/MorganKryze/sealift/internal/jobs"
)

// testStatic is a minimal frontend build: an index shell and one asset, so
// a test can tell the SPA fallback apart from a real file.
func testStatic() fstest.MapFS {
	return fstest.MapFS{
		"index.html":    &fstest.MapFile{Data: []byte("shell")},
		"assets/app.js": &fstest.MapFile{Data: []byte("app")},
	}
}

func TestRoutesSPAFallback(t *testing.T) {
	q := jobs.NewQueue(nil)
	defer q.Close()
	h := Routes(newTestHandlers(t, q), testStatic())

	for _, p := range []string{"/", "/projects", "/projects/abc/analyses/1"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
		if rec.Code != http.StatusOK || rec.Body.String() != "shell" {
			t.Errorf("%s: status = %d, body = %q, want the index shell", p, rec.Code, rec.Body.String())
		}
	}

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/assets/app.js", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "app" {
		t.Errorf("asset: status = %d, body = %q, want the asset itself", rec.Code, rec.Body.String())
	}
}

func TestRoutesSPAMissingAssetIs404(t *testing.T) {
	q := jobs.NewQueue(nil)
	defer q.Close()
	h := Routes(newTestHandlers(t, q), testStatic())

	for _, p := range []string{"/assets/missing.js", "/assets/app.css", "/robots.txt"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
		if rec.Code != http.StatusNotFound {
			t.Errorf("%s: status = %d, want 404", p, rec.Code)
		}
	}
}

func TestRoutesAPINeverShadowed(t *testing.T) {
	q := jobs.NewQueue(nil)
	defer q.Close()
	h := Routes(newTestHandlers(t, q), testStatic())

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/does-not-exist", nil))
	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "shell") {
		t.Error("an unknown /api path returned the SPA shell instead of a 404")
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/projects", nil))
	if rec.Code != http.StatusOK {
		t.Errorf("GET /api/projects: status = %d, want 200", rec.Code)
	}
}

// shellPage is a frontend build whose index carries a head, where the
// server names the page's style nonce.
func shellPage() fstest.MapFS {
	return fstest.MapFS{
		"index.html":    &fstest.MapFile{Data: []byte(`<!doctype html><html><head><title>sealift</title></head><body><div id="root"></div></body></html>`)},
		"assets/app.js": &fstest.MapFile{Data: []byte("app")},
	}
}

var nonceMeta = regexp.MustCompile(`<head><meta name="csp-nonce" content="([A-Za-z0-9+/=]+)"><title>sealift</title>`)

// shellNonce returns the nonce of one shell answer after checking it is 16
// random bytes, named alike in the page and in the policy, on a page no
// cache may keep.
func shellNonce(t *testing.T, rec *httptest.ResponseRecorder, path string) string {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s: status = %d, want 200", path, rec.Code)
	}
	m := nonceMeta.FindStringSubmatch(rec.Body.String())
	if m == nil {
		t.Fatalf("GET %s: the shell %q names no nonce in its head", path, rec.Body.String())
	}
	if raw, err := base64.StdEncoding.DecodeString(m[1]); err != nil || len(raw) != 16 {
		t.Errorf("GET %s: nonce %q is not 16 bytes in base64", path, m[1])
	}
	want := "default-src 'self'; script-src 'self'; style-src 'self' 'nonce-" + m[1] + "'; img-src 'self'; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
	if got := rec.Header().Get("Content-Security-Policy"); got != want {
		t.Errorf("GET %s: Content-Security-Policy = %q, want %q", path, got, want)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("GET %s: Cache-Control = %q, want no-store: a kept page would carry a nonce already sent", path, got)
	}
	if !strings.HasSuffix(rec.Body.String(), `<body><div id="root"></div></body></html>`) {
		t.Errorf("GET %s: body = %q, want the rest of the page unchanged", path, rec.Body.String())
	}
	return m[1]
}

func TestTheShellCarriesAFreshStyleNonce(t *testing.T) {
	q := jobs.NewQueue(nil)
	defer q.Close()
	h := Routes(newTestHandlers(t, q), shellPage())
	seen := map[string]bool{}
	for range 2 {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
		n := shellNonce(t, rec, "/")
		if seen[n] {
			t.Errorf("two answers carried the same nonce %q", n)
		}
		seen[n] = true
	}
}

func TestTheShellAtTheRootAndADeepLinkCarryTheNonce(t *testing.T) {
	q := jobs.NewQueue(nil)
	defer q.Close()
	h := Routes(newTestHandlers(t, q), shellPage())
	for _, p := range []string{"/", "/index.html", "/projects/abc/analyses/1", "/instance"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
		shellNonce(t, rec, p)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/assets/app.js", nil))
	if got := rec.Header().Get("Content-Security-Policy"); got != screensPolicy {
		t.Errorf("an asset's policy = %q, want the plain one %q", got, screensPolicy)
	}
}
