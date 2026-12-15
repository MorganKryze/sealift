package api

import (
	"crypto/rand"
	"encoding/base64"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"path"
	"strings"
)

// SPA serves the frontend build from fsys, the "dist" directory stripped of
// its own name. An extensionless path outside assets/ that does not name a
// file in fsys falls back to index.html, so a client-side route survives a
// reload. Anything under assets/, or any other path that looks like it
// names a file, answers 404 instead: silently handing back the HTML shell
// for a missing script or a stale asset reference would hide the break
// behind a response that looks like it worked. The shell, at "/" as on a
// deep link, is read directly instead of going through http.FileServer,
// which special-cases that name and would 301-redirect the deep link away
// to "/", and could not add the page's style nonce. Every answer carries
// screensPolicy, the shell's with its nonce added.
func SPA(fsys fs.FS) http.Handler {
	files := http.FileServer(http.FS(fsys))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", screensPolicy)
		name := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if name == "" || name == "." || name == "index.html" {
			serveIndex(w, r, fsys)
			return
		}
		if info, err := fs.Stat(fsys, name); err == nil && !info.IsDir() {
			files.ServeHTTP(w, r)
			return
		}
		if strings.HasPrefix(name, "assets/") || path.Ext(name) != "" {
			http.NotFound(w, r)
			return
		}
		serveIndex(w, r, fsys)
	})
}

// shellPolicy is screensPolicy with one style nonce allowed. The dialogs'
// scroll lock injects a <style> element, which a plain 'self' refuses.
func shellPolicy(nonce string) string {
	return strings.Replace(screensPolicy, "style-src 'self'", "style-src 'self' 'nonce-"+nonce+"'", 1)
}

// newNonce returns 16 random bytes in base64, fresh for each answer.
func newNonce() string {
	b := make([]byte, 16)
	// crypto/rand.Read never returns an error since Go 1.24.
	_, _ = rand.Read(b)
	return base64.StdEncoding.EncodeToString(b)
}

// serveIndex serves the shell for "/", "/index.html" and every deep link,
// with a style nonce of its own named in a csp-nonce meta and in the
// policy.
func serveIndex(w http.ResponseWriter, r *http.Request, fsys fs.FS) {
	page, err := fs.ReadFile(fsys, "index.html")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	nonce := newNonce()
	meta := `<head><meta name="csp-nonce" content="` + nonce + `">`
	w.Header().Set("Content-Security-Policy", shellPolicy(nonce))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	// no-store: a page kept by a cache would carry a nonce already sent.
	w.Header().Set("Cache-Control", "no-store")
	if _, err := io.WriteString(w, strings.Replace(string(page), "<head>", meta, 1)); err != nil {
		// The status line is sent before a write failure can surface; the
		// log line is the only place left to report it.
		slog.ErrorContext(r.Context(), "serving the frontend shell", "path", r.URL.Path, "error", err)
	}
}
