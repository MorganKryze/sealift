package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/MorganKryze/sealift/internal/popular"
	"github.com/MorganKryze/sealift/internal/store"
)

// The ranking's shape is lib/top-download.js of npm-high-impact, read on
// 2026-12-03.
const rankingJS = `export const topDownload = [
  'semver',
  'debug',
  'Bad Name',
  '@types/node',
  'left-pad',
  'debug',
  '../escape'
]
`

// The answer's shape is hugovk.dev's top-pypi-packages.min.json, read on
// 2026-12-03.
const pypiRows = `{"last_update":"2026-12-01 06:58:41","source":"ClickHouse","rows":[
{"download_count":2441414355,"project":"boto3"},
{"download_count":1960895939,"project":"packaging"},
{"download_count":1960895939,"project":"Typing_Extensions"},
{"download_count":5,"project":"not a name!"},
{"download_count":4,"project":"-dash-first"},
{"download_count":7,"project":"typing.extensions"}]}`

// fakeSources serves the two sources and counts the requests it answers.
func fakeSources(t *testing.T, requests *atomic.Int32) sources {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		switch r.URL.Path {
		case "/ranking.js":
			_, _ = w.Write([]byte(rankingJS))
		case "/pypi.json":
			_, _ = w.Write([]byte(pypiRows))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return sources{
		npm:  source{URL: srv.URL + "/ranking.js", Licence: "MIT", Holder: "Titus Wormer", LicenceURL: "https://opensource.org/license/mit", Notice: "MIT text", Changes: "first names"},
		pypi: source{URL: srv.URL + "/pypi.json", Licence: "CC-BY-4.0", Holder: "Hugo van Kemenade and contributors", LicenceURL: "https://creativecommons.org/licenses/by/4.0/", Changes: "PEP 503 names"},
	}
}

func sum(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func readList(t *testing.T, path string) popular.File {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var f popular.File
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return f
}

func TestWritesNamesInRankOrderWithEachSourcesURLDayAndLicence(t *testing.T) {
	var requests atomic.Int32
	src := fakeSources(t, &requests)
	out := t.TempDir()
	g := generator{client: http.DefaultClient, today: "2026-12-03", max: 10000, src: src}
	if err := g.run(context.Background(), out, []store.Ecosystem{store.NPM, store.Pip}); err != nil {
		t.Fatal(err)
	}

	n := readList(t, filepath.Join(out, "npm.json"))
	if n.Ecosystem != store.NPM || n.Date != "2026-12-03" || n.Period != "" {
		t.Errorf("npm list = %s %s %q, want npm 2026-12-03 and no period", n.Ecosystem, n.Date, n.Period)
	}
	wantSources := []popular.Source{
		{URL: src.npm.URL, Licence: "MIT", Read: "2026-12-03", Holder: "Titus Wormer", LicenceURL: "https://opensource.org/license/mit", Notice: "MIT text", Changes: "first names", Sha256: sum(rankingJS)},
	}
	if !slices.Equal(n.Sources, wantSources) {
		t.Errorf("npm sources = %+v, want %+v", n.Sources, wantSources)
	}
	// npm names keep the ranking's order and carry no count.
	wantNames := []popular.Name{{Name: "semver", Rank: 1}, {Name: "debug", Rank: 2}, {Name: "@types/node", Rank: 3}, {Name: "left-pad", Rank: 4}}
	if !slices.Equal(n.Names, wantNames) {
		t.Errorf("npm names = %+v, want %+v", n.Names, wantNames)
	}

	p := readList(t, filepath.Join(out, "pypi.json"))
	if p.Ecosystem != store.Pip || p.Period != "month" {
		t.Errorf("pypi list = %s %s, want pip month", p.Ecosystem, p.Period)
	}
	if want := []popular.Source{{URL: src.pypi.URL, Licence: "CC-BY-4.0", Read: "2026-12-03", Holder: "Hugo van Kemenade and contributors", LicenceURL: "https://creativecommons.org/licenses/by/4.0/", Changes: "PEP 503 names", Version: "2026-12-01 06:58:41", Sha256: sum(pypiRows)}}; !slices.Equal(p.Sources, want) {
		t.Errorf("pypi sources = %+v, want %+v", p.Sources, want)
	}
	wantPip := []popular.Name{{Name: "boto3", Rank: 1, Downloads: 2441414355}, {Name: "packaging", Rank: 2, Downloads: 1960895939}, {Name: "typing-extensions", Rank: 3, Downloads: 1960895939}}
	if !slices.Equal(p.Names, wantPip) {
		t.Errorf("pypi names = %+v, want %+v", p.Names, wantPip)
	}

	sums, err := os.ReadFile(filepath.Join(out, "SHA256SUMS"))
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{"npm.json", "pypi.json"} {
		data, err := os.ReadFile(filepath.Join(out, file))
		if err != nil {
			t.Fatal(err)
		}
		if line := sum(string(data)) + "  " + file + "\n"; !strings.Contains(string(sums), line) {
			t.Errorf("SHA256SUMS = %q, want the line %q", sums, line)
		}
	}

	g.max = 2
	if err := g.run(context.Background(), out, []store.Ecosystem{store.NPM, store.Pip}); err != nil {
		t.Fatal(err)
	}
	if got := readList(t, filepath.Join(out, "npm.json")).Names; !slices.Equal(got, wantNames[:2]) {
		t.Errorf("npm names cut at 2 = %+v, want %+v", got, wantNames[:2])
	}
	if got := readList(t, filepath.Join(out, "pypi.json")).Names; !slices.Equal(got, wantPip[:2]) {
		t.Errorf("pypi names cut at 2 = %+v, want %+v", got, wantPip[:2])
	}
}

func TestStopsOnASourceWhoseLicenceIsNotAllowed(t *testing.T) {
	for _, licence := range []string{"CC-BY-NC-4.0", "", "GPL-3.0-only with a note"} {
		var requests atomic.Int32
		src := fakeSources(t, &requests)
		src.pypi.Licence = licence
		out := t.TempDir()
		g := generator{client: http.DefaultClient, today: "2026-12-03", max: 10000, src: src}
		err := g.run(context.Background(), out, []store.Ecosystem{store.NPM, store.Pip})
		if err == nil || !strings.Contains(err.Error(), src.pypi.URL) || !strings.Contains(err.Error(), "is not one of MIT, ISC, BSD-2-Clause") {
			t.Errorf("licence %q: run = %v, want a stop naming the source and the allowed licences", licence, err)
		}
		if requests.Load() != 0 {
			t.Errorf("licence %q: %d requests before the stop, want none", licence, requests.Load())
		}
		if entries, _ := os.ReadDir(out); len(entries) != 0 {
			t.Errorf("licence %q: wrote %d files, want none", licence, len(entries))
		}
	}
}

func TestDropsANameItsEcosystemRefuses(t *testing.T) {
	var requests atomic.Int32
	g := generator{client: http.DefaultClient, today: "2026-12-03", max: 10000, src: fakeSources(t, &requests)}
	n, err := g.npm(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	p, err := g.pypi(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []popular.File{n, p} {
		for _, name := range f.Names {
			switch name.Name {
			case "Bad Name", "../escape", "not a name!", "-dash-first":
				t.Errorf("%s list holds %q", f.Ecosystem, name.Name)
			}
		}
	}
	if len(n.Names) != 4 || len(p.Names) != 3 {
		t.Errorf("lists hold %d and %d names, want 4 and 3", len(n.Names), len(p.Names))
	}
}

func TestRefusesAnAnswerLargerThan16MiB(t *testing.T) {
	for size, refused := range map[int]bool{maxAnswer: false, maxAnswer + 1: true} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(make([]byte, size))
		}))
		g := generator{client: http.DefaultClient}
		body, err := g.get(context.Background(), srv.URL)
		srv.Close()
		if refused && (err == nil || !strings.Contains(err.Error(), "answer larger than")) {
			t.Errorf("%d bytes: get = %d bytes, %v, want a refusal", size, len(body), err)
		}
		if !refused && (err != nil || len(body) != size) {
			t.Errorf("%d bytes: get = %d bytes, %v, want the whole answer", size, len(body), err)
		}
	}
}
