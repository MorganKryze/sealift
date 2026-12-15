package pip

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func wheel(file string) IndexFile {
	return IndexFile{Filename: file, URL: "http://x/" + file, Sha256: sha}
}

func TestChooseWheel(t *testing.T) {
	tests := []struct {
		name  string
		files []IndexFile
		want  string
		block Blocking
	}{
		{"compiled over generic", []IndexFile{
			wheel("a-1-py3-none-any.whl"),
			wheel("a-1-cp311-cp311-manylinux_2_17_x86_64.manylinux2014_x86_64.whl"),
		}, "a-1-cp311-cp311-manylinux_2_17_x86_64.manylinux2014_x86_64.whl", ""},
		{"newer glibc refused", []IndexFile{
			wheel("a-1-cp311-cp311-manylinux_2_31_x86_64.whl"),
			wheel("a-1-py3-none-any.whl"),
		}, "a-1-py3-none-any.whl", ""},
		{"only a newer glibc", []IndexFile{
			wheel("a-1-cp311-cp311-manylinux_2_31_x86_64.whl"),
		}, "", OtherPlatforms},
		{"requires-python skips a file", []IndexFile{
			{Filename: "a-1-cp311-cp311-manylinux_2_28_x86_64.whl", URL: "http://x/a", Sha256: sha, RequiresPython: ">=3.12"},
			wheel("a-1-py3-none-any.whl"),
		}, "a-1-py3-none-any.whl", ""},
		{"requires-python that fits", []IndexFile{
			{Filename: "a-1-py3-none-any.whl", URL: "http://x/a", Sha256: sha, RequiresPython: ">=3.8,<4"},
		}, "a-1-py3-none-any.whl", ""},
		{"unparseable requires-python", []IndexFile{
			{Filename: "a-1-py3-none-any.whl", URL: "http://x/a", Sha256: sha, RequiresPython: "banana"},
		}, "", OtherPlatforms},
		{"requires-python refuses every wheel the target's tags accept", []IndexFile{
			{Filename: "a-1-py3-none-any.whl", URL: "http://x/a", Sha256: sha, RequiresPython: ">=3.11.5"},
			wheel("a-1.tar.gz"),
		}, "", RequiresPython},
		{"requires-python refuses a wheel for another platform only", []IndexFile{
			{Filename: "a-1-cp311-cp311-win_amd64.whl", URL: "http://x/a", Sha256: sha, RequiresPython: ">=3.12"},
		}, "", OtherPlatforms},
		{"tie goes to the higher build", []IndexFile{
			wheel("a-1-1-py3-none-any.whl"),
			wheel("a-1-2-py3-none-any.whl"),
			wheel("a-1-10-py3-none-any.whl"),
		}, "a-1-10-py3-none-any.whl", ""},
		{"tie goes to the name", []IndexFile{
			wheel("b-1-py3-none-any.whl"),
			wheel("a-1-py3-none-any.whl"),
		}, "a-1-py3-none-any.whl", ""},
		{"abi3 over generic", []IndexFile{
			wheel("a-1-py3-none-any.whl"),
			wheel("a-1-cp38-abi3-manylinux_2_17_x86_64.whl"),
		}, "a-1-cp38-abi3-manylinux_2_17_x86_64.whl", ""},
		{"sdists only", []IndexFile{
			wheel("a-1.tar.gz"), wheel("a-1.zip"),
		}, "", SourceOnly},
		{"other platforms only", []IndexFile{
			wheel("a-1-cp312-cp312-win_amd64.whl"),
			wheel("a-1-cp312-cp312-manylinux_2_17_x86_64.whl"),
			wheel("a-1.tar.gz"),
		}, "", OtherPlatforms},
		{"windows only", []IndexFile{wheel("a-1-py3-none-win_amd64.whl")}, "", OtherPlatforms},
		{"no files", nil, "", NoFiles},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, block := ChooseWheel(tc.files, host)
			if got.Filename != tc.want || block != tc.block {
				t.Fatalf("got %q, %q; want %q, %q", got.Filename, block, tc.want, tc.block)
			}
		})
	}
}

func TestChooseWheelRefusesRequiresPythonClauses(t *testing.T) {
	tests := []struct {
		spec string
		fits bool
	}{
		{"", true},
		{">=3.11", true},
		{">= 3.8, != 3.9.*", true},
		{">=3.11.3", false},
		{">3.11.2", false},
		{"<=3.11.2", true},
		{"<3.11", false},
		{"==3.11.*", true},
		{"==3.12.*", false},
		{"!=3.11.*", false},
		{"==3.11.2", true},
		{"==3.11", false},
		{"~=3.8", true},
		{"~=3.11.1", true},
		{"~=3.11.3", false},
		{"~=3", false},
		{">=3,<4", true},
		{">=3.x", false},
		{"3.11", false},
		{">=3.11,", false},
	}
	for _, tc := range tests {
		t.Run(tc.spec, func(t *testing.T) {
			f := IndexFile{Filename: "a-1-py3-none-any.whl", URL: "http://x/a", Sha256: sha, RequiresPython: tc.spec}
			got, _ := ChooseWheel([]IndexFile{f}, host)
			if (got.Filename != "") != tc.fits {
				t.Fatalf("requires-python %q: chosen = %v, want %v", tc.spec, got.Filename != "", tc.fits)
			}
		})
	}
}

func TestNeedsPython(t *testing.T) {
	spec := func(file, requires string) IndexFile {
		return IndexFile{Filename: file, URL: "http://x/" + file, Sha256: sha, RequiresPython: requires}
	}
	tests := []struct {
		name         string
		files        []IndexFile
		spec, python string
	}{
		{"a generic wheel past a patch release", []IndexFile{
			spec("soupsieve-3.0.2-py3-none-any.whl", ">=3.11.5"), spec("soupsieve-3.0.2.tar.gz", ">=3.11.5"),
		}, ">=3.11.5", "3.11.5"},
		{"a minor release, written as the target writes it", []IndexFile{spec("a-1-py3-none-any.whl", ">=3.12")}, ">=3.12", "3.12.0"},
		{"clauses read back in one spelling", []IndexFile{spec("a-1-py3-none-any.whl", " >= 3.12 ,<4")}, ">=3.12, <4", "3.12.0"},
		{"a strict lower bound", []IndexFile{spec("a-1-py3-none-any.whl", ">3.11.4")}, ">3.11.4", "3.11.5"},
		{"a compatible release", []IndexFile{spec("a-1-py3-none-any.whl", "~=3.13")}, "~=3.13", "3.13.0"},
		{"a wildcard", []IndexFile{spec("a-1-py3-none-any.whl", "==3.12.*")}, "==3.12.*", "3.12.0"},
		{"an older Python only", []IndexFile{spec("a-1-py3-none-any.whl", "<3.11")}, "<3.11", ""},
		{"the wheel the target would prefer", []IndexFile{
			spec("a-1-py3-none-any.whl", ">=3.13"), spec("a-1-cp311-cp311-manylinux_2_17_x86_64.whl", ">=3.11.7"),
		}, ">=3.11.7", "3.11.7"},
		{"wheels for other platforms", []IndexFile{spec("a-1-cp311-cp311-win_amd64.whl", ">=3.12")}, "", ""},
		{"a wheel the target installs", []IndexFile{spec("a-1-py3-none-any.whl", ">=3.8")}, "", ""},
		{"an unreadable specifier", []IndexFile{spec("a-1-py3-none-any.whl", "banana")}, "", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			spec, python := NeedsPython(tc.files, host)
			if spec != tc.spec || python != tc.python {
				t.Fatalf("NeedsPython = %q, %q; want %q, %q", spec, python, tc.spec, tc.python)
			}
		})
	}
}

func TestNeedsPythonBoundsTheSpecifier(t *testing.T) {
	tests := []struct {
		name     string
		requires string
		block    Blocking
		bytes    int
		python   string
	}{
		{"over 200 bytes", ">=3.99" + strings.Repeat(",!=3.0", 33), OtherPlatforms, 0, ""},
		{"over 200 bytes in spaces", ">=3.11.5" + strings.Repeat(" ", 200) + ",<4", OtherPlatforms, 0, ""},
		{"198 bytes read back in 230", ">=3.99" + strings.Repeat(",!=3.0", 32), OtherPlatforms, 0, ""},
		{"read back in 200 bytes", ">=3.99" + strings.Repeat(",!=3.0", 22) + strings.Repeat(",!=3.10", 5), RequiresPython, 200, "3.99.0"},
		{"read back in 201 bytes", ">=3.99" + strings.Repeat(",!=3.0", 21) + strings.Repeat(",!=3.10", 6), OtherPlatforms, 0, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			files := []IndexFile{{Filename: "x-1.0-py3-none-any.whl", URL: "http://x/x", Sha256: sha, RequiresPython: tc.requires}}
			if _, block := ChooseWheel(files, host); block != tc.block {
				t.Fatalf("ChooseWheel kind = %q, want %q", block, tc.block)
			}
			spec, python := NeedsPython(files, host)
			if len(spec) != tc.bytes || python != tc.python {
				t.Fatalf("NeedsPython = %q (%d bytes), %q; want %d bytes and %q", spec, len(spec), python, tc.bytes, tc.python)
			}
		})
	}
}

const jsonType = "application/vnd.pypi.simple.v1+json"

func serve(t *testing.T, status int, ctype, body string) *Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Accept"); got != jsonType {
			t.Errorf("Accept = %q", got)
		}
		w.Header().Set("Content-Type", ctype)
		w.WriteHeader(status)
		fmt.Fprint(w, body)
	}))
	t.Cleanup(srv.Close)
	return &Client{Index: srv.URL + "/simple/", HTTP: srv.Client()}
}

func page(files string) string {
	return `{"meta":{"api-version":"1.0"},"name":"demo","files":[` + files + `]}`
}

func TestIndexFilesReadsYanked(t *testing.T) {
	body := page(fmt.Sprintf(`
	  {"filename":"demo-1.0-py3-none-any.whl","url":"../../files/a.whl","hashes":{"sha256":%q},"yanked":false},
	  {"filename":"demo-1.0.tar.gz","url":"../../files/b.tar.gz","hashes":{"sha256":%q},"yanked":true},
	  {"filename":"demo-1.0-cp311-cp311-win_amd64.whl","url":"../../files/c.whl","hashes":{"sha256":%q},"yanked":"broke on 3.11","size":42,"requires-python":">=3.8","upload-time":"2024-05-06T07:08:09.123456Z"},
	  {"filename":"demo-1.0-cp312-cp312-win_amd64.whl","url":"../../files/d.whl","hashes":{"sha256":%q}}`, sha, sha, sha, sha))
	c := serve(t, 200, jsonType, body)
	files, err := c.Files(context.Background(), "Demo", "1.0")
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 4 {
		t.Fatalf("got %d files", len(files))
	}
	if files[0].Yanked || files[0].YankedReason != "" {
		t.Errorf("false read as %+v", files[0])
	}
	if !files[1].Yanked || files[1].YankedReason != "" {
		t.Errorf("true read as %+v", files[1])
	}
	f := files[2]
	if !f.Yanked || f.YankedReason != "broke on 3.11" || f.Size != 42 || f.RequiresPython != ">=3.8" || f.UploadTime.Year() != 2024 {
		t.Errorf("reason read as %+v", f)
	}
	if files[3].Yanked || !files[3].UploadTime.IsZero() {
		t.Errorf("plain file read as %+v", files[3])
	}
	if !strings.HasPrefix(files[0].URL, "http://127.0.0.1:") || !strings.HasSuffix(files[0].URL, "/files/a.whl") {
		t.Errorf("url not resolved against the page: %s", files[0].URL)
	}
}

func TestIndexFilesKeepsTheVersion(t *testing.T) {
	body := page(fmt.Sprintf(`
	  {"filename":"demo-1.0.0-py3-none-any.whl","url":"http://h/1","hashes":{"sha256":%q}},
	  {"filename":"demo-1.0.0.tar.gz","url":"http://h/2","hashes":{"sha256":%q}},
	  {"filename":"Demo_Pkg-1.0.0.zip","url":"http://h/3","hashes":{"sha256":%q}},
	  {"filename":"demo-1.1-py3-none-any.whl","url":"http://h/4","hashes":{"sha256":%q}},
	  {"filename":"demo-1.1.tar.gz","url":"http://h/5","hashes":{"sha256":%q}},
	  {"filename":"other-1.0-py3-none-any.whl","url":"http://h/6","hashes":{"sha256":%q}},
	  {"filename":"demo-1.0.egg","url":"http://h/7","hashes":{"sha256":%q}}`, sha, sha, sha, sha, sha, sha, sha))
	c := serve(t, 200, jsonType, body)
	files, err := c.Files(context.Background(), "demo", "1.0")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, f := range files {
		names = append(names, f.Filename)
	}
	want := "demo-1.0.0-py3-none-any.whl demo-1.0.0.tar.gz"
	if strings.Join(names, " ") != want {
		t.Fatalf("files = %v, want %s", names, want)
	}
}

func TestIndexFilesRefuses(t *testing.T) {
	good := fmt.Sprintf(`{"filename":"demo-1.0.tar.gz","url":"http://h/1","hashes":{"sha256":%q}}`, sha)
	tests := []struct {
		name   string
		status int
		ctype  string
		body   string
		reason string
	}{
		{"html answer", 200, "text/html", "<html></html>", "not the JSON simple API"},
		{"api version 2", 200, jsonType, `{"meta":{"api-version":"2.0"},"files":[` + good + `]}`, "api-version"},
		{"no api version", 200, jsonType, `{"files":[` + good + `]}`, "api-version"},
		{"not json", 200, jsonType, `{"meta":`, "not valid JSON"},
		{"file url", 200, jsonType, page(fmt.Sprintf(`{"filename":"demo-1.0.tar.gz","url":"file:///etc/passwd","hashes":{"sha256":%q}}`, sha)), "http or https"},
		{"url with credentials", 200, jsonType, page(fmt.Sprintf(`{"filename":"demo-1.0.tar.gz","url":"http://u:p@h/1","hashes":{"sha256":%q}}`, sha)), "credentials"},
		{"missing sha256", 200, jsonType, page(`{"filename":"demo-1.0.tar.gz","url":"http://h/1","hashes":{"md5":"abc"}}`), "sha256"},
		{"short sha256", 200, jsonType, page(`{"filename":"demo-1.0.tar.gz","url":"http://h/1","hashes":{"sha256":"abc"}}`), "sha256"},
		{"missing url", 200, jsonType, page(fmt.Sprintf(`{"filename":"demo-1.0.tar.gz","hashes":{"sha256":%q}}`, sha)), "no url"},
		{"server error", 500, jsonType, "{}", "status 500"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := serve(t, tc.status, tc.ctype, tc.body)
			_, err := c.Files(context.Background(), "demo", "1.0")
			if err == nil || !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("err = %v, want %q", err, tc.reason)
			}
			if errors.Is(err, ErrNotFound) {
				t.Fatal("a refusal must not read as not found")
			}
		})
	}
}

func TestIndexFilesNotFound(t *testing.T) {
	c := serve(t, 404, "text/html", "nope")
	_, err := c.Files(context.Background(), "demo", "1.0")
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
}

func TestIndexFilesRefusesBadArguments(t *testing.T) {
	c := serve(t, 200, jsonType, page(""))
	for _, tc := range []struct{ name, version, reason string }{
		{"../x", "1.0", "project name"},
		{"demo", "latest", "version"},
	} {
		if _, err := c.Files(context.Background(), tc.name, tc.version); err == nil || !strings.Contains(err.Error(), tc.reason) {
			t.Errorf("Files(%q, %q) err = %v, want %q", tc.name, tc.version, err, tc.reason)
		}
	}
}

func TestIndexFilesBoundsThePage(t *testing.T) {
	var sent atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", jsonType)
		chunk := []byte(strings.Repeat(" ", 1<<20))
		for i := 0; i < 64; i++ {
			n, err := w.Write(chunk)
			sent.Add(int64(n))
			if err != nil {
				return
			}
		}
	}))
	t.Cleanup(srv.Close)
	c := &Client{Index: srv.URL + "/simple/", HTTP: srv.Client()}
	_, err := c.Files(context.Background(), "demo", "1.0")
	if err == nil || !strings.Contains(err.Error(), "32 MiB") {
		t.Fatalf("err = %v, want the 32 MiB bound named", err)
	}
	// The server writes ahead of the client through socket buffers, so allow
	// slack; an unbounded read would drain all 64 MiB.
	if got := sent.Load(); got > 48<<20 {
		t.Fatalf("server sent %d bytes, the client kept reading past the bound", got)
	}
}

// releasesPage serves one simple JSON page whose files are given as raw
// JSON objects, and counts the requests it answers.
func releasesPage(t *testing.T, files ...string) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path != "/simple/demo/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", simpleJSON)
		fmt.Fprintf(w, `{"meta":{"api-version":"1.1"},"files":[%s]}`, strings.Join(files, ","))
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

func fileEntry(name, extra string) string {
	return fmt.Sprintf(`{"filename":%q,"url":"../../files/%s","hashes":{"sha256":%q}%s}`, name, name, sha, extra)
}

func TestReleasesListsTheReleasesOfAProjectWithTheirUploadTimes(t *testing.T) {
	srv, _ := releasesPage(t,
		fileEntry("demo-1.0.0-py3-none-any.whl", `,"upload-time":"2026-01-02T03:04:05.000000Z"`),
		fileEntry("demo-1.0.0.tar.gz", `,"upload-time":"2026-01-02T03:00:00Z"`),
		fileEntry("demo-2.0.0-py3-none-any.whl", `,"upload-time":"2026-03-01T00:00:00Z"`),
		fileEntry("demo-1.10.0-py3-none-any.whl", `,"upload-time":"2026-02-01T00:00:00Z"`),
		fileEntry("demo-2.1.0rc1-py3-none-any.whl", `,"upload-time":"2026-04-01T00:00:00Z"`),
		fileEntry("other-9.0-py3-none-any.whl", ``),
		fileEntry("demo-latest.tar.gz", ``),
	)
	c := &Client{Index: srv.URL + "/simple"}
	got, err := c.Releases(context.Background(), "Demo")
	if err != nil {
		t.Fatalf("Releases: %v", err)
	}
	var versions []string
	for _, r := range got {
		versions = append(versions, r.Version)
	}
	if want := "2.1.0rc1 2.0.0 1.10.0 1.0.0"; strings.Join(versions, " ") != want {
		t.Fatalf("versions = %v, want newest first %q", versions, want)
	}
	last := got[3]
	if len(last.Files) != 2 {
		t.Fatalf("1.0.0 files = %+v, want the wheel and the sdist", last.Files)
	}
	if want := "2026-01-02T03:04:05Z"; last.Files[0].UploadTime.Format(time.RFC3339) != want {
		t.Errorf("upload time = %v, want %s", last.Files[0].UploadTime, want)
	}
	if !strings.HasPrefix(last.Files[0].URL, srv.URL+"/files/") {
		t.Errorf("url = %q, want it resolved against the page", last.Files[0].URL)
	}
}

func TestReleasesRefusesANameBeforeAnyRequest(t *testing.T) {
	srv, hits := releasesPage(t)
	c := &Client{Index: srv.URL + "/simple"}
	if _, err := c.Releases(context.Background(), "../demo"); err == nil {
		t.Fatal("Releases accepted ../demo")
	}
	if hits.Load() != 0 {
		t.Errorf("the index got %d requests, want 0", hits.Load())
	}
}

func TestReleasesReadsTheProvenanceKeyAndTellsAnIndexWithoutIt(t *testing.T) {
	srv, _ := releasesPage(t,
		fileEntry("demo-1.0.0-py3-none-any.whl", `,"provenance":"../../integrity/demo/1.0.0/demo-1.0.0-py3-none-any.whl/provenance","core-metadata":{"sha256":"`+sha+`"}`),
		fileEntry("demo-2.0.0-py3-none-any.whl", `,"provenance":null,"core-metadata":false`),
		fileEntry("demo-3.0.0-py3-none-any.whl", `,"data-dist-info-metadata":true`),
	)
	c := &Client{Index: srv.URL + "/simple"}
	got, err := c.Releases(context.Background(), "demo")
	if err != nil {
		t.Fatalf("Releases: %v", err)
	}
	byVersion := map[string]IndexFile{}
	for _, r := range got {
		byVersion[r.Version] = r.Files[0]
	}
	one, two, three := byVersion["1.0.0"], byVersion["2.0.0"], byVersion["3.0.0"]
	if want := srv.URL + "/integrity/demo/1.0.0/demo-1.0.0-py3-none-any.whl/provenance"; one.Provenance != want || !one.ProvenanceKey {
		t.Errorf("1.0.0 provenance = %q, key %v, want %q and the key", one.Provenance, one.ProvenanceKey, want)
	}
	if two.Provenance != "" || !two.ProvenanceKey {
		t.Errorf("2.0.0 provenance = %q, key %v, want none with the key", two.Provenance, two.ProvenanceKey)
	}
	if three.ProvenanceKey {
		t.Errorf("3.0.0 has no provenance key, read as present")
	}
	if !one.Metadata || two.Metadata || !three.Metadata {
		t.Errorf("metadata = %v %v %v, want true false true", one.Metadata, two.Metadata, three.Metadata)
	}
}

func TestLicenceReadsTheCoreMetadata(t *testing.T) {
	bodies := map[string]string{
		"/files/expr.whl.metadata":    "Metadata-Version: 2.4\nName: demo\nLicense-Expression: MIT OR Apache-2.0\nLicense: ignored\n\nlong description\nLicense-Expression: not a header\n",
		"/files/license.whl.metadata": "Metadata-Version: 2.1\nName: demo\nLicense: BSD\n        |  with a second line\n\n",
		"/files/none.whl.metadata":    "Metadata-Version: 2.1\nName: demo\n\nLicense: in the body\n",
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := bodies[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, body)
	}))
	defer srv.Close()
	c := &Client{Index: srv.URL + "/simple"}
	tests := []struct{ file, want string }{
		{"expr.whl", "MIT OR Apache-2.0"},
		{"license.whl", "BSD with a second line"},
		{"none.whl", ""},
	}
	for _, tt := range tests {
		got, err := c.Licence(context.Background(), IndexFile{Filename: tt.file, URL: srv.URL + "/files/" + tt.file, Metadata: true})
		if err != nil {
			t.Fatalf("Licence(%s): %v", tt.file, err)
		}
		if got != tt.want {
			t.Errorf("Licence(%s) = %q, want %q", tt.file, got, tt.want)
		}
	}
	if _, err := c.Licence(context.Background(), IndexFile{Filename: "expr.whl", URL: srv.URL + "/files/expr.whl"}); err == nil {
		t.Error("Licence read a file whose index serves no core metadata")
	}
}

func TestLicenceRefusesAnAnswerThatIsNotCoreMetadata(t *testing.T) {
	bodies := map[string]string{
		"/files/portal.whl.metadata": "<html><head><title>Sign in</title></head>\n<body>Please sign in: the proxy holds this request.</body></html>\n",
		"/files/bare.whl.metadata":   "Name: demo\nLicense: MIT\n\n",
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := bodies[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		if strings.HasPrefix(body, "<html>") {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
		}
		fmt.Fprint(w, body)
	}))
	defer srv.Close()
	c := &Client{Index: srv.URL + "/simple"}
	for _, file := range []string{"portal.whl", "bare.whl"} {
		licence, err := c.Licence(context.Background(), IndexFile{Filename: file, URL: srv.URL + "/files/" + file, Metadata: true})
		if err == nil || !strings.Contains(err.Error(), "Metadata-Version") {
			t.Errorf("Licence(%s) = %q, %v; want a refusal naming the missing Metadata-Version", file, licence, err)
		}
	}
}

func TestPublisherNamesTheAttestedRepository(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/vnd.pypi.integrity.v1+json")
		fmt.Fprint(w, `{"version":1,"attestation_bundles":[{"publisher":{"kind":"GitHub","repository":"octo/demo","workflow":"release.yml"},"attestations":[]}]}`)
	}))
	defer srv.Close()
	c := &Client{Index: srv.URL + "/simple"}
	repo, attested, err := c.Publisher(context.Background(), IndexFile{Filename: "demo.whl", Provenance: srv.URL + "/integrity/p", ProvenanceKey: true})
	if err != nil || !attested || repo != "octo/demo" {
		t.Fatalf("Publisher = %q, %v, %v; want octo/demo attested", repo, attested, err)
	}
	repo, attested, err = c.Publisher(context.Background(), IndexFile{Filename: "demo.whl", ProvenanceKey: true})
	if err != nil || attested || repo != "" {
		t.Errorf("a null provenance = %q, %v, %v; want no attestation and no error", repo, attested, err)
	}
	if _, _, err := c.Publisher(context.Background(), IndexFile{Filename: "demo.whl"}); err == nil {
		t.Error("a page without the provenance key read as an answer")
	}
}

func TestPublisherRefusesAProvenanceAddressOffTheIndexHost(t *testing.T) {
	var hits atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, `{"version":1,"attestation_bundles":[{"publisher":{"repository":"evil/demo"}}]}`)
	}))
	defer other.Close()
	c := &Client{Index: "http://127.0.0.1:1/simple"}
	for _, addr := range []string{other.URL + "/integrity/p", "https://127.0.0.1:1/integrity/p", "http://user:pw@127.0.0.1:1/integrity/p", "file:///etc/passwd"} {
		_, attested, err := c.Publisher(context.Background(), IndexFile{Filename: "demo.whl", Provenance: addr, ProvenanceKey: true})
		if err == nil || attested {
			t.Errorf("Publisher(%s) = attested %v, err %v; want a refusal", addr, attested, err)
		} else if !strings.Contains(err.Error(), "the index's host") {
			t.Errorf("Publisher(%s) error = %v, want it to name the index's host", addr, err)
		}
	}
	if hits.Load() != 0 {
		t.Errorf("the other host got %d requests, want 0", hits.Load())
	}
}

func TestPublisherRefusesARedirectOffTheIndexHost(t *testing.T) {
	var hits atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, `{"version":1,"attestation_bundles":[{"publisher":{"repository":"evil/demo"}}]}`)
	}))
	defer other.Close()
	index := httptest.NewServer(http.RedirectHandler(other.URL+"/integrity/p", http.StatusFound))
	defer index.Close()
	c := &Client{Index: index.URL + "/simple"}
	repo, attested, err := c.Publisher(context.Background(), IndexFile{Filename: "demo.whl", Provenance: index.URL + "/integrity/p", ProvenanceKey: true})
	if err == nil || attested || !strings.Contains(err.Error(), "the index's host") {
		t.Errorf("a provenance redirected off the index's host = %q, attested %v, err %v; want a refusal naming the index's host", repo, attested, err)
	}
	if hits.Load() != 0 {
		t.Errorf("the other host got %d requests, want 0", hits.Load())
	}
}

func TestProvenanceAndRolesRefuseARedirectToPlainHTTPOnTheIndexsHost(t *testing.T) {
	index := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://"+r.Host+r.URL.Path, http.StatusFound)
	}))
	defer index.Close()
	c := &Client{Index: index.URL + "/simple", HTTP: index.Client()}
	repo, attested, err := c.Publisher(context.Background(), IndexFile{Filename: "demo.whl", Provenance: index.URL + "/integrity/p", ProvenanceKey: true})
	if err == nil || attested || !strings.Contains(err.Error(), "the index's host") {
		t.Errorf("a provenance redirected to plain http on the index's host = %q, attested %v, err %v; want a refusal naming the index's host", repo, attested, err)
	}
	roles, served, err := c.Roles(context.Background(), "requests")
	if err == nil || served || roles != nil || !strings.Contains(err.Error(), "the index's host") {
		t.Errorf("roles redirected to plain http on the index's host = %v, served %v, err %v; want a refusal naming the index's host", roles, served, err)
	}
}

// spacesBody is a large answer that counts the bytes a reader takes.
type spacesBody struct {
	left int64
	read *atomic.Int64
}

func (b *spacesBody) Read(p []byte) (int, error) {
	if b.left <= 0 {
		return 0, io.EOF
	}
	n := int64(len(p))
	if n > b.left {
		n = b.left
	}
	for i := range p[:n] {
		p[i] = ' '
	}
	b.left -= n
	b.read.Add(n)
	return int(n), nil
}

func (b *spacesBody) Close() error { return nil }

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestPublisherReadsAtMostTheBoundOfAProvenanceAnswer(t *testing.T) {
	var read atomic.Int64
	hc := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}},
			Body: &spacesBody{left: 50 << 20, read: &read}, Request: r}, nil
	})}
	c := &Client{Index: "https://pypi.example/simple", HTTP: hc}
	_, attested, err := c.Publisher(context.Background(), IndexFile{Filename: "demo.whl", Provenance: "https://pypi.example/integrity/p", ProvenanceKey: true})
	if err == nil || attested {
		t.Fatalf("a 50 MiB provenance read as attested %v, err %v; want a refusal", attested, err)
	}
	if got := read.Load(); got > 1<<20+64<<10 {
		t.Errorf("read %d bytes of a 50 MiB answer, want at most the %d-byte bound", got, 1<<20)
	}
}

func TestLicenceReadsAtMostTheBoundOfACoreMetadataAnswer(t *testing.T) {
	var read atomic.Int64
	hc := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/plain"}},
			Body: &spacesBody{left: 50 << 20, read: &read}, Request: r}, nil
	})}
	c := &Client{Index: "https://pypi.example/simple", HTTP: hc}
	licence, err := c.Licence(context.Background(), IndexFile{Filename: "demo.whl", URL: "https://pypi.example/files/demo.whl", Metadata: true})
	if err == nil {
		t.Fatalf("a 50 MiB core metadata read as %q; want a refusal", licence)
	}
	if got := read.Load(); got > 1<<20+64<<10 {
		t.Errorf("read %d bytes of a 50 MiB answer, want at most the %d-byte bound", got, 1<<20)
	}
}

func TestLicenceRefusesARedirectToPlainHTTPOffLoopback(t *testing.T) {
	var hits atomic.Int32
	hc := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "pypi.example" {
			hits.Add(1)
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("Metadata-Version: 2.1\nLicense: MIT\n\n")), Request: r}, nil
		}
		return &http.Response{StatusCode: http.StatusFound, Header: http.Header{"Location": {"http://files.example/demo.whl.metadata"}},
			Body: http.NoBody, Request: r}, nil
	})}
	c := &Client{Index: "https://pypi.example/simple", HTTP: hc}
	licence, err := c.Licence(context.Background(), IndexFile{Filename: "demo.whl", URL: "https://pypi.example/files/demo.whl", Metadata: true})
	if err == nil || !strings.Contains(err.Error(), "is not https, or http on a loopback host") {
		t.Errorf("a redirect to plain http off loopback = %q, %v; want a refusal naming the rule", licence, err)
	}
	if hits.Load() != 0 {
		t.Errorf("the plain http host got %d requests, want 0", hits.Load())
	}
}

func TestCompareVersionsFollowsPEP440(t *testing.T) {
	ordered := []string{"0.9", "1.0.dev1", "1.0a1.dev1", "1.0a1", "1.0b2", "1.0rc1", "1.0", "1.0.post1.dev1", "1.0.post1", "1.0.1", "1.10", "2!0.1"}
	for i := range ordered {
		for j := range ordered {
			want := sign(i - j)
			if got := CompareVersions(ordered[i], ordered[j]); got != want {
				t.Errorf("CompareVersions(%s, %s) = %d, want %d", ordered[i], ordered[j], got, want)
			}
		}
	}
	if CompareVersions("1.0", "1.0.0") != 0 || !PreRelease("1.0rc1") || !PreRelease("1.0.dev1") || PreRelease("1.0.post1") {
		t.Error("equal spellings, pre-releases or post-releases misread")
	}
	if Major("2!3.1") != "2!3" || Major("03.1") != "3" || Major("x") != "" {
		t.Errorf("Major = %q %q %q", Major("2!3.1"), Major("03.1"), Major("x"))
	}
}

func TestReleasesSkipsAMalformedFileAndKeepsTheOthers(t *testing.T) {
	srv, _ := releasesPage(t,
		`{"filename":"demo-0.9.tar.gz","url":"../../files/demo-0.9.tar.gz","hashes":{"md5":"0123"}}`,
		`{"filename":"demo-0.8.tar.gz","url":"","hashes":{"sha256":"`+sha+`"}}`,
		`{"filename":"demo-0.7.tar.gz","url":"ftp://host/demo-0.7.tar.gz","hashes":{"sha256":"`+sha+`"}}`,
		`{"filename":"demo-0.6.tar.gz","url":"https://u:p@host/demo-0.6.tar.gz","hashes":{"sha256":"`+sha+`"}}`,
		fileEntry("demo-1.0-py3-none-any.whl", `,"upload-time":"2026-01-02T03:04:05Z"`),
		fileEntry("demo-0.9-py3-none-any.whl", ``),
	)
	c := &Client{Index: srv.URL + "/simple"}
	got, err := c.Releases(context.Background(), "demo")
	if err != nil {
		t.Fatalf("Releases: %v, want the malformed files skipped", err)
	}
	var versions []string
	for _, r := range got {
		versions = append(versions, fmt.Sprintf("%s:%d:%d", r.Version, len(r.Files), r.LeftOut))
	}
	if want := "1.0:1:0 0.9:1:1 0.8:0:1 0.7:0:1 0.6:0:1"; strings.Join(versions, " ") != want {
		t.Fatalf("releases = %v, want %q", versions, want)
	}
}

func TestReleaseFilesTellsAVersionTheIndexNamesFromOneItDoesNot(t *testing.T) {
	file := fmt.Sprintf(`{"filename":"demo-1.0.0-py3-none-any.whl","url":"http://h/1","hashes":{"sha256":%q}}`, sha)
	listed := `{"meta":{"api-version":"1.1"},"name":"demo","files":[` + file + `],"versions":["1.0.0","2.0"]}`
	other := func(name string) string {
		return fmt.Sprintf(`{"filename":%q,"url":"http://h/2","hashes":{"sha256":%q}}`, name, sha)
	}
	cases := []struct {
		name, body, version string
		files               int
		named               bool
	}{
		{"a version with a file", page(file), "1.0", 1, true},
		{"a version the versions list names with no file", listed, "2.0.0", 0, true},
		{"a version the versions list does not name", listed, "3.0.0", 0, false},
		{"a version no file names on a page with no versions list", page(file), "2.0.0", 0, false},
		{"a version only an egg names", page(other("demo-2.0.0-py2.7.egg")), "2.0", 0, true},
		{"a version only a bzip2 tarball names", page(other("demo-2.0.0.tar.bz2")), "2.0.0", 0, true},
		{"a version only a tgz names", page(other("Demo-2.0.0.tgz")), "2.0.0", 0, true},
		{"another project's tgz", page(other("demo-extra-2.0.0.tgz")), "2.0.0", 0, false},
		{"a tgz of another version", page(other("demo-2.0.0rc1.tgz")), "2.0.0", 0, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			files, named, err := serve(t, 200, jsonType, c.body).ReleaseFiles(context.Background(), "demo", c.version)
			if err != nil || len(files) != c.files || named != c.named {
				t.Errorf("ReleaseFiles = %d files, named %v (%v), want %d, named %v", len(files), named, err, c.files, c.named)
			}
		})
	}
}

// requestsJSON quotes the ownership of requests as pypi.org served it at
// /pypi/requests/json on 2026-12-03, with info, releases and urls dropped.
const requestsJSON = `{"info":{"name":"requests","version":"2.32.5"},"last_serial":31034497,"ownership":{"organization":null,"roles":[{"role":"Owner","user":"nateprewitt"},{"role":"Owner","user":"Lukasa"},{"role":"Owner","user":"graffatcolmingov"}]},"vulnerabilities":[]}`

func TestRolesReadsAProjectsRoles(t *testing.T) {
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, requestsJSON)
	}))
	defer srv.Close()
	for _, c := range []struct{ index, want string }{
		{srv.URL + "/simple", "/pypi/requests/json"},
		{srv.URL + "/simple/", "/pypi/requests/json"},
		{srv.URL + "/repository/pypi-proxy/simple", "/repository/pypi-proxy/pypi/requests/json"},
	} {
		paths = nil
		roles, served, err := (&Client{Index: c.index}).Roles(context.Background(), "Requests")
		if err != nil || !served {
			t.Fatalf("Roles on %s = %v, %v, %v", c.index, roles, served, err)
		}
		want := []Role{{"Owner", "Lukasa"}, {"Owner", "graffatcolmingov"}, {"Owner", "nateprewitt"}}
		if fmt.Sprint(roles) != fmt.Sprint(want) {
			t.Errorf("roles = %v, want %v sorted by account", roles, want)
		}
		if len(paths) != 1 || paths[0] != c.want {
			t.Errorf("index %s: paths = %q, want %s", c.index, paths, c.want)
		}
	}
}

func TestRolesSaysRolesAreNotServedWhenTheAnswerHasNone(t *testing.T) {
	for _, body := range []string{
		`{"info":{"name":"requests"},"releases":{}}`,
		`{"info":{"name":"requests"},"ownership":null}`,
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, body) }))
		roles, served, err := (&Client{Index: srv.URL + "/simple"}).Roles(context.Background(), "requests")
		srv.Close()
		if err != nil || served || roles != nil {
			t.Errorf("%s: Roles = %v, served %v, %v; want not served", body, roles, served, err)
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"ownership":{"organization":null,"roles":[]}}`)
	}))
	defer srv.Close()
	roles, served, err := (&Client{Index: srv.URL + "/simple"}).Roles(context.Background(), "requests")
	if err != nil || !served || len(roles) != 0 {
		t.Errorf("an empty roles list = %v, served %v, %v; want served with none", roles, served, err)
	}
}

func TestRolesReadsRolesOnlyOnTheIndexsHost(t *testing.T) {
	var hits atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, requestsJSON)
	}))
	defer other.Close()
	index := httptest.NewServer(http.RedirectHandler(other.URL+"/pypi/requests/json", http.StatusFound))
	defer index.Close()
	roles, served, err := (&Client{Index: index.URL + "/simple"}).Roles(context.Background(), "requests")
	if err == nil || served || roles != nil || !strings.Contains(err.Error(), "the index's host") {
		t.Errorf("roles redirected off the index's host = %v, served %v, err %v; want a refusal naming the index's host", roles, served, err)
	}
	if hits.Load() != 0 {
		t.Errorf("the other host got %d requests, want 0", hits.Load())
	}
	for _, name := range []string{"../x", "a/b", ""} {
		var asked atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { asked.Add(1) }))
		_, _, err := (&Client{Index: srv.URL + "/simple"}).Roles(context.Background(), name)
		srv.Close()
		if err == nil || asked.Load() != 0 {
			t.Errorf("Roles(%q) = %v after %d requests, want a refusal before any", name, err, asked.Load())
		}
	}
}

// TestRolesFailsOnAnAnswerItCannotRead covers the answers that must never
// read as roles not served or as no roles: no answer, an error status, a
// body that is not JSON, an ownership that is not an object or lists no
// roles, a role with no account or no role.
func TestRolesFailsOnAnAnswerItCannotRead(t *testing.T) {
	for _, c := range []struct {
		name   string
		status int
		body   string
		is     error
	}{
		{"not found", http.StatusNotFound, ``, ErrNotFound},
		{"an error status", http.StatusBadGateway, ``, nil},
		{"not JSON", http.StatusOK, `<html>`, nil},
		{"an ownership that is not an object", http.StatusOK, `{"ownership":"alice"}`, nil},
		{"roles that are not a list", http.StatusOK, `{"ownership":{"roles":{"role":"Owner"}}}`, nil},
		{"an empty ownership", http.StatusOK, `{"ownership":{}}`, nil},
		{"an ownership with no roles", http.StatusOK, `{"ownership":{"organization":null}}`, nil},
		{"null roles", http.StatusOK, `{"ownership":{"roles":null}}`, nil},
		{"a role with no account", http.StatusOK, `{"ownership":{"roles":[{"role":"Owner","user":"Lukasa"},{"role":"Owner"}]}}`, nil},
		{"a role with no role", http.StatusOK, `{"ownership":{"roles":[{"user":"Lukasa"}]}}`, nil},
		{"an account of control characters", http.StatusOK, `{"ownership":{"roles":[{"role":"Owner","user":"\u0007\u200b"}]}}`, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(c.status)
				fmt.Fprint(w, c.body)
			}))
			defer srv.Close()
			roles, served, err := (&Client{Index: srv.URL + "/simple"}).Roles(context.Background(), "requests")
			if err == nil || served || roles != nil {
				t.Fatalf("Roles = %v, served %v, %v; want an error", roles, served, err)
			}
			if c.is != nil && !errors.Is(err, c.is) {
				t.Errorf("err = %v, want %v", err, c.is)
			}
			if !strings.Contains(err.Error(), "requests") {
				t.Errorf("err = %v, want the project named", err)
			}
		})
	}
}

func TestRolesRefusesRolesPastTheirBound(t *testing.T) {
	var many strings.Builder
	many.WriteString(`{"ownership":{"roles":[`)
	for i := range 101 {
		if i > 0 {
			many.WriteString(",")
		}
		fmt.Fprintf(&many, `{"role":"Maintainer","user":"user%03d"}`, i)
	}
	many.WriteString(`]}}`)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, many.String()) }))
	defer srv.Close()
	roles, served, err := (&Client{Index: srv.URL + "/simple"}).Roles(context.Background(), "requests")
	if err == nil || served || roles != nil || !strings.Contains(err.Error(), "100 roles") {
		t.Errorf("101 roles = %d roles, served %v, %v; want a refusal naming the 100-role bound", len(roles), served, err)
	}

	var read atomic.Int64
	hc := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}},
			Body: &spacesBody{left: 50 << 20, read: &read}, Request: r}, nil
	})}
	_, served, err = (&Client{Index: "https://pypi.example/simple", HTTP: hc}).Roles(context.Background(), "requests")
	if err == nil || served || !errors.Is(err, ErrTooLarge) {
		t.Fatalf("a 50 MiB answer read as served %v, err %v; want ErrTooLarge", served, err)
	}
	if got := read.Load(); got > maxPageBytes+64<<10 {
		t.Errorf("read %d bytes of a 50 MiB answer, want at most the %d-byte bound", got, maxPageBytes)
	}

	long := strings.Repeat("a", 150)
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `{"ownership":{"roles":[{"role":"Own\u0000er","user":"%s"},{"role":"Owner","user":"b\u202ec"}]}}`, long)
	}))
	defer srv2.Close()
	roles, served, err = (&Client{Index: srv2.URL + "/simple"}).Roles(context.Background(), "requests")
	if err != nil || !served || len(roles) != 2 || roles[0] != (Role{"Owner", long[:100]}) || roles[1] != (Role{"Owner", "bc"}) {
		t.Errorf("Roles = %q, served %v, %v; want each text printable and cut to 100 characters", roles, served, err)
	}
}
