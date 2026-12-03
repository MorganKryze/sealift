package npm

import (
	"bytes"
	"context"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func sriOf(data []byte) string {
	sum := sha512.Sum512(data)
	return "sha512-" + base64.StdEncoding.EncodeToString(sum[:])
}

func testClient(url string) *Client {
	return &Client{Registry: url, Backoff: func(int) time.Duration { return 0 }}
}

func TestPackument(t *testing.T) {
	const doc = `{
	  "name": "@scope/pkg",
	  "versions": {
	    "1.0.0": {"version": "1.0.0", "engines": ["node >= 0.4"], "deprecated": false, "_npmUser": {"name": "alice"}},
	    "2.0.0": {"version": "2.0.0", "engines": {"node": ">=18"}, "deprecated": "use 3.x",
	              "scripts": {"postinstall": "node setup.js"}, "peerDependencies": {"react": "^19.0.0"},
	              "dist": {"integrity": "sha512-AA==", "attestations": {"url": "https://registry.npmjs.org/-/npm/v1/attestations/x"}}}
	  },
	  "time": {"created": "2024-01-01T00:00:00.000Z", "1.0.0": "2024-01-02T00:00:00.000Z", "unpublished": {"time": "2024-02-01"}}
	}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.EscapedPath() != "/@scope%2Fpkg" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(doc))
	}))
	defer srv.Close()

	p, err := testClient(srv.URL).Packument(context.Background(), "@scope/pkg")
	if err != nil {
		t.Fatal(err)
	}
	v1, v2 := p.Versions["1.0.0"], p.Versions["2.0.0"]
	if len(v1.Engines) != 0 || v1.Deprecated != "" || v1.NPMUser.Name != "alice" || v1.HasInstallScript() || v1.HasProvenance() {
		t.Errorf("1.0.0 = %+v", v1)
	}
	if v2.Engines["node"] != ">=18" || v2.Deprecated != "use 3.x" || !v2.HasInstallScript() || !v2.HasProvenance() || v2.PeerDependencies["react"] != "^19.0.0" {
		t.Errorf("2.0.0 = %+v", v2)
	}
	if at, ok := p.Published("1.0.0"); !ok || !at.Equal(time.Date(2024, 1, 2, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("Published(1.0.0) = %v, %v", at, ok)
	}
	if _, ok := p.Published("2.0.0"); ok {
		t.Error("Published(2.0.0) found a time that does not exist")
	}

	if _, err := testClient(srv.URL).Packument(context.Background(), "missing"); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing package: err = %v, want ErrNotFound", err)
	}
}

// TestPackumentRefusesADocumentOverTheBound serves a valid packument padded
// with whitespace: at the bound it decodes, one byte over it is refused, with
// the package and the bound named and no retry, so the analysis never works
// from a document cut short.
func TestPackumentRefusesADocumentOverTheBound(t *testing.T) {
	const doc = `{"name": "big", "versions": {"1.0.0": {"version": "1.0.0"}}}`
	for _, c := range []struct {
		name string
		size int
		ok   bool
	}{
		{"at the bound", maxPackument, true},
		{"one byte over", maxPackument + 1, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				calls.Add(1)
				_, _ = w.Write([]byte(doc))
				pad := bytes.Repeat([]byte(" "), 1<<20)
				for left := c.size - len(doc); left > 0; left -= len(pad) {
					if _, err := w.Write(pad[:min(left, len(pad))]); err != nil {
						return
					}
				}
			}))
			defer srv.Close()

			p, err := testClient(srv.URL).Packument(context.Background(), "big")
			if c.ok {
				if err != nil || p.Versions["1.0.0"].Version != "1.0.0" {
					t.Fatalf("Packument = %+v, %v", p, err)
				}
				return
			}
			if err == nil {
				t.Fatalf("Packument read a %d-byte document, over the %d-byte bound", c.size, maxPackument)
			}
			if !strings.Contains(err.Error(), "big") || !strings.Contains(err.Error(), "256 MiB") {
				t.Errorf("err = %v, want the package and the bound named", err)
			}
			if p.Name != "" || p.Versions != nil {
				t.Errorf("Packument returned %+v beside its error", p)
			}
			if n := calls.Load(); n != 1 {
				t.Errorf("registry asked %d times, want 1: an oversized document does not shrink on retry", n)
			}
		})
	}
}

func TestEnginesKeepsTheStringValues(t *testing.T) {
	for _, tc := range []struct {
		name string
		doc  string
		want Engines
	}{
		{name: "all strings", doc: `{"node": ">=18", "npm": ">=9"}`, want: Engines{"node": ">=18", "npm": ">=9"}},
		{name: "one value is a number", doc: `{"node": ">=18", "npm": 7}`, want: Engines{"node": ">=18"}},
		{name: "node is a number", doc: `{"node": 18, "npm": ">=9"}`, want: Engines{"node": "not a string: 18", "npm": ">=9"}},
		{name: "node is an object", doc: `{"node": {"min": 18}}`, want: Engines{"node": `not a string: {"min":18}`}},
		{name: "node is an array", doc: `{"node": [">=18"]}`, want: Engines{"node": `not a string: [">=18"]`}},
		{name: "long node value is cut", doc: `{"node": [` + strings.Repeat(`1,`, 100) + `1]}`, want: Engines{"node": "not a string: [" + strings.Repeat("1,", 31) + "1"}},
		{name: "node is null", doc: `{"node": null, "npm": ">=9"}`, want: Engines{"node": "", "npm": ">=9"}},
		{name: "node is 0", doc: `{"node": 0, "npm": ">=9"}`, want: Engines{"npm": ">=9"}},
		{name: "node is false", doc: `{"node": false}`, want: Engines{}},
		{name: "only value is not a string", doc: `{"npm": {"min": 9}}`, want: Engines{}},
		{name: "array", doc: `["node >= 0.4"]`, want: nil},
		{name: "null", doc: `null`, want: nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var e Engines
			if err := json.Unmarshal([]byte(tc.doc), &e); err != nil {
				t.Fatalf("Unmarshal: %v", err)
			}
			if len(e) != len(tc.want) || (len(e) > 0 && !reflect.DeepEqual(e, tc.want)) {
				t.Errorf("Engines = %#v, want %#v", e, tc.want)
			}
		})
	}
}

// pnpm 10 reads an engines.node that is not a string, other than 0 or false,
// as a range no Node satisfies, so the decoded value must fail SatisfiesNode
// for any target, including the number it was written as.
func TestEnginesNodeThatIsNotAStringSatisfiesNoNode(t *testing.T) {
	for _, doc := range []string{`{"node": 18}`, `{"node": 18.1}`, `{"node": {"x": 1}}`, `{"node": [">=18"]}`, `{"node": true}`} {
		var e Engines
		if err := json.Unmarshal([]byte(doc), &e); err != nil {
			t.Fatalf("%s: Unmarshal: %v", doc, err)
		}
		for _, node := range []string{"18.0.0", "18.1.0", "22.17.1"} {
			if ok, _ := SatisfiesNode(e["node"], node); ok {
				t.Errorf("%s: engines.node %q satisfies Node %s", doc, e["node"], node)
			}
		}
	}
}

func TestDownloadFile(t *testing.T) {
	tarball := []byte("tarball bytes")
	for _, tc := range []struct {
		name      string
		failures  int // 503 responses before the real one
		body      []byte
		status    int
		wantErr   error
		wantCalls int32
	}{
		{name: "first try", body: tarball, status: http.StatusOK, wantCalls: 1},
		{name: "retries then succeeds", failures: 2, body: tarball, status: http.StatusOK, wantCalls: 3},
		{name: "gives up", failures: 5, body: tarball, status: http.StatusOK, wantErr: errors.New("any"), wantCalls: 3},
		{name: "integrity mismatch", body: []byte("tampered"), status: http.StatusOK, wantErr: ErrIntegrity, wantCalls: 1},
		{name: "not found", status: http.StatusNotFound, wantErr: ErrNotFound, wantCalls: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n := calls.Add(1)
				if r.URL.Path != "/demo/-/demo-1.0.0.tgz" {
					t.Errorf("path = %s", r.URL.Path)
				}
				if int(n) <= tc.failures {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write(tc.body)
			}))
			defer srv.Close()

			path := filepath.Join(t.TempDir(), "demo-1.0.0.tgz")
			sha512Hex, err := testClient(srv.URL).DownloadFile(context.Background(), "demo", "1.0.0", sriOf(tarball), path)
			if calls.Load() != tc.wantCalls {
				t.Errorf("calls = %d, want %d", calls.Load(), tc.wantCalls)
			}
			if _, statErr := os.Stat(path + ".part"); !os.IsNotExist(statErr) {
				t.Error(".part file left behind")
			}
			if tc.wantErr == nil {
				if err != nil {
					t.Fatal(err)
				}
				got, _ := os.ReadFile(path)
				if string(got) != string(tarball) {
					t.Errorf("file = %q", got)
				}
				sum := sha512.Sum512(tarball)
				if want := hex.EncodeToString(sum[:]); sha512Hex != want {
					t.Errorf("sha512 = %q, want %q", sha512Hex, want)
				}
				return
			}
			if sha512Hex != "" {
				t.Errorf("sha512 = %q, want empty on error", sha512Hex)
			}
			if err == nil {
				t.Fatal("want an error")
			}
			if (errors.Is(tc.wantErr, ErrIntegrity) || errors.Is(tc.wantErr, ErrNotFound)) && !errors.Is(err, tc.wantErr) {
				t.Errorf("err = %v, want %v", err, tc.wantErr)
			}
			if _, statErr := os.Stat(path); !os.IsNotExist(statErr) {
				t.Error("file exists after a failed download")
			}
		})
	}
}

func TestParseIntegrityPicksTheStrongestHash(t *testing.T) {
	sha1Sum := base64.StdEncoding.EncodeToString(make([]byte, 20))
	sha512Sum := base64.StdEncoding.EncodeToString(make([]byte, 64))
	tests := []struct {
		name, sri string
		size      int
	}{
		{"sha512 alone", "sha512-" + sha512Sum, 64},
		{"sha1 alone", "sha1-" + sha1Sum, 20},
		{"sha1 first", "sha1-" + sha1Sum + " sha512-" + sha512Sum, 64},
		{"sha512 first", "sha512-" + sha512Sum + " sha1-" + sha1Sum, 64},
		{"sha384 beside sha512", "sha384-AAAA sha512-" + sha512Sum, 64},
		{"an option after the digest", "sha1-" + sha1Sum + "?x=1 sha512-" + sha512Sum + "?x=1", 64},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			newHash, sum, err := ParseIntegrity(tt.sri)
			if err != nil {
				t.Fatalf("ParseIntegrity: %v", err)
			}
			if newHash().Size() != tt.size || len(sum) != tt.size {
				t.Errorf("hash size = %d, digest = %d bytes, want %d", newHash().Size(), len(sum), tt.size)
			}
		})
	}
}

func TestParseIntegrityRejects(t *testing.T) {
	sha1Sum := base64.StdEncoding.EncodeToString(make([]byte, 20))
	for _, sri := range []string{
		"", "sha512", "md5-AA==", "sha512-not base64!",
		"sha512-", "sha512-AAAA", "sha1-AAAA",
		"sha1-" + sha1Sum + " sha512-",
		"sha1-" + sha1Sum + " sha512-!!!!",
		"sha384-AAAA sha1-" + sha1Sum,
		"SHA512-AAAA sha1-" + sha1Sum,
	} {
		if _, _, err := ParseIntegrity(sri); err == nil {
			t.Errorf("ParseIntegrity(%q): want an error", sri)
		}
	}
}

// TestDownloadFileWritesThroughNoLink plants a link at the .part path, as
// another account that writes the directory could: the download must not
// write the tarball into the link's target.
func TestDownloadFileWritesThroughNoLink(t *testing.T) {
	tarball := []byte("tarball bytes")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(tarball)
	}))
	defer srv.Close()

	dir := t.TempDir()
	victim := filepath.Join(t.TempDir(), "signing-key.pem")
	if err := os.WriteFile(victim, []byte("victim"), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "demo-1.0.0.tgz")
	if err := os.Symlink(victim, path+".part"); err != nil {
		t.Fatal(err)
	}
	if _, err := testClient(srv.URL).DownloadFile(context.Background(), "demo", "1.0.0", sriOf(tarball), path); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(victim); string(got) != "victim" {
		t.Errorf("the link's target now holds %q", got)
	}
	if got, _ := os.ReadFile(path); string(got) != string(tarball) {
		t.Errorf("file = %q", got)
	}
}

// TestDownloadFileRefusesATarballOverTheBound lowers the bound so the test
// stays small: a body one byte over it fails once, names the package and
// leaves no file behind.
func TestDownloadFileRefusesATarballOverTheBound(t *testing.T) {
	defer func(old int64) { maxTarball = old }(maxTarball)
	maxTarball = 16
	for _, c := range []struct {
		name string
		size int64
		ok   bool
	}{
		{"at the bound", maxTarball, true},
		{"one byte over", maxTarball + 1, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			body := bytes.Repeat([]byte("x"), int(c.size))
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				calls.Add(1)
				_, _ = w.Write(body)
			}))
			defer srv.Close()
			path := filepath.Join(t.TempDir(), "demo-1.0.0.tgz")
			_, err := testClient(srv.URL).DownloadFile(context.Background(), "demo", "1.0.0", sriOf(body), path)
			if c.ok {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "demo@1.0.0") || !strings.Contains(err.Error(), "16 bytes") {
				t.Fatalf("err = %v, want a refusal naming demo@1.0.0 and the bound", err)
			}
			if calls.Load() != 1 {
				t.Errorf("calls = %d, want 1: the registry would send the same tarball", calls.Load())
			}
			for _, p := range []string{path, path + ".part"} {
				if _, statErr := os.Stat(p); !os.IsNotExist(statErr) {
					t.Errorf("%s left behind", p)
				}
			}
		})
	}
}

// A registry URL may carry the credentials a mirror needs; a failed
// download's error ends up in a job's stored cause and in the server log,
// so it must name the registry without them.
func TestDownloadErrorNamesNoRegistryCredentials(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	withCreds := strings.Replace(srv.URL, "http://", "http://alice:s3cret@", 1)
	path := filepath.Join(t.TempDir(), "demo.tgz")

	_, err := testClient(withCreds).DownloadFile(context.Background(), "demo", "1.0.0", sriOf([]byte("x")), path)
	if err == nil {
		t.Fatal("DownloadFile: want an error from a 503")
	}
	if strings.Contains(err.Error(), "s3cret") || strings.Contains(err.Error(), "alice") {
		t.Errorf("error %q names the registry credentials", err)
	}
	if !strings.Contains(err.Error(), "503") {
		t.Errorf("error %q lacks the status", err)
	}
}

func TestVersionMetaReadsTheLicenceAsTheRegistryStatesIt(t *testing.T) {
	tests := []struct {
		name, doc, want string
	}{
		{"a string", `{"license": "MIT"}`, "MIT"},
		{"an expression of five identifiers", `{"license": "(MIT OR Apache-2.0) AND BSD-3-Clause AND ISC AND 0BSD"}`, "(MIT OR Apache-2.0) AND BSD-3-Clause AND ISC AND 0BSD"},
		{"the old object form", `{"license": {"type": "BSD-2-Clause", "url": "https://example.com/l"}}`, "BSD-2-Clause"},
		{"absent", `{}`, ""},
		{"null", `{"license": null}`, ""},
		{"a number", `{"license": 3}`, ""},
		{"the legacy licenses array", `{"licenses": [{"type": "MIT", "url": "u"}, {"type": "Apache-2.0"}]}`, "MIT OR Apache-2.0"},
		{"an array under license", `{"license": ["MIT", {"type": "ISC"}]}`, "MIT OR ISC"},
		{"an array of one", `{"licenses": [{"type": "BSD-3-Clause"}]}`, "BSD-3-Clause"},
		{"an empty array", `{"licenses": []}`, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var v VersionMeta
			if err := json.Unmarshal([]byte(tt.doc), &v); err != nil {
				t.Fatalf("decode: %v", err)
			}
			if got := v.Licence(); got != tt.want {
				t.Errorf("Licence() = %q, want %q", got, tt.want)
			}
		})
	}
}

// TestPackumentReadsAVersionsDependencies quotes chokidar 3.6.0 as
// registry.npmjs.org served it on 2026-12-03; a value that is not a range
// and the array some old packages publish decode to no range.
func TestPackumentReadsAVersionsDependencies(t *testing.T) {
	const doc = `{"name": "chokidar", "versions": {
	  "3.6.0": {"version": "3.6.0",
	    "dependencies": {"braces":"~3.0.2","is-glob":"~4.0.1","anymatch":"~3.1.2","readdirp":"~3.6.0","glob-parent":"~5.1.2","is-binary-path":"~2.1.0","normalize-path":"~3.0.0"},
	    "optionalDependencies": {"fsevents":"~2.3.2"}},
	  "0.1.0": {"version": "0.1.0", "dependencies": [], "optionalDependencies": {"a": 1, "b": "^1.0.0"}},
	  "0.0.1": {"version": "0.0.1", "dependencies": null, "optionalDependencies": null}
	}}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(doc))
	}))
	defer srv.Close()

	p, err := testClient(srv.URL).Packument(context.Background(), "chokidar")
	if err != nil {
		t.Fatal(err)
	}
	v := p.Versions["3.6.0"]
	if len(v.Dependencies) != 7 || v.Dependencies["readdirp"] != "~3.6.0" || v.Dependencies["normalize-path"] != "~3.0.0" {
		t.Errorf("3.6.0 dependencies = %v", v.Dependencies)
	}
	if !reflect.DeepEqual(map[string]string(v.OptionalDependencies), map[string]string{"fsevents": "~2.3.2"}) {
		t.Errorf("3.6.0 optional dependencies = %v", v.OptionalDependencies)
	}
	old := p.Versions["0.1.0"]
	if len(old.Dependencies) != 0 || !reflect.DeepEqual(map[string]string(old.OptionalDependencies), map[string]string{"b": "^1.0.0"}) {
		t.Errorf("0.1.0 = %v, %v; want no dependencies and b only", old.Dependencies, old.OptionalDependencies)
	}
	if v := p.Versions["0.0.1"]; len(v.Dependencies) != 0 || len(v.OptionalDependencies) != 0 {
		t.Errorf("0.0.1 = %v, %v; want none", v.Dependencies, v.OptionalDependencies)
	}
}

// TestPackumentCreatedDatesAPackageFromTimeCreatedElseItsFirstVersion quotes
// chokidar's time.created as registry.npmjs.org served it on 2026-12-03.
func TestPackumentCreatedDatesAPackageFromTimeCreatedElseItsFirstVersion(t *testing.T) {
	versions := map[string]VersionMeta{"0.1.0": {}, "3.6.0": {}}
	for _, c := range []struct {
		name string
		time string
		want time.Time
		ok   bool
	}{
		{"time.created", `{"created":"2012-04-26T01:32:10.158Z","modified":"2026-11-05T00:20:43.166Z","0.1.0":"2012-04-26T01:32:11.000Z","3.6.0":"2024-02-06T22:57:34.159Z"}`,
			time.Date(2012, 4, 26, 1, 32, 10, 158e6, time.UTC), true},
		{"the earliest dated version", `{"modified":"2011-01-01T00:00:00.000Z","3.6.0":"2024-02-06T22:57:34.159Z","0.1.0":"2012-04-26T01:32:11.000Z","9.9.9":"2001-01-01T00:00:00.000Z"}`,
			time.Date(2012, 4, 26, 1, 32, 11, 0, time.UTC), true},
		{"an unreadable created", `{"created":{"at":1},"3.6.0":"2024-02-06T22:57:34.159Z"}`,
			time.Date(2024, 2, 6, 22, 57, 34, 159e6, time.UTC), true},
		{"no date at all", `{"modified":"2026-11-05T00:20:43.166Z"}`, time.Time{}, false},
		{"a null created", `{"created":null,"3.6.0":"2024-02-06T22:57:34.159Z"}`,
			time.Date(2024, 2, 6, 22, 57, 34, 159e6, time.UTC), true},
		{"a null version date", `{"0.1.0":null,"3.6.0":"2024-02-06T22:57:34.159Z"}`,
			time.Date(2024, 2, 6, 22, 57, 34, 159e6, time.UTC), true},
		{"null dates only", `{"created":null,"0.1.0":null}`, time.Time{}, false},
		{"a zero created", `{"created":"0001-01-01T00:00:00Z","3.6.0":"2024-02-06T22:57:34.159Z"}`,
			time.Date(2024, 2, 6, 22, 57, 34, 159e6, time.UTC), true},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := Packument{Versions: versions}
			if err := json.Unmarshal([]byte(c.time), &p.Time); err != nil {
				t.Fatal(err)
			}
			got, ok := p.Created()
			if ok != c.ok || !got.Equal(c.want) {
				t.Errorf("Created() = %v, %v; want %v, %v", got, ok, c.want, c.ok)
			}
		})
	}
}
