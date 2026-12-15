package jobs

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/MorganKryze/sealift/archive"
	"github.com/MorganKryze/sealift/internal/osv"
	"github.com/MorganKryze/sealift/internal/piptest"
	"github.com/MorganKryze/sealift/internal/policy"
	"github.com/MorganKryze/sealift/internal/report"
	"github.com/MorganKryze/sealift/internal/store"
	"github.com/MorganKryze/sealift/npm"
	"github.com/MorganKryze/sealift/pip"
	"github.com/MorganKryze/sealift/rank"
)

// --- test helpers ---

type tarFile struct {
	name, body string
}

func makeTarball(t *testing.T, files ...tarFile) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, f := range files {
		hdr := &tar.Header{Name: f.name, Mode: 0o644, Size: int64(len(f.body)), Typeflag: tar.TypeReg, ModTime: time.Unix(1, 0)}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(f.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func sriOf(data []byte) string {
	sum := sha512.Sum512(data)
	return "sha512-" + base64.StdEncoding.EncodeToString(sum[:])
}

func writeLockfile(t *testing.T, path string, pkgs ...npm.LockPackage) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o770); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	b.WriteString("lockfileVersion: '9.0'\npackages:\n")
	for _, p := range pkgs {
		// The key is quoted: pnpm keys starting with "@" (scoped packages)
		// are not valid unquoted YAML plain scalars.
		fmt.Fprintf(&b, "  \"%s@%s\":\n    resolution: {integrity: %s}\n", p.Name, p.Version, p.Integrity)
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o664); err != nil {
		t.Fatal(err)
	}
}

// exportFakeTrivy writes canned reports instead of running the real binary.
type exportFakeTrivy struct {
	scanJSON string
}

func (f *exportFakeTrivy) ScanSBOM(_ context.Context, _, outPath string) (string, error) {
	return "", os.WriteFile(outPath, []byte(f.scanJSON), 0o664)
}

func (f *exportFakeTrivy) ConvertToCycloneDX(_ context.Context, _, outPath string) (string, error) {
	return "", os.WriteFile(outPath, []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6"}`), 0o664)
}

func (f *exportFakeTrivy) UpdateDB(_ context.Context) (string, error) { return "", nil }

const candidatesTrivyJSON = `{
  "SchemaVersion": 2,
  "Results": [{"Vulnerabilities": [
    {"VulnerabilityID": "CVE-WIDGET-OLD", "PkgName": "widgets", "InstalledVersion": "1.0.0", "FixedVersion": "1.1.0", "Severity": "HIGH", "Title": "widgets bug"},
    {"VulnerabilityID": "CVE-GADGET-SHARED", "PkgName": "@scope/gadget", "InstalledVersion": "2.0.0", "Severity": "CRITICAL", "Title": "gadget shared bug"},
    {"VulnerabilityID": "CVE-GADGET-SHARED", "PkgName": "@scope/gadget", "InstalledVersion": "2.1.0", "Severity": "CRITICAL", "Title": "gadget shared bug"},
    {"VulnerabilityID": "CVE-GADGET-NEW", "PkgName": "@scope/gadget", "InstalledVersion": "2.1.0", "Severity": "MEDIUM", "Title": "gadget new bug"},
    {"VulnerabilityID": "CVE-GADGET-OTHER", "PkgName": "@scope/gadget", "InstalledVersion": "2.2.0", "Severity": "MEDIUM", "Title": "gadget other bug"}
  ]}]
}`

const exportScanJSON = `{
  "SchemaVersion": 2,
  "Results": [{"Vulnerabilities": [
    {"VulnerabilityID": "CVE-GADGET-SHARED", "PkgName": "@scope/gadget", "InstalledVersion": "2.1.0", "Severity": "CRITICAL", "Title": "gadget shared bug"}
  ]}]
}`

// testHarness builds a project, an analysis directory and a registry
// serving real tarballs for widgets@1.1.0 (no publishConfig), @scope/gadget
// (with publishConfig) at 2.0.0, 2.1.0 and 2.2.0, and helper@3.0.0 (no
// publishConfig, project only). @scope/gadget has two candidates so a test
// can select both at once: a dependency may select any subset of its
// current version and its candidates, not just one.
type testHarness struct {
	t        *testing.T
	store    *store.Store
	registry *httptest.Server
	root     string
	requests atomic.Int32 // every tarball request the registry served, across the harness's lifetime
	onFetch  func()       // called on every tarball request, before it is served
	widgets  []byte
	gadget20 []byte
	gadget21 []byte
	gadget22 []byte
	helper   []byte
	extra    map[string][]byte // more tarballs by request path, set before the first request
	mu       sync.Mutex
	paths    []string // every path the registry was asked, in order
}

func newTestHarness(t *testing.T) *testHarness {
	t.Helper()
	h := &testHarness{t: t}
	h.widgets = makeTarball(t, tarFile{"package/package.json", `{"name":"widgets","version":"1.1.0"}`})
	h.gadget20 = makeTarball(t, tarFile{"package/package.json", `{"name":"@scope/gadget","version":"2.0.0","publishConfig":{"access":"public"}}`})
	h.gadget21 = makeTarball(t, tarFile{"package/package.json", `{"name":"@scope/gadget","version":"2.1.0","publishConfig":{"access":"public"}}`})
	h.gadget22 = makeTarball(t, tarFile{"package/package.json", `{"name":"@scope/gadget","version":"2.2.0","publishConfig":{"access":"public"}}`})
	h.helper = makeTarball(t, tarFile{"package/package.json", `{"name":"helper","version":"3.0.0"}`})

	h.registry = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.requests.Add(1)
		h.mu.Lock()
		h.paths = append(h.paths, r.URL.Path)
		h.mu.Unlock()
		if h.onFetch != nil {
			h.onFetch()
		}
		switch r.URL.Path {
		case "/widgets/-/widgets-1.1.0.tgz":
			_, _ = w.Write(h.widgets)
		case "/@scope/gadget/-/gadget-2.1.0.tgz":
			_, _ = w.Write(h.gadget21)
		case "/@scope/gadget/-/gadget-2.2.0.tgz":
			_, _ = w.Write(h.gadget22)
		case "/helper/-/helper-3.0.0.tgz":
			_, _ = w.Write(h.helper)
		default:
			if body, ok := h.extra[r.URL.Path]; ok {
				_, _ = w.Write(body)
				return
			}
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(h.registry.Close)

	root := t.TempDir()
	st, err := store.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	h.store = st
	h.root = root
	return h
}

// buildAnalysis writes a fake analyses/<id> directory with the lockfiles
// and Trivy report an export reads.
func (h *testHarness) buildAnalysis(analysisDir string) {
	writeLockfile(h.t, filepath.Join(analysisDir, "candidates", "widgets@1.0.0", "pnpm-lock.yaml"),
		npm.LockPackage{Name: "widgets", Version: "1.0.0", Integrity: sriOf([]byte("widgets-1.0.0"))})
	writeLockfile(h.t, filepath.Join(analysisDir, "candidates", "widgets@1.1.0", "pnpm-lock.yaml"),
		npm.LockPackage{Name: "widgets", Version: "1.1.0", Integrity: sriOf(h.widgets)})
	writeLockfile(h.t, filepath.Join(analysisDir, "candidates", "@scope", "gadget@2.0.0", "pnpm-lock.yaml"),
		npm.LockPackage{Name: "@scope/gadget", Version: "2.0.0", Integrity: sriOf(h.gadget20)})
	writeLockfile(h.t, filepath.Join(analysisDir, "candidates", "@scope", "gadget@2.1.0", "pnpm-lock.yaml"),
		npm.LockPackage{Name: "@scope/gadget", Version: "2.1.0", Integrity: sriOf(h.gadget21)})
	writeLockfile(h.t, filepath.Join(analysisDir, "candidates", "@scope", "gadget@2.2.0", "pnpm-lock.yaml"),
		npm.LockPackage{Name: "@scope/gadget", Version: "2.2.0", Integrity: sriOf(h.gadget22)})
	writeLockfile(h.t, filepath.Join(analysisDir, "project", "pnpm-lock.yaml"),
		npm.LockPackage{Name: "helper", Version: "3.0.0", Integrity: sriOf(h.helper)})

	if err := os.WriteFile(filepath.Join(analysisDir, "candidates.trivy.json"), []byte(candidatesTrivyJSON), 0o664); err != nil {
		h.t.Fatal(err)
	}
	status := analysisStatus{CreatedAt: time.Date(2026, 9, 10, 8, 0, 0, 0, time.UTC), TrivyVersion: "0.72.0", TrivyDBDate: time.Date(2026, 9, 9, 0, 0, 0, 0, time.UTC)}
	data, _ := json.Marshal(status)
	if err := os.WriteFile(filepath.Join(analysisDir, "status.json"), data, 0o664); err != nil {
		h.t.Fatal(err)
	}
}

func (h *testHarness) result() Result {
	return Result{
		Before: Vector{1, 1, 0, 0, 0},
		After:  &Vector{1, 0, 1, 0, 0},
		Dependencies: []DependencyResult{
			{
				Name: "widgets", Current: "1.0.0", Best: "1.1.0", Vector: Vector{0, 1, 0, 0, 0},
				Candidates: []Candidate{{Version: "1.1.0", Vector: Vector{0, 0, 0, 0, 0}, Key: true, Resolved: true}},
			},
			{
				Name: "@scope/gadget", Current: "2.0.0", Best: "2.2.0", Vector: Vector{1, 0, 0, 0, 0},
				Candidates: []Candidate{
					{
						Version: "2.1.0", Vector: Vector{1, 0, 1, 0, 0}, Key: true, Resolved: true,
						Signals: []Signal{{Name: "install-script-added", Evidence: "adds a postinstall script", Blocking: false}},
					},
					{
						Version: "2.2.0", Vector: Vector{0, 0, 1, 0, 0}, Key: true, Resolved: true,
						Signals: []Signal{{Name: "publisher-changed", Evidence: "published by someone else", Blocking: false}},
					},
				},
			},
		},
	}
}

func (h *testHarness) newExport(t *testing.T, analysisDir, exportDir string, includeProject bool) *Export {
	t.Helper()
	return &Export{
		Store:    h.store,
		Registry: &npm.Client{Registry: h.registry.URL, Backoff: func(int) time.Duration { return 0 }},
		Trivy:    &exportFakeTrivy{scanJSON: exportScanJSON},
		Project:  store.Project{ID: "demo", Name: "demo", Target: store.Target{OS: "linux", CPU: "x64", Libc: "glibc", Node: "22.17.1", PnpmVer: "10.34.5"}},
		Settings: store.Settings{DownloadParallelism: 4, ResolveParallelism: 2},
		OSV:      quietOSV(t),
		Analysis: AnalysisRef{ID: "20260910T080000Z", Dir: analysisDir, Result: h.result()},
		// @scope/gadget selects two versions at once, so a version that
		// breaks the build is not the only one already sitting in Nexus.
		Request: ExportRequest{Selection: map[string][]string{"widgets": {"1.1.0"}, "@scope/gadget": {"2.1.0", "2.2.0"}}, IncludeProject: includeProject},
		Dir:     exportDir,
		ID:      "20260917T101502Z",
	}
}

func noopEmit(Event) {}

// The summary's After row and remaining list describe the scan of the set
// exported, not the analysis' own picks, whatever the analysis measured.
func TestExportSummaryPrintsTheExportedScan(t *testing.T) {
	h := newTestHarness(t)
	analysisDir := filepath.Join(t.TempDir(), "analyses", "20260910T080000Z")
	h.buildAnalysis(analysisDir)
	exportDir := filepath.Join(t.TempDir(), "exports", "20260917T101502Z.tmp")
	exp := h.newExport(t, analysisDir, exportDir, true)
	exp.Analysis.Result.After = &Vector{7, 7, 7, 7, 7}
	// CVE-TWICE sits on two packages and counts once; CVE-MIXED is high on
	// one package and medium on another, and the high one wins.
	exp.Trivy = &exportFakeTrivy{scanJSON: `{
  "SchemaVersion": 2,
  "Results": [{"Vulnerabilities": [
    {"VulnerabilityID": "CVE-TWICE", "PkgName": "widgets", "InstalledVersion": "1.1.0", "Severity": "CRITICAL", "Title": "t"},
    {"VulnerabilityID": "CVE-TWICE", "PkgName": "helper", "InstalledVersion": "3.0.0", "Severity": "CRITICAL", "Title": "t"},
    {"VulnerabilityID": "CVE-MIXED", "PkgName": "widgets", "InstalledVersion": "1.1.0", "Severity": "MEDIUM", "Title": "m"},
    {"VulnerabilityID": "CVE-MIXED", "PkgName": "helper", "InstalledVersion": "3.0.0", "Severity": "HIGH", "Title": "m"},
    {"VulnerabilityID": "CVE-LOW", "PkgName": "helper", "InstalledVersion": "3.0.0", "Severity": "LOW", "Title": "l"}
  ]}]
}`}
	if err := exp.Run(context.Background(), noopEmit); err != nil {
		t.Fatalf("Run: %v", err)
	}
	summary, err := os.ReadFile(filepath.Join(exportDir, "summary.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(summary, []byte("| In the archive | 1 | 1 | 0 | 1 | 0 |")) {
		t.Errorf("summary.md After row is not the exported scan's (1, 1, 0, 1, 0):\n%s", summary)
	}
	if bytes.Contains(summary, []byte("| 7 | 7 | 7 | 7 | 7 |")) {
		t.Errorf("summary.md prints the analysis' own After row:\n%s", summary)
	}
	for _, want := range []string{"CVE-TWICE", "CVE-MIXED"} {
		if !bytes.Contains(summary, []byte(want)) {
			t.Errorf("summary.md missing remaining %s:\n%s", want, summary)
		}
	}
}

// A delta export ships only the closures of the dependencies it changes,
// while Before counts the whole project: the two rows say so, so a zero
// After is not read as the whole project being clean.
func TestExportSummaryLabelsBothRowsByScope(t *testing.T) {
	h := newTestHarness(t)
	analysisDir := filepath.Join(t.TempDir(), "analyses", "20260910T080000Z")
	h.buildAnalysis(analysisDir)
	exportDir := filepath.Join(t.TempDir(), "exports", "20260917T101502Z.tmp")
	exp := h.newExport(t, analysisDir, exportDir, false)
	if err := exp.Run(context.Background(), noopEmit); err != nil {
		t.Fatalf("Run: %v", err)
	}
	summary, err := os.ReadFile(filepath.Join(exportDir, "summary.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"| Before (whole project) |", "| In the archive |"} {
		if !bytes.Contains(summary, []byte(want)) {
			t.Errorf("summary.md missing the row %q:\n%s", want, summary)
		}
	}
}

// With the project tree in the archive, the archive's own scan counts the
// old versions too, so the summary also prints the project once the
// selection applies, from the analysis' project scan.
// Without the project tree, the selection replaces widgets 1.0.0 and its
// CVE-OLD goes; with it, the lockfile keeps 1.0.0 and CVE-OLD stays.
func TestExportSummaryPrintsTheProjectedRow(t *testing.T) {
	for _, tc := range []struct {
		includeProject bool
		row            string
	}{
		{false, "| After (project with this selection) | 0 | 0 | 0 | 1 | 0 |"},
		{true, "| After (project with this selection) | 0 | 1 | 0 | 1 | 0 |"},
	} {
		t.Run(fmt.Sprintf("includeProject %v", tc.includeProject), func(t *testing.T) {
			h := newTestHarness(t)
			analysisDir := filepath.Join(t.TempDir(), "analyses", "20260910T080000Z")
			h.buildAnalysis(analysisDir)
			scan := `{"SchemaVersion": 2, "Results": [{"Vulnerabilities": [
    {"VulnerabilityID": "CVE-OLD", "PkgName": "widgets", "InstalledVersion": "1.0.0", "Severity": "HIGH", "Title": "o"},
    {"VulnerabilityID": "CVE-OTHER", "PkgName": "helper", "InstalledVersion": "3.0.0", "Severity": "LOW", "Title": "l"}
  ]}]}`
			if err := os.WriteFile(filepath.Join(analysisDir, "project.trivy.json"), []byte(scan), 0o600); err != nil {
				t.Fatal(err)
			}
			exportDir := filepath.Join(t.TempDir(), "exports", "20260917T101502Z.tmp")
			exp := h.newExport(t, analysisDir, exportDir, tc.includeProject)
			for i, d := range exp.Analysis.Result.Dependencies {
				if d.Name == "widgets" {
					exp.Analysis.Result.Dependencies[i].CVEs = []CVE{{ID: "CVE-OLD", Severity: "HIGH", FixedIn: "1.1.0"}}
				}
			}
			if err := exp.Run(context.Background(), noopEmit); err != nil {
				t.Fatalf("Run: %v", err)
			}
			summary, err := os.ReadFile(filepath.Join(exportDir, "summary.md"))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Contains(summary, []byte(tc.row)) {
				t.Errorf("summary.md lacks %q:\n%s", tc.row, summary)
			}
		})
	}
}

func TestExportRun(t *testing.T) {
	h := newTestHarness(t)
	analysisDir := filepath.Join(t.TempDir(), "analyses", "20260910T080000Z")
	h.buildAnalysis(analysisDir)

	exportDir := filepath.Join(t.TempDir(), "exports", "20260917T101502Z.tmp")
	exp := h.newExport(t, analysisDir, exportDir, true)

	var mu sync.Mutex
	var events []Event
	// downloadAll emits "progress" from several goroutines at once, so the
	// collector needs its own lock: exp.Run itself only guarantees emit is
	// called, not that it is safe to call concurrently without one.
	emit := func(e Event) {
		mu.Lock()
		defer mu.Unlock()
		events = append(events, e)
	}
	if err := exp.Run(context.Background(), emit); err != nil {
		t.Fatalf("Run: %v", err)
	}

	sawDownloadDone, sawProgress := false, false
	for _, e := range events {
		switch e.Kind {
		case "step":
			if strings.Contains(string(e.Data), `"download"`) && strings.Contains(string(e.Data), `"done"`) {
				sawDownloadDone = true
			}
		case "progress":
			sawProgress = true
		}
	}
	if !sawDownloadDone {
		t.Error("no step event reported the download step done")
	}
	if !sawProgress {
		t.Error("no progress event was emitted for the downloads")
	}

	if _, err := os.Stat(exportDir); err != nil {
		t.Fatalf("export directory missing after success: %v", err)
	}

	archivePath := filepath.Join(exportDir, "packages_npm.tar.gz")
	first, err := os.ReadFile(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	entries := readArchive(t, first)
	for _, want := range []string{
		"out/widgets-1.1.0.tgz", "out/scope-gadget-2.1.0.tgz", "out/scope-gadget-2.2.0.tgz",
		"out/helper-3.0.0.tgz",
	} {
		if _, ok := entries[want]; !ok {
			t.Errorf("archive missing entry %q; have %v", want, exportArchiveKeys(entries))
		}
	}
	for name := range entries {
		if name != "out/" && !strings.HasSuffix(name, ".tgz") {
			t.Errorf("archive holds %q, want package tarballs and nothing else", name)
		}
	}
	for _, file := range []string{"out/scope-gadget-2.1.0.tgz", "out/scope-gadget-2.2.0.tgz"} {
		gadgetManifest := readGadgetManifest(t, entries[file])
		if _, ok := gadgetManifest["publishConfig"]; ok {
			t.Errorf("%s still has publishConfig", file)
		}
	}

	// Step 2: reproducibility. Running a second, independent export with the
	// same inputs must give the same archive bytes, and every package here
	// has sha512 integrity, so the tarball cache populated by the first
	// export must serve all of them without another HTTP request.
	requestsBeforeSecondRun := h.requests.Load()
	exportDir2 := filepath.Join(t.TempDir(), "exports", "20260917T101503Z.tmp")
	exp2 := h.newExport(t, analysisDir, exportDir2, true)
	keyOfFirst := h.store.SigningKey()
	if _, _, err := store.ReplaceSigningKey(h.root, os.Getuid()); err != nil {
		t.Fatal(err)
	}
	if err := exp2.Run(context.Background(), noopEmit); err != nil {
		t.Fatalf("second Run: %v", err)
	}
	if got := h.requests.Load(); got != requestsBeforeSecondRun {
		t.Errorf("second export made %d more registry requests, want 0 (cache miss)", got-requestsBeforeSecondRun)
	}
	second, err := os.ReadFile(filepath.Join(exportDir2, "packages_npm.tar.gz"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Error("two exports of the same selection gave different archive bytes after a key regenerate")
	}
	assertSigned(t, exportDir, keyOfFirst)
	assertSigned(t, exportDir2, h.store.SigningKey())

	// Reports.
	var manifest map[string]any
	readJSON(t, filepath.Join(exportDir, "manifest.json"), &manifest)
	if manifest["formatVersion"] != float64(2) {
		t.Errorf("manifest formatVersion = %v, want 2", manifest["formatVersion"])
	}
	if manifest["analysisId"] != "20260910T080000Z" {
		t.Errorf("manifest analysisId = %v", manifest["analysisId"])
	}
	pkgs, _ := manifest["packages"].([]any)
	if len(pkgs) != 4 {
		t.Fatalf("manifest packages = %d, want 4 (widgets, gadget 2.1.0, gadget 2.2.0, helper): %v", len(pkgs), pkgs)
	}
	gadgetVersions := map[string]bool{}
	for _, p := range pkgs {
		entry := p.(map[string]any)
		if entry["name"] == "@scope/gadget" {
			gadgetVersions[entry["version"].(string)] = true
			if entry["publishConfigStripped"] != true {
				t.Errorf("gadget %v manifest entry = %v, want publishConfigStripped true", entry["version"], entry)
			}
		}
	}
	if !gadgetVersions["2.1.0"] || !gadgetVersions["2.2.0"] {
		t.Errorf("manifest gadget versions = %v, want both 2.1.0 and 2.2.0", gadgetVersions)
	}

	for _, name := range []string{"report.trivy.json", "report.cdx.json", "findings.csv", "summary.md"} {
		if _, err := os.Stat(filepath.Join(exportDir, name)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	findings, err := os.ReadFile(filepath.Join(exportDir, "findings.csv"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"CVE-WIDGET-OLD", "fixed", "introduced",
		// @scope/gadget,2.0.0,2.1.0,... and @scope/gadget,2.0.0,2.2.0,...:
		// one selected version per row, both present for the same
		// dependency, proving a two-version selection gets a CSV row per
		// version rather than collapsing to one.
		"@scope/gadget,2.0.0,2.1.0,", "CVE-GADGET-NEW",
		"@scope/gadget,2.0.0,2.2.0,", "CVE-GADGET-OTHER",
	} {
		if !bytes.Contains(findings, []byte(want)) {
			t.Errorf("findings.csv missing %q:\n%s", want, findings)
		}
	}
	summary, err := os.ReadFile(filepath.Join(exportDir, "summary.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"CVE-GADGET-SHARED", "widgets",
		// Both selected versions of @scope/gadget get their own row in the
		// updated-dependencies table, and their own non-blocking signal.
		"| @scope/gadget | 2.0.0 | 2.1.0 |", "install-script-added",
		"| @scope/gadget | 2.0.0 | 2.2.0 |", "publisher-changed",
	} {
		if !bytes.Contains(summary, []byte(want)) {
			t.Errorf("summary.md missing %q:\n%s", want, summary)
		}
	}

	// The committed export holds exactly the seven files a client ever
	// downloads, nothing left over from downloading, stripping or
	// scanning: @scope/gadget's publishConfig guarantees stripped/ would
	// otherwise exist here.
	entriesOnDisk, err := os.ReadDir(exportDir)
	if err != nil {
		t.Fatalf("ReadDir %s: %v", exportDir, err)
	}
	var names []string
	for _, entry := range entriesOnDisk {
		names = append(names, entry.Name())
	}
	sort.Strings(names)
	want := []string{
		"findings.csv", "manifest.json", "manifest.json.sig", "packages_npm.tar.gz",
		"report.cdx.json", "report.trivy.json", "summary.md",
	}
	if !slices.Equal(names, want) {
		t.Fatalf("export directory holds %v, want exactly %v", names, want)
	}
}

// createdAtLine is the one line of manifest.json that changes from run to
// run.
var createdAtLine = regexp.MustCompile(`(?m)^  "createdAt": "[^"]*",$`)

// TestNPMExportBytesMatchTheLastRelease exports a fixed selection and
// compares manifest.json with the one the last release wrote for it, so
// the npm archive and manifest keep their bytes. SEALIFT_UPDATE_GOLDEN=1
// writes the golden file instead.
func TestNPMExportBytesMatchTheLastRelease(t *testing.T) {
	h := newTestHarness(t)
	analysisDir := filepath.Join(t.TempDir(), "analyses", "20260910T080000Z")
	h.buildAnalysis(analysisDir)
	exportDir := filepath.Join(t.TempDir(), "exports", "20260917T101502Z.tmp")
	if err := h.newExport(t, analysisDir, exportDir, true).Run(context.Background(), noopEmit); err != nil {
		t.Fatalf("Run: %v", err)
	}

	manifest, err := os.ReadFile(filepath.Join(exportDir, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !createdAtLine.Match(manifest) {
		t.Fatalf("manifest.json has no createdAt line:\n%s", manifest)
	}
	manifest = createdAtLine.ReplaceAll(manifest, []byte(`  "createdAt": "2026-09-17T10:15:02Z",`))
	// The review is new and the last release wrote none: every other byte
	// must stay as it was.
	var written report.Manifest
	if err := json.Unmarshal(manifest, &written); err != nil {
		t.Fatal(err)
	}
	if written.Review == nil {
		t.Fatal("manifest.json carries no review")
	}
	written.Review = nil
	if manifest, err = json.MarshalIndent(written, "", "  "); err != nil {
		t.Fatal(err)
	}
	golden := filepath.Join("testdata", "npm-export-0.6.2", "manifest.json")
	if os.Getenv("SEALIFT_UPDATE_GOLDEN") == "1" {
		if err := os.MkdirAll(filepath.Dir(golden), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(golden, manifest, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(manifest, want) {
		t.Errorf("manifest.json differs from %s:\n%s", golden, manifest)
	}

	var doc struct {
		Archive struct {
			SHA256 string `json:"sha256"`
		} `json:"archive"`
	}
	if err := json.Unmarshal(want, &doc); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(exportDir, "packages_npm.tar.gz"))
	if err != nil {
		t.Fatal(err)
	}
	if sum := sha256.Sum256(data); hex.EncodeToString(sum[:]) != doc.Archive.SHA256 {
		t.Errorf("packages_npm.tar.gz sha256 = %x, want %s from %s", sum, doc.Archive.SHA256, golden)
	}
}

func TestExportRunIntegrityMismatch(t *testing.T) {
	h := newTestHarness(t)
	analysisDir := filepath.Join(t.TempDir(), "analyses", "20260910T080000Z")
	h.buildAnalysis(analysisDir)
	// Corrupt the recorded integrity of the selected widgets version so it
	// no longer matches the bytes the registry actually serves.
	writeLockfile(t, filepath.Join(analysisDir, "candidates", "widgets@1.1.0", "pnpm-lock.yaml"),
		npm.LockPackage{Name: "widgets", Version: "1.1.0", Integrity: sriOf([]byte("not the real tarball"))})

	exportDir := filepath.Join(t.TempDir(), "exports", "20260917T101502Z.tmp")
	exp := h.newExport(t, analysisDir, exportDir, false)

	err := exp.Run(context.Background(), noopEmit)
	if !errors.Is(err, ErrTampered) {
		t.Fatalf("Run: err = %v, want ErrTampered", err)
	}
	assertExportFailedStatus(t, exportDir, "download", "possible tampering")
}

func TestExportRunUnknownSelectionKeepsPendingDirWithStatus(t *testing.T) {
	h := newTestHarness(t)
	analysisDir := filepath.Join(t.TempDir(), "analyses", "20260910T080000Z")
	h.buildAnalysis(analysisDir)

	exportDir := filepath.Join(t.TempDir(), "exports", "20260917T101502Z.tmp")
	exp := h.newExport(t, analysisDir, exportDir, false)
	// Both entries are bad, on purpose: the API needs every offending entry
	// in one 400 response, not just the first.
	exp.Request.Selection["widgets"] = []string{"9.9.9"}
	exp.Request.Selection["@scope/gadget"] = []string{"9.9.9"}

	err := exp.Run(context.Background(), noopEmit)
	if !errors.Is(err, ErrUnknownSelection) {
		t.Fatalf("Run: err = %v, want ErrUnknownSelection", err)
	}
	for _, want := range []string{"widgets@9.9.9", "@scope/gadget@9.9.9"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("Run: err = %q, want it to list %q", err, want)
		}
	}
	assertExportFailedStatus(t, exportDir, "package-list", "did not resolve")
}

// The tools account can write an export directory, so a link can wait at
// any name the export writes, aimed at a file the server owns.
func TestExportNeverWritesThroughALink(t *testing.T) {
	for _, tc := range []struct{ name, step string }{
		{filepath.Join("stripped", "scope-gadget-2.1.0.tgz"), "strip"},
		{"packages_npm.tar.gz", "archive"},
		{"export.cdx-input.json", "reports"},
		{"findings.csv", "reports"},
		{"summary.md", "reports"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newTestHarness(t)
			analysisDir := filepath.Join(t.TempDir(), "analyses", "20260910T080000Z")
			h.buildAnalysis(analysisDir)
			exportDir := filepath.Join(t.TempDir(), "exports", "20260917T101502Z.tmp")
			exp := h.newExport(t, analysisDir, exportDir, false)

			victim := filepath.Join(t.TempDir(), "signing-key.pem")
			const held = "a file the server owns"
			if err := os.WriteFile(victim, []byte(held), 0o600); err != nil {
				t.Fatal(err)
			}
			link := filepath.Join(exportDir, tc.name)
			if err := os.MkdirAll(filepath.Dir(link), 0o770); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(victim, link); err != nil {
				t.Fatal(err)
			}

			if err := exp.Run(context.Background(), noopEmit); err == nil {
				t.Error("Run = <nil>, want the planted link refused")
			}
			if got, err := os.ReadFile(victim); err != nil || string(got) != held {
				t.Errorf("the link's target now holds %d bytes (%v), want it untouched", len(got), err)
			}
			assertExportFailedStatus(t, exportDir, tc.step, "file exists")
		})
	}
}

// assertExportFailedStatus proves the fix for finding 2: a failed export
// keeps its directory instead of removing it, with a status.json a reader
// can find the cause in even after the live event stream is gone. wantStep
// and wantMessageSubstr are checked against the first step status.json
// records as failed.
func assertExportFailedStatus(t *testing.T, exportDir, wantStep, wantMessageSubstr string) {
	t.Helper()
	if _, statErr := os.Stat(exportDir); statErr != nil {
		t.Fatalf("pending export directory did not survive a failed export: %v", statErr)
	}
	for _, name := range []string{
		"downloads", "stripped", "export.cdx-input.json", "packages_npm.tar.gz", "manifest.json", "manifest.json.sig",
		"report.trivy.json", "report.cdx.json", "findings.csv", "summary.md",
	} {
		if _, statErr := os.Stat(filepath.Join(exportDir, name)); !os.IsNotExist(statErr) {
			t.Errorf("%s survived a failed export, want it removed", name)
		}
	}
	var status exportStatusFile
	data, err := os.ReadFile(filepath.Join(exportDir, "status.json"))
	if err != nil {
		t.Fatalf("read status.json: %v", err)
	}
	if err := json.Unmarshal(data, &status); err != nil {
		t.Fatalf("unmarshal status.json: %v", err)
	}
	if status.State != store.Failed {
		t.Errorf("status.json state = %q, want %q", status.State, store.Failed)
	}
	if status.AnalysisID != "20260910T080000Z" {
		t.Errorf("status.json analysisId = %q, want %q", status.AnalysisID, "20260910T080000Z")
	}
	var found *stepRecord
	for i, s := range status.Steps {
		if s.State == string(store.Failed) {
			found = &status.Steps[i]
			break
		}
	}
	if found == nil {
		t.Fatalf("status.json steps = %+v, want one failed step", status.Steps)
	}
	if found.Name != wantStep {
		t.Errorf("failed step = %q, want %q", found.Name, wantStep)
	}
	if !strings.Contains(found.Error, wantMessageSubstr) {
		t.Errorf("failed step error = %q, want it to contain %q", found.Error, wantMessageSubstr)
	}
}

// TestExportRunCancelledDuringDownloadWritesCancelledStatus proves a
// cancelled export is told apart from a failed one in status.json: a
// context already cancelled by the time the download step reads from it
// makes Run return ctx.Err(), and the status Run leaves behind must read
// "cancelled", not "failed".
func TestExportRunCancelledDuringDownloadWritesCancelledStatus(t *testing.T) {
	h := newTestHarness(t)
	analysisDir := filepath.Join(t.TempDir(), "analyses", "20260910T080000Z")
	h.buildAnalysis(analysisDir)

	exportDir := filepath.Join(t.TempDir(), "exports", "20260917T101502Z.tmp")
	exp := h.newExport(t, analysisDir, exportDir, false)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err := exp.Run(ctx, noopEmit)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Run: err = %v, want context.Canceled", err)
	}
	if _, statErr := os.Stat(exportDir); statErr != nil {
		t.Fatalf("pending export directory did not survive a cancelled export: %v", statErr)
	}
	var status exportStatusFile
	data, rerr := os.ReadFile(filepath.Join(exportDir, "status.json"))
	if rerr != nil {
		t.Fatalf("read status.json: %v", rerr)
	}
	if err := json.Unmarshal(data, &status); err != nil {
		t.Fatalf("unmarshal status.json: %v", err)
	}
	if status.State != store.Cancelled {
		t.Errorf("status.json state = %q, want %q", status.State, store.Cancelled)
	}
	if !reflect.DeepEqual(status.Selection, exp.Request.Selection) {
		t.Errorf("status.json selection = %v, want the request's %v", status.Selection, exp.Request.Selection)
	}
}

func TestValidateSelectionListsEveryBadEntry(t *testing.T) {
	h := newTestHarness(t)
	// @scope/gadget selects one known version (2.1.0) and one unknown one
	// (1.2.3): ValidateSelection checks every version of every dependency,
	// not just the first, so only the unknown one is reported.
	bad := ValidateSelection(h.result(), map[string][]string{
		"widgets":       {"9.9.9"},
		"@scope/gadget": {"2.1.0", "1.2.3"},
	})
	want := []string{"@scope/gadget@1.2.3", "widgets@9.9.9"}
	sort.Strings(bad)
	if !slices.Equal(bad, want) {
		t.Errorf("ValidateSelection = %v, want %v", bad, want)
	}

	if got := ValidateSelection(h.result(), map[string][]string{"widgets": {"1.1.0"}}); got != nil {
		t.Errorf("ValidateSelection(known version) = %v, want nil", got)
	}
	if got := ValidateSelection(h.result(), map[string][]string{"widgets": {}}); got != nil {
		t.Errorf("ValidateSelection(empty list) = %v, want nil: an empty list is the same as not selecting the dependency", got)
	}
}

// assertSigned checks that manifest.json.sig verifies over the exact bytes of
// manifest.json with key's public half, and names that key's sha256.
func assertSigned(t *testing.T, dir string, key store.SigningKey) {
	t.Helper()
	manifest, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	file, err := os.ReadFile(filepath.Join(dir, archive.SignatureFile))
	if err != nil {
		t.Fatalf("manifest.json.sig: %v", err)
	}
	if err := archive.CheckSignature(manifest, file, publicKey(t, key)); err != nil {
		t.Errorf("%s does not verify over manifest.json with the key: %v", archive.SignatureFile, err)
	}
	var doc struct {
		PublicKeySha256 string `json:"publicKeySha256"`
	}
	if err := json.Unmarshal(file, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.PublicKeySha256 != key.PublicKeySHA256 {
		t.Errorf("signature names %s, want %s", doc.PublicKeySha256, key.PublicKeySHA256)
	}
}

func publicKey(t *testing.T, key store.SigningKey) ed25519.PublicKey {
	t.Helper()
	block, _ := pem.Decode([]byte(key.PublicPEM))
	if block == nil {
		t.Fatal("the public PEM does not decode")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return pub.(ed25519.PublicKey)
}

// TestExportSignsWithTheKeyItStartedWith replaces the key while the
// downloads run: the export must still sign with the key it began with.
func TestExportSignsWithTheKeyItStartedWith(t *testing.T) {
	h := newTestHarness(t)
	analysisDir := filepath.Join(t.TempDir(), "analyses", "20260910T080000Z")
	h.buildAnalysis(analysisDir)
	exportDir := filepath.Join(t.TempDir(), "exports", "20260917T101502Z.tmp")
	exp := h.newExport(t, analysisDir, exportDir, false)

	before := h.store.SigningKey()
	var once sync.Once
	h.onFetch = func() {
		once.Do(func() {
			if _, _, err := store.ReplaceSigningKey(h.root, os.Getuid()); err != nil {
				t.Error(err)
			}
		})
	}
	if err := exp.Run(context.Background(), noopEmit); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if h.store.SigningKey().PublicKeySHA256 == before.PublicKeySHA256 {
		t.Fatal("the key was not regenerated during the export, the test proves nothing")
	}
	assertSigned(t, exportDir, before)
}

func TestExportFailsWhenTheManifestCannotBeSigned(t *testing.T) {
	h := newTestHarness(t)
	analysisDir := filepath.Join(t.TempDir(), "analyses", "20260910T080000Z")
	h.buildAnalysis(analysisDir)
	exportDir := filepath.Join(t.TempDir(), "exports", "20260917T101502Z.tmp")
	exp := h.newExport(t, analysisDir, exportDir, false)
	// A directory where the signature belongs makes its write fail.
	if err := os.MkdirAll(filepath.Join(exportDir, archive.SignatureFile, "blocker"), 0o770); err != nil {
		t.Fatal(err)
	}

	var steps []string
	emit := func(e Event) {
		if e.Kind == "step" {
			steps = append(steps, string(e.Data))
		}
	}
	if err := exp.Run(context.Background(), emit); err == nil {
		t.Fatal("Run succeeded with no signature written")
	}
	assertExportFailedStatus(t, exportDir, "reports", "manifest.json.sig")
	entries, err := os.ReadDir(exportDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "status.json" {
		t.Errorf("a failed export keeps %v, want status.json alone", entries)
	}
	if !strings.Contains(strings.Join(steps, "\n"), `"reports"`) {
		t.Errorf("no step event named the reports step: %v", steps)
	}
}

func TestExportFilesNeverHoldThePrivateKey(t *testing.T) {
	h := newTestHarness(t)
	analysisDir := filepath.Join(t.TempDir(), "analyses", "20260910T080000Z")
	h.buildAnalysis(analysisDir)
	exportDir := filepath.Join(t.TempDir(), "exports", "20260917T101502Z.tmp")
	exp := h.newExport(t, analysisDir, exportDir, true)
	var events []string
	var mu sync.Mutex
	emit := func(e Event) {
		mu.Lock()
		defer mu.Unlock()
		events = append(events, string(e.Data))
	}
	if err := exp.Run(context.Background(), emit); err != nil {
		t.Fatalf("Run: %v", err)
	}

	data, err := os.ReadFile(filepath.Join(h.root, "private", "signing-key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	seed := parsed.(ed25519.PrivateKey).Seed()
	needles := [][]byte{seed, []byte(hex.EncodeToString(seed)), []byte(base64.StdEncoding.EncodeToString(seed)), block.Bytes, []byte("PRIVATE KEY")}

	check := func(where string, content []byte) {
		for _, n := range needles {
			if bytes.Contains(content, n) {
				t.Errorf("%s holds the private key (%d-byte form)", where, len(n))
			}
		}
	}
	files, err := os.ReadDir(exportDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		content, err := os.ReadFile(filepath.Join(exportDir, f.Name()))
		if err != nil {
			t.Fatal(err)
		}
		check(f.Name(), content)
		if f.Name() == "packages_npm.tar.gz" {
			for name, body := range readArchive(t, content) {
				check("archive entry "+name, []byte(body))
			}
		}
	}
	check("the events", []byte(strings.Join(events, "\n")))
}

// TestExportDownloadSkipsCacheHit proves the cache hit does not merely
// avoid a redundant request: the registry can be gone entirely and a
// second export of the same sha512-addressed package still succeeds,
// because downloadOne never calls it.
func TestExportDownloadSkipsCacheHit(t *testing.T) {
	h := newTestHarness(t)
	analysisDir := filepath.Join(t.TempDir(), "analyses", "20260910T080000Z")
	h.buildAnalysis(analysisDir)

	exportDir := filepath.Join(t.TempDir(), "exports", "20260917T101502Z.tmp")
	exp := h.newExport(t, analysisDir, exportDir, false)
	if err := exp.Run(context.Background(), noopEmit); err != nil {
		t.Fatalf("first Run: %v", err)
	}
	if got := h.requests.Load(); got == 0 {
		t.Fatal("first export made no registry request; the cache-hit path was not exercised")
	}

	h.registry.Close() // any further download attempt now fails with a connection error

	exportDir2 := filepath.Join(t.TempDir(), "exports", "20260917T101503Z.tmp")
	exp2 := h.newExport(t, analysisDir, exportDir2, false)
	if err := exp2.Run(context.Background(), noopEmit); err != nil {
		t.Fatalf("second Run with the registry down: %v", err)
	}
}

// TestExportDownloadReplacesACorruptCacheEntry proves a cache file whose
// bytes no longer match its sha512 name is downloaded again, never shipped.
func TestExportDownloadReplacesACorruptCacheEntry(t *testing.T) {
	h := newTestHarness(t)
	analysisDir := filepath.Join(t.TempDir(), "analyses", "20260910T080000Z")
	h.buildAnalysis(analysisDir)
	if err := h.newExport(t, analysisDir, filepath.Join(t.TempDir(), "exports", "20260917T101502Z.tmp"), false).Run(context.Background(), noopEmit); err != nil {
		t.Fatalf("first Run: %v", err)
	}

	entries, err := filepath.Glob(filepath.Join(h.store.Root(), "cache", "tarballs", "*.tgz"))
	if err != nil || len(entries) == 0 {
		t.Fatalf("cache entries = %v, %v", entries, err)
	}
	for _, entry := range entries {
		if err := os.WriteFile(entry, []byte("not the package"), 0o664); err != nil {
			t.Fatal(err)
		}
	}
	before := h.requests.Load()

	if err := h.newExport(t, analysisDir, filepath.Join(t.TempDir(), "exports", "20260917T101503Z.tmp"), false).Run(context.Background(), noopEmit); err != nil {
		t.Fatalf("second Run: %v", err)
	}
	if h.requests.Load() == before {
		t.Error("second export made no request: the corrupt cache entries were trusted")
	}
	for _, entry := range entries {
		sum, err := fileSHA512(entry)
		if err != nil || sum+".tgz" != filepath.Base(entry) {
			t.Errorf("cache entry %s holds sha512 %s, %v", filepath.Base(entry), sum, err)
		}
	}
}

// TestExportDownloadReportsCacheHits proves the running cache-hit count in
// each progress event reflects downloadOne's own cache-hit accounting: a
// second export of the same selection, once every tarball already sits in
// the cache, reports every package as a hit by the event whose done count
// reaches the total. Concurrent downloaders race the mutex behind emit, so
// that event is not necessarily the last one appended; this looks it up by
// done == total instead of assuming append order.
func TestExportDownloadReportsCacheHits(t *testing.T) {
	h := newTestHarness(t)
	analysisDir := filepath.Join(t.TempDir(), "analyses", "20260910T080000Z")
	h.buildAnalysis(analysisDir)

	exportDir := filepath.Join(t.TempDir(), "exports", "20260917T101502Z.tmp")
	exp := h.newExport(t, analysisDir, exportDir, false)
	if err := exp.Run(context.Background(), noopEmit); err != nil {
		t.Fatalf("first Run: %v", err)
	}

	var mu sync.Mutex
	var progress []progressData
	emit := func(e Event) {
		if e.Kind != "progress" {
			return
		}
		var p progressData
		if err := json.Unmarshal(e.Data, &p); err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		defer mu.Unlock()
		progress = append(progress, p)
	}

	exportDir2 := filepath.Join(t.TempDir(), "exports", "20260917T101503Z.tmp")
	exp2 := h.newExport(t, analysisDir, exportDir2, false)
	if err := exp2.Run(context.Background(), emit); err != nil {
		t.Fatalf("second Run: %v", err)
	}

	if len(progress) == 0 {
		t.Fatal("no progress events emitted for the second export")
	}
	var final *progressData
	for i := range progress {
		if progress[i].Total > 0 && progress[i].Done == progress[i].Total {
			final = &progress[i]
		}
	}
	if final == nil {
		t.Fatal("no progress event reported every package done")
	}
	if final.CacheHits == nil {
		t.Fatal("final progress event has no cacheHits, want the running count")
	}
	if *final.CacheHits != final.Total {
		t.Fatalf("cacheHits = %d, want every package (%d) to be a hit on the re-export", *final.CacheHits, final.Total)
	}
}

// --- archive reading helpers ---

func readArchive(t *testing.T, data []byte) map[string]string {
	t.Helper()
	gz, err := gzipReader(data)
	if err != nil {
		t.Fatal(err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	out := map[string]string{}
	for {
		h, err := tr.Next()
		if err != nil {
			break
		}
		var buf bytes.Buffer
		if _, err := buf.ReadFrom(tr); err != nil {
			t.Fatal(err)
		}
		out[h.Name] = buf.String()
	}
	return out
}

func gzipReader(data []byte) (*gzip.Reader, error) {
	return gzip.NewReader(bytes.NewReader(data))
}

func exportArchiveKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	return keys
}

func readGadgetManifest(t *testing.T, tarballBody string) map[string]any {
	t.Helper()
	gz, err := gzip.NewReader(strings.NewReader(tarballBody))
	if err != nil {
		t.Fatal(err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err != nil {
			t.Fatal("package.json not found in gadget tarball")
		}
		if h.Name != "package/package.json" {
			continue
		}
		var manifest map[string]any
		if err := json.NewDecoder(tr).Decode(&manifest); err != nil {
			t.Fatal(err)
		}
		return manifest
	}
}

func readJSON(t *testing.T, path string, v any) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, v); err != nil {
		t.Fatal(err)
	}
}

// The tools account can write the tarball cache and the stripped files, so
// a tarball can change between its download's sha512 check and the reads
// that ship it.
func TestExportFailsWhenATarballChangesAfterItsDownload(t *testing.T) {
	cached := func(h *testHarness, data []byte) string {
		sum := sha512.Sum512(data)
		return filepath.Join(h.root, "cache", "tarballs", hex.EncodeToString(sum[:])+".tgz")
	}
	stripped := func(_ *testHarness, exportDir string) string {
		return filepath.Join(exportDir, "stripped", "scope-gadget-2.1.0.tgz")
	}
	// replaceWithLink puts at path a link to a new file holding data.
	replaceWithLink := func(t *testing.T, path string, data []byte) {
		t.Helper()
		target := filepath.Join(t.TempDir(), "signing-key.pem")
		if err := os.WriteFile(target, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
	}
	replaceWithFIFO := func(t *testing.T, path string) {
		t.Helper()
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Mkfifo(path, 0o660); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name, step string
		plant      func(t *testing.T, h *testHarness, exportDir string)
	}{
		{"the cached gadget 2.1.0 holds another tarball", "strip", func(t *testing.T, h *testHarness, _ string) {
			if err := os.WriteFile(cached(h, h.gadget21), h.gadget22, 0o664); err != nil {
				t.Fatal(err)
			}
		}},
		{"the cached gadget 2.1.0 is a link to the same bytes", "strip", func(t *testing.T, h *testHarness, _ string) {
			replaceWithLink(t, cached(h, h.gadget21), h.gadget21)
		}},
		{"the cached gadget 2.1.0 is a FIFO", "strip", func(t *testing.T, h *testHarness, _ string) {
			replaceWithFIFO(t, cached(h, h.gadget21))
		}},
		{"the cached widgets 1.1.0 holds other bytes of its length", "archive", func(t *testing.T, h *testHarness, _ string) {
			if err := os.WriteFile(cached(h, h.widgets), bytes.Repeat([]byte("x"), len(h.widgets)), 0o664); err != nil {
				t.Fatal(err)
			}
		}},
		{"the cached widgets 1.1.0 is a link to a file of its length", "archive", func(t *testing.T, h *testHarness, _ string) {
			replaceWithLink(t, cached(h, h.widgets), bytes.Repeat([]byte("k"), len(h.widgets)))
		}},
		{"the cached widgets 1.1.0 is a FIFO", "archive", func(t *testing.T, h *testHarness, _ string) {
			replaceWithFIFO(t, cached(h, h.widgets))
		}},
		{"the stripped gadget 2.1.0 is a link to a file of its length", "archive", func(t *testing.T, h *testHarness, exportDir string) {
			st, err := os.Stat(stripped(h, exportDir))
			if err != nil {
				t.Fatal(err)
			}
			replaceWithLink(t, stripped(h, exportDir), bytes.Repeat([]byte("k"), int(st.Size())))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newTestHarness(t)
			analysisDir := filepath.Join(t.TempDir(), "analyses", "20260910T080000Z")
			h.buildAnalysis(analysisDir)
			exportDir := filepath.Join(t.TempDir(), "exports", "20260917T101502Z.tmp")
			exp := h.newExport(t, analysisDir, exportDir, false)
			hook := func() { tc.plant(t, h, exportDir) }
			if tc.step == "strip" {
				exp.beforeStrip = hook
			} else {
				exp.beforeArchive = hook
			}

			// No process writes to a FIFO, so an open that waits for a
			// writer never returns.
			done := make(chan error, 1)
			go func() { done <- exp.Run(context.Background(), noopEmit) }()
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("Run = <nil>, want the changed tarball refused")
				}
			case <-time.After(20 * time.Second):
				t.Fatal("the export still runs after 20s")
			}
			assertExportFailedStatus(t, exportDir, tc.step, "changed after its download")
		})
	}
}

// The tarball name joins the stripped directory, so a version that holds a
// path part fails the strip and names the package.
func TestExportStripRefusesAVersionThatIsNotAFileNamePart(t *testing.T) {
	body := makeTarball(t, tarFile{"package/package.json", `{"name":"widgets","version":"1.0.0"}`})
	cachePath := filepath.Join(t.TempDir(), "cached.tgz")
	if err := os.WriteFile(cachePath, body, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha512.Sum512(body)
	for _, version := range []string{"1.0.0/../../x", ".."} {
		d := downloadedPackage{
			LockPackage: npm.LockPackage{Name: "widgets", Version: version, Integrity: sriOf(body)},
			CachePath:   cachePath, SHA512: hex.EncodeToString(sum[:]),
		}
		shipped, err := (&Export{Dir: t.TempDir()}).stripAll(context.Background(), noopEmit, []downloadedPackage{d})
		if err == nil {
			t.Fatalf("version %q: strip shipped %v, want an error", version, shipped)
		}
		if n := strings.Count(err.Error(), "widgets"); n != 1 {
			t.Errorf("version %q: error %q names the package %d times, want once", version, err, n)
		}
	}
}

// TestReadAnalysisStatusReadsOnlyARegularFile gives the read what the
// tools account can leave at the analysis's status.json. A FIFO would hold
// an open that no cancel interrupts.
func TestReadAnalysisStatusReadsOnlyARegularFile(t *testing.T) {
	const status = `{"createdAt":"2026-11-20T10:00:00Z","trivyVersion":"0.76.2","trivyDbDate":"2026-11-19T00:00:00Z"}`
	for _, c := range []struct {
		name  string
		plant func(path string) error
		want  string // the Trivy version read; empty for a refusal
	}{
		{"a regular file", func(p string) error { return os.WriteFile(p, []byte(status), 0o600) }, "0.76.2"},
		{"a link to a status", func(p string) error {
			target := filepath.Join(filepath.Dir(p), "elsewhere.json")
			if err := os.WriteFile(target, []byte(status), 0o600); err != nil {
				return err
			}
			return os.Symlink(target, p)
		}, ""},
		{"a FIFO", func(p string) error { return syscall.Mkfifo(p, 0o600) }, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "status.json")
			if err := c.plant(path); err != nil {
				t.Fatal(err)
			}
			var got analysisStatus
			returnsPromptly(t, path, func() { got = readAnalysisStatus(dir) })
			if got.TrivyVersion != c.want {
				t.Errorf("Trivy version = %q, want %q", got.TrivyVersion, c.want)
			}
			if c.want == "" && !got.CreatedAt.IsZero() {
				t.Errorf("analysis date = %v, want none read", got.CreatedAt)
			}
		})
	}
}

// replaceWithFIFO puts a FIFO where path was, as the tools account could.
func replaceWithFIFO(t *testing.T, path string) string {
	t.Helper()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(path, 0o660); err != nil {
		t.Fatal(err)
	}
	return path
}

// The tools account writes the analysis's lockfiles and reports, the
// export's scan report and the tarball cache. A FIFO it leaves at any of
// them must not hold the export: no cancel interrupts an open, and the
// queue runs one job at a time.
func TestExportReadsNoFIFOTheToolsAccountLeft(t *testing.T) {
	for _, c := range []struct {
		name string
		// plant leaves a FIFO, or has the export's scan leave one, and
		// returns its path.
		plant        func(t *testing.T, h *testHarness, analysisDir string, exp *Export) string
		step, reason string // the failed step and its reason; empty for a done export
	}{
		{"at a candidate's lockfile", func(t *testing.T, _ *testHarness, analysisDir string, _ *Export) string {
			return replaceWithFIFO(t, filepath.Join(analysisDir, "candidates", "widgets@1.1.0", "pnpm-lock.yaml"))
		}, "package-list", "pnpm-lock.yaml is not a regular file"},
		{"at the project's lockfile", func(t *testing.T, _ *testHarness, analysisDir string, _ *Export) string {
			return replaceWithFIFO(t, filepath.Join(analysisDir, "project", "pnpm-lock.yaml"))
		}, "package-list", "pnpm-lock.yaml is not a regular file"},
		{"at a tarball cache entry", func(t *testing.T, h *testHarness, analysisDir string, _ *Export) string {
			if err := h.newExport(t, analysisDir, filepath.Join(t.TempDir(), "exports", "20260917T101501Z.tmp"), true).Run(context.Background(), noopEmit); err != nil {
				t.Fatalf("first Run: %v", err)
			}
			entries, err := filepath.Glob(filepath.Join(h.store.Root(), "cache", "tarballs", "*.tgz"))
			if err != nil || len(entries) == 0 {
				t.Fatalf("cache entries = %v, %v", entries, err)
			}
			return replaceWithFIFO(t, entries[0])
		}, "", ""},
		{"at the analysis's candidate scan", func(t *testing.T, _ *testHarness, analysisDir string, _ *Export) string {
			return replaceWithFIFO(t, filepath.Join(analysisDir, "candidates.trivy.json"))
		}, "reports", "candidates.trivy.json is not a regular file"},
		{"at the analysis's project scan", func(t *testing.T, _ *testHarness, analysisDir string, _ *Export) string {
			path := filepath.Join(analysisDir, "project.trivy.json")
			if err := os.WriteFile(path, []byte(exportScanJSON), 0o664); err != nil {
				t.Fatal(err)
			}
			return replaceWithFIFO(t, path)
		}, "", ""},
		{"at the export scan's report", func(_ *testing.T, _ *testHarness, _ string, exp *Export) string {
			exp.Trivy = fifoTrivy{&exportTrivy{cannedTrivy: &cannedTrivy{}}}
			return filepath.Join(exp.Dir, "report.trivy.json")
		}, "reports", "report.trivy.json is not a regular file"},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newTestHarness(t)
			analysisDir := filepath.Join(t.TempDir(), "analyses", "20260910T080000Z")
			h.buildAnalysis(analysisDir)
			exportDir := filepath.Join(t.TempDir(), "exports", "20260917T101502Z.tmp")
			exp := h.newExport(t, analysisDir, exportDir, true)
			fifo := c.plant(t, h, analysisDir, exp)

			var err error
			returnsPromptly(t, fifo, func() { err = exp.Run(context.Background(), noopEmit) })
			if c.reason == "" {
				if err != nil {
					t.Fatalf("Run: %v, want the export done", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.reason) {
				t.Fatalf("Run = %v, want an error saying %q", err, c.reason)
			}
			assertExportFailedStatus(t, exportDir, c.step, c.reason)
		})
	}
}

// reviewedExport is the harness' export with a CVE no version fixes on the
// gadget version an install keeps, and the reason it needs.
func reviewedExport(t *testing.T, h *testHarness, analysisDir, exportDir, reason string) *Export {
	t.Helper()
	exp := h.newExport(t, analysisDir, exportDir, false)
	gadget := &exp.Analysis.Result.Dependencies[1]
	gadget.Candidates[1].CVEs = []CVE{{ID: "CVE-GADGET-OTHER", Severity: "MEDIUM", Package: "@scope/gadget@2.2.0"}}
	exp.Request.Reasons = []Reason{{Kind: CVEWithoutFixReason, Dependencies: []string{"@scope/gadget"}, Text: reason}}
	if problems := CheckReasons(exp.Analysis.Result, exp.Request, policy.DefaultReview()); len(problems) > 0 {
		t.Fatalf("the export's reasons should pass: %q", problems)
	}
	return exp
}

func TestExportSignsItsReview(t *testing.T) {
	h := newTestHarness(t)
	analysisDir := filepath.Join(t.TempDir(), "analyses", "20260910T080000Z")
	h.buildAnalysis(analysisDir)
	if err := os.WriteFile(filepath.Join(analysisDir, "project.trivy.json"), []byte(candidatesTrivyJSON), 0o664); err != nil {
		t.Fatal(err)
	}
	exportDir := filepath.Join(t.TempDir(), "exports", "20260917T101502Z.tmp")
	exp := reviewedExport(t, h, analysisDir, exportDir, "Only our own build calls the gadget.")
	if err := exp.Run(context.Background(), noopEmit); err != nil {
		t.Fatalf("Run: %v", err)
	}
	assertSigned(t, exportDir, h.store.SigningKey())

	data, err := os.ReadFile(filepath.Join(exportDir, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	m, err := archive.ParseManifest(data)
	if err != nil {
		t.Fatalf("ParseManifest: %v", err)
	}
	if m.ReviewProblem != "" || m.Review == nil {
		t.Fatalf("the import keeps the review out: %q", m.ReviewProblem)
	}
	projected := exp.projected()
	if projected == nil {
		t.Fatal("the project scan was not read, the test proves nothing about cves.after")
	}
	want := ReviewOf(exp.Analysis.Result, exp.Request, projected)
	want.Project = exp.Project.Name
	want.CVEDatabase = "2026-09-09"
	if !reflect.DeepEqual(*m.Review, want) {
		t.Errorf("signed review =\n %+v\nwant\n %+v", *m.Review, want)
	}
	if len(m.Review.Left) != 1 || m.Review.Left[0].Reason != "Only our own build calls the gadget." {
		t.Errorf("review.left = %+v, want the gadget's CVE with its reason", m.Review.Left)
	}
}

func TestSameSelectionSameArchiveWhateverTheReasons(t *testing.T) {
	h := newTestHarness(t)
	analysisDir := filepath.Join(t.TempDir(), "analyses", "20260910T080000Z")
	h.buildAnalysis(analysisDir)

	var archives [2][]byte
	var reviews [2]*archive.Review
	for i, reason := range []string{"Only our own build calls the gadget.", "The gadget runs in a sandbox, so the CVE cannot reach data."} {
		exportDir := filepath.Join(t.TempDir(), "exports", "20260917T101502Z.tmp")
		if err := reviewedExport(t, h, analysisDir, exportDir, reason).Run(context.Background(), noopEmit); err != nil {
			t.Fatalf("Run %d: %v", i, err)
		}
		data, err := os.ReadFile(filepath.Join(exportDir, "packages_npm.tar.gz"))
		if err != nil {
			t.Fatal(err)
		}
		archives[i] = data
		manifest, err := os.ReadFile(filepath.Join(exportDir, "manifest.json"))
		if err != nil {
			t.Fatal(err)
		}
		m, err := archive.ParseManifest(manifest)
		if err != nil {
			t.Fatal(err)
		}
		if sum := sha256.Sum256(data); m.Archive.SHA256 != hex.EncodeToString(sum[:]) {
			t.Errorf("export %d: manifest names sha256 %s, the archive has %x", i, m.Archive.SHA256, sum)
		}
		reviews[i] = m.Review
	}
	if !bytes.Equal(archives[0], archives[1]) {
		t.Error("the archive's bytes changed with the reasons")
	}
	if reviews[0] == nil || reviews[1] == nil || reviews[0].Left[0].Reason == reviews[1].Left[0].Reason {
		t.Error("the two manifests should carry their own reason, the test proves nothing")
	}
}

// writeResultFiles writes result to the analysis' ranking.json and
// candidates.json, with advisories as their "advisories" object when it is
// not nil and without the key otherwise, and returns the result an export
// reads back from ranking.json.
func writeResultFiles(t *testing.T, analysisDir string, result Result, advisories map[string]Advisory) Result {
	t.Helper()
	result.Advisories = nil
	raw, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if advisories != nil {
		if doc["advisories"], err = json.Marshal(advisories); err != nil {
			t.Fatal(err)
		}
	}
	if raw, err = json.Marshal(doc); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ranking.json", "candidates.json"} {
		if err := os.WriteFile(filepath.Join(analysisDir, name), raw, 0o664); err != nil {
			t.Fatal(err)
		}
	}
	var read Result
	if err := json.Unmarshal(readFile(t, filepath.Join(analysisDir, "ranking.json")), &read); err != nil {
		t.Fatal(err)
	}
	return read
}

func TestSameSelectionSameArchiveWhetherTheAnalysisKeepsAdvisories(t *testing.T) {
	h := newTestHarness(t)
	analysisDir := filepath.Join(t.TempDir(), "analyses", "20260910T080000Z")
	h.buildAnalysis(analysisDir)
	const reason = "Only our own build calls the gadget."

	var archives, manifests [2][]byte
	for i, keep := range []bool{false, true} {
		exportDir := filepath.Join(t.TempDir(), "exports", "20260917T101502Z.tmp")
		exp := reviewedExport(t, h, analysisDir, exportDir, reason)
		var advisories map[string]Advisory
		if keep {
			advisories = map[string]Advisory{}
			for _, dr := range exp.Analysis.Result.Dependencies {
				for _, cand := range append([]Candidate{{CVEs: dr.CVEs}}, dr.Candidates...) {
					for _, c := range cand.CVEs {
						advisories[c.ID] = Advisory{
							Title:     "gadget: <b>a title</b> the review never quotes",
							Summary:   "The gadget evaluates `input` as code. See [the advisory](https://example.com).",
							Published: "2026-09-01T12:00:00Z",
						}
					}
				}
			}
			if len(advisories) == 0 {
				t.Fatal("the result names no CVE id, the test proves nothing")
			}
		}
		exp.Analysis.Result = writeResultFiles(t, analysisDir, exp.Analysis.Result, advisories)
		if got := len(exp.Analysis.Result.Advisories); got != len(advisories) {
			t.Fatalf("export %d reads %d advisories, want %d", i, got, len(advisories))
		}
		if err := exp.Run(context.Background(), noopEmit); err != nil {
			t.Fatalf("Run %d: %v", i, err)
		}
		archives[i] = readFile(t, filepath.Join(exportDir, "packages_npm.tar.gz"))
		manifest := readFile(t, filepath.Join(exportDir, "manifest.json"))
		if !createdAtLine.Match(manifest) {
			t.Fatalf("export %d: manifest.json has no createdAt line:\n%s", i, manifest)
		}
		manifests[i] = createdAtLine.ReplaceAll(manifest, nil)
	}
	if !bytes.Equal(archives[0], archives[1]) {
		t.Error("the archive's bytes changed with the analysis' advisories")
	}
	if !bytes.Equal(manifests[0], manifests[1]) {
		t.Errorf("manifest.json changed with the analysis' advisories:\n%s\nthen\n%s", manifests[0], manifests[1])
	}
}

func TestExportRefusesAManifestTheImportCannotRead(t *testing.T) {
	h := newTestHarness(t)
	analysisDir := filepath.Join(t.TempDir(), "analyses", "20260910T080000Z")
	h.buildAnalysis(analysisDir)
	exportDir := filepath.Join(t.TempDir(), "exports", "20260917T101502Z.tmp")
	if err := os.MkdirAll(exportDir, 0o775); err != nil {
		t.Fatal(err)
	}
	exp := h.newExport(t, analysisDir, exportDir, false)
	shipped := []shippedPackage{{File: strings.Repeat("a", archive.MaxManifestSize)}}
	err := exp.writeManifest(shipped, report.ArchiveManifest{}, h.store.SigningKey(), nil, analysisStatus{})
	if err == nil || !strings.Contains(err.Error(), "larger than the 16777216 bytes the import reads") {
		t.Fatalf("writeManifest = %v, want the manifest refused for its size", err)
	}
	if _, err := os.Stat(filepath.Join(exportDir, "manifest.json")); !os.IsNotExist(err) {
		t.Errorf("manifest.json was written: %v", err)
	}
}

func TestExportFailsOnAReviewTheImportWouldKeepOut(t *testing.T) {
	long := strings.Repeat("9", 257)
	for name, set := range map[string]func(*CVE){
		"a cve id over 256 bytes": func(c *CVE) { c.ID = "CVE-" + long },
	} {
		t.Run(name, func(t *testing.T) {
			h := newTestHarness(t)
			analysisDir := filepath.Join(t.TempDir(), "analyses", "20260910T080000Z")
			h.buildAnalysis(analysisDir)
			exportDir := filepath.Join(t.TempDir(), "exports", "20260917T101502Z.tmp")
			exp := reviewedExport(t, h, analysisDir, exportDir, "Only our own build calls the gadget.")
			gadget := &exp.Analysis.Result.Dependencies[1]
			gadget.Candidates[1].CVEs = append(gadget.Candidates[1].CVEs, CVE{ID: "CVE-GADGET-FIXED", Severity: "LOW", Package: "@scope/gadget@2.2.0", FixedIn: "2.2.1"})
			set(&gadget.Candidates[1].CVEs[len(gadget.Candidates[1].CVEs)-1])

			err := exp.Run(context.Background(), noopEmit)
			const cause = "the import would keep the review out"
			if err == nil || !strings.Contains(err.Error(), cause) {
				t.Fatalf("Run = %v, want an error saying %q", err, cause)
			}
			if _, err := os.Stat(filepath.Join(exportDir, "manifest.json")); !os.IsNotExist(err) {
				t.Errorf("manifest.json was written: %v", err)
			}
		})
	}
}

// The shipped set's own scan is the last word before signing: under
// refuse, a CVE no version fixes that the review does not list fails the
// export, whatever the analysis said.
func TestExportRefusesBeforeSigningAShippedCVEWithoutFixTheReviewMisses(t *testing.T) {
	h := newTestHarness(t)
	analysisDir := filepath.Join(t.TempDir(), "analyses", "20260910T080000Z")
	h.buildAnalysis(analysisDir)
	exportDir := filepath.Join(t.TempDir(), "exports", "20260917T101502Z.tmp")
	exp := h.newExport(t, analysisDir, exportDir, false)
	for i := range exp.Analysis.Result.Dependencies {
		d := &exp.Analysis.Result.Dependencies[i]
		d.CVEs = nil
		for j := range d.Candidates {
			d.Candidates[j].CVEs = nil
		}
	}
	exp.Review = policy.DefaultReview()
	exp.Review.CVEWithoutFix = policy.Refuse
	if problems := CheckReasons(exp.Analysis.Result, exp.Request, exp.Review); len(problems) > 0 {
		t.Fatalf("the queue-time check should pass: %q", problems)
	}

	err := exp.Run(context.Background(), noopEmit)
	const cause = "review.cveWithoutFix is refuse, yet the shipped set keeps @scope/gadget 2.1.0 with CVE-GADGET-SHARED"
	if err == nil || !strings.Contains(err.Error(), cause) {
		t.Fatalf("Run = %v, want an error saying %q", err, cause)
	}
	if _, err := os.Stat(filepath.Join(exportDir, "manifest.json")); !os.IsNotExist(err) {
		t.Errorf("manifest.json was written: %v", err)
	}
}

// A dependency the selection leaves out asks a reason under refuse, and
// review.left lists its CVEs; that listing must not let the same CVE ship
// in another package of the set unrefused.
func TestExportRefusesBeforeSigningAShippedCVEWithoutFixALeftOutDependencyLists(t *testing.T) {
	h := newTestHarness(t)
	analysisDir := filepath.Join(t.TempDir(), "analyses", "20260910T080000Z")
	h.buildAnalysis(analysisDir)
	exportDir := filepath.Join(t.TempDir(), "exports", "20260917T101502Z.tmp")
	exp := h.newExport(t, analysisDir, exportDir, false)
	for i := range exp.Analysis.Result.Dependencies {
		d := &exp.Analysis.Result.Dependencies[i]
		d.CVEs = nil
		for j := range d.Candidates {
			d.Candidates[j].CVEs = nil
		}
	}
	exp.Analysis.Result.Dependencies = append(exp.Analysis.Result.Dependencies, DependencyResult{
		Name: "lone", Current: "1.0.0", Best: "1.0.0",
		CVEs: []CVE{
			{ID: "CVE-GADGET-SHARED", Severity: "HIGH", Package: "@scope/gadget@2.1.0"},
			{ID: "CVE-TWICE", Severity: "CRITICAL", Package: "helper@3.0.0"},
			{ID: "CVE-MIXED", Severity: "HIGH", Package: "helper@3.0.0"},
			{ID: "CVE-LOW", Severity: "LOW", Package: "helper@3.0.0"},
		},
	})
	exp.Request.Reasons = []Reason{{Kind: CVEWithoutFixReason, Dependencies: []string{"lone"}, Text: "lone stays offline, reviewed"}}
	exp.Review = policy.DefaultReview()
	exp.Review.CVEWithoutFix = policy.Refuse
	if problems := CheckReasons(exp.Analysis.Result, exp.Request, exp.Review); len(problems) > 0 {
		t.Fatalf("the queue-time check should pass: %q", problems)
	}

	err := exp.Run(context.Background(), noopEmit)
	const cause = "review.cveWithoutFix is refuse, yet the shipped set keeps"
	if err == nil || !strings.Contains(err.Error(), cause) {
		t.Fatalf("Run = %v, want an error saying %q", err, cause)
	}
	if _, err := os.Stat(filepath.Join(exportDir, "manifest.json")); !os.IsNotExist(err) {
		t.Errorf("manifest.json was written: %v", err)
	}
}

func TestExportFailsBeforeAnyDownloadWithAKeyThatDoesNotRead(t *testing.T) {
	h := newTestHarness(t)
	analysisDir := filepath.Join(t.TempDir(), "analyses", "20260910T080000Z")
	h.buildAnalysis(analysisDir)
	exportDir := filepath.Join(t.TempDir(), "exports", "20260917T101502Z.tmp")
	exp := h.newExport(t, analysisDir, exportDir, false)
	keyFile := filepath.Join(h.root, "private", "signing-key.pem")
	if err := os.WriteFile(keyFile, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	fetched := 0
	h.onFetch = func() { fetched++ }
	rec := &stepRecorder{}

	err := exp.Run(context.Background(), rec.emit)
	if err == nil || !strings.Contains(err.Error(), keyFile) {
		t.Fatalf("Run = %v, want an error naming %s", err, keyFile)
	}
	if fetched != 0 {
		t.Errorf("%d tarballs fetched before the key was checked, want none", fetched)
	}
	// Without a failed step the screen would show the failure with no cause.
	assertExportFailedStatus(t, exportDir, "prepare", "store: signing key private/signing-key.pem is not")
	if len(rec.steps) == 0 || strings.Contains(rec.steps[0].Error, h.root) {
		t.Errorf("step events = %+v, want a prepare cause without %s", rec.steps, h.root)
	}
}

// TestExportDownloadRefusesAFileTheImportRefuses proves a package whose
// file name the import would refuse stops before any request leaves.
func TestExportDownloadRefusesAFileTheImportRefuses(t *testing.T) {
	h := newTestHarness(t)
	analysisDir := filepath.Join(t.TempDir(), "analyses", "20260910T080000Z")
	h.buildAnalysis(analysisDir)
	exportDir := filepath.Join(t.TempDir(), "exports", "20260917T101502Z.tmp")
	exp := h.newExport(t, analysisDir, exportDir, false)
	var fetched atomic.Int32
	registry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fetched.Add(1)
		_, _ = w.Write([]byte("bytes"))
	}))
	t.Cleanup(registry.Close)
	exp.Registry = &npm.Client{Registry: registry.URL, Attempts: 1, Backoff: func(int) time.Duration { return 0 }}
	if err := os.MkdirAll(filepath.Join(exportDir, "downloads"), 0o770); err != nil {
		t.Fatal(err)
	}
	sum := sha1.Sum([]byte("bytes"))
	integrity := "sha1-" + base64.StdEncoding.EncodeToString(sum[:])
	long, prerelease := strings.Repeat("a", 200), "1.0.0-"+strings.Repeat("b", 60)
	for _, p := range []npm.LockPackage{
		{Name: "-", Version: "1.0.0", Integrity: integrity},
		{Name: long, Version: prerelease, Integrity: integrity},
	} {
		_, _, err := exp.downloadOne(context.Background(), p)
		if err == nil || !strings.Contains(err.Error(), "the import refuses") {
			t.Errorf("downloadOne(%.20q) = %v, want a refusal", p.Name, err)
		}
	}
	if n := fetched.Load(); n != 0 {
		t.Errorf("registry got %d requests, want none", n)
	}
}

// TestExportDownloadRefusesAPathInTheVersion proves a lockfile version
// holding path parts never reaches the file system: a planted file beside
// the export stays, nothing new appears there, and the error names the
// package.
func TestExportDownloadRefusesAPathInTheVersion(t *testing.T) {
	h := newTestHarness(t)
	analysisDir := filepath.Join(t.TempDir(), "analyses", "20260910T080000Z")
	h.buildAnalysis(analysisDir)
	exportDir := filepath.Join(t.TempDir(), "exports", "20260917T101502Z.tmp")
	exp := h.newExport(t, analysisDir, exportDir, false)
	// A registry that answers every path lets the download reach the disk.
	anything := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("bytes"))
	}))
	t.Cleanup(anything.Close)
	exp.Registry = &npm.Client{Registry: anything.URL, Attempts: 1, Backoff: func(int) time.Duration { return 0 }}
	if err := os.MkdirAll(filepath.Join(exportDir, "downloads"), 0o770); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Dir(exportDir)
	planted := filepath.Join(outside, "escaped.tgz.part")
	if err := os.WriteFile(planted, []byte("keep"), 0o664); err != nil {
		t.Fatal(err)
	}

	sum := sha1.Sum([]byte("bytes"))
	integrity := "sha1-" + base64.StdEncoding.EncodeToString(sum[:])
	for _, p := range []npm.LockPackage{
		{Name: "express", Version: "1.0.0/../../../escaped", Integrity: integrity},
		{Name: "../escaped", Version: "1.0.0", Integrity: integrity},
	} {
		_, _, err := exp.downloadOne(context.Background(), p)
		if err == nil {
			t.Fatalf("downloadOne(%q, %q): want an error", p.Name, p.Version)
		}
		if !strings.Contains(err.Error(), p.Name) {
			t.Errorf("error %q does not name %s", err, p.Name)
		}
	}
	if data, err := os.ReadFile(planted); err != nil || string(data) != "keep" {
		t.Errorf("planted file = %q, %v; want it untouched", data, err)
	}
	entries, err := os.ReadDir(outside)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() != "escaped.tgz.part" && e.Name() != filepath.Base(exportDir) {
			t.Errorf("unexpected %s beside the export", e.Name())
		}
	}
}

// A step past prepare fails with an error naming a path under the data
// root; its cause, in the step event and in status.json, names none.
func TestExportDownloadCauseNamesNoDataDirectory(t *testing.T) {
	h := newTestHarness(t)
	analysisDir := filepath.Join(t.TempDir(), "analyses", "20260910T080000Z")
	h.buildAnalysis(analysisDir)
	if err := os.MkdirAll(filepath.Join(h.root, "cache"), 0o770); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(h.root, "cache", "tarballs"), nil, 0o660); err != nil {
		t.Fatal(err)
	}
	exportDir := filepath.Join(t.TempDir(), "exports", "20260917T101502Z.tmp")
	exp := h.newExport(t, analysisDir, exportDir, false)
	rec := &stepRecorder{}

	err := exp.Run(context.Background(), rec.emit)
	if err == nil || !strings.Contains(err.Error(), h.root) {
		t.Fatalf("Run = %v, want an error naming %s", err, h.root)
	}
	last := rec.steps[len(rec.steps)-1]
	if last.Name != "download" || last.Error == "" || strings.Contains(last.Error, h.root) {
		t.Errorf("last step = %+v, want a download cause without %s", last, h.root)
	}
	var status exportStatusFile
	if err := json.Unmarshal(readFile(t, filepath.Join(exportDir, "status.json")), &status); err != nil {
		t.Fatal(err)
	}
	for _, s := range status.Steps {
		if strings.Contains(s.Error, h.root) {
			t.Errorf("status.json step %+v names %s", s, h.root)
		}
	}
}

// npm pack names both @scope/gadget@2.1.0 and scope-gadget@2.1.0
// scope-gadget-2.1.0.tgz. The export names the scoped one apart, in
// stripped/ as in out/, and the manifest says which file holds which
// package. @scope/gadget always carries a publishConfig.
func TestExportNamesAScopedPackageApartWhenItsFileNameIsTaken(t *testing.T) {
	tests := []struct {
		name     string
		twinJSON string
		stripped bool
	}{
		{"the twin ships as published", `{"name":"scope-gadget","version":"2.1.0"}`, false},
		{"the twin carries a publishConfig too", `{"name":"scope-gadget","version":"2.1.0","publishConfig":{"access":"public"}}`, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newTestHarness(t)
			twin := makeTarball(t, tarFile{"package/package.json", tc.twinJSON})
			h.extra = map[string][]byte{"/scope-gadget/-/scope-gadget-2.1.0.tgz": twin}
			analysisDir := filepath.Join(t.TempDir(), "analyses", "20260910T080000Z")
			h.buildAnalysis(analysisDir)
			writeLockfile(t, filepath.Join(analysisDir, "project", "pnpm-lock.yaml"),
				npm.LockPackage{Name: "helper", Version: "3.0.0", Integrity: sriOf(h.helper)},
				npm.LockPackage{Name: "scope-gadget", Version: "2.1.0", Integrity: sriOf(twin)})

			exportDir := filepath.Join(t.TempDir(), "exports", "20260917T101502Z.tmp")
			if err := h.newExport(t, analysisDir, exportDir, true).Run(context.Background(), noopEmit); err != nil {
				t.Fatalf("Run: %v", err)
			}

			data, err := os.ReadFile(filepath.Join(exportDir, "packages_npm.tar.gz"))
			if err != nil {
				t.Fatal(err)
			}
			entries := readArchive(t, data)
			for file, want := range map[string]string{
				"out/scope-gadget-2.1.0.tgz": "scope-gadget",
				"out/scope~gadget-2.1.0.tgz": "@scope/gadget",
			} {
				body, ok := entries[file]
				if !ok {
					t.Errorf("archive has no %s; have %v", file, exportArchiveKeys(entries))
					continue
				}
				got := readGadgetManifest(t, body)
				if got["name"] != want || got["version"] != "2.1.0" {
					t.Errorf("%s holds %v, want %s 2.1.0", file, got, want)
				}
				if _, ok := got["publishConfig"]; ok {
					t.Errorf("%s still has publishConfig", file)
				}
			}
			if !tc.stripped && entries["out/scope-gadget-2.1.0.tgz"] != string(twin) {
				t.Error("out/scope-gadget-2.1.0.tgz does not hold the twin's bytes as published")
			}
			if _, ok := entries["out/scope-gadget-2.2.0.tgz"]; !ok {
				t.Errorf("@scope/gadget 2.2.0 collides with nothing and lost its name; have %v", exportArchiveKeys(entries))
			}

			var manifest report.Manifest
			readJSON(t, filepath.Join(exportDir, "manifest.json"), &manifest)
			byKey := map[string]report.PackageEntry{}
			for _, p := range manifest.Packages {
				byKey[p.Name+"@"+p.Version] = p
			}
			for key, want := range map[string]report.PackageEntry{
				"@scope/gadget@2.1.0": {File: "scope~gadget-2.1.0.tgz", PublishConfigStripped: true},
				"scope-gadget@2.1.0":  {File: "scope-gadget-2.1.0.tgz", PublishConfigStripped: tc.stripped},
				"@scope/gadget@2.2.0": {File: "scope-gadget-2.2.0.tgz", PublishConfigStripped: true},
			} {
				got := byKey[key]
				if got.File != want.File || got.PublishConfigStripped != want.PublishConfigStripped {
					t.Errorf("manifest entry of %s = file %q, stripped %v; want %q, %v",
						key, got.File, got.PublishConfigStripped, want.File, want.PublishConfigStripped)
				}
			}
		})
	}
}

// fileNamePattern07 is the file name the import of sealift 0.7.0 accepts
// under out/.
var fileNamePattern07 = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._~+-]*\.tgz$`)

func TestExportFileNames(t *testing.T) {
	pkg := func(name, version string) npm.LockPackage { return npm.LockPackage{Name: name, Version: version} }
	tests := []struct {
		name string
		pkgs []npm.LockPackage
		want []string
	}{
		{"no collision keeps the pack names",
			[]npm.LockPackage{pkg("@a/b", "1.0.0"), pkg("a-b", "2.0.0"), pkg("left-pad", "1.3.0")},
			[]string{"a-b-1.0.0.tgz", "a-b-2.0.0.tgz", "left-pad-1.3.0.tgz"}},
		{"the scoped package moves",
			[]npm.LockPackage{pkg("@a/b", "1.0.0"), pkg("a-b", "1.0.0")},
			[]string{"a~b-1.0.0.tgz", "a-b-1.0.0.tgz"}},
		{"whatever the order",
			[]npm.LockPackage{pkg("a-b", "1.0.0"), pkg("@a/b", "1.0.0")},
			[]string{"a-b-1.0.0.tgz", "a~b-1.0.0.tgz"}},
		{"two scoped packages both move",
			[]npm.LockPackage{pkg("@a-b/c", "1.0.0"), pkg("@a/b-c", "1.0.0")},
			[]string{"a-b~c-1.0.0.tgz", "a~b-c-1.0.0.tgz"}},
		{"a prerelease keeps its version",
			[]npm.LockPackage{pkg("a-b", "1.0.0-rc.1+build.5"), pkg("@a/b", "1.0.0-rc.1+build.5")},
			[]string{"a-b-1.0.0-rc.1+build.5.tgz", "a~b-1.0.0-rc.1+build.5.tgz"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := exportFileNames(tc.pkgs)
			if err != nil {
				t.Fatalf("exportFileNames: %v", err)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("exportFileNames = %v, want %v", got, tc.want)
			}
			for _, file := range got {
				if !fileNamePattern07.MatchString(file) {
					t.Errorf("%q does not match the 0.7.0 import's file pattern", file)
				}
			}
		})
	}
}

// A legacy name may hold ~, so a renamed file can still land on another
// package's name. The export then fails and names both packages.
func TestExportFileNamesRefuseANameTakenTwice(t *testing.T) {
	pkgs := []npm.LockPackage{{Name: "@a/b", Version: "1.0.0"}, {Name: "a-b", Version: "1.0.0"}, {Name: "a~b", Version: "1.0.0"}}
	got, err := exportFileNames(pkgs)
	if err == nil {
		t.Fatalf("exportFileNames = %v, want an error", got)
	}
	for _, want := range []string{"@a/b@1.0.0", "a~b@1.0.0", "a~b-1.0.0.tgz"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not name %q", err, want)
		}
	}
}

// npm accepts a name or scope starting with - or ~, and the registry holds
// the package "-", but the import refuses a file name that starts so, or one
// over 255 bytes. The export refuses it first, naming the package.
func TestExportFileNamesRefuseAFileTheImportRefuses(t *testing.T) {
	long, prerelease := strings.Repeat("a", 200), "1.0.0-"+strings.Repeat("b", 60)
	for _, tc := range []struct{ label, name, version, file string }{
		{"hyphen", "-", "1.0.0", "--1.0.0.tgz"},
		{"tilde", "~tilde", "1.0.0", "~tilde-1.0.0.tgz"},
		{"hyphen scope", "@-scope/pkg", "1.0.0", "-scope-pkg-1.0.0.tgz"},
		{"tilde scope", "@~scope/pkg", "1.0.0", "~scope-pkg-1.0.0.tgz"},
		// A valid name and version whose file runs to 271 bytes.
		{"over 255 bytes", long, prerelease, long + "-" + prerelease + ".tgz"},
	} {
		t.Run(tc.label, func(t *testing.T) {
			pkgs := []npm.LockPackage{{Name: "left-pad", Version: "1.3.0"}, {Name: tc.name, Version: tc.version}}
			got, err := exportFileNames(pkgs)
			if err == nil {
				t.Fatalf("exportFileNames = %v, want an error", got)
			}
			for _, want := range []string{tc.name + "@" + tc.version, tc.file, "the import refuses"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not name %q", err, want)
				}
			}
		})
	}
}

func TestExportOfAPackageNamedWithALeadingHyphenFailsUnsigned(t *testing.T) {
	h := newTestHarness(t)
	hyphen := makeTarball(t, tarFile{"package/package.json", `{"name":"-","version":"1.0.0"}`})
	h.extra = map[string][]byte{"/-/-/--1.0.0.tgz": hyphen}
	analysisDir := filepath.Join(t.TempDir(), "analyses", "20260910T080000Z")
	h.buildAnalysis(analysisDir)
	writeLockfile(t, filepath.Join(analysisDir, "project", "pnpm-lock.yaml"),
		npm.LockPackage{Name: "helper", Version: "3.0.0", Integrity: sriOf(h.helper)},
		npm.LockPackage{Name: "-", Version: "1.0.0", Integrity: sriOf(hyphen)})

	exportDir := filepath.Join(t.TempDir(), "exports", "20260917T101502Z.tmp")
	if err := h.newExport(t, analysisDir, exportDir, true).Run(context.Background(), noopEmit); err == nil {
		t.Fatal("Run = <nil>, want the export refused")
	}
	assertExportFailedStatus(t, exportDir, "download", "-@1.0.0 would ship as --1.0.0.tgz")
}

// exportWithDatabaseDate runs an export whose analysis records status as its
// status.json, and returns the manifest it signed.
func exportWithDatabaseDate(t *testing.T, status string) []byte {
	t.Helper()
	h := newTestHarness(t)
	analysisDir := filepath.Join(t.TempDir(), "analyses", "20260910T080000Z")
	h.buildAnalysis(analysisDir)
	if err := os.WriteFile(filepath.Join(analysisDir, "status.json"), []byte(status), 0o664); err != nil {
		t.Fatal(err)
	}
	exportDir := filepath.Join(t.TempDir(), "exports", "20260917T101502Z.tmp")
	if err := h.newExport(t, analysisDir, exportDir, false).Run(context.Background(), noopEmit); err != nil {
		t.Fatalf("Run: %v", err)
	}
	assertSigned(t, exportDir, h.store.SigningKey())
	data, err := os.ReadFile(filepath.Join(exportDir, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// signedDatabaseDate returns review.cveDatabase as the manifest holds it
// and whether the key is there, and checks the import reads the day read.
func signedDatabaseDate(t *testing.T, manifest []byte, read string) (string, bool) {
	t.Helper()
	var written struct {
		Review struct {
			CVEDatabase *string `json:"cveDatabase"`
		} `json:"review"`
	}
	if err := json.Unmarshal(manifest, &written); err != nil {
		t.Fatal(err)
	}
	var review *archive.Review
	var problem string
	if eco, err := archive.ManifestEcosystem(manifest); err == nil && eco == archive.Pip {
		m, err := archive.ParsePipManifest(manifest)
		if err != nil {
			t.Fatalf("ParsePipManifest: %v", err)
		}
		review, problem = m.Review, m.ReviewProblem
	} else {
		m, err := archive.ParseManifest(manifest)
		if err != nil {
			t.Fatalf("ParseManifest: %v", err)
		}
		review, problem = m.Review, m.ReviewProblem
	}
	if review == nil || problem != "" || review.CVEDatabase != read || review.Dropped != nil {
		t.Errorf("the import read %+v, %q, want the date %q and nothing dropped", review, problem, read)
	}
	if written.Review.CVEDatabase == nil {
		return "", false
	}
	return *written.Review.CVEDatabase, true
}

func TestExportSignsTheCVEDatabaseDateInTheReview(t *testing.T) {
	// The day is the database's in UTC: 23:30 two hours west of UTC is the
	// next day there.
	manifest := exportWithDatabaseDate(t, `{"createdAt":"2026-11-29T08:00:00Z","trivyVersion":"0.72.0","trivyDbDate":"2026-11-29T23:30:00-02:00"}`)
	if got, ok := signedDatabaseDate(t, manifest, "2026-11-30"); !ok || got != "2026-11-30" {
		t.Errorf("review.cveDatabase = %q (written: %v), want \"2026-11-30\"", got, ok)
	}
}

func TestExportSummaryNamesTheDatabaseDayTheReviewSigns(t *testing.T) {
	h := newTestHarness(t)
	analysisDir := filepath.Join(t.TempDir(), "analyses", "20260910T080000Z")
	h.buildAnalysis(analysisDir)
	status := `{"createdAt":"2026-11-29T08:00:00Z","trivyVersion":"0.72.0","trivyDbDate":"2026-11-29T23:30:00-02:00"}`
	if err := os.WriteFile(filepath.Join(analysisDir, "status.json"), []byte(status), 0o664); err != nil {
		t.Fatal(err)
	}
	exportDir := filepath.Join(t.TempDir(), "exports", "20260917T101502Z.tmp")
	if err := h.newExport(t, analysisDir, exportDir, false).Run(context.Background(), noopEmit); err != nil {
		t.Fatalf("Run: %v", err)
	}
	summary, err := os.ReadFile(filepath.Join(exportDir, "summary.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(summary, []byte("- Trivy DB date: 2026-11-30\n")) {
		t.Errorf("summary.md does not name the UTC day the review signs, 2026-11-30:\n%s", summary)
	}
}

// captureWarnings sends the default logger to a buffer for the test's
// length and returns a function that reads what it holds.
func captureWarnings(t *testing.T) func() string {
	t.Helper()
	var logged bytes.Buffer
	var mu sync.Mutex
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&lockedWriter{w: &logged, mu: &mu}, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return func() string {
		mu.Lock()
		defer mu.Unlock()
		return logged.String()
	}
}

func TestExportWarnsOnceAboutAnUnreadableAnalysisStatus(t *testing.T) {
	h := newTestHarness(t)
	analysisDir := filepath.Join(t.TempDir(), "analyses", "20260910T080000Z")
	h.buildAnalysis(analysisDir)
	if err := os.WriteFile(filepath.Join(analysisDir, "status.json"), []byte("{"), 0o664); err != nil {
		t.Fatal(err)
	}
	logged := captureWarnings(t)
	exportDir := filepath.Join(t.TempDir(), "exports", "20260917T101502Z.tmp")
	if err := h.newExport(t, analysisDir, exportDir, false).Run(context.Background(), noopEmit); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if n := strings.Count(logged(), "could not read analysis status"); n != 1 {
		t.Errorf("the export warned %d times about the analysis status, want once:\n%s", n, logged())
	}
}

func TestExportSignsNoDateWhenTheAnalysisHasNone(t *testing.T) {
	for name, status := range map[string]string{
		"no date":                `{"createdAt":"2026-11-29T08:00:00Z","trivyVersion":"0.72.0"}`,
		"the zero time":          `{"createdAt":"2026-11-29T08:00:00Z","trivyVersion":"0.72.0","trivyDbDate":"0001-01-01T00:00:00Z"}`,
		"after year 9999 in UTC": `{"createdAt":"2026-11-29T08:00:00Z","trivyVersion":"0.72.0","trivyDbDate":"9999-12-31T23:30:00-01:00"}`,
		"before year 0 in UTC":   `{"createdAt":"2026-11-29T08:00:00Z","trivyVersion":"0.72.0","trivyDbDate":"0000-01-01T00:30:00+01:00"}`,
	} {
		t.Run(name, func(t *testing.T) {
			if got, ok := signedDatabaseDate(t, exportWithDatabaseDate(t, status), ""); ok {
				t.Errorf("review.cveDatabase = %q, want no key", got)
			}
		})
	}
}

func TestExportSignsTheReviewOfAnAddWithItsPeerReason(t *testing.T) {
	h := newTestHarness(t)
	analysisDir := filepath.Join(t.TempDir(), "analyses", "20260910T080000Z")
	h.buildAnalysis(analysisDir)
	exportDir := filepath.Join(t.TempDir(), "exports", "20260917T101502Z.tmp")
	if err := os.MkdirAll(exportDir, 0o775); err != nil {
		t.Fatal(err)
	}
	exp := h.newExport(t, analysisDir, exportDir, false)
	exp.Analysis.Result = addMoveResult()
	exp.Request = request(map[string][]string{"zod": {"3.23.8"}, "react-dom": {"19.1.0"}},
		jumpReason("We move to react 19.", "react-dom"),
		peerReason("React follows in the next release.", "react-dom"))
	if problems := CheckReasons(exp.Analysis.Result, exp.Request, askReasons()); len(problems) > 0 {
		t.Fatalf("CheckReasons = %v, want the add queued", problems)
	}
	if err := exp.writeManifest(shippedAdded(exp), report.ArchiveManifest{}, h.store.SigningKey(), nil, analysisStatus{}); err != nil {
		t.Fatalf("writeManifest = %v, want the add's review signed", err)
	}
	var m report.Manifest
	if err := json.Unmarshal(readFile(t, filepath.Join(exportDir, "manifest.json")), &m); err != nil {
		t.Fatal(err)
	}
	if m.Review == nil || len(m.Review.Peers) != 1 || m.Review.Peers[0].Dependency != "react-dom" || m.Review.Peers[0].Reason != "React follows in the next release." {
		t.Errorf("review = %+v, want the react-dom peer conflict with its reason", m.Review)
	}
}

func TestExportOfAnAddComparesItsFindingsWithWhatTheProjectHeld(t *testing.T) {
	h := newTestHarness(t)
	dir := filepath.Join(t.TempDir(), "analyses", "20260910T080000Z")
	widgets10 := npm.LockPackage{Name: "widgets", Version: "1.0.0", Integrity: sriOf([]byte("widgets-1.0.0"))}
	widgets11 := npm.LockPackage{Name: "widgets", Version: "1.1.0", Integrity: sriOf(h.widgets)}
	gadget := npm.LockPackage{Name: "@scope/gadget", Version: "2.1.0", Integrity: sriOf(h.gadget21)}
	helper := npm.LockPackage{Name: "helper", Version: "3.0.0", Integrity: sriOf(h.helper)}
	writeLockfile(t, filepath.Join(dir, "project", "pnpm-lock.yaml"), widgets10, helper)
	writeLockfile(t, filepath.Join(dir, "candidates", "widgets@1.1.0", "pnpm-lock.yaml"), widgets11, helper)
	// The added package's probe holds it alone: the project's packages
	// outside it are neither fixed nor remaining there.
	writeLockfile(t, filepath.Join(dir, "candidates", "@scope", "gadget@2.1.0", "pnpm-lock.yaml"), gadget)
	writeLockfile(t, filepath.Join(dir, "combined", "pnpm-lock.yaml"), widgets11, gadget)
	for name, body := range map[string]string{
		"project.trivy.json": `{"SchemaVersion": 2, "Results": [{"Vulnerabilities": [
    {"VulnerabilityID": "CVE-WIDGET-OLD", "PkgName": "widgets", "InstalledVersion": "1.0.0", "FixedVersion": "1.1.0", "Severity": "HIGH", "Title": "widgets bug"},
    {"VulnerabilityID": "CVE-HELPER", "PkgName": "helper", "InstalledVersion": "3.0.0", "Severity": "LOW", "Title": "helper bug"}
  ]}]}`,
		"candidates.trivy.json": `{"SchemaVersion": 2, "Results": [{"Vulnerabilities": [
    {"VulnerabilityID": "CVE-GADGET-NEW", "PkgName": "@scope/gadget", "InstalledVersion": "2.1.0", "Severity": "MEDIUM", "Title": "gadget new bug"},
    {"VulnerabilityID": "CVE-HELPER", "PkgName": "helper", "InstalledVersion": "3.0.0", "Severity": "LOW", "Title": "helper bug"}
  ]}]}`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o664); err != nil {
			t.Fatal(err)
		}
	}
	exportDir := filepath.Join(t.TempDir(), "exports", "20260917T101502Z.tmp")
	if err := os.MkdirAll(exportDir, 0o775); err != nil {
		t.Fatal(err)
	}
	exp := h.newExport(t, dir, exportDir, false)
	exp.Analysis.Result = Result{
		Dependencies: []DependencyResult{
			{Name: "@scope/gadget", Candidates: []Candidate{{Version: "2.1.0"}}},
			{Name: "widgets", Current: "1.0.0", Candidates: []Candidate{{Version: "1.1.0"}}},
		},
		Add: &AddResult{Packages: []AddedPackage{{Name: "@scope/gadget", Version: "2.1.0"}}},
	}
	exp.Request = request(map[string][]string{"@scope/gadget": {"2.1.0"}, "widgets": {"1.1.0"}})
	if err := exp.writeFindingsCSV(); err != nil {
		t.Fatalf("writeFindingsCSV: %v", err)
	}
	got := string(readFile(t, filepath.Join(exportDir, "findings.csv")))
	for _, want := range []string{
		"@scope/gadget,,2.1.0,@scope/gadget,2.1.0,CVE-GADGET-NEW,medium,introduced",
		"widgets,1.0.0,1.1.0,helper,3.0.0,CVE-HELPER,low,remaining",
		"widgets,1.0.0,1.1.0,widgets,1.0.0,CVE-WIDGET-OLD,high,fixed",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("findings.csv lacks %q:\n%s", want, got)
		}
	}
	if n := strings.Count(got, "helper,3.0.0,CVE-HELPER"); n != 1 {
		t.Errorf("findings.csv holds %d helper rows, want one, in the widgets tree:\n%s", n, got)
	}
	if n := strings.Count(got, "\n@scope/gadget,"); n != 1 {
		t.Errorf("findings.csv holds %d gadget rows, want its own CVE only:\n%s", n, got)
	}
}

func TestHeldInKeepsOnlyTheHeldVersionsTheAddNoLongerHolds(t *testing.T) {
	held := []string{"express@4.18.0", "lodash@3.10.1", "lodash@4.17.20", "qs@6.0.0"}
	// The add keeps lodash 3.10.1 through another dependency and moves
	// 4.17.20 to 4.17.21; only the moved version can read fixed.
	combined := []string{"express@4.21.0", "lodash@3.10.1", "lodash@4.17.21", "qs@6.0.0"}
	selected := []string{"express@4.21.0", "lodash@4.17.21"}
	got := heldIn(held, combined, selected, "express", "4.18.0")
	if want := []string{"express@4.18.0", "lodash@4.17.20"}; !slices.Equal(got, want) {
		t.Errorf("heldIn = %q, want %q", got, want)
	}
}

func TestHeldInReadsAHeldPackageTheAddStillHoldsAsTheProjectHeldIt(t *testing.T) {
	held := []string{"express@4.18.0", "debug@2.6.9", "lodash@4.17.20"}
	combined := []string{"express@4.21.0", "debug@2.6.9", "lodash@4.17.21"}
	selected := []string{"express@4.21.0", "debug@2.6.9", "lodash@4.17.21"}
	ix := rank.NewIndex([]rank.Finding{
		{ID: "CVE-DEBUG", Package: "debug", Version: "2.6.9", Severity: rank.High},
		{ID: "CVE-LODASH", Package: "lodash", Version: "4.17.20", Severity: rank.High, FixedVersion: "4.17.21"},
	})
	rows := report.FindingsRows(ix, []report.DependencyResolution{{
		Name: "express", CurrentVersion: "4.18.0", SelectedVersion: "4.21.0",
		CurrentKeys: heldIn(held, combined, selected, "express", "4.18.0"), SelectedKeys: selected,
	}})
	got := map[string]rank.Status{}
	for _, r := range rows {
		got[r.VulnerabilityID] = r.Status
	}
	if got["CVE-DEBUG"] != rank.Remaining {
		t.Errorf("debug 2.6.9's CVE reads %q, want %q: the project held it", got["CVE-DEBUG"], rank.Remaining)
	}
	if got["CVE-LODASH"] != rank.Fixed {
		t.Errorf("the moved lodash's CVE reads %q, want %q", got["CVE-LODASH"], rank.Fixed)
	}
}

func TestExportRefusesASignedAddedPackageItDoesNotShipWithTheCauseAndRemedy(t *testing.T) {
	h := newTestHarness(t)
	analysisDir := filepath.Join(t.TempDir(), "analyses", "20260910T080000Z")
	h.buildAnalysis(analysisDir)
	exportDir := filepath.Join(t.TempDir(), "exports", "20260917T101502Z.tmp")
	if err := os.MkdirAll(exportDir, 0o775); err != nil {
		t.Fatal(err)
	}
	exp := h.newExport(t, analysisDir, exportDir, false)
	exp.Analysis.Result = addMoveResult()
	exp.Request = request(map[string][]string{"zod": {"3.23.8"}, "react-dom": {"19.1.0"}},
		jumpReason("We move to react 19.", "react-dom"),
		peerReason("React follows in the next release.", "react-dom"))
	err := exp.writeManifest(nil, report.ArchiveManifest{}, h.store.SigningKey(), nil, analysisStatus{})
	if err == nil || !strings.Contains(err.Error(), "no probe the selection takes holds it") || !strings.Contains(err.Error(), "analyse the project again") {
		t.Errorf("writeManifest = %v, want the cause named with its remedy", err)
	}
}

func TestExportRefusesToShipANewPackageItsReviewDoesNotSign(t *testing.T) {
	h := newTestHarness(t)
	analysisDir := filepath.Join(t.TempDir(), "analyses", "20260910T080000Z")
	h.buildAnalysis(analysisDir)
	exportDir := filepath.Join(t.TempDir(), "exports", "20260917T101502Z.tmp")
	if err := os.MkdirAll(exportDir, 0o775); err != nil {
		t.Fatal(err)
	}
	exp := h.newExport(t, analysisDir, exportDir, false)
	exp.Analysis.Result = addReviewResult()
	exp.Request = request(map[string][]string{"zod": {"3.23.8"}})
	// zod's tree also holds css-box-model, which the add records via
	// react-beautiful-dnd, left out.
	shipped := append(shippedAdded(exp), shippedPackage{LockPackage: npm.LockPackage{Name: "css-box-model", Version: "1.2.1"}})
	err := exp.writeManifest(shipped, report.ArchiveManifest{}, h.store.SigningKey(), nil, analysisStatus{})
	if err == nil || !strings.Contains(err.Error(), "css-box-model@1.2.1") {
		t.Errorf("writeManifest = %v, want css-box-model@1.2.1 refused: shipped, new and unsigned", err)
	}
}

func TestExportRefusesToShipANewPackageTheAddNeverRecorded(t *testing.T) {
	h := newTestHarness(t)
	analysisDir := filepath.Join(t.TempDir(), "analyses", "20260910T080000Z")
	h.buildAnalysis(analysisDir)
	exportDir := filepath.Join(t.TempDir(), "exports", "20260917T101502Z.tmp")
	if err := os.MkdirAll(exportDir, 0o775); err != nil {
		t.Fatal(err)
	}
	exp := h.newExport(t, analysisDir, exportDir, false)
	exp.Analysis.Result = addReviewResult()
	exp.Request = request(map[string][]string{"zod": {"3.23.8"}})
	shipped := append(shippedAdded(exp), shippedPackage{LockPackage: npm.LockPackage{Name: "unrecorded", Version: "1.0.0"}})
	err := exp.writeManifest(shipped, report.ArchiveManifest{}, h.store.SigningKey(), nil, analysisStatus{})
	if err == nil || !strings.Contains(err.Error(), "unrecorded@1.0.0") {
		t.Errorf("writeManifest = %v, want unrecorded@1.0.0 refused: shipped, new and unsigned", err)
	}
}

func TestExportOfAnAddListsTheFindingsOfWhatItShipsOnly(t *testing.T) {
	h := newTestHarness(t)
	dir := filepath.Join(t.TempDir(), "analyses", "20261201T080000Z")
	pkg := func(name, version string) npm.LockPackage {
		return npm.LockPackage{Name: name, Version: version, Integrity: sriOf([]byte(name + version))}
	}
	// zod's probe holds the react move it peers on, which the selection
	// leaves out, so react ships with zod; only the combined resolve
	// places stray, which no probe ships.
	writeLockfile(t, filepath.Join(dir, "candidates", "zod@3.23.8", "pnpm-lock.yaml"), pkg("zod", "3.23.8"), pkg("react", "19.0.0"))
	writeLockfile(t, filepath.Join(dir, "combined", "pnpm-lock.yaml"), pkg("zod", "3.23.8"), pkg("stray", "1.0.0"))
	writeLockfile(t, filepath.Join(dir, "project", "pnpm-lock.yaml"), pkg("react", "18.3.1"))
	for name, body := range map[string]string{
		"project.trivy.json": `{"SchemaVersion": 2, "Results": []}`,
		"candidates.trivy.json": `{"SchemaVersion": 2, "Results": [{"Vulnerabilities": [
    {"VulnerabilityID": "CVE-REACT", "PkgName": "react", "InstalledVersion": "19.0.0", "Severity": "HIGH", "Title": "react bug"},
    {"VulnerabilityID": "CVE-STRAY", "PkgName": "stray", "InstalledVersion": "1.0.0", "Severity": "LOW", "Title": "stray bug"}
  ]}]}`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o664); err != nil {
			t.Fatal(err)
		}
	}
	exportDir := filepath.Join(t.TempDir(), "exports", "20261201T090000Z.tmp")
	if err := os.MkdirAll(exportDir, 0o775); err != nil {
		t.Fatal(err)
	}
	exp := h.newExport(t, dir, exportDir, false)
	exp.Analysis.Result = Result{
		Dependencies: []DependencyResult{
			{Name: "zod", Candidates: []Candidate{{Version: "3.23.8"}}},
			{Name: "react", Current: "18.3.1", Candidates: []Candidate{{Version: "19.0.0"}}},
		},
		Add: &AddResult{Packages: []AddedPackage{{Name: "zod", Version: "3.23.8"}, {Name: "stray", Version: "1.0.0", Via: "zod"}}},
	}
	exp.Request = request(map[string][]string{"zod": {"3.23.8"}})
	if err := exp.writeFindingsCSV(); err != nil {
		t.Fatalf("writeFindingsCSV: %v", err)
	}
	got := string(readFile(t, filepath.Join(exportDir, "findings.csv")))
	if !strings.Contains(got, "zod,,3.23.8,react,19.0.0,CVE-REACT,high,introduced") {
		t.Errorf("findings.csv lacks the CVE of react, which zod's probe ships:\n%s", got)
	}
	if strings.Contains(got, "CVE-STRAY") {
		t.Errorf("findings.csv lists stray, which no probe ships:\n%s", got)
	}
}

// withoutExport is reviewedExport of an analysis that left alpha and zeta
// out, recorded out of order, as missing on the harness's registry, with
// a reason for each given in the order of reasons.
func withoutExport(t *testing.T, h *testHarness, analysisDir, exportDir string, reasons ...Reason) *Export {
	t.Helper()
	exp := reviewedExport(t, h, analysisDir, exportDir, "Only our own build calls the gadget.")
	host := hostOf(h.registry.URL)
	exp.Analysis.Result.Without = []MissingDependency{
		{Name: "zeta", Version: "1.0.0", Registry: host, Direct: true},
		{Name: "alpha", Version: "2.0.0", Registry: host, Unknown: true, Direct: true},
	}
	exp.Request.Reasons = append(exp.Request.Reasons, reasons...)
	if problems := CheckReasons(exp.Analysis.Result, exp.Request, policy.DefaultReview()); len(problems) > 0 {
		t.Fatalf("the export's reasons should pass: %q", problems)
	}
	return exp
}

func TestSealsAnAnalysisWithoutADependencyTwiceToTheSameSHA256(t *testing.T) {
	h := newTestHarness(t)
	analysisDir := filepath.Join(t.TempDir(), "analyses", "20260910T080000Z")
	h.buildAnalysis(analysisDir)
	alpha := Reason{Kind: MissingReason, Dependencies: []string{"alpha"}, Text: "It crosses next week."}
	zeta := Reason{Kind: MissingReason, Dependencies: []string{"zeta"}, Text: "The vendor ships it apart."}

	var sums [2]string
	var reviews [2]*archive.Review
	for i, reasons := range [][]Reason{{alpha, zeta}, {zeta, alpha}} {
		exportDir := filepath.Join(t.TempDir(), "exports", "20260917T101502Z.tmp")
		if err := withoutExport(t, h, analysisDir, exportDir, reasons...).Run(context.Background(), noopEmit); err != nil {
			t.Fatalf("Run %d: %v", i, err)
		}
		m, err := archive.ParseManifest(readFile(t, filepath.Join(exportDir, "manifest.json")))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(readFile(t, filepath.Join(exportDir, "packages_npm.tar.gz")))
		if m.Archive.SHA256 != hex.EncodeToString(sum[:]) {
			t.Errorf("export %d: manifest names sha256 %s, the archive has %x", i, m.Archive.SHA256, sum)
		}
		sums[i], reviews[i] = m.Archive.SHA256, m.Review
	}
	if sums[0] != sums[1] {
		t.Errorf("the same analysis sealed twice gave %s and %s", sums[0], sums[1])
	}
	host := hostOf(h.registry.URL)
	want := []archive.ReviewMissing{
		{Dependency: "alpha", Version: "2.0.0", Registry: host, Reason: "It crosses next week."},
		{Dependency: "zeta", Version: "1.0.0", Registry: host, Reason: "The vendor ships it apart."},
	}
	for i, r := range reviews {
		if r == nil || !reflect.DeepEqual(r.Missing, want) {
			t.Errorf("export %d: the import reads review.missing %+v, want %+v sorted by name", i, r, want)
		}
	}
}

func TestSealingADependencyLeftOutKeepsTheManifestsFormatVersion(t *testing.T) {
	h := newTestHarness(t)
	analysisDir := filepath.Join(t.TempDir(), "analyses", "20260910T080000Z")
	h.buildAnalysis(analysisDir)
	exportDir := filepath.Join(t.TempDir(), "exports", "20260917T101502Z.tmp")
	exp := withoutExport(t, h, analysisDir, exportDir,
		Reason{Kind: MissingReason, Dependencies: []string{"alpha"}, Text: "Later."},
		Reason{Kind: MissingReason, Dependencies: []string{"zeta"}, Text: "Apart."})
	if err := exp.Run(context.Background(), noopEmit); err != nil {
		t.Fatalf("Run: %v", err)
	}
	var manifest map[string]any
	if err := json.Unmarshal(readFile(t, filepath.Join(exportDir, "manifest.json")), &manifest); err != nil {
		t.Fatal(err)
	}
	review, _ := manifest["review"].(map[string]any)
	if manifest["formatVersion"] != float64(2) || review == nil || review["missing"] == nil {
		t.Errorf("manifest formatVersion = %v with review.missing %v, want 2 with the list", manifest["formatVersion"], review["missing"])
	}
}

func TestRefusesToSealALeftOutDependencyTheRegistryNowHolds(t *testing.T) {
	reasons := []Reason{
		{Kind: MissingReason, Dependencies: []string{"alpha"}, Text: "Later."},
		{Kind: MissingReason, Dependencies: []string{"zeta"}, Text: "Apart."},
	}
	for _, tc := range []struct {
		name string
		edit func(h *testHarness, exp *Export)
		want string
	}{
		{"a version published since", func(h *testHarness, _ *Export) {
			h.extra = map[string][]byte{"/zeta": []byte(`{"name":"zeta","versions":{"1.0.0":{"name":"zeta","version":"1.0.0"}}}`)}
		}, "zeta 1.0.0 is now on HOST; analyse again"},
		{"a package published since", func(h *testHarness, _ *Export) {
			h.extra = map[string][]byte{"/alpha": []byte(`{"name":"alpha","versions":{"2.0.0":{"name":"alpha","version":"2.0.0"}}}`)}
		}, "alpha 2.0.0 is now on HOST; analyse again"},
		{"another registry", func(_ *testHarness, exp *Export) {
			exp.Analysis.Result.Without[0].Registry = "registry.npmjs.org"
		}, "the analysis found zeta 1.0.0 missing on registry.npmjs.org, and the registry is now HOST; analyse again"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newTestHarness(t)
			analysisDir := filepath.Join(t.TempDir(), "analyses", "20260910T080000Z")
			h.buildAnalysis(analysisDir)
			exportDir := filepath.Join(t.TempDir(), "exports", "20260917T101502Z.tmp")
			exp := withoutExport(t, h, analysisDir, exportDir, reasons...)
			tc.edit(h, exp)
			err := exp.Run(context.Background(), noopEmit)
			want := strings.ReplaceAll(tc.want, "HOST", hostOf(h.registry.URL))
			if !errors.Is(err, ErrLeftOut) || !strings.Contains(err.Error(), want) {
				t.Fatalf("Run = %v, want ErrLeftOut with %q", err, want)
			}
			if _, err := os.Stat(filepath.Join(exportDir, "manifest.json")); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("a refused export left a manifest: %v", err)
			}
			if got := h.requests.Load(); strings.Contains(tc.name, "registry") && got != 0 {
				t.Errorf("the export read %d documents from a registry the analysis never asked", got)
			}
		})
	}
}

func TestRefusesToSealALeftOutPinTheIndexNowNames(t *testing.T) {
	ix := piptest.NewIndex(t)
	ix.Add(piptest.Dist{Name: "pandas", Version: "2.2.3", Tag: "py3-none-any", Uploaded: released})
	host := hostOf(ix.URL)
	client := &pip.Client{Index: ix.URL}
	err := stillMissingOnIndex(context.Background(), client, []MissingDependency{
		{Name: "numpy", Version: "2.1.0", Registry: host, Unknown: true, Direct: true},
		{Name: "pandas", Version: "2.2.3", Registry: host, Direct: true},
	})
	if want := "pandas 2.2.3 is now on " + host + "; analyse again"; !errors.Is(err, ErrLeftOut) || !strings.Contains(err.Error(), want) {
		t.Errorf("recheck = %v, want ErrLeftOut with %q", err, want)
	}
	if err := stillMissingOnIndex(context.Background(), client, []MissingDependency{{Name: "numpy", Version: "2.1.0", Registry: host, Direct: true}}); err != nil {
		t.Errorf("a pin the index still lacks was refused: %v", err)
	}
}

// signalledExport is reviewedExport whose analysis read signals on the
// shipped widgets 1.1.0 and on both shipped gadget versions, a group of
// one scope with one new publisher, each with its reason. The request
// holds no shipped set, as one read back from disk would not.
func signalledExport(t *testing.T, h *testHarness, analysisDir, exportDir string, reversed bool) *Export {
	t.Helper()
	exp := reviewedExport(t, h, analysisDir, exportDir, "Only our own build calls the gadget.")
	widgets := signalledAt("widgets", "1.1.0", "", InstallScript, NewPackage)
	widgets.Path = []string{"widgets"}
	widgets.Signals[0].Facts = Facts{Script: "postinstall", Command: "node build.js"}
	widgets.Signals[1].Facts = Facts{Created: "2026-11-20T08:00:00Z", Versions: 2}
	gadgets := []Signalled{signalledAt("@scope/gadget", "2.1.0", "mallory", NewPublisher), signalledAt("@scope/gadget", "2.2.0", "mallory", NewPublisher)}
	gadgets[0].Signals[0].Facts.Earlier = []Run{{From: "1.0.0", To: "2.0.0", Count: 4, FirstDate: "2024-01-02", LastDate: "2026-01-02", Publisher: "alice"}}
	exp.Analysis.Result.Signals = []Signalled{widgets, gadgets[0], gadgets[1]}
	if reversed {
		slices.Reverse(exp.Analysis.Result.Signals)
	}
	exp.Analysis.Result.SignalsChecked = &SignalsChecked{Day: "2026-12-03", Registry: hostOf(h.registry.URL), OSV: "api.osv.dev", Lists: []string{"2026-11-30 sha256:" + strings.Repeat("ab", 32)}}
	exp.Request.Reasons = append(exp.Request.Reasons,
		signalReason("We read its build script.", "widgets@1.1.0"),
		signalReason("The scope moved to a new team.", "@scope/gadget@2.2.0", "@scope/gadget@2.1.0"))
	req := exp.Request
	req.Shipped = map[string]bool{"widgets@1.1.0": true, "@scope/gadget@2.1.0": true, "@scope/gadget@2.2.0": true}
	if problems := CheckReasons(exp.Analysis.Result, req, policy.DefaultReview()); len(problems) > 0 {
		t.Fatalf("the export's reasons should pass: %q", problems)
	}
	return exp
}

func TestSealsAnAnalysisWithSignalsTwiceToTheSameSHA256(t *testing.T) {
	h := newTestHarness(t)
	analysisDir := filepath.Join(t.TempDir(), "analyses", "20260910T080000Z")
	h.buildAnalysis(analysisDir)
	var sums, reviews [2]string
	var signed [2]*archive.Review
	for i, reversed := range []bool{false, true} {
		exportDir := filepath.Join(t.TempDir(), "exports", "20260917T101502Z.tmp")
		if err := signalledExport(t, h, analysisDir, exportDir, reversed).Run(context.Background(), noopEmit); err != nil {
			t.Fatalf("Run %d: %v", i, err)
		}
		m, err := archive.ParseManifest(readFile(t, filepath.Join(exportDir, "manifest.json")))
		if err != nil {
			t.Fatal(err)
		}
		if m.Review == nil {
			t.Fatalf("export %d: the import keeps the review out: %q", i, m.ReviewProblem)
		}
		data, _ := json.Marshal(m.Review)
		sums[i], reviews[i], signed[i] = m.Archive.SHA256, string(data), m.Review
	}
	if sums[0] != sums[1] || reviews[0] != reviews[1] {
		t.Errorf("the same analysis sealed twice gave\n %s %s\n %s %s", sums[0], reviews[0], sums[1], reviews[1])
	}
	registry := archive.ReviewSource{Kind: "registry", Host: "registry.npmjs.org"}
	want := []archive.ReviewSignalled{
		{Name: "widgets", Version: "1.1.0", Path: []string{"widgets"}, Reason: "We read its build script.", Signals: []archive.ReviewSignal{
			{Kind: "new-package", Seen: "2026-12-03", Source: registry, Facts: archive.ReviewFacts{Created: "2026-11-20T08:00:00Z", Versions: 2}},
			{Kind: "install-script", Seen: "2026-12-03", Source: registry, Facts: archive.ReviewFacts{Script: "postinstall", Command: "node build.js"}},
		}},
		{Name: "@scope/gadget", Version: "2.1.0", Reason: "The scope moved to a new team.", Signals: []archive.ReviewSignal{
			{Kind: "new-publisher", Seen: "2026-12-03", Source: registry, Facts: archive.ReviewFacts{Publisher: "mallory",
				Earlier: []archive.ReviewRun{{From: "1.0.0", To: "2.0.0", Count: 4, FirstDate: "2024-01-02", LastDate: "2026-01-02", Publisher: "alice"}}}},
		}},
		{Name: "@scope/gadget", Version: "2.2.0", Reason: "The scope moved to a new team.", Signals: []archive.ReviewSignal{
			{Kind: "new-publisher", Seen: "2026-12-03", Source: registry, Facts: archive.ReviewFacts{Publisher: "mallory"}},
		}},
	}
	if !reflect.DeepEqual(signed[0].Signals, want) {
		t.Errorf("review.signals =\n %+v\nwant\n %+v", signed[0].Signals, want)
	}
	checked := &archive.ReviewSignalsChecked{Day: "2026-12-03", Registry: hostOf(h.registry.URL), OSV: "api.osv.dev", Lists: []string{"2026-11-30 sha256:" + strings.Repeat("ab", 32)}}
	if !reflect.DeepEqual(signed[0].SignalsChecked, checked) {
		t.Errorf("review.signalsChecked = %+v, want %+v", signed[0].SignalsChecked, checked)
	}
}

func TestSealingSignalsKeepsTheManifestsFormatVersion(t *testing.T) {
	h := newTestHarness(t)
	analysisDir := filepath.Join(t.TempDir(), "analyses", "20260910T080000Z")
	h.buildAnalysis(analysisDir)
	exportDir := filepath.Join(t.TempDir(), "exports", "20260917T101502Z.tmp")
	if err := signalledExport(t, h, analysisDir, exportDir, false).Run(context.Background(), noopEmit); err != nil {
		t.Fatalf("Run: %v", err)
	}
	var manifest map[string]any
	if err := json.Unmarshal(readFile(t, filepath.Join(exportDir, "manifest.json")), &manifest); err != nil {
		t.Fatal(err)
	}
	review, _ := manifest["review"].(map[string]any)
	if manifest["formatVersion"] != float64(2) || review == nil || review["signals"] == nil || review["signalsChecked"] == nil {
		t.Errorf("manifest formatVersion = %v with review %v, want 2 with the signals", manifest["formatVersion"], review)
	}
}

func TestExportReadsNothingAtSealButOSV(t *testing.T) {
	h := newTestHarness(t)
	analysisDir := filepath.Join(t.TempDir(), "analyses", "20260910T080000Z")
	h.buildAnalysis(analysisDir)
	exportDir := filepath.Join(t.TempDir(), "exports", "20260917T101502Z.tmp")
	exp := signalledExport(t, h, analysisDir, exportDir, false)
	var asked []string
	exp.OSV = &osv.Client{URL: fakeMalware(t, nil, nil, &asked).URL}
	if err := exp.Run(context.Background(), noopEmit); err != nil {
		t.Fatalf("Run: %v", err)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, p := range h.paths {
		if !strings.Contains(p, "/-/") || !strings.HasSuffix(p, ".tgz") {
			t.Errorf("the export asked the registry %s, want tarballs only", p)
		}
	}
	slices.Sort(asked)
	if want := []string{"@scope/gadget@2.1.0", "@scope/gadget@2.2.0", "widgets@1.1.0"}; !slices.Equal(asked, want) {
		t.Errorf("OSV was asked about %q, want every shipped package %q", asked, want)
	}
}

func TestExportRefusesWhenOSVListsAShippedPackageSinceTheAnalysis(t *testing.T) {
	h := newTestHarness(t)
	analysisDir := filepath.Join(t.TempDir(), "analyses", "20260910T080000Z")
	h.buildAnalysis(analysisDir)
	exportDir := filepath.Join(t.TempDir(), "exports", "20260917T101502Z.tmp")
	exp := signalledExport(t, h, analysisDir, exportDir, false)
	exp.OSV = &osv.Client{URL: fakeMalware(t, map[string]string{"@scope/gadget@2.2.0": "MAL-2026-7"}, nil, nil).URL}
	err := exp.Run(context.Background(), noopEmit)
	want := "OSV malicious packages now lists @scope/gadget 2.2.0 as MAL-2026-7: analyse again"
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("Run = %v, want %q", err, want)
	}
	if _, err := os.Stat(filepath.Join(exportDir, "manifest.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a refused export left a manifest: %v", err)
	}
	if n := h.requests.Load(); n != 0 {
		t.Errorf("a refused export downloaded %d tarballs, want none", n)
	}
}

func TestExportRefusesWhenOSVDoesNotAnswer(t *testing.T) {
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	}))
	t.Cleanup(down.Close)
	for _, tc := range []struct {
		name   string
		client *osv.Client
		want   string
		next   string
	}{
		{"an error", &osv.Client{URL: down.URL}, "OSV did not answer the malware check", "analyse again"},
		{"no OSV address", nil, "this server has no OSV address, so known malware cannot be checked", "set SEALIFT_OSV_URL and restart sealift"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newTestHarness(t)
			analysisDir := filepath.Join(t.TempDir(), "analyses", "20260910T080000Z")
			h.buildAnalysis(analysisDir)
			exportDir := filepath.Join(t.TempDir(), "exports", "20260917T101502Z.tmp")
			exp := signalledExport(t, h, analysisDir, exportDir, false)
			exp.OSV = tc.client
			err := exp.Run(context.Background(), noopEmit)
			if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.HasSuffix(err.Error(), tc.next) {
				t.Fatalf("Run = %v, want %q, ending on %s", err, tc.want, tc.next)
			}
			if _, err := os.Stat(filepath.Join(exportDir, "manifest.json")); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("a refused export left a manifest: %v", err)
			}
		})
	}
}

// Analysing again keeps a version the project's own tree holds, so the
// refusal names the step that removes it.
func TestExportRefusesAHeldPackageOSVListsSinceTheAnalysisWithItsNextStep(t *testing.T) {
	h := newTestHarness(t)
	analysisDir := filepath.Join(t.TempDir(), "analyses", "20260910T080000Z")
	h.buildAnalysis(analysisDir)
	exp := h.newExport(t, analysisDir, filepath.Join(t.TempDir(), "exports", "20260917T101502Z.tmp"), true)
	exp.OSV = &osv.Client{URL: fakeMalware(t, map[string]string{"helper@3.0.0": "MAL-2026-8"}, nil, nil).URL}
	err := exp.Run(context.Background(), noopEmit)
	want := "OSV malicious packages now lists helper 3.0.0 as MAL-2026-8, and the project's own tree holds helper 3.0.0: replace package.json and analyse again"
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("Run = %v, want %q", err, want)
	}
	if n := h.requests.Load(); n != 0 {
		t.Errorf("a refused export downloaded %d tarballs, want none", n)
	}
}
