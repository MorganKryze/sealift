package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"
)

// writeExportDir creates projects/proj-1/exports/<id> with the given files
// (name to content).
func writeExportDir(t *testing.T, s *Store, id string, files map[string]string) {
	t.Helper()
	dir := filepath.Join(s.Root(), "projects", "proj-1", "exports", id)
	if err := os.MkdirAll(dir, dirMode); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), fileMode); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
}

func TestExportsListsNewestFirstAndSkipsTmp(t *testing.T) {
	s := openTestStore(t)
	writeExportDir(t, s, "20260915T080000Z", map[string]string{"manifest.json": `{"analysisId":"a1"}`})
	writeExportDir(t, s, "20260917T101502Z", map[string]string{"manifest.json": `{"analysisId":"a2"}`})
	if err := os.MkdirAll(filepath.Join(s.Root(), "projects", "proj-1", "exports", "20260918T000000Z.tmp"), dirMode); err != nil {
		t.Fatalf("mkdir tmp: %v", err)
	}

	got, err := s.Exports("proj-1")
	if err != nil {
		t.Fatalf("Exports: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("Exports() = %+v, want 2 entries", got)
	}
	if got[0].ID != "20260917T101502Z" || got[0].AnalysisID != "a2" {
		t.Errorf("got[0] = %+v, want the newest entry first", got[0])
	}
}

func TestExportInfoListsFilesAndAnalysisID(t *testing.T) {
	s := openTestStore(t)
	writeExportDir(t, s, "20260917T101502Z", map[string]string{
		"manifest.json":       `{"analysisId":"20260916T090000Z","createdAt":"2026-09-17T10:15:03Z"}`,
		"packages_npm.tar.gz": "data",
		"summary.md":          "# summary",
	})

	got, err := s.ExportInfo("proj-1", "20260917T101502Z")
	if err != nil {
		t.Fatalf("ExportInfo: %v", err)
	}
	if got.AnalysisID != "20260916T090000Z" {
		t.Errorf("AnalysisID = %q, want %q", got.AnalysisID, "20260916T090000Z")
	}
	if got.CreatedAt.Format("2006-01-02T15:04:05Z") != "2026-09-17T10:15:03Z" {
		t.Errorf("CreatedAt = %v, want the manifest's own time", got.CreatedAt)
	}
	wantFiles := []string{"manifest.json", "packages_npm.tar.gz", "summary.md"}
	if len(got.Files) != len(wantFiles) {
		t.Fatalf("Files = %v, want %v", got.Files, wantFiles)
	}
	for i, name := range wantFiles {
		if got.Files[i] != name {
			t.Errorf("Files[%d] = %q, want %q", i, got.Files[i], name)
		}
	}
}

func TestExportInfoReadsTheArchiveSizeFromTheManifest(t *testing.T) {
	s := openTestStore(t)
	writeExportDir(t, s, "20260917T101502Z", map[string]string{
		"manifest.json": `{"analysisId":"a1","archive":{"sha256":"` + strings.Repeat("0", 64) + `","size":101187584}}`,
	})
	writeExportDir(t, s, "20260918T101502Z", map[string]string{"manifest.json": `{"analysisId":"a2"}`})
	writeExportDir(t, s, "20260919T101502Z", map[string]string{"manifest.json": `{"analysisId":"a3","archive":{"size":"96 MB"}}`})

	got, err := s.ExportInfo("proj-1", "20260917T101502Z")
	if err != nil {
		t.Fatalf("ExportInfo: %v", err)
	}
	if got.ArchiveSize != 101187584 {
		t.Errorf("ArchiveSize = %d, want the manifest's 101187584", got.ArchiveSize)
	}
	older, err := s.ExportInfo("proj-1", "20260918T101502Z")
	if err != nil {
		t.Fatalf("ExportInfo: %v", err)
	}
	if older.ArchiveSize != 0 {
		t.Errorf("ArchiveSize = %d, want 0 for a manifest that records no size", older.ArchiveSize)
	}
	odd, err := s.ExportInfo("proj-1", "20260919T101502Z")
	if err != nil {
		t.Fatalf("ExportInfo with a size that is not a number: %v", err)
	}
	if odd.AnalysisID != "a3" || odd.ArchiveSize != 0 {
		t.Errorf("ExportInfo = %+v, want analysis a3 with no size", odd)
	}
}

// TestExportInfoReadsFailedStatus proves the fix for finding 2: a failed
// or cancelled export keeps its directory, and ExportInfo reads its state,
// analysis id and cause from status.json instead of assuming Done the way
// it does when status.json is absent. status.json itself must not leak
// into Files: it is bookkeeping, not one of the export's deliverables.
func TestExportInfoReadsFailedStatus(t *testing.T) {
	s := openTestStore(t)
	writeExportDir(t, s, "20260917T101502Z", map[string]string{
		"status.json": `{"state":"failed","analysisId":"20260916T090000Z","steps":[` +
			`{"name":"package-list","state":"done","durationMs":5},` +
			`{"name":"download","state":"failed","durationMs":120,"error":"jobs: download widgets@1.1.0: possible tampering"}` +
			`]}`,
	})

	got, err := s.ExportInfo("proj-1", "20260917T101502Z")
	if err != nil {
		t.Fatalf("ExportInfo: %v", err)
	}
	if got.State != Failed {
		t.Errorf("State = %q, want %q", got.State, Failed)
	}
	if got.AnalysisID != "20260916T090000Z" {
		t.Errorf("AnalysisID = %q, want %q", got.AnalysisID, "20260916T090000Z")
	}
	if got.Failure == nil {
		t.Fatalf("Failure = nil, want a StepFailure")
	}
	if got.Failure.Step != "download" || got.Failure.Message != "jobs: download widgets@1.1.0: possible tampering" {
		t.Errorf("Failure = %+v, want step download with the download step's own message", got.Failure)
	}
	for _, name := range got.Files {
		if name == "status.json" {
			t.Errorf("Files = %v, want status.json excluded", got.Files)
		}
	}
}

// A failed or cancelled export's status.json names the selection it was
// asked for, so sealing again can send it. One written before the field
// reads with none, and an empty one stays told apart from none.
func TestExportInfoReadsTheSelectionAStoppedExportWasAskedFor(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status string
		want   map[string][]string
	}{
		{"picks", `{"state":"cancelled","analysisId":"a1","steps":[],"selection":{"widgets":["1.1.0"]}}`, map[string][]string{"widgets": {"1.1.0"}}},
		{"the proposal", `{"state":"cancelled","analysisId":"a1","steps":[],"selection":{}}`, map[string][]string{}},
		{"a record without the field", `{"state":"cancelled","analysisId":"a1","steps":[]}`, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := openTestStore(t)
			writeExportDir(t, s, "20260917T101502Z", map[string]string{"status.json": tc.status})
			got, err := s.ExportInfo("proj-1", "20260917T101502Z")
			if err != nil {
				t.Fatalf("ExportInfo: %v", err)
			}
			if !reflect.DeepEqual(got.Selection, tc.want) {
				t.Errorf("Selection = %#v, want %#v", got.Selection, tc.want)
			}
		})
	}
}

func TestExportInfoUnknownIDReturnsErrNotFound(t *testing.T) {
	s := openTestStore(t)
	if _, err := s.ExportInfo("proj-1", "20260917T101502Z"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ExportInfo(unknown) = %v, want ErrNotFound", err)
	}
}

func TestDeleteExportRemovesTheDirectory(t *testing.T) {
	s := openTestStore(t)
	writeExportDir(t, s, "20260917T101502Z", map[string]string{"manifest.json": `{}`})

	if err := s.DeleteExport("proj-1", "20260917T101502Z"); err != nil {
		t.Fatalf("DeleteExport: %v", err)
	}
	if _, err := s.ExportInfo("proj-1", "20260917T101502Z"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ExportInfo after delete = %v, want ErrNotFound", err)
	}
}

func TestExportFileServesOneFileAndRefusesEscape(t *testing.T) {
	s := openTestStore(t)
	writeExportDir(t, s, "20260917T101502Z", map[string]string{"summary.md": "# hello"})

	f, err := s.ExportFile("proj-1", "20260917T101502Z", "summary.md")
	if err != nil {
		t.Fatalf("ExportFile: %v", err)
	}
	defer f.Close()
	data := make([]byte, 7)
	if _, err := f.Read(data); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(data) != "# hello" {
		t.Fatalf("content = %q, want %q", data, "# hello")
	}

	for _, name := range []string{"../../private/settings.json", "../summary.md", "a/b"} {
		if _, err := s.ExportFile("proj-1", "20260917T101502Z", name); !errors.Is(err, ErrNotFound) {
			t.Errorf("ExportFile(%q): err = %v, want ErrNotFound", name, err)
		}
	}
}

// The tools account can write an export directory, so any of its names can
// turn into a link, a FIFO or a directory between the export and a download.
func TestExportFileServesOnlyARegularFile(t *testing.T) {
	plants := []struct {
		name  string
		plant func(t *testing.T, s *Store, path string)
	}{
		{"a link to the signing key", func(t *testing.T, s *Store, path string) {
			if err := os.Symlink(filepath.Join(s.Root(), "private", "signing-key.pem"), path); err != nil {
				t.Fatal(err)
			}
		}},
		// No process writes to the FIFO, so an open that waits for a writer
		// never returns.
		{"a FIFO", func(t *testing.T, _ *Store, path string) {
			if err := syscall.Mkfifo(path, 0o660); err != nil {
				t.Fatal(err)
			}
		}},
		{"a directory", func(t *testing.T, _ *Store, path string) {
			if err := os.Mkdir(path, dirMode); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, tc := range plants {
		t.Run(tc.name, func(t *testing.T) {
			s := openTestStore(t)
			writeExportDir(t, s, "20260917T101502Z", map[string]string{"summary.md": "# hello"})
			tc.plant(t, s, filepath.Join(s.Root(), "projects", "proj-1", "exports", "20260917T101502Z", "manifest.json"))

			type opened struct {
				f   *os.File
				err error
			}
			done := make(chan opened, 1)
			go func() {
				f, err := s.ExportFile("proj-1", "20260917T101502Z", "manifest.json")
				done <- opened{f, err}
			}()
			select {
			case got := <-done:
				if got.f != nil {
					data, _ := io.ReadAll(got.f)
					_ = got.f.Close()
					t.Fatalf("ExportFile served %d bytes, want a refusal", len(data))
				}
				if !errors.Is(got.err, ErrNotFound) {
					t.Errorf("ExportFile = %v, want ErrNotFound", got.err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("ExportFile still waits after 5s")
			}
		})
	}
}

func TestExportFileUnknownNameReturnsErrNotFound(t *testing.T) {
	s := openTestStore(t)
	writeExportDir(t, s, "20260917T101502Z", map[string]string{"summary.md": "# hello"})

	if _, err := s.ExportFile("proj-1", "20260917T101502Z", "missing.txt"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ExportFile(missing): err = %v, want ErrNotFound", err)
	}
}

func TestExportsInTheSameSecondAreListedAndReadable(t *testing.T) {
	s := openTestStore(t)
	fixed := mustParseTime(t, "2026-11-24T09:41:07Z")
	defer stubNow(func() time.Time { return fixed })()

	var ids []string
	for range 2 {
		p, err := s.NewDir("exports", "proj-1")
		if err != nil {
			t.Fatalf("NewDir: %v", err)
		}
		if err := s.WriteJSON(filepath.Join(p.Path(), "status.json"), map[string]string{"state": "cancelled"}); err != nil {
			t.Fatalf("write status.json: %v", err)
		}
		if err := p.Commit(); err != nil {
			t.Fatalf("Commit: %v", err)
		}
		ids = append(ids, p.ID())
	}

	got, err := s.Exports("proj-1")
	if err != nil {
		t.Fatalf("Exports: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("Exports() = %+v, want both exports of the same second", got)
	}
	for _, id := range ids {
		info, err := s.ExportInfo("proj-1", id)
		if err != nil {
			t.Fatalf("ExportInfo(%q): %v", id, err)
		}
		if !info.CreatedAt.Equal(fixed) || info.State != Cancelled {
			t.Errorf("ExportInfo(%q) = created %v, state %q; want %v, cancelled", id, info.CreatedAt, info.State, fixed)
		}
	}
}

func TestExportsKeepAnExportWhoseRequirementsIndexDoesNotRead(t *testing.T) {
	for name, index := range map[string]string{
		"past the bound": `{"files":[],"unchanged":0,"inArchive":false,"readAt":"2026-09-17T10:14:00Z","pad":"` + strings.Repeat("a", requirementsInfoLimit) + `"}`,
		"not JSON":       `{"files":`,
	} {
		t.Run(name, func(t *testing.T) {
			s := openTestStore(t)
			writeExportDir(t, s, "20260917T101502Z", map[string]string{
				"manifest.json":      `{"analysisId":"20260916T090000Z"}`,
				"sealift-pip.tar.gz": "data",
				"requirements.json":  index,
			})
			got, err := s.Exports("proj-1")
			if err != nil {
				t.Fatalf("Exports: %v", err)
			}
			if len(got) != 1 || got[0].AnalysisID != "20260916T090000Z" || got[0].Requirements != nil {
				t.Errorf("Exports() = %+v, want the export listed without its requirements", got)
			}
			info, err := s.ExportInfo("proj-1", "20260917T101502Z")
			if err != nil || info.Requirements != nil || len(info.Files) != 2 {
				t.Errorf("ExportInfo = %+v, %v; want the export without its requirements", info, err)
			}
			if info.RequirementsErr == nil || got[0].RequirementsErr == nil {
				t.Errorf("RequirementsErr = %v, listed %v; want the read error kept", info.RequirementsErr, got[0].RequirementsErr)
			}
		})
	}
}

func TestExportWithoutRequirementsIndexKeepsNoReadError(t *testing.T) {
	s := openTestStore(t)
	writeExportDir(t, s, "20260917T101502Z", map[string]string{
		"manifest.json":      `{"analysisId":"20260916T090000Z"}`,
		"sealift-pip.tar.gz": "data",
	})
	info, err := s.ExportInfo("proj-1", "20260917T101502Z")
	if err != nil || info.Requirements != nil || info.RequirementsErr != nil {
		t.Errorf("ExportInfo = %+v, %v; want no requirements and no read error", info, err)
	}
}

func TestWriteRequirementsInfoLeavesThePinsLinesOutPastTheReadBound(t *testing.T) {
	// JSON spells "<" in six bytes, so a pin whose two lines hold n of
	// them takes about 12n bytes: 12, 19.5 and 48 MiB below.
	for _, tc := range []struct {
		name  string
		files int
		line  int
		lines bool
	}{
		{"under the bound", 1, 1 << 20, true},
		{"a few MiB past the bound", 2, 832 << 10, false},
		{"far past the bound", 4, 1 << 20, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := openTestStore(t)
			writeExportDir(t, s, "20260917T101502Z", map[string]string{"manifest.json": `{"analysisId":"20260916T090000Z"}`})
			long := strings.Repeat("<", tc.line)
			pin := RequirementsPin{Name: "attrs", Line: 1, From: "23.1.0", To: "23.1.1", Before: []string{"attrs==23.1.0 # " + long}, After: []string{"attrs==23.1.1 # " + long}}
			info := RequirementsInfo{Unchanged: 1, InArchive: true, ReadAt: time.Date(2026, time.September, 17, 10, 14, 0, 0, time.UTC)}
			for i := range tc.files {
				info.Files = append(info.Files, RequirementsChange{Name: fmt.Sprintf("req%d.txt", i), SHA256: strings.Repeat("ab", 32), Pins: []RequirementsPin{pin}})
			}
			full, err := json.MarshalIndent(info, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			if len(full) > requirementsInfoLimit == tc.lines {
				t.Fatalf("the case marshals to %d bytes, on the wrong side of the %d the store reads back", len(full), requirementsInfoLimit)
			}
			dir := filepath.Join(s.Root(), "projects", "proj-1", "exports", "20260917T101502Z")
			if err := s.WriteRequirementsInfo(dir, info); err != nil {
				t.Fatalf("WriteRequirementsInfo: %v", err)
			}
			got, err := s.ExportInfo("proj-1", "20260917T101502Z")
			if err != nil || got.Requirements == nil {
				t.Fatalf("ExportInfo = %+v, %v; want its requirements", got, err)
			}
			want := info
			if !tc.lines {
				want.Files = nil
				for _, f := range info.Files {
					f.Pins = []RequirementsPin{{Name: "attrs", Line: 1, From: "23.1.0", To: "23.1.1", Before: []string{}, After: []string{}}}
					want.Files = append(want.Files, f)
				}
			}
			if !reflect.DeepEqual(*got.Requirements, want) {
				t.Errorf("requirements read back differ from what was written (%d files, lines kept: %t)", len(got.Requirements.Files), tc.lines)
			}
		})
	}
}

func TestWriteRequirementsInfoRefusesAnIndexOverTheBoundWithoutLines(t *testing.T) {
	s := openTestStore(t)
	writeExportDir(t, s, "20260917T101502Z", map[string]string{"manifest.json": `{"analysisId":"20260916T090000Z"}`})
	// A pin name of 3 MiB of "<" marshals to about 18 MiB, lines or not.
	pin := RequirementsPin{Name: strings.Repeat("<", 3<<20), Line: 1, From: "1.0", To: "1.1", Before: []string{"a"}, After: []string{"b"}}
	info := RequirementsInfo{Files: []RequirementsChange{{Name: "requirements.txt", SHA256: strings.Repeat("ab", 32), Pins: []RequirementsPin{pin}}}}
	dir := filepath.Join(s.Root(), "projects", "proj-1", "exports", "20260917T101502Z")
	if err := s.WriteRequirementsInfo(dir, info); err == nil {
		t.Fatal("WriteRequirementsInfo wrote an index the store cannot read back")
	}
	if _, err := os.Stat(filepath.Join(dir, "requirements.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("requirements.json after the refusal: %v, want none", err)
	}
}
