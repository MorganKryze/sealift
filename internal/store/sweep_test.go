package store

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMarkRunningInterruptedChangesOnlyRunningFiles(t *testing.T) {
	s := openTestStore(t)

	write := func(rel, state string) string {
		path := filepath.Join(s.Root(), "projects", rel, "status.json")
		if err := os.MkdirAll(filepath.Dir(path), dirMode); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		body := `{"state":"` + state + `","step":"resolve"}`
		if err := os.WriteFile(path, []byte(body), fileMode); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
		return path
	}

	running1 := write("proj-1/analyses/20260917T101502Z", "running")
	running2 := write("proj-2/exports/20260917T101503Z", "running")
	done := write("proj-1/analyses/20260916T090000Z", "done")
	failed := write("proj-1/analyses/20260915T080000Z", "failed")
	// A chosen set's record sits beside its analysis, as selection.json.
	writeSet := func(rel, state string) string {
		path := filepath.Join(s.Root(), "projects", rel, "selection.json")
		if err := os.MkdirAll(filepath.Dir(path), dirMode); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(path, []byte(`{"state":"`+state+`","step":"resolve"}`), fileMode); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
		return path
	}
	runningSet := writeSet("proj-1/selections/20260916T090000Z/"+strings.Repeat("a", 64), "running")
	resolvedSet := writeSet("proj-1/selections/20260916T090000Z/"+strings.Repeat("b", 64), "resolved")

	n, err := s.MarkRunningInterrupted()
	if err != nil {
		t.Fatalf("MarkRunningInterrupted: %v", err)
	}
	if n != 3 {
		t.Fatalf("changed = %d, want 3", n)
	}

	assertState := func(path, want string) {
		var got struct {
			State string `json:"state"`
			Step  string `json:"step"`
		}
		if err := s.ReadJSON(path, &got); err != nil {
			t.Fatalf("ReadJSON %s: %v", path, err)
		}
		if got.State != want {
			t.Errorf("%s state = %q, want %q", path, got.State, want)
		}
		if got.Step != "resolve" {
			t.Errorf("%s step = %q, want it untouched (\"resolve\")", path, got.Step)
		}
	}
	assertState(running1, string(Interrupted))
	assertState(running2, string(Interrupted))
	assertState(done, "done")
	assertState(failed, "failed")
	assertState(runningSet, string(Interrupted))
	assertState(resolvedSet, "resolved")
}

func TestMarkRunningInterruptedSkipsADamagedStatusJSON(t *testing.T) {
	s := openTestStore(t)

	good := filepath.Join(s.Root(), "projects", "proj-1", "analyses", "20260917T101502Z", "status.json")
	if err := os.MkdirAll(filepath.Dir(good), dirMode); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(good, []byte(`{"state":"running"}`), fileMode); err != nil {
		t.Fatalf("write %s: %v", good, err)
	}

	damaged := filepath.Join(s.Root(), "projects", "proj-2", "analyses", "20260917T101503Z", "status.json")
	if err := os.MkdirAll(filepath.Dir(damaged), dirMode); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(damaged, []byte(`not json`), fileMode); err != nil {
		t.Fatalf("write %s: %v", damaged, err)
	}

	n, err := s.MarkRunningInterrupted()
	if err != nil {
		t.Fatalf("MarkRunningInterrupted: %v, want it to skip the damaged file instead of failing", err)
	}
	if n != 1 {
		t.Fatalf("changed = %d, want 1 (only the readable file)", n)
	}

	var got struct{ State string }
	if err := s.ReadJSON(good, &got); err != nil {
		t.Fatalf("ReadJSON: %v", err)
	}
	if got.State != string(Interrupted) {
		t.Errorf("good file state = %q, want %q", got.State, Interrupted)
	}

	raw, err := os.ReadFile(damaged)
	if err != nil {
		t.Fatalf("read damaged file: %v", err)
	}
	if string(raw) != "not json" {
		t.Errorf("damaged file content changed, want it untouched: %s", raw)
	}
}

func TestMarkRunningInterruptedOnEmptyStoreReturnsZero(t *testing.T) {
	s := openTestStore(t)
	n, err := s.MarkRunningInterrupted()
	if err != nil {
		t.Fatalf("MarkRunningInterrupted: %v", err)
	}
	if n != 0 {
		t.Fatalf("changed = %d, want 0", n)
	}
}

// TestRemoveOrphanDirsKeepsAnInterruptedAnalysis proves a restart keeps an
// analysis that was running: its .tmp directory is committed under its final
// name in state interrupted, while an export .tmp and an analysis .tmp with
// no status.json are removed.
func TestRemoveOrphanDirsKeepsAnInterruptedAnalysis(t *testing.T) {
	s := openTestStore(t)

	mkdir := func(rel string) string {
		dir := filepath.Join(s.Root(), "projects", rel)
		if err := os.MkdirAll(dir, dirMode); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		return dir
	}
	write := func(dir, name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), fileMode); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}

	const id = "20260917T101502Z"
	running := mkdir("proj-1/analyses/" + id + ".tmp")
	write(running, "status.json", `{"state":"running","step":"resolve"}`)
	write(running, "log.txt", "resolving\n")
	orphanExport := mkdir("proj-2/exports/20260917T101503Z.tmp")
	committed := mkdir("proj-1/analyses/20260916T090000Z")
	write(committed, "status.json", `{"state":"done"}`)

	if _, err := s.MarkRunningInterrupted(); err != nil {
		t.Fatalf("MarkRunningInterrupted: %v", err)
	}
	n, err := s.RemoveOrphanDirs()
	if err != nil {
		t.Fatalf("RemoveOrphanDirs: %v", err)
	}
	if n != 1 {
		t.Fatalf("removed = %d, want 1 (the export)", n)
	}

	kept := filepath.Join(s.Root(), "projects", "proj-1", "analyses", id)
	raw, err := os.ReadFile(filepath.Join(kept, "status.json"))
	if err != nil {
		t.Fatalf("interrupted analysis status.json: %v", err)
	}
	if !strings.Contains(string(raw), interruptedJSON) {
		t.Errorf("status.json = %s, want state interrupted", raw)
	}
	if _, err := os.Stat(filepath.Join(kept, "log.txt")); err != nil {
		t.Errorf("log.txt not kept: %v", err)
	}
	for _, gone := range []string{running, orphanExport} {
		if _, err := os.Stat(gone); !os.IsNotExist(err) {
			t.Errorf("%s still present: %v", gone, err)
		}
	}
	if _, err := os.Stat(committed); err != nil {
		t.Errorf("committed directory removed, want it untouched: %v", err)
	}

	infos, err := s.Analyses("proj-1")
	if err != nil {
		t.Fatalf("Analyses: %v", err)
	}
	found := false
	for _, info := range infos {
		if info.ID == id {
			found = true
			if info.State != Interrupted {
				t.Errorf("listed state = %q, want %q", info.State, Interrupted)
			}
		}
	}
	if !found {
		t.Errorf("Analyses did not list %s: %+v", id, infos)
	}
}

// TestRemoveOrphanDirsDoesNotKeepAnAnalysisStillRunning proves the sweep
// never commits an analysis whose status.json still says running: no live
// job backs it, so listing it would show a job that does not exist. The
// directory is removed instead, and nothing is kept under its id: kept as
// never started, it would commit the partial files of a job that ran.
func TestRemoveOrphanDirsDoesNotKeepAnAnalysisStillRunning(t *testing.T) {
	s := openTestStore(t)
	const id = "20260917T101502Z"
	tmp := filepath.Join(s.Root(), "projects", "proj-1", "analyses", id+".tmp")
	if err := os.MkdirAll(tmp, dirMode); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "status.json"), []byte(`{"state":"running"}`), fileMode); err != nil {
		t.Fatalf("write: %v", err)
	}

	if _, err := s.RemoveOrphanDirs(); err != nil {
		t.Fatalf("RemoveOrphanDirs: %v", err)
	}
	assertNoRunningAnalysis(t, s, id)
	if _, err := os.Stat(tmp); !os.IsNotExist(err) {
		t.Errorf("%s still present: %v", tmp, err)
	}
	if info, err := s.AnalysisInfo("proj-1", id); !errors.Is(err, ErrNotFound) {
		t.Errorf("AnalysisInfo = state %q, neverStarted %v, %v, want ErrNotFound", info.State, info.NeverStarted, err)
	}
}

// TestSweepDoesNotListARunningAnalysisItCouldNotMark covers a crash that
// leaves the .tmp unwritable (a full disk, a read-only directory): the
// status cannot be rewritten to interrupted, and the analysis must not be
// committed still running.
func TestSweepDoesNotListARunningAnalysisItCouldNotMark(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	s := openTestStore(t)
	const id = "20260917T101502Z"
	tmp := filepath.Join(s.Root(), "projects", "proj-1", "analyses", id+".tmp")
	if err := os.MkdirAll(tmp, dirMode); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "status.json"), []byte(`{"state":"running"}`), fileMode); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := os.Chmod(tmp, 0o555); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(tmp, 0o755) })

	if _, err := s.MarkRunningInterrupted(); err != nil {
		t.Fatalf("MarkRunningInterrupted: %v", err)
	}
	if _, err := s.RemoveOrphanDirs(); err != nil {
		t.Fatalf("RemoveOrphanDirs: %v", err)
	}
	assertNoRunningAnalysis(t, s, id)
}

func assertNoRunningAnalysis(t *testing.T, s *Store, id string) {
	t.Helper()
	infos, err := s.Analyses("proj-1")
	if err != nil {
		t.Fatalf("Analyses: %v", err)
	}
	for _, info := range infos {
		if info.ID == id && info.State == Running {
			t.Errorf("Analyses lists %s as running, but no job backs it", id)
		}
	}
}

func TestRemoveOrphanDirsOnEmptyStoreReturnsZero(t *testing.T) {
	s := openTestStore(t)
	n, err := s.RemoveOrphanDirs()
	if err != nil {
		t.Fatalf("RemoveOrphanDirs: %v", err)
	}
	if n != 0 {
		t.Fatalf("removed = %d, want 0", n)
	}
}

// The tools account can write every job directory, so the startup sweep
// can meet a FIFO or a link at status.json. Neither holds the server's
// start, the sweep rewrites no link's target, and an analysis .tmp whose
// status.json is either is removed as unreadable.
func TestStartupSweepRefusesAFIFOOrALinkAtStatusJSON(t *testing.T) {
	s := openTestStore(t)
	write := func(rel, state string) string {
		path := filepath.Join(s.Root(), "projects", rel, "status.json")
		if err := os.MkdirAll(filepath.Dir(path), dirMode); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(path, []byte(`{"state":"`+state+`"}`), fileMode); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
		return path
	}

	running := write("proj-1/analyses/20260917T101502Z", "running")
	fifo := write("proj-1/exports/20260917T101503Z", "running")
	replaceWithFIFO(t, fifo)
	link := write("proj-2/analyses/20260917T101504Z", "running")
	target := replaceWithLink(t, link)
	tmpFIFO := write("proj-1/analyses/20260917T101505Z.tmp", "interrupted")
	replaceWithFIFO(t, tmpFIFO)
	tmpLink := write("proj-2/analyses/20260917T101506Z.tmp", "interrupted")
	replaceWithLink(t, tmpLink)

	var changed, removed int
	var markErr, removeErr error
	finishesPromptly(t, []string{fifo, tmpFIFO}, func() {
		changed, markErr = s.MarkRunningInterrupted()
		removed, removeErr = s.RemoveOrphanDirs()
	})
	if markErr != nil || removeErr != nil {
		t.Fatalf("sweep: %v, %v", markErr, removeErr)
	}
	if changed != 1 {
		t.Errorf("changed = %d, want 1: only the regular status.json", changed)
	}
	var got struct {
		State string `json:"state"`
	}
	if err := s.ReadJSON(running, &got); err != nil || got.State != string(Interrupted) {
		t.Errorf("regular status.json = %q, %v, want %q", got.State, err, Interrupted)
	}
	if data, err := os.ReadFile(target); err != nil || !strings.Contains(string(data), `"running"`) {
		t.Errorf("link target = %q, %v, want it untouched", data, err)
	}
	if st, err := os.Lstat(link); err != nil || st.Mode()&os.ModeSymlink == 0 {
		t.Errorf("the link at %s was replaced: %v", link, err)
	}
	if removed != 2 {
		t.Errorf("removed = %d, want both analysis .tmp directories", removed)
	}
	for _, dir := range []string{filepath.Dir(tmpFIFO), filepath.Dir(tmpLink), strings.TrimSuffix(filepath.Dir(tmpFIFO), ".tmp"), strings.TrimSuffix(filepath.Dir(tmpLink), ".tmp")} {
		if _, err := os.Lstat(dir); !os.IsNotExist(err) {
			t.Errorf("%s is still there: %v", dir, err)
		}
	}
}

// queuedStatus is the status.json the service seeds into an analysis
// directory before its job starts, as encoding/json indents it.
const queuedStatus = `{
  "state": "queued",
  "createdAt": "2026-09-17T10:15:02Z",
  "steps": null,
  "pnpmVersion": "",
  "trivyVersion": "",
  "trivyDbDate": "0001-01-01T00:00:00Z",
  "target": {
    "os": "linux",
    "cpu": "x64",
    "libc": "glibc",
    "node": "22.17.1",
    "pnpmVer": "10.34.5"
  }
}`

const queuedAdd = `{"packages":[{"name":"zod","version":"3.23.8"}],"moves":[{"name":"react","version":"18.3.1"}]}`

const queuedID = "20260917T101502Z"

// seedQueuedAdd writes an add's directory as the service leaves it in the
// queue: the queued status.json, an empty log.txt and add.json, plus a
// left-out list, and returns the .tmp path.
func seedQueuedAdd(t *testing.T, s *Store) string {
	t.Helper()
	tmp := filepath.Join(s.Root(), "projects", "proj-1", "analyses", queuedID+".tmp")
	if err := os.MkdirAll(tmp, dirMode); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	for name, body := range map[string]string{
		"status.json":  queuedStatus,
		"log.txt":      "",
		"add.json":     queuedAdd,
		"without.json": `["left-pad"]`,
	} {
		if err := os.WriteFile(filepath.Join(tmp, name), []byte(body), fileMode); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	return tmp
}

func readStatusFields(t *testing.T, path string) map[string]json.RawMessage {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatalf("unmarshal %s: %v", path, err)
	}
	for k, v := range fields {
		var buf bytes.Buffer
		if err := json.Compact(&buf, v); err != nil {
			t.Fatalf("compact %s: %v", k, err)
		}
		fields[k] = buf.Bytes()
	}
	return fields
}

// A restart that finds an analysis still waiting in the queue keeps it
// under its id as interrupted, marked as never started, so the developer
// sees what was dropped and can start it again.
func TestRemoveOrphanDirsKeepsAQueuedAnalysisAsInterrupted(t *testing.T) {
	s := openTestStore(t)
	const id = queuedID
	tmp := seedQueuedAdd(t, s)

	if _, err := s.MarkRunningInterrupted(); err != nil {
		t.Fatalf("MarkRunningInterrupted: %v", err)
	}
	n, err := s.RemoveOrphanDirs()
	if err != nil {
		t.Fatalf("RemoveOrphanDirs: %v", err)
	}
	if n != 0 {
		t.Errorf("removed = %d, want 0", n)
	}
	if _, err := os.Stat(tmp); !os.IsNotExist(err) {
		t.Errorf("%s still present: %v", tmp, err)
	}

	info, err := s.AnalysisInfo("proj-1", id)
	if err != nil {
		t.Fatalf("AnalysisInfo: %v", err)
	}
	if info.State != Interrupted || !info.NeverStarted {
		t.Errorf("state = %q, neverStarted = %v, want interrupted and true", info.State, info.NeverStarted)
	}
	if want := "2026-09-17T10:15:02Z"; info.CreatedAt.Format("2006-01-02T15:04:05Z07:00") != want {
		t.Errorf("createdAt = %v, want %s", info.CreatedAt, want)
	}
	if string(info.Add) != queuedAdd {
		t.Errorf("add.json = %s, want %s", info.Add, queuedAdd)
	}
	fields := readStatusFields(t, filepath.Join(s.Root(), "projects", "proj-1", "analyses", id, "status.json"))
	if got := string(fields["neverStarted"]); got != "true" {
		t.Errorf("neverStarted = %s, want true", got)
	}
	if got, want := string(fields["createdAt"]), `"2026-09-17T10:15:02Z"`; got != want {
		t.Errorf("createdAt = %s, want %s", got, want)
	}
	if got, want := string(fields["target"]), `{"os":"linux","cpu":"x64","libc":"glibc","node":"22.17.1","pnpmVer":"10.34.5"}`; got != want {
		t.Errorf("target = %s, want %s", got, want)
	}
}

// Keeping a queued analysis changes its status.json's state and
// neverStarted only; every other file stays as the service wrote it.
func TestKeptQueuedAnalysisKeepsEveryOtherFileByteForByte(t *testing.T) {
	s := openTestStore(t)
	const id = queuedID
	tmp := seedQueuedAdd(t, s)
	if err := os.WriteFile(filepath.Join(tmp, "log.txt"), []byte("queued behind another job\n"), fileMode); err != nil {
		t.Fatalf("write log.txt: %v", err)
	}
	others := []string{"log.txt", "add.json", "without.json"}
	sums := map[string][32]byte{}
	for _, name := range others {
		raw, err := os.ReadFile(filepath.Join(tmp, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		sums[name] = sha256.Sum256(raw)
	}
	before := readStatusFields(t, filepath.Join(tmp, "status.json"))

	if _, err := s.RemoveOrphanDirs(); err != nil {
		t.Fatalf("RemoveOrphanDirs: %v", err)
	}

	kept := filepath.Join(s.Root(), "projects", "proj-1", "analyses", id)
	entries, err := os.ReadDir(kept)
	if err != nil {
		t.Fatalf("read kept directory: %v", err)
	}
	if len(entries) != len(others)+1 {
		t.Errorf("kept directory holds %d files, want %d", len(entries), len(others)+1)
	}
	for _, name := range others {
		raw, err := os.ReadFile(filepath.Join(kept, name))
		if err != nil {
			t.Fatalf("read kept %s: %v", name, err)
		}
		if sha256.Sum256(raw) != sums[name] {
			t.Errorf("%s changed: %q", name, raw)
		}
	}
	after := readStatusFields(t, filepath.Join(kept, "status.json"))
	if got := string(after["state"]); got != interruptedJSON {
		t.Errorf("state = %s, want %s", got, interruptedJSON)
	}
	if got := string(after["neverStarted"]); got != "true" {
		t.Errorf("neverStarted = %s, want true", got)
	}
	if _, ok := before["neverStarted"]; ok {
		t.Fatal("the seeded status already holds neverStarted")
	}
	delete(before, "state")
	delete(after, "state")
	delete(after, "neverStarted")
	if !maps.EqualFunc(before, after, func(a, b json.RawMessage) bool { return bytes.Equal(a, b) }) {
		t.Errorf("status.json fields besides state and neverStarted changed:\nbefore %s\nafter  %s", mustMarshal(t, before), mustMarshal(t, after))
	}
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// A queued analysis whose status.json cannot be read is removed as before:
// the sweep cannot rewrite what it cannot parse.
func TestRemoveOrphanDirsRemovesAQueuedAnalysisItCannotRead(t *testing.T) {
	s := openTestStore(t)
	const id = queuedID
	tmp := seedQueuedAdd(t, s)
	if err := os.WriteFile(filepath.Join(tmp, "status.json"), []byte(`{"state":"queued"`), fileMode); err != nil {
		t.Fatalf("write: %v", err)
	}

	n, err := s.RemoveOrphanDirs()
	if err != nil {
		t.Fatalf("RemoveOrphanDirs: %v", err)
	}
	if n != 1 {
		t.Errorf("removed = %d, want 1", n)
	}
	if _, err := os.Stat(tmp); !os.IsNotExist(err) {
		t.Errorf("%s still present: %v", tmp, err)
	}
	if _, err := s.AnalysisInfo("proj-1", id); !errors.Is(err, ErrNotFound) {
		t.Errorf("AnalysisInfo = %v, want ErrNotFound", err)
	}
}

// A queued analysis the sweep cannot rename under its id is removed: a
// rewritten .tmp left behind would hold an interrupted status no listing
// reads. The parent directory stays unwritable, so only the .tmp's files
// can go; none of them may stay.
func TestRemoveOrphanDirsRemovesAQueuedAnalysisItCannotRename(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions, so the rename cannot be made to fail")
	}
	s := openTestStore(t)
	const id = queuedID
	tmp := seedQueuedAdd(t, s)
	parent := filepath.Dir(tmp)
	if err := os.Chmod(parent, 0o555); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(parent, 0o755) })

	if _, err := s.RemoveOrphanDirs(); err != nil {
		t.Fatalf("RemoveOrphanDirs: %v", err)
	}
	if err := os.Chmod(parent, 0o755); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	if entries, err := os.ReadDir(tmp); err == nil && len(entries) > 0 {
		t.Errorf("%s still holds %d files, want none", tmp, len(entries))
	}
	if _, err := s.AnalysisInfo("proj-1", id); !errors.Is(err, ErrNotFound) {
		t.Errorf("AnalysisInfo = %v, want ErrNotFound", err)
	}
}

// A queued analysis whose status.json the sweep can read but not rewrite
// (a full disk, a .tmp it cannot write to) is not committed: under its id it
// would stay queued with nothing to run it. It stays a .tmp for the next
// start.
func TestRemoveOrphanDirsDoesNotKeepAQueuedAnalysisItCannotRewrite(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions, so the rewrite cannot be made to fail")
	}
	s := openTestStore(t)
	const id = queuedID
	tmp := seedQueuedAdd(t, s)
	if err := os.Chmod(tmp, 0o555); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(tmp, 0o755)
		_ = os.Chmod(strings.TrimSuffix(tmp, ".tmp"), 0o755)
	})

	if _, err := s.RemoveOrphanDirs(); err != nil {
		t.Fatalf("RemoveOrphanDirs: %v", err)
	}
	if info, err := s.AnalysisInfo("proj-1", id); !errors.Is(err, ErrNotFound) {
		t.Errorf("AnalysisInfo = state %q, %v, want ErrNotFound", info.State, err)
	}
	infos, err := s.Analyses("proj-1")
	if err != nil {
		t.Fatalf("Analyses: %v", err)
	}
	for _, info := range infos {
		if info.ID == id {
			t.Errorf("Analyses lists %s in state %q, want it absent", id, info.State)
		}
	}
}

// A queued analysis the sweep can read but not rewrite stays a .tmp, every
// file as it was, so the next start keeps it once the disk allows.
func TestRemoveOrphanDirsLeavesAQueuedAnalysisItCannotRewriteForTheNextStart(t *testing.T) {
	s := openTestStore(t)
	const id = queuedID
	tmp := seedQueuedAdd(t, s)
	beforeTempWrite = func(tmp string) {
		if err := os.Remove(tmp); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(func() { beforeTempWrite = nil })

	n, err := s.RemoveOrphanDirs()
	if err != nil {
		t.Fatalf("RemoveOrphanDirs: %v", err)
	}
	if n != 0 {
		t.Errorf("removed = %d, want 0", n)
	}
	if got := string(readStatusFields(t, filepath.Join(tmp, "status.json"))["state"]); got != queuedJSON {
		t.Errorf("the left .tmp's state = %s, want %s", got, queuedJSON)
	}
	if _, err := s.AnalysisInfo("proj-1", id); !errors.Is(err, ErrNotFound) {
		t.Errorf("AnalysisInfo = %v, want ErrNotFound", err)
	}

	beforeTempWrite = nil
	if _, err := s.RemoveOrphanDirs(); err != nil {
		t.Fatalf("RemoveOrphanDirs, next start: %v", err)
	}
	info, err := s.AnalysisInfo("proj-1", id)
	if err != nil || info.State != Interrupted || !info.NeverStarted {
		t.Errorf("next start: state %q, neverStarted %v, %v; want interrupted and never started", info.State, info.NeverStarted, err)
	}
}

// The rewrite goes through a temporary file beside status.json, so a crash
// during it leaves the queued status whole.
func TestKeepQueuedRewritesStatusThroughATemporaryFile(t *testing.T) {
	s := openTestStore(t)
	tmp := seedQueuedAdd(t, s)
	var dir, during string
	beforeTempWrite = func(name string) {
		dir = filepath.Dir(name)
		raw, err := os.ReadFile(filepath.Join(tmp, "status.json"))
		if err != nil {
			t.Error(err)
		}
		during = string(raw)
	}
	t.Cleanup(func() { beforeTempWrite = nil })

	if _, err := s.RemoveOrphanDirs(); err != nil {
		t.Fatalf("RemoveOrphanDirs: %v", err)
	}
	if dir != tmp {
		t.Errorf("temporary file in %q, want %q", dir, tmp)
	}
	if during != queuedStatus {
		t.Errorf("status.json during the write = %s, want the queued one whole", during)
	}
}

// An analysis queued before its log.txt was written gets an empty one, so
// its page shows an empty log and no load failure.
func TestKeptQueuedAnalysisGetsAnEmptyLogWhenItHadNone(t *testing.T) {
	s := openTestStore(t)
	tmp := seedQueuedAdd(t, s)
	if err := os.Remove(filepath.Join(tmp, "log.txt")); err != nil {
		t.Fatal(err)
	}

	if _, err := s.RemoveOrphanDirs(); err != nil {
		t.Fatalf("RemoveOrphanDirs: %v", err)
	}
	info, err := os.Lstat(filepath.Join(s.Root(), "projects", "proj-1", "analyses", queuedID, "log.txt"))
	if err != nil {
		t.Fatalf("log.txt: %v", err)
	}
	if !info.Mode().IsRegular() || info.Size() != 0 {
		t.Errorf("log.txt is %v of %d bytes, want an empty regular file", info.Mode(), info.Size())
	}
}

// A log.txt planted as a link to a file outside the store is left as it is:
// the sweep writes nothing through it and still keeps the analysis.
func TestKeptQueuedAnalysisWritesNothingThroughALinkedLog(t *testing.T) {
	for _, exists := range []bool{true, false} {
		t.Run(fmt.Sprintf("target exists %v", exists), func(t *testing.T) {
			s := openTestStore(t)
			tmp := seedQueuedAdd(t, s)
			outside := filepath.Join(t.TempDir(), "outside.txt")
			if exists {
				if err := os.WriteFile(outside, []byte("untouched"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			log := filepath.Join(tmp, "log.txt")
			if err := os.Remove(log); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(outside, log); err != nil {
				t.Fatal(err)
			}

			if _, err := s.RemoveOrphanDirs(); err != nil {
				t.Fatalf("RemoveOrphanDirs: %v", err)
			}
			raw, err := os.ReadFile(outside)
			switch {
			case exists && (err != nil || string(raw) != "untouched"):
				t.Errorf("outside file = %q, %v; want it untouched", raw, err)
			case !exists && !os.IsNotExist(err):
				t.Errorf("the link's absent target was created: %v", err)
			}
			if _, err := os.Stat(filepath.Join(s.Root(), "projects", "proj-1", "analyses", queuedID, "status.json")); err != nil {
				t.Errorf("analysis not kept: %v", err)
			}
		})
	}
}

func TestRemoveOrphanDirsLogsTheKeptAnalysisWithItsPath(t *testing.T) {
	s := openTestStore(t)
	tmp := seedQueuedAdd(t, s)
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	if _, err := s.RemoveOrphanDirs(); err != nil {
		t.Fatalf("RemoveOrphanDirs: %v", err)
	}
	var kept bool
	for line := range strings.Lines(buf.String()) {
		var rec struct{ Level, Msg, Path string }
		if json.Unmarshal([]byte(line), &rec) == nil && rec.Msg == "store: kept an analysis a restart found still queued" {
			kept = rec.Level == "WARN" && rec.Path == tmp
		}
	}
	if !kept {
		t.Errorf("log = %s, want a warning naming %s", buf.String(), tmp)
	}
}

func writeCommittedStatus(t *testing.T, s *Store, id, status string) {
	t.Helper()
	dir := filepath.Join(s.Root(), "projects", "proj-1", "analyses", id)
	if err := os.MkdirAll(dir, dirMode); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "status.json"), []byte(status), fileMode); err != nil {
		t.Fatalf("write: %v", err)
	}
}

func TestAnalysisInfoReadsNeverStarted(t *testing.T) {
	s := openTestStore(t)
	const id = "20260917T101502Z"
	writeCommittedStatus(t, s, id, `{"state":"interrupted","neverStarted":true,"createdAt":"2026-09-17T10:15:02Z"}`)

	info, err := s.AnalysisInfo("proj-1", id)
	if err != nil {
		t.Fatalf("AnalysisInfo: %v", err)
	}
	if info.State != Interrupted || !info.NeverStarted {
		t.Errorf("state = %q, neverStarted = %v, want interrupted and true", info.State, info.NeverStarted)
	}
}

// A record written by 0.9.0 or earlier has no neverStarted field: it reads
// false, so an analysis interrupted while it ran keeps its wording.
func TestAnalysisInfoOfA090RecordReadsNeverStartedFalse(t *testing.T) {
	s := openTestStore(t)
	const id = "20260917T101502Z"
	writeCommittedStatus(t, s, id, `{"state":"interrupted","createdAt":"2026-09-17T10:15:02Z","steps":[{"name":"resolve","state":"running","durationMs":0}],"pnpmVersion":"10.34.5","trivyVersion":"0.65.0","trivyDbDate":"2026-09-16T00:00:00Z"}`)

	info, err := s.AnalysisInfo("proj-1", id)
	if err != nil {
		t.Fatalf("AnalysisInfo: %v", err)
	}
	if info.State != Interrupted || info.NeverStarted {
		t.Errorf("state = %q, neverStarted = %v, want interrupted and false", info.State, info.NeverStarted)
	}
}
