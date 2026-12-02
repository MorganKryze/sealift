package main

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/MorganKryze/sealift/internal/importer"
	"github.com/MorganKryze/sealift/internal/store/imports"
)

func TestRollbackListUsage(t *testing.T) {
	for _, args := range [][]string{nil, {"/data/a/import.json", "/data/b/import.json"}} {
		var stdout, stderr bytes.Buffer
		if code := runRollbackList(args, &stdout, &stderr); code != 2 {
			t.Errorf("%q: exit %d, want 2", args, code)
		}
		if got, want := stderr.String(), "usage: sealift rollback-list <import.json>\n"; got != want {
			t.Errorf("%q: stderr %q, want %q", args, got, want)
		}
		if stdout.Len() != 0 {
			t.Errorf("%q: stdout %q, want nothing", args, stdout.String())
		}
	}
}

func TestRollbackListNamesTheFileItCannotRead(t *testing.T) {
	dir := t.TempDir()
	invalid := filepath.Join(dir, "invalid.json")
	if err := os.WriteFile(invalid, []byte(`{"formatVersion":2,"attempts":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	valid := filepath.Join(dir, "import.json")
	if err := os.WriteFile(valid, []byte(`{"formatVersion":1,"attempts":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(valid, link); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{invalid, dir, link} {
		var stdout, stderr bytes.Buffer
		if code := runRollbackList([]string{path}, &stdout, &stderr); code != 1 {
			t.Errorf("%s: exit %d, want 1", path, code)
		}
		if got, want := stderr.String(), path+" is not an import record\n"; got != want {
			t.Errorf("stderr %q, want %q", got, want)
		}
		if stdout.Len() != 0 {
			t.Errorf("%s: stdout %q, want nothing", path, stdout.String())
		}
	}

	missing := filepath.Join(dir, "missing.json")
	var stdout, stderr bytes.Buffer
	if code := runRollbackList([]string{missing}, &stdout, &stderr); code != 1 {
		t.Errorf("missing file: exit %d, want 1", code)
	}
	if got, want := stderr.String(), "sealift rollback-list: lstat "+missing+": no such file or directory\n"; got != want {
		t.Errorf("stderr %q, want %q", got, want)
	}
}

// storedRecord has the import store write the record of an import that
// published one package and failed another, under root, and returns its path.
func storedRecord(t *testing.T, root string) string {
	t.Helper()
	s, err := imports.Open(root, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	manifest := imports.Object{Key: "packages/npm/a/manifest.json", ETag: `"def456"`}
	imp, err := s.Create("alice", imports.Object{Key: "packages/npm/a/packages_npm.tar.gz", ETag: `"abc123"`, Size: 123}, manifest, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	_, n, err := s.Begin("alice", imp.ID)
	if err != nil {
		t.Fatal(err)
	}
	a := importer.Result{Name: "a", Version: "1.0.0", File: "a-1.0.0.tgz", State: importer.Pending}
	b := importer.Result{Name: "b", Version: "1.0.0", File: "b-1.0.0.tgz", State: importer.Pending}
	if err := s.Listed("alice", imp.ID, n, importer.Report{Packages: []importer.Result{a, b}}); err != nil {
		t.Fatal(err)
	}
	a.State = importer.Published
	b.State, b.Kind, b.Reason = importer.Failed, importer.KindConflict, "taken"
	if err := s.Finish("alice", imp.ID, n, importer.Report{Outcome: importer.OutcomeComplete, Packages: []importer.Result{a, b}}, nil); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(root, "alice", imp.ID, "import.json")
}

type storedFile struct {
	mode    os.FileMode
	size    int64
	mtime   time.Time
	content string
}

// storeSnapshot returns every path under root with its mode, size, time and,
// for a regular file, its bytes.
func storeSnapshot(t *testing.T, root string) map[string]storedFile {
	t.Helper()
	seen := map[string]storedFile{}
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		f := storedFile{mode: info.Mode(), size: info.Size(), mtime: info.ModTime()}
		if info.Mode().IsRegular() {
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			f.content = string(b)
		}
		seen[path] = f
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return seen
}

func TestRollbackListWritesNothing(t *testing.T) {
	root := t.TempDir()
	file := storedRecord(t, root)
	// Read-only for its owner too, so opening it for writing fails.
	if err := os.Chmod(file, 0o400); err != nil {
		t.Fatal(err)
	}
	before := storeSnapshot(t, root)
	var stdout, stderr bytes.Buffer
	if code := runRollbackList([]string{file}, &stdout, &stderr); code != 0 {
		t.Fatalf("exit %d, stderr %q", code, stderr.String())
	}
	if !strings.HasPrefix(stdout.String(), "Published by this import:\na@1.0.0\n") {
		t.Errorf("stdout %q, want the list of the record", stdout.String())
	}
	after := storeSnapshot(t, root)
	for path, was := range before {
		now, ok := after[path]
		switch {
		case !ok:
			t.Errorf("%s: gone", path)
		case now.mode != was.mode || now.size != was.size || !now.mtime.Equal(was.mtime) || now.content != was.content:
			t.Errorf("%s: %v %d bytes %v, was %v %d bytes %v", path, now.mode, now.size, now.mtime, was.mode, was.size, was.mtime)
		}
	}
	for path := range after {
		if _, ok := before[path]; !ok {
			t.Errorf("%s: new", path)
		}
	}
}

func TestRollbackListPrintsTheListOfARecord(t *testing.T) {
	file := filepath.Join(t.TempDir(), "import.json")
	record := `{"formatVersion":1,"attempts":[{"n":1,"startedAt":"2026-11-19T08:00:00Z","report":{"packages":[` +
		`{"name":"a","version":"1.0.0","state":"published"},` +
		`{"name":"b","version":"1.0.0","state":"failed","kind":"conflict","reason":"taken"}]}}]}`
	if err := os.WriteFile(file, []byte(record), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := runRollbackList([]string{file}, &stdout, &stderr); code != 0 {
		t.Fatalf("exit %d, stderr %q", code, stderr.String())
	}
	want := "Published by this import:\na@1.0.0\n\nPossibly published, check each in Nexus first:\n\n" +
		"Never uploaded, nothing to remove:\nb@1.0.0\n" +
		"  attempt 1: state=failed kind=conflict reason=\"taken\" started=2026-11-19T08:00:00Z ended=-\n"
	if stdout.String() != want {
		t.Errorf("stdout %q, want %q", stdout.String(), want)
	}
	if stderr.Len() != 0 {
		t.Errorf("stderr %q, want nothing", stderr.String())
	}
}

// The store replaces a record by renaming a new file over it, so a running
// import can swap the file between the command's check and its open.
func TestRollbackListReadsARecordReplacedAfterItsCheck(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "import.json")
	if err := os.WriteFile(file, []byte(`{"formatVersion":1,"attempts":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	next := filepath.Join(dir, "import.json.tmp")
	record := `{"formatVersion":1,"attempts":[{"n":1,"report":{"packages":[{"name":"a","version":"1.0.0","state":"published"}]}}]}`
	if err := os.WriteFile(next, []byte(record), 0o600); err != nil {
		t.Fatal(err)
	}
	checked := lstat
	t.Cleanup(func() { lstat = checked })
	lstat = func(path string) (os.FileInfo, error) {
		info, err := checked(path)
		if err == nil {
			err = os.Rename(next, path)
		}
		return info, err
	}
	var stdout, stderr bytes.Buffer
	if code := runRollbackList([]string{file}, &stdout, &stderr); code != 0 {
		t.Fatalf("exit %d, stderr %q", code, stderr.String())
	}
	want := "Published by this import:\na@1.0.0\n\nPossibly published, check each in Nexus first:\n\nNever uploaded, nothing to remove:\n"
	if stdout.String() != want {
		t.Errorf("stdout %q, want %q", stdout.String(), want)
	}
}

func TestRollbackListRefusesADirectoryPutInPlaceAfterItsCheck(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "import.json")
	if err := os.WriteFile(file, []byte(`{"formatVersion":1,"attempts":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	checked := lstat
	t.Cleanup(func() { lstat = checked })
	lstat = func(path string) (os.FileInfo, error) {
		info, err := checked(path)
		if err == nil {
			if err = os.Remove(path); err == nil {
				err = os.Mkdir(path, 0o700)
			}
		}
		return info, err
	}
	var stdout, stderr bytes.Buffer
	if code := runRollbackList([]string{file}, &stdout, &stderr); code != 1 {
		t.Errorf("exit %d, want 1", code)
	}
	if got, want := stderr.String(), file+" is not an import record\n"; got != want {
		t.Errorf("stderr %q, want %q", got, want)
	}
	if stdout.Len() != 0 {
		t.Errorf("stdout %q, want nothing", stdout.String())
	}
}

func TestRollbackListRefusesALinkPutInPlaceAfterItsCheck(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "import.json")
	if err := os.WriteFile(file, []byte(`{"formatVersion":1,"attempts":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "other.json")
	if err := os.WriteFile(target, []byte(`{"formatVersion":1,"attempts":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	checked := lstat
	t.Cleanup(func() { lstat = checked })
	lstat = func(path string) (os.FileInfo, error) {
		info, err := checked(path)
		if err == nil {
			if err = os.Remove(path); err == nil {
				err = os.Symlink(target, path)
			}
		}
		return info, err
	}
	var stdout, stderr bytes.Buffer
	if code := runRollbackList([]string{file}, &stdout, &stderr); code != 1 {
		t.Errorf("exit %d, want 1", code)
	}
	if got, want := stderr.String(), file+" is not an import record\n"; got != want {
		t.Errorf("stderr %q, want %q", got, want)
	}
	if stdout.Len() != 0 {
		t.Errorf("stdout %q, want nothing", stdout.String())
	}
}

// A FIFO with no writer would block an open forever, so the refusal must come
// from its mode, before any open.
func TestRollbackListRefusesAFIFOWithoutBlocking(t *testing.T) {
	path := filepath.Join(t.TempDir(), "import.json")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	done := make(chan int, 1)
	go func() { done <- runRollbackList([]string{path}, &stdout, &stderr) }()
	select {
	case code := <-done:
		if code != 1 {
			t.Errorf("exit %d, want 1", code)
		}
		if got, want := stderr.String(), path+" is not an import record\n"; got != want {
			t.Errorf("stderr %q, want %q", got, want)
		}
		if stdout.Len() != 0 {
			t.Errorf("stdout %q, want nothing", stdout.String())
		}
	case <-time.After(5 * time.Second):
		// Unblock the stuck open so the test binary can exit.
		if w, err := os.OpenFile(path, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
			_ = w.Close()
		}
		t.Fatal("rollback-list blocked on the FIFO")
	}
}
