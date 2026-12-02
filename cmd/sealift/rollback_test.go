package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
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
