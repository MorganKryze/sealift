package store

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReserveProjectDirRefusesABaseThatLeavesProjects(t *testing.T) {
	s := openTestStore(t)
	for _, base := range []string{"../evil", "a/b", `a\b`, "a\x00b"} {
		if _, _, err := s.reserveProjectDir(base); err == nil {
			t.Errorf("reserveProjectDir(%q) succeeded", base)
		}
	}
	if matches, _ := filepath.Glob(filepath.Join(s.root, "evil-*")); len(matches) != 0 {
		t.Fatalf("a directory escaped projects/: %v", matches)
	}
	entries, _ := os.ReadDir(filepath.Join(s.root, "projects"))
	if len(entries) != 0 {
		t.Fatalf("projects/ holds %d entries after refusals", len(entries))
	}
}

func TestLocalNameRefusesSeparatorsAndParents(t *testing.T) {
	for _, name := range []string{"", ".", "..", "../x", "a/b", "/abs", "a\x00b"} {
		if localName(name) {
			t.Errorf("localName(%q) = true", name)
		}
	}
	if !localName("requirements.txt") {
		t.Error("localName refused a plain file name")
	}
}
