package imports

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/MorganKryze/sealift/archive"
)

// signedFile is a requirements file as a manifest signs it.
func signedFile(name, text string) archive.RequirementsFile {
	sum := sha256.Sum256([]byte(text))
	return archive.RequirementsFile{Name: name, SHA256: hex.EncodeToString(sum[:]), Text: text}
}

func readKeptRequirement(t *testing.T, s *Store, user, id, name string) string {
	t.Helper()
	f, err := s.Requirement(user, id, name)
	if err != nil {
		t.Fatalf("Requirement(%s): %v", name, err)
	}
	defer f.Close()
	b, err := io.ReadAll(f)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestKeepRequirementsKeepsTheFilesAManifestSignsBesideTheImport(t *testing.T) {
	root := testRoot(t)
	s, _ := openStore(t, root)
	imp := runningImport(t, s)
	if err := s.Keep("alice", imp.ID, 1, signedReview(), ""); err != nil {
		t.Fatal(err)
	}
	review, err := os.ReadFile(filepath.Join(root, "alice", imp.ID, reviewFile))
	if err != nil {
		t.Fatal(err)
	}
	files := []archive.RequirementsFile{
		signedFile("requirements.txt", "requests==2.32.3\nurllib3==2.2.3\n"),
		signedFile("constraints.txt", "certifi==2024.8.30\n"),
	}
	if err := s.KeepRequirements("alice", imp.ID, files, ""); err != nil {
		t.Fatal(err)
	}
	entries, problem, err := s.Requirements("alice", imp.ID)
	if err != nil {
		t.Fatal(err)
	}
	want := []RequirementsEntry{{Name: "constraints.txt", Size: 19}, {Name: "requirements.txt", Size: 32}}
	if problem != "" || !reflect.DeepEqual(entries, want) {
		t.Errorf("Requirements = %+v, %q; want %+v and no problem", entries, problem, want)
	}
	if got := readKeptRequirement(t, s, "alice", imp.ID, "requirements.txt"); got != files[0].Text {
		t.Errorf("requirements.txt = %q, want %q", got, files[0].Text)
	}
	// Beside the record and outside the kept review, which stays as it was.
	if b, err := os.ReadFile(filepath.Join(root, "alice", imp.ID, "requirements", "constraints.txt")); err != nil || string(b) != files[1].Text {
		t.Errorf("requirements/constraints.txt = %q, %v", b, err)
	}
	if after, _ := os.ReadFile(filepath.Join(root, "alice", imp.ID, reviewFile)); string(after) != string(review) {
		t.Error("keeping the files changed review.json")
	}
	// A later attempt keeps what the first one kept.
	if err := s.KeepRequirements("alice", imp.ID, []archive.RequirementsFile{signedFile("other.txt", "six==1.16.0\n")}, ""); err != nil {
		t.Fatal(err)
	}
	if again, _, _ := s.Requirements("alice", imp.ID); !reflect.DeepEqual(again, want) {
		t.Errorf("after a second keep, Requirements = %+v, want %+v", again, want)
	}
}

func TestKeepRequirementsKeepsNoneOfAListWhoseSha256DoesNotMatchNamingTheRule(t *testing.T) {
	root := testRoot(t)
	s, _ := openStore(t, root)
	imp := runningImport(t, s)
	bad := signedFile("requirements-dev.txt", "pytest==8.3.4\n")
	bad.Text = "pytest==8.3.5\n"
	files := []archive.RequirementsFile{signedFile("requirements.txt", "requests==2.32.3\n"), bad}
	if err := s.KeepRequirements("alice", imp.ID, files, ""); err != nil {
		t.Fatal(err)
	}
	entries, problem, err := s.Requirements("alice", imp.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 || problem != "requirements[1].sha256 is not the sha256 of its text" {
		t.Errorf("Requirements = %+v, %q; want none and the sha256 rule", entries, problem)
	}
	if strings.Contains(problem, "pytest") || strings.Contains(problem, bad.SHA256) {
		t.Errorf("the problem repeats a value: %q", problem)
	}
	if _, err := os.Stat(filepath.Join(root, "alice", imp.ID, "requirements", "requirements.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a file of a broken list was kept: %v", err)
	}
	if _, err := s.Requirement("alice", imp.ID, "requirements.txt"); !errors.Is(err, ErrNotFound) {
		t.Errorf("Requirement of a broken list = %v, want ErrNotFound", err)
	}
}

func TestKeepRequirementsKeepsNoneAndSaysTheProblemTheManifestFound(t *testing.T) {
	s, _ := openStore(t, testRoot(t))
	imp := runningImport(t, s)
	if err := s.KeepRequirements("alice", imp.ID, nil, "requirements is not a list of files with a name, a sha256 and a text"); err != nil {
		t.Fatal(err)
	}
	if entries, problem, err := s.Requirements("alice", imp.ID); err != nil || len(entries) != 0 || problem != "requirements is not a list of files with a name, a sha256 and a text" {
		t.Errorf("Requirements = %+v, %q, %v", entries, problem, err)
	}
}

func TestKeepRequirementsKeepsNonePastTheBound(t *testing.T) {
	s, _ := openStore(t, testRoot(t))
	imp := runningImport(t, s)
	files := make([]archive.RequirementsFile, archive.MaxRequirements+1)
	for i := range files {
		files[i] = signedFile(fmt.Sprintf("requirements-%02d.txt", i), "six==1.16.0\n")
	}
	if err := s.KeepRequirements("alice", imp.ID, files, ""); err != nil {
		t.Fatal(err)
	}
	if entries, problem, err := s.Requirements("alice", imp.ID); err != nil || len(entries) != 0 || problem != "requirements lists more than 32 files" {
		t.Errorf("Requirements = %+v, %q, %v; want none and the files bound", entries, problem, err)
	}

	other := runningImportFor(t, s, "bob")
	big := signedFile("requirements.txt", "# "+strings.Repeat("a", archive.MaxRequirementsBytes)+"\n")
	if err := s.KeepRequirements("bob", other.ID, []archive.RequirementsFile{big}, ""); err != nil {
		t.Fatal(err)
	}
	if entries, problem, _ := s.Requirements("bob", other.ID); len(entries) != 0 || problem != "requirements holds more than 4194304 bytes of text" {
		t.Errorf("Requirements = %+v, %q; want none and the bytes bound", entries, problem)
	}
}

func TestRequirementsReadsNothingForAnotherUser(t *testing.T) {
	s, _ := openStore(t, testRoot(t))
	imp := runningImport(t, s)
	runningImportFor(t, s, "bob")
	if err := s.KeepRequirements("alice", imp.ID, []archive.RequirementsFile{signedFile("requirements.txt", "requests==2.32.3\n")}, ""); err != nil {
		t.Fatal(err)
	}
	if entries, problem, err := s.Requirements("bob", imp.ID); !errors.Is(err, ErrNotFound) || entries != nil || problem != "" {
		t.Errorf("Requirements for bob = %+v, %q, %v; want ErrNotFound", entries, problem, err)
	}
	if f, err := s.Requirement("bob", imp.ID, "requirements.txt"); !errors.Is(err, ErrNotFound) {
		if f != nil {
			f.Close()
		}
		t.Errorf("Requirement for bob = %v, want ErrNotFound", err)
	}
	if err := s.KeepRequirements("bob", imp.ID, []archive.RequirementsFile{signedFile("requirements.txt", "six==1.16.0\n")}, ""); !errors.Is(err, ErrNotFound) {
		t.Errorf("KeepRequirements for bob = %v, want ErrNotFound", err)
	}
}

func TestRequirementRefusesANameTheStoreRefuses(t *testing.T) {
	root := testRoot(t)
	s, _ := openStore(t, root)
	imp := runningImport(t, s)
	if err := s.KeepRequirements("alice", imp.ID, []archive.RequirementsFile{signedFile("requirements.txt", "requests==2.32.3\n")}, ""); err != nil {
		t.Fatal(err)
	}
	// The index sits beside the files; neither it nor a path outside is a kept file.
	for _, name := range []string{"../import.json", "..", "requirements.json", ".hidden", "a/b.txt", "missing.txt", ""} {
		if f, err := s.Requirement("alice", imp.ID, name); !errors.Is(err, ErrNotFound) {
			if f != nil {
				f.Close()
			}
			t.Errorf("Requirement(%q) = %v, want ErrNotFound", name, err)
		}
	}
	carol := runningImportFor(t, s, "carol")
	if err := s.KeepRequirements("carol", carol.ID, []archive.RequirementsFile{signedFile("../escape.txt", "six==1.16.0\n")}, ""); err != nil {
		t.Fatal(err)
	}
	if entries, problem, _ := s.Requirements("carol", carol.ID); len(entries) != 0 || problem != "requirements[0].name is not a file name the collection's store accepts" {
		t.Errorf("Requirements = %+v, %q; want none and the name rule", entries, problem)
	}
	if _, err := os.Stat(filepath.Join(root, "carol", "escape.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a refused name was written: %v", err)
	}
}

// runningImportFor creates an import for user and starts its first attempt.
func runningImportFor(t *testing.T, s *Store, user string) Import {
	t.Helper()
	imp := newImport(t, s, user)
	if _, _, err := s.Begin(user, imp.ID); err != nil {
		t.Fatal(err)
	}
	return imp
}

func TestRequirementReadsNothingThroughALinkOutOfTheImport(t *testing.T) {
	root := testRoot(t)
	s, _ := openStore(t, root)
	imp := runningImport(t, s)
	if err := s.KeepRequirements("alice", imp.ID, []archive.RequirementsFile{signedFile("requirements.txt", "requests==2.32.3\n")}, ""); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "requirements.txt"), []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "alice", imp.ID, requirementsDir)
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, dir); err != nil {
		t.Fatal(err)
	}
	if f, err := s.Requirement("alice", imp.ID, "requirements.txt"); err == nil {
		f.Close()
		t.Fatal("Requirement followed a link out of the import's directory")
	}
}

func TestKeepRequirementsKeepsAFileNamedLikeAnotherFilesTemporaryFile(t *testing.T) {
	s, _ := openStore(t, testRoot(t))
	// The manifest keeps the project's order, so either name may come first.
	for _, files := range [][]archive.RequirementsFile{
		{signedFile("a.txt.tmp", "six==1.16.0\n"), signedFile("a.txt", "idna==3.6\n")},
		{signedFile("a.txt", "idna==3.6\n"), signedFile("a.txt.tmp", "six==1.16.0\n")},
	} {
		imp := runningImportFor(t, s, "alice")
		if err := s.KeepRequirements("alice", imp.ID, files, ""); err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			if got := readKeptRequirement(t, s, "alice", imp.ID, f.Name); got != f.Text {
				t.Errorf("%s first: %s = %q, want %q", files[0].Name, f.Name, got, f.Text)
			}
		}
	}
}

func TestRequirementsRefusesAnIndexPastItsBound(t *testing.T) {
	root := testRoot(t)
	s, _ := openStore(t, root)
	imp := runningImport(t, s)
	if err := s.KeepRequirements("alice", imp.ID, []archive.RequirementsFile{signedFile("requirements.txt", "requests==2.32.3\n")}, ""); err != nil {
		t.Fatal(err)
	}
	// A valid index padded past the bound, so only the bound refuses it.
	index := `{"files":[{"name":"requirements.txt","size":17}]}` + strings.Repeat(" ", maxRequirementsIndex)
	if err := os.WriteFile(filepath.Join(root, "alice", imp.ID, requirementsIndex), []byte(index), 0o600); err != nil {
		t.Fatal(err)
	}
	if entries, _, err := s.Requirements("alice", imp.ID); err == nil {
		t.Errorf("Requirements read an index past its bound: %+v", entries)
	}
	if f, err := s.Requirement("alice", imp.ID, "requirements.txt"); err == nil {
		f.Close()
		t.Error("Requirement served a file through an index past its bound")
	}
}

func TestRequirementRefusesAnEntryThatIsNotARegularFile(t *testing.T) {
	root := testRoot(t)
	s, _ := openStore(t, root)
	imp := runningImport(t, s)
	if err := s.KeepRequirements("alice", imp.ID, []archive.RequirementsFile{signedFile("requirements.txt", "requests==2.32.3\n")}, ""); err != nil {
		t.Fatal(err)
	}
	kept := filepath.Join(root, "alice", imp.ID, requirementsDir, "requirements.txt")
	if err := os.Remove(kept); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(kept, 0o700); err != nil {
		t.Fatal(err)
	}
	if f, err := s.Requirement("alice", imp.ID, "requirements.txt"); err == nil {
		f.Close()
		t.Error("Requirement served a directory as a kept file")
	}
}

func TestKeepRequirementsWritesTheFilesBeforeTheIndexNamesThem(t *testing.T) {
	root := testRoot(t)
	s, _ := openStore(t, root)
	imp := runningImport(t, s)
	dir := filepath.Join(root, "alice", imp.ID)
	// A file where the directory goes makes every file write fail.
	if err := os.WriteFile(filepath.Join(dir, requirementsDir), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.KeepRequirements("alice", imp.ID, []archive.RequirementsFile{signedFile("requirements.txt", "requests==2.32.3\n")}, ""); err == nil {
		t.Fatal("KeepRequirements kept a file it could not write")
	}
	if _, err := os.Stat(filepath.Join(dir, requirementsIndex)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the index names files that were never written: %v", err)
	}
}

func TestKeepRequirementsLogsTheRuleThatKeptAListOut(t *testing.T) {
	s, logs := openStore(t, testRoot(t))
	imp := runningImport(t, s)
	bad := signedFile("requirements.txt", "requests==2.32.3\n")
	bad.Text = "requests==2.32.4\n"
	if err := s.KeepRequirements("alice", imp.ID, []archive.RequirementsFile{bad}, ""); err != nil {
		t.Fatal(err)
	}
	got := logs.String()
	if !strings.Contains(got, "kept the signed requirements files out") || !strings.Contains(got, "requirements[0].sha256 is not the sha256 of its text") || !strings.Contains(got, imp.ID) {
		t.Errorf("the log does not name the import and the rule:\n%s", got)
	}
	if strings.Contains(got, "requests==") {
		t.Errorf("the log repeats a value of the list:\n%s", got)
	}
}

func TestKeepRequirementsWritesNothingWhenThereIsNothingToKeep(t *testing.T) {
	root := testRoot(t)
	s, _ := openStore(t, root)
	imp := runningImport(t, s)
	if err := s.KeepRequirements("alice", imp.ID, nil, ""); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{requirementsIndex, requirementsDir} {
		if _, err := os.Lstat(filepath.Join(root, "alice", imp.ID, name)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("a manifest with no list left %s: %v", name, err)
		}
	}
}

func TestRequirementsOnDiskNamesTheKeptFilesWithoutTheIndex(t *testing.T) {
	root := testRoot(t)
	s, _ := openStore(t, root)
	imp := runningImport(t, s)
	files := []archive.RequirementsFile{signedFile("requirements.txt", "a==1\n"), signedFile("constraints.txt", "b==2\n")}
	if err := s.KeepRequirements("alice", imp.ID, files, ""); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "alice", imp.ID, requirementsDir)
	if err := os.WriteFile(filepath.Join(dir, ".x.tmp"), []byte("half"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "alice", imp.ID, requirementsIndex), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := s.RequirementsOnDisk("alice", imp.ID)
	want := []RequirementsEntry{{Name: "constraints.txt", Size: 5}, {Name: "requirements.txt", Size: 5}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("on disk %+v, err %v; want %+v", got, err, want)
	}
	if got, err := s.RequirementsOnDisk("bob", imp.ID); err == nil || len(got) != 0 {
		t.Errorf("another user's listing %+v, err %v; want not found", got, err)
	}
}
