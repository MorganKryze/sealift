package imports

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MorganKryze/sealift/internal/importer"
)

var (
	november = time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	december = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
)

// plantComplete writes the record of a complete import as the store writes
// it, for user at id, which names the second it was created.
func plantComplete(t *testing.T, root, user, id string) {
	t.Helper()
	created, err := time.Parse(idLayout, id[:len(idLayout)])
	if err != nil {
		t.Fatal(err)
	}
	imp := Import{
		FormatVersion: FormatVersion, ID: id, User: user, CreatedAt: created,
		Archive: testArchiveObject, Manifest: testManifestObject, Signature: &testSignatureObject,
		Attempts: []Attempt{{N: 1, Status: StatusEnded, QueuedAt: &created, EndedAt: &created, Outcome: importer.OutcomeComplete,
			Report: importer.Report{Outcome: importer.OutcomeComplete, Packages: []importer.Result{}}}},
		Kept: &Kept{Review: true, Carried: []Carried{}},
	}
	b, err := json.MarshalIndent(imp, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	plantBytes(t, root, user, id, recordFile, b)
	plantBytes(t, root, user, id, reviewFile, []byte(`{"cves":{"before":[0,0,0,0,0]},"updates":[],"kept":[],"jumps":[],"left":[],"unchanged":0}`))
}

func plantBytes(t *testing.T, root, user, id, name string, b []byte) {
	t.Helper()
	dir := filepath.Join(root, user, id)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// idAt is the id of the n-th import of a user in the second at.
func idAt(at time.Time, n int) string {
	return fmt.Sprintf("%s-%08x", at.UTC().Format(idLayout), n)
}

// countOpens makes s count every file it opens.
func countOpens(s *Store) *atomic.Int64 {
	var opened atomic.Int64
	s.openFile = func(name string) (*os.File, error) {
		opened.Add(1)
		return os.Open(name)
	}
	return &opened
}

func idsOf(imps []Import) []string {
	out := make([]string, len(imps))
	for i, imp := range imps {
		out[i] = imp.User + "/" + imp.ID
	}
	return out
}

func TestListsEveryUsersImportsCreatedInTheRangeNewestFirst(t *testing.T) {
	root := testRoot(t)
	s, _ := openStore(t, root)
	noon := time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)
	plantComplete(t, root, "alice", idAt(noon, 0))
	plantComplete(t, root, "bob", idAt(noon, 0))
	plantComplete(t, root, "bob", idAt(noon, 1))
	plantComplete(t, root, "alice", idAt(noon.Add(-time.Hour), 0))
	plantComplete(t, root, "carol", idAt(november, 0))
	plantComplete(t, root, "carol", idAt(december, 0))
	plantComplete(t, root, "carol", idAt(november.Add(-time.Second), 0))

	imps, more, err := s.Range(november, december, MaxAuditImports)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"bob/" + idAt(noon, 1), "alice/" + idAt(noon, 0), "bob/" + idAt(noon, 0),
		"alice/" + idAt(noon.Add(-time.Hour), 0), "carol/" + idAt(november, 0),
	}
	if got := idsOf(imps); strings.Join(got, " ") != strings.Join(want, " ") || more != 0 {
		t.Errorf("Range = %v, more %d, want %v, more 0", got, more, want)
	}
	for range 5 {
		again, _, err := s.Range(november, december, MaxAuditImports)
		if err != nil {
			t.Fatal(err)
		}
		if got := idsOf(again); strings.Join(got, " ") != strings.Join(want, " ") {
			t.Fatalf("a second read ordered %v, want %v", got, want)
		}
	}
}

func TestReadsNoRecordOutsideTheRange(t *testing.T) {
	root := testRoot(t)
	s, logs := openStore(t, root)
	inside := time.Date(2026, 11, 20, 8, 0, 0, 0, time.UTC)
	plantComplete(t, root, "alice", idAt(inside, 0))
	for i, at := range []time.Time{november.Add(-time.Second), december, december.Add(48 * time.Hour)} {
		plantBytes(t, root, "bob", idAt(at, i), recordFile, []byte("{damaged"))
	}
	opened := countOpens(s)
	imps, more, err := s.Range(november, december, MaxAuditImports)
	if err != nil {
		t.Fatal(err)
	}
	if len(imps) != 1 || more != 0 {
		t.Errorf("Range = %v, more %d, want alice's one import", idsOf(imps), more)
	}
	if n := opened.Load(); n != 1 {
		t.Errorf("Range opened %d files, want the one record in range", n)
	}
	if out := logs.String(); out != "" {
		t.Errorf("records outside the range were read:\n%s", out)
	}
}

func TestAnswersAtMost1000ImportsWithTheCountOfTheRestAndReadsNoKeptReview(t *testing.T) {
	root := testRoot(t)
	s, logs := openStore(t, root)
	start := time.Date(2026, 11, 2, 0, 0, 0, 0, time.UTC)
	for i := range 1050 {
		user := []string{"alice", "bob", "carol"}[i%3]
		plantComplete(t, root, user, idAt(start.Add(time.Duration(i)*time.Minute), 0))
	}
	for i := range 500 {
		at := december.Add(time.Duration(i) * time.Minute)
		if i%2 == 0 {
			plantBytes(t, root, "dave", idAt(at, 0), recordFile, []byte("{damaged"))
			continue
		}
		plantComplete(t, root, "dave", idAt(at, 0))
	}
	opened := countOpens(s)
	imps, more, err := s.Range(november, december, MaxAuditImports)
	if err != nil {
		t.Fatal(err)
	}
	if len(imps) != 1000 || more != 50 {
		t.Fatalf("Range answered %d imports with %d more, want 1000 with 50 more", len(imps), more)
	}
	newest := start.Add(1049 * time.Minute)
	if !imps[0].CreatedAt.Equal(newest) || !imps[999].CreatedAt.Equal(start.Add(50*time.Minute)) {
		t.Errorf("Range answered %s to %s, want the newest 1,000 from %s", imps[0].CreatedAt, imps[999].CreatedAt, newest)
	}
	if n := opened.Load(); n != 1000 {
		t.Errorf("Range opened %d files, want the 1,000 records it answers and no kept review", n)
	}
	if out := logs.String(); out != "" {
		t.Errorf("Range logged:\n%s", out)
	}
}

func TestListsA070RecordInItsMonth(t *testing.T) {
	root := testRoot(t)
	s, _ := openStore(t, root)
	// The fixture's id carries a random suffix, as sealift 0.7.0 gave them.
	id := filepath.Base(plantFixture(t, root, "alice", nil))
	created, err := time.Parse(idLayout, id[:len(idLayout)])
	if err != nil {
		t.Fatal(err)
	}
	month := time.Date(created.Year(), created.Month(), 1, 0, 0, 0, 0, time.UTC)
	imps, more, err := s.Range(month, month.AddDate(0, 1, 0), MaxAuditImports)
	if err != nil {
		t.Fatal(err)
	}
	if len(imps) != 1 || imps[0].ID != id || more != 0 {
		t.Errorf("Range = %v, more %d, want the 0.7.0 record %s", idsOf(imps), more, id)
	}
	if imps, _, _ := s.Range(month.AddDate(0, 1, 0), month.AddDate(0, 2, 0), MaxAuditImports); len(imps) != 0 {
		t.Errorf("the next month lists %v", idsOf(imps))
	}
}

func TestCountsTheInstancesImportsAndTheOldestFromNamesAlone(t *testing.T) {
	root := testRoot(t)
	s, _ := openStore(t, root)
	if n, oldest, err := s.Census(); err != nil || n != 0 || oldest != nil {
		t.Errorf("an empty store's census = %d, %v, %v, want 0 and no oldest", n, oldest, err)
	}
	first := time.Date(2026, 10, 3, 9, 30, 0, 0, time.UTC)
	plantComplete(t, root, "bob", idAt(first.Add(time.Hour), 0))
	plantBytes(t, root, "alice", idAt(first, 0), recordFile, []byte("{damaged"))
	plantComplete(t, root, "alice", "20261120T080000Z-3f9a0c1d")
	if err := os.MkdirAll(filepath.Join(root, "alice", "not-an-import"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "..bad", idAt(first.Add(-time.Hour), 0)), 0o700); err != nil {
		t.Fatal(err)
	}
	opened := countOpens(s)
	n, oldest, err := s.Census()
	if err != nil {
		t.Fatal(err)
	}
	if n != 3 || oldest == nil || !oldest.Equal(first) {
		t.Errorf("census = %d, %v, want 3 imports since %s", n, oldest, first)
	}
	if c := opened.Load(); c != 0 {
		t.Errorf("the census opened %d files, want none", c)
	}
}
