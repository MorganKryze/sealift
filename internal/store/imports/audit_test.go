package imports

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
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

// plantPipe puts a named pipe at path. A pipe blocks whoever opens it to read
// until a writer opens it too, so a call that opens it stops there.
func plantPipe(t *testing.T, path string) {
	t.Helper()
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
}

// pipesOpened runs call while it watches the pipes at paths, and lists those
// call opened. A writer that opens a pipe without waiting finds it only when
// a reader holds it, and lets that reader go on.
func pipesOpened(paths []string, call func()) []string {
	done := make(chan struct{})
	go func() {
		defer close(done)
		call()
	}()
	var opened []string
	for {
		for _, p := range paths {
			if w, err := os.OpenFile(p, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
				opened = append(opened, p)
				_ = w.Close()
			}
		}
		select {
		case <-done:
			return opened
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func idsOf(imps []Audited) []string {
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

	imps, more, _, err := s.Range(november, december, MaxAuditImports)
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
		again, _, _, err := s.Range(november, december, MaxAuditImports)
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
	// A damaged record logs a line each time Range reads it.
	plantBytes(t, root, "bob", idAt(inside, 1), recordFile, []byte("{damaged"))
	for i, at := range []time.Time{november.Add(-time.Second), december, december.Add(48 * time.Hour)} {
		plantBytes(t, root, "bob", idAt(at, i), recordFile, []byte("{damaged"))
	}
	before := filepath.Join(root, "carol", idAt(november.Add(-time.Hour), 0), recordFile)
	after := filepath.Join(root, "carol", idAt(december, 0), recordFile)
	plantComplete(t, root, "carol", idAt(november.Add(-time.Hour), 0))
	plantComplete(t, root, "carol", idAt(december, 0))
	plantPipe(t, before)
	plantPipe(t, after)

	var imps []Audited
	var more int
	var err error
	var damaged int
	opened := pipesOpened([]string{before, after}, func() { imps, more, damaged, err = s.Range(november, december, MaxAuditImports) })
	if err != nil {
		t.Fatal(err)
	}
	if len(imps) != 1 || more != 0 || damaged != 1 {
		t.Errorf("Range = %v, more %d, damaged %d, want alice's one import and bob's damaged one", idsOf(imps), more, damaged)
	}
	if len(opened) > 0 {
		t.Errorf("Range opened %v, records outside the range", opened)
	}
	out := logs.String()
	if n := strings.Count(out, "skipping a damaged import"); n != 1 || !strings.Contains(out, idAt(inside, 1)) {
		t.Errorf("Range logged %d damaged records, want the one in range, once:\n%s", n, out)
	}
}

func TestAnswersAtMost1000ImportsWithTheCountOfTheRestAndReadsNoKeptReview(t *testing.T) {
	root := testRoot(t)
	s, logs := openStore(t, root)
	start := time.Date(2026, 11, 2, 0, 0, 0, 0, time.UTC)
	users := []string{"alice", "bob", "carol"}
	for i := range 1050 {
		at := start.Add(time.Duration(i) * time.Minute)
		// The 50 oldest are the ones left out: each logs a line if read.
		if i < 50 {
			plantBytes(t, root, users[i%3], idAt(at, 0), recordFile, []byte("{damaged"))
			continue
		}
		plantComplete(t, root, users[i%3], idAt(at, 0))
	}
	for i := range 500 {
		at := december.Add(time.Duration(i) * time.Minute)
		if i%2 == 0 {
			plantBytes(t, root, "dave", idAt(at, 0), recordFile, []byte("{damaged"))
			continue
		}
		plantComplete(t, root, "dave", idAt(at, 0))
	}
	oldest := filepath.Join(root, "alice", idAt(start, 0), recordFile)
	newest := start.Add(1049 * time.Minute)
	review := filepath.Join(root, users[1049%3], idAt(newest, 0), reviewFile)
	plantPipe(t, oldest)
	plantPipe(t, review)

	var imps []Audited
	var more int
	var err error
	opened := pipesOpened([]string{oldest, review}, func() { imps, more, _, err = s.Range(november, december, MaxAuditImports) })
	if err != nil {
		t.Fatal(err)
	}
	if len(imps) != 1000 || more != 50 {
		t.Fatalf("Range answered %d imports with %d more, want 1000 with 50 more", len(imps), more)
	}
	if !imps[0].CreatedAt.Equal(newest) || !imps[999].CreatedAt.Equal(start.Add(50*time.Minute)) {
		t.Errorf("Range answered %s to %s, want the newest 1,000 from %s", imps[0].CreatedAt, imps[999].CreatedAt, newest)
	}
	if len(opened) > 0 {
		t.Errorf("Range opened %v, want only the 1,000 records it answers", opened)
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
	imps, more, _, err := s.Range(month, month.AddDate(0, 1, 0), MaxAuditImports)
	if err != nil {
		t.Fatal(err)
	}
	if len(imps) != 1 || imps[0].ID != id || more != 0 {
		t.Errorf("Range = %v, more %d, want the 0.7.0 record %s", idsOf(imps), more, id)
	}
	if imps, _, _, _ := s.Range(month.AddDate(0, 1, 0), month.AddDate(0, 2, 0), MaxAuditImports); len(imps) != 0 {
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
	pipe := filepath.Join(root, "bob", idAt(first.Add(time.Hour), 0), recordFile)
	plantPipe(t, pipe)
	var n int
	var oldest *time.Time
	var err error
	opened := pipesOpened([]string{pipe}, func() { n, oldest, err = s.Census() })
	if err != nil {
		t.Fatal(err)
	}
	if n != 3 || oldest == nil || !oldest.Equal(first) {
		t.Errorf("census = %d, %v, want 3 imports since %s", n, oldest, first)
	}
	if len(opened) > 0 {
		t.Errorf("the census opened %v, want no file", opened)
	}
}

// lockProbe notes, at each line the store logs, whether another call could
// take the store's lock then.
type lockProbe struct {
	s    *Store
	free []bool
}

func (p *lockProbe) Write(b []byte) (int, error) {
	ok := p.s.mu.TryLock()
	if ok {
		p.s.mu.Unlock()
	}
	p.free = append(p.free, ok)
	return len(b), nil
}

func TestLeavesTheStoreFreeBetweenTheRecordsARangeReads(t *testing.T) {
	root := testRoot(t)
	probe := &lockProbe{}
	s, err := Open(root, slog.New(slog.NewTextHandler(probe, nil)))
	if err != nil {
		t.Fatal(err)
	}
	probe.s = s
	day := time.Date(2026, 11, 20, 8, 0, 0, 0, time.UTC)
	for i := range 3 {
		plantComplete(t, root, "alice", idAt(day.Add(time.Duration(i)*time.Minute), 0))
	}
	// Range logs this record between the reads of the others.
	plantBytes(t, root, "bob", idAt(day.Add(90*time.Second), 0), recordFile, []byte("{damaged"))

	imps, _, _, err := s.Range(november, december, MaxAuditImports)
	if err != nil {
		t.Fatal(err)
	}
	if len(imps) != 3 || len(probe.free) != 1 || !probe.free[0] {
		t.Errorf("Range answered %d imports, lock free at each line it logged: %v; want 3 imports and the lock free between records", len(imps), probe.free)
	}
}

func TestReadsNoRecordWhileHoldingTheStore(t *testing.T) {
	root := testRoot(t)
	s, logs := openStore(t, root)
	id := idAt(time.Date(2026, 11, 20, 8, 0, 0, 0, time.UTC), 0)
	plantComplete(t, root, "alice", id)
	pipe := filepath.Join(root, "alice", id, recordFile)
	plantPipe(t, pipe)

	type answer struct {
		imps          []Audited
		more, damaged int
		err           error
	}
	done := make(chan answer, 1)
	go func() {
		imps, more, damaged, err := s.Range(november, december, MaxAuditImports)
		done <- answer{imps, more, damaged, err}
	}()
	// The pipe opens for a writer only once Range waits on it to read.
	var w *os.File
	for deadline := time.Now().Add(5 * time.Second); w == nil; {
		f, err := os.OpenFile(pipe, os.O_WRONLY|syscall.O_NONBLOCK, 0)
		if err == nil {
			w = f
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("Range never opened the record")
		}
		time.Sleep(5 * time.Millisecond)
	}
	free := s.mu.TryLock()
	if free {
		s.mu.Unlock()
	}
	if _, err := w.WriteString("{damaged"); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	got := <-done
	if !free {
		t.Error("Range held the store's lock while it read a record")
	}
	if got.err != nil || len(got.imps) != 0 || got.damaged != 1 {
		t.Errorf("Range = %v, damaged %d, %v; want no import and one damaged", idsOf(got.imps), got.damaged, got.err)
	}
	if !strings.Contains(logs.String(), "skipping a damaged import") {
		t.Errorf("Range logged no damaged record:\n%s", logs)
	}
}

func TestCountsThePackagesInNexusAndKeepsNoPackageForTheAudit(t *testing.T) {
	root := testRoot(t)
	s, _ := openStore(t, root)
	at := time.Date(2026, 11, 20, 8, 0, 0, 0, time.UTC)
	id := idAt(at, 0)
	imp := Import{
		FormatVersion: FormatVersion, ID: id, User: "alice", CreatedAt: at,
		Archive: testArchiveObject, Manifest: testManifestObject, Signature: &testSignatureObject,
		Attempts: []Attempt{
			{N: 1, Status: StatusEnded, QueuedAt: &at, EndedAt: &at, Outcome: importer.OutcomeIncomplete,
				Report: importer.Report{Outcome: importer.OutcomeIncomplete, Packages: []importer.Result{
					{Name: "c", Version: "1.0.0", File: "c-1.0.0.tgz", State: importer.Published},
				}}},
			{N: 2, Status: StatusEnded, QueuedAt: &at, EndedAt: &at, Outcome: importer.OutcomeIncomplete,
				Report: importer.Report{Outcome: importer.OutcomeIncomplete, Packages: []importer.Result{
					{Name: "left-pad", Version: "1.3.0", File: "left-pad-1.3.0.tgz", State: importer.Published, Note: "uploaded"},
					{Name: "a", Version: "1.0.0", File: "a-1.0.0.tgz", State: importer.Failed, Reason: "not reached"},
					{Name: "c", Version: "1.0.0", File: "c-1.0.0.tgz", State: importer.Failed, Reason: "interrupted"},
					{Name: "b", Version: "1.0.0", File: "b-1.0.0.tgz", State: importer.Failed, Kind: importer.KindNexus, Reason: "nexus said 500"},
				}}},
			{N: 3, Status: StatusEnded, QueuedAt: &at, EndedAt: &at, Outcome: importer.OutcomeRefused,
				Report: importer.Report{Outcome: importer.OutcomeRefused}},
		},
	}
	b, err := json.Marshal(imp)
	if err != nil {
		t.Fatal(err)
	}
	plantBytes(t, root, "alice", id, recordFile, b)
	imps, _, _, err := s.Range(november, december, MaxAuditImports)
	if err != nil || len(imps) != 1 {
		t.Fatalf("Range = %d imports, %v", len(imps), err)
	}
	got := imps[0]
	if got.Listed != 4 || got.InNexus != 2 {
		t.Errorf("Range counted %d of %d packages in Nexus, want 2 of 4", got.InNexus, got.Listed)
	}
	for _, a := range got.Attempts {
		if len(a.Report.Packages) != 0 {
			t.Errorf("attempt %d keeps %d packages, want none", a.N, len(a.Report.Packages))
		}
	}
}

// plantNaming writes a complete record in alice's folder at id whose fields
// are changed by change.
func plantNaming(t *testing.T, root, id string, change func(*Import)) {
	t.Helper()
	at, err := time.Parse(idLayout, id[:len(idLayout)])
	if err != nil {
		t.Fatal(err)
	}
	imp := Import{FormatVersion: FormatVersion, ID: id, User: "alice", CreatedAt: at,
		Archive: testArchiveObject, Manifest: testManifestObject, Signature: &testSignatureObject, Attempts: []Attempt{}}
	change(&imp)
	b, err := json.Marshal(imp)
	if err != nil {
		t.Fatal(err)
	}
	plantBytes(t, root, "alice", id, recordFile, b)
}

func TestLeavesOutARecordNamingAnotherUserIDOrFormat(t *testing.T) {
	root := testRoot(t)
	s, _ := openStore(t, root)
	at := time.Date(2026, 11, 20, 8, 0, 0, 0, time.UTC)
	good := idAt(at, 0)
	plantNaming(t, root, good, func(*Import) {})
	plantNaming(t, root, idAt(at, 1), func(i *Import) { i.User = "bob" })
	plantNaming(t, root, idAt(at, 2), func(i *Import) { i.ID = idAt(at, 9) })
	plantNaming(t, root, idAt(at, 3), func(i *Import) { i.FormatVersion = FormatVersion + 1 })
	imps, more, damaged, err := s.Range(november, december, MaxAuditImports)
	if err != nil || more != 0 {
		t.Fatalf("Range = more %d, %v", more, err)
	}
	if got := idsOf(imps); len(got) != 1 || got[0] != "alice/"+good {
		t.Errorf("Range listed %v, want only %s", got, good)
	}
	if damaged < 2 {
		t.Errorf("damaged = %d, want the other id and the other format counted", damaged)
	}
}

func TestCountsARecordNamingAnotherUserAsDamaged(t *testing.T) {
	root := testRoot(t)
	s, logs := openStore(t, root)
	at := time.Date(2026, 11, 20, 8, 0, 0, 0, time.UTC)
	plantNaming(t, root, idAt(at, 0), func(i *Import) { i.User = "bob" })
	imps, _, damaged, err := s.Range(november, december, MaxAuditImports)
	if err != nil || len(imps) != 0 || damaged != 1 {
		t.Errorf("Range = %v, damaged %d, %v; want no import and one damaged", idsOf(imps), damaged, err)
	}
	if !strings.Contains(logs.String(), "skipping a damaged import") {
		t.Errorf("Range logged no damaged record:\n%s", logs)
	}
}

func TestSkipsAnImportRemovedWhileTheAuditReads(t *testing.T) {
	root := testRoot(t)
	s, logs := openStore(t, root)
	at := time.Date(2026, 11, 20, 8, 0, 0, 0, time.UTC)
	if err := os.MkdirAll(filepath.Join(root, "alice", idAt(at, 0)), 0o700); err != nil {
		t.Fatal(err)
	}
	imps, _, damaged, err := s.Range(november, december, MaxAuditImports)
	if err != nil || len(imps) != 0 || damaged != 0 {
		t.Errorf("Range = %v, damaged %d, %v; want no import and none damaged", idsOf(imps), damaged, err)
	}
	if strings.Contains(logs.String(), "damaged") {
		t.Errorf("Range logged a removed import as damaged:\n%s", logs)
	}
}

func TestReadsTheKeptReviewWithoutHoldingTheStore(t *testing.T) {
	root := testRoot(t)
	s, _ := openStore(t, root)
	id := idAt(time.Date(2026, 11, 20, 8, 0, 0, 0, time.UTC), 0)
	plantComplete(t, root, "alice", id)
	pipe := filepath.Join(root, "alice", id, reviewFile)
	plantPipe(t, pipe)

	done := make(chan error, 1)
	go func() {
		_, err := s.KeptReview("alice", id)
		done <- err
	}()
	var w *os.File
	for deadline := time.Now().Add(5 * time.Second); w == nil; {
		f, err := os.OpenFile(pipe, os.O_WRONLY|syscall.O_NONBLOCK, 0)
		if err == nil {
			w = f
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("KeptReview never opened the review")
		}
		time.Sleep(5 * time.Millisecond)
	}
	free := s.mu.TryLock()
	if free {
		s.mu.Unlock()
	}
	if _, err := w.WriteString(`{"cves":{"before":[0,0,0,0,0]},"updates":[],"kept":[],"jumps":[],"left":[],"unchanged":0}`); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !free {
		t.Error("KeptReview held the store's lock while it read the review, so a writer waited")
	}
}
