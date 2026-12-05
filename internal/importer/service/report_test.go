package service

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/MorganKryze/sealift/archive"
	"github.com/MorganKryze/sealift/internal/importer"
	"github.com/MorganKryze/sealift/internal/importer/token"
	"github.com/MorganKryze/sealift/internal/importtest"
	"github.com/MorganKryze/sealift/internal/nexus"
	"github.com/MorganKryze/sealift/internal/store/imports"
)

const (
	testKeySHA256      = "6fefb059722cdef03cce92287e46148905131e1056bcf9a31e910ee0225f1c26"
	testArchiveSHA256  = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
	testMeasuredSHA256 = "60303ae22b998861bce3b28f33eec1be758a213c86c93c076dbe9f558c11c752"
)

// reportRig serves the contract over a store whose records the test writes
// as the store writes them; "t" signs alice in, "b" bob.
type reportRig struct {
	rig
	root  string
	store *imports.Store
}

func newReportRig(t *testing.T) reportRig {
	t.Helper()
	root := filepath.Join(t.TempDir(), "imports")
	st, err := imports.Open(root, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	r := newRigConfig(t, Config{Verifier: fakeVerifier{claims: map[string]token.Claims{"t": named("alice"), "b": named("bob")}}, Store: st})
	return reportRig{rig: r, root: root, store: st}
}

// plant writes imp's record where the store keeps it.
func (r reportRig) plant(t *testing.T, imp imports.Import) {
	t.Helper()
	b, err := json.MarshalIndent(imp, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	r.write(t, imp.User, imp.ID, "import.json", b)
}

// plantReview writes the review the store keeps beside imp's record.
func (r reportRig) plantReview(t *testing.T, imp imports.Import, review *archive.Review) {
	t.Helper()
	b, err := json.Marshal(review)
	if err != nil {
		t.Fatal(err)
	}
	r.write(t, imp.User, imp.ID, "review.json", b)
}

func (r reportRig) write(t *testing.T, user, id, name string, b []byte) {
	t.Helper()
	dir := filepath.Join(r.root, user, id)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func readReport(t *testing.T, rec *httptest.ResponseRecorder) ImportReport {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body %s", rec.Code, rec.Body)
	}
	var out ImportReport
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("body %q: %v", rec.Body, err)
	}
	return out
}

var reportDay = time.Date(2026, 11, 20, 9, 30, 0, 0, time.UTC)

func at(minutes int) *time.Time {
	t := reportDay.Add(time.Duration(minutes) * time.Minute)
	return &t
}

func pkg(name string, state importer.State) importer.Result {
	return importer.Result{Name: name, Version: "1.0.0", File: name + "-1.0.0.tgz", State: state}
}

func failedPkg(name string, kind importer.Kind, reason string) importer.Result {
	p := pkg(name, importer.Failed)
	p.Kind, p.Reason = kind, reason
	return p
}

// crossingWith is the crossing a signed manifest of n packages names, with
// the review's figures when it carries some.
func crossingWith(n int, figures *importer.CrossingReview) *importer.Crossing {
	return &importer.Crossing{Project: "pdf-renderer", SealedAt: "2026-11-19T16:00:00Z", Packages: n, Review: figures}
}

func figures() *importer.CrossingReview {
	after := [5]int{0, 1, 2, 0, 0}
	return &importer.CrossingReview{Updated: 4, CVEsBefore: [5]int{1, 3, 2, 1, 0}, CVEsAfter: &after, Carried: 1, Jumps: 2}
}

// endedReport is an attempt's report once the archive passed its checks.
func endedReport(outcome string, pkgs ...importer.Result) importer.Report {
	checked := true
	return importer.Report{
		Outcome: outcome, ImportVersion: "0.9.0", ToolVersion: "0.9.0",
		Archive:         importer.ArchiveInfo{File: "app-1.tar.gz", SHA256: testArchiveSHA256, Size: 4096},
		Nexus:           importer.NexusInfo{URL: "https://nexus.internal", Repository: "npm-hosted"},
		Packages:        pkgs,
		PublicKeySHA256: testKeySHA256, ArchiveChecked: &checked, ReceivedSHA256: testArchiveSHA256,
		Crossing: crossingWith(len(pkgs), figures()),
	}
}

func ended(n int, outcome string, rep importer.Report) imports.Attempt {
	return imports.Attempt{N: n, Status: imports.StatusEnded, QueuedAt: at(n * 10), StartedAt: at(n*10 + 1), EndedAt: at(n*10 + 5), Outcome: outcome, Report: rep}
}

// record is an import of alice's created at reportDay with the attempts given.
func record(id string, attempts ...imports.Attempt) imports.Import {
	return imports.Import{
		FormatVersion: imports.FormatVersion, ID: id, User: "alice", CreatedAt: reportDay,
		Archive:        imports.Object{Key: "packages/npm/team/app-1.tar.gz", ETag: `"a1"`, Size: 4096},
		Manifest:       imports.Object{Key: "packages/npm/team/manifest.json", ETag: `"m1"`, Size: 900},
		Signature:      &imports.Object{Key: "packages/npm/team/manifest.json.sig", ETag: `"s1"`, Size: 64},
		ExpectedSHA256: "",
		Attempts:       attempts,
	}
}

var (
	id1 = idAt(0)
	id2 = idAt(1)
)

func TestAnswersAnySignedInUserTheReportOfAnotherUsersImport(t *testing.T) {
	r := newImportRig(t, rigOptions{})
	r.seed(archiveKey, manifestKey, buildBundle(t, leftPad))
	id := importOf(t, r.start("t", archiveKey), http.StatusAccepted).Id
	waitEnded(t, r.store, id)

	for _, tok := range []string{"b", "t"} {
		got := readReport(t, r.get("/api/reports/alice/"+id, tok))
		if got.Id != id || got.Importer != "alice" || got.Outcome != "complete" || got.File != "packages_npm.tar.gz" || got.Folder != "a/" {
			t.Errorf("token %s read %+v, want alice's complete import of a/packages_npm.tar.gz", tok, got)
		}
		if got.Packages != (PackagesInNexus{InNexus: 1, Total: 1}) || len(got.Missing) != 0 {
			t.Errorf("token %s read packages %+v, missing %+v, want 1 of 1 in Nexus", tok, got.Packages, got.Missing)
		}
		if c := got.Checks; c.Signature != CheckStatePassed || c.Archive != CheckStatePassed || c.Packages != CheckStatePassed {
			t.Errorf("token %s read checks %+v, want three passed", tok, c)
		}
	}
	if rec := r.get("/api/reports/bob/"+id, "b"); rec.Code != http.StatusNotFound {
		t.Errorf("the report under bob's name answered %d, want 404", rec.Code)
	}
	if rec := r.get("/api/reports/alice/"+id, ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("a request with no token answered %d, want 401", rec.Code)
	}
}

func TestCountsThePackagesInNexusAcrossTheImportsAttempts(t *testing.T) {
	r := newReportRig(t)
	first := endedReport(importer.OutcomeIncomplete, pkg("a", importer.Published), pkg("b", importer.Published), failedPkg("c", importer.KindNexus, "Nexus answered 502"))
	// The retry was cancelled while queued: it read nothing and lists no package.
	r.plant(t, record(id1, ended(1, importer.OutcomeIncomplete, first),
		imports.Attempt{N: 2, Status: imports.StatusEnded, QueuedAt: at(30), EndedAt: at(31), Outcome: "cancelled",
			Report: importer.Report{Outcome: "cancelled", Packages: []importer.Result{}}}))
	got := readReport(t, r.get("/api/reports/alice/"+id1, "b"))
	if got.Packages != (PackagesInNexus{InNexus: 2, Total: 3}) {
		t.Errorf("packages %+v, want 2 of 3 in Nexus across the attempts", got.Packages)
	}
	if len(got.Missing) != 1 || got.Missing[0].Name != "c" {
		t.Errorf("missing %+v, want c", got.Missing)
	}

	// A retry of one cause read a and b from Nexus and was stopped before c.
	second := endedReport("interrupted", pkg("a", importer.Present), pkg("b", importer.Present), failedPkg("c", importer.KindInterrupted, "interrupted"))
	r.plant(t, record(id2, ended(1, importer.OutcomeIncomplete, endedReport(importer.OutcomeIncomplete, pkg("a", importer.Published), failedPkg("b", importer.KindNexus, ""), pkg("c", importer.Published))),
		ended(2, "interrupted", second)))
	got = readReport(t, r.get("/api/reports/alice/"+id2, "b"))
	if got.Packages != (PackagesInNexus{InNexus: 3, Total: 3}) || len(got.Missing) != 0 {
		t.Errorf("packages %+v, missing %+v, want 3 of 3: c was published by the first attempt", got.Packages, got.Missing)
	}
}

func TestListsThePackagesNotInNexusByKindWithNoReasonText(t *testing.T) {
	r := newReportRig(t)
	conflict := failedPkg("conflicted", importer.KindConflict, "nexus-reason-conflict")
	conflict.NexusUploader = "uploader-sentinel"
	tooLarge := failedPkg("large", importer.KindNexus, "nexus-reason-413")
	tooLarge.NexusStatus = 413
	old := failedPkg("old", "", "not reached")
	unknown := failedPkg("strange", "", "nexus-reason-old")
	rep := endedReport(importer.OutcomeIncomplete, pkg("fine", importer.Published), conflict, tooLarge, pkg("never", importer.Pending), old, unknown)
	r.plant(t, record(id1, ended(1, importer.OutcomeIncomplete, rep)))
	rec := r.get("/api/reports/alice/"+id1, "b")
	got := readReport(t, rec)
	kind := func(k MissingPackageKind) *MissingPackageKind { return &k }
	want := []MissingPackage{
		{Name: "conflicted", Version: "1.0.0", File: "conflicted-1.0.0.tgz", Kind: kind(MissingPackageKindConflict)},
		{Name: "large", Version: "1.0.0", File: "large-1.0.0.tgz", Kind: kind(MissingPackageKindNexus), NexusStatus: ptr(413)},
		{Name: "never", Version: "1.0.0", File: "never-1.0.0.tgz", Kind: kind(MissingPackageKindInterrupted)},
		{Name: "old", Version: "1.0.0", File: "old-1.0.0.tgz", Kind: kind(MissingPackageKindInterrupted)},
		{Name: "strange", Version: "1.0.0", File: "strange-1.0.0.tgz"},
	}
	if !reflect.DeepEqual(got.Missing, want) {
		t.Errorf("missing %s, want %s", mustJSON(got.Missing), mustJSON(want))
	}
	if got.Packages != (PackagesInNexus{InNexus: 1, Total: 6}) {
		t.Errorf("packages %+v, want 1 of 6", got.Packages)
	}
	for _, s := range []string{"nexus-reason", "uploader-sentinel", "not reached"} {
		if strings.Contains(rec.Body.String(), s) {
			t.Errorf("the answer carries %q:\n%s", s, rec.Body)
		}
	}
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestChoosesNotCarriedOrNotRecordedByTheSealingVersion(t *testing.T) {
	r := newReportRig(t)
	for i, tc := range []struct {
		version string
		want    ReviewState
	}{
		{"0.7.0", ReviewStateNotCarried},
		{"v0.7.0", ReviewStateNotCarried},
		{"0.4.2", ReviewStateNotCarried},
		{"0.8.0", ReviewStateNotRecorded},
		{"v0.8.0", ReviewStateNotRecorded},
		{"0.10.0", ReviewStateNotRecorded},
		{"1.0.0", ReviewStateNotRecorded},
		{"dev", ReviewStateNotRecorded},
		{"0.7.0-rc1", ReviewStateNotRecorded},
		{"0.7", ReviewStateNotRecorded},
		{"", ReviewStateNotRecorded},
	} {
		rep := endedReport(importer.OutcomeComplete, pkg("a", importer.Published))
		rep.ToolVersion, rep.Crossing = tc.version, nil
		id := idAt(i + 2)
		r.plant(t, record(id, ended(1, importer.OutcomeComplete, rep)))
		got := readReport(t, r.get("/api/reports/alice/"+id, "b"))
		if got.Review.State != tc.want || got.Review.Figures != nil || got.Review.Signed != nil {
			t.Errorf("sealed by %q: review %+v, want %s with no figure", tc.version, got.Review, tc.want)
		}
	}
}

// idAt is the id of alice's n-th import in the second of reportDay.
func idAt(n int) string { return fmt.Sprintf("20261120T093000Z-%08x", n) }

func TestAnswersTheFiguresOfA080RecordWithNoLists(t *testing.T) {
	r := newReportRig(t)
	rep := endedReport(importer.OutcomeComplete, pkg("a", importer.Published))
	rep.ToolVersion, rep.ImportVersion, rep.ReceivedSHA256 = "0.8.0", "0.8.0", ""
	r.plant(t, record(id1, ended(1, importer.OutcomeComplete, rep)))
	got := readReport(t, r.get("/api/reports/alice/"+id1, "b"))
	want := CrossingReview{Updated: 4, CvesBefore: []int{1, 3, 2, 1, 0}, CvesAfter: &[]int{0, 1, 2, 0, 0}, Carried: 1, Jumps: 2}
	if got.Review.State != ReviewStateFigures || got.Review.Figures == nil || !reflect.DeepEqual(*got.Review.Figures, want) {
		t.Errorf("review %s, want the figures %s", mustJSON(got.Review), mustJSON(want))
	}
	if got.Review.Signed != nil || got.Review.CveDatabase != nil || got.Review.Problem != nil {
		t.Errorf("review %s carries more than the figures", mustJSON(got.Review))
	}
	if got.Crossing == nil || got.Crossing.Review != nil || got.Crossing.Project == nil || *got.Crossing.Project != "pdf-renderer" {
		t.Errorf("crossing %s, want the project and no review", mustJSON(got.Crossing))
	}
	if got.Archive.ReceivedSha256 != nil {
		t.Errorf("a 0.8.0 record answers the received sha256 %s", *got.Archive.ReceivedSha256)
	}
}

func TestAnswersTheKeptReviewWithItsDatabaseDate(t *testing.T) {
	r := newReportRig(t)
	imp := record(id1, ended(1, importer.OutcomeComplete, endedReport(importer.OutcomeComplete, pkg("a", importer.Published))))
	imp.Kept = &imports.Kept{Review: true, Carried: []imports.Carried{{Kind: "jump", Subject: "jinja 3", Moves: 2, Reason: "The templates moved."}}}
	r.plant(t, imp)
	r.plantReview(t, imp, &archive.Review{
		Project: "pdf-renderer", CVEDatabase: "2026-11-19",
		Updates: []archive.ReviewUpdate{{Name: "six", From: "1.0.0", To: "1.1.0", Fixed: [5]int{0, 1, 0, 0, 0}}},
		Jumps:   []archive.ReviewJump{{Family: "jinja 3", Packages: []archive.ReviewMove{{Name: "jinja2", From: "2.0.0", To: "3.0.0"}}, Reason: "The templates moved."}},
	})
	got := readReport(t, r.get("/api/reports/alice/"+id1, "b"))
	rv := got.Review
	if rv.State != ReviewStateKept || rv.Figures == nil || rv.CveDatabase == nil || *rv.CveDatabase != "2026-11-19" || rv.Signed == nil {
		t.Fatalf("review %s, want the kept review with its figures and date", mustJSON(rv))
	}
	if len(rv.Signed.Updates) != 1 || rv.Signed.Updates[0].Fixed[1] != 1 || len(rv.Signed.Jumps) != 1 || rv.Signed.Yanked == nil || rv.Signed.Left == nil || rv.Signed.Kept == nil {
		t.Errorf("signed %s, want its lists, none null", mustJSON(rv.Signed))
	}
}

func TestAnswersAReviewKeptOutWithItsProblemAndNoFigure(t *testing.T) {
	r := newReportRig(t)
	rep := endedReport(importer.OutcomeComplete, pkg("a", importer.Published))
	rep.Crossing.Review = nil
	imp := record(id1, ended(1, importer.OutcomeComplete, rep))
	const problem = "review.left[1].severity is not one of CRITICAL, HIGH, MEDIUM, LOW, UNKNOWN"
	imp.Kept = &imports.Kept{Problem: problem, Carried: []imports.Carried{}}
	r.plant(t, imp)
	got := readReport(t, r.get("/api/reports/alice/"+id1, "b"))
	if got.Review.State != ReviewStateKeptOut || got.Review.Problem == nil || *got.Review.Problem != problem {
		t.Errorf("review %s, want kept-out with its problem", mustJSON(got.Review))
	}
	if got.Review.Figures != nil || got.Review.Signed != nil {
		t.Errorf("review %s shows a figure of a review kept out", mustJSON(got.Review))
	}
}

func TestAnswersNotRecordedChecksForA040Record(t *testing.T) {
	r := newReportRig(t)
	rep := importer.Report{
		Outcome: importer.OutcomeComplete, ImportVersion: "0.4.0", ToolVersion: "0.4.0",
		Archive:  importer.ArchiveInfo{File: "app-1.tar.gz", SHA256: testArchiveSHA256, Size: 4096},
		Nexus:    importer.NexusInfo{URL: "https://nexus.internal", Repository: "npm-hosted"},
		Packages: []importer.Result{pkg("a", importer.Published)},
	}
	imp := record(id1, ended(1, importer.OutcomeComplete, rep))
	imp.Signature = nil
	r.plant(t, imp)
	got := readReport(t, r.get("/api/reports/alice/"+id1, "b"))
	want := ReportChecks{Signature: CheckStateNotRecorded, Archive: CheckStateNotRecorded, Packages: CheckStateNotRecorded}
	if !reflect.DeepEqual(got.Checks, want) {
		t.Errorf("checks %s, want three not recorded", mustJSON(got.Checks))
	}
	if got.Review.State != ReviewStateNotCarried || got.Packages != (PackagesInNexus{InNexus: 1, Total: 1}) {
		t.Errorf("review %s, packages %+v, want not carried and 1 of 1", mustJSON(got.Review), got.Packages)
	}
}

func TestAnswersNotReadAndTheReceivedSHA256OnARefusedImport(t *testing.T) {
	r := newReportRig(t)
	unchecked := false
	reason := "archive sha256 " + testMeasuredSHA256 + " differs from the manifest's " + testArchiveSHA256
	atCheck := importer.Report{
		Outcome: importer.OutcomeRefused, Reason: reason, ImportVersion: "0.9.0", ToolVersion: "0.9.0",
		Archive:         importer.ArchiveInfo{File: "app-1.tar.gz", SHA256: testArchiveSHA256, Size: 4096},
		Packages:        []importer.Result{},
		PublicKeySHA256: testKeySHA256, ArchiveChecked: &unchecked, ReceivedSHA256: testMeasuredSHA256,
		Crossing: crossingWith(3, figures()),
	}
	imp := record(id1, ended(1, importer.OutcomeRefused, atCheck))
	imp.Kept = &imports.Kept{Review: true, Carried: []imports.Carried{}}
	r.plant(t, imp)
	r.plantReview(t, imp, &archive.Review{Project: "pdf-renderer"})
	got := readReport(t, r.get("/api/reports/alice/"+id1, "b"))
	if got.Review.State != ReviewStateNotRead || got.Review.Figures != nil || got.Review.Signed != nil {
		t.Errorf("review %s, want not read with no figure", mustJSON(got.Review))
	}
	wantChecks := ReportChecks{Signature: CheckStatePassed, Archive: CheckStateFailed, Packages: CheckStateNotChecked, PublicKeySha256: ptr(testKeySHA256), Refusal: ptr(reason)}
	if !reflect.DeepEqual(got.Checks, wantChecks) {
		t.Errorf("checks %s, want %s", mustJSON(got.Checks), mustJSON(wantChecks))
	}
	if got.Archive.ReceivedSha256 == nil || *got.Archive.ReceivedSha256 != testMeasuredSHA256 {
		t.Errorf("archive %s, want the measured sha256", mustJSON(got.Archive))
	}

	atSignature := importer.Report{
		Outcome: importer.OutcomeRefused, Reason: "the signature does not match the manifest", ImportVersion: "0.9.0",
		Archive: importer.ArchiveInfo{File: "app-1.tar.gz"}, Packages: []importer.Result{},
		PublicKeySHA256: testKeySHA256, ArchiveChecked: &unchecked,
	}
	r.plant(t, record(id2, ended(1, importer.OutcomeRefused, atSignature)))
	got = readReport(t, r.get("/api/reports/alice/"+id2, "b"))
	if c := got.Checks; c.Signature != CheckStateFailed || c.Archive != CheckStateNotChecked || c.Packages != CheckStateNotChecked {
		t.Errorf("checks %s, want the signature failed and the rest not checked", mustJSON(c))
	}
	if got.Archive != (ReportedArchive{}) || got.Crossing != nil || got.Review.State != ReviewStateNotRead {
		t.Errorf("archive %s, crossing %s, review %s: want nothing read", mustJSON(got.Archive), mustJSON(got.Crossing), mustJSON(got.Review))
	}
}

func TestAnswersWaitingBeforeTheSignatureVerifies(t *testing.T) {
	r := newReportRig(t)
	r.plant(t, record(id1, imports.Attempt{N: 1, Status: imports.StatusQueued, QueuedAt: at(0), Report: importer.Report{Packages: []importer.Result{}}}))
	got := readReport(t, r.get("/api/reports/alice/"+id1, "b"))
	if got.Outcome != "queued" || got.Review.State != ReviewStateWaiting || got.EndedAt != nil || got.Crossing != nil {
		t.Errorf("report %s, want a queued import waiting", mustJSON(got))
	}
	if c := got.Checks; c.Signature != CheckStateNotChecked || c.Archive != CheckStateNotChecked || c.Packages != CheckStateNotChecked {
		t.Errorf("checks %s, want three not checked", mustJSON(c))
	}

	// Once the signature verifies, the running import keeps its review.
	unchecked := false
	running := endedReport("", pkg("a", importer.Published), pkg("b", importer.Pending))
	running.ArchiveChecked = &unchecked
	imp := record(id2, imports.Attempt{N: 1, Status: imports.StatusRunning, QueuedAt: at(0), StartedAt: at(1), Report: running})
	imp.Kept = &imports.Kept{Review: true, Carried: []imports.Carried{}}
	r.plant(t, imp)
	r.plantReview(t, imp, &archive.Review{Project: "pdf-renderer"})
	got = readReport(t, r.get("/api/reports/alice/"+id2, "b"))
	if got.Outcome != "running" || got.Review.State != ReviewStateKept || got.Review.Figures == nil || got.Packages != (PackagesInNexus{InNexus: 1, Total: 2}) {
		t.Errorf("report %s, want a running import with its figures and 1 of 2 so far", mustJSON(got))
	}
}

func TestAnswers404AlikeForAnUnknownARemovedAndAMalformedAddress(t *testing.T) {
	r := newReportRig(t)
	r.plant(t, record(id1, ended(1, importer.OutcomeComplete, endedReport(importer.OutcomeComplete))))
	r.plant(t, record(id2, ended(1, importer.OutcomeComplete, endedReport(importer.OutcomeComplete))))
	if err := os.RemoveAll(filepath.Join(r.root, "alice", id2)); err != nil {
		t.Fatal(err)
	}
	// A record in bob's folder that names alice never serves.
	stray := record(id1, ended(1, importer.OutcomeComplete, endedReport(importer.OutcomeComplete)))
	b, _ := json.Marshal(stray)
	r.write(t, "bob", id1, "import.json", b)

	var first string
	for _, path := range []string{
		"/api/reports/alice/20261120T093000Z-000000ff",
		"/api/reports/alice/" + id2,
		"/api/reports/bob/" + id1,
		"/api/reports/carol/" + id1,
		"/api/reports/Alice/" + id1,
		"/api/reports/..%2falice/" + id1,
		"/api/reports/alice/" + id1 + "x",
		"/api/reports/alice/..%2f..%2fsecret",
		"/api/reports/alice/%00secret",
	} {
		rec := r.get(path, "b")
		if rec.Code != http.StatusNotFound {
			t.Fatalf("GET %s = %d, want 404", path, rec.Code)
		}
		p := problemOf(t, rec)
		if detailOf(p) != "no import has this address" {
			t.Errorf("GET %s detail %q", path, detailOf(p))
		}
		if first == "" {
			first = rec.Body.String()
		} else if rec.Body.String() != first {
			t.Errorf("GET %s answered %s, want the same body as %s", path, rec.Body, first)
		}
	}
}

func TestAnswersAnotherUsersImport404OnItsPageRetryAndCancel(t *testing.T) {
	r := newImportRig(t, rigOptions{})
	r.seed(archiveKey, manifestKey, buildBundle(t, leftPad))
	id := importOf(t, r.start("t", archiveKey), http.StatusAccepted).Id
	waitEnded(t, r.store, id)
	before, err := os.ReadFile(filepath.Join(r.data, "alice", id, "import.json"))
	if err != nil {
		t.Fatal(err)
	}
	for name, rec := range map[string]*httptest.ResponseRecorder{
		"page":   r.get("/api/imports/"+id, "b"),
		"retry":  r.postTo("/api/imports/"+id+"/retry", "b", "{}"),
		"cancel": r.cancel("b", id),
	} {
		if rec.Code != http.StatusNotFound {
			t.Errorf("bob's %s of alice's import answered %d, want 404", name, rec.Code)
		}
	}
	after, err := os.ReadFile(filepath.Join(r.data, "alice", id, "import.json"))
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Error("bob's requests changed alice's record")
	}
	if rec := r.get("/api/reports/alice/"+id, "b"); rec.Code != http.StatusOK {
		t.Errorf("bob's read of the report answered %d, want 200", rec.Code)
	}
}

func TestKeepsTheContractsVersion1(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "api", "import.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	spec := string(b)
	if !strings.Contains(spec, "\ninfo:\n  title: sealift import service\n  version: \"1\"\n") {
		t.Error("api/import.yaml no longer says version \"1\"")
	}
	for _, path := range []string{"/reports/{user}/{importId}:", "/audit:"} {
		i := strings.Index(spec, "\n  "+path+"\n")
		if i < 0 {
			t.Fatalf("api/import.yaml has no %s", path)
		}
		rest := spec[i+len(path)+4:]
		if !strings.HasPrefix(rest, "    get:\n") || strings.Contains(strings.SplitN(rest, "\n  /", 2)[0], "\n    post:") {
			t.Errorf("%s offers more than a read", path)
		}
	}
}

// sentinels are values the record holds that no screen shows.
var sentinels = []string{"user-alice", "etag-sentinel", "manifest.json", "nexus-sentinel.example", "uploader-sentinel", "nexus-answer-sentinel", "removal-sentinel", "retry-sentinel", "minio-sentinel", "analysis-sentinel", "expected-sentinel", "kept-file-sentinel", "kept-text-sentinel"}

// plantSentinels writes an incomplete import of alice's whose record holds
// every sentinel, with its review and a requirements file kept.
func plantSentinels(t *testing.T, r reportRig) {
	t.Helper()
	conflict := failedPkg("conflicted", importer.KindConflict, "nexus-answer-sentinel")
	conflict.NexusUploader, conflict.NexusUploadedAt = "uploader-sentinel", at(3)
	first := endedReport(importer.OutcomeIncomplete, pkg("a", importer.Published), conflict)
	first.Nexus.URL, first.AnalysisID = "https://nexus-sentinel.example/repository/npm-hosted", "analysis-sentinel"
	second := endedReport(importer.OutcomeIncomplete, pkg("a", importer.Present), conflict)
	second.Reason, second.Nexus.URL = "could not check the archive in MinIO: minio-sentinel", first.Nexus.URL
	a1, a2 := ended(1, importer.OutcomeIncomplete, first), ended(2, importer.OutcomeIncomplete, second)
	a2.Retry = []string{"retry-sentinel-1.0.0.tgz"}
	a1.Removal = &imports.Removal{Reason: "removal-sentinel"}
	imp := record(id1, a1, a2)
	imp.Archive.ETag, imp.Manifest.ETag, imp.Signature.ETag = `"etag-sentinel"`, `"etag-sentinel"`, `"etag-sentinel"`
	imp.ExpectedSHA256 = "expected-sentinel"
	imp.Kept = &imports.Kept{Review: true, Carried: []imports.Carried{}}
	r.plant(t, imp)
	r.plantReview(t, imp, &archive.Review{Project: "pdf-renderer"})
	files := []archive.RequirementsFile{requirementsFile("kept-file-sentinel.txt", "kept-text-sentinel==1.0\n")}
	if err := r.store.KeepRequirements("alice", id1, files, ""); err != nil {
		t.Fatal(err)
	}
	if kept, _, err := r.store.Requirements("alice", id1); err != nil || len(kept) != 1 {
		t.Fatalf("kept %+v, err %v; want the sentinel file", kept, err)
	}
}

func TestReportCarriesNothingTheScreensDoNotShow(t *testing.T) {
	r := newReportRig(t)
	plantSentinels(t, r)
	rec := r.get("/api/reports/alice/"+id1, "b")
	got := readReport(t, rec)
	if got.Repository == nil || *got.Repository != "npm-hosted" || len(got.Missing) != 1 {
		t.Fatalf("report %s, want the repository's name and the conflicted package", rec.Body)
	}
	for _, s := range sentinels {
		if strings.Contains(rec.Body.String(), s) {
			t.Errorf("the report carries %q:\n%s", s, rec.Body)
		}
	}
}

// signatureRefusals are the reasons the signature check gives, as it gives
// them.
func signatureRefusals(t *testing.T) []string {
	t.Helper()
	trusted, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other, otherPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	manifest := []byte(`{"formatVersion":2}`)
	signedBy := func(pub ed25519.PublicKey, key ed25519.PrivateKey, data []byte) []byte {
		b, err := archive.SignatureFor(archive.PublicKeySHA256(pub), ed25519.Sign(key, data))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	out := []string{archive.Unsigned(archive.SignatureFile).Reason}
	for _, sig := range [][]byte{[]byte("not a signature"), signedBy(other, otherPriv, manifest), signedBy(trusted, priv, []byte(`{"formatVersion":3}`))} {
		var ref *archive.Refusal
		if err := archive.CheckSignature(manifest, sig, trusted); !errors.As(err, &ref) {
			t.Fatalf("CheckSignature = %v, want a refusal", err)
		}
		out = append(out, ref.Reason)
	}
	return out
}

func TestMarksTheSignatureFailedOnlyWhenItsCheckRefused(t *testing.T) {
	r := newReportRig(t)
	type refusal struct {
		reason    string
		signature CheckState
	}
	var cases []refusal
	for _, reason := range signatureRefusals(t) {
		cases = append(cases, refusal{reason, CheckStateFailed})
	}
	cases = append(cases,
		// The folder is checked once the signature verified.
		refusal{"the manifest describes a pip archive, and this folder takes npm archives: move the three files to packages/pip/", CheckStatePassed},
		refusal{"formatVersion is missing or not 2, the only version this import reads", CheckStateNotChecked},
		refusal{"the manifest is larger than 1048576 bytes", CheckStateNotChecked},
		refusal{"the signature changed in MinIO; start a new import", CheckStateNotChecked},
		refusal{"could not check the archive: no working directory", CheckStateNotChecked},
	)
	unchecked := false
	for i, tc := range cases {
		rep := importer.Report{
			Outcome: importer.OutcomeRefused, Reason: tc.reason, ImportVersion: "0.9.0",
			Archive: importer.ArchiveInfo{File: "app-1.tar.gz"}, Packages: []importer.Result{},
			PublicKeySHA256: testKeySHA256, ArchiveChecked: &unchecked,
		}
		id := idAt(i + 2)
		r.plant(t, record(id, ended(1, importer.OutcomeRefused, rep)))
		got := readReport(t, r.get("/api/reports/alice/"+id, "b"))
		shown := uncheckedRefusal
		if tc.signature != CheckStateNotChecked {
			shown = tc.reason
		}
		want := ReportChecks{Signature: tc.signature, Archive: CheckStateNotChecked, Packages: CheckStateNotChecked, PublicKeySha256: ptr(testKeySHA256), Refusal: ptr(shown)}
		if !reflect.DeepEqual(got.Checks, want) {
			t.Errorf("refused as %q: checks %s, want the signature %s", tc.reason, mustJSON(got.Checks), tc.signature)
		}
	}
}

func TestPassesTheSignatureOfAnArchiveRefusedForItsFolder(t *testing.T) {
	n := importtest.NewPyPINexus(t, pipRepo)
	r := newImportRig(t, rigOptions{settings: onPyPI(n, true)})
	archiveAt := base + "p/packages_pip.tar.gz"
	r.seedPip(t, archiveAt, base+"p/manifest.json", pipWheels(t)...)
	id := importOf(t, r.start("t", archiveAt), http.StatusAccepted).Id
	waitEnded(t, r.store, id)
	got := readReport(t, r.get("/api/reports/alice/"+id, "b"))
	if c := got.Checks; got.Outcome != importer.OutcomeRefused || c.Signature != CheckStatePassed || c.Archive != CheckStateNotChecked || c.Packages != CheckStateNotChecked {
		t.Errorf("outcome %s, checks %s, want refused with the signature passed", got.Outcome, mustJSON(c))
	}
}

func TestShowsTheChecksOfTheLatestAttemptThatRan(t *testing.T) {
	r := newReportRig(t)
	first := ended(1, importer.OutcomeIncomplete, endedReport(importer.OutcomeIncomplete, pkg("a", importer.Published), failedPkg("b", importer.KindNexus, "")))
	// The retry was cancelled while queued: it ran no check.
	r.plant(t, record(id1, first, imports.Attempt{N: 2, Status: imports.StatusEnded, QueuedAt: at(30), EndedAt: at(31), Outcome: "cancelled",
		Report: importer.Report{Outcome: "cancelled", Reason: "cancelled", Packages: []importer.Result{}}}))
	got := readReport(t, r.get("/api/reports/alice/"+id1, "b"))
	want := ReportChecks{Signature: CheckStatePassed, Archive: CheckStatePassed, Packages: CheckStateNotChecked, PublicKeySha256: ptr(testKeySHA256)}
	if !reflect.DeepEqual(got.Checks, want) || got.Archive.ReceivedSha256 == nil || *got.Archive.ReceivedSha256 != testArchiveSHA256 {
		t.Errorf("checks %s, archive %s, want the first attempt's checks and received sha256", mustJSON(got.Checks), mustJSON(got.Archive))
	}

	// The retry found the archive changed in MinIO and read nothing.
	unchecked := false
	reason := "the archive changed in MinIO; start a new import"
	second := imports.Attempt{N: 2, Status: imports.StatusEnded, QueuedAt: at(30), StartedAt: at(31), EndedAt: at(32), Outcome: importer.OutcomeRefused,
		Report: importer.Report{
			Outcome: importer.OutcomeRefused, Reason: reason, ImportVersion: "0.9.0", Archive: importer.ArchiveInfo{File: "app-1.tar.gz"},
			Packages: []importer.Result{}, PublicKeySHA256: testKeySHA256, ArchiveChecked: &unchecked,
		}}
	r.plant(t, record(id2, first, second))
	got = readReport(t, r.get("/api/reports/alice/"+id2, "b"))
	want = ReportChecks{Signature: CheckStateNotChecked, Archive: CheckStateNotChecked, Packages: CheckStateNotChecked, PublicKeySha256: ptr(testKeySHA256), Refusal: ptr(uncheckedRefusal)}
	if !reflect.DeepEqual(got.Checks, want) || got.Archive.ReceivedSha256 != nil {
		t.Errorf("checks %s, archive %s, want the refused retry's checks and no received sha256", mustJSON(got.Checks), mustJSON(got.Archive))
	}
}

func TestPassesThePackagesCheckOnlyOnACompleteImport(t *testing.T) {
	r := newReportRig(t)
	for i, tc := range []struct {
		name string
		rep  importer.Report
		want CheckState
	}{
		{"complete", endedReport(importer.OutcomeComplete, pkg("a", importer.Published), pkg("b", importer.Present)), CheckStatePassed},
		{"incomplete with a sha512 that differs", endedReport(importer.OutcomeIncomplete, pkg("a", importer.Published), failedPkg("b", importer.KindMismatch, "")), CheckStateFailed},
		{"incomplete with a package Nexus refused", endedReport(importer.OutcomeIncomplete, pkg("a", importer.Published), failedPkg("b", importer.KindNexus, "")), CheckStateNotChecked},
	} {
		id := idAt(i + 2)
		r.plant(t, record(id, ended(1, tc.rep.Outcome, tc.rep)))
		got := readReport(t, r.get("/api/reports/alice/"+id, "b"))
		if c := got.Checks; c.Packages != tc.want || c.Signature != CheckStatePassed || c.Archive != CheckStatePassed {
			t.Errorf("%s: checks %s, want the packages %s", tc.name, mustJSON(c), tc.want)
		}
	}
}

func TestAnswersNoAfterCountWhereTheReviewHasNone(t *testing.T) {
	r := newReportRig(t)
	rep := endedReport(importer.OutcomeComplete, pkg("a", importer.Published))
	rep.Crossing.Review.CVEsAfter = nil
	r.plant(t, record(id1, ended(1, importer.OutcomeComplete, rep)))
	rec := r.get("/api/reports/alice/"+id1, "b")
	got := readReport(t, rec)
	if f := got.Review.Figures; f == nil || !reflect.DeepEqual(f.CvesBefore, []int{1, 3, 2, 1, 0}) || f.CvesAfter != nil {
		t.Errorf("figures %s, want the before counts and no after count", mustJSON(got.Review.Figures))
	}
	row := rowOf(t, readAudit(t, r.get(auditPath(auditFrom, auditTo), "b")), id1)
	if f := row.Review.Figures; f == nil || !reflect.DeepEqual(f.CvesBefore, []int{1, 3, 2, 1, 0}) || f.CvesAfter != nil {
		t.Errorf("audit figures %s, want the before counts and no after count", mustJSON(row.Review.Figures))
	}
	if strings.Contains(rec.Body.String(), "cvesAfter") {
		t.Errorf("the report names an after count:\n%s", rec.Body)
	}
}

func TestCountsNoPackageTheLatestAttemptFoundMissingFromNexus(t *testing.T) {
	r := newReportRig(t)
	first := endedReport(importer.OutcomeIncomplete, pkg("a", importer.Published), failedPkg("b", importer.KindNexus, ""), pkg("c", importer.Published))
	for i, kind := range []importer.Kind{importer.KindNexus, importer.KindConflict, importer.KindMismatch} {
		// The whole retry found c no longer in Nexus as the first attempt left it.
		second := endedReport(importer.OutcomeIncomplete, pkg("a", importer.Present), pkg("b", importer.Published), failedPkg("c", kind, ""))
		id := idAt(i + 2)
		r.plant(t, record(id, ended(1, importer.OutcomeIncomplete, first), ended(2, importer.OutcomeIncomplete, second)))
		got := readReport(t, r.get("/api/reports/alice/"+id, "b"))
		if got.Packages != (PackagesInNexus{InNexus: 2, Total: 3}) {
			t.Errorf("c failed as %s: packages %+v, want 2 of 3 in Nexus", kind, got.Packages)
		}
		if len(got.Missing) != 1 || got.Missing[0].Name != "c" || got.Missing[0].Kind == nil || string(*got.Missing[0].Kind) != string(kind) {
			t.Errorf("c failed as %s: missing %s, want c as %s", kind, mustJSON(got.Missing), kind)
		}
	}
}

// archiveRefusals are reasons the archive check gives, as it gives them.
func archiveRefusals(t *testing.T) []string {
	t.Helper()
	tarball := []byte("a tarball")
	shipped := sha512.Sum512(tarball)
	file := func(name string, b []byte) archive.Entry {
		return archive.Entry{Name: name, Size: int64(len(b)), Open: func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(b)), nil }}
	}
	tarGz := func(entries ...archive.Entry) []byte {
		var buf bytes.Buffer
		if err := archive.WriteTarGz(&buf, "out", entries); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}
	listed := func(files ...string) []archive.Package {
		out := make([]archive.Package, len(files))
		for i, f := range files {
			out[i] = archive.Package{File: f, ShippedSHA512: hex.EncodeToString(shipped[:]), PublishConfigStripped: true}
		}
		return out
	}
	summary := func(b []byte) archive.Summary {
		sum := sha256.Sum256(b)
		return archive.Summary{SHA256: hex.EncodeToString(sum[:]), Size: int64(len(b))}
	}
	good := tarGz(file("a-1.0.0.tgz", tarball))
	notGzip := []byte("not a gzip stream")
	extra := tarGz(file("a-1.0.0.tgz", tarball), file("c-1.0.0.tgz", tarball))
	other := tarGz(file("a-1.0.0.tgz", []byte("another tarball")))
	larger := summary(good)
	larger.Size++
	var out []string
	for _, tc := range []struct {
		data     []byte
		sum      archive.Summary
		files    []string
		expected string
	}{
		{good, archive.Summary{SHA256: testArchiveSHA256, Size: int64(len(good))}, []string{"a-1.0.0.tgz"}, ""},
		{good, summary(good), []string{"a-1.0.0.tgz"}, testArchiveSHA256},
		{good, larger, []string{"a-1.0.0.tgz"}, ""},
		{notGzip, summary(notGzip), []string{"a-1.0.0.tgz"}, ""},
		{good, summary(good), []string{"a-1.0.0.tgz", "b-1.0.0.tgz"}, ""},
		{extra, summary(extra), []string{"a-1.0.0.tgz"}, ""},
		{other, summary(other), []string{"a-1.0.0.tgz"}, ""},
	} {
		m := archive.Manifest{Archive: tc.sum, Packages: listed(tc.files...)}
		var ref *archive.Refusal
		if _, err := archive.Verify(bytes.NewReader(tc.data), m, archive.VerifyOptions{ExpectedSHA256: tc.expected, Dir: t.TempDir()}); !errors.As(err, &ref) {
			t.Fatalf("Verify = %v, want a refusal", err)
		}
		out = append(out, ref.Reason)
	}
	return out
}

func TestMarksTheArchiveFailedOnlyWhenItsCheckRefused(t *testing.T) {
	r := newReportRig(t)
	type refusal struct {
		reason, received string
		archive          CheckState
	}
	var cases []refusal
	// With no received sha256, the reason alone tells the check that refused.
	for _, reason := range archiveRefusals(t) {
		cases = append(cases, refusal{reason, "", CheckStateFailed})
	}
	cases = append(cases,
		// A name of unprintable bytes, quoted, runs past the 1,000 characters a report keeps.
		refusal{strconv.Quote("out/" + strings.Repeat("\x01", 251))[:1000], testMeasuredSHA256, CheckStateFailed},
		refusal{importer.ErrNoPipRepository.Error(), "", CheckStateNotChecked},
		refusal{nexus.ErrRepository.Error(), "", CheckStateNotChecked},
		refusal{`nexus repository "pypi-hosted" is pypi proxy, not pypi hosted`, "", CheckStateNotChecked},
		refusal{"the archive changed in MinIO; start a new import", "", CheckStateNotChecked},
		refusal{"could not check the archive: copy a-1.0.0.tgz: write /data/a-1.0.0.tgz: no space left on device", "", CheckStateNotChecked},
	)
	unchecked := false
	for i, tc := range cases {
		rep := importer.Report{
			Outcome: importer.OutcomeRefused, Reason: tc.reason, ImportVersion: "0.9.0",
			Archive:         importer.ArchiveInfo{File: "app-1.tar.gz", SHA256: testArchiveSHA256, Size: 4096},
			Packages:        []importer.Result{},
			PublicKeySHA256: testKeySHA256, ArchiveChecked: &unchecked, ReceivedSHA256: tc.received,
			Crossing: crossingWith(3, figures()),
		}
		id := idAt(i + 2)
		r.plant(t, record(id, ended(1, importer.OutcomeRefused, rep)))
		got := readReport(t, r.get("/api/reports/alice/"+id, "b"))
		shown := uncheckedRefusal
		if tc.archive == CheckStateFailed {
			shown = tc.reason
		}
		want := ReportChecks{Signature: CheckStatePassed, Archive: tc.archive, Packages: CheckStateNotChecked, PublicKeySha256: ptr(testKeySHA256), Refusal: ptr(shown)}
		if !reflect.DeepEqual(got.Checks, want) {
			t.Errorf("refused as %q: checks %s, want the archive %s", tc.reason, mustJSON(got.Checks), tc.archive)
		}
	}
}

func TestShowsAnotherUserNoInternalTextOfARefusal(t *testing.T) {
	r := newReportRig(t)
	unchecked := false
	for i, reason := range []string{
		"could not check the archive: mkdir /tmp/sealift-import-123: permission denied",
		"could not read the archive: open /tmp/sealift-import-123/x: input/output error",
		"settings: pip: read /etc/sealift/nexus.json: no such file",
	} {
		rep := importer.Report{
			Outcome: importer.OutcomeRefused, Reason: reason, ImportVersion: "0.9.0",
			Archive:         importer.ArchiveInfo{File: "app-1.tar.gz", SHA256: testArchiveSHA256, Size: 4096},
			Packages:        []importer.Result{},
			PublicKeySHA256: testKeySHA256, ArchiveChecked: &unchecked, Crossing: crossingWith(3, figures()),
		}
		id := idAt(i + 2)
		r.plant(t, record(id, ended(1, importer.OutcomeRefused, rep)))
		body := r.get("/api/reports/alice/"+id, "b").Body.String()
		if strings.Contains(body, "/tmp") || strings.Contains(body, "/etc") || strings.Contains(body, "error") || strings.Contains(body, "no such file") {
			t.Errorf("refused as %q: the report shows internal text: %s", reason, body)
		}
		got := readReport(t, r.get("/api/reports/alice/"+id, "b"))
		if got.Checks.Refusal == nil || *got.Checks.Refusal != uncheckedRefusal {
			t.Errorf("refused as %q: refusal %v, want %q", reason, got.Checks.Refusal, uncheckedRefusal)
		}
	}
}

func TestAnswersADamagedRecordAsNoImport(t *testing.T) {
	r := newReportRig(t)
	r.plant(t, record(id1, ended(1, importer.OutcomeComplete, endedReport(importer.OutcomeComplete))))
	if err := os.WriteFile(filepath.Join(r.root, "alice", id1, "import.json"), []byte("{damaged"), 0o600); err != nil {
		t.Fatal(err)
	}
	rec := r.get("/api/reports/alice/"+id1, "b")
	if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "no import has this address") {
		t.Errorf("a damaged record answers %d %s, want the not-found answer", rec.Code, rec.Body)
	}
	if !strings.Contains(r.logs.String(), "could not read an import") {
		t.Errorf("no log line for the damaged record:\n%s", r.logs.String())
	}
}

func TestAnswersAKeptReviewTheStoreCannotReadAsNotRecorded(t *testing.T) {
	r := newReportRig(t)
	for i, review := range [][]byte{nil, []byte("{damaged")} {
		rep := endedReport(importer.OutcomeComplete, pkg("a", importer.Published))
		rep.Crossing.Review = nil
		id := idAt(i + 2)
		imp := record(id, ended(1, importer.OutcomeComplete, rep))
		imp.Kept = &imports.Kept{Review: true, Carried: []imports.Carried{}}
		r.plant(t, imp)
		if review != nil {
			if err := os.WriteFile(filepath.Join(r.root, "alice", id, "review.json"), review, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		rec := r.get("/api/reports/alice/"+id, "b")
		got := readReport(t, rec)
		if got.Review.State != ReviewStateNotRecorded || got.Review.Signed != nil || got.Review.CveDatabase != nil || got.Review.Figures != nil {
			t.Errorf("review.json %q: review %s, want not recorded and nothing else", review, mustJSON(got.Review))
		}
	}
}

func TestCountsAnEarlierPublishOnlyForAPackageTheLatestListingDidNotReach(t *testing.T) {
	r := newReportRig(t)
	first := endedReport(importer.OutcomeComplete, pkg("a", importer.Published), pkg("b", importer.Published))
	// The retry reached a and failed it, and stopped before b.
	second := endedReport(importer.OutcomeIncomplete, failedPkg("a", importer.KindNexus, "Nexus answered 502"), failedPkg("b", importer.KindInterrupted, ""))
	r.plant(t, record(id1, ended(1, importer.OutcomeComplete, first), ended(2, importer.OutcomeIncomplete, second)))
	got := readReport(t, r.get("/api/reports/alice/"+id1, "b"))
	if got.Packages != (PackagesInNexus{InNexus: 1, Total: 2}) || len(got.Missing) != 1 || got.Missing[0].Name != "a" {
		t.Errorf("packages %+v, missing %s, want b alone counted from the first attempt and a missing", got.Packages, mustJSON(got.Missing))
	}
}

func TestListsTheMissingOfTheLastEndedAttemptWhileARetryRuns(t *testing.T) {
	r := newReportRig(t)
	first := endedReport(importer.OutcomeIncomplete, pkg("a", importer.Published), failedPkg("b", importer.KindNexus, "Nexus answered 502"))
	running := imports.Attempt{N: 2, Status: imports.StatusRunning, QueuedAt: at(20), StartedAt: at(21),
		Report: endedReport("", pkg("a", importer.Present), pkg("b", importer.Pending))}
	r.plant(t, record(id1, ended(1, importer.OutcomeIncomplete, first), running))
	got := readReport(t, r.get("/api/reports/alice/"+id1, "b"))
	if len(got.Missing) != 1 || got.Missing[0].Name != "b" || got.Missing[0].Kind == nil || *got.Missing[0].Kind != MissingPackageKindNexus {
		t.Errorf("missing %s, want b as the ended attempt left it, not pending in the running one", mustJSON(got.Missing))
	}
}

func TestShowsTheChecksOfAnImportCancelledWhileQueuedAsNotChecked(t *testing.T) {
	r := newReportRig(t)
	r.plant(t, record(id1, imports.Attempt{N: 1, Status: imports.StatusEnded, QueuedAt: at(0), EndedAt: at(1), Outcome: "cancelled",
		Report: importer.Report{Outcome: "cancelled", Reason: "cancelled", Packages: []importer.Result{}}}))
	got := readReport(t, r.get("/api/reports/alice/"+id1, "b"))
	want := ReportChecks{Signature: CheckStateNotChecked, Archive: CheckStateNotChecked, Packages: CheckStateNotChecked}
	if !reflect.DeepEqual(got.Checks, want) {
		t.Errorf("checks %s, want three not checked", mustJSON(got.Checks))
	}
}

func TestShowsTheReceivedSHA256OfTheDecidingAttempt(t *testing.T) {
	r := newReportRig(t)
	refusedWith := func(n int, received string) imports.Attempt {
		rep := endedReport(importer.OutcomeRefused)
		unchecked := false
		rep.Reason, rep.ArchiveChecked, rep.ReceivedSHA256 = "archive sha256 does not match", &unchecked, received
		return ended(n, importer.OutcomeRefused, rep)
	}
	r.plant(t, record(id1, refusedWith(1, testMeasuredSHA256), refusedWith(2, testArchiveSHA256)))
	got := readReport(t, r.get("/api/reports/alice/"+id1, "b"))
	if got.Archive.ReceivedSha256 == nil || *got.Archive.ReceivedSha256 != testArchiveSHA256 {
		t.Errorf("archive %s, want the second attempt's received sha256", mustJSON(got.Archive))
	}
}

func TestShowsAnotherUserTheFixedSentenceForAnArchiveReasonBeforeTheManifestParsed(t *testing.T) {
	r := newReportRig(t)
	unchecked := false
	for i, reason := range []string{
		"archive sha256 read from /tmp/sealift-import-123 failed",
		"entry /tmp/sealift-import-123/x: input/output error",
	} {
		rep := importer.Report{
			Outcome: importer.OutcomeRefused, Reason: reason, ImportVersion: "0.9.0",
			Archive:  importer.ArchiveInfo{File: "app-1.tar.gz", SHA256: testArchiveSHA256, Size: 4096},
			Packages: []importer.Result{}, ArchiveChecked: &unchecked,
		}
		id := idAt(i + 2)
		r.plant(t, record(id, ended(1, importer.OutcomeRefused, rep)))
		got := readReport(t, r.get("/api/reports/alice/"+id, "b"))
		if got.Checks.Refusal == nil || *got.Checks.Refusal != uncheckedRefusal {
			t.Errorf("refused as %q before the manifest parsed: refusal %v, want %q", reason, got.Checks.Refusal, uncheckedRefusal)
		}
	}
}

func TestGivesNexusStatusOnlyAsAnHTTPStatusCode(t *testing.T) {
	for _, tc := range []struct {
		status int
		shown  bool
	}{{0, false}, {99, false}, {100, true}, {599, true}, {600, false}, {-413, false}, {99999, false}} {
		r := newReportRig(t)
		p := failedPkg("large", importer.KindNexus, "")
		p.NexusStatus = tc.status
		r.plant(t, record(id1, ended(1, importer.OutcomeIncomplete, endedReport(importer.OutcomeIncomplete, p))))
		got := readReport(t, r.get("/api/reports/alice/"+id1, "b"))
		if len(got.Missing) != 1 || (got.Missing[0].NexusStatus != nil) != tc.shown {
			t.Errorf("status %d: missing %s, want the status shown %t", tc.status, mustJSON(got.Missing), tc.shown)
		}
	}
}

// addReview is the signed review of an add: two named packages, one
// hidden package under the first, and a peer conflict with its reason.
func addReview() *archive.Review {
	return &archive.Review{
		Project: "web-portal", CVEDatabase: "2026-11-19",
		Added: []archive.ReviewAdded{
			{Name: "react-beautiful-dnd", Version: "13.1.1"},
			{Name: "zod", Version: "3.23.8"},
			{Name: "css-box-model", Version: "1.2.1", Via: "react-beautiful-dnd"},
		},
		Peers: []archive.ReviewPeer{{
			Dependency: "react-beautiful-dnd", Version: "13.1.1", Peer: "react",
			Range: "^16.8.5 || ^17.0.0 || ^18.0.0", ProjectVersion: "19.1.0", Reason: "Runs on react 19 in our tests.",
		}},
	}
}

func TestAnswersThePackagesAnAddBroughtAndItsPeerConflicts(t *testing.T) {
	r := newReportRig(t)
	imp := record(id1, ended(1, importer.OutcomeComplete, endedReport(importer.OutcomeComplete, pkg("a", importer.Published))))
	imp.Kept = &imports.Kept{Review: true, Carried: []imports.Carried{}}
	r.plant(t, imp)
	r.plantReview(t, imp, addReview())
	got := readReport(t, r.get("/api/reports/alice/"+id1, "b"))
	signed := got.Review.Signed
	if signed == nil || signed.Added == nil || signed.Peers == nil {
		t.Fatalf("signed %s, want the added packages and the peer conflicts", mustJSON(signed))
	}
	wantAdded := []ReviewAdded{
		{Name: "react-beautiful-dnd", Version: "13.1.1"},
		{Name: "zod", Version: "3.23.8"},
		{Name: "css-box-model", Version: "1.2.1", Via: ptr("react-beautiful-dnd")},
	}
	if !reflect.DeepEqual(*signed.Added, wantAdded) {
		t.Errorf("added %s, want %s", mustJSON(*signed.Added), mustJSON(wantAdded))
	}
	wantPeers := []ReviewPeer{{
		Dependency: "react-beautiful-dnd", Version: "13.1.1", Peer: "react",
		Range: "^16.8.5 || ^17.0.0 || ^18.0.0", ProjectVersion: "19.1.0", Reason: "Runs on react 19 in our tests.",
	}}
	if !reflect.DeepEqual(*signed.Peers, wantPeers) {
		t.Errorf("peers %s, want %s", mustJSON(*signed.Peers), mustJSON(wantPeers))
	}
}

func TestAnswersAReviewWithoutTheListsWithNeitherKey(t *testing.T) {
	r := newReportRig(t)
	imp := record(id1, ended(1, importer.OutcomeComplete, endedReport(importer.OutcomeComplete, pkg("a", importer.Published))))
	imp.Kept = &imports.Kept{Review: true, Carried: []imports.Carried{}}
	r.plant(t, imp)
	r.plantReview(t, imp, &archive.Review{Project: "pdf-renderer", Updates: []archive.ReviewUpdate{{Name: "six", From: "1.0.0", To: "1.1.0"}}})
	rec := r.get("/api/reports/alice/"+id1, "b")
	got := readReport(t, rec)
	if got.Review.Signed == nil || len(got.Review.Signed.Updates) != 1 {
		t.Fatalf("signed %s, want the update's review", mustJSON(got.Review.Signed))
	}
	for _, key := range []string{`"added"`, `"peers"`} {
		if strings.Contains(rec.Body.String(), key) {
			t.Errorf("an update's report answers the key %s: %s", key, rec.Body)
		}
	}
}

func TestCarriesNothingButTheCheckedLists(t *testing.T) {
	r := newReportRig(t)
	imp := record(id1, ended(1, importer.OutcomeComplete, endedReport(importer.OutcomeComplete, pkg("a", importer.Published))))
	imp.Kept = &imports.Kept{Review: true, Carried: []imports.Carried{}}
	r.plant(t, imp)
	b, err := json.Marshal(addReview())
	if err != nil {
		t.Fatal(err)
	}
	// Fields no rule of the review keeps, as an Online side could have
	// written them: an error text beside the lists and in their entries.
	const sentinel = "SENTINEL-online-error"
	raw := strings.Replace(string(b), `"added":[{`, `"failure":"`+sentinel+`","added":[{"error":"`+sentinel+`",`, 1)
	raw = strings.Replace(raw, `"peers":[{`, `"peers":[{"detail":"`+sentinel+`",`, 1)
	if strings.Count(raw, sentinel) != 3 {
		t.Fatalf("the planted review holds the sentinel %d times, want 3: %s", strings.Count(raw, sentinel), raw)
	}
	r.write(t, imp.User, imp.ID, "review.json", []byte(raw))
	rec := r.get("/api/reports/alice/"+id1, "b")
	got := readReport(t, rec)
	if got.Review.Signed == nil || got.Review.Signed.Added == nil || len(*got.Review.Signed.Added) != 3 {
		t.Fatalf("signed %s, want the three added packages", mustJSON(got.Review.Signed))
	}
	if strings.Contains(rec.Body.String(), sentinel) || strings.Contains(rec.Body.String(), `"project":"web-portal","cveDatabase"`) {
		t.Errorf("the report answers a field the review's rules do not keep: %s", rec.Body)
	}
}

// leftOutReview is the signed review of an update sealed without two
// dependencies the registry did not hold, each with its reason.
func leftOutReview() *archive.Review {
	return &archive.Review{
		Project: "web-portal", CVEDatabase: "2026-11-19",
		Updates: []archive.ReviewUpdate{{Name: "six", From: "1.0.0", To: "1.1.0"}},
		Missing: []archive.ReviewMissing{
			{Dependency: "@acme/pdf-kit", Version: "4.2.0", Registry: "npm.acme.internal:8443", Reason: "The vendor ships it on its own key."},
			{Dependency: "xlsx", Version: "0.20.3", Registry: "registry.npmjs.org", Reason: "Published on the vendor's CDN only."},
		},
	}
}

func TestAnswersTheLeftOutDependenciesOfTheKeptReviewOnly(t *testing.T) {
	carried := []imports.Carried{{Kind: "missing", Subject: "xlsx@0.20.3", Reason: "Published on the vendor's CDN only."}}

	r := newReportRig(t)
	imp := record(id1, ended(1, importer.OutcomeComplete, endedReport(importer.OutcomeComplete, pkg("a", importer.Published))))
	imp.Kept = &imports.Kept{Review: true, Carried: carried}
	r.plant(t, imp)
	r.plantReview(t, imp, leftOutReview())
	got := readReport(t, r.get("/api/reports/alice/"+id1, "b"))
	want := []SignedMissing{
		{Dependency: "@acme/pdf-kit", Version: "4.2.0", Registry: "npm.acme.internal:8443", Reason: "The vendor ships it on its own key."},
		{Dependency: "xlsx", Version: "0.20.3", Registry: "registry.npmjs.org", Reason: "Published on the vendor's CDN only."},
	}
	if got.Review.Signed == nil || got.Review.Signed.Missing == nil || !reflect.DeepEqual(*got.Review.Signed.Missing, want) {
		t.Fatalf("signed %s, want the left-out dependencies %s", mustJSON(got.Review.Signed), mustJSON(want))
	}

	// The audit's carried record names a left-out dependency the kept
	// review does not hold: the report answers the review's lists alone.
	r = newReportRig(t)
	imp = record(id1, ended(1, importer.OutcomeComplete, endedReport(importer.OutcomeComplete, pkg("a", importer.Published))))
	imp.Kept = &imports.Kept{Review: true, Carried: carried}
	r.plant(t, imp)
	r.plantReview(t, imp, &archive.Review{Project: "web-portal", Updates: []archive.ReviewUpdate{{Name: "six", From: "1.0.0", To: "1.1.0"}}})
	got = readReport(t, r.get("/api/reports/alice/"+id1, "b"))
	if got.Review.Signed == nil || got.Review.Signed.Missing != nil {
		t.Errorf("signed %s, want no left-out list the kept review does not hold", mustJSON(got.Review.Signed))
	}

	// A review kept out leaves its file unread, whatever it holds.
	r = newReportRig(t)
	imp = record(id1, ended(1, importer.OutcomeComplete, endedReport(importer.OutcomeComplete, pkg("a", importer.Published))))
	imp.Kept = &imports.Kept{Problem: "review.missing[0].registry is not a host name", Carried: []imports.Carried{}}
	r.plant(t, imp)
	r.plantReview(t, imp, leftOutReview())
	got = readReport(t, r.get("/api/reports/alice/"+id1, "b"))
	if got.Review.State != ReviewStateKeptOut || got.Review.Signed != nil {
		t.Errorf("review %s, want kept-out with no signed list", mustJSON(got.Review))
	}
}

func TestAnswersNoLeftOutListForAReviewWithoutIt(t *testing.T) {
	r := newReportRig(t)
	imp := record(id1, ended(1, importer.OutcomeComplete, endedReport(importer.OutcomeComplete, pkg("a", importer.Published))))
	imp.Kept = &imports.Kept{Review: true, Carried: []imports.Carried{}}
	r.plant(t, imp)
	r.plantReview(t, imp, &archive.Review{Project: "web-portal", Updates: []archive.ReviewUpdate{{Name: "six", From: "1.0.0", To: "1.1.0"}}})
	rec := r.get("/api/reports/alice/"+id1, "b")
	var body struct {
		Review struct {
			Signed map[string]json.RawMessage `json:"signed"`
		} `json:"review"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Review.Signed == nil {
		t.Fatalf("no signed review in %s", rec.Body)
	}
	if _, ok := body.Review.Signed["missing"]; ok {
		t.Errorf("a review without left-out dependencies answers the key missing: %s", rec.Body)
	}
}

func TestKeepsTheContractsVersion1WithTheLeftOutListAnAddition(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "api", "import.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	spec := string(b)
	if !strings.Contains(spec, "\ninfo:\n  title: sealift import service\n  version: \"1\"\n") {
		t.Error("api/import.yaml no longer says version \"1\"")
	}
	// block is one schema's text, up to the next schema at its indent.
	block := func(name string) string {
		i := strings.Index(spec, "\n    "+name+":\n")
		if i < 0 {
			t.Fatalf("api/import.yaml has no schema %s", name)
		}
		lines := strings.Split(spec[i+1:], "\n")
		n := 1
		for n < len(lines) && (lines[n] == "" || strings.HasPrefix(lines[n], "     ")) {
			n++
		}
		return "\n" + strings.Join(lines[:n], "\n") + "\n"
	}
	signed := block("SignedReview")
	if !strings.Contains(signed, "\n        missing:\n") {
		t.Fatalf("SignedReview has no missing list:\n%s", signed)
	}
	_, required, ok := strings.Cut(signed, "\n      required:\n")
	if !ok {
		t.Fatalf("SignedReview names no required list:\n%s", signed)
	}
	if strings.Contains(required, "- missing") {
		t.Error("SignedReview requires missing, which no archive sealed before it carries")
	}
	if !strings.Contains(block("CarriedItem"), "\n            - missing\n") {
		t.Error("CarriedItem's kind does not name missing")
	}
}

// signalledReview carries the signals check, a signalled package and a pin.
func signalledReview() *archive.Review {
	return &archive.Review{
		Project:        "web-portal",
		Updates:        []archive.ReviewUpdate{{Name: "colord", From: "2.9.3", To: "2.9.4"}},
		SignalsChecked: &archive.ReviewSignalsChecked{Day: "2026-12-02", Registry: "registry.npmjs.org", OSV: "api.osv.dev", Lists: []string{"npm 2026-11-30 sha256:" + strings.Repeat("a", 64)}},
		Signals: []archive.ReviewSignalled{{Name: "colord", Version: "2.9.4", Signals: []archive.ReviewSignal{{
			Kind: "new-publisher", Seen: "2026-12-02", Source: archive.ReviewSource{Kind: "registry", Host: "registry.npmjs.org"},
			Facts: archive.ReviewFacts{Publisher: "<b>colord-release</b>", Published: "2026-11-29T09:00:00Z", EarlierCount: 1, Earlier: []archive.ReviewRun{{From: "2.0.0", To: "2.9.3", Count: 39, FirstDate: "2021-04-01", LastDate: "2025-03-14", Publisher: "omgovich"}}},
		}}, Reason: "The maintainers moved to a release account."}},
		Pins: []archive.ReviewPin{{Name: "ws", From: "8.18.3", To: "8.18.2", Path: []string{"puppeteer"}, Reason: "Held to the earlier publisher's last version."}},
	}
}

func TestAnswersTheSignedSignalsOfTheKeptReviewOnly(t *testing.T) {
	r := newReportRig(t)
	imp := record(id1, ended(1, importer.OutcomeComplete, endedReport(importer.OutcomeComplete, pkg("a", importer.Published))))
	// The record's carried items name a package the kept review does not:
	// the report answers what the review signed, and nothing else.
	imp.Kept = &imports.Kept{Review: true, SignalsChecked: true, Carried: []imports.Carried{{Kind: "signal", Subject: "evil@1.0.0", Signals: 1, Reason: "Not signed."}}}
	r.plant(t, imp)
	r.plantReview(t, imp, signalledReview())
	rec := r.get("/api/reports/alice/"+id1, "b")
	signed := readReport(t, rec).Review.Signed
	if signed == nil || signed.SignalsChecked == nil || signed.Signals == nil || signed.Pins == nil {
		t.Fatalf("signed %s, want the signals check, the signals and the pins", mustJSON(signed))
	}
	if c := signed.SignalsChecked; c.Day != "2026-12-02" || c.Registry != "registry.npmjs.org" || c.Osv != "api.osv.dev" || c.Lists == nil || len(*c.Lists) != 1 {
		t.Errorf("signals check %s, want the signed one", mustJSON(c))
	}
	want := signalledReview()
	var signedSignals []archive.ReviewSignalled
	if err := json.Unmarshal([]byte(mustJSON(*signed.Signals)), &signedSignals); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(signedSignals, want.Signals) {
		t.Errorf("signals %s, want the kept review's as signed", mustJSON(*signed.Signals))
	}
	pins := *signed.Pins
	if len(pins) != 1 || pins[0].Name != "ws" || pins[0].From != "8.18.3" || pins[0].To != "8.18.2" || pins[0].Reason != want.Pins[0].Reason {
		t.Errorf("pins %s, want the signed pin", mustJSON(pins))
	}
	if strings.Contains(rec.Body.String(), "evil") {
		t.Errorf("the report names a signal the kept review does not hold: %s", rec.Body)
	}
}

func TestAnswersAnEmptySignalsListForAPackageNotRead(t *testing.T) {
	r := newReportRig(t)
	imp := record(id1, ended(1, importer.OutcomeComplete, endedReport(importer.OutcomeComplete, pkg("a", importer.Published))))
	imp.Kept = &imports.Kept{Review: true, SignalsChecked: true, Carried: []imports.Carried{}}
	r.plant(t, imp)
	review := signalledReview()
	// A package whose facts were not read, kept with no signals key at all.
	review.Signals = append(review.Signals, archive.ReviewSignalled{Name: "left-pad", Version: "1.3.0", NotRead: []string{"attestation of 1.3.0"}})
	r.plantReview(t, imp, review)
	rec := r.get("/api/reports/alice/"+id1, "b")
	var body struct {
		Review struct {
			Signed struct {
				Signals []map[string]json.RawMessage `json:"signals"`
			} `json:"signed"`
		} `json:"review"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Review.Signed.Signals) != 2 {
		t.Fatalf("signals %s, want the signalled package and the one not read", rec.Body)
	}
	for _, s := range body.Review.Signed.Signals {
		if got := string(s["signals"]); got == "" || got == "null" {
			t.Errorf("entry %s answers signals %q, want a list", s["name"], got)
		}
	}
}

func TestSaysSignalsWereNotCheckedForAReviewWithoutTheCheck(t *testing.T) {
	r := newReportRig(t)
	imp := record(id1, ended(1, importer.OutcomeComplete, endedReport(importer.OutcomeComplete, pkg("a", importer.Published))))
	imp.Kept = &imports.Kept{Review: true, Carried: []imports.Carried{}}
	r.plant(t, imp)
	r.plantReview(t, imp, &archive.Review{Project: "web-portal", Updates: []archive.ReviewUpdate{{Name: "six", From: "1.0.0", To: "1.1.0"}}})
	rec := r.get("/api/reports/alice/"+id1, "b")
	var body struct {
		Review struct {
			Signed map[string]json.RawMessage `json:"signed"`
		} `json:"review"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Review.Signed == nil {
		t.Fatalf("no signed review in %s", rec.Body)
	}
	for _, key := range []string{"signalsChecked", "signals", "pins"} {
		if _, ok := body.Review.Signed[key]; ok {
			t.Errorf("a review sealed before signals answers the key %s: %s", key, rec.Body)
		}
	}
}

func TestKeepsTheContractsVersion1WithTheSignalListsAnAddition(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "api", "import.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	spec := string(b)
	if !strings.Contains(spec, "\ninfo:\n  title: sealift import service\n  version: \"1\"\n") {
		t.Error("api/import.yaml no longer says version \"1\"")
	}
	i := strings.Index(spec, "\n    SignedReview:\n")
	if i < 0 {
		t.Fatal("api/import.yaml has no schema SignedReview")
	}
	lines := strings.Split(spec[i+1:], "\n")
	n := 1
	for n < len(lines) && (lines[n] == "" || strings.HasPrefix(lines[n], "     ")) {
		n++
	}
	signed := strings.Join(lines[:n], "\n") + "\n"
	_, required, ok := strings.Cut(signed, "\n      required:\n")
	if !ok {
		t.Fatalf("SignedReview names no required list:\n%s", signed)
	}
	for _, key := range []string{"signalsChecked", "signals", "pins"} {
		if !strings.Contains(signed, "\n        "+key+":\n") {
			t.Errorf("SignedReview has no %s", key)
		}
		if strings.Contains(required, "- "+key+"\n") {
			t.Errorf("SignedReview requires %s, which no archive sealed before signals carries", key)
		}
	}
	for _, kind := range []string{"signal", "pin"} {
		if !strings.Contains(spec, "\n            - "+kind+"\n") {
			t.Errorf("CarriedItem's kind does not name %s", kind)
		}
	}
}
