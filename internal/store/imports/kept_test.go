package imports

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/MorganKryze/sealift/archive"
	"github.com/MorganKryze/sealift/internal/importer"
)

// signedReview is a review that carries two CVEs of one dependency and
// version under one reason, one of another dependency, one without a
// reason, a family jump, a lone jump and a yanked release.
func signedReview() *archive.Review {
	after := [5]int{0, 1, 3, 1, 0}
	left := func(dep, version, id, reason string) archive.ReviewCVE {
		return archive.ReviewCVE{Dependency: dep, Version: version, ID: id, Severity: "HIGH", Package: dep, Reason: reason}
	}
	move := func(name string) archive.ReviewMove {
		return archive.ReviewMove{Name: name, From: "1.0.0", To: "2.0.0"}
	}
	return &archive.Review{
		Project:     "pdf-renderer",
		CVEDatabase: "2026-11-29",
		CVEs:        archive.ReviewCVEs{Before: [5]int{1, 4, 6, 2, 0}, After: &after},
		Updates:     []archive.ReviewUpdate{{Name: "six", From: "1.0.0", To: "1.1.0", Fixed: [5]int{0, 1, 0, 0, 0}}},
		Kept:        []archive.ReviewKept{},
		Jumps: []archive.ReviewJump{
			{Family: "jinja 3", Packages: []archive.ReviewMove{move("jinja2"), move("markupsafe")}, Reason: "The templates moved to the next line."},
			{Packages: []archive.ReviewMove{move("certifi")}, Reason: "The new line drops an old root."},
		},
		Left: []archive.ReviewCVE{
			left("html5lib", "1.0.0", "CVE-2024-0001", "No release fixes it; the parser reads our own pages only."),
			left("lxml", "4.9.0", "CVE-2024-0003", "No release fixes it; the feature is off."),
			left("html5lib", "1.0.0", "CVE-2024-0002", "No release fixes it; the parser reads our own pages only."),
			left("chardet", "5.0.0", "CVE-2024-0004", ""),
		},
		Unchanged: 7,
		Yanked:    []archive.ReviewYanked{{Dependency: "urllib3", Version: "2.0.0", IndexReason: "broken wheel", Reason: "Pinned by the vendor's client."}},
	}
}

// runningImport creates an import for alice and starts its first attempt.
func runningImport(t *testing.T, s *Store) Import {
	t.Helper()
	imp := newImport(t, s, "alice")
	if _, _, err := s.Begin("alice", imp.ID); err != nil {
		t.Fatal(err)
	}
	return imp
}

// nextAttempt ends the running attempt of imp incomplete, retries it and
// starts the retry, and returns its number.
func nextAttempt(t *testing.T, s *Store, imp Import) int {
	t.Helper()
	got, err := s.Get(imp.User, imp.ID)
	if err != nil {
		t.Fatal(err)
	}
	n := got.Attempts[len(got.Attempts)-1].N
	if err := s.Finish(imp.User, imp.ID, n, importer.Report{Outcome: importer.OutcomeIncomplete}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Retry(imp.User, imp.ID); err != nil {
		t.Fatal(err)
	}
	_, next, err := s.Begin(imp.User, imp.ID)
	if err != nil {
		t.Fatal(err)
	}
	return next
}

func readKept(t *testing.T, s *Store, imp Import) *Kept {
	t.Helper()
	got, err := s.Get(imp.User, imp.ID)
	if err != nil {
		t.Fatal(err)
	}
	return got.Kept
}

func TestKeepsTheReviewOncePerImportAndNeverChangesItOnALaterAttempt(t *testing.T) {
	root := testRoot(t)
	s, _ := openStore(t, root)
	imp := runningImport(t, s)
	if err := s.Keep("alice", imp.ID, 2, signedReview(), ""); err == nil {
		t.Error("Keep took a review for an attempt that is not the latest")
	}
	if err := s.Keep("alice", imp.ID, 1, signedReview(), ""); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "alice", imp.ID, "review.json")
	first, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	assertMode(t, path, 0o600)
	kept := readKept(t, s, imp)
	if kept == nil || !kept.Review || kept.Problem != "" || len(kept.Carried) != 5 {
		t.Fatalf("kept %+v, want the review and its five carried items", kept)
	}

	n := nextAttempt(t, s, imp)
	other := signedReview()
	other.Project, other.Unchanged = "another-project", 99
	other.Dropped = []string{"review.cveDatabase"}
	if err := s.Keep("alice", imp.ID, n, other, ""); err != nil {
		t.Fatal(err)
	}
	if err := s.Keep("alice", imp.ID, n, nil, "review.unchanged is negative"); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, after) {
		t.Errorf("a later attempt changed review.json:\n%s\nwant\n%s", after, first)
	}
	if got := readKept(t, s, imp); !reflect.DeepEqual(got, kept) {
		t.Errorf("a later attempt changed the record's kept %+v, want %+v", got, kept)
	}
	review, err := s.KeptReview("alice", imp.ID)
	if err != nil {
		t.Fatal(err)
	}
	if want := signedReview(); !reflect.DeepEqual(review, want) {
		t.Errorf("kept review %+v, want the first attempt's %+v", review, want)
	}
}

func TestKeepsTheProblemAndLogsItOnce(t *testing.T) {
	root := testRoot(t)
	s, logs := openStore(t, root)
	imp := runningImport(t, s)
	const problem = "review.left[1].severity is not one of CRITICAL, HIGH, MEDIUM, LOW, UNKNOWN"
	if err := s.Keep("alice", imp.ID, 1, nil, problem); err != nil {
		t.Fatal(err)
	}
	want := &Kept{Problem: problem, Carried: []Carried{}}
	if got := readKept(t, s, imp); !reflect.DeepEqual(got, want) {
		t.Errorf("kept %+v, want %+v", got, want)
	}
	if _, err := os.Stat(filepath.Join(root, "alice", imp.ID, "review.json")); !os.IsNotExist(err) {
		t.Errorf("a review kept out left review.json: %v", err)
	}
	n := nextAttempt(t, s, imp)
	if err := s.Keep("alice", imp.ID, n, nil, problem); err != nil {
		t.Fatal(err)
	}
	out := logs.String()
	if c := strings.Count(out, "kept a signed review out"); c != 1 {
		t.Errorf("the problem was logged %d times, want once:\n%s", c, out)
	}
	if !strings.Contains(out, "review.left[1].severity") || !strings.Contains(out, imp.ID) {
		t.Errorf("the log line names neither the problem nor the import:\n%s", out)
	}
	if review, err := s.KeptReview("alice", imp.ID); err != nil || review != nil {
		t.Errorf("KeptReview = %+v, %v, want no review", review, err)
	}
}

func TestLogsADroppedProjectOnce(t *testing.T) {
	s, logs := openStore(t, testRoot(t))
	imp := runningImport(t, s)
	review := signedReview()
	review.Project, review.Dropped = "", []string{"review.project"}
	if err := s.Keep("alice", imp.ID, 1, review, ""); err != nil {
		t.Fatal(err)
	}
	n := nextAttempt(t, s, imp)
	if err := s.Keep("alice", imp.ID, n, review, ""); err != nil {
		t.Fatal(err)
	}
	out := logs.String()
	if c := strings.Count(out, "dropped a signed field"); c != 1 || !strings.Contains(out, "review.project") {
		t.Errorf("the drop was logged %d times, want once naming review.project:\n%s", c, out)
	}
	if kept := readKept(t, s, imp); kept == nil || !reflect.DeepEqual(kept.Dropped, []string{"review.project"}) {
		t.Errorf("kept %+v, want review.project dropped", kept)
	}
}

func TestListsEachCarriedItemWithItsReason(t *testing.T) {
	want := []Carried{
		{Kind: "cve", Subject: "html5lib@1.0.0", IDs: []string{"CVE-2024-0001", "CVE-2024-0002"}, Reason: "No release fixes it; the parser reads our own pages only."},
		{Kind: "cve", Subject: "lxml@4.9.0", IDs: []string{"CVE-2024-0003"}, Reason: "No release fixes it; the feature is off."},
		{Kind: "jump", Subject: "jinja 3", Moves: 2, Reason: "The templates moved to the next line."},
		{Kind: "jump", Subject: "certifi", Moves: 1, Reason: "The new line drops an old root."},
		{Kind: "yanked", Subject: "urllib3@2.0.0", Reason: "Pinned by the vendor's client."},
	}
	if got := carriedOf(signedReview()); !reflect.DeepEqual(got, want) {
		t.Errorf("carried\n%+v\nwant\n%+v", got, want)
	}
	if got := carriedOf(&archive.Review{}); got == nil || len(got) != 0 {
		t.Errorf("a review that carries nothing lists %#v, want an empty list", got)
	}
}

func TestWritesTheReviewWholeThroughATemporaryFile(t *testing.T) {
	root := testRoot(t)
	s, _ := openStore(t, root)
	imp := runningImport(t, s)
	dir := filepath.Join(root, "alice", imp.ID)
	// A directory in review.json's place makes the rename fail.
	if err := os.MkdirAll(filepath.Join(dir, "review.json", "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := s.Keep("alice", imp.ID, 1, signedReview(), ""); err == nil {
		t.Error("Keep reported a review it could not write")
	}
	if kept := readKept(t, s, imp); kept != nil {
		t.Errorf("the record names a review that was never written: %+v", kept)
	}
	if _, err := os.Stat(filepath.Join(dir, "review.json.tmp")); !os.IsNotExist(err) {
		t.Errorf("a failed keep left review.json.tmp: %v", err)
	}

	if err := os.RemoveAll(filepath.Join(dir, "review.json")); err != nil {
		t.Fatal(err)
	}
	if err := s.Keep("alice", imp.ID, 1, signedReview(), ""); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "review.json"))
	if err != nil {
		t.Fatal(err)
	}
	var got archive.Review
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("review.json does not read whole: %v", err)
	}
	if want := signedReview(); !reflect.DeepEqual(&got, want) {
		t.Errorf("review.json holds %+v, want %+v", got, want)
	}
	if _, err := os.Stat(filepath.Join(dir, "review.json.tmp")); !os.IsNotExist(err) {
		t.Errorf("review.json.tmp stays after the keep: %v", err)
	}
}

func TestReadsAKeptReviewWithinItsBound(t *testing.T) {
	root := testRoot(t)
	s, _ := openStore(t, root)
	imp := runningImport(t, s)
	if err := s.Keep("alice", imp.ID, 1, signedReview(), ""); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "alice", imp.ID, "review.json")
	b, err := json.Marshal(signedReview())
	if err != nil {
		t.Fatal(err)
	}
	bound := 2 * archive.MaxManifestSize
	// Trailing spaces keep the JSON valid at any length.
	if err := os.WriteFile(path, append(b, bytes.Repeat([]byte(" "), bound-len(b))...), 0o600); err != nil {
		t.Fatal(err)
	}
	if review, err := s.KeptReview("alice", imp.ID); err != nil || review == nil || review.Project != "pdf-renderer" {
		t.Errorf("a review of %d bytes read %+v, %v, want it read", bound, review, err)
	}
	if err := os.WriteFile(path, append(b, bytes.Repeat([]byte(" "), bound+1-len(b))...), 0o600); err != nil {
		t.Fatal(err)
	}
	if review, err := s.KeptReview("alice", imp.ID); err == nil {
		t.Errorf("a review of %d bytes read %+v, want an error", bound+1, review)
	}
	if err := os.WriteFile(path, b[:len(b)/2], 0o600); err != nil {
		t.Fatal(err)
	}
	if review, err := s.KeptReview("alice", imp.ID); err == nil {
		t.Errorf("half a review read %+v, want an error", review)
	}
}

func TestKeepsAReviewsChosenSetReadAndReadsItBack(t *testing.T) {
	root := testRoot(t)
	s, _ := openStore(t, root)
	imp := runningImport(t, s)
	review := signedReview()
	review.SignalsChecked = &archive.ReviewSignalsChecked{Day: "2026-12-01", Registry: "pypi.org", OSV: "api.osv.dev"}
	review.ChosenChecked = &archive.ReviewSignalsChecked{
		Day: "2026-12-02", Registry: "pypi.org", OSV: "api.osv.dev",
		Lists: []string{"2026-12-01 sha256:aa", "2026-12-01 sha256:bb"},
	}
	if err := s.Keep("alice", imp.ID, 1, review, ""); err != nil {
		t.Fatal(err)
	}
	got, err := s.KeptReview("alice", imp.ID)
	if err != nil || got == nil {
		t.Fatalf("KeptReview = %+v, %v", got, err)
	}
	if !reflect.DeepEqual(got.ChosenChecked, review.ChosenChecked) || !reflect.DeepEqual(got.SignalsChecked, review.SignalsChecked) {
		t.Errorf("kept reads = %+v and %+v, want %+v and %+v", got.SignalsChecked, got.ChosenChecked, review.SignalsChecked, review.ChosenChecked)
	}
}

func TestAnswersNoReviewForARecordThatKeepsNone(t *testing.T) {
	root := testRoot(t)
	s, _ := openStore(t, root)
	imp := runningImport(t, s)
	// A review.json the record does not name, as a crash before the
	// record's write leaves, is never read.
	b, err := json.Marshal(signedReview())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "alice", imp.ID, "review.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	if review, err := s.KeptReview("alice", imp.ID); err != nil || review != nil {
		t.Errorf("KeptReview = %+v, %v, want no review", review, err)
	}
	if err := s.Keep("alice", imp.ID, 1, nil, ""); err != nil {
		t.Fatal(err)
	}
	if kept := readKept(t, s, imp); kept == nil || kept.Review || kept.Problem != "" {
		t.Errorf("a manifest with no review kept %+v, want neither a review nor a problem", kept)
	}
	if review, err := s.KeptReview("alice", imp.ID); err != nil || review != nil {
		t.Errorf("KeptReview = %+v, %v, want no review", review, err)
	}
	for _, tc := range []struct{ user, id string }{{"bob", imp.ID}, {"alice", "20261106T101500Z-00000099"}, {"../alice", imp.ID}} {
		if review, err := s.KeptReview(tc.user, tc.id); review != nil || err == nil {
			t.Errorf("KeptReview(%q, %q) = %+v, %v, want not found", tc.user, tc.id, review, err)
		}
	}
}

func TestCountsAnAdvisoryOnTwoPackagesOfOneDependencyOnce(t *testing.T) {
	const reason = "No release fixes it; the parser reads our own files only."
	review := &archive.Review{Left: []archive.ReviewCVE{
		{Dependency: "xmldom", Version: "0.6.0", ID: "CVE-2022-39353", Severity: "CRITICAL", Package: "xmldom", Reason: reason},
		{Dependency: "xmldom", Version: "0.6.0", ID: "CVE-2022-39353", Severity: "CRITICAL", Package: "@xmldom/xmldom", Reason: reason},
		{Dependency: "xmldom", Version: "0.6.0", ID: "CVE-2021-21366", Severity: "MEDIUM", Package: "xmldom", Reason: reason},
	}}
	want := []Carried{{Kind: "cve", Subject: "xmldom@0.6.0", IDs: []string{"CVE-2022-39353", "CVE-2021-21366"}, Reason: reason}}
	if got := carriedOf(review); !reflect.DeepEqual(got, want) {
		t.Errorf("carried\n%+v\nwant\n%+v", got, want)
	}
}

func TestKeepsTwoReasonsOnOneDependencyAndVersionApart(t *testing.T) {
	review := &archive.Review{Left: []archive.ReviewCVE{
		{Dependency: "lxml", Version: "4.9.0", ID: "CVE-2024-0003", Severity: "HIGH", Package: "lxml", Reason: "The feature is off."},
		{Dependency: "lxml", Version: "4.9.0", ID: "CVE-2024-0005", Severity: "LOW", Package: "lxml", Reason: "Only our own files reach the parser."},
		{Dependency: "lxml", Version: "4.9.0", ID: "CVE-2024-0006", Severity: "LOW", Package: "lxml", Reason: "The feature is off."},
	}}
	want := []Carried{
		{Kind: "cve", Subject: "lxml@4.9.0", IDs: []string{"CVE-2024-0003", "CVE-2024-0006"}, Reason: "The feature is off."},
		{Kind: "cve", Subject: "lxml@4.9.0", IDs: []string{"CVE-2024-0005"}, Reason: "Only our own files reach the parser."},
	}
	if got := carriedOf(review); !reflect.DeepEqual(got, want) {
		t.Errorf("carried\n%+v\nwant\n%+v", got, want)
	}
}

func TestKeepsOutAReviewLargerThanItsBound(t *testing.T) {
	root := testRoot(t)
	s, logs := openStore(t, root)
	imp := runningImport(t, s)
	review := signedReview()
	review.Project = strings.Repeat("a", maxKeptReview)
	if err := s.Keep("alice", imp.ID, 1, review, ""); err != nil {
		t.Fatal(err)
	}
	kept := readKept(t, s, imp)
	if kept == nil || kept.Review || !strings.HasPrefix(kept.Problem, "review is larger than") || len(kept.Carried) != 0 {
		t.Errorf("kept %+v, want the review kept out as larger than the bound and nothing carried", kept)
	}
	if _, err := os.Stat(filepath.Join(root, "alice", imp.ID, "review.json")); !os.IsNotExist(err) {
		t.Errorf("a review over the bound left review.json: %v", err)
	}
	out := logs.String()
	if c := strings.Count(out, "kept a signed review out"); c != 1 || !strings.Contains(out, "review is larger than") {
		t.Errorf("the problem was logged %d times, want once naming the bound:\n%s", c, out)
	}
	if strings.Contains(out, "aaaa") {
		t.Error("the log repeats the review's value")
	}
}

// addReview is signedReview with an add's lists.
func addReview() *archive.Review {
	r := signedReview()
	r.Added = []archive.ReviewAdded{
		{Name: "httpx", Version: "0.28.1"},
		{Name: "anyio", Version: "4.7.0", Via: "httpx"},
	}
	r.Peers = []archive.ReviewPeer{{Dependency: "react-beautiful-dnd", Version: "13.1.1", Peer: "react", Range: "^16.8.5 || ^17.0.0 || ^18.0.0", ProjectVersion: "19.1.0", Reason: "Runs on react 19 in our tests."}}
	return r
}

func TestKeepsACarriedPeerConflictWithItsReason(t *testing.T) {
	got := carriedOf(addReview())
	want := Carried{
		Kind: "peer", Subject: "react-beautiful-dnd@13.1.1",
		Peer:   &CarriedPeer{Name: "react", Range: "^16.8.5 || ^17.0.0 || ^18.0.0", ProjectVersion: "19.1.0"},
		Reason: "Runs on react 19 in our tests.",
	}
	if len(got) != 6 || !reflect.DeepEqual(got[5], want) {
		t.Errorf("carried\n%+v\nwant the five items, then %+v", got, want)
	}
	data, err := json.Marshal(got[0])
	if err != nil || strings.Contains(string(data), `"peer"`) {
		t.Errorf("a carried CVE = %s (%v), want no peer key", data, err)
	}
}

func TestKeepsAnAddsListsWithTheReviewOnce(t *testing.T) {
	s, _ := openStore(t, testRoot(t))
	imp := runningImport(t, s)
	if err := s.Keep("alice", imp.ID, 1, addReview(), ""); err != nil {
		t.Fatal(err)
	}
	n := nextAttempt(t, s, imp)
	other := addReview()
	other.Added = other.Added[:1]
	if err := s.Keep("alice", imp.ID, n, other, ""); err != nil {
		t.Fatal(err)
	}
	review, err := s.KeptReview("alice", imp.ID)
	if err != nil {
		t.Fatal(err)
	}
	if want := addReview(); review == nil || !reflect.DeepEqual(review.Added, want.Added) || !reflect.DeepEqual(review.Peers, want.Peers) {
		t.Errorf("kept review %+v, want the first attempt's lists", review)
	}
	if kept := readKept(t, s, imp); len(kept.Carried) != 6 || kept.Carried[5].Kind != "peer" {
		t.Errorf("kept %+v, want the peer conflict among six carried items", kept)
	}
}

// missingReview is signedReview with a dependency the archive does not
// carry.
func missingReview() *archive.Review {
	r := signedReview()
	r.Missing = []archive.ReviewMissing{{Dependency: "xlsx", Version: "0.20.3", Registry: "registry.npmjs.org", Reason: "The vendor ships it as a tarball we carry apart."}}
	return r
}

func TestKeepsAReviewsLeftOutDependenciesOncePerImport(t *testing.T) {
	s, _ := openStore(t, testRoot(t))
	imp := runningImport(t, s)
	if err := s.Keep("alice", imp.ID, 1, missingReview(), ""); err != nil {
		t.Fatal(err)
	}
	n := nextAttempt(t, s, imp)
	other := missingReview()
	other.Missing[0].Reason = "Another reason."
	if err := s.Keep("alice", imp.ID, n, other, ""); err != nil {
		t.Fatal(err)
	}
	review, err := s.KeptReview("alice", imp.ID)
	if err != nil {
		t.Fatal(err)
	}
	if want := missingReview(); review == nil || !reflect.DeepEqual(review.Missing, want.Missing) {
		t.Errorf("kept review %+v, want the first attempt's left-out list", review)
	}
	want := Carried{Kind: "missing", Subject: "xlsx@0.20.3", Reason: "The vendor ships it as a tarball we carry apart."}
	kept := readKept(t, s, imp)
	var found []Carried
	for _, c := range kept.Carried {
		if c.Kind == "missing" {
			found = append(found, c)
		}
	}
	if len(kept.Carried) != 6 || len(found) != 1 || !reflect.DeepEqual(found[0], want) || !reflect.DeepEqual(kept.Carried[0], want) {
		t.Errorf("carried %+v, want %+v first among six items", kept.Carried, want)
	}
}

func TestCountsALeftOutDependencyAmongTheCarriedItemsInsideTheRowsBound(t *testing.T) {
	r := missingReview()
	r.Left = nil
	for i := range 60 {
		r.Left = append(r.Left, archive.ReviewCVE{Dependency: fmt.Sprintf("dep-%02d", i), Version: "1.0.0", ID: "CVE-2026-0001", Severity: "HIGH", Reason: strings.Repeat("r", 300)})
	}
	carried := carriedOf(r)
	root := testRoot(t)
	s, _ := openStore(t, root)
	noon := time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)
	plantCarrying(t, root, "alice", idAt(noon, 0), carried)

	imps, _, _, err := s.Range(november, december, MaxAuditImports)
	if err != nil || len(imps) != 1 {
		t.Fatalf("Range = %d rows, %v", len(imps), err)
	}
	row := imps[0]
	got := row.Kept.Carried
	if len(got) == 0 || len(got) > maxAuditCarried || carriedBytes(got) > maxAuditRowBytes {
		t.Fatalf("row carries %d items of %d bytes, past its bound", len(got), carriedBytes(got))
	}
	if len(got)+row.CarriedMore != len(carried) || len(carried) != 60+1+3 {
		t.Errorf("row carries %d and %d more, want the %d items in all", len(got), row.CarriedMore, len(carried))
	}
	if got[0].Kind != "missing" || got[0].Subject != "xlsx@0.20.3" {
		t.Errorf("row's first item %+v, want the left-out dependency", got[0])
	}
}

// signalsReview is signedReview with the signals check, two signalled
// packages, one package whose attestation was not read and a pin.
func signalsReview() *archive.Review {
	r := signedReview()
	attested := false
	registry := archive.ReviewSource{Kind: "registry", Host: "registry.npmjs.org"}
	publisher := func(account string) archive.ReviewSignal {
		return archive.ReviewSignal{Kind: "new-publisher", Seen: "2026-12-02", Source: registry, Facts: archive.ReviewFacts{
			Publisher: account, Published: "2026-11-29T09:00:00Z", EarlierCount: 1,
			Earlier: []archive.ReviewRun{{From: "2.0.0", To: "2.9.3", Count: 39, FirstDate: "2021-04-01", LastDate: "2025-03-14", Publisher: "omgovich"}},
		}}
	}
	r.SignalsChecked = &archive.ReviewSignalsChecked{Day: "2026-12-02", Registry: "registry.npmjs.org", OSV: "api.osv.dev", Lists: []string{"npm 2026-11-30 sha256:" + strings.Repeat("a", 64)}}
	r.Signals = []archive.ReviewSignalled{
		{Name: "colord", Version: "2.9.4", Signals: []archive.ReviewSignal{
			publisher("colord-release"),
			{Kind: "provenance-gone", Seen: "2026-12-02", Source: registry, Facts: archive.ReviewFacts{Attested: &attested, Before: &archive.ReviewAttested{Version: "2.9.3", Repository: "github.com/omgovich/colord"}}},
		}, Reason: "The maintainers moved to a release account."},
		{Name: "tar-fs", Version: "2.1.4", Path: []string{"puppeteer", "@puppeteer/browsers"}, Signals: []archive.ReviewSignal{publisher("tarfs-maint")}, Reason: "The new account signs the same tag."},
		{Name: "left-pad", Version: "1.3.0", Signals: []archive.ReviewSignal{}, NotRead: []string{"attestation of 1.3.0"}},
	}
	r.Pins = []archive.ReviewPin{{Name: "ws", From: "8.18.3", To: "8.18.2", Path: []string{"puppeteer"}, Reason: "Held to the earlier publisher's last version."}}
	return r
}

func TestKeepsAReviewsSignalsAndPinsOncePerImport(t *testing.T) {
	s, _ := openStore(t, testRoot(t))
	imp := runningImport(t, s)
	if err := s.Keep("alice", imp.ID, 1, signalsReview(), ""); err != nil {
		t.Fatal(err)
	}
	n := nextAttempt(t, s, imp)
	other := signalsReview()
	other.Signals[0].Reason = "Another reason."
	other.Pins = nil
	if err := s.Keep("alice", imp.ID, n, other, ""); err != nil {
		t.Fatal(err)
	}
	review, err := s.KeptReview("alice", imp.ID)
	if err != nil {
		t.Fatal(err)
	}
	want := signalsReview()
	if review == nil || !reflect.DeepEqual(review.Signals, want.Signals) || !reflect.DeepEqual(review.Pins, want.Pins) || !reflect.DeepEqual(review.SignalsChecked, want.SignalsChecked) {
		t.Errorf("kept review %+v, want the first attempt's signals, pins and check", review)
	}
	kept := readKept(t, s, imp)
	if !kept.SignalsChecked {
		t.Error("a review that carries the signals check is kept as sealed before signals")
	}
	var signals, pins []Carried
	for _, c := range kept.Carried {
		switch c.Kind {
		case "signal":
			signals = append(signals, c)
		case "pin":
			pins = append(pins, c)
		}
	}
	registry := archive.ReviewSource{Kind: "registry", Host: "registry.npmjs.org"}
	no := false
	wantSignals := []Carried{
		{Kind: "signal", Subject: "colord@2.9.4", Signals: 2, Facts: []CarriedSignal{
			{Kind: "new-publisher", Seen: "2026-12-02", Source: registry, Fact: CarriedFact{Account: "colord-release"}},
			{Kind: "provenance-gone", Seen: "2026-12-02", Source: registry, Fact: CarriedFact{Attested: &no}},
		}, Reason: "The maintainers moved to a release account."},
		{Kind: "signal", Subject: "tar-fs@2.1.4", Signals: 1, Facts: []CarriedSignal{
			{Kind: "new-publisher", Seen: "2026-12-02", Source: registry, Fact: CarriedFact{Account: "tarfs-maint"}},
		}, Reason: "The new account signs the same tag."},
	}
	wantPins := []Carried{{Kind: "pin", Subject: "ws@8.18.2", From: "8.18.3", Reason: "Held to the earlier publisher's last version."}}
	if !reflect.DeepEqual(signals, wantSignals) || !reflect.DeepEqual(pins, wantPins) {
		t.Errorf("carried signals %+v and pins %+v, want %+v and %+v", signals, pins, wantSignals, wantPins)
	}
}

func TestKeepsAReviewCheckedWithNoSignalAndNoPinAsChecked(t *testing.T) {
	s, _ := openStore(t, testRoot(t))
	imp := runningImport(t, s)
	r := signalsReview()
	r.Signals, r.Pins = nil, nil
	if err := s.Keep("alice", imp.ID, 1, r, ""); err != nil {
		t.Fatal(err)
	}
	kept := readKept(t, s, imp)
	if !kept.SignalsChecked {
		t.Error("a review checked with nothing found is kept as sealed before signals")
	}
	for _, c := range kept.Carried {
		if c.Kind == "signal" || c.Kind == "pin" {
			t.Errorf("carried %+v from a review with no signal and no pin", c)
		}
	}
}

func TestCountsEachSignalledPackageAmongTheCarriedItemsInsideTheRowsBound(t *testing.T) {
	r := signalsReview()
	r.Left = nil
	for i := range 60 {
		r.Left = append(r.Left, archive.ReviewCVE{Dependency: fmt.Sprintf("dep-%02d", i), Version: "1.0.0", ID: "CVE-2026-0001", Severity: "HIGH", Reason: strings.Repeat("r", 300)})
	}
	carried := carriedOf(r)
	root := testRoot(t)
	s, _ := openStore(t, root)
	noon := time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)
	plantCarrying(t, root, "alice", idAt(noon, 0), carried)

	imps, _, _, err := s.Range(november, december, MaxAuditImports)
	if err != nil || len(imps) != 1 {
		t.Fatalf("Range = %d rows, %v", len(imps), err)
	}
	row := imps[0]
	got := row.Kept.Carried
	if len(got) == 0 || len(got) > maxAuditCarried || carriedBytes(got) > maxAuditRowBytes {
		t.Fatalf("row carries %d items of %d bytes, past its bound", len(got), carriedBytes(got))
	}
	// 60 CVEs, two jumps, a yanked release, two signalled packages and a pin.
	if len(got)+row.CarriedMore != len(carried) || len(carried) != 60+3+2+1 {
		t.Errorf("row carries %d and %d more, want the %d items in all", len(got), row.CarriedMore, len(carried))
	}
	var signals, pins int
	for _, c := range got {
		switch c.Kind {
		case "signal":
			signals++
		case "pin":
			pins++
		}
	}
	if signals != 2 || pins != 1 {
		t.Errorf("row keeps %d signals and %d pins, want both signalled packages and the pin inside its bound", signals, pins)
	}
	if size := carriedBytes([]Carried{{Kind: "pin", Subject: "ws@8.18.2", From: strings.Repeat("9", 64)}}); size < 64+len("pin")+len("ws@8.18.2")+64 {
		t.Errorf("a pin's size %d leaves out the version it replaced", size)
	}
}

func TestReadsAKeptReviewWrittenBy0110AsSealedBeforeSignals(t *testing.T) {
	root := testRoot(t)
	s, _ := openStore(t, root)
	id := idAt(time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC), 0)
	// 0.11.0 wrote no signalsChecked in the record and no lists in the review.
	plantCarrying(t, root, "alice", id, carriedOf(signedReview()))
	review, err := json.Marshal(signedReview())
	if err != nil {
		t.Fatal(err)
	}
	plantBytes(t, root, "alice", id, reviewFile, review)
	dir := filepath.Join(root, "alice", id)
	before := readTree(t, dir)

	got, err := s.Get("alice", id)
	if err != nil {
		t.Fatal(err)
	}
	if got.Kept == nil || !got.Kept.Review || got.Kept.SignalsChecked {
		t.Errorf("kept %+v, want a kept review sealed before signals", got.Kept)
	}
	kept, err := s.KeptReview("alice", id)
	if err != nil {
		t.Fatal(err)
	}
	if kept == nil || kept.SignalsChecked != nil || kept.Signals != nil || kept.Pins != nil {
		t.Errorf("kept review %+v, want no signals check and no lists", kept)
	}
	if after := readTree(t, dir); !reflect.DeepEqual(before, after) {
		t.Error("reading a 0.11.0 import changed its stored files")
	}
	// An archive sealed by 0.11.0 and imported now keeps no check either.
	imp := runningImport(t, s)
	if err := s.Keep("alice", imp.ID, 1, signedReview(), ""); err != nil {
		t.Fatal(err)
	}
	if k := readKept(t, s, imp); k == nil || !k.Review || k.SignalsChecked {
		t.Errorf("kept %+v, want a review sealed before signals", k)
	}
}

// readTree is each file under dir with its bytes.
func readTree(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(path)
		out[path] = string(b)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestKeepsEachSignalsKindSeenDaySourceAndShortFact(t *testing.T) {
	yes := true
	project := archive.ReviewSource{Kind: "project", Project: "data-pipeline", Crossing: "2026-11-24"}
	list := archive.ReviewSource{Kind: "popular", List: "npm 2026-11-30 sha256:" + strings.Repeat("a", 64)}
	registry := archive.ReviewSource{Kind: "registry", Host: "registry.npmjs.org"}
	r := signedReview()
	r.Signals = []archive.ReviewSignalled{
		{Name: "zope.interface", Version: "7.2", Signals: []archive.ReviewSignal{
			{Kind: "new-publisher", Seen: "2026-12-01", Source: project, Facts: archive.ReviewFacts{
				Roles:    []archive.ReviewRole{{Role: "Owner", User: "zi-release"}, {Role: "Maintainer", User: "zi-bot"}, {Role: "Maintainer", User: "zi-ci"}},
				Recorded: []archive.ReviewRole{{Role: "Owner", User: "zope-foundation"}},
			}},
		}, Reason: "Zope Foundation release manager."},
		{Name: "chokidar", Version: "4.0.4", Signals: []archive.ReviewSignal{
			{Kind: "provenance-gone", Seen: "2026-12-01", Source: registry, Facts: archive.ReviewFacts{Attested: &yes, Repository: "github.com/fork/chokidar", Before: &archive.ReviewAttested{Version: "4.0.3"}}},
			{Kind: "look-alike", Seen: "2026-12-01", Source: list, Facts: archive.ReviewFacts{Like: "chokidar-cli", Edits: 2, Rank: 900}},
			{Kind: "new-package", Seen: "2026-12-01", Source: registry, Facts: archive.ReviewFacts{Created: "2026-11-25T08:00:00Z", Versions: 2}},
			{Kind: "install-script", Seen: "2026-12-01", Source: registry, Facts: archive.ReviewFacts{Script: "postinstall", Command: "node setup.js", Previous: "4.0.3"}},
		}, Reason: "Pulled in by the dev server only."},
	}
	var got [][]CarriedSignal
	for _, c := range carriedOf(r) {
		if c.Kind == carriedSignal {
			if c.Signals != len(c.Facts) {
				t.Errorf("%s counts %d signals and keeps %d", c.Subject, c.Signals, len(c.Facts))
			}
			got = append(got, c.Facts)
		}
	}
	want := [][]CarriedSignal{
		{{Kind: "new-publisher", Seen: "2026-12-01", Source: project, Fact: CarriedFact{Account: "zi-release", Role: "Owner", Others: 2}}},
		{
			{Kind: "provenance-gone", Seen: "2026-12-01", Source: registry, Fact: CarriedFact{Attested: &yes, Repository: "github.com/fork/chokidar"}},
			{Kind: "look-alike", Seen: "2026-12-01", Source: list, Fact: CarriedFact{Like: "chokidar-cli"}},
			{Kind: "new-package", Seen: "2026-12-01", Source: registry, Fact: CarriedFact{Created: "2026-11-25T08:00:00Z"}},
			{Kind: "install-script", Seen: "2026-12-01", Source: registry, Fact: CarriedFact{Script: "postinstall"}},
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("carried signals %+v, want %+v", got, want)
	}
}

func TestReadsACarriedSignalWrittenBeforeItsFactsWithNone(t *testing.T) {
	root := testRoot(t)
	s, _ := openStore(t, root)
	id := idAt(time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC), 0)
	plantCarrying(t, root, "alice", id, []Carried{{Kind: carriedSignal, Subject: "colord@2.9.4", Signals: 2, Reason: "kept"}})
	imps, _, _, err := s.Range(november, december, MaxAuditImports)
	if err != nil || len(imps) != 1 || len(imps[0].Kept.Carried) != 1 {
		t.Fatalf("Range = %+v, %v", imps, err)
	}
	if c := imps[0].Kept.Carried[0]; c.Signals != 2 || c.Facts != nil {
		t.Errorf("an older signal item reads %+v, want its count and no facts", c)
	}
}
