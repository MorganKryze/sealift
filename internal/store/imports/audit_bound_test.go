package imports

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/MorganKryze/sealift/archive"
	"github.com/MorganKryze/sealift/internal/importer"
)

// fullCarried lists n carried items whose reasons hold size bytes each.
func fullCarried(n, size int) []Carried {
	out := make([]Carried, n)
	for i := range out {
		out[i] = Carried{Kind: carriedCVE, Subject: fmt.Sprintf("dep-%04d@1.0.0", i), IDs: []string{"CVE-2026-0001"}, Reason: strings.Repeat("r", size)}
	}
	return out
}

// plantCarrying writes a complete import that keeps carried.
func plantCarrying(t *testing.T, root, user, id string, carried []Carried) {
	created, err := time.Parse(idLayout, id[:len(idLayout)])
	if err != nil {
		t.Fatal(err)
	}
	imp := Import{
		FormatVersion: FormatVersion, ID: id, User: user, CreatedAt: created,
		Archive: testArchiveObject, Manifest: testManifestObject, Signature: &testSignatureObject,
		Attempts: []Attempt{{N: 1, Status: StatusEnded, QueuedAt: &created, EndedAt: &created, Outcome: importer.OutcomeComplete,
			Report: importer.Report{Outcome: importer.OutcomeComplete, Packages: []importer.Result{}}}},
		Kept: &Kept{Review: true, Carried: carried},
	}
	b, err := json.Marshal(imp)
	if err != nil {
		t.Fatal(err)
	}
	plantBytes(t, root, user, id, recordFile, b)
}

func TestCapsWhatARowCarriesAndCountsTheRest(t *testing.T) {
	root := testRoot(t)
	s, _ := openStore(t, root)
	noon := time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)
	plantCarrying(t, root, "alice", idAt(noon, 0), fullCarried(200, 1024))
	plantCarrying(t, root, "alice", idAt(noon, 1), fullCarried(3, 10))

	imps, _, _, err := s.Range(november, december, MaxAuditImports)
	if err != nil || len(imps) != 2 {
		t.Fatalf("Range = %d imports, %v", len(imps), err)
	}
	small, big := imps[0], imps[1]
	if len(small.Kept.Carried) != 3 || small.CarriedMore != 0 {
		t.Errorf("small row carries %d, %d more; want 3, 0", len(small.Kept.Carried), small.CarriedMore)
	}
	got := big.Kept.Carried
	if len(got) == 0 || len(got) > maxAuditCarried || carriedBytes(got) > maxAuditRowBytes {
		t.Errorf("big row carries %d items, %d bytes", len(got), carriedBytes(got))
	}
	if got[0].Subject != "dep-0000@1.0.0" {
		t.Errorf("first item %q, want the review's first", got[0].Subject)
	}
	if len(got)+big.CarriedMore != 200 {
		t.Errorf("carries %d and %d more, want 200 in all", len(got), big.CarriedMore)
	}
}

func TestKeepsTheWholeAnswerUnderItsByteBudget(t *testing.T) {
	root := testRoot(t)
	s, _ := openStore(t, root)
	n := 2*maxAuditBytes/maxAuditRowBytes + 10
	for i := range n {
		plantCarrying(t, root, "alice", idAt(november.Add(time.Duration(i)*time.Minute), 0), fullCarried(maxAuditCarried, maxAuditRowBytes/maxAuditCarried))
	}
	imps, _, _, err := s.Range(november, december, MaxAuditImports)
	if err != nil || len(imps) != n {
		t.Fatalf("Range = %d imports, %v", len(imps), err)
	}
	total := 0
	for _, imp := range imps {
		total += carriedBytes(imp.Kept.Carried)
		if len(imp.Kept.Carried)+imp.CarriedMore != maxAuditCarried {
			t.Fatalf("row carries %d and %d more, want %d", len(imp.Kept.Carried), imp.CarriedMore, maxAuditCarried)
		}
	}
	if total > maxAuditBytes || total == 0 {
		t.Errorf("answer carries %d bytes, budget %d", total, maxAuditBytes)
	}
}

// The bounds below are the ruled values written out, so a change to a
// constant fails here before it reaches an answer.

func TestKeepsFiftySmallItemsARow(t *testing.T) {
	root := testRoot(t)
	s, _ := openStore(t, root)
	plantCarrying(t, root, "alice", idAt(november, 0), fullCarried(120, 10))
	imps, _, _, err := s.Range(november, december, MaxAuditImports)
	if err != nil || len(imps) != 1 {
		t.Fatalf("Range = %d imports, %v", len(imps), err)
	}
	if got := len(imps[0].Kept.Carried); got != 50 || imps[0].CarriedMore != 70 {
		t.Errorf("row carries %d and %d more, want 50 and 70", got, imps[0].CarriedMore)
	}
}

func TestKeepsARowUnder32KiB(t *testing.T) {
	root := testRoot(t)
	s, _ := openStore(t, root)
	plantCarrying(t, root, "bob", idAt(november, 0), fullCarried(50, 1024))
	imps, _, _, err := s.Range(november, december, MaxAuditImports)
	if err != nil || len(imps) != 1 {
		t.Fatalf("Range = %d imports, %v", len(imps), err)
	}
	if got := carriedBytes(imps[0].Kept.Carried); got > 32768 || got < 32768-2048 {
		t.Errorf("row carries %d bytes, want just under 32768", got)
	}
}

func TestKeepsTheAnswerUnder4MiB(t *testing.T) {
	root := testRoot(t)
	s, _ := openStore(t, root)
	const rows = 300
	for i := range rows {
		plantCarrying(t, root, "alice", idAt(november.Add(time.Duration(i)*time.Minute), 0), fullCarried(30, 1000))
	}
	imps, _, _, err := s.Range(november, december, MaxAuditImports)
	if err != nil || len(imps) != rows {
		t.Fatalf("Range = %d imports, %v", len(imps), err)
	}
	total := 0
	for _, imp := range imps {
		total += carriedBytes(imp.Kept.Carried)
	}
	if total > 4194304 || total < 4194304-32768 {
		t.Errorf("answer carries %d bytes, want just under 4194304", total)
	}
}

func TestCountsACarriedPeerConflictsPeerInsideTheRowsBytes(t *testing.T) {
	root := testRoot(t)
	s, _ := openStore(t, root)
	noon := time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)
	carried := make([]Carried, 60)
	for i := range carried {
		carried[i] = Carried{
			Kind: carriedPeer, Subject: fmt.Sprintf("dep-%04d@1.0.0", i), Reason: strings.Repeat("r", 300),
			Peer: &CarriedPeer{Name: strings.Repeat("p", 214), Range: strings.Repeat("^", 256), ProjectVersion: strings.Repeat("1", 64)},
		}
	}
	plantCarrying(t, root, "alice", idAt(noon, 0), carried)

	imps, _, _, err := s.Range(november, december, MaxAuditImports)
	if err != nil || len(imps) != 1 {
		t.Fatalf("Range = %d imports, %v", len(imps), err)
	}
	got := imps[0].Kept.Carried
	b, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) == 0 || len(b) > maxAuditRowBytes {
		t.Errorf("row carries %d items in %d bytes, want at most %d", len(got), len(b), maxAuditRowBytes)
	}
	if len(got)+imps[0].CarriedMore != 60 {
		t.Errorf("carries %d and %d more, want 60 in all", len(got), imps[0].CarriedMore)
	}
}

// JSON escapes each <, > and & to six bytes, so the bound counts them so.
func TestCarriedBytesCountsTheEscapedLengthOfReasonsAndPeerRanges(t *testing.T) {
	item := func(reason, peerRange string) []Carried {
		return []Carried{{Kind: carriedPeer, Subject: "grid@2.0.0", Reason: reason, Peer: &CarriedPeer{Name: "react", Range: peerRange, ProjectVersion: "19.1.0"}}}
	}
	plain := carriedBytes(item("aa", "a=18 a19"))
	escaped := carriedBytes(item("<>", ">=18 <19"))
	if escaped-plain != 4*5 {
		t.Errorf("escaped item = %d bytes, plain = %d, want 20 more for four escaped characters", escaped, plain)
	}
	if raw, _ := json.Marshal(item("<>", ">=18 <19")); len(raw) > escaped {
		t.Errorf("carriedBytes = %d, below the %d bytes the item marshals to", escaped, len(raw))
	}
}

// Three kinds take turns: the fiftieth item falls on the second kind of a
// round, so the third must wait for a round that never comes.
func TestKeepsFiftyItemsWhenTheBoundFallsInsideARoundOfKinds(t *testing.T) {
	root := testRoot(t)
	s, _ := openStore(t, root)
	var carried []Carried
	for _, kind := range []string{carriedSignal, carriedCVE, carriedJump} {
		for i := range 30 {
			carried = append(carried, Carried{Kind: kind, Subject: fmt.Sprintf("%s-%02d@1.0.0", kind, i), Reason: "kept on purpose"})
		}
	}
	plantCarrying(t, root, "alice", idAt(november, 0), carried)
	imps, _, _, err := s.Range(november, december, MaxAuditImports)
	if err != nil || len(imps) != 1 {
		t.Fatalf("Range = %d imports, %v", len(imps), err)
	}
	kinds := map[string]int{}
	for _, c := range imps[0].Kept.Carried {
		kinds[c.Kind]++
	}
	if got := len(imps[0].Kept.Carried); got != maxAuditCarried || imps[0].CarriedMore != 40 {
		t.Errorf("row carries %d (%v) and %d more, want 50 and 40", got, kinds, imps[0].CarriedMore)
	}
	if kinds[carriedSignal] != 17 || kinds[carriedCVE] != 17 || kinds[carriedJump] != 16 {
		t.Errorf("row carries %v, want 17 signals, 17 CVEs and 16 jumps", kinds)
	}
	for i, c := range imps[0].Kept.Carried {
		want := fmt.Sprintf("%s-%02d@1.0.0", carriedSignal, i)
		if i >= 34 {
			want = fmt.Sprintf("%s-%02d@1.0.0", carriedJump, i-34)
		} else if i >= 17 {
			want = fmt.Sprintf("%s-%02d@1.0.0", carriedCVE, i-17)
		}
		if c.Subject != want {
			t.Fatalf("item %d is %s, want %s: kept items stay in the record's order", i, c.Subject, want)
		}
	}
}

// A signal too large for the row ends its kind, so the smaller signal after
// it waits on the report rather than showing out of the record's order.
func TestEndsAKindAtItsFirstItemThatDoesNotFit(t *testing.T) {
	root := testRoot(t)
	s, _ := openStore(t, root)
	plantCarrying(t, root, "alice", idAt(november, 0), []Carried{
		{Kind: carriedSignal, Subject: "big@1.0.0", Signals: 1, Reason: strings.Repeat("r", 33000)},
		{Kind: carriedSignal, Subject: "small@1.0.0", Signals: 1, Reason: "r"},
		{Kind: carriedCVE, Subject: "xlsx@0.18.5", IDs: []string{"CVE-2023-30533"}, Reason: "r"},
	})
	imps, _, _, err := s.Range(november, december, MaxAuditImports)
	if err != nil || len(imps) != 1 {
		t.Fatalf("Range = %d imports, %v", len(imps), err)
	}
	var got []string
	for _, c := range imps[0].Kept.Carried {
		got = append(got, c.Subject)
	}
	if len(got) != 1 || got[0] != "xlsx@0.18.5" || imps[0].CarriedMore != 2 {
		t.Errorf("row carries %v and %d more, want the CVE alone and 2 more", got, imps[0].CarriedMore)
	}
}

// worstSignals are the seven signals a package may carry, each fact and
// source at its signed bound in characters JSON escapes.
func worstSignals() []CarriedSignal {
	no := false
	host := archive.ReviewSource{Kind: "registry", Host: strings.Repeat("h", 261)}
	script := CarriedSignal{Kind: "install-script", Seen: "2026-12-01", Source: host, Fact: CarriedFact{Script: strings.Repeat("&", 256)}}
	return []CarriedSignal{
		{Kind: "new-publisher", Seen: "2026-12-01", Source: archive.ReviewSource{Kind: "project", Project: strings.Repeat("<", 214), Crossing: "2026-11-24"},
			Fact: CarriedFact{Account: strings.Repeat("&", 100), Role: strings.Repeat(">", 100), Others: 99}},
		{Kind: "provenance-gone", Seen: "2026-12-01", Source: host, Fact: CarriedFact{Attested: &no, Repository: strings.Repeat("<", 255)}},
		{Kind: "look-alike", Seen: "2026-12-01", Source: archive.ReviewSource{Kind: "popular", List: strings.Repeat("<", 255)}, Fact: CarriedFact{Like: strings.Repeat(">", 256)}},
		{Kind: "new-package", Seen: "2026-12-01", Source: host, Fact: CarriedFact{Created: "2026-11-25T08:00:00Z"}},
		script, script, script,
	}
}

func TestCountsEachCarriedSignalsFactsInsideTheRowsBytes(t *testing.T) {
	root := testRoot(t)
	s, _ := openStore(t, root)
	carried := make([]Carried, 60)
	for i := range carried {
		carried[i] = Carried{Kind: carriedSignal, Subject: fmt.Sprintf("dep-%04d@1.0.0", i), Signals: 7, Facts: worstSignals(), Reason: strings.Repeat("r", 300)}
	}
	plantCarrying(t, root, "alice", idAt(november, 0), carried)
	imps, _, _, err := s.Range(november, december, MaxAuditImports)
	if err != nil || len(imps) != 1 {
		t.Fatalf("Range = %d imports, %v", len(imps), err)
	}
	got := imps[0].Kept.Carried
	b, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) == 0 || len(b) > maxAuditRowBytes {
		t.Errorf("row carries %d items in %d bytes, want at most %d", len(got), len(b), maxAuditRowBytes)
	}
	if len(got)+imps[0].CarriedMore != 60 {
		t.Errorf("carries %d and %d more, want 60 in all", len(got), imps[0].CarriedMore)
	}
	for _, sig := range worstSignals() {
		one := []Carried{{Kind: carriedSignal, Subject: "a@1.0.0", Signals: 1, Facts: []CarriedSignal{sig}, Reason: "r"}}
		if raw, _ := json.Marshal(one); carriedBytes(one) < len(raw) {
			t.Errorf("carriedBytes = %d, below the %d bytes a %s item marshals to", carriedBytes(one), len(raw), sig.Kind)
		}
	}
}
