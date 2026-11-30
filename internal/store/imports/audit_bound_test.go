package imports

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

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
