package imports

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MorganKryze/sealift/internal/importer"
)

// BenchmarkRangeMemory reads a full audit, 1,000 records of 1,500 packages
// each, and reports the heap the answer keeps and the highest heap the read
// reached. Run it alone: go test -run '^$' -bench RangeMemory -benchtime 1x.
func BenchmarkRangeMemory(b *testing.B) {
	root := filepath.Join(b.TempDir(), "imports")
	s, err := Open(root, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		b.Fatal(err)
	}
	at := time.Date(2026, 11, 2, 0, 0, 0, 0, time.UTC)
	pkgs := make([]importer.Result, 1500)
	for i := range pkgs {
		name := fmt.Sprintf("@scope-%04d/package-name-%04d", i, i)
		pkgs[i] = importer.Result{
			Name: name, Version: "12.3.4", File: name + "-12.3.4.tgz", State: importer.Published,
			Note: "uploaded to the hosted repository", Size: 123456, NexusStatus: 204,
		}
	}
	for n := range MaxAuditImports {
		created := at.Add(time.Duration(n) * time.Minute)
		id := idAt(created, 0)
		imp := Import{
			FormatVersion: FormatVersion, ID: id, User: "alice", CreatedAt: created,
			Archive: testArchiveObject, Manifest: testManifestObject, Signature: &testSignatureObject,
			Attempts: []Attempt{{N: 1, Status: StatusEnded, QueuedAt: &created, EndedAt: &created, Outcome: importer.OutcomeComplete,
				Report: importer.Report{Outcome: importer.OutcomeComplete, Packages: pkgs}}},
		}
		rec, err := json.Marshal(imp)
		if err != nil {
			b.Fatal(err)
		}
		dir := filepath.Join(root, "alice", id)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			b.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, recordFile), rec, 0o600); err != nil {
			b.Fatal(err)
		}
	}
	measureRange(b, s, at, MaxAuditImports)
}

// BenchmarkRangeMemoryCarried reads an audit of 60 records that each keep
// a review's full carried list, 4,000 items with 2 KiB reasons, about 8 MiB
// a record. Run it alone: go test -run '^$' -bench RangeMemoryCarried
// -benchtime 1x.
func BenchmarkRangeMemoryCarried(b *testing.B) {
	root := filepath.Join(b.TempDir(), "imports")
	s, err := Open(root, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		b.Fatal(err)
	}
	at := time.Date(2026, 11, 2, 0, 0, 0, 0, time.UTC)
	carried := fullCarried(4000, 2048)
	const records = 60
	for n := range records {
		created := at.Add(time.Duration(n) * time.Minute)
		id := idAt(created, 0)
		imp := Import{
			FormatVersion: FormatVersion, ID: id, User: "alice", CreatedAt: created,
			Archive: testArchiveObject, Manifest: testManifestObject, Signature: &testSignatureObject,
			Attempts: []Attempt{{N: 1, Status: StatusEnded, QueuedAt: &created, EndedAt: &created, Outcome: importer.OutcomeComplete,
				Report: importer.Report{Outcome: importer.OutcomeComplete, Packages: []importer.Result{}}}},
			Kept: &Kept{Review: true, Carried: carried},
		}
		rec, err := json.Marshal(imp)
		if err != nil {
			b.Fatal(err)
		}
		dir := filepath.Join(root, "alice", id)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			b.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, recordFile), rec, 0o600); err != nil {
			b.Fatal(err)
		}
	}
	measureRange(b, s, at, records)
}

// measureRange reports the heap a full Range answer keeps and the highest
// heap the read reached.
func measureRange(b *testing.B, s *Store, at time.Time, want int) {
	b.ResetTimer()
	for range b.N {
		runtime.GC()
		var base runtime.MemStats
		runtime.ReadMemStats(&base)
		var peak atomic.Uint64
		stop := make(chan struct{})
		sampled := make(chan struct{})
		go func() {
			defer close(sampled)
			var m runtime.MemStats
			for {
				select {
				case <-stop:
					return
				case <-time.After(2 * time.Millisecond):
				}
				runtime.ReadMemStats(&m)
				if m.HeapInuse > peak.Load() {
					peak.Store(m.HeapInuse)
				}
			}
		}()
		imps, _, _, err := s.Range(at, at.AddDate(0, 1, 0), MaxAuditImports)
		close(stop)
		<-sampled
		if err != nil || len(imps) != want {
			b.Fatalf("Range = %d imports, %v", len(imps), err)
		}
		runtime.GC()
		var live runtime.MemStats
		runtime.ReadMemStats(&live)
		runtime.KeepAlive(imps)
		b.ReportMetric((float64(live.HeapInuse)-float64(base.HeapInuse))/(1<<20), "live-MB")
		b.ReportMetric((float64(peak.Load())-float64(base.HeapInuse))/(1<<20), "peak-MB")
	}
}
