package imports

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MorganKryze/sealift/internal/importer"
)

const rollbackUser = "alice"

func result(name string, state importer.State, kind importer.Kind) importer.Result {
	r := importer.Result{Name: name, Version: "1.0.0", File: "x.tgz", State: state, Kind: kind}
	if state == importer.Failed {
		r.Reason = "failed"
	}
	return r
}

func pending(names ...string) importer.Report {
	var rep importer.Report
	for _, n := range names {
		rep.Packages = append(rep.Packages, result(n, importer.Pending, ""))
	}
	return rep
}

// startAttempt begins the queued attempt of import id and lists names as
// pending.
func startAttempt(t *testing.T, s *Store, id string, names ...string) int {
	t.Helper()
	_, n, err := s.Begin(rollbackUser, id)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Listed(rollbackUser, id, n, pending(names...)); err != nil {
		t.Fatal(err)
	}
	return n
}

func endPackages(t *testing.T, s *Store, id string, n, from int, results ...importer.Result) {
	t.Helper()
	for i, r := range results {
		if err := s.Ended(rollbackUser, id, n, from+i, r); err != nil {
			t.Fatal(err)
		}
	}
}

// retryAfterRestart reopens the store, sweeps what a crash left running and
// starts a retry, as a restart then a click on Retry do.
func retryAfterRestart(t *testing.T, root, id string) *Store {
	t.Helper()
	s, _ := openStore(t, root)
	if _, err := s.Sweep(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Retry(rollbackUser, id); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Begin(rollbackUser, id); err != nil {
		t.Fatal(err)
	}
	return s
}

func finish(t *testing.T, s *Store, id string, n int, results ...importer.Result) {
	t.Helper()
	rep := importer.Report{Outcome: importer.OutcomeComplete, Packages: results}
	if err := s.Finish(rollbackUser, id, n, rep, nil); err != nil {
		t.Fatal(err)
	}
}

// Each record writer below returns the path of an import record.

func recordOfARetriedImport(t *testing.T) string {
	root := testRoot(t)
	s, _ := openStore(t, root)
	id := newImport(t, s, rollbackUser).ID
	n := startAttempt(t, s, id, "a", "b", "c", "d", "@scope/e")
	endPackages(t, s, id, n, 0,
		result("a", importer.Published, ""),
		result("b", importer.Failed, importer.KindNexus),
		result("c", importer.Present, ""),
		result("d", importer.Failed, importer.KindConflict),
	)
	s = retryAfterRestart(t, root, id)
	finish(t, s, id, 2,
		result("a", importer.Present, ""),
		result("b", importer.Present, ""),
		result("c", importer.Present, ""),
		result("d", importer.Failed, importer.KindConflict),
		result("@scope/e", importer.Published, ""),
	)
	return filepath.Join(root, rollbackUser, id, recordFile)
}

func recordOfAnInterruptedImport(t *testing.T) string {
	root := testRoot(t)
	s, _ := openStore(t, root)
	id := newImport(t, s, rollbackUser).ID
	n := startAttempt(t, s, id, "g", "h")
	endPackages(t, s, id, n, 0, result("g", importer.Failed, importer.KindInterrupted))
	s = retryAfterRestart(t, root, id)
	finish(t, s, id, 2, result("g", importer.Present, ""), result("h", importer.Present, ""))
	return filepath.Join(root, rollbackUser, id, recordFile)
}

// recordOfARunningImport leaves p and n pending, as in a live or crashed
// attempt that no sweep has seen.
func recordOfARunningImport(t *testing.T) string {
	root := testRoot(t)
	s, _ := openStore(t, root)
	id := newImport(t, s, rollbackUser).ID
	n := startAttempt(t, s, id, "p", "l", "m", "s", "n")
	endPackages(t, s, id, n, 1,
		result("l", importer.Failed, importer.KindLocal),
		result("m", importer.Failed, importer.KindMismatch),
		result("s", importer.Failed, importer.KindSource),
	)
	return filepath.Join(root, rollbackUser, id, recordFile)
}

// awkwardReason holds what JSON writers quote differently: HTML characters,
// the two line separators JavaScript leaves raw, and control characters.
const awkwardReason = "<b>&\"x\" \u2028 \u2029 \\u2028 \\ line\nnext\ttab\bback\fform\rret \x01 \x1f \x7f"

func recordOfAwkwardText(t *testing.T) string {
	root := testRoot(t)
	s, _ := openStore(t, root)
	id := newImport(t, s, rollbackUser).ID
	n := startAttempt(t, s, id, "@scope/quoted", "déjà-vu", "café")
	quoted := result("@scope/quoted", importer.Failed, importer.KindNexus)
	quoted.Reason = awkwardReason
	accented := result("déjà-vu", importer.Failed, importer.KindConflict)
	accented.Reason = "version déjà là"
	endPackages(t, s, id, n, 0, quoted, accented, result("café", importer.Published, ""))
	return filepath.Join(root, rollbackUser, id, recordFile)
}

func writeRecord(t *testing.T, record string) string {
	t.Helper()
	file := filepath.Join(t.TempDir(), recordFile)
	if err := os.WriteFile(file, []byte(record), 0o600); err != nil {
		t.Fatal(err)
	}
	return file
}

func recordWithoutKinds(t *testing.T) string {
	return writeRecord(t, `{"formatVersion":1,"attempts":[{"n":1,"status":"ended","report":{"packages":[`+
		`{"name":"o","version":"1.0.0","state":"failed","reason":"interrupted"},`+
		`{"name":"q","version":"1.0.0","state":"failed","reason":"upload failed: 502"}]}}]}`)
}

func recordOfRepositoryChecks(t *testing.T) string {
	return writeRecord(t, `{"formatVersion":1,"attempts":[`+
		`{"n":1,"status":"ended","startedAt":"2026-11-19T08:00:00Z","endedAt":"2026-11-19T08:01:00Z","report":{"packages":[`+
		`{"name":"r","version":"1.0.0","state":"failed","kind":"nexus","reason":"repository check failed: 503"},`+
		`{"name":"u","version":"1.0.0","state":"failed","kind":"nexus","reason":"repository check failed: 503"},`+
		`{"name":"w","version":"1.0.0","state":"failed","kind":"nexus","reason":"upload failed: 502"}]}},`+
		`{"n":2,"status":"ended","startedAt":"2026-11-19T09:00:00Z","endedAt":"2026-11-19T09:02:00Z","report":{"packages":[`+
		`{"name":"r","version":"1.0.0","state":"failed","kind":"nexus","reason":"repository check failed: timeout"},`+
		`{"name":"u","version":"1.0.0","state":"failed","kind":"nexus","reason":"upload failed: 502"},`+
		`{"name":"w","version":"1.0.0","state":"failed","kind":"nexus","reason":"repository check failed: 503"}]}}]}`)
}

// recordOfAnOldRelease has the shape sealift 0.4.0 wrote: no kind, and times
// from a clock with an offset, one with a fraction that ends in a zero.
func recordOfAnOldRelease(t *testing.T) string {
	return writeRecord(t, `{
  "formatVersion": 1,
  "id": "20260930T081500Z-0a1b2c3d",
  "user": "alice",
  "createdAt": "2026-09-30T10:15:00+02:00",
  "archive": {"key": "packages/npm/a/packages_npm.tar.gz", "etag": "\"abc\"", "size": 12},
  "manifest": {"key": "packages/npm/a/manifest.json", "etag": "\"def\"", "size": 0},
  "expectedSha256": "",
  "attempts": [
    {"n": 1, "status": "ended", "queuedAt": "2026-09-30T10:15:00+02:00", "startedAt": "2026-09-30T10:15:01.120+02:00", "endedAt": "2026-09-30T10:16:00.000000000+02:00", "outcome": "incomplete",
     "report": {"outcome": "incomplete", "packages": [
       {"name": "left-pad", "version": "1.3.0", "file": "left-pad-1.3.0.tgz", "state": "published", "reason": "", "note": ""},
       {"name": "lodash", "version": "4.17.21", "file": "lodash-4.17.21.tgz", "state": "failed", "reason": "upload failed: 502", "note": ""}]}},
    {"n": 2, "status": "ended", "queuedAt": "2026-09-30T11:00:00+02:00", "startedAt": "2026-09-30T11:00:01+02:00", "endedAt": null, "outcome": "",
     "report": {"outcome": "", "packages": [
       {"name": "lodash", "version": "4.17.21", "file": "lodash-4.17.21.tgz", "state": "present", "reason": "", "note": ""}]}}
  ]
}`)
}

// manyNames are out of alphabetical order, so a list sorted or read from a
// map comes out in another order than the record's.
var manyNames = []string{"k", "b", "z", "a", "m", "c", "y", "d", "x", "e", "w", "f"}

// recordOfManyPackages publishes, fails in Nexus and fails before the upload
// manyNames in turn.
func recordOfManyPackages(t *testing.T) string {
	root := testRoot(t)
	s, _ := openStore(t, root)
	id := newImport(t, s, rollbackUser).ID
	n := startAttempt(t, s, id, manyNames...)
	kinds := []importer.Kind{"", importer.KindNexus, importer.KindConflict}
	for i, name := range manyNames {
		r := result(name, importer.Failed, kinds[i%3])
		if i%3 == 0 {
			r = result(name, importer.Published, "")
		}
		endPackages(t, s, id, n, i, r)
	}
	return filepath.Join(root, rollbackUser, id, recordFile)
}

// recordOfAPackagePublishedTwice lists a as published by both attempts.
func recordOfAPackagePublishedTwice(t *testing.T) string {
	return writeRecord(t, `{"formatVersion":1,"attempts":[`+
		`{"n":1,"status":"ended","report":{"packages":[{"name":"a","version":"1.0.0","state":"published"}]}},`+
		`{"n":2,"status":"ended","report":{"packages":[{"name":"a","version":"1.0.0","state":"published"},`+
		`{"name":"b","version":"1.0.0","state":"published"}]}}]}`)
}

// rollbackList runs RollbackList on the record at file.
func rollbackList(t *testing.T, file string) (string, error) {
	t.Helper()
	f, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	var out bytes.Buffer
	err = RollbackList(f, &out)
	return out.String(), err
}

// The wanted outputs are what charts/sealift/files/published.mjs of sealift
// 0.9.0 printed for the same records, byte for byte.

func TestRollbackListReadsStoredRecords(t *testing.T) {
	tests := []struct {
		name   string
		record func(*testing.T) string
		want   string
	}{
		{"a retried import lists each package once, failures with every attempt", recordOfARetriedImport,
			"Published by this import:\na@1.0.0\n@scope/e@1.0.0\n\nPossibly published, check each in Nexus first:\nb@1.0.0\n  attempt 1: state=failed kind=nexus reason=\"failed\" started=2026-11-06T10:15:02Z ended=2026-11-06T10:15:01Z\n  attempt 2: state=present kind=- reason=- started=2026-11-06T10:15:03Z ended=2026-11-06T10:15:04Z\n\nNever uploaded, nothing to remove:\nd@1.0.0\n  attempt 1: state=failed kind=conflict reason=\"failed\" started=2026-11-06T10:15:02Z ended=2026-11-06T10:15:01Z\n  attempt 2: state=failed kind=conflict reason=\"failed\" started=2026-11-06T10:15:03Z ended=2026-11-06T10:15:04Z\n"},
		{"an interrupted package stays possible when a retry finds it present", recordOfAnInterruptedImport,
			"Published by this import:\n\nPossibly published, check each in Nexus first:\ng@1.0.0\n  attempt 1: state=failed kind=interrupted reason=\"failed\" started=2026-11-06T10:15:02Z ended=2026-11-06T10:15:01Z\n  attempt 2: state=present kind=- reason=- started=2026-11-06T10:15:03Z ended=2026-11-06T10:15:04Z\nh@1.0.0\n  attempt 1: state=failed kind=interrupted reason=\"interrupted\" started=2026-11-06T10:15:02Z ended=2026-11-06T10:15:01Z\n  attempt 2: state=present kind=- reason=- started=2026-11-06T10:15:03Z ended=2026-11-06T10:15:04Z\n\nNever uploaded, nothing to remove:\n"},
		{"a package that may have reached Nexus is listed whatever its record", recordOfARunningImport,
			"Published by this import:\n\nPossibly published, check each in Nexus first:\np@1.0.0\n  attempt 1: state=pending kind=- reason=- started=2026-11-06T10:15:02Z ended=-\nl@1.0.0\n  attempt 1: state=failed kind=local reason=\"failed\" started=2026-11-06T10:15:02Z ended=-\nn@1.0.0\n  attempt 1: state=pending kind=- reason=- started=2026-11-06T10:15:02Z ended=-\n\nNever uploaded, nothing to remove:\nm@1.0.0\n  attempt 1: state=failed kind=mismatch reason=\"failed\" started=2026-11-06T10:15:02Z ended=-\ns@1.0.0\n  attempt 1: state=failed kind=source reason=\"failed\" started=2026-11-06T10:15:02Z ended=-\n"},
		{"packages keep the order they first appear in", recordOfManyPackages,
			"Published by this import:\nk@1.0.0\na@1.0.0\ny@1.0.0\ne@1.0.0\n\nPossibly published, check each in Nexus first:\nb@1.0.0\n  attempt 1: state=failed kind=nexus reason=\"failed\" started=2026-11-06T10:15:02Z ended=-\nm@1.0.0\n  attempt 1: state=failed kind=nexus reason=\"failed\" started=2026-11-06T10:15:02Z ended=-\nd@1.0.0\n  attempt 1: state=failed kind=nexus reason=\"failed\" started=2026-11-06T10:15:02Z ended=-\nw@1.0.0\n  attempt 1: state=failed kind=nexus reason=\"failed\" started=2026-11-06T10:15:02Z ended=-\n\nNever uploaded, nothing to remove:\nz@1.0.0\n  attempt 1: state=failed kind=conflict reason=\"failed\" started=2026-11-06T10:15:02Z ended=-\nc@1.0.0\n  attempt 1: state=failed kind=conflict reason=\"failed\" started=2026-11-06T10:15:02Z ended=-\nx@1.0.0\n  attempt 1: state=failed kind=conflict reason=\"failed\" started=2026-11-06T10:15:02Z ended=-\nf@1.0.0\n  attempt 1: state=failed kind=conflict reason=\"failed\" started=2026-11-06T10:15:02Z ended=-\n"},
		{"a failure written without a kind is possible", recordWithoutKinds,
			"Published by this import:\n\nPossibly published, check each in Nexus first:\no@1.0.0\n  attempt 1: state=failed kind=- reason=\"interrupted\" started=- ended=-\nq@1.0.0\n  attempt 1: state=failed kind=- reason=\"upload failed: 502\" started=- ended=-\n\nNever uploaded, nothing to remove:\n"},
		{"a package whose every attempt failed before the upload is never uploaded", recordOfRepositoryChecks,
			"Published by this import:\n\nPossibly published, check each in Nexus first:\nu@1.0.0\n  attempt 1: state=failed kind=nexus reason=\"repository check failed: 503\" started=2026-11-19T08:00:00Z ended=2026-11-19T08:01:00Z\n  attempt 2: state=failed kind=nexus reason=\"upload failed: 502\" started=2026-11-19T09:00:00Z ended=2026-11-19T09:02:00Z\nw@1.0.0\n  attempt 1: state=failed kind=nexus reason=\"upload failed: 502\" started=2026-11-19T08:00:00Z ended=2026-11-19T08:01:00Z\n  attempt 2: state=failed kind=nexus reason=\"repository check failed: 503\" started=2026-11-19T09:00:00Z ended=2026-11-19T09:02:00Z\n\nNever uploaded, nothing to remove:\nr@1.0.0\n  attempt 1: state=failed kind=nexus reason=\"repository check failed: 503\" started=2026-11-19T08:00:00Z ended=2026-11-19T08:01:00Z\n  attempt 2: state=failed kind=nexus reason=\"repository check failed: timeout\" started=2026-11-19T09:00:00Z ended=2026-11-19T09:02:00Z\n"},
		{"an attempt with no report prints the three headings", func(t *testing.T) string {
			return writeRecord(t, `{"formatVersion":1,"attempts":[{"n":1,"status":"queued","queuedAt":"2026-11-19T08:00:00Z"}]}`)
		}, "Published by this import:\n\nPossibly published, check each in Nexus first:\n\nNever uploaded, nothing to remove:\n"},
		{"an attempt with no report leaves the next attempts listed", func(t *testing.T) string {
			return writeRecord(t, `{"formatVersion":1,"attempts":[{"n":1,"status":"ended"},`+
				`{"n":2,"status":"ended","report":{"packages":[{"name":"a","version":"1.0.0","state":"published"}]}}]}`)
		}, "Published by this import:\na@1.0.0\n\nPossibly published, check each in Nexus first:\n\nNever uploaded, nothing to remove:\n"},
		{"a package published by two attempts is listed once", recordOfAPackagePublishedTwice,
			"Published by this import:\na@1.0.0\nb@1.0.0\n\nPossibly published, check each in Nexus first:\n\nNever uploaded, nothing to remove:\n"},
		{"a record with no attempt prints the three headings", func(t *testing.T) string {
			return writeRecord(t, `{"formatVersion":1,"attempts":[]}`)
		}, "Published by this import:\n\nPossibly published, check each in Nexus first:\n\nNever uploaded, nothing to remove:\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := rollbackList(t, tt.record(t))
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Errorf("output:\n%q\nwant:\n%q", got, tt.want)
			}
		})
	}
}

func TestRollbackListQuotesAsTheScriptDid(t *testing.T) {
	got, err := rollbackList(t, recordOfAwkwardText(t))
	if err != nil {
		t.Fatal(err)
	}
	want := "Published by this import:\ncafé@1.0.0\n\nPossibly published, check each in Nexus first:\n@scope/quoted@1.0.0\n  attempt 1: state=failed kind=nexus reason=\"<b>&\\\"x\\\" \u2028 \u2029 \\\\u2028 \\\\ line\\nnext\\ttab\\bback\\fform\\rret \\u0001 \\u001f \x7f\" started=2026-11-06T10:15:02Z ended=-\n\nNever uploaded, nothing to remove:\ndéjà-vu@1.0.0\n  attempt 1: state=failed kind=conflict reason=\"version déjà là\" started=2026-11-06T10:15:02Z ended=-\n"
	if got != want {
		t.Errorf("output:\n%q\nwant:\n%q", got, want)
	}
}

func TestRollbackListKeepsTimesAsStored(t *testing.T) {
	got, err := rollbackList(t, recordOfAnOldRelease(t))
	if err != nil {
		t.Fatal(err)
	}
	want := "Published by this import:\nleft-pad@1.3.0\n\nPossibly published, check each in Nexus first:\nlodash@4.17.21\n  attempt 1: state=failed kind=- reason=\"upload failed: 502\" started=2026-09-30T10:15:01.120+02:00 ended=2026-09-30T10:16:00.000000000+02:00\n  attempt 2: state=present kind=- reason=- started=2026-09-30T11:00:01+02:00 ended=-\n\nNever uploaded, nothing to remove:\n"
	if got != want {
		t.Errorf("output:\n%q\nwant:\n%q", got, want)
	}
}

func TestRollbackListRefusesWhatIsNotARecord(t *testing.T) {
	for _, rec := range []string{
		`{}`,
		`{"formatVersion":2,"attempts":[]}`,
		`{"formatVersion":"1","attempts":[]}`,
		`{"formatVersion":1}`,
		`{"formatVersion":1,"attempts":null}`,
		`{"formatVersion":1,"attempts":[null]}`,
		`{"formatVersion":1,"attempts":[{"n":1,"report":{"packages":[null]}}]}`,
		`{"formatVersion":1,"attempts":[`,
		`{"formatVersion":1,"attempts":[]} x`,
		`{"formatVersion":1,"attempts":[]}{}`,
		`null`,
		`[]`,
		``,
	} {
		var out bytes.Buffer
		err := RollbackList(strings.NewReader(rec), &out)
		if !errors.Is(err, ErrNotARecord) {
			t.Errorf("%s: err = %v, want ErrNotARecord", rec, err)
		}
		if out.Len() != 0 {
			t.Errorf("%s: printed %q, want nothing", rec, out.String())
		}
	}
}
