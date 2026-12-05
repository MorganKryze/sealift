package service

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/MorganKryze/sealift/archive"
	"github.com/MorganKryze/sealift/internal/importer"
	"github.com/MorganKryze/sealift/internal/store/imports"
	"go.yaml.in/yaml/v3"
)

var (
	auditFrom = time.Date(2026, 10, 31, 23, 0, 0, 0, time.UTC) // midnight on 1 November in Paris
	auditTo   = time.Date(2026, 11, 30, 23, 0, 0, 0, time.UTC)
)

func auditPath(from, to time.Time) string {
	return "/api/audit?from=" + url.QueryEscape(from.Format(time.RFC3339)) + "&to=" + url.QueryEscape(to.Format(time.RFC3339))
}

func readAudit(t *testing.T, rec *httptest.ResponseRecorder) Audit {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body %s", rec.Code, rec.Body)
	}
	var out Audit
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("body %q: %v", rec.Body, err)
	}
	return out
}

func rowOf(t *testing.T, a Audit, id string) AuditRow {
	t.Helper()
	for _, row := range a.Imports {
		if row.Id == id {
			return row
		}
	}
	t.Fatalf("the audit lists no %s: %s", id, mustJSON(a.Imports))
	return AuditRow{}
}

func TestAnswersEachRowWithWhatTheScreenShows(t *testing.T) {
	r := newReportRig(t)
	imp := record(id1, ended(1, importer.OutcomeComplete, endedReport(importer.OutcomeComplete, pkg("a", importer.Published), pkg("b", importer.Present))))
	imp.Kept = &imports.Kept{Review: true, Carried: []imports.Carried{
		{Kind: "cve", Subject: "xmldom@0.6.0", IDs: []string{"CVE-2022-39353"}, Reason: "Only our own files reach the parser."},
		{Kind: "jump", Subject: "jinja 3", Moves: 2, Reason: "The templates moved."},
	}}
	r.plant(t, imp)
	r.plantReview(t, imp, &archive.Review{Project: "pdf-renderer"})

	got := rowOf(t, readAudit(t, r.get(auditPath(auditFrom, auditTo), "b")), id1)
	want := AuditRow{
		Id: id1, Importer: "alice", CreatedAt: reportDay, Outcome: "complete", Ecosystem: Npm, File: "app-1.tar.gz",
		Crossing: &Crossing{Project: ptr("pdf-renderer"), SealedAt: "2026-11-19T16:00:00Z", Packages: 2},
		Packages: PackagesInNexus{InNexus: 2, Total: 2},
		Review: AuditReview{
			State:   ReviewStateKept,
			Figures: &CrossingReview{Updated: 4, CvesBefore: []int{1, 3, 2, 1, 0}, CvesAfter: &[]int{0, 1, 2, 0, 0}, Carried: 1, Jumps: 2},
			Carried: &[]CarriedItem{
				{Kind: Cve, Subject: "xmldom@0.6.0", Ids: &[]string{"CVE-2022-39353"}, Reason: "Only our own files reach the parser."},
				{Kind: Jump, Subject: "jinja 3", Moves: ptr(2), Reason: "The templates moved."},
			},
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("row\n%s\nwant\n%s", mustJSON(got), mustJSON(want))
	}
}

func TestLeavesOutOfNoFigureAnImportItCannotCount(t *testing.T) {
	r := newReportRig(t)
	kept := &imports.Kept{Review: true, Carried: []imports.Carried{}}

	unchecked := false
	refusedRep := endedReport(importer.OutcomeRefused)
	refusedRep.ArchiveChecked, refusedRep.Reason = &unchecked, "the archive's size is 1, the manifest says 4096"
	refused := record(idAt(0), ended(1, importer.OutcomeRefused, refusedRep))
	refused.Kept = kept

	old := endedReport(importer.OutcomeComplete, pkg("a", importer.Published))
	old.Crossing, old.ToolVersion = nil, "0.7.0"
	keptOutRep := endedReport(importer.OutcomeComplete, pkg("a", importer.Published))
	keptOutRep.Crossing.Review = nil
	keptOut := record(idAt(2), ended(1, importer.OutcomeComplete, keptOutRep))
	keptOut.Kept = &imports.Kept{Problem: "review.unchanged is negative", Carried: []imports.Carried{}}
	figuresOnly := endedReport(importer.OutcomeComplete, pkg("a", importer.Published))
	figuresOnly.ToolVersion = "0.8.0"
	incomplete := record(idAt(5), ended(1, importer.OutcomeIncomplete, endedReport(importer.OutcomeIncomplete, failedPkg("a", importer.KindNexus, ""))))
	incomplete.Kept = kept

	for _, imp := range []imports.Import{
		refused,
		record(idAt(1), ended(1, importer.OutcomeComplete, old)),
		keptOut,
		record(idAt(3), imports.Attempt{N: 1, Status: imports.StatusQueued, QueuedAt: at(0), Report: importer.Report{Packages: []importer.Result{}}}),
		record(idAt(4), ended(1, importer.OutcomeComplete, figuresOnly)),
		incomplete,
	} {
		r.plant(t, imp)
		if imp.Kept != nil && imp.Kept.Review {
			r.plantReview(t, imp, &archive.Review{})
		}
	}
	a := readAudit(t, r.get(auditPath(auditFrom, auditTo), "t"))
	for _, tc := range []struct {
		id      string
		state   ReviewState
		figures bool
		carried bool
	}{
		{idAt(0), ReviewStateNotRead, false, false},
		{idAt(1), ReviewStateNotCarried, false, false},
		{idAt(2), ReviewStateKeptOut, false, false},
		{idAt(3), ReviewStateWaiting, false, false},
		{idAt(4), ReviewStateFigures, true, false},
		{idAt(5), ReviewStateKept, true, true},
	} {
		row := rowOf(t, a, tc.id)
		if row.Review.State != tc.state || (row.Review.Figures != nil) != tc.figures || (row.Review.Carried != nil) != tc.carried {
			t.Errorf("%s: review %s, want %s with figures %t and carried %t", tc.id, mustJSON(row.Review), tc.state, tc.figures, tc.carried)
		}
	}
	if !strings.Contains(mustJSON(rowOf(t, a, idAt(0))), `"crossing"`) {
		t.Error("the refused row lost its crossing's name")
	}
}

func TestRefusesARangePast32DaysWithNoEcho(t *testing.T) {
	r := newReportRig(t)
	day := 24 * time.Hour
	for name, path := range map[string]string{
		"an end before the start": auditPath(auditTo, auditFrom),
		"an empty range":          auditPath(auditFrom, auditFrom),
		"33 days":                 auditPath(auditFrom, auditFrom.Add(32*day+time.Second)),
		"a year":                  auditPath(auditFrom, auditFrom.AddDate(1, 0, 0)),
	} {
		rec := r.get(path, "b")
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s answered %d, want 400", name, rec.Code)
		}
		p := problemOf(t, rec)
		if detailOf(p) != "the range must be a start before an end, at most 32 days apart" {
			t.Errorf("%s: detail %q", name, detailOf(p))
		}
		if strings.Contains(rec.Body.String(), "2026") || strings.Contains(rec.Body.String(), "2027") {
			t.Errorf("%s: the answer repeats the range: %s", name, rec.Body)
		}
	}
	for _, path := range []string{"/api/audit?from=secret-value&to=2026-11-30T23:00:00Z", "/api/audit?to=2026-11-30T23:00:00Z"} {
		rec := r.get(path, "b")
		if rec.Code != http.StatusBadRequest || strings.Contains(rec.Body.String(), "secret") {
			t.Errorf("GET %s = %d %s, want 400 with no echo", path, rec.Code, rec.Body)
		}
	}
	if rec := r.get(auditPath(auditFrom, auditFrom.Add(32*day)), "b"); rec.Code != http.StatusOK {
		t.Errorf("a range of 32 days answered %d, want 200", rec.Code)
	}
	if rec := r.get(auditPath(auditFrom, auditTo), ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("a request with no token answered %d, want 401", rec.Code)
	}
}

func TestAuditCarriesNothingTheScreensDoNotShow(t *testing.T) {
	r := newReportRig(t)
	plantSentinels(t, r)
	rec := r.get(auditPath(auditFrom, auditTo), "b")
	rowOf(t, readAudit(t, rec), id1)
	for _, s := range sentinels {
		if strings.Contains(rec.Body.String(), s) {
			t.Errorf("the audit carries %q:\n%s", s, rec.Body)
		}
	}
}

func TestGivesTheCensusWithAnEmptyMonth(t *testing.T) {
	r := newReportRig(t)
	october := func(day int) imports.Import {
		created := time.Date(2026, 10, day, 8, 0, 0, 0, time.UTC)
		imp := record(created.Format("20060102T150405Z")+"-00000000", ended(1, importer.OutcomeComplete, endedReport(importer.OutcomeComplete)))
		imp.CreatedAt = created
		return imp
	}
	r.plant(t, october(12))
	r.plant(t, october(3))
	rec := r.get(auditPath(auditFrom, auditTo), "t")
	a := readAudit(t, rec)
	oldest := time.Date(2026, 10, 3, 8, 0, 0, 0, time.UTC)
	if a.Imports == nil || len(a.Imports) != 0 || a.More != 0 || a.Total != 2 || a.Oldest == nil || !a.Oldest.Equal(oldest) {
		t.Errorf("audit %s, want no import, 2 in the instance since %s", rec.Body, oldest)
	}
	if !strings.Contains(rec.Body.String(), `"imports":[]`) {
		t.Errorf("an empty month's imports are not an empty list: %s", rec.Body)
	}
	if !a.From.Equal(auditFrom) || !a.To.Equal(auditTo) {
		t.Errorf("audit from %s to %s, want the range asked", a.From, a.To)
	}
}

func TestCountsADamagedRecordOfTheRange(t *testing.T) {
	r := newReportRig(t)
	r.plant(t, record(id1, ended(1, importer.OutcomeComplete, endedReport(importer.OutcomeComplete))))
	dir := filepath.Join(r.root, "alice", id2)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "import.json"), []byte("{damaged"), 0o600); err != nil {
		t.Fatal(err)
	}
	a := readAudit(t, r.get(auditPath(auditFrom, auditTo), "b"))
	if len(a.Imports) != 1 || a.Damaged != 1 {
		t.Errorf("audit lists %d imports with %d damaged, want 1 and 1 damaged", len(a.Imports), a.Damaged)
	}
}

func TestAnswers429WhileAnotherAuditRunsThenServesTheNext(t *testing.T) {
	r := newReportRig(t)
	r.plant(t, record(id1, ended(1, importer.OutcomeComplete, endedReport(importer.OutcomeComplete, pkg("a", importer.Published)))))

	r.handlers.auditMu.Lock()
	rec := r.get(auditPath(auditFrom, auditTo), "t")
	r.handlers.auditMu.Unlock()
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429; body %s", rec.Code, rec.Body)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/problem+json" {
		t.Errorf("Content-Type = %q, want application/problem+json", ct)
	}
	var p Problem
	if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil || p.Status != 429 || p.Detail == nil || *p.Detail != "another audit is running; try again shortly" {
		t.Errorf("body %s, %v; want the 429 problem", rec.Body, err)
	}
	if got := readAudit(t, r.get(auditPath(auditFrom, auditTo), "t")); len(got.Imports) != 1 {
		t.Errorf("the audit after the first lists %d imports, want 1", len(got.Imports))
	}
}

func TestCountsTheCarriedItemsARowLeavesOut(t *testing.T) {
	r := newReportRig(t)
	carried := make([]imports.Carried, 120)
	for i := range carried {
		carried[i] = imports.Carried{Kind: "yanked", Subject: fmt.Sprintf("dep-%d@1.0.0", i), Reason: "kept on purpose"}
	}
	imp := record(idAt(0), ended(1, importer.OutcomeComplete, endedReport(importer.OutcomeComplete, pkg("a", importer.Published))))
	imp.Kept = &imports.Kept{Review: true, Carried: carried}
	r.plant(t, imp)
	r.plantReview(t, imp, &archive.Review{})
	row := rowOf(t, readAudit(t, r.get(auditPath(auditFrom, auditTo), "t")), idAt(0))
	if row.Review.Carried == nil || row.Review.CarriedMore == nil || len(*row.Review.Carried)+*row.Review.CarriedMore != 120 || *row.Review.CarriedMore == 0 {
		t.Errorf("review %s, want a capped list and the count of the rest", mustJSON(row.Review))
	}
}

func TestAnswersACarriedPeerConflictWithItsPeer(t *testing.T) {
	r := newReportRig(t)
	imp := record(id1, ended(1, importer.OutcomeComplete, endedReport(importer.OutcomeComplete, pkg("a", importer.Published))))
	imp.Kept = &imports.Kept{Review: true, Carried: []imports.Carried{{
		Kind: "peer", Subject: "react-beautiful-dnd@13.1.1", Reason: "Runs on react 19 in our tests.",
		Peer: &imports.CarriedPeer{Name: "react", Range: "^16.8.5 || ^17.0.0 || ^18.0.0", ProjectVersion: "19.1.0"},
	}}}
	r.plant(t, imp)
	r.plantReview(t, imp, addReview())
	row := rowOf(t, readAudit(t, r.get(auditPath(auditFrom, auditTo), "b")), id1)
	want := []CarriedItem{{
		Kind: Peer, Subject: "react-beautiful-dnd@13.1.1", Reason: "Runs on react 19 in our tests.",
		Peer: &CarriedPeer{Name: "react", Range: "^16.8.5 || ^17.0.0 || ^18.0.0", ProjectVersion: "19.1.0"},
	}}
	if row.Review.Carried == nil || !reflect.DeepEqual(*row.Review.Carried, want) {
		t.Errorf("carried %s, want %s", mustJSON(row.Review.Carried), mustJSON(want))
	}
}

func TestAnswersSignalsNotCheckedForAnImportSealedBeforeSignals(t *testing.T) {
	r := newReportRig(t)
	before := record(idAt(0), ended(1, importer.OutcomeComplete, endedReport(importer.OutcomeComplete, pkg("a", importer.Published))))
	before.Kept = &imports.Kept{Review: true, Carried: []imports.Carried{}}
	checked := record(idAt(1), ended(1, importer.OutcomeComplete, endedReport(importer.OutcomeComplete, pkg("a", importer.Published))))
	checked.Kept = &imports.Kept{Review: true, Carried: []imports.Carried{}, SignalsChecked: true}
	for _, imp := range []imports.Import{before, checked} {
		r.plant(t, imp)
		r.plantReview(t, imp, &archive.Review{})
	}
	a := readAudit(t, r.get(auditPath(auditFrom, auditTo), "b"))
	if got := rowOf(t, a, idAt(0)).Review.SignalsChecked; got != nil {
		t.Errorf("an import sealed before signals answers signalsChecked %v, want it absent", *got)
	}
	if got := rowOf(t, a, idAt(1)).Review.SignalsChecked; got == nil || !*got {
		t.Errorf("an import whose signals were checked answers signalsChecked %v, want true", got)
	}
}

func TestPassesEachCarriedSignalThroughInsideTheRowsBound(t *testing.T) {
	r := newReportRig(t)
	no, yes := false, true
	registry := archive.ReviewSource{Kind: "registry", Host: "registry.npmjs.org"}
	list := "npm 2026-11-30 sha256:" + strings.Repeat("a", 64)
	carried := []imports.Carried{
		{Kind: "signal", Subject: "colord@2.9.4", Signals: 2, Facts: []imports.CarriedSignal{
			{Kind: "new-publisher", Seen: "2026-12-01", Source: registry, Fact: imports.CarriedFact{Account: "colord-release"}},
			{Kind: "provenance-gone", Seen: "2026-12-01", Source: registry, Fact: imports.CarriedFact{Attested: &no}},
		}, Reason: "Attested from the same repository."},
		{Kind: "signal", Subject: "zope.interface@7.2", Signals: 1, Facts: []imports.CarriedSignal{
			{Kind: "new-publisher", Seen: "2026-12-01", Source: archive.ReviewSource{Kind: "project", Project: "data-pipeline", Crossing: "2026-11-24"},
				Fact: imports.CarriedFact{Account: "zi-release", Role: "Owner", Others: 1}},
		}, Reason: "Zope Foundation release manager."},
		{Kind: "signal", Subject: "chokidar@4.0.4", Signals: 4, Facts: []imports.CarriedSignal{
			{Kind: "provenance-gone", Seen: "2026-12-01", Source: registry, Fact: imports.CarriedFact{Attested: &yes, Repository: "github.com/fork/chokidar"}},
			{Kind: "look-alike", Seen: "2026-12-01", Source: archive.ReviewSource{Kind: "popular", List: list}, Fact: imports.CarriedFact{Like: "chokidar-cli"}},
			{Kind: "new-package", Seen: "2026-12-01", Source: registry, Fact: imports.CarriedFact{Created: "2026-11-25T08:00:00Z"}},
			{Kind: "install-script", Seen: "2026-12-01", Source: registry, Fact: imports.CarriedFact{Script: "postinstall"}},
		}, Reason: "Pulled in by the dev server only."},
		{Kind: "signal", Subject: "axios@1.12.2", Signals: 1, Reason: "Written before the facts were kept."},
		{Kind: "pin", Subject: "colord@2.9.3", From: "2.9.4", Reason: "Held at the version the earlier account published."},
	}
	imp := record(idAt(0), ended(1, importer.OutcomeComplete, endedReport(importer.OutcomeComplete, pkg("a", importer.Published))))
	imp.Kept = &imports.Kept{Review: true, Carried: carried, SignalsChecked: true}
	r.plant(t, imp)
	r.plantReview(t, imp, &archive.Review{})

	// Sixty signalled packages come before three CVEs in the record: past
	// fifty items, the row still keeps the CVEs in view.
	many := make([]imports.Carried, 0, 63)
	for i := range 60 {
		many = append(many, imports.Carried{Kind: "signal", Subject: fmt.Sprintf("dep-%02d@1.0.0", i), Signals: 1, Reason: "kept on purpose"})
	}
	for i := range 3 {
		many = append(many, imports.Carried{Kind: "cve", Subject: fmt.Sprintf("lib-%d@1.0.0", i), IDs: []string{"CVE-2026-0001"}, Reason: "not reachable"})
	}
	big := record(idAt(1), ended(1, importer.OutcomeComplete, endedReport(importer.OutcomeComplete, pkg("a", importer.Published))))
	big.Kept = &imports.Kept{Review: true, Carried: many, SignalsChecked: true}
	r.plant(t, big)
	r.plantReview(t, big, &archive.Review{})

	a := readAudit(t, r.get(auditPath(auditFrom, auditTo), "b"))
	npm := SignedSignalSource{Kind: "registry", Host: ptr("registry.npmjs.org")}
	want := []CarriedItem{
		{Kind: Signal, Subject: "colord@2.9.4", Signals: ptr(2), Facts: &[]CarriedSignal{
			{Kind: CarriedSignalKindNewPublisher, Seen: "2026-12-01", Source: npm, Fact: CarriedFact{Account: ptr("colord-release")}},
			{Kind: CarriedSignalKindProvenanceGone, Seen: "2026-12-01", Source: npm, Fact: CarriedFact{Attested: ptr(false)}},
		}, Reason: "Attested from the same repository."},
		{Kind: Signal, Subject: "zope.interface@7.2", Signals: ptr(1), Facts: &[]CarriedSignal{
			{Kind: CarriedSignalKindNewPublisher, Seen: "2026-12-01", Source: SignedSignalSource{Kind: "project", Project: ptr("data-pipeline"), Crossing: ptr("2026-11-24")},
				Fact: CarriedFact{Account: ptr("zi-release"), Role: ptr("Owner"), Others: ptr(1)}},
		}, Reason: "Zope Foundation release manager."},
		{Kind: Signal, Subject: "chokidar@4.0.4", Signals: ptr(4), Facts: &[]CarriedSignal{
			{Kind: CarriedSignalKindProvenanceGone, Seen: "2026-12-01", Source: npm, Fact: CarriedFact{Attested: ptr(true), Repository: ptr("github.com/fork/chokidar")}},
			{Kind: CarriedSignalKindLookAlike, Seen: "2026-12-01", Source: SignedSignalSource{Kind: "popular", List: ptr(list)}, Fact: CarriedFact{Like: ptr("chokidar-cli")}},
			{Kind: CarriedSignalKindNewPackage, Seen: "2026-12-01", Source: npm, Fact: CarriedFact{Created: ptr("2026-11-25T08:00:00Z")}},
			{Kind: CarriedSignalKindInstallScript, Seen: "2026-12-01", Source: npm, Fact: CarriedFact{Script: ptr("postinstall")}},
		}, Reason: "Pulled in by the dev server only."},
		{Kind: Signal, Subject: "axios@1.12.2", Signals: ptr(1), Reason: "Written before the facts were kept."},
		{Kind: Pin, Subject: "colord@2.9.3", From: ptr("2.9.4"), Reason: "Held at the version the earlier account published."},
	}
	if got := rowOf(t, a, idAt(0)).Review.Carried; got == nil || !reflect.DeepEqual(*got, want) {
		t.Errorf("carried %s, want %s", mustJSON(got), mustJSON(want))
	}

	row := rowOf(t, a, idAt(1)).Review
	if row.Carried == nil || row.CarriedMore == nil {
		t.Fatalf("review %s, want a capped list and the count of the rest", mustJSON(row))
	}
	kinds := map[CarriedItemKind]int{}
	for _, c := range *row.Carried {
		kinds[c.Kind]++
	}
	if len(*row.Carried) != 50 || *row.CarriedMore != 13 || kinds[Cve] != 3 || kinds[Signal] != 47 {
		t.Errorf("row carries %v and %d more, want 47 signals, 3 CVEs and 13 more", kinds, *row.CarriedMore)
	}
	if first := (*row.Carried)[0]; first.Subject != "dep-00@1.0.0" {
		t.Errorf("row opens on %s, want the record's first item", first.Subject)
	}
}

func TestKeepsTheContractsVersion1WithTheAuditsNewFieldsOptional(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "api", "import.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var spec struct {
		Info       struct{ Version string }
		Components struct {
			Schemas map[string]struct {
				Required   []string
				Properties map[string]any
			}
		}
	}
	if err := yaml.Unmarshal(b, &spec); err != nil {
		t.Fatal(err)
	}
	if spec.Info.Version != "1" {
		t.Errorf("version %q, want 1", spec.Info.Version)
	}
	for schema, fields := range map[string][]string{"CarriedItem": {"signals", "facts", "from"}, "AuditReview": {"signalsChecked"}} {
		s := spec.Components.Schemas[schema]
		for _, f := range fields {
			if _, ok := s.Properties[f]; !ok {
				t.Errorf("%s has no %s", schema, f)
			}
			if slices.Contains(s.Required, f) {
				t.Errorf("%s requires %s, want it optional", schema, f)
			}
		}
	}
}
