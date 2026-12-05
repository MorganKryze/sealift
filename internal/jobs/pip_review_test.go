package jobs

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/MorganKryze/sealift/archive"
	"github.com/MorganKryze/sealift/internal/piptest"
	"github.com/MorganKryze/sealift/internal/policy"
	"github.com/MorganKryze/sealift/internal/store"
)

// pipReviewResult is a pip analysis compared with a previous crossing:
// django takes a major jump, idna is new and yanked, requests moves inside
// its major, urllib3 keeps a CVE no version fixes, certifi stays, and six
// left the set.
func pipReviewResult() PipResult {
	sealed := time.Date(2026, time.October, 1, 9, 0, 0, 0, time.UTC)
	return PipResult{
		Target:   store.DefaultPipTarget,
		Files:    []string{"requirements.txt"},
		Blocking: []PipBlocking{},
		Warnings: []string{},
		Previous: &PipPreviousCrossing{ProjectID: "data-tools", ProjectName: "Data tools", ExportID: "20261001T090000Z", AnalysisID: "20261001T080000Z", SealedAt: sealed},
		Packages: []PipPackage{
			{Name: "certifi", Version: "2024.8.30", Files: reqTxt, CVEs: []PipFinding{}, Previous: &PipPrevious{Version: "2024.8.30", CVEs: []PipFinding{}}},
			{
				Name: "django", Version: "5.1.4", Files: reqTxt, CVEs: []PipFinding{},
				Previous: &PipPrevious{Version: "4.2.16", MajorJump: true, CVEs: []PipFinding{{ID: "CVE-2024-0001", Severity: "HIGH", FixedVersions: []string{"4.2.17"}}}},
			},
			{Name: "idna", Version: "3.10", Files: reqTxt, CVEs: []PipFinding{}, Yanked: &PipYanked{Reason: "broken metadata"}},
			{
				Name: "requests", Version: "2.32.3", Files: reqTxt,
				CVEs: []PipFinding{{ID: "CVE-2024-47081", Severity: "MEDIUM", FixedVersions: []string{"2.32.4"}}},
				Previous: &PipPrevious{Version: "2.31.0", CVEs: []PipFinding{
					{ID: "CVE-2024-35195", Severity: "MEDIUM", FixedVersions: []string{"2.32.0"}},
					{ID: "CVE-2024-47081", Severity: "MEDIUM", FixedVersions: []string{"2.32.4"}},
				}},
			},
			{
				Name: "urllib3", Version: "1.26.0", Files: reqTxt,
				CVEs:     []PipFinding{{ID: "CVE-2099-0001", Severity: "HIGH", FixedVersions: []string{}}},
				Previous: &PipPrevious{Version: "1.26.0", CVEs: []PipFinding{{ID: "CVE-2099-0001", Severity: "HIGH", FixedVersions: []string{}}}},
			},
		},
		Removed: []PipRemoved{{Name: "six", Version: "1.16.0", CVEs: []PipFinding{{ID: "CVE-2099-0002", Severity: "LOW", FixedVersions: []string{}}}}},
	}
}

// reqTxt names the one file that pins a package.
var reqTxt = []string{"requirements.txt"}

func pipReason(kind ReasonKind, text string, names ...string) Reason {
	return Reason{Kind: kind, Dependencies: names, Text: text}
}

// pipReviewReasons are the three reasons pipReviewResult needs.
func pipReviewReasons() []Reason {
	return []Reason{
		pipReason(MajorJumpReason, "Our tests pass on Django 5.", "django"),
		pipReason(YankedReason, "Only the metadata was wrong.", "idna"),
		pipReason(CVEWithoutFixReason, "The proxy never reaches it.", "urllib3"),
	}
}

// without returns reasons without the one of kind.
func without(reasons []Reason, kind ReasonKind) []Reason {
	var out []Reason
	for _, r := range reasons {
		if r.Kind != kind {
			out = append(out, r)
		}
	}
	return out
}

func TestPipExportAsksAReasonForEachMajorJump(t *testing.T) {
	r := pipReviewResult()
	assertProblems(t, CheckPipReasons(r, pipReviewReasons()), nil)
	assertProblems(t, CheckPipReasons(r, without(pipReviewReasons(), MajorJumpReason)),
		[]string{"django 4.2.16 to 5.1.4 is a major jump and needs a reason"})

	// A move inside the major asks nothing.
	r.Packages[1].Previous.MajorJump = false
	assertProblems(t, CheckPipReasons(r, without(pipReviewReasons(), MajorJumpReason)), nil)
}

func TestPipExportAsksAReasonForEachCVEWithoutFix(t *testing.T) {
	r := pipReviewResult()
	r.Packages[4].CVEs = append(r.Packages[4].CVEs,
		PipFinding{ID: "CVE-2099-0003", Severity: "LOW", FixedVersions: []string{" "}},
		PipFinding{ID: "CVE-2099-0004", Severity: "LOW", FixedVersions: []string{"2.0.0"}},
	)
	assertProblems(t, CheckPipReasons(r, without(pipReviewReasons(), CVEWithoutFixReason)),
		[]string{"urllib3 1.26.0 keeps CVE-2099-0001 and CVE-2099-0003, which no version fixes, and needs a reason"})
	assertProblems(t, CheckPipReasons(r, pipReviewReasons()), nil)

	// A CVE with a fix asks nothing.
	r.Packages[4].CVEs = r.Packages[4].CVEs[2:]
	assertProblems(t, CheckPipReasons(r, without(pipReviewReasons(), CVEWithoutFixReason)), nil)
}

func TestPipExportAsksAReasonForEachYankedRelease(t *testing.T) {
	r := pipReviewResult()
	assertProblems(t, CheckPipReasons(r, without(pipReviewReasons(), YankedReason)),
		[]string{"idna 3.10 is yanked on the index and needs a reason"})

	// A yanked release with no reason from the index asks one all the same.
	r.Packages[0].Yanked = &PipYanked{}
	assertProblems(t, CheckPipReasons(r, pipReviewReasons()),
		[]string{"certifi 2024.8.30 is yanked on the index and needs a reason"})
	both := append(without(pipReviewReasons(), YankedReason), pipReason(YankedReason, "Both were fine.", "certifi", "idna"))
	assertProblems(t, CheckPipReasons(r, both), []string{
		"certifi 2024.8.30 is yanked on the index and needs a reason",
		"idna 3.10 is yanked on the index and needs a reason",
		"reason 3 (yanked) names 2 packages, and a pip reason covers one",
	})
	two := append(pipReviewReasons(), pipReason(YankedReason, "The index kept it once.", "certifi"))
	assertProblems(t, CheckPipReasons(r, two), nil)
}

func TestPipExportRefusesAReasonThatCoversNothingOrRepeats(t *testing.T) {
	r := pipReviewResult()
	for _, tc := range []struct {
		name  string
		extra Reason
		want  string
	}{
		{"a yanked reason for a release the index keeps", pipReason(YankedReason, "In case.", "certifi"), "reason 4 (yanked) covers nothing the set needs: certifi needs no such reason"},
		{"a jump reason for a move inside the major", pipReason(MajorJumpReason, "In case.", "requests"), "reason 4 (major-jump) covers nothing the set needs: requests needs no such reason"},
		{"a CVE reason for a CVE with a fix", pipReason(CVEWithoutFixReason, "In case.", "requests"), "reason 4 (cve-without-fix) covers nothing the set needs: requests needs no such reason"},
		{"a second reason for one package", pipReason(YankedReason, "Again.", "idna"), "reason 4 (yanked) repeats the reason for idna"},
		{"a second reason under another spelling", pipReason(MajorJumpReason, "Again.", "Django"), "reason 4 (major-jump) repeats the reason for django"},
		{"a package the set does not hold", pipReason(YankedReason, "In case.", "evil\u202ename"), "reason 4 (yanked) names a package the analysis does not hold"},
		{"no package", pipReason(YankedReason, "In case."), "reason 4 (yanked) names no package"},
		{"an unknown kind", pipReason("family", "In case.", "idna"), "reason 4 has an unknown kind"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertProblems(t, CheckPipReasons(r, append(pipReviewReasons(), tc.extra)), []string{tc.want})
		})
	}
}

func TestPipExportChecksEachReasonText(t *testing.T) {
	r := pipReviewResult()
	for _, tc := range []struct {
		name, text, want string
	}{
		{"a line separator", "tests pass\u2028on 5", "reason 1 (major-jump): the reason holds a control, line-separating, bidirectional or format character"},
		{"a bidirectional override", "tests pass \u202eon 5", "reason 1 (major-jump): the reason holds a control, line-separating, bidirectional or format character"},
		{"spaces only", "   ", "reason 1 (major-jump): the reason is empty"},
		{"301 characters", strings.Repeat("é", archive.MaxReasonRunes+1), "reason 1 (major-jump): the reason is longer than 300 characters"},
		{"1201 characters before trimming", strings.Repeat(" ", 1199) + "ok", "reason 1 (major-jump): the reason is longer than 1200 characters before trimming"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reasons := pipReviewReasons()
			reasons[0].Text = tc.text
			assertProblems(t, CheckPipReasons(r, reasons), []string{tc.want})
		})
	}
}

func TestPipExportRefusesUnderEachRefuseRuleWhateverTheReasons(t *testing.T) {
	r := pipReviewResult()
	const (
		jump = "review.majorJump is refuse: django 4.2.16 to 5.1.4 is a major jump and cannot cross"
		cve  = "review.cveWithoutFix is refuse: urllib3 1.26.0 keeps CVE-2099-0001, which no version fixes, and cannot cross"
		yank = "review.yanked is refuse: idna 3.10 is yanked on the index and cannot cross"
	)
	reason := policy.AskReason
	for _, tc := range []struct {
		name   string
		policy policy.Review
		want   string
	}{
		{"major jumps", policy.Review{MajorJump: policy.Refuse, CVEWithoutFix: reason, Yanked: reason}, jump},
		{"CVEs without fix", policy.Review{MajorJump: reason, CVEWithoutFix: policy.Refuse, Yanked: reason}, cve},
		{"yanked releases", policy.Review{MajorJump: reason, CVEWithoutFix: reason, Yanked: policy.Refuse}, yank},
		{"all three", policy.Review{MajorJump: policy.Refuse, CVEWithoutFix: policy.Refuse, Yanked: policy.Refuse}, jump + "; " + cve + "; " + yank},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := pipRefusals(r, tc.policy)
			if !errors.Is(err, ErrPipNotExportable) || err.Error() != "jobs: "+tc.want {
				t.Fatalf("pipRefusals = %v, want ErrPipNotExportable saying %q", err, "jobs: "+tc.want)
			}
		})
	}
	if err := pipRefusals(r, policy.DefaultReview()); err != nil {
		t.Errorf("pipRefusals under the default rules = %v, want nil", err)
	}

	t.Run("names at most three packages per rule", func(t *testing.T) {
		r := pipReviewResult()
		for i := range r.Packages {
			r.Packages[i].Yanked = &PipYanked{}
		}
		err := pipRefusals(r, policy.Review{MajorJump: reason, CVEWithoutFix: reason, Yanked: policy.Refuse})
		want := "jobs: review.yanked is refuse: certifi 2024.8.30 is yanked on the index and cannot cross; " +
			"django 5.1.4 is yanked on the index and cannot cross; idna 3.10 is yanked on the index and cannot cross; and 2 more"
		if err == nil || err.Error() != want {
			t.Errorf("pipRefusals = %v, want %q", err, want)
		}
	})

	t.Run("at the queue, with every reason given", func(t *testing.T) {
		f := donePipAnalysis(t, piptest.NewIndex(t))
		res := f.ref.Result
		res.Packages = clonePipPackages(res.Packages)
		res.Packages[1].Yanked = &PipYanked{Reason: "broken"}
		if err := f.st.WriteJSON(filepath.Join(f.ref.Dir, "pip-result.json"), res); err != nil {
			t.Fatal(err)
		}
		f.svc.Review = policy.Review{MajorJump: reason, CVEWithoutFix: reason, Yanked: policy.Refuse}
		reasons := []Reason{pipReason(YankedReason, "We need it.", "idna")}
		_, err := f.svc.QueueExport(f.project.ID, f.ref.ID, ExportRequest{Reasons: reasons})
		if want := "review.yanked is refuse: idna 3.10 is yanked on the index and cannot cross"; !errors.Is(err, ErrPipNotExportable) || !strings.Contains(err.Error(), want) {
			t.Fatalf("QueueExport = %v, want a 409 saying %q", err, want)
		}
		if strings.Contains(err.Error(), "We need it.") {
			t.Errorf("the refusal %q repeats the reason's text", err)
		}
		noExportReserved(t, f.project)
	})
}

// A pip analysis from sealift 0.7.0 recorded no previous crossing and no
// yanked mark, so only its CVEs without fix ask a reason.
func TestPipExportOfA070AnalysisAsksNoJumpOrYankedReason(t *testing.T) {
	r := pipReviewResult()
	r.Previous, r.Removed = nil, nil
	for i := range r.Packages {
		r.Packages[i].Previous, r.Packages[i].Yanked = nil, nil
	}
	assertProblems(t, CheckPipReasons(r, nil),
		[]string{"urllib3 1.26.0 keeps CVE-2099-0001, which no version fixes, and needs a reason"})
	assertProblems(t, CheckPipReasons(r, pipReviewReasons()), []string{
		"reason 1 (major-jump) covers nothing the set needs: django needs no such reason",
		"reason 2 (yanked) covers nothing the set needs: idna needs no such reason",
	})
	if err := pipRefusals(r, policy.Review{MajorJump: policy.Refuse, CVEWithoutFix: policy.AskReason, Yanked: policy.Refuse}); err != nil {
		t.Errorf("pipRefusals = %v, want nil: the analysis records no jump and no yanked release", err)
	}
}

func TestNpmExportRefusesAYankedReason(t *testing.T) {
	r := fixableResult()
	sel := map[string][]string{"express": {"5.1.0"}}
	reasons := []Reason{jumpReason("Our tests pass on 5.", "express"), {Kind: YankedReason, Dependencies: []string{"express"}, Text: "In case."}}
	assertProblems(t, CheckReasons(r, request(sel, reasons...), askReasons()), []string{"reason 2 has an unknown kind"})
}

func TestPipReviewOfCountsBeforeAndAfter(t *testing.T) {
	r := pipReviewResult()
	after := [5]int{0, 1, 1, 0, 0}
	want := archive.Review{
		// django's and requests' earlier CVEs, urllib3's, and six's, which left.
		CVEs: archive.ReviewCVEs{Before: [5]int{0, 2, 2, 1, 0}, After: &after},
		Updates: []archive.ReviewUpdate{
			{Name: "requests", From: "2.31.0", To: "2.32.3", Fixed: [5]int{0, 0, 1, 0, 0}, Left: [5]int{0, 0, 1, 0, 0}},
		},
		Kept: []archive.ReviewKept{},
		Jumps: []archive.ReviewJump{
			{Packages: []archive.ReviewMove{{Name: "django", From: "4.2.16", To: "5.1.4"}}, Reason: "Our tests pass on Django 5."},
		},
		Left: []archive.ReviewCVE{
			{Dependency: "requests", Version: "2.32.3", ID: "CVE-2024-47081", Severity: "MEDIUM", Package: "requests", FixedIn: "2.32.4"},
			{Dependency: "urllib3", Version: "1.26.0", ID: "CVE-2099-0001", Severity: "HIGH", Package: "urllib3", Reason: "The proxy never reaches it."},
		},
		Unchanged: 2,
		Yanked:    []archive.ReviewYanked{{Dependency: "idna", Version: "3.10", IndexReason: "broken metadata", Reason: "Only the metadata was wrong."}},
	}
	reasons := pipReviewReasons()
	reasons[0].Text = "  " + reasons[0].Text + " "
	got := PipReviewOf(r, reasons)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("PipReviewOf =\n%+v\nwant\n%+v", got, want)
	}
	if err := archive.CheckReview(got, archive.Pip); err != nil {
		t.Errorf("CheckReview: %v", err)
	}

	t.Run("with no previous crossing", func(t *testing.T) {
		r := pipReviewResult()
		r.Previous, r.Removed = nil, nil
		for i := range r.Packages {
			r.Packages[i].Previous = nil
		}
		got := PipReviewOf(r, pipReviewReasons()[1:])
		if got.CVEs.After == nil || got.CVEs.Before != *got.CVEs.After || got.CVEs.Before != after {
			t.Errorf("cves = %+v, want before equal to after, %v", got.CVEs, after)
		}
		// No comparison ran, so no package counts as unchanged.
		if len(got.Updates) != 0 || len(got.Jumps) != 0 || got.Unchanged != 0 {
			t.Errorf("updates %v, jumps %v, unchanged %d; want none of each", got.Updates, got.Jumps, got.Unchanged)
		}
	})

	t.Run("with no yanked release", func(t *testing.T) {
		r := pipReviewResult()
		r.Packages[2].Yanked = nil
		if got := PipReviewOf(r, without(pipReviewReasons(), YankedReason)); got.Yanked != nil {
			t.Errorf("yanked = %v, want the list left out", got.Yanked)
		}
	})
}

// A long index reason reaches the review whole: it is the analysis that
// bounds it, and CheckReview that refuses one past the bound.
func TestPipReviewOfKeepsTheIndexReason(t *testing.T) {
	r := pipReviewResult()
	r.Packages[2].Yanked.Reason = strings.Repeat("x", 201)
	got := PipReviewOf(r, pipReviewReasons())
	if len(got.Yanked) != 1 || got.Yanked[0].IndexReason != r.Packages[2].Yanked.Reason {
		t.Fatalf("yanked = %+v, want the index reason as recorded", got.Yanked)
	}
	if err := archive.CheckReview(got, archive.Pip); err == nil || !strings.Contains(err.Error(), "review.yanked[0].indexReason") {
		t.Errorf("CheckReview = %v, want the index reason refused by name", err)
	}
}

func TestPipBlockedRefusalNamesAtMostThreePackages(t *testing.T) {
	r := pipReviewResult()
	r.Packages = nil
	r.Blocking = []PipBlocking{{Name: "a", Version: "1.0"}, {Name: "b", Version: "1.0"}, {Name: "c", Version: "1.0"}, {Name: "d", Version: "1.0"}, {Name: "e", Version: "1.0"}}
	err := pipBlockedRefusal(r)
	if err == nil || !strings.HasSuffix(err.Error(), "c 1.0 and 2 more") || strings.Contains(err.Error(), "d 1.0") {
		t.Errorf("pipBlockedRefusal = %v, want three packages and the 2 more", err)
	}
}

func TestPipReviewOfCountsTwoSpellingsOfAVersionAsUnchanged(t *testing.T) {
	r := pipReviewResult()
	r.Packages[0].Version, r.Packages[0].Previous.Version = "1.0", "1.0.0"
	got := PipReviewOf(r, pipReviewReasons())
	if got.Unchanged != 2 || len(got.Updates) != 1 {
		t.Errorf("unchanged %d, updates %v; want 1.0 and 1.0.0 counted as unchanged", got.Unchanged, got.Updates)
	}
}

func TestPipReviewOfClearsBlankFixingVersions(t *testing.T) {
	r := pipReviewResult()
	r.Packages[4].CVEs[0].FixedVersions = []string{" ", ""}
	got := PipReviewOf(r, pipReviewReasons())
	want := archive.ReviewCVE{Dependency: "urllib3", Version: "1.26.0", ID: "CVE-2099-0001", Severity: "HIGH", Package: "urllib3", Reason: "The proxy never reaches it."}
	if !slices.Contains(got.Left, want) {
		t.Errorf("left = %+v, want %+v", got.Left, want)
	}
}

// pipAddResult is a pip add of httpx, which brings anyio, to a set that
// held urllib3 with a CVE no version fixes, yanked on the index.
func pipAddResult() PipResult {
	return PipResult{
		Target: store.DefaultPipTarget, Files: []string{"requirements.txt"}, Blocking: []PipBlocking{}, Warnings: []string{},
		Packages: []PipPackage{
			{Name: "anyio", Version: "4.7.0", CVEs: []PipFinding{}},
			{Name: "httpx", Version: "0.28.1", CVEs: []PipFinding{{ID: "CVE-2099-0007", Severity: "HIGH", FixedVersions: []string{}}}},
			{Name: "urllib3", Version: "1.26.0", CVEs: []PipFinding{{ID: "CVE-2099-0001", Severity: "HIGH", FixedVersions: []string{}}}, Yanked: &PipYanked{Reason: "broken wheel"}},
		},
		Add: &AddResult{
			Packages: []AddedPackage{
				{Name: "httpx", Version: "0.28.1"},
				{Name: "anyio", Version: "4.7.0", Via: "HTTPX"},
			},
			Peers: []PeerConflict{}, Unchanged: 1, Held: []string{"urllib3@1.26.0"},
		},
	}
}

func TestCheckPipReasonsAsksForAPackageAPipAddNeitherBringsNorHeld(t *testing.T) {
	r := pipAddResult()
	r.Add.Held = []string{"urllib3@1.25.0"}
	got := CheckPipReasons(r, nil)
	if !slices.ContainsFunc(got, func(s string) bool { return strings.HasPrefix(s, "urllib3 1.26.0 keeps CVE-2099-0001") }) {
		t.Errorf("problems = %q, want urllib3 1.26.0's CVE to ask a reason: the project held another version", got)
	}
	if PipReviewOf(r, nil).Unchanged != 0 {
		t.Errorf("unchanged counts urllib3, want only a held name@version counted")
	}
}

func TestPipReviewOfSignsThePackagesAPipAddBrings(t *testing.T) {
	r := pipAddResult()
	reasons := []Reason{pipReason(CVEWithoutFixReason, "Only our own client calls it.", "httpx")}
	got := PipReviewOf(r, reasons)
	want := []archive.ReviewAdded{{Name: "httpx", Version: "0.28.1"}, {Name: "anyio", Version: "4.7.0", Via: "httpx"}}
	if !reflect.DeepEqual(got.Added, want) {
		t.Errorf("added = %+v, want %+v", got.Added, want)
	}
	if err := archive.CheckReview(got, archive.Pip); err != nil {
		t.Errorf("the import would keep this review out: %v", err)
	}
	if got := PipReviewOf(pipReviewResult(), pipReviewReasons()); got.Added != nil {
		t.Errorf("an update's review signs added = %+v, want none", got.Added)
	}
}

func TestCheckPipReasonsAsksReasonsOnlyForWhatAPipAddBrings(t *testing.T) {
	r := pipAddResult()
	if got, want := CheckPipReasons(r, nil), []string{"httpx 0.28.1 keeps CVE-2099-0007, which no version fixes, and needs a reason"}; !slices.Equal(got, want) {
		t.Errorf("problems = %q, want %q: urllib3 was the project's before the add", got, want)
	}
	reasons := []Reason{
		pipReason(CVEWithoutFixReason, "Only our own client calls it.", "httpx"),
		pipReason(YankedReason, "Pinned by the vendor.", "urllib3"),
	}
	if got, want := CheckPipReasons(r, reasons), []string{"reason 2 (yanked) covers nothing the set needs: urllib3 needs no such reason"}; !slices.Equal(got, want) {
		t.Errorf("problems = %q, want %q", got, want)
	}
}

func TestPipRefusalsRefuseAPipAddWhoseSetShipsAHeldPackageTheRuleRefuses(t *testing.T) {
	r := pipAddResult()
	for rule, p := range map[string]policy.Review{
		"review.cveWithoutFix": {MajorJump: policy.AskReason, CVEWithoutFix: policy.Refuse, Yanked: policy.AskReason},
		"review.yanked":        {MajorJump: policy.AskReason, CVEWithoutFix: policy.AskReason, Yanked: policy.Refuse},
	} {
		err := pipRefusals(r, p)
		if err == nil || !strings.Contains(err.Error(), rule+" is refuse: ") || !strings.Contains(err.Error(), "urllib3 1.26.0") {
			t.Errorf("%s: err = %v, want urllib3 refused: the set ships it, held or not", rule, err)
		}
	}
}

func TestPipReviewOfCountsAHeldPackageAsUnchangedWithItsEarlierCVEs(t *testing.T) {
	r := pipAddResult()
	reasons := []Reason{pipReason(CVEWithoutFixReason, "Only our own client calls it.", "httpx")}
	r.Previous = &PipPreviousCrossing{}
	r.Packages[2].Previous = &PipPrevious{Version: "1.26.0", CVEs: []PipFinding{}}
	without := PipReviewOf(r, reasons)
	r.Packages[2].Previous.CVEs = []PipFinding{{ID: "CVE-2099-0001", Severity: "HIGH", FixedVersions: []string{}}}
	got := PipReviewOf(r, reasons)
	if got.Unchanged != 1 || without.Unchanged != 1 {
		t.Errorf("unchanged = %d and %d, want 1: urllib3 was the project's", got.Unchanged, without.Unchanged)
	}
	if got.CVEs.Before[1] != without.CVEs.Before[1]+1 {
		t.Errorf("cves.before = %v, want one high more than %v: urllib3's earlier CVE", got.CVEs.Before, without.CVEs.Before)
	}
	raw, _ := json.Marshal(got)
	if strings.Contains(string(raw), "urllib3") {
		t.Errorf("review = %s, want urllib3 in no list", raw)
	}
}

func TestPipReviewOfSignsTheAddedNameNormalized(t *testing.T) {
	r := pipAddResult()
	r.Add.Packages[0].Name = "HTTPX"
	got := PipReviewOf(r, []Reason{pipReason(CVEWithoutFixReason, "Only our own client calls it.", "httpx")})
	want := []archive.ReviewAdded{{Name: "httpx", Version: "0.28.1"}, {Name: "anyio", Version: "4.7.0", Via: "httpx"}}
	if !reflect.DeepEqual(got.Added, want) {
		t.Errorf("added = %+v, want %+v", got.Added, want)
	}
}

func TestPipAddAsksAReasonForACVEOnAHiddenPackageItShips(t *testing.T) {
	r := pipAddResult()
	r.Packages[0].CVEs = []PipFinding{{ID: "CVE-2099-0077", Severity: "HIGH", FixedVersions: []string{}}}
	reasons := []Reason{pipReason(CVEWithoutFixReason, "Only our own client calls it.", "httpx")}
	if got := CheckPipReasons(r, reasons); !slices.Contains(got, "anyio 4.7.0 keeps CVE-2099-0077, which no version fixes, and needs a reason") {
		t.Errorf("problems = %q, want anyio's CVE asked", got)
	}
	reasons = append(reasons, pipReason(CVEWithoutFixReason, "Unused path.", "anyio"))
	left := PipReviewOf(r, reasons).Left
	if !slices.ContainsFunc(left, func(c archive.ReviewCVE) bool {
		return c.ID == "CVE-2099-0077" && c.Version == "4.7.0" && c.Reason == "Unused path."
	}) {
		t.Errorf("left = %+v, want anyio's CVE with its reason", left)
	}
}

func TestPipAddSignsAPackageTwoProbesShareUnderTheFirstThatHoldsIt(t *testing.T) {
	add := &AddResult{Packages: []AddedPackage{
		{Name: "httpx", Version: "0.28.1"}, {Name: "starlette", Version: "0.41.0"},
		{Name: "anyio", Version: "4.7.0", Via: "httpx", Vias: []string{"HTTPX", "starlette"}},
	}}
	if got := pipAddedOf(add); !slices.Contains(got, archive.ReviewAdded{Name: "anyio", Version: "4.7.0", Via: "httpx"}) {
		t.Errorf("added = %+v, want anyio signed under httpx", got)
	}
}

// pipWithoutResult is pipReviewResult with a pin the index did not hold
// left out of the analysis.
func pipWithoutResult() PipResult {
	r := pipReviewResult()
	r.Without = []MissingDependency{{Name: "pandas", Version: "2.2.3", Registry: "pypi.org", Direct: true}}
	return r
}

func TestPipExportAsksAReasonForALeftOutPin(t *testing.T) {
	r := pipWithoutResult()
	c := pipCheckOf(r, pipReviewReasons())
	if len(c.Needs) == 0 || !reflect.DeepEqual(c.Needs[0], ReasonNeed{Kind: MissingReason, Dependencies: []string{"pandas"}, Version: "2.2.3"}) {
		t.Errorf("needs = %+v, want the left-out pin first", c.Needs)
	}
	assertProblems(t, c.problems, []string{"pandas 2.2.3 is not on pypi.org and needs a reason"})
	assertProblems(t, CheckPipReasons(r, append(pipReviewReasons(), pipReason(MissingReason, "Built from source apart.", "Pandas"))), nil)

	for _, tc := range []struct {
		name  string
		extra []Reason
		want  string
	}{
		{"a pin of the set", []Reason{pipReason(MissingReason, "In case.", "django")}, "reason 5 (missing) covers nothing the set needs: django needs no such reason"},
		{"a second reason", []Reason{pipReason(MissingReason, "Again.", "pandas")}, "reason 5 (missing) repeats the reason for pandas"},
		{"a name the analysis never met", []Reason{pipReason(MissingReason, "In case.", "numpy")}, "reason 5 (missing) names a package the analysis does not hold"},
		{"two pins", []Reason{pipReason(MissingReason, "In case.", "pandas", "numpy")}, "reason 5 (missing) names 2 packages, and a pip reason covers one"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reasons := append(append(pipReviewReasons(), pipReason(MissingReason, "Built from source apart.", "pandas")), tc.extra...)
			assertProblems(t, CheckPipReasons(r, reasons), []string{tc.want})
		})
	}
	if c := pipCheckOf(pipReviewResult(), pipReviewReasons()); slices.ContainsFunc(c.Needs, func(n ReasonNeed) bool { return n.Kind == MissingReason }) {
		t.Errorf("an analysis that leaves nothing out asks %+v", c.Needs)
	}
}

func TestPipReviewOfSignsALeftOutPin(t *testing.T) {
	review := PipReviewOf(pipWithoutResult(), append(pipReviewReasons(), pipReason(MissingReason, " Built from source apart. ", "Pandas")))
	want := []archive.ReviewMissing{{Dependency: "pandas", Version: "2.2.3", Registry: "pypi.org", Reason: "Built from source apart."}}
	if !reflect.DeepEqual(review.Missing, want) {
		t.Errorf("review.missing = %+v, want %+v", review.Missing, want)
	}
	if err := archive.CheckReview(review, archive.Pip); err != nil {
		t.Errorf("the import would keep the review out: %v", err)
	}
	if review := PipReviewOf(pipReviewResult(), pipReviewReasons()); review.Missing != nil {
		t.Errorf("an analysis that leaves nothing out signs %+v", review.Missing)
	}
}

func TestCheckPipReasonsAsksAReasonForASignalledPin(t *testing.T) {
	r := pipReviewResult()
	r.Signals = []Signalled{signalledAt("idna", "3.10", "", NewPackage)}
	c := pipCheckOf(r, pipReviewReasons())
	want := []ReasonNeed{{Kind: SignalReason, Dependencies: []string{"idna@3.10"}, Version: "3.10"}}
	if got := signalNeeds(c); !reflect.DeepEqual(got, want) {
		t.Errorf("needs = %+v, want %+v", got, want)
	}
	if !slices.Contains(c.problems, "idna 3.10 has New package, and needs a reason") {
		t.Errorf("problems = %q, want idna's signal", c.problems)
	}
	c = pipCheckOf(r, append(pipReviewReasons(), signalReason("A new release we read.", "IDNA@3.10")))
	if !c.Ready() {
		t.Errorf("with the reason, problems = %q, want ready", c.problems)
	}
}

func TestCheckPipReasonsAsksNothingForWhatOnlyTheProposedSetHolds(t *testing.T) {
	r := pipReviewResult()
	r.Proposed = &PipProposal{Packages: append(slices.Clone(r.Packages),
		PipPackage{Name: "chardet", Version: "5.2.0", CVEs: []PipFinding{}},
		PipPackage{Name: "idna", Version: "3.11", CVEs: []PipFinding{}})}
	r.Signals = []Signalled{signalledAt("chardet", "5.2.0", "", NewPackage), signalledAt("idna", "3.11", "", NewPackage)}
	r.Signals[1].NotRead = []string{"roles"}
	r.Malicious = []Malicious{
		{Name: "chardet", Version: "5.2.0", ID: "MAL-2026-1", Modified: "2026-12-01T00:00:00Z"},
		{Name: "idna", Version: "3.11", ID: "MAL-2026-2", Modified: "2026-12-01T00:00:00Z"},
	}
	r.SignalsChecked = &SignalsChecked{Day: "2026-12-03", Registry: "pypi.org", OSV: "api.osv.dev"}
	c := pipCheckOf(r, pipReviewReasons())
	if !c.Ready() || len(c.Refusals) != 0 || len(signalNeeds(c)) != 0 {
		t.Errorf("problems = %q, refusals = %q, signal needs = %+v; want the pinned set ready", c.problems, c.Refusals, signalNeeds(c))
	}
	if got := PipReviewOf(r, pipReviewReasons()).Signals; got != nil {
		t.Errorf("review.signals = %+v, want none: the pinned set ships neither package", got)
	}
}

func TestCheckPipReasonsRefusesAPipSelectionThatShipsAListedPackage(t *testing.T) {
	r := pipReviewResult()
	r.Malicious = []Malicious{{Name: "idna", Version: "3.10", ID: "MAL-2026-3", Modified: "2026-12-01T00:00:00Z"}}
	c := pipCheckOf(r, pipReviewReasons())
	want := []string{"OSV malicious packages lists idna 3.10 as MAL-2026-3: change its pin and analyse again"}
	if !slices.Equal(c.Refusals, want) || c.Ready() {
		t.Errorf("refusals = %q, want %q", c.Refusals, want)
	}
	if problems := CheckPipReasons(r, pipReviewReasons()); !slices.Equal(problems, want) {
		t.Errorf("the export's problems = %q, want %q", problems, want)
	}
}

func TestCheckPipReasonsRefusesAnAnalysisThatDroppedSignalledPackages(t *testing.T) {
	r := pipReviewResult()
	r.Signals = []Signalled{signalledAt("idna", "3.10", "", NewPackage)}
	r.SignalsChecked = &SignalsChecked{Day: "2026-12-03", Registry: "pypi.org", OSV: "api.osv.dev", Count: 2}
	reasons := append(pipReviewReasons(), signalReason("A new release we read.", "idna@3.10"))
	want := []string{"the analysis kept 1 of 3 signalled packages, and no reason can cover the rest: split the project and analyse each part"}
	if problems := CheckPipReasons(r, reasons); !slices.Equal(problems, want) {
		t.Errorf("problems = %q, want %q", problems, want)
	}
	if c := pipCheckOf(r, reasons); !slices.Equal(c.Refusals, want) {
		t.Errorf("refusals = %q, want %q", c.Refusals, want)
	}
}

func TestCheckPipReasonsAddsTheSignalledPackagesEachReadDropped(t *testing.T) {
	read := func(count int) *SignalsChecked {
		return &SignalsChecked{Day: "2026-12-03", Registry: "pypi.org", OSV: "api.osv.dev", Count: count}
	}
	for _, tc := range []struct {
		name             string
		analysis, chosen *SignalsChecked
		want             string
	}{
		{"the analysis's read dropped one", read(1), nil, "kept 1 of 2"},
		{"the chosen set's read dropped one", read(0), read(1), "kept 1 of 2"},
		{"both reads dropped some", read(2), read(3), "kept 1 of 6"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := pipReviewResult()
			r.Signals = []Signalled{signalledAt("idna", "3.10", "", NewPackage)}
			r.SignalsChecked, r.chosenChecked = tc.analysis, tc.chosen
			reasons := append(pipReviewReasons(), signalReason("A new release we read.", "idna@3.10"))
			want := []string{"the analysis " + tc.want + " signalled packages, and no reason can cover the rest: split the project and analyse each part"}
			if c := pipCheckOf(r, reasons); !slices.Equal(c.Refusals, want) || c.Ready() {
				t.Errorf("refusals = %q, want %q", c.Refusals, want)
			}
		})
	}
}

func TestPipReviewOfSignsASignalledPin(t *testing.T) {
	r := pipReviewResult()
	r.Signals = []Signalled{signalledAt("IDNA", "3.10", "", NewPackage)}
	r.Signals[0].Path = []string{"Requests"}
	r.Signals[0].Signals[0].Source = Source{Kind: "registry", Host: "pypi.org"}
	r.SignalsChecked = &SignalsChecked{Day: "2026-12-03", Registry: "pypi.org", OSV: "api.osv.dev"}
	reasons := append(pipReviewReasons(), signalReason(" A new release we read. ", "idna@3.10"))
	if c := pipCheckOf(r, reasons); !c.Ready() {
		t.Fatalf("problems = %q, want ready", c.problems)
	}
	review := PipReviewOf(r, reasons)
	want := []archive.ReviewSignalled{{Name: "idna", Version: "3.10", Path: []string{"requests"}, Reason: "A new release we read.", Signals: []archive.ReviewSignal{
		{Kind: "new-package", Seen: "2026-12-03", Source: archive.ReviewSource{Kind: "registry", Host: "pypi.org"}},
	}}}
	if !reflect.DeepEqual(review.Signals, want) {
		t.Errorf("review.signals = %+v, want %+v", review.Signals, want)
	}
	if want := (&archive.ReviewSignalsChecked{Day: "2026-12-03", Registry: "pypi.org", OSV: "api.osv.dev"}); !reflect.DeepEqual(review.SignalsChecked, want) {
		t.Errorf("review.signalsChecked = %+v, want %+v", review.SignalsChecked, want)
	}
	if err := archive.CheckReview(review, archive.Pip); err != nil {
		t.Errorf("the import would keep the review out: %v", err)
	}
}

func TestPipReviewOfSignsAPackageWhoseRolesWereNotReadWithNoReason(t *testing.T) {
	for _, notRead := range []string{"roles", "roles: no earlier record"} {
		r := pipReviewResult()
		r.Signals = []Signalled{{Name: "IDNA", Version: "3.10", Signals: []PackageSignal{}, NotRead: []string{notRead}}}
		r.SignalsChecked = &SignalsChecked{Day: "2026-12-03", Registry: "pypi.org", OSV: "api.osv.dev"}
		reasons := pipReviewReasons()
		if c := pipCheckOf(r, reasons); !c.Ready() {
			t.Fatalf("%s: problems = %q, want ready with no reason asked", notRead, c.problems)
		}
		review := PipReviewOf(r, reasons)
		want := []archive.ReviewSignalled{{Name: "idna", Version: "3.10", Signals: []archive.ReviewSignal{}, NotRead: []string{notRead}}}
		if !reflect.DeepEqual(review.Signals, want) {
			t.Errorf("%s: review.signals = %+v, want %+v", notRead, review.Signals, want)
		}
		if err := archive.CheckReview(review, archive.Pip); err != nil {
			t.Errorf("%s: the import would keep the review out: %v", notRead, err)
		}
	}
}

// rankedReview is a ranked pip analysis on a first crossing, read for a
// chosen set: the files pin django 4.2.16 and requests 2.31.0, the set
// ships django 5.1.4 and requests 2.32.3, and urllib3, which no file
// pins, moves from 1.26.18 to 2.2.3 and keeps a CVE whose fix publishes
// no wheel for the target.
func rankedReview() PipResult {
	pinned := []PipPackage{
		{Name: "django", Version: "4.2.16", Files: reqTxt, CVEs: []PipFinding{{ID: "CVE-2024-0001", Severity: "HIGH", FixedVersions: []string{"4.2.17"}}}},
		{Name: "requests", Version: "2.31.0", Files: reqTxt, CVEs: []PipFinding{{ID: "CVE-2024-35195", Severity: "MEDIUM", FixedVersions: []string{"2.32.0"}}}},
		{Name: "urllib3", Version: "1.26.18", Files: []string{}, CVEs: []PipFinding{}},
	}
	noWheel := PipFinding{ID: "CVE-2099-0005", Severity: "LOW", FixedVersions: []string{"2.2.4"}, NoWheelFix: &PipNoWheelFix{Version: "2.2.4", Publishes: "source-only"}}
	r := PipResult{
		Target: store.DefaultPipTarget, Files: reqTxt, Blocking: []PipBlocking{}, Warnings: []string{},
		Packages: []PipPackage{
			{Name: "django", Version: "5.1.4", Files: reqTxt, CVEs: []PipFinding{}},
			{Name: "requests", Version: "2.32.3", Files: reqTxt, CVEs: []PipFinding{}},
			{Name: "urllib3", Version: "2.2.3", Files: []string{}, CVEs: []PipFinding{noWheel}, Via: []string{"requests"}},
		},
		Pins: []PipPin{
			{Name: "django", Version: "4.2.16", Places: []PipPlace{{File: "requirements.txt", Line: 1}}, Candidates: []PipCandidate{}, Jump: "5.1.4"},
			{Name: "requests", Version: "2.31.0", Places: []PipPlace{{File: "requirements.txt", Line: 2}}, Candidates: []PipCandidate{}},
		},
	}
	r.pinned = pinned
	return r
}

func rankedReasons() []Reason {
	return []Reason{
		pipReason(MajorJumpReason, "Our tests pass on Django 5.", "django"),
		pipReason(CVEWithoutFixReason, "No source build crosses.", "urllib3"),
	}
}

func TestPipReviewAsksAMajorJumpReasonForAPinLeavingTheLineOfThePreviousCrossingsVersion(t *testing.T) {
	r := pipReviewResult()
	// The file pins django 5.0.0 since the last crossing: the jump is
	// counted from what crossed, 4.2.16.
	r.Pins = []PipPin{{Name: "django", Version: "5.0.0", Candidates: []PipCandidate{}}}
	assertProblems(t, CheckPipReasons(r, without(pipReviewReasons(), MajorJumpReason)),
		[]string{"django 4.2.16 to 5.1.4 is a major jump and needs a reason"})
	need := pipCheckOf(r, nil).Needs
	if i := slices.IndexFunc(need, func(n ReasonNeed) bool { return n.Kind == MajorJumpReason }); i < 0 || need[i].From != "4.2.16" {
		t.Errorf("needs = %+v, want a major-jump need from 4.2.16", need)
	}
}

func TestPipReviewAsksAMajorJumpReasonAgainstTheFilesVersionOnAFirstCrossing(t *testing.T) {
	assertProblems(t, CheckPipReasons(rankedReview(), without(rankedReasons(), MajorJumpReason)),
		[]string{"django 4.2.16 to 5.1.4 is a major jump and needs a reason"})
	assertProblems(t, CheckPipReasons(rankedReview(), rankedReasons()), nil)
}

func TestPipReviewAsksNoReasonForAPackagePulledInAcrossItsMajor(t *testing.T) {
	r := pipReviewResult()
	r.Packages = append(r.Packages, PipPackage{
		Name: "zipp", Version: "3.20.0", Files: []string{}, CVEs: []PipFinding{},
		Previous: &PipPrevious{Version: "2.2.0", CVEs: []PipFinding{}, MajorJump: true},
	})
	assertProblems(t, CheckPipReasons(r, pipReviewReasons()), nil)
	if err := pipRefusals(r, policy.Review{MajorJump: policy.Refuse}); err == nil || strings.Contains(err.Error(), "zipp") {
		t.Errorf("pipRefusals = %v, want django refused and zipp, pulled in, left out", err)
	}
}

func TestPipReviewAsksTheNoFixReasonForACVEWithNoFixForTheTarget(t *testing.T) {
	assertProblems(t, CheckPipReasons(rankedReview(), without(rankedReasons(), CVEWithoutFixReason)),
		[]string{"urllib3 2.2.3 keeps CVE-2099-0005, whose fix has no wheel for the target, and needs a reason"})
}

func TestPipReviewRefusesACVEWithNoFixForTheTargetUnderTheRefusePolicy(t *testing.T) {
	err := pipRefusals(rankedReview(), policy.Review{CVEWithoutFix: policy.Refuse})
	want := "review.cveWithoutFix is refuse: urllib3 2.2.3 keeps CVE-2099-0005, whose fix has no wheel for the target, and cannot cross"
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("pipRefusals = %v, want %q", err, want)
	}
}

func TestPipReviewSignsAMovedPinAndAChangedPulledInPackageInUpdates(t *testing.T) {
	got := PipReviewOf(rankedReview(), rankedReasons())
	want := []archive.ReviewUpdate{
		{Name: "requests", From: "2.31.0", To: "2.32.3", Fixed: [5]int{0, 0, 1, 0, 0}},
		{Name: "urllib3", From: "1.26.18", To: "2.2.3", Left: [5]int{0, 0, 0, 1, 0}},
	}
	if !reflect.DeepEqual(got.Updates, want) {
		t.Errorf("updates = %+v, want %+v", got.Updates, want)
	}
	// Before counts the set the files pin; after, the set that ships.
	if after := [5]int{0, 0, 0, 1, 0}; got.CVEs.Before != [5]int{0, 1, 1, 0, 0} || got.CVEs.After == nil || *got.CVEs.After != after {
		t.Errorf("cves = %+v, want before 1 high 1 medium and after 1 low", got.CVEs)
	}
	if err := archive.CheckReview(got, archive.Pip); err != nil {
		t.Errorf("CheckReview: %v", err)
	}
}

func TestPipReviewSignsAPinKeptOnItsLineWithItsJumpInKept(t *testing.T) {
	r := rankedReview()
	r.Packages[0].Version = "4.2.17"
	got := PipReviewOf(r, without(rankedReasons(), MajorJumpReason))
	if want := []archive.ReviewKept{{Name: "django", Version: "4.2.17", Jump: "5.1.4"}}; !reflect.DeepEqual(got.Kept, want) {
		t.Errorf("kept = %+v, want %+v", got.Kept, want)
	}
	if len(got.Jumps) != 0 {
		t.Errorf("jumps = %+v, want none", got.Jumps)
	}
}

func TestPipReviewSignsAPinTakenOutOfItsLineInJumpsWithItsReason(t *testing.T) {
	got := PipReviewOf(rankedReview(), rankedReasons())
	want := []archive.ReviewJump{{Packages: []archive.ReviewMove{{Name: "django", From: "4.2.16", To: "5.1.4"}}, Reason: "Our tests pass on Django 5."}}
	if !reflect.DeepEqual(got.Jumps, want) || len(got.Kept) != 0 {
		t.Errorf("jumps = %+v, kept %+v; want %+v and nothing kept", got.Jumps, got.Kept, want)
	}
}

func TestPipReviewSignsAFixWithNoWheelInLeftWithItsFixingVersion(t *testing.T) {
	got := PipReviewOf(rankedReview(), rankedReasons())
	want := []archive.ReviewCVE{{Dependency: "urllib3", Version: "2.2.3", ID: "CVE-2099-0005", Severity: "LOW", Package: "urllib3", FixedIn: "2.2.4", Reason: "No source build crosses."}}
	if !reflect.DeepEqual(got.Left, want) {
		t.Errorf("left = %+v, want %+v", got.Left, want)
	}
}
