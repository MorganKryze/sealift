package jobs

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/MorganKryze/sealift/archive"
	"github.com/MorganKryze/sealift/internal/policy"
	"github.com/MorganKryze/sealift/internal/report"
	"github.com/MorganKryze/sealift/npm"
	"github.com/MorganKryze/sealift/rank"
)

// reviewResult is an analysis with a lone jump (express), a CVE no version
// fixes (html-minifier), a family (react 19) and a 0.x line (esbuild).
func reviewResult() Result {
	return Result{
		Before: Vector{0, 2, 1, 0, 0},
		Dependencies: []DependencyResult{
			{
				Name: "esbuild", Current: "0.18.0", Vector: Vector{}, CVEs: []CVE{}, Jump: "0.19.0",
				Candidates: []Candidate{{Version: "0.18.2", CVEs: []CVE{}}, {Version: "0.19.0", CVEs: []CVE{}}},
			},
			{
				Name: "express", Current: "4.17.1", Vector: Vector{0, 1, 1, 0, 0}, Jump: "5.1.0",
				CVEs: []CVE{
					{ID: "CVE-2024-0001", Severity: "HIGH", Package: "express@4.17.1", FixedIn: "4.20.0, 5.0.0"},
					{ID: "CVE-2024-0002", Severity: "MEDIUM", Package: "body-parser@1.19.0", FixedIn: "5.0.0"},
				},
				Candidates: []Candidate{
					{Version: "4.20.0", Vector: Vector{0, 0, 1, 1, 0}, CVEs: []CVE{
						{ID: "CVE-2024-0002", Severity: "MEDIUM", Package: "body-parser@1.20.3", FixedIn: "5.0.0"},
						{ID: "CVE-2024-0003", Severity: "LOW", Package: "cookie@0.4.0", FixedIn: "0.7.0"},
					}},
					{Version: "5.1.0", Vector: Vector{}, CVEs: []CVE{}},
				},
			},
			{
				Name: "html-minifier", Current: "4.0.0", Vector: Vector{0, 1, 0, 0, 0},
				CVEs:       []CVE{{ID: "CVE-2022-37620", Severity: "HIGH", Package: "html-minifier@4.0.0", FixedIn: ""}},
				Candidates: []Candidate{{Version: "4.0.1", Vector: Vector{}, CVEs: []CVE{}}},
			},
			{
				Name: "react", Current: "18.3.1", Vector: Vector{}, CVEs: []CVE{}, Jump: "19.2.0", Family: "react 19",
				Candidates: []Candidate{{Version: "19.2.0", CVEs: []CVE{}}},
			},
			{
				Name: "react-dom", Current: "18.3.1", Vector: Vector{}, CVEs: []CVE{}, Jump: "19.2.0", Family: "react 19",
				Candidates: []Candidate{{Version: "19.2.0", CVEs: []CVE{}}},
			},
		},
		Families: []Family{{Name: "react 19", Members: []string{"react", "react-dom"}}},
	}
}

// fixableResult is reviewResult with html-minifier's CVE fixed in 4.0.1, so
// a selection that leaves html-minifier out asks no reason for it.
func fixableResult() Result {
	r := reviewResult()
	r.Dependencies[2].CVEs[0].FixedIn = "4.0.1"
	return r
}

func askReasons() policy.Review { return policy.DefaultReview() }

func request(selection map[string][]string, reasons ...Reason) ExportRequest {
	return ExportRequest{Selection: selection, Reasons: reasons}
}

func jumpReason(text string, deps ...string) Reason {
	return Reason{Kind: MajorJumpReason, Dependencies: deps, Text: text}
}

func cveReason(text string, deps ...string) Reason {
	return Reason{Kind: CVEWithoutFixReason, Dependencies: deps, Text: text}
}

func assertProblems(t *testing.T, got, want []string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("problems:\n got %q\nwant %q", got, want)
	}
}

func TestCheckReasonsAsksForAJump(t *testing.T) {
	r := fixableResult()
	for _, tc := range []struct {
		name      string
		selection map[string][]string
		want      []string
	}{
		{"a major left", map[string][]string{"express": {"5.1.0"}}, []string{"express 4.17.1 to 5.1.0 leaves major 4 and needs a reason"}},
		{"a 0.x minor left", map[string][]string{"esbuild": {"0.19.0"}}, []string{"esbuild 0.18.0 to 0.19.0 leaves line 0.18 and needs a reason"}},
		{"every selected version counts", map[string][]string{"express": {"4.20.0", "5.1.0"}}, []string{"express 4.17.1 to 5.1.0 leaves major 4 and needs a reason"}},
		{"inside the line", map[string][]string{"express": {"4.20.0"}, "esbuild": {"0.18.2"}}, nil},
		{"the dependency not selected", map[string][]string{}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertProblems(t, CheckReasons(r, request(tc.selection), askReasons()), tc.want)
		})
	}

	got := CheckReasons(r, request(map[string][]string{"express": {"5.1.0"}}, jumpReason("Our tests pass on 5.", "express")), askReasons())
	assertProblems(t, got, nil)

	// A jump selected beside a better version inside the line crosses too,
	// so it asks its reason though an install keeps the other version.
	worse := fixableResult()
	worse.Dependencies[1].Candidates[1].Vector = Vector{1, 0, 0, 0, 0}
	worse.Dependencies[1].Candidates[1].CVEs = []CVE{{ID: "CVE-2025-0005", Severity: "CRITICAL", Package: "express@5.1.0", FixedIn: "5.1.1"}}
	assertProblems(t, CheckReasons(worse, request(map[string][]string{"express": {"4.20.0", "5.1.0"}}), askReasons()),
		[]string{"express 4.17.1 to 5.1.0 leaves major 4 and needs a reason"})
}

func TestCheckReasonsAsksForACVEWithoutFix(t *testing.T) {
	r := reviewResult()
	sel := map[string][]string{"html-minifier": {"4.0.0"}}
	assertProblems(t, CheckReasons(r, request(sel), askReasons()),
		[]string{"html-minifier 4.0.0 keeps CVE-2022-37620, which no version fixes, and needs a reason"})

	// A jump reason is not a CVE reason.
	assertProblems(t, CheckReasons(r, request(sel, jumpReason("Templates are ours.", "html-minifier")), askReasons()), []string{
		"html-minifier 4.0.0 keeps CVE-2022-37620, which no version fixes, and needs a reason",
		"reason 1 (major-jump) covers nothing the selection takes",
	})
	assertProblems(t, CheckReasons(r, request(sel, cveReason("Templates are ours.", "html-minifier")), askReasons()), nil)

	// Every such CVE of one dependency asks one reason.
	r.Dependencies[2].CVEs = append(r.Dependencies[2].CVEs, CVE{ID: "CVE-2022-99999", Severity: "LOW", Package: "relateurl@0.2.7"})
	assertProblems(t, CheckReasons(r, request(sel), askReasons()),
		[]string{"html-minifier 4.0.0 keeps CVE-2022-37620 and CVE-2022-99999, which no version fixes, and needs a reason"})
}

func TestCheckReasonsAsksForACVEWithoutFixOnADependencyLeftOut(t *testing.T) {
	r := reviewResult()
	// The project keeps html-minifier 4.0.0 when the selection leaves it out.
	want := []string{"html-minifier 4.0.0 keeps CVE-2022-37620, which no version fixes, and needs a reason"}
	assertProblems(t, CheckReasons(r, request(map[string][]string{"express": {"4.20.0"}}), askReasons()), want)
	assertProblems(t, CheckReasons(r, request(map[string][]string{}), askReasons()), want)
	assertProblems(t, CheckReasons(r, request(map[string][]string{"express": {"4.20.0"}}, cveReason("Templates are ours.", "html-minifier")), askReasons()), nil)
}

func TestCheckReasonsCountsAnUnknownFixAsNone(t *testing.T) {
	r := fixableResult()
	// The bytes an analysis of sealift 0.7.0 wrote for a CVE: no package,
	// no fixing version.
	var old []CVE
	if err := json.Unmarshal([]byte(`[{"id":"CVE-2021-23337","severity":"HIGH"}]`), &old); err != nil {
		t.Fatal(err)
	}
	r.Dependencies[1].CVEs = old
	assertProblems(t, CheckReasons(r, request(map[string][]string{"express": {"4.17.1"}}), askReasons()),
		[]string{"express 4.17.1 keeps CVE-2021-23337, which no version fixes, and needs a reason"})
}

func TestCheckReasonsAsksNothingForAFixInAnotherLine(t *testing.T) {
	r := fixableResult()
	// express 4.17.1 keeps CVE-2024-0002, fixed in 5.0.0 only.
	assertProblems(t, CheckReasons(r, request(map[string][]string{"express": {"4.17.1"}}), askReasons()), nil)
	assertProblems(t, CheckReasons(r, request(map[string][]string{"express": {"4.20.0"}}), askReasons()), nil)
}

func TestCheckReasonsAcceptsOneReasonForAFamily(t *testing.T) {
	r := fixableResult()
	sel := map[string][]string{"react": {"19.2.0"}, "react-dom": {"19.2.0"}}
	assertProblems(t, CheckReasons(r, request(sel), askReasons()), []string{
		"react 18.3.1 to 19.2.0 leaves major 18 and needs a reason",
		"react-dom 18.3.1 to 19.2.0 leaves major 18 and needs a reason",
	})
	assertProblems(t, CheckReasons(r, request(sel, jumpReason("The app moved to React 19.", "react", "react-dom")), askReasons()), nil)
	assertProblems(t, CheckReasons(r, request(sel, jumpReason("The app moved to React 19.", "react")), askReasons()),
		[]string{"react-dom 18.3.1 to 19.2.0 leaves major 18 and needs a reason"})
}

func TestCheckReasonsChecksEachVersionTheArchiveHolds(t *testing.T) {
	r := reviewResult()
	// 4.0.1 carries nothing, yet 4.0.0 crosses beside it with its CVE.
	assertProblems(t, CheckReasons(r, request(map[string][]string{"html-minifier": {"4.0.0", "4.0.1"}}), askReasons()),
		[]string{"html-minifier 4.0.0 keeps CVE-2022-37620, which no version fixes, and needs a reason"})
	assertProblems(t, CheckReasons(r, request(map[string][]string{"html-minifier": {"4.0.1"}}), askReasons()), nil)

	// The other way round: the candidate carries a CVE without fix, the
	// current version none.
	r.Dependencies[2].CVEs, r.Dependencies[2].Vector = []CVE{}, Vector{}
	r.Dependencies[2].Candidates[0].CVEs = []CVE{{ID: "CVE-2025-0001", Severity: "LOW", Package: "html-minifier@4.0.1"}}
	r.Dependencies[2].Candidates[0].Vector = Vector{0, 0, 0, 1, 0}
	assertProblems(t, CheckReasons(r, request(map[string][]string{"html-minifier": {"4.0.0", "4.0.1"}}), askReasons()),
		[]string{"html-minifier 4.0.1 keeps CVE-2025-0001, which no version fixes, and needs a reason"})
}

func TestCheckReasonsCountsTheCurrentVersionBesideACleanOne(t *testing.T) {
	r := reviewResult()
	withTree := ExportRequest{Selection: map[string][]string{"html-minifier": {"4.0.1"}}, IncludeProject: true}
	refuseBoth := policy.Review{MajorJump: policy.Refuse, CVEWithoutFix: policy.Refuse}
	assertProblems(t, CheckReasons(r, withTree, refuseBoth),
		[]string{"review.cveWithoutFix is refuse: html-minifier 4.0.0 keeps CVE-2022-37620, which no version fixes, and cannot cross"})
	assertProblems(t, CheckReasons(r, withTree, askReasons()),
		[]string{"html-minifier 4.0.0 keeps CVE-2022-37620, which no version fixes, and needs a reason"})

	withTree.Reasons = []Reason{cveReason("Templates are ours.", "html-minifier")}
	assertProblems(t, CheckReasons(r, withTree, askReasons()), nil)
	var left []archive.ReviewCVE
	for _, c := range ReviewOf(r, withTree, nil).Left {
		if c.Dependency == "html-minifier" {
			left = append(left, c)
		}
	}
	want := []archive.ReviewCVE{{Dependency: "html-minifier", Version: "4.0.0", ID: "CVE-2022-37620", Severity: "HIGH", Package: "html-minifier", Reason: "Templates are ours."}}
	if !reflect.DeepEqual(left, want) {
		t.Errorf("html-minifier's left =\n %+v\nwant\n %+v", left, want)
	}
}

func TestCheckReasonsNeverRefusesADependencyTheArchiveLeavesOut(t *testing.T) {
	r := reviewResult()
	refuseBoth := policy.Review{MajorJump: policy.Refuse, CVEWithoutFix: policy.Refuse}
	sel := map[string][]string{"esbuild": {"0.18.2"}}
	assertProblems(t, CheckReasons(r, request(sel), refuseBoth),
		[]string{"html-minifier 4.0.0 keeps CVE-2022-37620, which no version fixes, and needs a reason"})
	assertProblems(t, CheckReasons(r, request(sel, cveReason("Templates are ours.", "html-minifier")), refuseBoth), nil)
}

func TestCheckReasonsLeavesOutAnEntryTheSelectionDoesNotHold(t *testing.T) {
	r := Result{Dependencies: []DependencyResult{
		{
			Name: "foo", Current: "1.0.0", Vector: Vector{0, 0, 0, 1, 0},
			CVEs:       []CVE{{ID: "CVE-X", Severity: "LOW", Package: "foo@1.0.0"}},
			Candidates: []Candidate{{Version: "1.0.1", Vector: Vector{0, 0, 0, 1, 0}, CVEs: []CVE{{ID: "CVE-X", Severity: "LOW", Package: "foo@1.0.1"}}}},
		},
		{Name: "foo", Current: "2.0.0", Vector: Vector{}, CVEs: []CVE{}, Candidates: []Candidate{{Version: "2.1.0", CVEs: []CVE{}}}},
	}}
	sel := map[string][]string{"foo": {"2.1.0"}}
	// 2.1.0 belongs to the second entry: the first keeps 1.0.0 in the
	// project, so its CVE asks a reason and the policy never refuses it.
	refuseCVEs := askReasons()
	refuseCVEs.CVEWithoutFix = policy.Refuse
	jump := jumpReason("Both lists move to 2.", "foo")
	assertProblems(t, CheckReasons(r, request(sel, jump), refuseCVEs),
		[]string{"foo 1.0.0 keeps CVE-X, which no version fixes, and needs a reason"})
	withReason := request(sel, jump, cveReason("Only tests load foo 1.", "foo"))
	assertProblems(t, CheckReasons(r, withReason, refuseCVEs), nil)
	got := ReviewOf(r, withReason, nil)
	want := []archive.ReviewCVE{{Dependency: "foo", Version: "1.0.0", ID: "CVE-X", Severity: "LOW", Package: "foo", Reason: "Only tests load foo 1."}}
	if !reflect.DeepEqual(got.Left, want) {
		t.Errorf("left =\n %+v\nwant\n %+v", got.Left, want)
	}
}

func TestCheckReasonsBoundsTheTextInCharacters(t *testing.T) {
	r := fixableResult()
	sel := map[string][]string{"express": {"5.1.0"}}
	for name, text := range map[string]string{
		"1200 characters":            strings.Repeat(" ", 1198) + "ok",
		"1200 multi-byte characters": strings.Repeat(" ", 1100) + strings.Repeat("é", 100),
	} {
		t.Run(name, func(t *testing.T) {
			assertProblems(t, CheckReasons(r, request(sel, jumpReason(text, "express")), askReasons()), nil)
		})
	}
	assertProblems(t, CheckReasons(r, request(sel, jumpReason(strings.Repeat(" ", 1199)+"ok", "express")), askReasons()),
		[]string{"reason 1 (major-jump): the reason is longer than 1200 characters before trimming"})
}

func TestCheckReasonsRefusesWhatThePolicyRefuses(t *testing.T) {
	r := reviewResult()
	sel := map[string][]string{"express": {"5.1.0"}, "html-minifier": {"4.0.0"}}
	reasons := []Reason{jumpReason("Our tests pass on 5.", "express"), cveReason("Templates are ours.", "html-minifier")}

	refuseBoth := policy.Review{MajorJump: policy.Refuse, CVEWithoutFix: policy.Refuse}
	assertProblems(t, CheckReasons(r, request(sel, reasons...), refuseBoth), []string{
		"review.majorJump is refuse: express 4.17.1 to 5.1.0 cannot cross",
		"review.cveWithoutFix is refuse: html-minifier 4.0.0 keeps CVE-2022-37620, which no version fixes, and cannot cross",
	})

	refuseJumps := policy.Review{MajorJump: policy.Refuse, CVEWithoutFix: policy.AskReason}
	assertProblems(t, CheckReasons(r, request(sel, reasons...), refuseJumps),
		[]string{"review.majorJump is refuse: express 4.17.1 to 5.1.0 cannot cross"})

	refuseCVEs := policy.Review{MajorJump: policy.AskReason, CVEWithoutFix: policy.Refuse}
	assertProblems(t, CheckReasons(r, request(sel, reasons...), refuseCVEs),
		[]string{"review.cveWithoutFix is refuse: html-minifier 4.0.0 keeps CVE-2022-37620, which no version fixes, and cannot cross"})
}

func TestCheckReasonsRefusesAReasonThatCoversNothing(t *testing.T) {
	r := fixableResult()
	for _, tc := range []struct {
		name      string
		selection map[string][]string
		reasons   []Reason
		want      []string
	}{
		{
			"a jump reason for a version inside the line",
			map[string][]string{"express": {"4.20.0"}},
			[]Reason{jumpReason("In case it helps.", "express")},
			[]string{"reason 1 (major-jump) covers nothing the selection takes"},
		},
		{
			"a CVE reason for a dependency whose CVEs have a fix",
			map[string][]string{"express": {"4.17.1"}},
			[]Reason{cveReason("In case it helps.", "express")},
			[]string{"reason 1 (cve-without-fix) covers nothing the selection takes"},
		},
		{
			"a reason for a dependency left out of the selection",
			map[string][]string{"express": {"5.1.0"}},
			[]Reason{jumpReason("Our tests pass on 5.", "express"), jumpReason("Moving on.", "react")},
			[]string{"reason 2 (major-jump) covers nothing the selection takes"},
		},
		{
			"a second reason for what the first covers",
			map[string][]string{"express": {"5.1.0"}},
			[]Reason{jumpReason("Our tests pass on 5.", "express"), jumpReason("Again.", "express")},
			[]string{"reason 2 (major-jump) covers nothing the selection takes"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertProblems(t, CheckReasons(r, request(tc.selection, tc.reasons...), askReasons()), tc.want)
		})
	}
}

func TestCheckReasonsRefusesAnUnknownDependency(t *testing.T) {
	r := fixableResult()
	sel := map[string][]string{"express": {"5.1.0"}}
	got := CheckReasons(r, request(sel, jumpReason("Our tests pass on 5.", "express", "evil\u202ename")), askReasons())
	assertProblems(t, got, []string{"reason 1 (major-jump) names a dependency the analysis does not hold"})

	got = CheckReasons(r, request(sel, jumpReason("Our tests pass on 5.", "express"), jumpReason("Nothing named.")), askReasons())
	assertProblems(t, got, []string{"reason 2 (major-jump) names no dependency"})

	got = CheckReasons(r, request(sel, jumpReason("Our tests pass on 5.", "express"), Reason{Kind: "<script>", Dependencies: []string{"express"}, Text: "x"}), askReasons())
	assertProblems(t, got, []string{"reason 2 has an unknown kind"})
}

// A package listed under two dependency kinds reaches the result twice under
// one name; what either entry asks, the name asks.
func TestCheckReasonsAsksForANameListedTwice(t *testing.T) {
	r := Result{Dependencies: []DependencyResult{
		{Name: "foo", Current: "1.0.0", Vector: Vector{}, CVEs: []CVE{}, Candidates: []Candidate{{Version: "2.1.0", CVEs: []CVE{}}}},
		{Name: "foo", Current: "2.0.0", Vector: Vector{}, CVEs: []CVE{}, Candidates: []Candidate{{Version: "2.1.0", CVEs: []CVE{}}}},
	}}
	sel := map[string][]string{"foo": {"2.1.0"}}
	assertProblems(t, CheckReasons(r, request(sel), askReasons()), []string{"foo 1.0.0 to 2.1.0 leaves major 1 and needs a reason"})
	assertProblems(t, CheckReasons(r, request(sel, jumpReason("Both lists move to 2.", "foo")), askReasons()), nil)

	r = Result{Dependencies: []DependencyResult{
		{Name: "foo", Current: "1.0.0", Vector: Vector{0, 0, 0, 1, 0}, CVEs: []CVE{{ID: "CVE-2025-0009", Severity: "LOW", Package: "foo@1.0.0"}}, Candidates: []Candidate{}},
		{Name: "foo", Current: "1.0.0", Vector: Vector{}, CVEs: []CVE{}, Candidates: []Candidate{}},
	}}
	sel = map[string][]string{"foo": {"1.0.0"}}
	assertProblems(t, CheckReasons(r, request(sel), askReasons()), []string{"foo 1.0.0 keeps CVE-2025-0009, which no version fixes, and needs a reason"})
	assertProblems(t, CheckReasons(r, request(sel, cveReason("Only our build calls foo.", "foo")), askReasons()), nil)
}

func TestExportChecksReasonsByTheImportsRule(t *testing.T) {
	r := fixableResult()
	sel := map[string][]string{"express": {"5.1.0"}}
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
			got := CheckReasons(r, request(sel, jumpReason(tc.text, "express")), askReasons())
			assertProblems(t, got, []string{tc.want})
		})
	}
}

// reviewSelection takes express inside its line, the react family out of
// its line, html-minifier with its CVE, and leaves esbuild alone.
func reviewSelection() (map[string][]string, []Reason) {
	return map[string][]string{
		"express":       {"4.20.0"},
		"html-minifier": {"4.0.0"},
		"react":         {"19.2.0"},
		"react-dom":     {"19.2.0"},
	}, []Reason{
		jumpReason("The app moved to React 19.", "react", "react-dom"),
		cveReason("Templates are ours.", "html-minifier"),
	}
}

func TestReviewOfCountsFixedAndLeft(t *testing.T) {
	r := reviewResult()
	sel, reasons := reviewSelection()
	if problems := CheckReasons(r, request(sel, reasons...), askReasons()); len(problems) > 0 {
		t.Fatalf("the selection should pass: %q", problems)
	}
	projected := rank.Vector{0, 1, 1, 1, 0}
	got := ReviewOf(r, request(sel, reasons...), &projected)

	if got.CVEs.Before != [5]int{0, 2, 1, 0, 0} {
		t.Errorf("cves.before = %v, want the analysis' before", got.CVEs.Before)
	}
	if got.CVEs.After == nil || *got.CVEs.After != [5]int(projected) {
		t.Errorf("cves.after = %v, want the projected %v", got.CVEs.After, projected)
	}
	wantUpdates := []archive.ReviewUpdate{{Name: "express", From: "4.17.1", To: "4.20.0", Fixed: [5]int{0, 1, 0, 0, 0}, Left: [5]int{0, 0, 1, 1, 0}}}
	if !reflect.DeepEqual(got.Updates, wantUpdates) {
		t.Errorf("updates = %+v, want %+v", got.Updates, wantUpdates)
	}
	wantKept := []archive.ReviewKept{
		{Name: "esbuild", Version: "0.18.0", Jump: "0.19.0"},
		{Name: "express", Version: "4.20.0", Jump: "5.1.0"},
	}
	if !reflect.DeepEqual(got.Kept, wantKept) {
		t.Errorf("kept = %+v, want %+v", got.Kept, wantKept)
	}
	// html-minifier stays at its version with nothing to jump to.
	if got.Unchanged != 1 {
		t.Errorf("unchanged = %d, want 1", got.Unchanged)
	}
	if err := archive.CheckReview(got, archive.NPM); err != nil {
		t.Errorf("the import would keep this review out: %v", err)
	}
}

func TestReviewOfListsTheKeptVersionsCVEs(t *testing.T) {
	r := reviewResult()
	sel, reasons := reviewSelection()
	got := ReviewOf(r, request(sel, reasons...), nil)
	want := []archive.ReviewCVE{
		{Dependency: "express", Version: "4.20.0", ID: "CVE-2024-0002", Severity: "MEDIUM", Package: "body-parser", FixedIn: "5.0.0"},
		{Dependency: "express", Version: "4.20.0", ID: "CVE-2024-0003", Severity: "LOW", Package: "cookie", FixedIn: "0.7.0"},
		{Dependency: "html-minifier", Version: "4.0.0", ID: "CVE-2022-37620", Severity: "HIGH", Package: "html-minifier", Reason: "Templates are ours."},
	}
	if !reflect.DeepEqual(got.Left, want) {
		t.Errorf("left =\n %+v\nwant\n %+v", got.Left, want)
	}

	// A dependency left out of the selection keeps its current version's
	// CVEs, with the reason given for those no version fixes. A 0.7.0 CVE
	// keeps an empty package and counts as one without fix.
	r.Dependencies[1].CVEs = []CVE{{ID: "CVE-2021-23337", Severity: "HIGH"}}
	sel = map[string][]string{"react": {"19.2.0"}, "react-dom": {"19.2.0"}}
	reasons = append(reasons, cveReason("Only our server parses bodies.", "express"))
	if problems := CheckReasons(r, request(sel, reasons...), askReasons()); len(problems) > 0 {
		t.Fatalf("the selection should pass: %q", problems)
	}
	got = ReviewOf(r, request(sel, reasons...), nil)
	want = []archive.ReviewCVE{
		{Dependency: "express", Version: "4.17.1", ID: "CVE-2021-23337", Severity: "HIGH", Reason: "Only our server parses bodies."},
		{Dependency: "html-minifier", Version: "4.0.0", ID: "CVE-2022-37620", Severity: "HIGH", Package: "html-minifier", Reason: "Templates are ours."},
	}
	if !reflect.DeepEqual(got.Left, want) {
		t.Errorf("left without a selection =\n %+v\nwant\n %+v", got.Left, want)
	}
}

func TestReviewOfNamesTheFamilyOfAJump(t *testing.T) {
	r := reviewResult()
	sel, reasons := reviewSelection()
	sel["esbuild"] = []string{"0.19.0"}
	reasons = append(reasons, jumpReason("The bundle builds on 0.19.", "esbuild"))
	if problems := CheckReasons(r, request(sel, reasons...), askReasons()); len(problems) > 0 {
		t.Fatalf("the selection should pass: %q", problems)
	}
	got := ReviewOf(r, request(sel, reasons...), nil)
	want := []archive.ReviewJump{
		{Packages: []archive.ReviewMove{{Name: "esbuild", From: "0.18.0", To: "0.19.0"}}, Reason: "The bundle builds on 0.19."},
		{
			Family: "react 19",
			Packages: []archive.ReviewMove{
				{Name: "react", From: "18.3.1", To: "19.2.0"},
				{Name: "react-dom", From: "18.3.1", To: "19.2.0"},
			},
			Reason: "The app moved to React 19.",
		},
	}
	if !reflect.DeepEqual(got.Jumps, want) {
		t.Errorf("jumps =\n %+v\nwant\n %+v", got.Jumps, want)
	}
	for _, k := range got.Kept {
		if k.Name == "esbuild" {
			t.Errorf("kept lists esbuild, which jumps")
		}
	}
	if err := archive.CheckReview(got, archive.NPM); err != nil {
		t.Errorf("the import would keep this review out: %v", err)
	}
}

func TestReviewOfKeepsEachReasonGivenForPartOfAFamily(t *testing.T) {
	r := reviewResult()
	// html-minifier takes its clean version, so the selection asks nothing
	// beyond the family.
	sel := map[string][]string{"react": {"19.2.0"}, "react-dom": {"19.2.0"}, "html-minifier": {"4.0.1"}}
	reasons := []Reason{
		jumpReason("The app moved to React 19.", "react"),
		jumpReason("The renderer follows React.", "react-dom"),
	}
	if problems := CheckReasons(r, request(sel, reasons...), askReasons()); len(problems) > 0 {
		t.Fatalf("the selection should pass: %q", problems)
	}
	got := ReviewOf(r, request(sel, reasons...), nil)
	want := []archive.ReviewJump{
		{Family: "react 19", Packages: []archive.ReviewMove{{Name: "react", From: "18.3.1", To: "19.2.0"}}, Reason: "The app moved to React 19."},
		{Family: "react 19", Packages: []archive.ReviewMove{{Name: "react-dom", From: "18.3.1", To: "19.2.0"}}, Reason: "The renderer follows React."},
	}
	if !reflect.DeepEqual(got.Jumps, want) {
		t.Errorf("jumps =\n %+v\nwant\n %+v", got.Jumps, want)
	}
}

func TestReviewOfSignsTheTrimmedReason(t *testing.T) {
	r := reviewResult()
	sel := map[string][]string{"react": {"19.2.0"}, "react-dom": {"19.2.0"}, "html-minifier": {"4.0.1"}}
	reasons := []Reason{jumpReason("  The app moved to React 19.  ", "react", "react-dom")}
	if problems := CheckReasons(r, request(sel, reasons...), askReasons()); len(problems) > 0 {
		t.Fatalf("the selection should pass: %q", problems)
	}
	got := ReviewOf(r, request(sel, reasons...), nil)
	if len(got.Jumps) != 1 || got.Jumps[0].Reason != "The app moved to React 19." {
		t.Errorf("jumps = %+v, want one with the trimmed reason", got.Jumps)
	}
}

func TestReviewOfLeavesAfterOutWithoutAProjectScan(t *testing.T) {
	sel, reasons := reviewSelection()
	got := ReviewOf(reviewResult(), request(sel, reasons...), nil)
	if got.CVEs.After != nil {
		t.Errorf("cves.after = %v, want none without a project scan", *got.CVEs.After)
	}
	data, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), `"after"`) {
		t.Errorf("the review holds an after key: %s", data)
	}
}

// A Trivy fixedIn past the import's 256-byte bound would make the import
// keep the review out: the signed one stops at the last whole version.
func TestReviewOfShortensALongFixedInAtAVersion(t *testing.T) {
	var versions []string
	for i := 0; len(strings.Join(versions, ", ")) < 300; i++ {
		versions = append(versions, fmt.Sprintf("4.%d.%d", i, 100+i))
	}
	long := strings.Join(versions, ", ")
	r := reviewResult()
	r.Dependencies[1].Candidates[0].CVEs[0].FixedIn = long
	sel, reasons := reviewSelection()
	got := ReviewOf(r, request(sel, reasons...), nil)
	fixedIn := got.Left[0].FixedIn
	if len(fixedIn) > 256 || len(fixedIn) == 0 {
		t.Fatalf("fixedIn is %d bytes, want 1 to 256 (from %d)", len(fixedIn), len(long))
	}
	if !strings.HasPrefix(long, fixedIn) || !strings.HasPrefix(long[len(fixedIn):], ", ") {
		t.Errorf("fixedIn %q does not stop at a version boundary of %q", fixedIn, long)
	}
	if err := archive.CheckReview(got, archive.NPM); err != nil {
		t.Errorf("the import would keep this review out: %v", err)
	}
}

func TestShortFixedInCutsALoneLongVersionOnARune(t *testing.T) {
	long := strings.Repeat("é", 200)
	got := shortFixedIn(long)
	if len(got) > 256 || !utf8.ValidString(got) || !strings.HasPrefix(long, got) {
		t.Errorf("shortFixedIn = %d bytes, valid %v, want a valid prefix of at most 256 bytes", len(got), utf8.ValidString(got))
	}
	if short := "4.0.1, 5.0.0"; shortFixedIn(short) != short {
		t.Errorf("shortFixedIn changed %q", short)
	}
}

// A name listed under two dependency kinds at the same version has two
// entries: review.left lists each of its CVEs once.
func TestReviewOfListsACVEOfANameListedTwiceOnce(t *testing.T) {
	r := reviewResult()
	r.Dependencies = append(r.Dependencies, r.Dependencies[2])
	sel, reasons := reviewSelection()
	got := ReviewOf(r, request(sel, reasons...), nil)
	n := 0
	for _, c := range got.Left {
		if c.ID == "CVE-2022-37620" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("review.left lists CVE-2022-37620 %d times, want once: %+v", n, got.Left)
	}
}

// A reason answers only for the CVEs no version fixes: a fixable CVE of
// the same version carries none.
func TestReviewOfPutsTheReasonOnlyOnCVEsWithoutFix(t *testing.T) {
	r := reviewResult()
	minifier := &r.Dependencies[2]
	minifier.CVEs = append(minifier.CVEs, CVE{ID: "CVE-2023-0004", Severity: "LOW", Package: "html-minifier@4.0.0", FixedIn: "4.0.1"})
	sel, reasons := reviewSelection()
	if problems := CheckReasons(r, request(sel, reasons...), askReasons()); len(problems) > 0 {
		t.Fatalf("the selection should pass: %q", problems)
	}
	got := ReviewOf(r, request(sel, reasons...), nil)
	seen := 0
	for _, c := range got.Left {
		switch c.ID {
		case "CVE-2022-37620":
			seen++
			if c.Reason != "Templates are ours." {
				t.Errorf("the CVE without fix has reason %q, want the one given", c.Reason)
			}
		case "CVE-2023-0004":
			seen++
			if c.Reason != "" {
				t.Errorf("the fixable CVE has reason %q, want none", c.Reason)
			}
		}
	}
	if seen != 2 {
		t.Fatalf("review.left = %+v, want both html-minifier CVEs", got.Left)
	}
}

// withProject is req shipping the project tree, whose lockfile scan holds
// findings.
func withProject(req ExportRequest, findings ...rank.Finding) ExportRequest {
	req.IncludeProject = true
	req.ProjectFindings = findings
	return req
}

func TestCheckReasonsReadsTheProjectScansCVEsWithoutFix(t *testing.T) {
	r := reviewResult()
	// react's own scan found nothing; the lockfile's scan finds one.
	reactCVE := rank.Finding{ID: "CVE-2025-0100", Package: "react", Version: "18.3.1", Severity: rank.High}
	// body-parser sits under express, which the analysis already knows.
	transitive := rank.Finding{ID: "CVE-2025-0200", Package: "body-parser", Version: "1.19.0", Severity: rank.Low}
	minifier := cveReason("Templates are ours.", "html-minifier")
	req := withProject(request(map[string][]string{}, minifier), reactCVE, transitive)

	assertProblems(t, CheckReasons(r, req, askReasons()), []string{
		"express 4.17.1 keeps CVE-2025-0200, which no version fixes, and needs a reason",
		"react 18.3.1 keeps CVE-2025-0100, which no version fixes, and needs a reason",
	})

	refuse := askReasons()
	refuse.CVEWithoutFix = policy.Refuse
	got := CheckReasons(r, req, refuse)
	for _, want := range []string{
		"review.cveWithoutFix is refuse: express 4.17.1 keeps CVE-2025-0200, which no version fixes, and cannot cross",
		"review.cveWithoutFix is refuse: react 18.3.1 keeps CVE-2025-0100, which no version fixes, and cannot cross",
	} {
		if !slices.Contains(got, want) {
			t.Errorf("under refuse, problems = %q, want %q", got, want)
		}
	}

	req.Reasons = append(req.Reasons, cveReason("Only the admin page renders it.", "react"), cveReason("Bodies come from us.", "express"))
	if problems := CheckReasons(r, req, askReasons()); len(problems) > 0 {
		t.Fatalf("with every reason, problems = %q", problems)
	}
	left := ReviewOf(r, req, nil).Left
	if !slices.ContainsFunc(left, func(c archive.ReviewCVE) bool {
		return c.Dependency == "react" && c.ID == "CVE-2025-0100" && c.Reason == "Only the admin page renders it."
	}) {
		t.Errorf("review.left = %+v, want react's project CVE with its reason", left)
	}
}

// A package of the lockfile no dependency's scan names still holds a CVE
// that ships: refuse refuses it.
func TestCheckReasonsRefusesAProjectCVENoDependencyNames(t *testing.T) {
	r := reviewResult()
	refuse := askReasons()
	refuse.CVEWithoutFix = policy.Refuse
	req := withProject(request(map[string][]string{}), rank.Finding{ID: "CVE-2025-0300", Package: "qs", Version: "6.0.0", Severity: rank.High})
	want := "the project tree keeps qs 6.0.0 with CVE-2025-0300, which no version fixes, and no direct dependency's tree in the lockfile holds it, so it cannot cross"
	for _, p := range []policy.Review{refuse, askReasons()} {
		if got := CheckReasons(r, req, p); !slices.Contains(got, want) {
			t.Errorf("under %s, problems = %q, want %q", p.CVEWithoutFix, got, want)
		}
	}
}

// qs sits in the lockfile under express only, and express's own scan never
// names it: its CVE without a fix asks express a reason, and review.left
// lists it under express with qs named.
func TestCheckReasonsPlacesAnUnnamedLockfileCVEUnderItsDirectDependency(t *testing.T) {
	r := reviewResult()
	noFix := rank.Finding{ID: "CVE-2025-0300", Package: "qs", Version: "6.0.0", Severity: rank.High}
	fixed := rank.Finding{ID: "CVE-2025-0301", Package: "qs", Version: "6.0.0", Severity: rank.Medium, FixedVersion: "6.2.0"}
	req := withProject(request(map[string][]string{}), noFix, fixed)
	req.ProjectHolders = map[string][]string{"qs@6.0.0": {"express"}}

	req.Reasons = []Reason{cveReason("Templates are ours.", "html-minifier")}
	assertProblems(t, CheckReasons(r, req, askReasons()), []string{
		"express 4.17.1 keeps CVE-2025-0300, which no version fixes, and needs a reason",
	})
	refuse := askReasons()
	refuse.CVEWithoutFix = policy.Refuse
	if got := CheckReasons(r, req, refuse); !slices.ContainsFunc(got, func(p string) bool {
		return strings.HasPrefix(p, "review.cveWithoutFix is refuse: express 4.17.1 keeps") && strings.Contains(p, "CVE-2025-0300")
	}) {
		t.Errorf("under refuse, problems = %q, want express refused for CVE-2025-0300", got)
	}

	req.Reasons = append(req.Reasons, cveReason("Bodies come from us.", "express"))
	if problems := CheckReasons(r, req, askReasons()); len(problems) > 0 {
		t.Fatalf("with the reason, problems = %q", problems)
	}
	after := projectedFor(r, req, req.ProjectFindings)
	review := ReviewOf(r, req, &after)
	if !slices.ContainsFunc(review.Left, func(c archive.ReviewCVE) bool {
		return c.Dependency == "express" && c.Version == "4.17.1" && c.ID == "CVE-2025-0300" && c.Package == "qs" && c.Reason == "Bodies come from us."
	}) {
		t.Errorf("review.left = %+v, want CVE-2025-0300 under express, package qs, with the reason", review.Left)
	}
	ids := map[string]bool{}
	for _, c := range review.Left {
		ids[c.ID] = true
	}
	total := 0
	for _, n := range *review.CVEs.After {
		total += n
	}
	if total != len(ids) {
		t.Errorf("cves.after counts %d, review.left lists %d ids: %+v", total, len(ids), review.Left)
	}
	if err := archive.CheckReview(review, archive.NPM); err != nil {
		t.Errorf("the import would keep this review out: %v", err)
	}
}

// A package two direct dependencies reach asks both a reason.
func TestCheckReasonsAsksEveryDirectDependencyThatReachesALockfileCVE(t *testing.T) {
	r := reviewResult()
	req := withProject(request(map[string][]string{}), rank.Finding{ID: "CVE-2025-0300", Package: "qs", Version: "6.0.0", Severity: rank.High})
	req.ProjectHolders = map[string][]string{"qs@6.0.0": {"express", "react"}}
	req.Reasons = []Reason{cveReason("Bodies come from us.", "express"), cveReason("Templates are ours.", "html-minifier")}
	assertProblems(t, CheckReasons(r, req, askReasons()), []string{
		"react 18.3.1 keeps CVE-2025-0300, which no version fixes, and needs a reason",
	})
	req.Reasons = append(req.Reasons, cveReason("Only the admin page renders it.", "react"))
	left := ReviewOf(r, req, nil).Left
	for _, dep := range []string{"express", "react"} {
		if !slices.ContainsFunc(left, func(c archive.ReviewCVE) bool { return c.Dependency == dep && c.ID == "CVE-2025-0300" }) {
			t.Errorf("review.left = %+v, want CVE-2025-0300 under %s", left, dep)
		}
	}
}

// With the project tree, cves.after counts what the lockfile keeps, so it
// agrees with review.left.
func TestProjectedWithTheProjectCountsWhatReviewLeftLists(t *testing.T) {
	r := fixableResult()
	sel := map[string][]string{"express": {"4.20.0"}}
	var findings []rank.Finding
	for _, d := range r.Dependencies {
		for _, c := range d.CVEs {
			findings = append(findings, rank.Finding{ID: c.ID, Package: packageName(c.Package), Version: d.Current, Severity: rank.ParseSeverity(c.Severity), FixedVersion: c.FixedIn})
		}
	}
	req := withProject(request(sel), findings...)
	after := projectedFor(r, req, findings)
	ids := map[string]bool{}
	for _, c := range ReviewOf(r, req, &after).Left {
		ids[c.ID] = true
	}
	total := 0
	for _, n := range after {
		total += n
	}
	if total != len(ids) || total == 0 {
		t.Errorf("cves.after counts %d (%v), review.left lists %d ids", total, after, len(ids))
	}
}

func TestReviewOfKeepsAFixedInOfExactly256BytesWhole(t *testing.T) {
	exact := "4.0.1, " + strings.Repeat("9", 256-len("4.0.1, "))
	r := reviewResult()
	r.Dependencies[1].Candidates[0].CVEs[0].FixedIn = exact
	sel, reasons := reviewSelection()
	got := ReviewOf(r, request(sel, reasons...), nil)
	if got.Left[0].FixedIn != exact {
		t.Errorf("fixedIn = %d bytes, want the 256 bytes kept whole", len(got.Left[0].FixedIn))
	}
}

// A separator right after byte 256 means the versions before it fit
// whole: all 256 bytes stay.
func TestShortFixedInKeepsEveryVersionBeforeASeparatorAtTheBound(t *testing.T) {
	head := strings.Repeat("1", 200) + ", " + strings.Repeat("2", 256-202)
	long := head + ", 3.0.0"
	if got := shortFixedIn(long); got != head {
		t.Errorf("shortFixedIn = %d bytes, want the %d bytes before the separator", len(got), len(head))
	}
}

func TestShortFixedInCutsAFixedInOf257Bytes(t *testing.T) {
	long := strings.Repeat("1", 200) + ", " + strings.Repeat("2", 55)
	if got := shortFixedIn(long); got != long[:200] {
		t.Errorf("shortFixedIn = %d bytes, want 200", len(got))
	}
}

// A lockfile copy of a direct dependency at another version is not the
// dependency the project selects from: it asks that dependency nothing.
func TestCheckReasonsPlacesAProjectFindingOnADependencyOnlyAtItsCurrentVersion(t *testing.T) {
	r := reviewResult()
	req := withProject(request(map[string][]string{}), rank.Finding{ID: "CVE-2025-0400", Package: "react", Version: "17.0.2", Severity: rank.High})
	req.ProjectHolders = map[string][]string{"react@17.0.2": {"express"}}
	for _, p := range CheckReasons(r, req, askReasons()) {
		if strings.Contains(p, "react 18.3.1") {
			t.Errorf("problem %q places react 17.0.2 on react 18.3.1", p)
		}
	}
}

// Every lockfile CVE no dependency's scan places needs the lockfile
// walked, with a fix or without; the walk starts from its package alone.
func TestLockKeysToPlaceNamesEveryUnplacedFinding(t *testing.T) {
	r := reviewResult()
	findings := []rank.Finding{
		{ID: "CVE-2025-0300", Package: "qs", Version: "6.0.0"},
		{ID: "CVE-2025-0302", Package: "qs", Version: "6.0.0"},
		{ID: "CVE-2025-0301", Package: "ms", Version: "2.0.0", FixedVersion: "2.1.0"},
		{ID: "CVE-2025-0100", Package: "react", Version: "18.3.1"},
	}
	if got, want := lockKeysToPlace(r, findings), []string{"qs@6.0.0", "ms@2.0.0"}; !slices.Equal(got, want) {
		t.Errorf("lockKeysToPlace = %q, want %q", got, want)
	}
	if got := lockKeysToPlace(r, findings[3:]); len(got) != 0 {
		t.Errorf("with every finding placed, lockKeysToPlace = %q, want none", got)
	}
}

const expressQsLock = `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      express:
        specifier: 4.17.1
        version: 4.17.1
snapshots:
  express@4.17.1:
    dependencies:
      qs: 6.0.0
  qs@6.0.0: {}
`

// A fixable lockfile CVE that no dependency's scan places is counted in
// cves.after, so review.left must list it under the direct dependency the
// lockfile places it under, with its fix, and ask no reason for it.
func TestReviewLeftListsEveryCVEAfterCountsWithTheProject(t *testing.T) {
	r := reviewResult()
	fixed := rank.Finding{ID: "CVE-2025-0301", Package: "qs", Version: "6.0.0", Severity: rank.Medium, FixedVersion: "6.2.0"}
	req := withProject(request(map[string][]string{}), fixed)
	holders, err := npm.LockHolders(strings.NewReader(expressQsLock), lockKeysToPlace(r, req.ProjectFindings))
	if err != nil {
		t.Fatal(err)
	}
	req.ProjectHolders = holders
	req.Reasons = []Reason{cveReason("Templates are ours.", "html-minifier")}
	if problems := CheckReasons(r, req, askReasons()); len(problems) > 0 {
		t.Fatalf("a fixable CVE asked for a reason: %q", problems)
	}
	after := projectedFor(r, req, req.ProjectFindings)
	review := ReviewOf(r, req, &after)
	if !slices.ContainsFunc(review.Left, func(c archive.ReviewCVE) bool {
		return c.Dependency == "express" && c.ID == "CVE-2025-0301" && c.Package == "qs" && c.FixedIn == "6.2.0"
	}) {
		t.Errorf("review.left = %+v, want CVE-2025-0301 under express with fixedIn 6.2.0", review.Left)
	}
	ids := map[string]bool{}
	for _, c := range review.Left {
		ids[c.ID] = true
	}
	total := 0
	for _, n := range *review.CVEs.After {
		total += n
	}
	if total != len(ids) {
		t.Errorf("cves.after counts %d, review.left lists %d ids: %+v", total, len(ids), review.Left)
	}
}

// A holder the analysis does not know, such as a dev dependency it never
// ranked, places nothing: the CVE stays unplaced and cannot cross.
func TestCheckReasonsIgnoresALockfileHolderOutsideTheAnalysis(t *testing.T) {
	r := reviewResult()
	req := withProject(request(map[string][]string{}, cveReason("Templates are ours.", "html-minifier")), rank.Finding{ID: "CVE-2025-0300", Package: "qs", Version: "6.0.0", Severity: rank.High})
	req.ProjectHolders = map[string][]string{"qs@6.0.0": {"ghost"}}
	assertProblems(t, CheckReasons(r, req, askReasons()), []string{
		"the project tree keeps qs 6.0.0 with CVE-2025-0300, which no version fixes, and no direct dependency's tree in the lockfile holds it, so it cannot cross",
	})
}

// A CVE some dependency's own scan places is asked of that dependency
// only, whatever other holders the lockfile names.
func TestCheckReasonsAsksAScanPlacedCVEOfItsDependencyOnly(t *testing.T) {
	r := reviewResult()
	transitive := rank.Finding{ID: "CVE-2025-0200", Package: "body-parser", Version: "1.19.0", Severity: rank.Low}
	req := withProject(request(map[string][]string{}, cveReason("Templates are ours.", "html-minifier")), transitive)
	req.ProjectHolders = map[string][]string{"body-parser@1.19.0": {"express", "react"}}
	assertProblems(t, CheckReasons(r, req, askReasons()), []string{
		"express 4.17.1 keeps CVE-2025-0200, which no version fixes, and needs a reason",
	})
}

// A lockfile CVE with a fix is never counted as unplaced.
func TestCheckReasonsLeavesAFixedUnplacedCVEOut(t *testing.T) {
	r := reviewResult()
	fixed := rank.Finding{ID: "CVE-2025-0301", Package: "qs", Version: "6.0.0", Severity: rank.Medium, FixedVersion: "6.2.0"}
	req := withProject(request(map[string][]string{}, cveReason("Templates are ours.", "html-minifier")), fixed)
	assertProblems(t, CheckReasons(r, req, askReasons()), nil)
}

func TestSignsTheProjectsNameInTheReview(t *testing.T) {
	for name, tc := range map[string]struct{ project, read string }{
		"a name the import reads": {"pdf-renderer", "pdf-renderer"},
		"a name the import drops": {"pdf\u202erenderer", ""},
	} {
		t.Run(name, func(t *testing.T) {
			h := newTestHarness(t)
			analysisDir := filepath.Join(t.TempDir(), "analyses", "20260910T080000Z")
			h.buildAnalysis(analysisDir)
			exportDir := filepath.Join(t.TempDir(), "exports", "20260917T101502Z.tmp")
			exp := reviewedExport(t, h, analysisDir, exportDir, "Only our own build calls the gadget.")
			exp.Project.Name = tc.project
			if err := exp.Run(context.Background(), noopEmit); err != nil {
				t.Fatalf("Run: %v", err)
			}
			assertSigned(t, exportDir, h.store.SigningKey())
			data, err := os.ReadFile(filepath.Join(exportDir, "manifest.json"))
			if err != nil {
				t.Fatal(err)
			}
			var written struct {
				Review struct {
					Project *string `json:"project"`
				} `json:"review"`
			}
			if err := json.Unmarshal(data, &written); err != nil {
				t.Fatal(err)
			}
			if written.Review.Project == nil || *written.Review.Project != tc.project {
				t.Errorf("review.project = %v, want the store's name %q", written.Review.Project, tc.project)
			}
			m, err := archive.ParseManifest(data)
			if err != nil {
				t.Fatalf("ParseManifest: %v", err)
			}
			if m.Review == nil || m.ReviewProblem != "" || m.Review.Project != tc.read {
				t.Errorf("the import read %+v, %q, want the project %q", m.Review, m.ReviewProblem, tc.read)
			}
		})
	}
}

// addReviewResult is an add to a react 19 project: react-beautiful-dnd,
// whose peer range stops at react 18 and which brings css-box-model, new
// to the project, with a CVE no version fixes; and zod, whose tree holds
// minimist, which the project held before the add with a CVE no version
// fixes.
func addReviewResult() Result {
	return Result{
		Dependencies: []DependencyResult{
			{
				Name: "react-beautiful-dnd", Current: "", Best: "13.1.1", Vector: Vector{}, CVEs: []CVE{},
				Candidates: []Candidate{{Version: "13.1.1", CVEs: []CVE{
					{ID: "CVE-2025-1111", Severity: "HIGH", Package: "css-box-model@1.2.1", FixedIn: ""},
				}}},
			},
			{
				Name: "zod", Current: "", Best: "3.23.8", Vector: Vector{}, CVEs: []CVE{},
				Candidates: []Candidate{{Version: "3.23.8", CVEs: []CVE{
					{ID: "CVE-2021-44906", Severity: "CRITICAL", Package: "minimist@1.2.5", FixedIn: ""},
				}}},
			},
		},
		Add: &AddResult{
			Packages: []AddedPackage{
				{Name: "react-beautiful-dnd", Version: "13.1.1"},
				{Name: "zod", Version: "3.23.8"},
				{Name: "css-box-model", Version: "1.2.1", Via: "react-beautiful-dnd", CVEs: []CVE{
					{ID: "CVE-2025-1111", Severity: "HIGH", Package: "css-box-model@1.2.1", FixedIn: ""},
				}},
			},
			Peers: []PeerConflict{{
				Dependency: "react-beautiful-dnd", Version: "13.1.1", Peer: "react",
				Range: "^16.8.5 || ^17.0.0 || ^18.0.0", ProjectVersion: "19.1.0",
			}},
			Unchanged: 4,
			Held:      []string{"minimist@1.2.5"},
		},
	}
}

func peerReason(text string, deps ...string) Reason {
	return Reason{Kind: PeerMismatchReason, Dependencies: deps, Text: text}
}

const (
	dndPeerAsked = "react-beautiful-dnd 13.1.1 does not accept react 19.1.0 as its peer and needs a reason"
	dndCVEAsked  = "react-beautiful-dnd 13.1.1 keeps CVE-2025-1111, which no version fixes, and needs a reason"
)

func TestCheckReasonsAsksAReasonForAPeerConflictAnAddedPackageBrings(t *testing.T) {
	r := addReviewResult()
	sel := map[string][]string{"react-beautiful-dnd": {"13.1.1"}}
	dndCVE := cveReason("Drag handles only.", "react-beautiful-dnd")
	assertProblems(t, CheckReasons(r, request(sel, dndCVE), askReasons()), []string{dndPeerAsked})
	assertProblems(t, CheckReasons(r, request(sel, dndCVE, peerReason("Runs on react 19 in our tests.", "react-beautiful-dnd")), askReasons()), nil)

	// A CVE reason or a jump reason is not a peer reason.
	assertProblems(t, CheckReasons(r, request(sel, dndCVE, jumpReason("Runs on react 19.", "react-beautiful-dnd")), askReasons()), []string{
		dndPeerAsked,
		"reason 2 (major-jump) covers nothing the selection takes",
	})

	// Two conflicts of one package ask one reason.
	r.Add.Peers = append(r.Add.Peers, PeerConflict{Dependency: "react-beautiful-dnd", Version: "13.1.1", Peer: "react-dom", Range: "^18.0.0", ProjectVersion: "19.1.0"})
	assertProblems(t, CheckReasons(r, request(sel, dndCVE), askReasons()), []string{
		dndPeerAsked,
		"react-beautiful-dnd 13.1.1 does not accept react-dom 19.1.0 as its peer and needs a reason",
	})
	assertProblems(t, CheckReasons(r, request(sel, dndCVE, peerReason("Runs on react 19 in our tests.", "react-beautiful-dnd")), askReasons()), nil)
}

func TestCheckReasonsAsksAReasonForACVEWithNoFixAHiddenDependencyNewToTheProjectBrings(t *testing.T) {
	r := addReviewResult()
	sel := map[string][]string{"react-beautiful-dnd": {"13.1.1"}}
	dndPeer := peerReason("Runs on react 19 in our tests.", "react-beautiful-dnd")
	assertProblems(t, CheckReasons(r, request(sel, dndPeer), askReasons()), []string{dndCVEAsked})
	assertProblems(t, CheckReasons(r, request(sel, dndPeer, cveReason("Drag handles only.", "react-beautiful-dnd")), askReasons()), nil)
}

func TestCheckReasonsAsksNoneForAMismatchACVEWithNoFixOrAYankedReleaseTheProjectAlreadyHeld(t *testing.T) {
	r := addReviewResult()
	// zod's tree holds minimist 1.2.5, which the project held before the
	// add, and a conflict on a package the add does not bring.
	r.Add.Peers = append(r.Add.Peers, PeerConflict{Dependency: "legacy-grid", Version: "2.0.0", Peer: "react", Range: "^17.0.0", ProjectVersion: "19.1.0"})
	sel := map[string][]string{"zod": {"3.23.8"}}
	assertProblems(t, CheckReasons(r, request(sel), askReasons()), nil)
	// A reason for what the project held covers nothing.
	assertProblems(t, CheckReasons(r, request(sel, cveReason("Known.", "zod")), askReasons()),
		[]string{"reason 1 (cve-without-fix) covers nothing the selection takes"})
	// An npm add has no yanked release: a yanked reason has an unknown kind.
	assertProblems(t, CheckReasons(r, request(sel, Reason{Kind: YankedReason, Dependencies: []string{"zod"}, Text: "Known."}), askReasons()),
		[]string{"reason 1 has an unknown kind"})
}

func TestCheckReasonsAsksAReasonForACVEWithNoFixOnTheVersionAMoveTakesEvenWhenTheProjectHeldIt(t *testing.T) {
	r := addReviewResult()
	// The add moves lodash to 4.17.21, a version the project already
	// held elsewhere in its tree; the CVE sits on the selected key itself.
	r.Dependencies = append(r.Dependencies, DependencyResult{
		Name: "lodash", Current: "4.17.20", Vector: Vector{}, CVEs: []CVE{},
		Candidates: []Candidate{{Version: "4.17.21", CVEs: []CVE{
			{ID: "CVE-2099-7777", Severity: "HIGH", Package: "lodash@4.17.21", FixedIn: ""},
		}}},
	})
	r.Add.Held = append(r.Add.Held, "lodash@4.17.21")
	sel := map[string][]string{"lodash": {"4.17.21"}}
	assertProblems(t, CheckReasons(r, request(sel), askReasons()), []string{
		"lodash 4.17.21 keeps CVE-2099-7777, which no version fixes, and needs a reason",
	})
	assertProblems(t, CheckReasons(r, request(sel, cveReason("Not reachable.", "lodash")), askReasons()), nil)

	review := ReviewOf(r, request(sel, cveReason("Not reachable.", "lodash")), nil)
	want := archive.ReviewCVE{Dependency: "lodash", Version: "4.17.21", ID: "CVE-2099-7777", Severity: "HIGH", Package: "lodash", Reason: "Not reachable."}
	if !slices.Contains(review.Left, want) {
		t.Errorf("left = %+v, want %+v signed with its reason", review.Left, want)
	}
}

func TestCheckReasonsRefusesAProjectTreeCVEWithNoFixNoDependencyPlacesBesideAnAdd(t *testing.T) {
	r := addReviewResult()
	req := request(map[string][]string{"zod": {"3.23.8"}})
	req.IncludeProject = true
	req.ProjectFindings = []rank.Finding{{ID: "CVE-2021-44906", Package: "minimist", Version: "1.2.5", Severity: rank.Critical}}
	req.ProjectHolders = map[string][]string{"minimist@1.2.5": {"lodash"}}
	assertProblems(t, CheckReasons(r, req, askReasons()), []string{
		"the project tree keeps minimist 1.2.5 with CVE-2021-44906, which no version fixes, and no direct dependency's tree in the lockfile holds it, so it cannot cross",
	})
}

func TestCheckReasonsAsksAMajorJumpReasonForTheMoves(t *testing.T) {
	r := addReviewResult()
	r.Dependencies = append(r.Dependencies,
		DependencyResult{Name: "react", Current: "18.3.1", Vector: Vector{}, CVEs: []CVE{}, Jump: "19.1.0", Family: "react 19", Candidates: []Candidate{{Version: "19.1.0", CVEs: []CVE{}}}},
		DependencyResult{Name: "react-dom", Current: "18.3.1", Vector: Vector{}, CVEs: []CVE{}, Jump: "19.1.0", Family: "react 19", Candidates: []Candidate{{Version: "19.1.0", CVEs: []CVE{}}}},
	)
	r.Families = []Family{{Name: "react 19", Members: []string{"react", "react-dom"}}}
	sel := map[string][]string{"zod": {"3.23.8"}, "react": {"19.1.0"}, "react-dom": {"19.1.0"}}
	assertProblems(t, CheckReasons(r, request(sel), askReasons()), []string{
		"react 18.3.1 to 19.1.0 leaves major 18 and needs a reason",
		"react-dom 18.3.1 to 19.1.0 leaves major 18 and needs a reason",
	})
	assertProblems(t, CheckReasons(r, request(sel, jumpReason("We move to react 19.", "react", "react-dom")), askReasons()), nil)
	assertProblems(t, CheckReasons(r, request(sel, jumpReason("We move to react 19.", "react", "react-dom")), policy.Review{MajorJump: policy.Refuse, CVEWithoutFix: policy.AskReason, PeerMismatch: policy.AskReason}), []string{
		"review.majorJump is refuse: react 18.3.1 to 19.1.0 cannot cross",
		"review.majorJump is refuse: react-dom 18.3.1 to 19.1.0 cannot cross",
	})
}

func TestCheckReasonsAsksAReasonForACVEWithNoFixOnTheVersionAMoveTakes(t *testing.T) {
	r := addReviewResult()
	// A move is no entry of Add.Packages: the version it takes is new to
	// the project all the same.
	r.Dependencies = append(r.Dependencies, DependencyResult{
		Name: "react", Current: "18.3.1", Vector: Vector{}, CVEs: []CVE{}, Jump: "19.1.0",
		Candidates: []Candidate{{Version: "19.1.0", CVEs: []CVE{
			{ID: "CVE-2025-2222", Severity: "MEDIUM", Package: "react@19.1.0", FixedIn: ""},
		}}},
	})
	sel := map[string][]string{"react": {"19.1.0"}}
	jump := jumpReason("We move to react 19.", "react")
	reason := cveReason("No server rendering.", "react")
	assertProblems(t, CheckReasons(r, request(sel, jump), askReasons()),
		[]string{"react 19.1.0 keeps CVE-2025-2222, which no version fixes, and needs a reason"})
	assertProblems(t, CheckReasons(r, request(sel, jump, reason), askReasons()), nil)
	refuse := policy.Review{MajorJump: policy.AskReason, CVEWithoutFix: policy.Refuse, PeerMismatch: policy.AskReason}
	assertProblems(t, CheckReasons(r, request(sel, jump, reason), refuse),
		[]string{"review.cveWithoutFix is refuse: react 19.1.0 keeps CVE-2025-2222, which no version fixes, and cannot cross"})
}

func TestCheckReasonsRefusesAPeerConflictUnderRefuseWhateverItsReasonWithTheFact(t *testing.T) {
	r := addReviewResult()
	sel := map[string][]string{"react-beautiful-dnd": {"13.1.1"}}
	refuse := policy.Review{MajorJump: policy.AskReason, CVEWithoutFix: policy.AskReason, PeerMismatch: policy.Refuse}
	dndCVE := cveReason("Drag handles only.", "react-beautiful-dnd")
	fact := []string{"review.peerMismatch is refuse: no react-beautiful-dnd release accepts react 19.1.0"}
	assertProblems(t, CheckReasons(r, request(sel, dndCVE), refuse), fact)
	assertProblems(t, CheckReasons(r, request(sel, dndCVE, peerReason("Runs on react 19 in our tests.", "react-beautiful-dnd")), refuse), fact)

	// A release that accepts the project's version exists: the fact names
	// the version the add took.
	r.Add.Peers[0].Accepting = "12.2.0"
	assertProblems(t, CheckReasons(r, request(sel, dndCVE), refuse),
		[]string{"review.peerMismatch is refuse: react-beautiful-dnd 13.1.1 does not accept react 19.1.0"})

	// Leaving the package out is the way through.
	assertProblems(t, CheckReasons(r, request(map[string][]string{"zod": {"3.23.8"}}), refuse), nil)
}

func TestCheckReasonsAsksNothingForAPeerConflictOfAVersionTheSelectionLeavesOut(t *testing.T) {
	r := addReviewResult()
	// Each of two versions carries its own conflict; the selection takes
	// 12.2.0 only.
	r.Dependencies[0].Candidates = append(r.Dependencies[0].Candidates, Candidate{Version: "12.2.0", CVEs: []CVE{}})
	r.Add.Peers = append(r.Add.Peers, PeerConflict{Dependency: "react-beautiful-dnd", Version: "12.2.0", Peer: "react-dom", Range: "^16.8.5 || ^17.0.0", ProjectVersion: "19.1.0"})
	// The hidden css-box-model ships with whichever version is taken, and
	// its CVE would ask too; this test reads the peers alone.
	r.Add.Packages = slices.DeleteFunc(r.Add.Packages, func(p AddedPackage) bool { return p.Via != "" })
	sel := map[string][]string{"react-beautiful-dnd": {"12.2.0"}}
	refuse := policy.Review{MajorJump: policy.AskReason, CVEWithoutFix: policy.AskReason, PeerMismatch: policy.Refuse}
	assertProblems(t, CheckReasons(r, request(sel), askReasons()),
		[]string{"react-beautiful-dnd 12.2.0 does not accept react-dom 19.1.0 as its peer and needs a reason"})
	assertProblems(t, CheckReasons(r, request(sel), refuse),
		[]string{"review.peerMismatch is refuse: no react-beautiful-dnd release accepts react-dom 19.1.0"})

	// A version with no conflict of its own asks nothing for another's.
	r.Add.Peers = r.Add.Peers[:1]
	assertProblems(t, CheckReasons(r, request(sel), askReasons()), nil)
	assertProblems(t, CheckReasons(r, request(sel), refuse), nil)
}

func TestCheckReasonsRefusesAPeerReasonThatIsMissingRepeatedOrCoversNothing(t *testing.T) {
	r := addReviewResult()
	dnd := map[string][]string{"react-beautiful-dnd": {"13.1.1"}}
	dndCVE := cveReason("Drag handles only.", "react-beautiful-dnd")
	for _, tc := range []struct {
		name      string
		selection map[string][]string
		reasons   []Reason
		want      []string
	}{
		{"missing", dnd, []Reason{dndCVE}, []string{dndPeerAsked}},
		{
			"repeated", dnd,
			[]Reason{dndCVE, peerReason("Runs on react 19.", "react-beautiful-dnd"), peerReason("Again.", "react-beautiful-dnd")},
			[]string{"reason 3 (peer-mismatch) covers nothing the selection takes"},
		},
		{
			"for a package with no conflict", map[string][]string{"zod": {"3.23.8"}},
			[]Reason{peerReason("Runs on react 19.", "zod")},
			[]string{"reason 1 (peer-mismatch) covers nothing the selection takes"},
		},
		{
			"for a package left out", map[string][]string{"zod": {"3.23.8"}},
			[]Reason{peerReason("Runs on react 19.", "react-beautiful-dnd")},
			[]string{"reason 1 (peer-mismatch) covers nothing the selection takes"},
		},
		{
			"naming two packages", dnd,
			[]Reason{dndCVE, peerReason("Runs on react 19.", "react-beautiful-dnd", "zod")},
			[]string{dndPeerAsked, "reason 2 (peer-mismatch) names 2 packages, and a peer-mismatch reason covers one"},
		},
		{
			"for a package the analysis does not hold", dnd,
			[]Reason{dndCVE, peerReason("Runs on react 19.", "react-beautiful-dnd"), peerReason("Runs on react 19.", "left-pad")},
			[]string{"reason 3 (peer-mismatch) names a dependency the analysis does not hold"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertProblems(t, CheckReasons(r, request(tc.selection, tc.reasons...), askReasons()), tc.want)
		})
	}

	// An update has no peer conflict to cover.
	assertProblems(t, CheckReasons(fixableResult(), request(map[string][]string{"express": {"4.20.0"}}, peerReason("Runs on react 19.", "express")), askReasons()),
		[]string{"reason 1 (peer-mismatch) covers nothing the selection takes"})
}

func TestCheckReasonsReadsAnAddedPackageWithNoCurrentVersionAsNotHeld(t *testing.T) {
	r := addReviewResult()
	sel := map[string][]string{"zod": {"3.23.8"}}
	// zod 3.23.8 is no jump out of a version the project held.
	assertProblems(t, CheckReasons(r, request(sel), policy.Review{MajorJump: policy.Refuse, CVEWithoutFix: policy.AskReason, PeerMismatch: policy.Refuse}), nil)
	req := request(sel)
	req.IncludeProject = true
	assertProblems(t, CheckReasons(r, req, askReasons()), nil)
	// An added package left out of the selection is not kept at a version
	// the project held: it asks nothing.
	assertProblems(t, CheckReasons(r, request(map[string][]string{}), askReasons()), nil)
}

// addMoveResult is addReviewResult with react-dom moved from 18.3.1 to
// 19.1.0, whose peer range asks react 19 while the project holds 18.3.1.
func addMoveResult() Result {
	r := addReviewResult()
	r.Dependencies = append(r.Dependencies, DependencyResult{
		Name: "react-dom", Current: "18.3.1", Vector: Vector{}, CVEs: []CVE{}, Jump: "19.1.0",
		Candidates: []Candidate{{Version: "19.1.0", CVEs: []CVE{}}},
	})
	r.Add.Peers = append(r.Add.Peers, PeerConflict{Dependency: "react-dom", Version: "19.1.0", Peer: "react", Range: "^19.1.0", ProjectVersion: "18.3.1"})
	return r
}

func TestReviewOfSignsThePeerReasonOfTheOneMoveAnAddTakes(t *testing.T) {
	r := addMoveResult()
	req := request(map[string][]string{"react-dom": {"19.1.0"}},
		jumpReason("Major bump.", "react-dom"),
		peerReason("  React follows in the next release.  ", "react-dom"))
	if problems := CheckReasons(r, req, askReasons()); len(problems) > 0 {
		t.Fatalf("the selection should pass: %q", problems)
	}
	got := ReviewOf(r, req, nil)
	wantPeers := []archive.ReviewPeer{{Dependency: "react-dom", Version: "19.1.0", Peer: "react", Range: "^19.1.0", ProjectVersion: "18.3.1", Reason: "React follows in the next release."}}
	if !reflect.DeepEqual(got.Peers, wantPeers) {
		t.Errorf("peers = %+v, want %+v", got.Peers, wantPeers)
	}
	wantJumps := []archive.ReviewJump{{Packages: []archive.ReviewMove{{Name: "react-dom", From: "18.3.1", To: "19.1.0"}}, Reason: "Major bump."}}
	if !reflect.DeepEqual(got.Jumps, wantJumps) {
		t.Errorf("jumps = %+v, want %+v", got.Jumps, wantJumps)
	}
	if err := archive.CheckReview(got, archive.NPM); err != nil {
		t.Errorf("the import would keep this review out: %v", err)
	}
}

func TestReviewOfSignsOnlyWhatTheAddedPackagesBring(t *testing.T) {
	r := addReviewResult()
	req := request(map[string][]string{"react-beautiful-dnd": {"13.1.1"}, "zod": {"3.23.8"}},
		cveReason("Drag handles only.", "react-beautiful-dnd"),
		peerReason("Runs on react 19 in our tests.", "react-beautiful-dnd"))
	if problems := CheckReasons(r, req, askReasons()); len(problems) > 0 {
		t.Fatalf("the selection should pass: %q", problems)
	}
	got := ReviewOf(r, req, nil)
	// An added package leaves no line: it is no jump, update or kept
	// dependency.
	if len(got.Jumps) > 0 || len(got.Updates) > 0 || len(got.Kept) > 0 {
		t.Errorf("jumps = %+v, updates = %+v, kept = %+v, want none", got.Jumps, got.Updates, got.Kept)
	}
	// zod's tree holds minimist 1.2.5, which the project held: the add
	// signs none of its CVEs.
	wantLeft := []archive.ReviewCVE{{Dependency: "react-beautiful-dnd", Version: "13.1.1", ID: "CVE-2025-1111", Severity: "HIGH", Package: "css-box-model", Reason: "Drag handles only."}}
	if !reflect.DeepEqual(got.Left, wantLeft) {
		t.Errorf("left = %+v, want %+v", got.Left, wantLeft)
	}
	wantPeers := []archive.ReviewPeer{{Dependency: "react-beautiful-dnd", Version: "13.1.1", Peer: "react", Range: "^16.8.5 || ^17.0.0 || ^18.0.0", ProjectVersion: "19.1.0", Reason: "Runs on react 19 in our tests."}}
	if !reflect.DeepEqual(got.Peers, wantPeers) {
		t.Errorf("peers = %+v, want %+v", got.Peers, wantPeers)
	}
	if err := archive.CheckReview(got, archive.NPM); err != nil {
		t.Errorf("the import would keep this review out: %v", err)
	}
}

func TestReviewOfSignsTheUnchangedCountTheReviewPageShows(t *testing.T) {
	r := addReviewResult()
	r.Add.Unchanged = 3
	req := request(map[string][]string{"react-beautiful-dnd": {"13.1.1"}, "zod": {"3.23.8"}},
		cveReason("Drag handles only.", "react-beautiful-dnd"),
		peerReason("Runs on react 19 in our tests.", "react-beautiful-dnd"))
	// The Review page reads add.unchanged: the project's packages the add
	// leaves as they were. The signed count is the same figure.
	if got := ReviewOf(r, req, nil).Unchanged; got != r.Add.Unchanged {
		t.Errorf("signed unchanged = %d, want the page's %d", got, r.Add.Unchanged)
	}
}

func TestReviewOfSignsAMoveWithinItsLineAsAnUpdate(t *testing.T) {
	r := addReviewResult()
	r.Dependencies = append(r.Dependencies, DependencyResult{
		Name: "react", Current: "18.2.0", Vector: Vector{}, Best: "18.3.1",
		CVEs:       []CVE{{ID: "CVE-2025-3333", Severity: "LOW", Package: "react@18.2.0", FixedIn: "18.3.1"}},
		Candidates: []Candidate{{Version: "18.3.1", CVEs: []CVE{}}},
	})
	req := request(map[string][]string{"react": {"18.3.1"}})
	if problems := CheckReasons(r, req, askReasons()); len(problems) > 0 {
		t.Fatalf("the selection should pass: %q", problems)
	}
	got := ReviewOf(r, req, nil)
	wantUpdates := []archive.ReviewUpdate{{Name: "react", From: "18.2.0", To: "18.3.1", Fixed: [5]int{0, 0, 0, 1, 0}}}
	if !reflect.DeepEqual(got.Updates, wantUpdates) {
		t.Errorf("updates = %+v, want %+v", got.Updates, wantUpdates)
	}
	if len(got.Jumps) > 0 || len(got.Peers) > 0 || got.Unchanged != r.Add.Unchanged {
		t.Errorf("jumps = %+v, peers = %+v, unchanged = %d, want none and %d unchanged", got.Jumps, got.Peers, got.Unchanged, r.Add.Unchanged)
	}
}

func TestReviewOfFitsAPeerRangeToTheImportsRule(t *testing.T) {
	long := strings.Repeat("^1.0.0 || ", 25) + "^2.0.0" + "..."
	for name, tc := range map[string]struct{ rng, want string }{
		"a range cut by the analysis":  {long, long[:253] + "..."},
		"a range with no-break spaces": {"^16.8.5\u00a0||\u202f^18.0.0\u2028", "^16.8.5 || ^18.0.0 "},
	} {
		t.Run(name, func(t *testing.T) {
			r := addReviewResult()
			r.Add.Peers[0].Range = tc.rng
			req := request(map[string][]string{"react-beautiful-dnd": {"13.1.1"}},
				cveReason("Drag handles only.", "react-beautiful-dnd"),
				peerReason("Runs on react 19 in our tests.", "react-beautiful-dnd"))
			got := ReviewOf(r, req, nil)
			if len(got.Peers) != 1 || got.Peers[0].Range != tc.want {
				t.Fatalf("peers = %+v, want the range %q", got.Peers, tc.want)
			}
			if err := archive.CheckReview(got, archive.NPM); err != nil {
				t.Errorf("the import would keep this review out: %v", err)
			}
		})
	}
}

func TestReviewOfWritesNoPeersIntoAnUpdatesReview(t *testing.T) {
	sel, reasons := reviewSelection()
	data, err := json.Marshal(ReviewOf(reviewResult(), request(sel, reasons...), nil))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), `"peers"`) {
		t.Errorf("review = %s, holds a peers key", data)
	}
}

func TestCheckReasonsAsksAReasonForACVEWithNoFixOnAPackageTheProjectNeverHeld(t *testing.T) {
	r := addReviewResult()
	// The probe resolves foo 1.5.0 under zod, while the project pins foo
	// 1.0.0: foo 1.5.0 is no added package and was never held.
	r.Dependencies[1].Candidates[0].CVEs = append(r.Dependencies[1].Candidates[0].CVEs,
		CVE{ID: "CVE-2025-3333", Severity: "HIGH", Package: "foo@1.5.0", FixedIn: ""})
	r.Add.Held = append(r.Add.Held, "foo@1.0.0")
	sel := map[string][]string{"zod": {"3.23.8"}}
	assertProblems(t, CheckReasons(r, request(sel), askReasons()),
		[]string{"zod 3.23.8 keeps CVE-2025-3333, which no version fixes, and needs a reason"})
	assertProblems(t, CheckReasons(r, request(sel, cveReason("No parser input.", "zod")), askReasons()), nil)
}

func TestCheckReasonsAsksAReasonForEveryCVEWithNoFixWhenTheAddRecordsNoHeldPackages(t *testing.T) {
	r := addReviewResult()
	r.Add.Held = nil
	assertProblems(t, CheckReasons(r, request(map[string][]string{"zod": {"3.23.8"}}), askReasons()),
		[]string{"zod 3.23.8 keeps CVE-2021-44906, which no version fixes, and needs a reason"})
}

func TestCheckReasonsRefusesAHeldCVEWithNoFixInASelectedTreeUnderRefuse(t *testing.T) {
	r := addReviewResult()
	refuse := policy.Review{MajorJump: policy.AskReason, CVEWithoutFix: policy.Refuse, PeerMismatch: policy.AskReason}
	assertProblems(t, CheckReasons(r, request(map[string][]string{"zod": {"3.23.8"}}), refuse),
		[]string{"review.cveWithoutFix is refuse: zod 3.23.8 keeps CVE-2021-44906, which no version fixes, and cannot cross"})
}

// bothAddedSelected selects both packages addReviewResult adds, with the
// reasons they need.
func bothAddedSelected() ExportRequest {
	return request(map[string][]string{"react-beautiful-dnd": {"13.1.1"}, "zod": {"3.23.8"}},
		cveReason("Drag handles only.", "react-beautiful-dnd"),
		peerReason("Runs on react 19 in our tests.", "react-beautiful-dnd"))
}

func TestReviewOfSignsEachPackageTheAddBringsWithTheOneThatBringsAHiddenOne(t *testing.T) {
	r, req := addReviewResult(), bothAddedSelected()
	if problems := CheckReasons(r, req, askReasons()); len(problems) > 0 {
		t.Fatalf("the selection should pass: %q", problems)
	}
	got := ReviewOf(r, req, nil)
	want := []archive.ReviewAdded{
		{Name: "react-beautiful-dnd", Version: "13.1.1"},
		{Name: "zod", Version: "3.23.8"},
		{Name: "css-box-model", Version: "1.2.1", Via: "react-beautiful-dnd"},
	}
	if !reflect.DeepEqual(got.Added, want) {
		t.Errorf("added = %+v, want %+v", got.Added, want)
	}
	if err := archive.CheckReview(got, archive.NPM); err != nil {
		t.Errorf("the import would keep this review out: %v", err)
	}
}

func TestReviewOfSignsEachPeerConflictCarriedWithItsReason(t *testing.T) {
	got := ReviewOf(addReviewResult(), bothAddedSelected(), nil)
	want := []archive.ReviewPeer{{Dependency: "react-beautiful-dnd", Version: "13.1.1", Peer: "react", Range: "^16.8.5 || ^17.0.0 || ^18.0.0", ProjectVersion: "19.1.0", Reason: "Runs on react 19 in our tests."}}
	if !reflect.DeepEqual(got.Peers, want) {
		t.Errorf("peers = %+v, want %+v", got.Peers, want)
	}
}

func TestReviewOfSignsOnePeerReasonOnEachPeerOfItsPackage(t *testing.T) {
	r := addReviewResult()
	r.Add.Peers = append(r.Add.Peers, PeerConflict{Dependency: "react-beautiful-dnd", Version: "13.1.1", Peer: "react-dom", Range: "^16.8.5 || ^17.0.0 || ^18.0.0", ProjectVersion: "19.1.0"})
	req := bothAddedSelected()
	if problems := CheckReasons(r, req, askReasons()); len(problems) > 0 {
		t.Fatalf("one peer reason should cover both peers: %q", problems)
	}
	got := ReviewOf(r, req, nil)
	if len(got.Peers) != 2 {
		t.Fatalf("peers = %+v, want react and react-dom", got.Peers)
	}
	for _, p := range got.Peers {
		if p.Reason != "Runs on react 19 in our tests." {
			t.Errorf("peer %s reason = %q, want the one reason", p.Peer, p.Reason)
		}
	}
}

func TestReviewOfSignsNoneOfARemovedPackageAndWhatOnlyItBrings(t *testing.T) {
	r := addReviewResult()
	req := request(map[string][]string{"zod": {"3.23.8"}})
	if problems := CheckReasons(r, req, askReasons()); len(problems) > 0 {
		t.Fatalf("the selection should pass: %q", problems)
	}
	got := ReviewOf(r, req, nil)
	if want := []archive.ReviewAdded{{Name: "zod", Version: "3.23.8"}}; !reflect.DeepEqual(got.Added, want) {
		t.Errorf("added = %+v, want zod alone: react-beautiful-dnd and css-box-model left with it", got.Added)
	}
	if len(got.Peers) != 0 {
		t.Errorf("peers = %+v, want none once react-beautiful-dnd is out", got.Peers)
	}
}

func TestAddedOfKeepsAHiddenPackageAMoveBringsWhileTheMoveIsTaken(t *testing.T) {
	add := &AddResult{Packages: []AddedPackage{
		{Name: "zod", Version: "3.23.8"},
		{Name: "scheduler", Version: "0.25.0", Via: "react-dom"},
	}}
	got := addedOf(add, map[string][]string{"zod": {"3.23.8"}, "react-dom": {"19.0.0"}})
	if len(got) != 2 || got[1].Via != "react-dom" {
		t.Errorf("added = %+v, want scheduler under the move", got)
	}
	if got := addedOf(add, map[string][]string{"zod": {"3.23.8"}}); len(got) != 1 {
		t.Errorf("added = %+v, want zod alone once the move is out", got)
	}
}

// An analysis may record a hidden package without its via: it is never
// signed as a package the add names.
func TestReviewOfNeverSignsAHiddenPackageWithoutAViaAsNamed(t *testing.T) {
	r := addReviewResult()
	r.Add.Packages = append(r.Add.Packages, AddedPackage{Name: "stray", Version: "1.0.0", Publisher: Publisher{State: notAvailable}, CVEs: []CVE{}})
	for name, sel := range map[string]map[string][]string{
		"with zod":        {"zod": {"3.23.8"}},
		"with zod out":    {"react-beautiful-dnd": {"13.1.1"}},
		"with both taken": bothAddedSelected().Selection,
	} {
		t.Run(name, func(t *testing.T) {
			got := ReviewOf(r, request(sel, bothAddedSelected().Reasons...), nil)
			if slices.ContainsFunc(got.Added, func(a archive.ReviewAdded) bool { return a.Name == "stray" }) {
				t.Errorf("added = %+v, want no stray signed as named", got.Added)
			}
		})
	}
}

// signedAdd writes the manifest of an add's export named project and
// returns it as the import reads it.
func signedAdd(t *testing.T, project string) (report.Manifest, []byte) {
	t.Helper()
	h := newTestHarness(t)
	analysisDir := filepath.Join(t.TempDir(), "analyses", "20260910T080000Z")
	h.buildAnalysis(analysisDir)
	exportDir := filepath.Join(t.TempDir(), "exports", "20260917T101502Z.tmp")
	if err := os.MkdirAll(exportDir, 0o775); err != nil {
		t.Fatal(err)
	}
	exp := h.newExport(t, analysisDir, exportDir, false)
	exp.Project.Name = project
	exp.Analysis.Result = addReviewResult()
	exp.Request = bothAddedSelected()
	if err := exp.writeManifest(shippedAdded(exp), report.ArchiveManifest{}, h.store.SigningKey(), nil, analysisStatus{}); err != nil {
		t.Fatalf("writeManifest = %v, want the add's review signed", err)
	}
	data := readFile(t, filepath.Join(exportDir, "manifest.json"))
	var m report.Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	if m.Review == nil {
		t.Fatal("the manifest carries no review")
	}
	if err := archive.CheckReview(*m.Review, archive.NPM); err != nil {
		t.Fatalf("the import would keep the signed review out: %v", err)
	}
	return m, data
}

func TestExportSignsTheCrossingsNameAsTheReviewsProjectForAddOnly(t *testing.T) {
	m, _ := signedAdd(t, "react-beautiful-dnd +1")
	if m.Review.Project != "react-beautiful-dnd +1" || len(m.Review.Added) != 3 {
		t.Errorf("review = %+v, want the crossing's name and the three packages", m.Review)
	}
}

func TestExportOfAnAddKeepsTheManifestsFormatVersion(t *testing.T) {
	_, data := signedAdd(t, "zod")
	var m struct {
		FormatVersion int `json:"formatVersion"`
	}
	if err := json.Unmarshal(data, &m); err != nil || m.FormatVersion != 2 {
		t.Errorf("formatVersion = %d (%v), want 2 as an update's", m.FormatVersion, err)
	}
}

func TestReviewOfWritesNoListIntoAnUpdatesReview(t *testing.T) {
	r := Result{Dependencies: []DependencyResult{{
		Name: "widgets", Current: "1.0.0", Best: "1.1.0", CVEs: []CVE{},
		Candidates: []Candidate{{Version: "1.1.0", CVEs: []CVE{}}},
	}}}
	data, err := json.Marshal(ReviewOf(r, request(map[string][]string{"widgets": {"1.1.0"}}), nil))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), `"added"`) || strings.Contains(string(data), `"peers"`) {
		t.Errorf("an update's review = %s, want no added and no peers key", data)
	}
}

// shippedAdded is what an export of exp ships of the packages its review
// signs as added, so writeManifest finds each one in the archive.
func shippedAdded(exp *Export) []shippedPackage {
	var out []shippedPackage
	for _, a := range addedOf(exp.Analysis.Result.Add, exp.Request.Selection) {
		out = append(out, shippedPackage{LockPackage: npm.LockPackage{Name: a.Name, Version: a.Version}})
	}
	return out
}

func TestReviewOfSignsANamedPackageOnlyAtTheVersionTheSelectionTakes(t *testing.T) {
	req := request(map[string][]string{"zod": {"3.22.0"}, "react-beautiful-dnd": {"13.1.1"}})
	got := ReviewOf(addReviewResult(), req, nil)
	for _, a := range got.Added {
		if a.Name == "zod" {
			t.Errorf("added = %+v, want no zod: the selection takes 3.22.0, the add brings 3.23.8", got.Added)
		}
	}
	if len(got.Added) != 2 {
		t.Errorf("added = %+v, want react-beautiful-dnd and css-box-model", got.Added)
	}
}

// combinedOnlyResult is an add of zod whose combined resolve alone places
// stray, with a CVE no version fixes that zod's probe never scanned.
func combinedOnlyResult() Result {
	return Result{
		Dependencies: []DependencyResult{{
			Name: "zod", Best: "3.23.8", CVEs: []CVE{},
			Candidates: []Candidate{{Version: "3.23.8", CVEs: []CVE{}}},
		}},
		Add: &AddResult{Packages: []AddedPackage{
			{Name: "zod", Version: "3.23.8", CVEs: []CVE{}},
			{Name: "stray", Version: "1.0.0", Via: "zod", CVEs: []CVE{{ID: "CVE-2026-77", Severity: "HIGH", Package: "stray@1.0.0"}}},
		}, Peers: []PeerConflict{}},
	}
}

func TestAddAsksAReasonForACVEOnAPackageOnlyTheCombinedResolvePlaces(t *testing.T) {
	r, sel := combinedOnlyResult(), map[string][]string{"zod": {"3.23.8"}}
	assertProblems(t, CheckReasons(r, request(sel), askReasons()),
		[]string{"zod 3.23.8 keeps CVE-2026-77, which no version fixes, and needs a reason"})
	refuse := askReasons()
	refuse.CVEWithoutFix = policy.Refuse
	assertProblems(t, CheckReasons(r, request(sel, cveReason("Unused path.", "zod")), refuse),
		[]string{"review.cveWithoutFix is refuse: zod 3.23.8 keeps CVE-2026-77, which no version fixes, and cannot cross"})
	got := ReviewOf(r, request(sel, cveReason("Unused path.", "zod")), nil)
	want := archive.ReviewCVE{Dependency: "zod", Version: "3.23.8", ID: "CVE-2026-77", Severity: "HIGH", Package: "stray", Reason: "Unused path."}
	if !slices.Contains(got.Left, want) {
		t.Errorf("left = %+v, want %+v", got.Left, want)
	}
}

// withoutResult is fixableResult with two dependencies the registry did
// not hold left out of the analysis, recorded out of order.
func withoutResult() Result {
	r := fixableResult()
	r.Without = []MissingDependency{
		{Name: "xlsx", Version: "0.20.3", Registry: "registry.npmjs.org", Direct: true},
		{Name: "@corp/ui", Version: "2.0.0", Registry: "registry.npmjs.org", Unknown: true, Direct: true},
	}
	return r
}

func missingReason(text string, deps ...string) Reason {
	return Reason{Kind: MissingReason, Dependencies: deps, Text: text}
}

func TestCheckReasonsAsksOneReasonPerLeftOutDependency(t *testing.T) {
	r := withoutResult()
	for _, tc := range []struct {
		name      string
		selection map[string][]string
	}{
		{"a selection inside the lines", map[string][]string{"express": {"4.20.0"}}},
		{"a selection that takes every dependency", map[string][]string{
			"esbuild": {"0.18.2"}, "express": {"4.20.0"}, "html-minifier": {"4.0.1"}, "react": {"18.3.1"}, "react-dom": {"18.3.1"},
		}},
		{"a selection that takes nothing", map[string][]string{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := checkOf(r, request(tc.selection), askReasons())
			want := []ReasonNeed{
				{Kind: MissingReason, Dependencies: []string{"@corp/ui"}, Version: "2.0.0"},
				{Kind: MissingReason, Dependencies: []string{"xlsx"}, Version: "0.20.3"},
			}
			if !reflect.DeepEqual(c.Needs, want) {
				t.Errorf("needs = %+v, want %+v", c.Needs, want)
			}
			assertProblems(t, c.problems, []string{
				"@corp/ui 2.0.0 is not on registry.npmjs.org and needs a reason",
				"xlsx 0.20.3 is not on registry.npmjs.org and needs a reason",
			})

			c = checkOf(r, request(tc.selection, missingReason("Carried apart.", "xlsx"), missingReason("It crosses next week.", "@corp/ui")), askReasons())
			if len(c.Needs) != 2 || !c.Needs[0].Covered || !c.Needs[1].Covered || !c.Ready() {
				t.Errorf("needs = %+v, problems = %q, want both covered and the export ready", c.Needs, c.problems)
			}
		})
	}
	if c := checkOf(fixableResult(), request(map[string][]string{"express": {"4.20.0"}}), askReasons()); len(c.Needs) != 0 || !c.Ready() {
		t.Errorf("an analysis that leaves nothing out asks %+v", c.Needs)
	}
}

func TestCheckReasonsRefusesAnExportWhoseLeftOutDependencyHasNoReason(t *testing.T) {
	got := CheckReasons(withoutResult(), request(map[string][]string{"express": {"4.20.0"}}, missingReason("Carried apart.", "xlsx")), askReasons())
	assertProblems(t, got, []string{"@corp/ui 2.0.0 is not on registry.npmjs.org and needs a reason"})
	// No policy key refuses a left-out dependency: refuse everywhere still
	// asks its reason.
	refuse := policy.Review{MajorJump: policy.Refuse, CVEWithoutFix: policy.Refuse, PeerMismatch: policy.Refuse, Yanked: policy.Refuse}
	got = CheckReasons(withoutResult(), request(map[string][]string{"express": {"4.20.0"}}, missingReason("Carried apart.", "xlsx"), missingReason("Later.", "@corp/ui")), refuse)
	assertProblems(t, got, nil)
}

func TestCheckReasonsRefusesAMissingReasonThatCoversNothing(t *testing.T) {
	both := []Reason{missingReason("Carried apart.", "xlsx"), missingReason("It crosses next week.", "@corp/ui")}
	for _, tc := range []struct {
		name    string
		result  Result
		reasons []Reason
		want    []string
	}{
		{"a dependency the analysis holds", withoutResult(), append(slices.Clone(both), missingReason("In case.", "express")),
			[]string{"reason 3 (missing) covers nothing the selection takes"}},
		{"a second reason for one dependency", withoutResult(), append(slices.Clone(both), missingReason("Again.", "xlsx")),
			[]string{"reason 3 (missing) covers nothing the selection takes"}},
		{"two dependencies in one reason", withoutResult(), []Reason{missingReason("Both later.", "xlsx", "@corp/ui")}, []string{
			"@corp/ui 2.0.0 is not on registry.npmjs.org and needs a reason",
			"xlsx 0.20.3 is not on registry.npmjs.org and needs a reason",
			"reason 1 (missing) names 2 dependencies, and a missing reason covers one",
		}},
		{"a name the analysis never met", withoutResult(), append(slices.Clone(both), missingReason("In case.", "evil\u202ename")),
			[]string{"reason 3 (missing) names a dependency the analysis does not hold"}},
		{"an analysis that leaves nothing out", fixableResult(), []Reason{missingReason("In case.", "xlsx")},
			[]string{"reason 1 (missing) names a dependency the analysis does not hold"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertProblems(t, CheckReasons(tc.result, request(map[string][]string{"express": {"4.20.0"}}, tc.reasons...), askReasons()), tc.want)
		})
	}
}

func TestReviewOfSignsEachLeftOutDependencyWithItsRegistryAndReason(t *testing.T) {
	r := withoutResult()
	req := request(map[string][]string{"express": {"4.20.0"}}, missingReason("  It crosses next week. ", "@corp/ui"), missingReason("Carried apart.", "xlsx"))
	want := []archive.ReviewMissing{
		{Dependency: "@corp/ui", Version: "2.0.0", Registry: "registry.npmjs.org", Reason: "It crosses next week."},
		{Dependency: "xlsx", Version: "0.20.3", Registry: "registry.npmjs.org", Reason: "Carried apart."},
	}
	review := ReviewOf(r, req, nil)
	if !reflect.DeepEqual(review.Missing, want) {
		t.Errorf("review.missing = %+v, want %+v", review.Missing, want)
	}
	if err := archive.CheckReview(review, archive.NPM); err != nil {
		t.Errorf("the import would keep the review out: %v", err)
	}
	if review := ReviewOf(fixableResult(), request(map[string][]string{"express": {"4.20.0"}}), nil); review.Missing != nil {
		t.Errorf("an analysis that leaves nothing out signs %+v", review.Missing)
	}
}

// signalledAt is name@version with one signal of each kind, a New
// publisher naming account.
func signalledAt(name, version, account string, kinds ...SignalKind) Signalled {
	s := Signalled{Name: name, Version: version, Signals: []PackageSignal{}}
	for _, k := range kinds {
		sig := PackageSignal{Kind: k, Seen: "2026-12-03", Source: Source{Kind: "registry", Host: "registry.npmjs.org"}}
		if k == NewPublisher {
			sig.Facts.Publisher = account
		}
		s.Signals = append(s.Signals, sig)
	}
	return s
}

func signalReason(text string, keys ...string) Reason {
	return Reason{Kind: SignalReason, Dependencies: keys, Text: text}
}

// shipping is the selection's request with the trees it ships.
func shipping(selection map[string][]string, shipped []string, reasons ...Reason) ExportRequest {
	req := request(selection, reasons...)
	req.Shipped = map[string]bool{}
	for _, k := range shipped {
		req.Shipped[k] = true
	}
	return req
}

func signalNeeds(c ReviewCheck) []ReasonNeed {
	var out []ReasonNeed
	for _, n := range c.Needs {
		if n.Kind == SignalReason {
			out = append(out, n)
		}
	}
	return out
}

func TestCheckReasonsAsksOneReasonPerSignalledPackageTheSelectionShips(t *testing.T) {
	r := fixableResult()
	r.Signals = []Signalled{
		signalledAt("left-pad", "1.3.1", "", InstallScript, NewPackage),
		signalledAt("qs", "6.14.0", "", NewPackage),
	}
	sel := map[string][]string{"express": {"4.20.0"}}
	shipped := []string{"express@4.20.0", "left-pad@1.3.1", "qs@6.14.0"}
	c := checkOf(r, shipping(sel, shipped), askReasons())
	want := []ReasonNeed{
		{Kind: SignalReason, Dependencies: []string{"left-pad@1.3.1"}, Version: "1.3.1"},
		{Kind: SignalReason, Dependencies: []string{"qs@6.14.0"}, Version: "6.14.0"},
	}
	if got := signalNeeds(c); !reflect.DeepEqual(got, want) {
		t.Errorf("needs = %+v, want %+v", got, want)
	}
	assertProblems(t, c.problems, []string{
		"left-pad 1.3.1 has Install script and New package, and needs a reason",
		"qs 6.14.0 has New package, and needs a reason",
	})
	c = checkOf(r, shipping(sel, shipped, signalReason("Read its install script.", "left-pad@1.3.1"), signalReason("A new parser we chose.", "qs@6.14.0")), askReasons())
	if !c.Ready() || !signalNeeds(c)[0].Covered || !signalNeeds(c)[1].Covered {
		t.Errorf("with a reason each, check = %+v, want ready", c)
	}
}

func TestCheckReasonsAsksOneReasonForAScopeSharingANewPublisher(t *testing.T) {
	r := fixableResult()
	r.Signals = []Signalled{
		signalledAt("@corp/a", "1.0.0", "mallory", NewPublisher),
		signalledAt("@corp/b", "2.0.0", "mallory", NewPublisher),
		signalledAt("@corp/c", "1.0.0", "eve", NewPublisher),
		signalledAt("@other/d", "1.0.0", "mallory", NewPublisher),
	}
	sel := map[string][]string{"express": {"4.20.0"}}
	shipped := []string{"@corp/a@1.0.0", "@corp/b@2.0.0", "@corp/c@1.0.0", "@other/d@1.0.0"}
	c := checkOf(r, shipping(sel, shipped), askReasons())
	want := []ReasonNeed{
		{Kind: SignalReason, Dependencies: []string{"@corp/a@1.0.0", "@corp/b@2.0.0"}, Group: "@corp mallory"},
		{Kind: SignalReason, Dependencies: []string{"@corp/c@1.0.0"}, Version: "1.0.0"},
		{Kind: SignalReason, Dependencies: []string{"@other/d@1.0.0"}, Version: "1.0.0"},
	}
	if got := signalNeeds(c); !reflect.DeepEqual(got, want) {
		t.Errorf("needs = %+v, want %+v", got, want)
	}
	if !slices.Contains(c.problems, "2 packages of @corp with New publisher mallory need one reason") {
		t.Errorf("problems = %q, want the group's", c.problems)
	}
	c = checkOf(r, shipping(sel, shipped, signalReason("The scope moved to a new team.", "@corp/b@2.0.0", "@corp/a@1.0.0")), askReasons())
	if got := signalNeeds(c); !got[0].Covered || got[1].Covered {
		t.Errorf("needs = %+v, want the group covered by one reason, and @corp/c still asking", got)
	}
}

func TestCheckReasonsTakesAPackageWithAnotherSignalOutOfItsGroup(t *testing.T) {
	r := fixableResult()
	r.Signals = []Signalled{
		signalledAt("@corp/a", "1.0.0", "mallory", NewPublisher),
		signalledAt("@corp/b", "2.0.0", "mallory", NewPublisher),
		signalledAt("@corp/d", "1.0.0", "mallory", NewPublisher, InstallScript),
	}
	c := checkOf(r, shipping(map[string][]string{"express": {"4.20.0"}}, []string{"@corp/a@1.0.0", "@corp/b@2.0.0", "@corp/d@1.0.0"}), askReasons())
	want := []ReasonNeed{
		{Kind: SignalReason, Dependencies: []string{"@corp/a@1.0.0", "@corp/b@2.0.0"}, Group: "@corp mallory"},
		{Kind: SignalReason, Dependencies: []string{"@corp/d@1.0.0"}, Version: "1.0.0"},
	}
	if got := signalNeeds(c); !reflect.DeepEqual(got, want) {
		t.Errorf("needs = %+v, want %+v", got, want)
	}
}

func TestCheckReasonsAsksNothingForAPackageKeptAtItsHeldVersion(t *testing.T) {
	r := fixableResult()
	// The new publisher came with express 5.1.0's tree; Keep holds
	// express at 4.17.1, whose tree the project already ships.
	r.Signals = []Signalled{signalledAt("router", "2.2.0", "mallory", NewPublisher)}
	c := checkOf(r, shipping(map[string][]string{"express": {"4.17.1"}}, []string{"express@4.17.1", "router@1.3.8"}), askReasons())
	if got := signalNeeds(c); len(got) != 0 || !c.Ready() {
		t.Errorf("needs = %+v, problems %q, want none for a package kept at its held version", got, c.problems)
	}
}

func TestCheckReasonsAsksNothingForASignalledPackageASelectionDoesNotShip(t *testing.T) {
	r := fixableResult()
	r.Signals = []Signalled{signalledAt("left-pad", "1.3.1", "", InstallScript)}
	c := checkOf(r, shipping(map[string][]string{"express": {"4.20.0"}}, []string{"express@4.20.0", "left-pad@1.3.0"}), askReasons())
	if got := signalNeeds(c); len(got) != 0 || !c.Ready() {
		t.Errorf("needs = %+v, problems %q, want none for a version the selection does not ship", got, c.problems)
	}
}

func TestCheckReasonsRefusesASignalReasonThatCoversNothing(t *testing.T) {
	r := fixableResult()
	r.Signals = []Signalled{
		signalledAt("@corp/a", "1.0.0", "mallory", NewPublisher),
		signalledAt("@corp/b", "2.0.0", "mallory", NewPublisher),
		signalledAt("left-pad", "1.3.1", "", InstallScript),
		signalledAt("qs", "6.14.0", "", NewPackage),
	}
	c := checkOf(r, shipping(map[string][]string{"express": {"4.20.0"}}, []string{"@corp/a@1.0.0", "@corp/b@2.0.0", "left-pad@1.3.1"},
		signalReason("Read its install script.", "left-pad@1.3.1"),
		signalReason("Read it again.", "left-pad@1.3.1"),
		signalReason("Not shipped.", "qs@6.14.0"),
		signalReason("Half a group.", "@corp/a@1.0.0"),
		signalReason("No package.")), askReasons())
	assertProblems(t, c.ReasonProblems, []string{
		"reason 2 (signal) repeats the reason for left-pad 1.3.1",
		"reason 3 (signal) covers nothing the selection ships",
		"reason 4 (signal) covers nothing the selection ships",
		"reason 5 (signal) names no package",
	})
	if c.Ready() {
		t.Error("check is ready, want the group's need and the reason problems open")
	}
}

func TestCheckReasonsRefusesTheSealOfASelectionThatShipsAPackageOSVListsNamingIt(t *testing.T) {
	r := fixableResult()
	r.Malicious = []Malicious{
		{Name: "evil", Version: "1.0.0", ID: "MAL-2026-1", Modified: "2026-12-01T00:00:00Z"},
		{Name: "other", Version: "2.0.0", ID: "MAL-2026-2", Modified: "2026-12-01T00:00:00Z"},
	}
	c := checkOf(r, shipping(map[string][]string{"express": {"4.20.0"}}, []string{"express@4.20.0", "evil@1.0.0"}), askReasons())
	want := []string{"OSV malicious packages lists evil 1.0.0 as MAL-2026-1: select versions whose trees do not hold it"}
	if !slices.Equal(c.Refusals, want) || c.Ready() {
		t.Errorf("refusals = %q, want %q", c.Refusals, want)
	}
	if problems := CheckReasons(r, shipping(map[string][]string{"express": {"4.20.0"}}, []string{"express@4.20.0"}), askReasons()); len(problems) != 0 {
		t.Errorf("problems = %q, want none when the listed packages do not ship", problems)
	}
}

func TestCheckReasonsAsksTheAddsSignalledPackagesNamedAndHidden(t *testing.T) {
	r := addReviewResult()
	named := signalledAt("zod", "3.23.8", "", NewPackage)
	named.Direct = true
	hidden := signalledAt("css-box-model", "1.2.1", "", InstallScript)
	hidden.Path = []string{"react-beautiful-dnd"}
	r.Signals = []Signalled{named, hidden}
	sel := map[string][]string{"react-beautiful-dnd": {"13.1.1"}, "zod": {"3.23.8"}}
	c := checkOf(r, shipping(sel, []string{"react-beautiful-dnd@13.1.1", "css-box-model@1.2.1", "zod@3.23.8"}), askReasons())
	want := []ReasonNeed{
		{Kind: SignalReason, Dependencies: []string{"css-box-model@1.2.1"}, Version: "1.2.1"},
		{Kind: SignalReason, Dependencies: []string{"zod@3.23.8"}, Version: "3.23.8"},
	}
	if got := signalNeeds(c); !reflect.DeepEqual(got, want) {
		t.Errorf("needs = %+v, want the named and the hidden package", got)
	}
}

func TestCheckReasonsRefusesAnAnalysisThatDroppedSignalledPackages(t *testing.T) {
	r := fixableResult()
	r.Signals = []Signalled{signalledAt("qs", "6.14.0", "", NewPackage)}
	r.SignalsChecked = &SignalsChecked{Day: "2026-12-03", Registry: "registry.npmjs.org", OSV: "api.osv.dev", Count: 3}
	req := shipping(map[string][]string{"express": {"4.20.0"}}, []string{"express@4.20.0", "qs@6.14.0"}, signalReason("A new parser we chose.", "qs@6.14.0"))
	c := checkOf(r, req, askReasons())
	want := []string{"the analysis kept 1 of 4 signalled packages, and no reason can cover the rest: split the project and analyse each part"}
	if !slices.Equal(c.Refusals, want) || c.Ready() {
		t.Errorf("refusals = %q, want %q", c.Refusals, want)
	}
	r.SignalsChecked.Count = 0
	if problems := CheckReasons(r, req, askReasons()); len(problems) != 0 {
		t.Errorf("problems = %q, want none when the analysis kept every signalled package", problems)
	}
}

func TestReviewOfSignsEachSignalledPackageWithItsFactsDaySourceAndReason(t *testing.T) {
	r := fixableResult()
	leftPad := signalledAt("left-pad", "1.3.1", "", InstallScript, NewPackage)
	leftPad.Path = []string{"express", "body-parser"}
	leftPad.Signals[0].Facts = Facts{Script: "install", Command: "node-gyp rebuild"}
	r.Signals = []Signalled{
		signalledAt("@corp/b", "2.0.0", "mallory", NewPublisher),
		leftPad,
		signalledAt("@corp/a", "1.0.0", "mallory", NewPublisher),
		signalledAt("qs", "6.14.0", "", NewPackage),
	}
	req := shipping(map[string][]string{"express": {"4.20.0"}}, []string{"express@4.20.0", "left-pad@1.3.1", "@corp/a@1.0.0", "@corp/b@2.0.0"},
		signalReason("  Read its install script. ", "left-pad@1.3.1"),
		signalReason("The scope moved to a new team.", "@corp/b@2.0.0", "@corp/a@1.0.0"))
	if c := checkOf(r, req, askReasons()); len(c.ReasonProblems) > 0 || len(signalNeeds(c)) != 2 {
		t.Fatalf("check = %+v, want two signal needs and no reason problem", c)
	}
	registry := archive.ReviewSource{Kind: "registry", Host: "registry.npmjs.org"}
	want := []archive.ReviewSignalled{
		{Name: "left-pad", Version: "1.3.1", Path: []string{"express", "body-parser"}, Reason: "Read its install script.", Signals: []archive.ReviewSignal{
			{Kind: "new-package", Seen: "2026-12-03", Source: registry},
			{Kind: "install-script", Seen: "2026-12-03", Source: registry, Facts: archive.ReviewFacts{Script: "install", Command: "node-gyp rebuild"}},
		}},
		{Name: "@corp/a", Version: "1.0.0", Reason: "The scope moved to a new team.", Signals: []archive.ReviewSignal{
			{Kind: "new-publisher", Seen: "2026-12-03", Source: registry, Facts: archive.ReviewFacts{Publisher: "mallory"}},
		}},
		{Name: "@corp/b", Version: "2.0.0", Reason: "The scope moved to a new team.", Signals: []archive.ReviewSignal{
			{Kind: "new-publisher", Seen: "2026-12-03", Source: registry, Facts: archive.ReviewFacts{Publisher: "mallory"}},
		}},
	}
	review := ReviewOf(r, req, nil)
	if !reflect.DeepEqual(review.Signals, want) {
		t.Errorf("review.signals =\n %+v\nwant\n %+v", review.Signals, want)
	}
	if err := archive.CheckReview(review, archive.NPM); err != nil {
		t.Errorf("the import would keep the review out: %v", err)
	}
	if review := ReviewOf(fixableResult(), req, nil); review.Signals != nil || review.SignalsChecked != nil {
		t.Errorf("an analysis with no signal signs %+v and %+v", review.Signals, review.SignalsChecked)
	}
}

func TestReviewOfSignsTheSignalsCheck(t *testing.T) {
	r := fixableResult()
	r.SignalsChecked = &SignalsChecked{Day: "2026-12-03", Registry: "registry.npmjs.org", OSV: "api.osv.dev", Lists: []string{"2026-11-30 sha256:bb", "2026-11-30 sha256:aa"}}
	review := ReviewOf(r, request(map[string][]string{"express": {"4.20.0"}}), nil)
	want := &archive.ReviewSignalsChecked{Day: "2026-12-03", Registry: "registry.npmjs.org", OSV: "api.osv.dev", Lists: []string{"2026-11-30 sha256:aa", "2026-11-30 sha256:bb"}}
	if !reflect.DeepEqual(review.SignalsChecked, want) {
		t.Errorf("review.signalsChecked = %+v, want %+v", review.SignalsChecked, want)
	}
	if review.Signals != nil {
		t.Errorf("an analysis with no signalled package signs %+v", review.Signals)
	}
}

// One package can hold every kind at once, and an install script for each
// script npm runs at install.
func TestReviewOfSignsAPackageWithEverySignalAtOnce(t *testing.T) {
	r := fixableResult()
	s := signalledAt("left-pad", "1.3.1", "mallory", NewPublisher, ProvenanceGone, LookAlike, NewPackage, InstallScript, InstallScript, InstallScript)
	for i, script := range installScripts {
		s.Signals[4+i].Facts = Facts{Script: script, Command: "node " + script + ".js", Previous: "1.3.0"}
	}
	r.Signals = []Signalled{s}
	req := shipping(map[string][]string{"express": {"4.20.0"}}, []string{"express@4.20.0", "left-pad@1.3.1"}, signalReason("We read each script.", "left-pad@1.3.1"))
	review := ReviewOf(r, req, nil)
	if len(review.Signals) != 1 || len(review.Signals[0].Signals) != 7 {
		t.Fatalf("review.signals = %+v, want left-pad with its 7 signals", review.Signals)
	}
	if err := archive.CheckReview(review, archive.NPM); err != nil {
		t.Errorf("the import would keep the review out: %v", err)
	}
}

// A held version the registry does not date is an earlier run with no
// dates.
func TestReviewOfSignsAnEarlierRunWithNoDates(t *testing.T) {
	r := fixableResult()
	s := signalledAt("qs", "6.14.0", "mallory", NewPublisher)
	s.Signals[0].Facts.Earlier = []Run{
		{From: "6.0.0", To: "6.13.0", Count: 12, FirstDate: "2021-03-07", LastDate: "2026-11-01", Publisher: "ljharb"},
		{From: "6.13.1", To: "6.13.1", Count: 1, Publisher: "ljharb"},
	}
	s.Signals[0].Facts.EarlierCount = 2
	r.Signals = []Signalled{s}
	req := shipping(map[string][]string{"express": {"4.20.0"}}, []string{"express@4.20.0", "qs@6.14.0"}, signalReason("The maintainer moved the package.", "qs@6.14.0"))
	review := ReviewOf(r, req, nil)
	if len(review.Signals) != 1 || len(review.Signals[0].Signals[0].Facts.Earlier) != 2 {
		t.Fatalf("review.signals = %+v, want qs with its two runs", review.Signals)
	}
	if err := archive.CheckReview(review, archive.NPM); err != nil {
		t.Errorf("the import would keep the review out: %v", err)
	}
}

// The store bounds no project name, so a source signs the name only when
// the import reads it.
func TestReviewOfSignsASourceWithoutAProjectNameTheImportRefuses(t *testing.T) {
	r := fixableResult()
	long := signalledAt("expres", "1.0.0", "", LookAlike)
	long.Signals[0].Source = Source{Kind: "project", Project: strings.Repeat("a", 101)}
	tab := signalledAt("qs", "6.14.0", "", NewPublisher)
	tab.Signals[0].Source = Source{Kind: "project", Project: "shop\tfront", Crossing: "2026-11-20"}
	kept := signalledAt("left-pad", "1.3.1", "", LookAlike)
	kept.Signals[0].Source = Source{Kind: "project", Project: "shop"}
	r.Signals = []Signalled{long, tab, kept}
	req := shipping(map[string][]string{"express": {"4.20.0"}}, []string{"express@4.20.0", "expres@1.0.0", "qs@6.14.0", "left-pad@1.3.1"},
		signalReason("Our own fork.", "expres@1.0.0"), signalReason("The team changed.", "qs@6.14.0"), signalReason("A name we hold.", "left-pad@1.3.1"))
	review := ReviewOf(r, req, nil)
	got := map[string]archive.ReviewSource{}
	for _, s := range review.Signals {
		got[s.Name] = s.Signals[0].Source
	}
	want := map[string]archive.ReviewSource{
		"expres":   {Kind: "project"},
		"qs":       {Kind: "project", Crossing: "2026-11-20"},
		"left-pad": {Kind: "project", Project: "shop"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("sources = %+v, want %+v", got, want)
	}
	if err := archive.CheckReview(review, archive.NPM); err != nil {
		t.Errorf("the import would keep the review out: %v", err)
	}
}

func TestCheckReasonsAsksOneReasonEachForScopedPackagesWithNoPublisherRead(t *testing.T) {
	r := fixableResult()
	r.Signals = []Signalled{
		signalledAt("@corp/a", "1.0.0", "", NewPublisher),
		signalledAt("@corp/b", "2.0.0", "", NewPublisher),
	}
	c := checkOf(r, shipping(map[string][]string{"express": {"4.20.0"}}, []string{"@corp/a@1.0.0", "@corp/b@2.0.0"}), askReasons())
	want := []ReasonNeed{
		{Kind: SignalReason, Dependencies: []string{"@corp/a@1.0.0"}, Version: "1.0.0"},
		{Kind: SignalReason, Dependencies: []string{"@corp/b@2.0.0"}, Version: "2.0.0"},
	}
	if got := signalNeeds(c); !reflect.DeepEqual(got, want) {
		t.Errorf("needs = %+v, want one each: an account not read names no group", got)
	}
}

func TestAsksOnePinReasonPerPin(t *testing.T) {
	r := Result{Pins: []PinChoice{
		{Name: "tiny", From: "1.3.0", To: "1.1.0", Reason: "Held."},
		{Name: "@scope/small", From: "2.0.0", To: "1.9.0", Reason: "Held."},
	}}
	c := checkOf(r, ExportRequest{Reasons: []Reason{{Kind: PinReason, Dependencies: []string{"tiny"}, Text: "The earlier maintainer's line."}}}, askReasons())
	var needs []ReasonNeed
	for _, n := range c.Needs {
		if n.Kind == PinReason {
			needs = append(needs, n)
		}
	}
	if len(needs) != 2 || !needs[0].Covered || needs[1].Covered || needs[1].Dependencies[0] != "@scope/small" || needs[1].Version != "1.9.0" || needs[1].From != "2.0.0" {
		t.Errorf("pin needs = %+v, want tiny covered and @scope/small 2.0.0 to 1.9.0 asked", needs)
	}
	if !slices.Contains(c.problems, "@scope/small held at 1.9.0 in place of 2.0.0 needs a reason") {
		t.Errorf("problems = %q, want the uncovered pin named", c.problems)
	}
}

func TestSignsAPinWithTheVersionTheResolveWouldHaveTaken(t *testing.T) {
	r := Result{Pins: []PinChoice{{Name: "tiny", From: "1.3.0", To: "1.1.0", Path: []string{"react", "parent"}, Reason: "Held."}}}
	req := ExportRequest{Reasons: []Reason{{Kind: PinReason, Dependencies: []string{"tiny"}, Text: " The earlier maintainer's line. "}}}
	review := ReviewOf(r, req, nil)
	want := []archive.ReviewPin{{Name: "tiny", From: "1.3.0", To: "1.1.0", Path: []string{"react", "parent"}, Reason: "The earlier maintainer's line."}}
	if !reflect.DeepEqual(review.Pins, want) {
		t.Errorf("review.pins = %+v, want %+v", review.Pins, want)
	}
	if err := archive.CheckReview(review, archive.NPM); err != nil {
		t.Errorf("the import would keep the review out: %v", err)
	}
}

// A fact not read must never read as "checked, nothing found" offline: the
// review signs it for every shipped package, with or without a signal,
// and asks no reason for it.
func TestReviewOfSignsAShippedPackageWhoseFactsWereNotReadWithWhatWasNotReadAndNoReason(t *testing.T) {
	r := fixableResult()
	zod := Signalled{Name: "zod", Version: "3.24.0", Signals: []PackageSignal{}, NotRead: []string{"attestation of 3.24.0"}}
	leftPad := signalledAt("left-pad", "1.3.1", "", NewPackage)
	leftPad.NotRead = []string{"dates of earlier versions"}
	gone := Signalled{Name: "qs", Version: "6.14.0", Signals: []PackageSignal{}, NotRead: []string{"attestation of 6.14.0"}}
	r.Signals = []Signalled{leftPad, zod, gone}
	req := shipping(map[string][]string{"express": {"4.20.0"}}, []string{"express@4.20.0", "left-pad@1.3.1", "zod@3.24.0"},
		signalReason("Read its first release.", "left-pad@1.3.1"))
	c := checkOf(r, req, askReasons())
	if len(c.ReasonProblems) > 0 || len(signalNeeds(c)) != 1 {
		t.Fatalf("check = %+v, want one signal need and no reason asked for what was not read", c)
	}
	registry := archive.ReviewSource{Kind: "registry", Host: "registry.npmjs.org"}
	want := []archive.ReviewSignalled{
		{Name: "left-pad", Version: "1.3.1", Reason: "Read its first release.", NotRead: []string{"dates of earlier versions"},
			Signals: []archive.ReviewSignal{{Kind: "new-package", Seen: "2026-12-03", Source: registry}}},
		{Name: "zod", Version: "3.24.0", Signals: []archive.ReviewSignal{}, NotRead: []string{"attestation of 3.24.0"}},
	}
	review := ReviewOf(r, req, nil)
	if !reflect.DeepEqual(review.Signals, want) {
		t.Errorf("review.signals =\n %+v\nwant\n %+v", review.Signals, want)
	}
	if err := archive.CheckReview(review, archive.NPM); err != nil {
		t.Errorf("the import would keep the review out: %v", err)
	}
	b, err := json.Marshal(review.Signals[1])
	if err != nil || !strings.Contains(string(b), `"signals":[]`) {
		t.Errorf("zod signs %s (%v), want an empty signals list", b, err)
	}
}
