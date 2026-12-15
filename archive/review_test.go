package archive

import (
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestCheckReasonRefuses(t *testing.T) {
	const empty, long, unsafe = "is empty", "is longer than 300 characters", "holds a control, line-separating, bidirectional or format character"
	tests := []struct {
		name, text, rule string
	}{
		{"empty", "", empty},
		{"spaces only", "    ", empty},
		{"301 runes", strings.Repeat("é", MaxReasonRunes+1), long},
		{"newline", "owned\nsecond line", unsafe},
		{"tab", "owned\tcolumn", unsafe},
		{"line separator", "owned\u2028second line", unsafe},
		{"paragraph separator", "owned\u2029second line", unsafe},
		{"bidi override", "owned\u202eevil", unsafe},
		{"zero width space", "owned\u200bb", unsafe},
		{"escape sequence", "owned\x1b[2J", unsafe},
		{"invalid UTF-8", "owned\xff", unsafe},
		{"4801 bytes of spaces around a word", strings.Repeat(" ", maxReasonBytes) + "x", "is longer than 4800 bytes"},
		{"ogham space mark", "owned\u1680b", unsafe},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := CheckReason(tt.text)
			if err == nil {
				t.Fatalf("CheckReason accepted %q", tt.text)
			}
			if !strings.Contains(err.Error(), tt.rule) {
				t.Errorf("error = %q, want it to name the rule %q", err, tt.rule)
			}
			assertRepeatsNoValue(t, err)
			if strings.Contains(err.Error(), "éé") {
				t.Errorf("the error repeats the reason's text: %q", err)
			}
		})
	}
}

func TestCheckSourceProjectFollowsTheImportsRule(t *testing.T) {
	for name, want := range map[string]string{
		"shop":                            "",
		strings.Repeat("é", 100):          "",
		"owned" + strings.Repeat("a", 96): "the project is longer than 100 characters",
		"owned\tfront":                    "the project holds a control, line-separating, bidirectional or format character",
	} {
		got := ""
		if err := CheckSourceProject(name); err != nil {
			got = err.Error()
		}
		if got != want {
			t.Errorf("CheckSourceProject(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestCheckReasonAcceptsFrenchSpaces(t *testing.T) {
	for _, text := range []string{
		"Mise à jour\u00a0: rien ne casse",
		"Mise à jour\u202f: rien ne casse",
		"東京\u3000リアクト",
		strings.Repeat(" ", maxReasonBytes-1) + "x",
	} {
		if err := CheckReason(text); err != nil {
			t.Errorf("CheckReason(%q): %v", text[:min(len(text), 40)], err)
		}
	}
}

func TestCheckReasonAcceptsAtTheBound(t *testing.T) {
	name := "東京リアクト"
	text := name + " needs React 19: " + strings.Repeat("é", MaxReasonRunes-utf8.RuneCountInString(name)-len(" needs React 19: "))
	if n := utf8.RuneCountInString(text); n != MaxReasonRunes {
		t.Fatalf("the test text holds %d runes, want %d", n, MaxReasonRunes)
	}
	for _, s := range []string{text, "  " + text + "  ", "x"} {
		if err := CheckReason(s); err != nil {
			t.Errorf("CheckReason(%d runes): %v", utf8.RuneCountInString(s), err)
		}
	}
}

// TestCheckReviewReadsAsTheImportDoes holds the writer's check to the
// import's reader: each review it refuses, the import keeps out with the same
// problem, and each one it accepts, the import reads back whole.
func TestCheckReviewReadsAsTheImportDoes(t *testing.T) {
	fixedIn := strings.TrimSuffix(strings.Repeat("4.17.3, ", 35), ", ")
	if len(fixedIn) <= maxTextBytes {
		t.Fatalf("the fixing versions hold %d bytes, want more than %d", len(fixedIn), maxTextBytes)
	}
	tests := []struct {
		name, value, problem string
		edit                 func(r *Review)
	}{
		{"a valid review", "", "", func(*Review) {}},
		{"a long list of fixing versions", fixedIn, "review.left[1].fixedIn is longer than 256 bytes", func(r *Review) { r.Left[1].FixedIn = fixedIn }},
		{"a lowercase severity", "high", "review.left[0].severity is not one of CRITICAL, HIGH, MEDIUM, LOW, UNKNOWN", func(r *Review) { r.Left[0].Severity = "high" }},
		{"a range for a version", "^5.0.0-owned", "review.updates[0].to is not an exact version", func(r *Review) { r.Updates[0].To = "^5.0.0-owned" }},
		{"an invalid name", "../owned", "review.kept[0].name is not a valid package name", func(r *Review) { r.Kept[0].Name = "../owned" }},
		{"a reason over two lines", "owned\u2028second line", "review.jumps[0].reason holds a control, line-separating, bidirectional or format character", func(r *Review) { r.Jumps[0].Reason = "owned\u2028second line" }},
		{"a jump without packages", "", "review.jumps[1].packages is empty", func(r *Review) { r.Jumps[1].Packages = nil }},
		{"a negative count", "", "review.updates[0].fixed holds a negative count", func(r *Review) { r.Updates[0].Fixed[2] = -1 }},
		{"a negative unchanged count", "", "review.unchanged is negative", func(r *Review) { r.Unchanged = -1 }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := wantReview("express", "4.17.1", "5.1.0")
			tt.edit(r)
			err := CheckReview(*r, NPM)
			doc := manifestDoc()
			doc["review"] = r
			m, perr := ParseManifest(encode(t, doc))
			if perr != nil {
				t.Fatalf("ParseManifest: %v", perr)
			}
			if tt.problem == "" {
				if err != nil {
					t.Errorf("CheckReview refused a review the import reads: %v", err)
				}
				if m.ReviewProblem != "" || !reflect.DeepEqual(m.Review, r) {
					t.Errorf("the import read %+v, %q, want %+v", m.Review, m.ReviewProblem, r)
				}
				return
			}
			if err == nil {
				t.Fatalf("CheckReview accepted a review the import keeps out with %q", m.ReviewProblem)
			}
			if err.Error() != tt.problem || m.ReviewProblem != tt.problem {
				t.Errorf("CheckReview = %q, the import's problem = %q, want both %q", err, m.ReviewProblem, tt.problem)
			}
			assertRepeatsNoValue(t, err)
			if tt.value != "" && strings.Contains(err.Error(), tt.value) {
				t.Errorf("CheckReview repeats the value: %q", err)
			}
		})
	}
}

func TestCheckReviewReadsNamesByTheEcosystem(t *testing.T) {
	r := *wantReview("@types/node", "20.1.0", "22.0.0")
	if err := CheckReview(r, NPM); err != nil {
		t.Errorf("CheckReview(npm) refused a scoped npm name: %v", err)
	}
	const problem = "review.updates[0].name is not a valid package name"
	if err := CheckReview(r, Pip); err == nil || err.Error() != problem {
		t.Errorf("CheckReview(pip) = %v, want %q", err, problem)
	}
	doc := pipManifestDoc()
	doc["review"] = r
	if m, err := ParsePipManifest(encode(t, doc)); err != nil || m.ReviewProblem != problem {
		t.Errorf("the pip import read %q, %v, want %q", m.ReviewProblem, err, problem)
	}
	if err := CheckReview(*wantReview("jinja2", "3.1.4", "3.1.6"), Pip); err != nil {
		t.Errorf("CheckReview(pip) refused a pip review: %v", err)
	}
	if err := CheckReview(r, Ecosystem("cargo")); err == nil {
		t.Error("CheckReview accepted an ecosystem it has no rules for")
	}
}

// reviewDoc returns a valid review as a generic document a case can edit. It
// names one dependency, moved from one exact version to another.
func reviewDoc(name, from, to string) map[string]any {
	return map[string]any{
		"cves": map[string]any{"before": []any{1, 2, 3, 0, 1}, "after": []any{0, 1, 2, 0, 1}},
		"updates": []any{
			map[string]any{"name": name, "from": from, "to": to, "fixed": []any{1, 1, 1, 0, 0}, "left": []any{0, 1, 2, 0, 1}},
		},
		"kept": []any{
			map[string]any{"name": name, "version": from, "jump": to},
		},
		"jumps": []any{
			map[string]any{
				"family":   "react 19",
				"packages": []any{map[string]any{"name": name, "from": from, "to": to}},
				"reason":   "The team moved to the next line on 2026-11-20, tests pass.",
			},
			map[string]any{
				"packages": []any{map[string]any{"name": name, "from": from, "to": to}},
				"reason":   "東京 needs this line; é and ü are fine.",
			},
		},
		"left": []any{
			map[string]any{
				"dependency": name, "version": to, "id": "CVE-2024-0001", "severity": "HIGH",
				"package": name, "fixedIn": "", "reason": "No release fixes it; the route is disabled.",
			},
			map[string]any{
				"dependency": name, "version": to, "id": "GHSA-abcd-efgh-ijkl", "severity": "LOW",
				"package": name, "fixedIn": "4.17.3, 5.0.0",
			},
		},
		"unchanged":   4,
		"futureField": true,
	}
}

// wantReview is what the reader makes of reviewDoc.
func wantReview(name, from, to string) *Review {
	after := [5]int{0, 1, 2, 0, 1}
	return &Review{
		CVEs:    ReviewCVEs{Before: [5]int{1, 2, 3, 0, 1}, After: &after},
		Updates: []ReviewUpdate{{Name: name, From: from, To: to, Fixed: [5]int{1, 1, 1, 0, 0}, Left: [5]int{0, 1, 2, 0, 1}}},
		Kept:    []ReviewKept{{Name: name, Version: from, Jump: to}},
		Jumps: []ReviewJump{
			{Family: "react 19", Packages: []ReviewMove{{Name: name, From: from, To: to}}, Reason: "The team moved to the next line on 2026-11-20, tests pass."},
			{Packages: []ReviewMove{{Name: name, From: from, To: to}}, Reason: "東京 needs this line; é and ü are fine."},
		},
		Left: []ReviewCVE{
			{Dependency: name, Version: to, ID: "CVE-2024-0001", Severity: "HIGH", Package: name, Reason: "No release fixes it; the route is disabled."},
			{Dependency: name, Version: to, ID: "GHSA-abcd-efgh-ijkl", Severity: "LOW", Package: name, FixedIn: "4.17.3, 5.0.0"},
		},
		Unchanged: 4,
	}
}

func reviewOf(doc map[string]any) map[string]any { return doc["review"].(map[string]any) }

func entryOf(review map[string]any, list string, i int) map[string]any {
	return review[list].([]any)[i].(map[string]any)
}

func TestParseManifestReadsTheReviewExample(t *testing.T) {
	page, err := os.ReadFile("../docs/dev/archive-format.md")
	if err != nil {
		t.Fatal(err)
	}
	const heading = "## The review\n"
	_, section, ok := strings.Cut(string(page), heading)
	if !ok {
		t.Fatalf("the format page has no %q section", heading)
	}
	_, block, ok := strings.Cut(section, "```json\n")
	example, _, closed := strings.Cut(block, "\n```")
	if !ok || !closed {
		t.Fatal("the review section holds no JSON example")
	}
	doc := manifestDoc()
	doc["review"] = json.RawMessage(example)
	m, err := ParseManifest(encode(t, doc))
	if err != nil {
		t.Fatalf("ParseManifest: %v", err)
	}
	if m.ReviewProblem != "" || m.Review == nil {
		t.Fatalf("Review = %+v, ReviewProblem = %q", m.Review, m.ReviewProblem)
	}
	if len(m.Review.Jumps) != 1 || len(m.Review.Jumps[0].Packages) != 2 || len(m.Review.Left) != 2 || m.Review.Unchanged != 12 || m.Review.CVEDatabase != "2026-11-29" {
		t.Errorf("Review = %+v", m.Review)
	}
}

// parseBoth reads review through an npm and a pip manifest, named by
// ecosystem, with names valid in both.
func parseBoth(t *testing.T, review map[string]any) map[string]struct {
	review  *Review
	problem string
} {
	t.Helper()
	npmDoc, pipDoc := manifestDoc(), pipManifestDoc()
	npmDoc["review"], pipDoc["review"] = review, review
	m, err := ParseManifest(encode(t, npmDoc))
	if err != nil {
		t.Fatalf("ParseManifest: %v", err)
	}
	p, err := ParsePipManifest(encode(t, pipDoc))
	if err != nil {
		t.Fatalf("ParsePipManifest: %v", err)
	}
	return map[string]struct {
		review  *Review
		problem string
	}{"npm": {m.Review, m.ReviewProblem}, "pip": {p.Review, p.ReviewProblem}}
}

func TestReadsTheProjectAReviewCarries(t *testing.T) {
	for name, project := range map[string]string{
		"a plain name":            "pdf-renderer",
		"a scoped npm name":       "@acme/pdf-renderer",
		"100 characters":          strings.Repeat("p", 100),
		"spaces around 100":       "  " + strings.Repeat("p", 100) + "  ",
		"214 bytes":               strings.Repeat("東", 71) + "a",
		"a name with a no-break":  "Rendu\u00a0PDF",
		"letters of other script": "東京リアクト",
		"spaces around a name":    "  pdf-renderer  ",
	} {
		t.Run(name, func(t *testing.T) {
			doc := reviewDoc("jinja2", "3.1.4", "3.1.6")
			doc["project"] = project
			want := wantReview("jinja2", "3.1.4", "3.1.6")
			want.Project = strings.TrimSpace(project)
			for eco, got := range parseBoth(t, doc) {
				if got.problem != "" || !reflect.DeepEqual(got.review, want) {
					t.Errorf("%s: read %+v, %q, want the project %q", eco, got.review, got.problem, want.Project)
				}
			}
			if err := CheckReview(*want, NPM); err != nil {
				t.Errorf("CheckReview refused a review with a project: %v", err)
			}
		})
	}
}

// yankedDoc is a pip review that carries two yanked releases, one with the
// index's reason and one without.
func yankedDoc() map[string]any {
	review := reviewDoc("jinja2", "3.1.4", "3.1.6")
	review["yanked"] = []any{
		map[string]any{"dependency": "redis", "version": "5.0.8", "indexReason": "broken connection pool", "reason": "The pool is unused; 5.0.9 drops Python 3.11."},
		map[string]any{"dependency": "urllib3", "version": "2.2.0", "reason": "Pinned by the vendor until 2027."},
	}
	doc := pipManifestDoc()
	doc["review"] = review
	return doc
}

var wantYanked = []ReviewYanked{
	{Dependency: "redis", Version: "5.0.8", IndexReason: "broken connection pool", Reason: "The pool is unused; 5.0.9 drops Python 3.11."},
	{Dependency: "urllib3", Version: "2.2.0", Reason: "Pinned by the vendor until 2027."},
}

func TestReadReviewKeepsYankedReleases(t *testing.T) {
	m, err := ParsePipManifest(encode(t, yankedDoc()))
	if err != nil {
		t.Fatalf("ParsePipManifest: %v", err)
	}
	if m.Review == nil {
		t.Fatalf("the review was kept out: %s", m.ReviewProblem)
	}
	if !reflect.DeepEqual(m.Review.Yanked, wantYanked) {
		t.Errorf("yanked = %+v, want %+v", m.Review.Yanked, wantYanked)
	}
	if err := CheckReview(*m.Review, Pip); err != nil {
		t.Errorf("CheckReview refused the review the import kept: %v", err)
	}
}

func TestAnUnreadableYankedListKeepsTheReviewOut(t *testing.T) {
	tests := []struct {
		name    string
		edit    func(review map[string]any)
		problem string
	}{
		{"a list of the wrong type", func(r map[string]any) { r["yanked"] = "owned" }, "review.yanked has the wrong type"},
		{"a bad pip name", func(r map[string]any) { entryOf(r, "yanked", 0)["dependency"] = "../owned" }, "review.yanked[0].dependency is not a valid package name"},
		{"no name", func(r map[string]any) { delete(entryOf(r, "yanked", 1), "dependency") }, "review.yanked[1].dependency is missing"},
		{"an inexact version", func(r map[string]any) { entryOf(r, "yanked", 1)["version"] = ">=5.0-owned" }, "review.yanked[1].version is not an exact version"},
		{"a reason with a line separator", func(r map[string]any) { entryOf(r, "yanked", 0)["reason"] = "owned second line" },
			"review.yanked[0].reason holds a control, line-separating, bidirectional or format character"},
		{"no reason", func(r map[string]any) { delete(entryOf(r, "yanked", 1), "reason") }, "review.yanked[1].reason is empty"},
		{"an index reason of 201 characters", func(r map[string]any) { entryOf(r, "yanked", 0)["indexReason"] = "owned" + strings.Repeat("a", 196) },
			"review.yanked[0].indexReason is longer than 200 characters"},
		{"an index reason with a control character", func(r map[string]any) { entryOf(r, "yanked", 0)["indexReason"] = "owned\x1b[31m" },
			"review.yanked[0].indexReason holds a control, line-separating, bidirectional or format character"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			doc := yankedDoc()
			tt.edit(reviewOf(doc))
			m, err := ParsePipManifest(encode(t, doc))
			if err != nil {
				t.Fatalf("ParsePipManifest refused the manifest: %v", err)
			}
			if m.Review != nil || m.ReviewProblem != tt.problem {
				t.Errorf("review = %+v, problem = %q, want it kept out with %q", m.Review, m.ReviewProblem, tt.problem)
			}
			if strings.Contains(m.ReviewProblem, "owned") {
				t.Errorf("problem %q repeats the value", m.ReviewProblem)
			}
		})
	}
}

func TestReadsAReviewWithNoProject(t *testing.T) {
	for eco, got := range parseBoth(t, reviewDoc("jinja2", "3.1.4", "3.1.6")) {
		if got.problem != "" || got.review == nil || got.review.Project != "" {
			t.Fatalf("%s: read %+v, %q, want a review with no project", eco, got.review, got.problem)
		}
		if !reflect.DeepEqual(got.review, wantReview("jinja2", "3.1.4", "3.1.6")) {
			t.Errorf("%s: read %+v", eco, got.review)
		}
	}
	data, err := json.Marshal(*wantReview("jinja2", "3.1.4", "3.1.6"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), `"project"`) {
		t.Errorf("a review with no project writes the key: %s", data)
	}
}

func TestDropsAnUnreadableProjectAndKeepsTheReview(t *testing.T) {
	for name, project := range map[string]any{
		"a bidirectional override, 215 bytes": "pdf\u202e" + strings.Repeat("r", 215-len("pdf\u202e")),
		"a bidirectional override":            "pdf\u202erenderer",
		"215 bytes":                           strings.Repeat("東", 71) + "ab",
		"101 characters":                      strings.Repeat("p", 101),
		"a newline":                           "pdf\nrenderer",
		"a line separator":                    "pdf\u2028renderer",
		"an escape sequence":                  "pdf\x1b[2Jrenderer",
		"empty":                               "",
		"spaces only":                         "   ",
		"a number":                            42,
		"an object":                           map[string]any{"name": "pdf-renderer"},
		"null":                                nil,
	} {
		t.Run(name, func(t *testing.T) {
			if s, ok := project.(string); ok && name == "a bidirectional override, 215 bytes" && len(s) != 215 {
				t.Fatalf("the test name holds %d bytes, want 215", len(s))
			}
			doc := reviewDoc("jinja2", "3.1.4", "3.1.6")
			doc["project"] = project
			want := wantReview("jinja2", "3.1.4", "3.1.6")
			// A null project reads as none written, so nothing was dropped.
			if project != nil {
				want.Dropped = []string{"review.project"}
			}
			for eco, got := range parseBoth(t, doc) {
				if got.problem != "" || !reflect.DeepEqual(got.review, want) {
					t.Errorf("%s: read %+v, %q, want the whole review with no project", eco, got.review, got.problem)
				}
			}
			if s, ok := project.(string); ok {
				r := wantReview("jinja2", "3.1.4", "3.1.6")
				r.Project = s
				if err := CheckReview(*r, NPM); err != nil {
					t.Errorf("CheckReview refused the review over its project: %v", err)
				}
			}
		})
	}
}

// The list's bound holds within the manifest's own cap, and the reader
// stops on it in bounded time.
func TestAYankedListPastTheBoundKeepsTheReviewOut(t *testing.T) {
	doc := yankedDoc()
	review := reviewOf(doc)
	review["yanked"] = repeated(map[string]any{"dependency": "a", "version": "1", "reason": "r"}, maxReviewEntries+1)
	data := encode(t, doc)
	if len(data) > MaxManifestSize {
		t.Fatalf("the manifest holds %d bytes, past the cap of %d", len(data), MaxManifestSize)
	}
	start := time.Now()
	m, err := ParsePipManifest(data)
	if took := time.Since(start); took > readBound {
		t.Errorf("reading 100,001 yanked releases took %v, want under %v", took, readBound)
	}
	if err != nil {
		t.Fatalf("ParsePipManifest refused the manifest: %v", err)
	}
	if want := "review.yanked holds more than 100000 entries"; m.Review != nil || m.ReviewProblem != want {
		t.Errorf("review kept = %v, problem = %q, want it kept out with %q", m.Review != nil, m.ReviewProblem, want)
	}
}

// A review with no yanked release, npm's included, keeps the bytes it had
// before the list existed.
func TestAReviewWithoutYankedKeepsItsBytes(t *testing.T) {
	for _, r := range []*Review{wantReview("express", "4.17.1", "5.1.0"), {Yanked: []ReviewYanked{}}} {
		data, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), `"yanked"`) {
			t.Errorf("review = %s, holds a yanked key", data)
		}
	}
	data, err := json.Marshal(wantReview("express", "4.17.1", "5.1.0"))
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"cves":{"before":[1,2,3,0,1],"after":[0,1,2,0,1]},"updates":[{"name":"express","from":"4.17.1","to":"5.1.0","fixed":[1,1,1,0,0],"left":[0,1,2,0,1]}],"kept":[{"name":"express","version":"4.17.1","jump":"5.1.0"}],"jumps":[{"family":"react 19","packages":[{"name":"express","from":"4.17.1","to":"5.1.0"}],"reason":"The team moved to the next line on 2026-11-20, tests pass."},{"packages":[{"name":"express","from":"4.17.1","to":"5.1.0"}],"reason":"東京 needs this line; é and ü are fine."}],"left":[{"dependency":"express","version":"5.1.0","id":"CVE-2024-0001","severity":"HIGH","package":"express","fixedIn":"","reason":"No release fixes it; the route is disabled."},{"dependency":"express","version":"5.1.0","id":"GHSA-abcd-efgh-ijkl","severity":"LOW","package":"express","fixedIn":"4.17.3, 5.0.0"}],"unchanged":4}`
	if string(data) != want {
		t.Errorf("review = %s\nwant      %s", data, want)
	}
}

func TestCheckReviewReadsTheYankedList(t *testing.T) {
	base := func() Review {
		r := *wantReview("jinja2", "3.1.4", "3.1.6")
		r.Yanked = slices.Clone(wantYanked)
		return r
	}
	if err := CheckReview(base(), Pip); err != nil {
		t.Fatalf("CheckReview refused a review with yanked releases: %v", err)
	}
	tests := []struct {
		name, problem string
		edit          func(r *Review)
	}{
		{"a bad pip name", "review.yanked[0].dependency is not a valid package name", func(r *Review) { r.Yanked[0].Dependency = "../owned" }},
		{"an inexact version", "review.yanked[1].version is not an exact version", func(r *Review) { r.Yanked[1].Version = "^2.2.0-owned" }},
		{"an empty reason", "review.yanked[1].reason is empty", func(r *Review) { r.Yanked[1].Reason = " " }},
		{"an index reason over two lines", "review.yanked[0].indexReason holds a control, line-separating, bidirectional or format character",
			func(r *Review) { r.Yanked[0].IndexReason = "owned second line" }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := base()
			tt.edit(&r)
			err := CheckReview(r, Pip)
			if err == nil || err.Error() != tt.problem {
				t.Errorf("CheckReview = %v, want %q", err, tt.problem)
			}
			assertRepeatsNoValue(t, err)
		})
	}
}

// An import that predates the database date reads a review carrying it as
// it reads any other review: the key is optional and changes no format.
func TestKeepsTheReviewOfAManifestWhoseReviewCarriesTheDatabaseDate(t *testing.T) {
	doc := reviewDoc("jinja2", "3.1.4", "3.1.6")
	doc["cveDatabase"] = "2026-11-29"
	want := wantReview("jinja2", "3.1.4", "3.1.6")
	for eco, got := range parseBoth(t, doc) {
		if got.problem != "" || got.review == nil {
			t.Fatalf("%s: read %+v, %q, want the review kept", eco, got.review, got.problem)
		}
		if !reflect.DeepEqual(got.review.CVEs, want.CVEs) || !reflect.DeepEqual(got.review.Updates, want.Updates) || !reflect.DeepEqual(got.review.Jumps, want.Jumps) ||
			!reflect.DeepEqual(got.review.Left, want.Left) || got.review.Unchanged != want.Unchanged {
			t.Errorf("%s: read %+v, want %+v", eco, got.review, want)
		}
	}
}

func TestReadsTheDatabaseDateAReviewCarries(t *testing.T) {
	for _, day := range []string{"2026-11-29", "2028-02-29", "1999-12-31"} {
		doc := reviewDoc("jinja2", "3.1.4", "3.1.6")
		doc["cveDatabase"] = day
		want := wantReview("jinja2", "3.1.4", "3.1.6")
		want.CVEDatabase = day
		for eco, got := range parseBoth(t, doc) {
			if got.problem != "" || !reflect.DeepEqual(got.review, want) {
				t.Errorf("%s: read %+v, %q, want the date %q", eco, got.review, got.problem, day)
			}
		}
	}
}

func TestDropsAMalformedDatabaseDateAndKeepsTheReview(t *testing.T) {
	for name, day := range map[string]any{
		"month 13":             "2026-13-01",
		"a number":             20261129,
		"300 bytes":            "2026-11-29" + strings.Repeat("0", 290),
		"February 30":          "2026-02-30",
		"February 29 of 2026":  "2026-02-29",
		"a date and a time":    "2026-11-29T06:12:44Z",
		"one-digit month":      "2026-1-29",
		"a space before":       " 2026-11-29",
		"empty":                "",
		"an object":            map[string]any{"day": "2026-11-29"},
		"a bidirectional mark": "2026-11-29\u202e",
	} {
		t.Run(name, func(t *testing.T) {
			doc := reviewDoc("jinja2", "3.1.4", "3.1.6")
			doc["cveDatabase"] = day
			want := wantReview("jinja2", "3.1.4", "3.1.6")
			want.Dropped = []string{"review.cveDatabase"}
			for eco, got := range parseBoth(t, doc) {
				if got.problem != "" || !reflect.DeepEqual(got.review, want) {
					t.Errorf("%s: read %+v, %q, want the whole review with no date", eco, got.review, got.problem)
				}
			}
		})
	}
	doc := reviewDoc("jinja2", "3.1.4", "3.1.6")
	doc["cveDatabase"] = nil
	for eco, got := range parseBoth(t, doc) {
		if got.problem != "" || !reflect.DeepEqual(got.review, wantReview("jinja2", "3.1.4", "3.1.6")) {
			t.Errorf("%s: a null date read %+v, %q, want it read as none written", eco, got.review, got.problem)
		}
	}
}

func TestDropsADatabaseDateWrittenWithAnEscape(t *testing.T) {
	doc := reviewDoc("jinja2", "3.1.4", "3.1.6")
	// The escape decodes to a valid day; the rule reads the value as
	// written.
	doc["cveDatabase"] = json.RawMessage(`"\u0032026-11-29"`)
	want := wantReview("jinja2", "3.1.4", "3.1.6")
	want.Dropped = []string{"review.cveDatabase"}
	for eco, got := range parseBoth(t, doc) {
		if got.problem != "" || !reflect.DeepEqual(got.review, want) {
			t.Errorf("%s: read %+v, %q, want the whole review with no date", eco, got.review, got.problem)
		}
	}
}

func TestNamesADroppedProjectAndADroppedDate(t *testing.T) {
	tests := []struct {
		name    string
		project any
		day     any
		dropped []string
	}{
		{"both", "pdf\u202erenderer", "2026-13-01", []string{"review.project", "review.cveDatabase"}},
		{"the project", 42, "2026-11-29", []string{"review.project"}},
		{"the date", "pdf-renderer", 42, []string{"review.cveDatabase"}},
		{"neither", "pdf-renderer", "2026-11-29", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			doc := reviewDoc("jinja2", "3.1.4", "3.1.6")
			doc["project"], doc["cveDatabase"] = tt.project, tt.day
			for eco, got := range parseBoth(t, doc) {
				if got.review == nil || !slices.Equal(got.review.Dropped, tt.dropped) {
					t.Errorf("%s: read %+v, %q, want dropped %q", eco, got.review, got.problem, tt.dropped)
				}
			}
		})
	}
	doc := reviewDoc("jinja2", "3.1.4", "3.1.6")
	if got := parseBoth(t, doc)["npm"]; got.review == nil || got.review.Dropped != nil {
		t.Errorf("a review with neither field read %+v, want nothing dropped", got.review)
	}
	r := wantReview("jinja2", "3.1.4", "3.1.6")
	r.Dropped = []string{"review.project", "review.cveDatabase"}
	data, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToLower(string(data)), "dropped") {
		t.Errorf("a review writes the fields it dropped: %s", data)
	}
}

func TestCheckReviewAcceptsAReviewWithItsDate(t *testing.T) {
	r := wantReview("jinja2", "3.1.4", "3.1.6")
	r.CVEDatabase = "2026-11-29"
	for _, e := range []Ecosystem{NPM, Pip} {
		if err := CheckReview(*r, e); err != nil {
			t.Errorf("CheckReview(%s) refused a review with its date: %v", e, err)
		}
	}
	data, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"cveDatabase":"2026-11-29"`) {
		t.Errorf("review = %s, want the date under cveDatabase", data)
	}
	if data, _ := json.Marshal(wantReview("jinja2", "3.1.4", "3.1.6")); strings.Contains(string(data), "cveDatabase") {
		t.Errorf("a review with no date writes the key: %s", data)
	}
}

// peersDoc is a review that carries an add's peer conflicts, with names
// and versions valid in npm and pip alike.
func peersDoc() map[string]any {
	review := reviewDoc("react-dom", "18.3.1", "19.1.0")
	review["peers"] = []any{
		map[string]any{"dependency": "react-beautiful-dnd", "version": "13.1.1", "peer": "react", "range": "^16.8.5 || ^17.0.0 || ^18.0.0", "projectVersion": "19.1.0", "reason": "Runs on react 19 in our tests."},
		map[string]any{"dependency": "react-dom", "version": "19.1.0", "peer": "react", "range": "^19.1.0", "projectVersion": "18.3.1", "reason": "React moves with it in the next release."},
	}
	return review
}

var wantPeers = []ReviewPeer{
	{Dependency: "react-beautiful-dnd", Version: "13.1.1", Peer: "react", Range: "^16.8.5 || ^17.0.0 || ^18.0.0", ProjectVersion: "19.1.0", Reason: "Runs on react 19 in our tests."},
	{Dependency: "react-dom", Version: "19.1.0", Peer: "react", Range: "^19.1.0", ProjectVersion: "18.3.1", Reason: "React moves with it in the next release."},
}

func TestReadsThePeerConflictsAReviewCarries(t *testing.T) {
	for eco, got := range parseBoth(t, peersDoc()) {
		if got.review == nil {
			t.Fatalf("%s: the review was kept out: %s", eco, got.problem)
		}
		if !reflect.DeepEqual(got.review.Peers, wantPeers) {
			t.Errorf("%s: peers = %+v, want %+v", eco, got.review.Peers, wantPeers)
		}
	}
	r := wantReview("react-dom", "18.3.1", "19.1.0")
	r.Peers = wantPeers
	if err := CheckReview(*r, NPM); err != nil {
		t.Errorf("CheckReview refused the peer conflicts the import keeps: %v", err)
	}
}

func TestAnUnreadablePeerListKeepsTheReviewOut(t *testing.T) {
	tests := []struct {
		name    string
		edit    func(review map[string]any)
		problem string
	}{
		{"a list of the wrong type", func(r map[string]any) { r["peers"] = "owned" }, "review.peers has the wrong type"},
		{"a bad package name", func(r map[string]any) { entryOf(r, "peers", 0)["dependency"] = "../owned" }, "review.peers[0].dependency is not a valid package name"},
		{"no package", func(r map[string]any) { delete(entryOf(r, "peers", 1), "dependency") }, "review.peers[1].dependency is missing"},
		{"an inexact version", func(r map[string]any) { entryOf(r, "peers", 0)["version"] = ">=13-owned" }, "review.peers[0].version is not an exact version"},
		{"a bad peer name", func(r map[string]any) { entryOf(r, "peers", 1)["peer"] = "../owned" }, "review.peers[1].peer is not a valid package name"},
		{"an inexact project version", func(r map[string]any) { entryOf(r, "peers", 0)["projectVersion"] = "^19-owned" }, "review.peers[0].projectVersion is not an exact version"},
		{"a range of 257 bytes", func(r map[string]any) { entryOf(r, "peers", 0)["range"] = "owned" + strings.Repeat("1", 252) }, "review.peers[0].range is longer than 256 bytes"},
		{"a range with a control character", func(r map[string]any) { entryOf(r, "peers", 1)["range"] = "^18\x1b[31mowned" },
			"review.peers[1].range holds a control or unprintable character"},
		{"a range with a bidirectional override", func(r map[string]any) { entryOf(r, "peers", 1)["range"] = "^18\u202eowned" },
			"review.peers[1].range holds a control or unprintable character"},
		{"a reason with a line separator", func(r map[string]any) { entryOf(r, "peers", 0)["reason"] = "owned\u2028second line" },
			"review.peers[0].reason holds a control, line-separating, bidirectional or format character"},
		{"no reason", func(r map[string]any) { delete(entryOf(r, "peers", 1), "reason") }, "review.peers[1].reason is empty"},
		{"a reason of 301 characters", func(r map[string]any) { entryOf(r, "peers", 0)["reason"] = "owned" + strings.Repeat("a", 296) },
			"review.peers[0].reason is longer than 300 characters"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			review := peersDoc()
			tt.edit(review)
			for eco, got := range parseBoth(t, review) {
				if got.review != nil || got.problem != tt.problem {
					t.Errorf("%s: review = %+v, problem = %q, want it kept out with %q", eco, got.review, got.problem, tt.problem)
				}
				if strings.Contains(got.problem, "owned") {
					t.Errorf("%s: problem %q repeats the value", eco, got.problem)
				}
			}
		})
	}
}

// The list's bound holds within the manifest's own cap, and the reader
// stops on it in bounded time.
func TestAPeerListPastTheBoundKeepsTheReviewOut(t *testing.T) {
	doc := manifestDoc()
	review := reviewDoc("react-dom", "18.3.1", "19.1.0")
	review["peers"] = repeated(map[string]any{"dependency": "a", "version": "1.0.0", "peer": "b", "range": "1", "projectVersion": "2.0.0", "reason": "r"}, maxReviewEntries+1)
	doc["review"] = review
	data := encode(t, doc)
	if len(data) > MaxManifestSize {
		t.Fatalf("the manifest holds %d bytes, past the cap of %d", len(data), MaxManifestSize)
	}
	start := time.Now()
	m, err := ParseManifest(data)
	if took := time.Since(start); took > readBound {
		t.Errorf("reading 100,001 peer conflicts took %v, want under %v", took, readBound)
	}
	if err != nil {
		t.Fatalf("ParseManifest refused the manifest: %v", err)
	}
	if want := "review.peers holds more than 100000 entries"; m.Review != nil || m.ReviewProblem != want {
		t.Errorf("review kept = %v, problem = %q, want it kept out with %q", m.Review != nil, m.ReviewProblem, want)
	}
}

// An update's review carries no peer conflict and keeps the bytes it had
// before the list existed.
func TestAReviewWithoutPeersWritesNoKey(t *testing.T) {
	for _, r := range []*Review{wantReview("express", "4.17.1", "5.1.0"), {Peers: []ReviewPeer{}}} {
		data, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), `"peers"`) {
			t.Errorf("review = %s, holds a peers key", data)
		}
	}
}

// addsDoc is a review that carries an add's lists, with names and
// versions valid in npm and pip alike.
func addsDoc() map[string]any {
	review := reviewDoc("react-dom", "18.3.1", "19.1.0")
	review["added"] = []any{
		map[string]any{"name": "react-beautiful-dnd", "version": "13.1.1"},
		map[string]any{"name": "zod", "version": "3.23.8"},
		map[string]any{"name": "css-box-model", "version": "1.2.1", "via": "react-beautiful-dnd"},
		map[string]any{"name": "tiny-invariant", "version": "1.3.3", "via": "react-dom"},
	}
	review["peers"] = []any{
		map[string]any{"dependency": "react-beautiful-dnd", "version": "13.1.1", "peer": "react", "range": "^16.8.5 || ^17.0.0 || ^18.0.0", "projectVersion": "19.1.0", "reason": "Runs on react 19 in our tests."},
	}
	return review
}

func TestKeepsTheReviewOfAManifestWhoseReviewCarriesAnAddsLists(t *testing.T) {
	for eco, got := range parseBoth(t, addsDoc()) {
		if got.review == nil || got.problem != "" {
			t.Errorf("%s: the review was kept out: %q", eco, got.problem)
		}
	}
}

var wantAdded = []ReviewAdded{
	{Name: "react-beautiful-dnd", Version: "13.1.1"},
	{Name: "zod", Version: "3.23.8"},
	{Name: "css-box-model", Version: "1.2.1", Via: "react-beautiful-dnd"},
	{Name: "tiny-invariant", Version: "1.3.3", Via: "react-dom"},
}

func TestReadsThePackagesAnAddBringsAndItsPeerConflicts(t *testing.T) {
	for eco, got := range parseBoth(t, addsDoc()) {
		if got.review == nil {
			t.Fatalf("%s: the review was kept out: %s", eco, got.problem)
		}
		if !reflect.DeepEqual(got.review.Added, wantAdded) {
			t.Errorf("%s: added = %+v, want %+v", eco, got.review.Added, wantAdded)
		}
		if !reflect.DeepEqual(got.review.Peers, wantPeers[:1]) {
			t.Errorf("%s: peers = %+v, want %+v", eco, got.review.Peers, wantPeers[:1])
		}
	}
	r := wantReview("react-dom", "18.3.1", "19.1.0")
	r.Added, r.Peers = wantAdded, wantPeers[:1]
	for _, eco := range []Ecosystem{NPM, Pip} {
		if err := CheckReview(*r, eco); err != nil {
			t.Errorf("CheckReview(%s) refused the lists the import keeps: %v", eco, err)
		}
	}
}

// assertKeptOut reads review through both ecosystems and wants it kept out
// with problem, which repeats no value marked "owned".
func assertKeptOut(t *testing.T, review map[string]any, problem string) {
	t.Helper()
	for eco, got := range parseBoth(t, review) {
		if got.review != nil || got.problem != problem {
			t.Errorf("%s: review = %+v, problem = %q, want it kept out with %q", eco, got.review, got.problem, problem)
		}
		if strings.Contains(got.problem, "owned") {
			t.Errorf("%s: problem %q repeats the value", eco, got.problem)
		}
	}
}

func TestKeepsOutAReviewWhoseAddedListNamesAVersionTheEcosystemRefuses(t *testing.T) {
	tests := []struct {
		name    string
		edit    func(review map[string]any)
		problem string
	}{
		{"an inexact version", func(r map[string]any) { entryOf(r, "added", 3)["version"] = ">=1-owned" }, "review.added[3].version is not an exact version"},
		{"no version", func(r map[string]any) { delete(entryOf(r, "added", 3), "version") }, "review.added[3].version is missing"},
		{"a bad package name", func(r map[string]any) { entryOf(r, "added", 1)["name"] = "../owned" }, "review.added[1].name is not a valid package name"},
		{"no name", func(r map[string]any) { delete(entryOf(r, "added", 0), "name") }, "review.added[0].name is missing"},
		{"a via that is no package name", func(r map[string]any) { entryOf(r, "added", 2)["via"] = "../owned" }, "review.added[2].via is not a valid package name"},
		{"a list of the wrong type", func(r map[string]any) { r["added"] = "owned" }, "review.added has the wrong type"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			review := addsDoc()
			tt.edit(review)
			assertKeptOut(t, review, tt.problem)
		})
	}
}

func TestKeepsOutAPeerRangeOrReasonPastItsBoundOrWithAControlCharacter(t *testing.T) {
	review := addsDoc()
	entryOf(review, "peers", 0)["range"] = strings.Repeat("1", maxRangeBytes)
	for eco, got := range parseBoth(t, review) {
		if got.review == nil {
			t.Errorf("%s: a range of %d bytes kept the review out: %s", eco, maxRangeBytes, got.problem)
		}
	}
	tests := []struct {
		name    string
		edit    func(peer map[string]any)
		problem string
	}{
		{"a range past its bound", func(p map[string]any) { p["range"] = "owned" + strings.Repeat("1", maxRangeBytes-4) }, "review.peers[0].range is longer than 256 bytes"},
		{"a range with a control character", func(p map[string]any) { p["range"] = "^18\x07owned" }, "review.peers[0].range holds a control or unprintable character"},
		{"a reason past its bound", func(p map[string]any) { p["reason"] = "owned" + strings.Repeat("a", MaxReasonRunes-4) }, "review.peers[0].reason is longer than 300 characters"},
		{"a reason with a control character", func(p map[string]any) { p["reason"] = "owned\x1b[2J" }, "review.peers[0].reason holds a control, line-separating, bidirectional or format character"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			review := addsDoc()
			tt.edit(entryOf(review, "peers", 0))
			assertKeptOut(t, review, tt.problem)
		})
	}
}

func TestKeepsOutAHiddenPackageWhoseViaNamesNoAddedPackage(t *testing.T) {
	for name, via := range map[string]string{
		"a package the add does not hold":     "lodash",
		"a hidden package of the list":        "css-box-model",
		"a dependency the review keeps alone": "kept-owned",
	} {
		t.Run(name, func(t *testing.T) {
			review := addsDoc()
			review["kept"] = []any{map[string]any{"name": "kept-owned", "version": "1.0.0", "jump": "2.0.0"}}
			entryOf(review, "added", 2)["via"] = via
			assertKeptOut(t, review, "review.added[2].via names no added package")
		})
	}
}

// readBound guards the 100,001-entry reads against a reader that grows
// faster than its input. The race detector on a shared runner took 10.4 s
// on a linear reader, so 60 s leaves room while a quadratic one still fails.
const readBound = 60 * time.Second

// The bound holds within the manifest's own cap, and the reader stops on it
// before it reads a single entry: each entry here breaks a rule, so a
// reader that checked entries first would name that entry instead.
func TestHoldsAtMost100000EntriesInEachList(t *testing.T) {
	for list, entry := range map[string]map[string]any{
		"added": {"name": "a", "version": "1.0.0", "via": "b"},
		"peers": {"dependency": "a", "version": "1.0.0", "peer": "b", "range": "1", "projectVersion": "2.0.0"},
	} {
		t.Run(list, func(t *testing.T) {
			doc := manifestDoc()
			review := reviewDoc("react-dom", "18.3.1", "19.1.0")
			review[list] = repeated(entry, maxReviewEntries+1)
			doc["review"] = review
			data := encode(t, doc)
			if len(data) > MaxManifestSize {
				t.Fatalf("the manifest holds %d bytes, past the cap of %d", len(data), MaxManifestSize)
			}
			start := time.Now()
			m, err := ParseManifest(data)
			if took := time.Since(start); took > readBound {
				t.Errorf("reading 100,001 entries took %v, want under %v", took, readBound)
			}
			if err != nil {
				t.Fatalf("ParseManifest refused the manifest: %v", err)
			}
			if want := "review." + list + " holds more than 100000 entries"; m.Review != nil || m.ReviewProblem != want {
				t.Errorf("review kept = %v, problem = %q, want it kept out with %q", m.Review != nil, m.ReviewProblem, want)
			}
		})
	}
}

func TestReadsAReviewWithoutTheListsAsBefore(t *testing.T) {
	for eco, got := range parseBoth(t, reviewDoc("react-dom", "18.3.1", "19.1.0")) {
		if want := wantReview("react-dom", "18.3.1", "19.1.0"); !reflect.DeepEqual(got.review, want) {
			t.Errorf("%s: review = %+v (%q), want %+v", eco, got.review, got.problem, want)
		}
	}
	data, err := json.Marshal(wantReview("react-dom", "18.3.1", "19.1.0"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), `"added"`) || strings.Contains(string(data), `"peers"`) {
		t.Errorf("a review without the lists writes them: %s", data)
	}
}

func TestKeepsAHiddenPackageWhoseViaNamesADependencyTheReviewMoves(t *testing.T) {
	for name, keep := range map[string]string{
		"named in updates alone": "updates",
		"named in jumps alone":   "jumps",
	} {
		t.Run(name, func(t *testing.T) {
			review := addsDoc()
			for _, list := range []string{"updates", "jumps"} {
				if list != keep {
					review[list] = []any{}
				}
			}
			for eco, got := range parseBoth(t, review) {
				if got.review == nil || got.problem != "" {
					t.Errorf("%s: the review was kept out: %q", eco, got.problem)
				}
			}
		})
	}
}

// missingDoc is a review that names two dependencies the archive does not
// carry, with names and versions valid in npm and pip alike.
func missingDoc() map[string]any {
	review := reviewDoc("react-dom", "18.3.1", "19.1.0")
	review["missing"] = []any{
		map[string]any{"dependency": "xlsx", "version": "0.20.3", "registry": "registry.npmjs.org", "reason": "The vendor ships it as a tarball we carry apart."},
		map[string]any{"dependency": "zod", "version": "3.23.8", "registry": "nexus.example.org:8443", "reason": "It crosses next week."},
	}
	return review
}

var wantMissing = []ReviewMissing{
	{Dependency: "xlsx", Version: "0.20.3", Registry: "registry.npmjs.org", Reason: "The vendor ships it as a tarball we carry apart."},
	{Dependency: "zod", Version: "3.23.8", Registry: "nexus.example.org:8443", Reason: "It crosses next week."},
}

func TestKeepsTheReviewOfAManifestWhoseReviewCarriesLeftOutDependencies(t *testing.T) {
	for eco, got := range parseBoth(t, missingDoc()) {
		if got.review == nil || got.problem != "" {
			t.Errorf("%s: the review was kept out: %q", eco, got.problem)
		}
	}
}

func TestReadsTheLeftOutDependenciesAReviewCarries(t *testing.T) {
	for eco, got := range parseBoth(t, missingDoc()) {
		if got.review == nil {
			t.Fatalf("%s: the review was kept out: %s", eco, got.problem)
		}
		if !reflect.DeepEqual(got.review.Missing, wantMissing) {
			t.Errorf("%s: missing = %+v, want %+v", eco, got.review.Missing, wantMissing)
		}
	}
	r := wantReview("react-dom", "18.3.1", "19.1.0")
	r.Missing = wantMissing
	for _, eco := range []Ecosystem{NPM, Pip} {
		if err := CheckReview(*r, eco); err != nil {
			t.Errorf("CheckReview(%s) refused the left-out dependencies the import keeps: %v", eco, err)
		}
	}
}

// keptOut runs each edit on signalsDoc through both readers and wants the
// review kept out with the problem named for that ecosystem, or kept when
// the problem is empty. No problem repeats the planted "owned".
func keptOut(t *testing.T, tests []struct {
	name    string
	edit    func(review map[string]any)
	problem map[string]string
}) {
	t.Helper()
	keptOutOf(t, signalsDoc, tests)
}

// keptOutOf is keptOut on each edit of the review doc makes.
func keptOutOf(t *testing.T, doc func() map[string]any, tests []struct {
	name    string
	edit    func(review map[string]any)
	problem map[string]string
}) {
	t.Helper()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			review := doc()
			tt.edit(review)
			for eco, got := range parseBoth(t, review) {
				want := tt.problem[eco]
				if (want == "") != (got.review != nil) || got.problem != want {
					t.Errorf("%s: review kept = %v, problem = %q, want %q", eco, got.review != nil, got.problem, want)
				}
				if strings.Contains(got.problem, "owned") {
					t.Errorf("%s: problem %q repeats the value", eco, got.problem)
				}
			}
		})
	}
}

func both(problem string) map[string]string { return map[string]string{"npm": problem, "pip": problem} }

func TestKeepsOutAReviewWhoseLeftOutHostIsNotAHostName(t *testing.T) {
	notHost := both("review.missing[0].registry is not a host name with an optional port")
	keptOut(t, []struct {
		name    string
		edit    func(review map[string]any)
		problem map[string]string
	}{
		{"a path", func(r map[string]any) { entryOf(r, "missing", 0)["registry"] = "registry.npmjs.org/owned" }, notHost},
		{"user information", func(r map[string]any) { entryOf(r, "missing", 0)["registry"] = "owned:secret@registry.npmjs.org" }, notHost},
		{"a space", func(r map[string]any) { entryOf(r, "missing", 0)["registry"] = "owned host" }, notHost},
		{"a control character", func(r map[string]any) { entryOf(r, "missing", 0)["registry"] = "owned\x1b[31m.org" }, notHost},
		{"a bidirectional override", func(r map[string]any) { entryOf(r, "missing", 0)["registry"] = "owned\u202e.org" }, notHost},
		{"no host", func(r map[string]any) { delete(entryOf(r, "missing", 1), "registry") }, both("review.missing[1].registry is missing")},
		{"262 bytes", func(r map[string]any) { entryOf(r, "missing", 0)["registry"] = "owned" + strings.Repeat("a", 257) },
			both("review.missing[0].registry is longer than 261 bytes")},
		{"an address with a port", func(r map[string]any) { entryOf(r, "missing", 0)["registry"] = "[::1]:4873" }, both("")},
		{"261 bytes", func(r map[string]any) { entryOf(r, "missing", 0)["registry"] = strings.Repeat("a", 253) + ".org:443" }, both("")},
	})
}

func TestKeepsOutALeftOutVersionTheEcosystemRefuses(t *testing.T) {
	keptOut(t, []struct {
		name    string
		edit    func(review map[string]any)
		problem map[string]string
	}{
		{"a range", func(r map[string]any) { entryOf(r, "missing", 0)["version"] = ">=0.20-owned" }, both("review.missing[0].version is not an exact version")},
		{"no version", func(r map[string]any) { delete(entryOf(r, "missing", 1), "version") }, both("review.missing[1].version is missing")},
		{"a version npm refuses and pip takes", func(r map[string]any) { entryOf(r, "missing", 1)["version"] = "3.23" },
			map[string]string{"npm": "review.missing[1].version is not an exact version", "pip": ""}},
		{"a scoped name pip refuses", func(r map[string]any) { entryOf(r, "missing", 0)["dependency"] = "@sheetjs/xlsx" },
			map[string]string{"npm": "", "pip": "review.missing[0].dependency is not a valid package name"}},
		{"a bad name", func(r map[string]any) { entryOf(r, "missing", 0)["dependency"] = "../owned" }, both("review.missing[0].dependency is not a valid package name")},
		{"a list of the wrong type", func(r map[string]any) { r["missing"] = "owned" }, both("review.missing has the wrong type")},
	})
}

func TestKeepsOutALeftOutReasonPastItsBoundOrWithAControlCharacter(t *testing.T) {
	keptOut(t, []struct {
		name    string
		edit    func(review map[string]any)
		problem map[string]string
	}{
		{"301 characters", func(r map[string]any) { entryOf(r, "missing", 0)["reason"] = "owned" + strings.Repeat("a", 296) },
			both("review.missing[0].reason is longer than 300 characters")},
		{"a control character", func(r map[string]any) { entryOf(r, "missing", 1)["reason"] = "owned\x1b[31m" },
			both("review.missing[1].reason holds a control, line-separating, bidirectional or format character")},
		{"a line separator", func(r map[string]any) { entryOf(r, "missing", 0)["reason"] = "owned second line" },
			both("review.missing[0].reason holds a control, line-separating, bidirectional or format character")},
		{"no reason", func(r map[string]any) { delete(entryOf(r, "missing", 1), "reason") }, both("review.missing[1].reason is empty")},
		{"300 characters", func(r map[string]any) { entryOf(r, "missing", 0)["reason"] = strings.Repeat("é", 300) }, both("")},
	})
}

// The list's bound holds within the manifest's own cap, and the reader
// stops on it in bounded time.
func TestHoldsAtMost100000LeftOutEntries(t *testing.T) {
	doc := manifestDoc()
	review := reviewDoc("react-dom", "18.3.1", "19.1.0")
	review["missing"] = repeated(map[string]any{"dependency": "a", "version": "1.0.0", "registry": "h", "reason": "r"}, maxReviewEntries+1)
	doc["review"] = review
	data := encode(t, doc)
	if len(data) > MaxManifestSize {
		t.Fatalf("the manifest holds %d bytes, past the cap of %d", len(data), MaxManifestSize)
	}
	start := time.Now()
	m, err := ParseManifest(data)
	if took := time.Since(start); took > readBound {
		t.Errorf("reading 100,001 left-out dependencies took %v, want under %v", took, readBound)
	}
	if err != nil {
		t.Fatalf("ParseManifest refused the manifest: %v", err)
	}
	if want := "review.missing holds more than 100000 entries"; m.Review != nil || m.ReviewProblem != want {
		t.Errorf("review kept = %v, problem = %q, want it kept out with %q", m.Review != nil, m.ReviewProblem, want)
	}
	review["missing"] = repeated(map[string]any{"dependency": "a", "version": "1.0.0", "registry": "h", "reason": "r"}, maxReviewEntries)
	if m, err = ParseManifest(encode(t, doc)); err != nil || m.Review == nil || len(m.Review.Missing) != maxReviewEntries {
		t.Errorf("a list of 100,000 was kept out: %q (%v)", m.ReviewProblem, err)
	}
}

func TestReadsAReviewWithoutTheListAsBefore(t *testing.T) {
	for eco, got := range parseBoth(t, reviewDoc("express", "4.17.1", "5.1.0")) {
		if want := wantReview("express", "4.17.1", "5.1.0"); got.review == nil || !reflect.DeepEqual(got.review, want) {
			t.Errorf("%s: review = %+v (%q), want %+v", eco, got.review, got.problem, want)
		}
	}
	for _, r := range []*Review{wantReview("express", "4.17.1", "5.1.0"), {Missing: []ReviewMissing{}}} {
		data, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), `"missing"`) {
			t.Errorf("review = %s, holds a missing key", data)
		}
	}
}

// signalsDoc is missingDoc with the signals check, two signalled packages
// and a pin, with names and versions valid in npm and pip alike.
func signalsDoc() map[string]any {
	review := missingDoc()
	review["signalsChecked"] = map[string]any{
		"day": "2026-12-03", "registry": "registry.npmjs.org", "osv": "api.osv.dev",
		"lists": []any{"2026-11-30 sha256:" + strings.Repeat("ab", 32)},
	}
	review["signals"] = []any{
		map[string]any{
			"name": "zod", "version": "3.23.8", "path": []any{"react-dom"},
			"signals": []any{
				map[string]any{
					"kind": "new-publisher", "seen": "2026-12-03", "source": map[string]any{"kind": "registry", "host": "registry.npmjs.org"},
					"facts": map[string]any{
						"publisher": "mallory", "published": "2026-12-01T10:00:00Z", "earlierCount": 1,
						"earlier": []any{map[string]any{"from": "3.0.0", "to": "3.23.7", "count": 40, "firstDate": "2021-03-07", "lastDate": "2026-11-01", "publisher": "colinhacks"}},
					},
				},
				map[string]any{
					"kind": "install-script", "seen": "2026-12-03", "source": map[string]any{"kind": "registry", "host": "registry.npmjs.org"},
					"facts": map[string]any{"script": "postinstall", "command": "node setup.js"},
				},
			},
			"reason": "The maintainer handed the package over on 2026-11-30.",
		},
		map[string]any{
			"name": "expres", "version": "1.0.0",
			"signals": []any{
				map[string]any{
					"kind": "look-alike", "seen": "2026-12-03", "source": map[string]any{"kind": "popular", "list": "2026-11-30 sha256:" + strings.Repeat("ab", 32)},
					"facts": map[string]any{"like": "express", "edits": 1, "rank": 3},
				},
			},
			"reason": "Our own fork, published under this name.",
		},
	}
	review["pins"] = []any{
		map[string]any{"name": "xlsx", "from": "0.20.3", "to": "0.20.2", "path": []any{"react-dom"}, "reason": "Held to the version before the new publisher."},
	}
	return review
}

func TestKeepsTheReviewOfAManifestWhoseReviewCarriesSignals(t *testing.T) {
	for eco, got := range parseBoth(t, signalsDoc()) {
		if got.review == nil || got.problem != "" {
			t.Errorf("%s: the review was kept out: %q", eco, got.problem)
		}
	}
}

func TestReadsTheSignalsAReviewCarries(t *testing.T) {
	for eco, got := range parseBoth(t, signalsDoc()) {
		if got.review == nil {
			t.Fatalf("%s: the review was kept out: %s", eco, got.problem)
		}
		r := got.review
		if r.SignalsChecked == nil || r.SignalsChecked.Day != "2026-12-03" || r.SignalsChecked.OSV != "api.osv.dev" || len(r.SignalsChecked.Lists) != 1 {
			t.Errorf("%s: signalsChecked = %+v", eco, r.SignalsChecked)
		}
		if len(r.Signals) != 2 || r.Signals[0].Reason != "The maintainer handed the package over on 2026-11-30." ||
			len(r.Signals[0].Signals) != 2 || r.Signals[0].Signals[0].Facts.Publisher != "mallory" ||
			len(r.Signals[0].Signals[0].Facts.Earlier) != 1 || r.Signals[0].Signals[1].Facts.Command != "node setup.js" ||
			r.Signals[1].Signals[0].Facts.Like != "express" {
			t.Errorf("%s: signals = %+v", eco, r.Signals)
		}
		if len(r.Pins) != 1 || r.Pins[0].To != "0.20.2" || r.Pins[0].Reason == "" {
			t.Errorf("%s: pins = %+v", eco, r.Pins)
		}
		if err := CheckReview(*r, Ecosystem(map[string]string{"npm": string(NPM), "pip": string(Pip)}[eco])); err != nil {
			t.Errorf("%s: CheckReview refused the signals the import keeps: %v", eco, err)
		}
	}
}

func signalOf(r map[string]any, i, j int) map[string]any {
	return entryOf(r, "signals", i)["signals"].([]any)[j].(map[string]any)
}

func factsOf(r map[string]any, i, j int) map[string]any {
	return signalOf(r, i, j)["facts"].(map[string]any)
}

func TestKeepsOutASignalWhoseKindIsNotOneOfTheFive(t *testing.T) {
	keptOut(t, []struct {
		name    string
		edit    func(review map[string]any)
		problem map[string]string
	}{
		{"another kind", func(r map[string]any) { signalOf(r, 0, 1)["kind"] = "owned" },
			both("review.signals[0].signals[1].kind is not one of new-publisher, provenance-gone, look-alike, new-package, install-script")},
		{"no kind", func(r map[string]any) { delete(signalOf(r, 1, 0), "kind") },
			both("review.signals[1].signals[0].kind is not one of new-publisher, provenance-gone, look-alike, new-package, install-script")},
		{"no signal", func(r map[string]any) { entryOf(r, "signals", 1)["signals"] = []any{} }, both("review.signals[1].signals is empty")},
		{"no reason", func(r map[string]any) { delete(entryOf(r, "signals", 1), "reason") }, both("review.signals[1].reason is empty")},
		{"a bad name", func(r map[string]any) { entryOf(r, "signals", 0)["name"] = "../owned" }, both("review.signals[0].name is not a valid package name")},
		{"a bad path name", func(r map[string]any) { entryOf(r, "signals", 0)["path"] = []any{"../owned"} }, both("review.signals[0].path[0] is not a valid package name")},
		{"a range for a pin", func(r map[string]any) { entryOf(r, "pins", 0)["to"] = ">=0.20-owned" }, both("review.pins[0].to is not an exact version")},
		{"a pin with no reason", func(r map[string]any) { delete(entryOf(r, "pins", 0), "reason") }, both("review.pins[0].reason is empty")},
	})
}

func TestKeepsOutASeenDayThatIsNotAUTCDay(t *testing.T) {
	keptOut(t, []struct {
		name    string
		edit    func(review map[string]any)
		problem map[string]string
	}{
		{"an instant for a day", func(r map[string]any) { signalOf(r, 0, 0)["seen"] = "2026-12-03T10:00:00Z" }, both("review.signals[0].signals[0].seen is not a UTC day")},
		{"no day", func(r map[string]any) { delete(signalOf(r, 0, 0), "seen") }, both("review.signals[0].signals[0].seen is not a UTC day")},
		{"text", func(r map[string]any) { signalOf(r, 1, 0)["seen"] = "owned" }, both("review.signals[1].signals[0].seen is not a UTC day")},
		{"a check's day", func(r map[string]any) { r["signalsChecked"].(map[string]any)["day"] = "2026-13-01" }, both("review.signalsChecked.day is not a UTC day")},
		{"a day for an instant", func(r map[string]any) { factsOf(r, 0, 0)["published"] = "2026-12-01" },
			both("review.signals[0].signals[0].facts.published is not a UTC instant to the second")},
		{"an instant with an offset", func(r map[string]any) { factsOf(r, 0, 0)["published"] = "2026-12-01T10:00:00+02:00" },
			both("review.signals[0].signals[0].facts.published is not a UTC instant to the second")},
		{"a run's day", func(r map[string]any) {
			factsOf(r, 0, 0)["earlier"].([]any)[0].(map[string]any)["lastDate"] = "owned"
		}, both("review.signals[0].signals[0].facts.earlier[0].lastDate is not a UTC day")},
		{"an instant for a crossing's day", func(r map[string]any) {
			signalOf(r, 0, 0)["source"] = map[string]any{"kind": "project", "project": "shop", "crossing": "2026-12-03T00:00:00Z"}
		}, both("review.signals[0].signals[0].source.crossing is not a UTC day")},
		{"a crossing's day", func(r map[string]any) {
			signalOf(r, 0, 0)["source"] = map[string]any{"kind": "project", "project": "shop", "crossing": "2026-11-20"}
		}, both("")},
		{"a run with one date", func(r map[string]any) {
			factsOf(r, 0, 0)["earlier"].([]any)[0].(map[string]any)["firstDate"] = ""
		}, both("review.signals[0].signals[0].facts.earlier[0].firstDate is not a UTC day")},
		{"a run with no dates", func(r map[string]any) {
			run := factsOf(r, 0, 0)["earlier"].([]any)[0].(map[string]any)
			run["firstDate"], run["lastDate"] = "", ""
		}, both("")},
	})
}

func TestKeepsOutASourceHostThatIsNotAHostName(t *testing.T) {
	keptOut(t, []struct {
		name    string
		edit    func(review map[string]any)
		problem map[string]string
	}{
		{"a path", func(r map[string]any) {
			signalOf(r, 0, 0)["source"].(map[string]any)["host"] = "registry.npmjs.org/owned"
		},
			both("review.signals[0].signals[0].source.host is not a host name with an optional port")},
		{"user information", func(r map[string]any) {
			signalOf(r, 0, 1)["source"].(map[string]any)["host"] = "owned:secret@registry.npmjs.org"
		},
			both("review.signals[0].signals[1].source.host is not a host name with an optional port")},
		{"262 bytes", func(r map[string]any) {
			signalOf(r, 0, 0)["source"].(map[string]any)["host"] = "owned" + strings.Repeat("a", 257)
		},
			both("review.signals[0].signals[0].source.host is longer than 261 bytes")},
		{"another source kind", func(r map[string]any) { signalOf(r, 0, 0)["source"].(map[string]any)["kind"] = "owned" },
			both("review.signals[0].signals[0].source.kind is not one of registry, popular, project")},
		{"the check's OSV", func(r map[string]any) { r["signalsChecked"].(map[string]any)["osv"] = "owned host" },
			both("review.signalsChecked.osv is not a host name with an optional port")},
		{"the check's registry missing", func(r map[string]any) { delete(r["signalsChecked"].(map[string]any), "registry") },
			both("review.signalsChecked.registry is missing")},
		{"an address with a port", func(r map[string]any) { signalOf(r, 0, 0)["source"].(map[string]any)["host"] = "[::1]:4873" }, both("")},
	})
}

func TestKeepsOutAFactPastItsBoundOrWithAControlCharacter(t *testing.T) {
	keptOut(t, []struct {
		name    string
		edit    func(review map[string]any)
		problem map[string]string
	}{
		{"an account of 101 characters", func(r map[string]any) { factsOf(r, 0, 0)["publisher"] = "owned" + strings.Repeat("a", 96) },
			both("review.signals[0].signals[0].facts.publisher is longer than 100 characters")},
		{"a command of 201 characters", func(r map[string]any) { factsOf(r, 0, 1)["command"] = "owned" + strings.Repeat("a", 196) },
			both("review.signals[0].signals[1].facts.command is longer than 200 characters")},
		{"a command with a control character", func(r map[string]any) { factsOf(r, 0, 1)["command"] = "owned\x1b[31m" },
			both("review.signals[0].signals[1].facts.command holds a control, line-separating, bidirectional or format character")},
		{"a run's publisher with a line separator", func(r map[string]any) {
			factsOf(r, 0, 0)["earlier"].([]any)[0].(map[string]any)["publisher"] = "owned "
		}, both("review.signals[0].signals[0].facts.earlier[0].publisher holds a control, line-separating, bidirectional or format character")},
		{"a repository of 256 bytes", func(r map[string]any) { factsOf(r, 0, 0)["repository"] = "owned" + strings.Repeat("a", 251) },
			both("review.signals[0].signals[0].facts.repository is longer than 255 bytes")},
		{"a digest that is not 64 hex digits", func(r map[string]any) {
			factsOf(r, 0, 0)["before"] = map[string]any{"version": "3.23.7", "statement": "owned"}
		},
			both("review.signals[0].signals[0].facts.before.statement is not 64 lowercase hex digits")},
		{"a negative count", func(r map[string]any) { factsOf(r, 1, 0)["edits"] = -1 }, both("review.signals[1].signals[0].facts.edits is negative")},
		{"21 runs", func(r map[string]any) {
			factsOf(r, 0, 0)["earlier"] = repeated(map[string]any{"from": "1.0.0", "to": "1.0.0", "count": 1, "firstDate": "2021-03-07", "lastDate": "2021-03-07", "publisher": "a"}, 21)
		}, both("review.signals[0].signals[0].facts.earlier holds more than 20 entries")},
		{"a list version with a control character", func(r map[string]any) { r["signalsChecked"].(map[string]any)["lists"] = []any{"owned\x00"} },
			both("review.signalsChecked.lists[0] holds a control, line-separating, bidirectional or format character")},
		{"8 signals on one package", func(r map[string]any) { entryOf(r, "signals", 0)["signals"] = repeated(signalOf(r, 0, 1), 8) },
			both("review.signals[0].signals holds more than 7 entries")},
		{"7 signals on one package", func(r map[string]any) { entryOf(r, "signals", 0)["signals"] = repeated(signalOf(r, 0, 1), 7) }, both("")},
		{"101 roles", func(r map[string]any) {
			factsOf(r, 0, 0)["roles"] = repeated(map[string]any{"role": "Owner", "user": "a"}, 101)
		},
			both("review.signals[0].signals[0].facts.roles holds more than 100 entries")},
		{"101 recorded roles", func(r map[string]any) {
			factsOf(r, 0, 0)["recorded"] = repeated(map[string]any{"role": "Owner", "user": "a"}, 101)
		},
			both("review.signals[0].signals[0].facts.recorded holds more than 100 entries")},
		{"21 facts not read", func(r map[string]any) {
			factsOf(r, 0, 0)["notRead"] = slices.Repeat([]any{"dates of earlier versions"}, 21)
		},
			both("review.signals[0].signals[0].facts.notRead holds more than 20 entries")},
		{"11 list versions", func(r map[string]any) {
			r["signalsChecked"].(map[string]any)["lists"] = slices.Repeat([]any{"2026-11-30 sha256:" + strings.Repeat("ab", 32)}, 11)
		}, both("review.signalsChecked.lists holds more than 10 entries")},
		{"every list at its bound", func(r map[string]any) {
			f := factsOf(r, 0, 0)
			f["roles"] = repeated(map[string]any{"role": "Owner", "user": "a"}, 100)
			f["recorded"] = repeated(map[string]any{"role": "Owner", "user": "a"}, 100)
			f["notRead"] = slices.Repeat([]any{"dates of earlier versions"}, 20)
			f["earlier"] = repeated(map[string]any{"from": "1.0.0", "to": "1.0.0", "count": 1, "firstDate": "2021-03-07", "lastDate": "2021-03-07", "publisher": "a"}, 20)
			r["signalsChecked"].(map[string]any)["lists"] = slices.Repeat([]any{"2026-11-30 sha256:" + strings.Repeat("ab", 32)}, 10)
		}, both("")},
		{"an account of 100 characters", func(r map[string]any) { factsOf(r, 0, 0)["publisher"] = strings.Repeat("é", 100) }, both("")},
	})
}

// The bound holds within the manifest's own cap, and the reader stops on
// it in bounded time.
func TestHoldsAtMost100000SignalledEntriesAndPins(t *testing.T) {
	for list, entry := range map[string]map[string]any{
		"signals": {"name": "a", "version": "1.0.0", "signals": []any{map[string]any{"kind": "new-package", "seen": "2026-12-03", "source": map[string]any{"kind": "registry"}, "facts": map[string]any{}}}, "reason": "r"},
		"pins":    {"name": "a", "from": "1.0.0", "to": "1.0.1", "reason": "r"},
	} {
		t.Run(list, func(t *testing.T) {
			doc := manifestDoc()
			review := reviewDoc("react-dom", "18.3.1", "19.1.0")
			review[list] = repeated(entry, maxReviewEntries+1)
			doc["review"] = review
			data := encode(t, doc)
			if len(data) > MaxManifestSize {
				t.Fatalf("the manifest holds %d bytes, past the cap of %d", len(data), MaxManifestSize)
			}
			start := time.Now()
			m, err := ParseManifest(data)
			if took := time.Since(start); took > readBound {
				t.Errorf("reading 100,001 entries took %v, want under %v", took, readBound)
			}
			if err != nil {
				t.Fatalf("ParseManifest refused the manifest: %v", err)
			}
			if want := "review." + list + " holds more than 100000 entries"; m.Review != nil || m.ReviewProblem != want {
				t.Errorf("review kept = %v, problem = %q, want it kept out with %q", m.Review != nil, m.ReviewProblem, want)
			}
			review[list] = repeated(entry, maxReviewEntries)
			if m, err = ParseManifest(encode(t, doc)); err != nil || m.Review == nil || len(m.Review.Signals)+len(m.Review.Pins) != maxReviewEntries {
				t.Errorf("a list of 100,000 was kept out: %q (%v)", m.ReviewProblem, err)
			}
		})
	}
}

func TestReadsAReviewWithoutTheSignalListsAsBefore(t *testing.T) {
	for eco, got := range parseBoth(t, reviewDoc("express", "4.17.1", "5.1.0")) {
		if want := wantReview("express", "4.17.1", "5.1.0"); got.review == nil || !reflect.DeepEqual(got.review, want) {
			t.Errorf("%s: review = %+v (%q), want %+v", eco, got.review, got.problem, want)
		}
	}
	data, err := json.Marshal(wantReview("express", "4.17.1", "5.1.0"))
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{`"signalsChecked"`, `"signals"`, `"pins"`} {
		if strings.Contains(string(data), key) {
			t.Errorf("review = %s, holds the key %s", data, key)
		}
	}
}

// notReadDoc adds a shipped package whose facts were partly not read and
// that raised no signal: no reason was asked for it.
func notReadDoc() map[string]any {
	review := signalsDoc()
	review["signals"] = append(review["signals"].([]any), map[string]any{
		"name": "idna", "version": "3.10.0", "signals": []any{}, "notRead": []any{"roles", "attestation of 3.10.0"},
	})
	return review
}

func TestReadsAShippedPackageWhoseFactsWereNotReadWithNoSignalAndNoReason(t *testing.T) {
	for eco, got := range parseBoth(t, notReadDoc()) {
		if got.review == nil {
			t.Fatalf("%s: the review was kept out: %s", eco, got.problem)
		}
		s := got.review.Signals
		if len(s) != 3 || s[2].Name != "idna" || len(s[2].Signals) != 0 || s[2].Reason != "" || !slices.Equal(s[2].NotRead, []string{"roles", "attestation of 3.10.0"}) {
			t.Errorf("%s: signals = %+v, want idna with what was not read", eco, s)
		}
	}
}

func TestKeepsOutANotReadPastItsBound(t *testing.T) {
	notRead := func(r map[string]any) map[string]any {
		return entryOf(r, "signals", 2)
	}
	twentyOne := make([]any, 21)
	for i := range twentyOne {
		twentyOne[i] = "attestation of 1.0." + strconv.Itoa(i)
	}
	keptOutOf(t, notReadDoc, []struct {
		name    string
		edit    func(review map[string]any)
		problem map[string]string
	}{
		{"21 entries", func(r map[string]any) { notRead(r)["notRead"] = twentyOne }, both("review.signals[2].notRead holds more than 20 entries")},
		{"an entry past 256 bytes", func(r map[string]any) { notRead(r)["notRead"] = []any{strings.Repeat("a", 257)} },
			both("review.signals[2].notRead[0] is longer than 256 bytes")},
		{"a control character", func(r map[string]any) { notRead(r)["notRead"] = []any{"roles\n"} },
			both("review.signals[2].notRead[0] holds a control, line-separating, bidirectional or format character")},
		{"neither a signal nor a fact not read", func(r map[string]any) { delete(notRead(r), "notRead") }, both("review.signals[2].signals is empty")},
		{"a reason with no signal", func(r map[string]any) { notRead(r)["reason"] = "Read by hand." },
			both("review.signals[2].reason is set on a package with no signal")},
	})
}

// chosenDoc is signalsDoc with a kept chosen set's own read, on another
// day and OSV host than the analysis's.
func chosenDoc() map[string]any {
	review := signalsDoc()
	review["chosenChecked"] = map[string]any{
		"day": "2026-12-04", "registry": "pypi.org", "osv": "osv.example:8443",
		"lists": []any{"2026-12-01 sha256:" + strings.Repeat("cd", 32)},
	}
	return review
}

func TestReadsTheChosenSetsReadAReviewCarries(t *testing.T) {
	for eco, got := range parseBoth(t, chosenDoc()) {
		if got.review == nil {
			t.Fatalf("%s: the review was kept out: %s", eco, got.problem)
		}
		c := got.review.ChosenChecked
		if c == nil || c.Day != "2026-12-04" || c.OSV != "osv.example:8443" || len(c.Lists) != 1 {
			t.Errorf("%s: chosenChecked = %+v", eco, c)
		}
		if s := got.review.SignalsChecked; s == nil || s.Day != "2026-12-03" {
			t.Errorf("%s: signalsChecked = %+v, want the analysis's read", eco, s)
		}
	}
}

func TestKeepsOutAChosenReadThatBreaksTheSignalsCheckRules(t *testing.T) {
	at := func(r map[string]any) map[string]any { return r["chosenChecked"].(map[string]any) }
	for _, tc := range []struct {
		name    string
		edit    func(review map[string]any)
		problem string
	}{
		{"a day", func(r map[string]any) { at(r)["day"] = "2026-13-01" }, "review.chosenChecked.day is not a UTC day"},
		{"an OSV host", func(r map[string]any) { at(r)["osv"] = "owned host" }, "review.chosenChecked.osv is not a host name with an optional port"},
		{"no registry", func(r map[string]any) { delete(at(r), "registry") }, "review.chosenChecked.registry is missing"},
		{"too many lists", func(r map[string]any) {
			at(r)["lists"] = slices.Repeat([]any{"2026-11-30 sha256:" + strings.Repeat("ab", 32)}, 11)
		}, "review.chosenChecked.lists holds more than 10 entries"},
	} {
		doc := chosenDoc()
		tc.edit(doc)
		for eco, got := range parseBoth(t, doc) {
			if got.review != nil || got.problem != tc.problem {
				t.Errorf("%s, %s: kept = %v, problem = %q, want %q", tc.name, eco, got.review != nil, got.problem, tc.problem)
			}
		}
	}
}
