package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MorganKryze/sealift/internal/piptest"
	"github.com/MorganKryze/sealift/internal/runner"
	"github.com/MorganKryze/sealift/internal/store"
	"github.com/MorganKryze/sealift/pip"
	"github.com/MorganKryze/sealift/rank"
)

// The releases below are versions requests, urllib3, certifi and django
// publish on pypi.org (read on 2026-12-04); the fake index serves them as
// one py3-none-any wheel each, with the blocks each test needs.

// aloneRE reads a candidate resolve: one pin, exempt alone.
func aloneOf(in runner.CompileInput) (name, version string, ok bool) {
	lines := strings.Split(strings.TrimSpace(string(in.Requirements)), "\n")
	if len(lines) != 1 || len(in.Exempt) != 1 || len(in.Constraints) != 0 {
		return "", "", false
	}
	name, version, ok = strings.Cut(lines[0], "==")
	if i := strings.IndexByte(name, '['); i >= 0 {
		name = name[:i]
	}
	return pip.Normalize(name), strings.TrimSpace(version), ok
}

// rankScenario builds an update of four pins: requests with an extra and
// --hash, a urllib3 constraint, a date-like certifi and django, each with
// newer releases; numpy is pinned for Windows only. extra adds releases.
func rankScenario(t *testing.T, extra func(ix *piptest.Index)) (*PipAnalysis, *store.Store, *fakeUv) {
	t.Helper()
	probe := piptest.NewIndex(t)
	reqHash := probe.Add(piptest.Dist{Name: "requests", Version: "2.31.0", Tag: "py3-none-any", Uploaded: released}).Sha256
	a, st := newPipAnalysis(t, newCountingIndex(t).URL(), store.DefaultPipTarget,
		reqFile("requirements.txt", "-c constraints.txt\nrequests[socks]==2.31.0 --hash=sha256:"+reqHash+"\ncertifi==2023.7.22\ndjango==4.2.8\nnumpy==1.26.4 ; sys_platform == \"win32\"\n"),
		reqFile("constraints.txt", "urllib3==1.26.18\n"))
	a.Settings.MinReleaseAgeDays = 7
	main := resolved("certifi", "2023.7.22", "django", "4.2.8", "requests", "2.31.0", "urllib3", "1.26.18")
	uv := &fakeUv{lock: "", setOf: func(in runner.CompileInput) []runner.Resolved {
		if name, version, ok := aloneOf(in); ok {
			return resolved(name, version)
		}
		return honoured(main, in)
	}}
	uv.errOf = func(in runner.CompileInput) error {
		if name, version, ok := aloneOf(in); ok && name == "django" && version == "4.2.11" {
			return errors.New("No solution found when resolving dependencies")
		}
		return nil
	}
	a.Uv = uv
	ix := serveWheels(t, a, main)
	wheel := func(name, version string) piptest.Dist {
		return piptest.Dist{Name: name, Version: version, Tag: "py3-none-any", Uploaded: released}
	}
	recent := time.Now().Add(-24 * time.Hour)
	for _, d := range []piptest.Dist{
		{Name: "requests", Version: "2.32.0", Tag: "py3-none-any", Uploaded: released, Yanked: "CVE-2024-35195 fix broke proxies"},
		{Name: "requests", Version: "2.32.1", Uploaded: released},
		{Name: "requests", Version: "2.32.2", Tag: "py3-none-any", Uploaded: released, RequiresPython: ">=3.13"},
		wheel("requests", "2.32.3"),
		{Name: "requests", Version: "2.32.4", Tag: "py3-none-any", Uploaded: recent},
		{Name: "requests", Version: "2.32.5", Tag: "py3-none-any"},
		wheel("requests", "2.33.0rc1"),
		wheel("urllib3", "1.26.19"), wheel("urllib3", "2.2.2"),
		wheel("certifi", "2024.8.30"),
		wheel("django", "4.2.9"), wheel("django", "4.2.10"), wheel("django", "4.2.11"), wheel("django", "5.1.4"),
		wheel("numpy", "2.1.3"),
	} {
		ix.Add(d)
	}
	if extra != nil {
		extra(ix)
	}
	a.Trivy = &sbomTrivy{rows: [][5]string{
		{"requests", "2.31.0", "CVE-2024-35195", "MEDIUM", "2.32.0"},
		{"urllib3", "1.26.18", "CVE-2024-37891", "MEDIUM", "1.26.19, 2.2.2"},
		{"urllib3", "1.26.19", "CVE-2025-50181", "LOW", "2.5.0"},
		{"certifi", "2023.7.22", "CVE-2024-39689", "LOW", "2024.7.4"},
		{"django", "4.2.8", "CVE-2024-24680", "HIGH", "4.2.10"},
		{"django", "4.2.9", "CVE-2024-24680", "HIGH", "4.2.10"},
	}}
	return a, st, uv
}

// sbomTrivy answers each scan with the rows whose package and version the
// SBOM holds, records what each report scanned, and fails the scan whose
// report file is named failOn.
type sbomTrivy struct {
	rows    [][5]string
	failOn  string
	mu      sync.Mutex
	scanned map[string][]string // report file name to name@version
	sizes   map[string]int      // report file name to the bytes written
}

func (s *sbomTrivy) ScanSBOM(_ context.Context, sbomPath, outPath string) (string, error) {
	data, err := os.ReadFile(sbomPath)
	if err != nil {
		return "", err
	}
	var doc struct {
		Components []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"components"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return "", err
	}
	held := map[string]bool{}
	var names []string
	for _, c := range doc.Components {
		held[pip.Normalize(c.Name)+"@"+c.Version] = true
		names = append(names, pip.Normalize(c.Name)+"@"+c.Version)
	}
	s.mu.Lock()
	if s.scanned == nil {
		s.scanned = map[string][]string{}
	}
	s.scanned[filepath.Base(outPath)] = names
	s.mu.Unlock()
	if filepath.Base(outPath) == s.failOn {
		return "FATAL scan failed", errors.New("exit status 1")
	}
	var rows [][5]string
	for _, r := range s.rows {
		if held[pip.Normalize(r[0])+"@"+r[1]] {
			rows = append(rows, r)
		}
	}
	report := pipTrivyReport(rows...)
	s.mu.Lock()
	if s.sizes == nil {
		s.sizes = map[string]int{}
	}
	s.sizes[filepath.Base(outPath)] = len(report)
	s.mu.Unlock()
	return "", os.WriteFile(outPath, []byte(report), 0o664)
}

func (s *sbomTrivy) ConvertToCycloneDX(context.Context, string, string) (string, error) {
	return "", errors.New("sbomTrivy: ConvertToCycloneDX is not used by the analysis")
}

func (s *sbomTrivy) UpdateDB(context.Context) (string, error) { return "", nil }

func rankedRun(t *testing.T, a *PipAnalysis, st *store.Store) map[string]PipPin {
	t.Helper()
	if err := a.Run(context.Background(), func(Event) {}); err != nil {
		t.Fatalf("Run: %v", err)
	}
	res, _ := readPipResult(t, st, a)
	pins := map[string]PipPin{}
	for _, p := range res.Pins {
		pins[p.Name] = p
	}
	return pins
}

func candidateOf(t *testing.T, p PipPin, version string) PipCandidate {
	t.Helper()
	for _, c := range p.Candidates {
		if c.Version == version {
			return c
		}
	}
	t.Fatalf("%s has no candidate %s: %+v", p.Name, version, p.Candidates)
	return PipCandidate{}
}

func versionsOf(p PipPin) []string {
	var out []string
	for _, c := range p.Candidates {
		out = append(out, c.Version)
	}
	return out
}

func TestPipRanking(t *testing.T) {
	a, st, uv := rankScenario(t, nil)
	pins := rankedRun(t, a, st)
	requests, urllib3, certifi, django := pins["requests"], pins["urllib3"], pins["certifi"], pins["django"]

	t.Run("lists every newer release and leaves pre-releases out", func(t *testing.T) {
		if got, want := versionsOf(requests), []string{"2.32.5", "2.32.4", "2.32.3", "2.32.2", "2.32.1", "2.32.0"}; !slices.Equal(got, want) {
			t.Errorf("candidates = %v, want %v", got, want)
		}
	})
	blocks := map[string][]string{
		"blocks a yanked release, naming it":                                      {"2.32.0", blockYanked},
		"blocks a release with no wheel for the target, Requires-Python included": {"2.32.2", blockNoWheel},
		"blocks a release uploaded inside the minimum release age":                {"2.32.4", blockTooRecent},
		"blocks a release whose file has no upload time":                          {"2.32.5", blockTooRecent},
	}
	for name, b := range blocks {
		t.Run(name, func(t *testing.T) {
			c := candidateOf(t, requests, b[0])
			if !slices.Equal(c.Blocks, []string{b[1]}) || c.Analysed {
				t.Errorf("%s blocks = %v, analysed %t, want [%s] and not analysed", b[0], c.Blocks, c.Analysed, b[1])
			}
			if requests.Proposed == b[0] || requests.Jump == b[0] {
				t.Errorf("blocked %s proposed or named as the jump", b[0])
			}
		})
	}
	t.Run("blocks a source-only release as no wheel for the target", func(t *testing.T) {
		if c := candidateOf(t, requests, "2.32.1"); !slices.Equal(c.Blocks, []string{blockNoWheel}) {
			t.Errorf("blocks = %v", c.Blocks)
		}
	})
	t.Run("blocks a candidate that does not resolve on its own", func(t *testing.T) {
		c := candidateOf(t, django, "4.2.11")
		if !slices.Equal(c.Blocks, []string{blockUnresolvable}) || c.Analysed || django.Proposed == "4.2.11" {
			t.Errorf("4.2.11 = %+v, proposed %s", c, django.Proposed)
		}
	})
	t.Run("proposes inside the line and names the jump", func(t *testing.T) {
		if django.Proposed != "4.2.10" || django.Jump != "5.1.4" {
			t.Errorf("django proposed %q, jump %q, want 4.2.10 and 5.1.4", django.Proposed, django.Jump)
		}
		if c := candidateOf(t, django, "4.2.10"); !slices.Equal(c.Fixes, []string{"CVE-2024-24680"}) || c.Vector == nil {
			t.Errorf("4.2.10 = %+v, want it to fix CVE-2024-24680", c)
		}
		if requests.Proposed != "2.32.3" {
			t.Errorf("requests proposed %q, want 2.32.3", requests.Proposed)
		}
	})
	t.Run("lists as fixed only the CVEs a candidate no longer has", func(t *testing.T) {
		if c := candidateOf(t, django, "4.2.9"); len(c.Fixes) != 0 || !c.Analysed {
			t.Errorf("4.2.9 = %+v, want analysed and fixing nothing, since it still has CVE-2024-24680", c)
		}
	})
	t.Run("keeps a date-like pin on its line", func(t *testing.T) {
		if certifi.Proposed != "2024.8.30" || certifi.Jump != "" {
			t.Errorf("certifi proposed %q, jump %q, want 2024.8.30 and none", certifi.Proposed, certifi.Jump)
		}
	})
	t.Run("ranks a constraint pin", func(t *testing.T) {
		if urllib3.Proposed != "1.26.19" || urllib3.Jump != "2.2.2" {
			t.Errorf("urllib3 proposed %q, jump %q, want 1.26.19 and 2.2.2", urllib3.Proposed, urllib3.Jump)
		}
		if len(urllib3.Places) != 1 || urllib3.Places[0].File != "constraints.txt" {
			t.Errorf("places = %+v", urllib3.Places)
		}
	})
	t.Run("ranks nothing for a pin whose marker excludes the target", func(t *testing.T) {
		if _, ok := pins["numpy"]; ok || len(pins) != 4 {
			t.Errorf("ranked %d pins, numpy among them: %t", len(pins), ok)
		}
	})
	t.Run("keeps each release's hashes only for a pin written with --hash", func(t *testing.T) {
		if c := candidateOf(t, requests, "2.32.3"); !requests.Hashed || len(c.Hashes) != 1 || len(c.Hashes[0]) != 64 {
			t.Errorf("requests hashed %t, 2.32.3 hashes %v", requests.Hashed, c.Hashes)
		}
		for _, c := range django.Candidates {
			if django.Hashed || len(c.Hashes) > 0 {
				t.Errorf("django %s keeps hashes %v", c.Version, c.Hashes)
			}
		}
	})
	t.Run("sorts candidates newest first by PEP 440", func(t *testing.T) {
		if got, want := versionsOf(django), []string{"5.1.4", "4.2.11", "4.2.10", "4.2.9"}; !slices.Equal(got, want) {
			t.Errorf("candidates = %v, want %v", got, want)
		}
	})
	t.Run("resolves a candidate alone with its own pin exempt from the cut", func(t *testing.T) {
		cut := time.Duration(a.Settings.MinReleaseAgeDays) * 24 * time.Hour
		n := 0
		for _, in := range uv.Calls() {
			name, _, ok := aloneOf(in)
			if !ok {
				continue
			}
			n++
			if !slices.Equal(in.Exempt, []string{name}) || len(in.Constraints) != 0 || in.ExemptUntil.IsZero() ||
				!in.ExcludeNewer.Equal(in.ExemptUntil.Add(-cut)) {
				t.Errorf("input = %+v, want %s alone, exempt until the start and the rest held to 7 days before it", in, name)
			}
		}
		if n == 0 {
			t.Error("no candidate was resolved alone")
		}
	})
	t.Run("resolves a candidate alone with its extras kept", func(t *testing.T) {
		n := 0
		for _, in := range uv.Calls() {
			name, version, ok := aloneOf(in)
			if !ok {
				continue
			}
			want := name + "==" + version
			if name == "requests" {
				n++
				want = "requests[socks]==" + version
			}
			if got := strings.TrimSpace(string(in.Requirements)); got != want {
				t.Errorf("requirements.in = %q, want %q", got, want)
			}
		}
		if n == 0 {
			t.Error("requests was never resolved alone")
		}
	})
}

func TestPipRankingScansEachCandidateItself(t *testing.T) {
	a, st, _ := rankScenario(t, nil)
	django := rankedRun(t, a, st)["django"]
	scanned := a.Trivy.(*sbomTrivy).scanned
	if key, rest := scanned["candidates.trivy.key.json"], scanned["candidates.trivy.rest.json"]; !slices.Contains(key, "django@4.2.10") ||
		slices.Contains(key, "django@4.2.9") || !slices.Contains(rest, "django@4.2.9") || slices.Contains(rest, "django@4.2.10") {
		t.Errorf("key scan %v, rest scan %v; want 4.2.10 in the first and 4.2.9 in the second", key, rest)
	}
	sum := func(v string) int {
		n := 0
		if c := candidateOf(t, django, v); c.Vector != nil {
			for _, k := range c.Vector {
				n += k
			}
		}
		return n
	}
	if sum("4.2.9") != 1 || sum("4.2.10") != 0 {
		t.Errorf("4.2.9 counts %d, 4.2.10 counts %d; want the one CVE 4.2.9 still has and none for 4.2.10", sum("4.2.9"), sum("4.2.10"))
	}
}

func TestPipRankingFailsWhenTheNewerVersionsScanFails(t *testing.T) {
	for _, report := range []string{"candidates.trivy.key.json", "candidates.trivy.rest.json"} {
		t.Run(report, func(t *testing.T) {
			a, _, _ := rankScenario(t, nil)
			a.Trivy.(*sbomTrivy).failOn = report
			if err := a.Run(context.Background(), func(Event) {}); err == nil || !strings.Contains(err.Error(), "scan the newer versions") {
				t.Errorf("Run = %v, want the analysis failed on the newer versions' scan", err)
			}
		})
	}
}

func TestPipRankingReadsACandidatesCVEsUnderTheVersionUvResolved(t *testing.T) {
	a, st, uv := rankScenario(t, func(ix *piptest.Index) {
		ix.Add(piptest.Dist{Name: "certifi", Version: "2024.02.02", Tag: "py3-none-any", Uploaded: released})
	})
	// uv reports the version as PEP 440 spells it, not as the file name does.
	inner := uv.setOf
	uv.setOf = func(in runner.CompileInput) []runner.Resolved {
		set := inner(in)
		for i := range set {
			if set[i].Version == "2024.02.02" {
				set[i].Version = "2024.2.2"
			}
		}
		return set
	}
	trivy := a.Trivy.(*sbomTrivy)
	trivy.rows = append(trivy.rows, [5]string{"certifi", "2024.2.2", "CVE-2024-39689", "LOW", "2024.7.4"})
	c := candidateOf(t, rankedRun(t, a, st)["certifi"], "2024.02.02")
	if !c.Analysed || len(c.Fixes) != 0 {
		t.Errorf("2024.02.02 = %+v, want analysed and fixing nothing, since it still has CVE-2024-39689", c)
	}
}

func TestPipRankingLeavesALocalVersionOut(t *testing.T) {
	a, st, uv := rankScenario(t, func(ix *piptest.Index) {
		ix.Add(piptest.Dist{Name: "requests", Version: "2.32.6+local", Tag: "py3-none-any", Uploaded: released})
		ix.Add(piptest.Dist{Name: "django", Version: "5.2+local", Uploaded: released})
	})
	pins := rankedRun(t, a, st)
	for name, want := range map[string]int{"requests": 6, "django": 4} {
		if got := versionsOf(pins[name]); slices.ContainsFunc(got, func(v string) bool { return strings.Contains(v, "+") }) || len(got) != want {
			t.Errorf("%s candidates = %v, want the %d public releases and no local version", name, got, want)
		}
	}
	for _, in := range uv.Calls() {
		if strings.Contains(string(in.Requirements), "+local") {
			t.Errorf("requirements.in = %q, want no local version", in.Requirements)
		}
	}
}

func TestPipRankingResolvesTheKeyVersionsFirst(t *testing.T) {
	a, st, uv := rankScenario(t, nil)
	// One resolve at a time: uv then sees the tries in the order they are
	// issued, which a wider pool would shuffle.
	a.Settings.ResolveParallelism = 1
	pins := rankedRun(t, a, st)
	var django []string
	stage := 0
	for _, in := range uv.Calls() {
		name, version, ok := aloneOf(in)
		p, ranked := pins[name]
		if !ok || !ranked {
			continue
		}
		if name == "django" {
			django = append(django, version)
		}
		s := 2
		switch {
		case version == p.Version:
			s = 0
		case candidateOf(t, p, version).Key:
			s = 1
		}
		if s < stage {
			t.Errorf("%s==%s resolved after a later kind of try; want every pinned version, then every key version, then the rest", name, version)
		}
		stage = max(stage, s)
	}
	if len(django) != 5 || django[0] != "4.2.8" || django[4] != "4.2.9" {
		t.Errorf("django resolves = %v, want the pinned version, then the key versions, then 4.2.9", django)
	}
	if c := candidateOf(t, pins["django"], "4.2.9"); c.Key || !c.Analysed {
		t.Errorf("4.2.9 = %+v, want analysed and not key", c)
	}
	for _, v := range []string{"4.2.10", "4.2.11", "5.1.4"} {
		if !candidateOf(t, pins["django"], v).Key {
			t.Errorf("%s is not a key version", v)
		}
	}
}

func TestPipRankingProposesAcrossLinesWhenOtherMajorsAreAllowed(t *testing.T) {
	a, st, _ := rankScenario(t, nil)
	a.Review.ProposeOtherMajors = true
	if p := rankedRun(t, a, st)["urllib3"]; p.Proposed != "2.2.2" {
		t.Errorf("urllib3 proposed %q, want 2.2.2", p.Proposed)
	}
}

func TestPipRankingBoundsTheAnalysedCandidates(t *testing.T) {
	t.Run("analyses at most 30 candidates per pin and runs 1,500 resolves per analysis, the pinned versions counted", func(t *testing.T) {
		const pins, releases = 52, 31
		var data strings.Builder
		var main []runner.Resolved
		for i := range pins {
			name := fmt.Sprintf("pkg%02d", i)
			fmt.Fprintf(&data, "%s==1.0.0\n", name)
			main = append(main, runner.Resolved{Name: name, Version: "1.0.0"})
		}
		a, st := newPipAnalysis(t, newCountingIndex(t).URL(), store.DefaultPipTarget, reqFile("requirements.txt", data.String()))
		uv := &fakeUv{setOf: func(in runner.CompileInput) []runner.Resolved {
			if name, version, ok := aloneOf(in); ok {
				return resolved(name, version)
			}
			return main
		}}
		a.Uv = uv
		a.Trivy = &cannedTrivy{report: pipTrivyReport()}
		ix := serveWheels(t, a, main)
		for _, p := range main {
			for j := 1; j <= releases; j++ {
				ix.Add(piptest.Dist{Name: p.Name, Version: fmt.Sprintf("1.0.%d", j), Tag: "py3-none-any", Uploaded: released})
			}
		}
		if err := a.Run(context.Background(), func(Event) {}); err != nil {
			t.Fatalf("Run: %v", err)
		}
		res, _ := readPipResult(t, st, a)
		total := 0
		for _, p := range res.Pins {
			n := 0
			for _, c := range p.Candidates {
				if c.Analysed {
					n++
				} else if c.Vector != nil || len(c.Blocks) > 0 {
					t.Errorf("%s %s not analysed but carries %+v", p.Name, c.Version, c)
				}
			}
			if n > 30 {
				t.Errorf("%s: %d analysed, want at most 30", p.Name, n)
			}
			total += n
		}
		alone := 0
		for _, in := range uv.Calls() {
			if _, _, ok := aloneOf(in); ok {
				alone++
			}
		}
		if alone != 1500 || total != 1500-pins {
			t.Errorf("%d resolves alone and %d analysed, want 1,500 resolves: %d pinned versions and %d candidates", alone, total, pins, 1500-pins)
		}
	})
}

func TestPipRankingRanksNothingInAnAdd(t *testing.T) {
	r := &pipRun{a: &PipAnalysis{Add: &Add{}}, pins: []pip.Pin{{Name: "requests", Key: "requests", Version: "2.31.0"}},
		resolved: resolved("requests", "2.31.0"), result: &PipResult{}}
	if err := r.stepCandidates(); err != nil || r.result.Pins != nil || len(r.steps) != 0 {
		t.Errorf("an add ranked: err %v, pins %+v, steps %v", err, r.result.Pins, r.steps)
	}
}

func TestPipRankingWarnsWhenAPinsReleasesCannotBeListed(t *testing.T) {
	proj := store.Project{PipTarget: store.DefaultPipTarget}
	r := &pipRun{stepLog: stepLog{ctx: context.Background(), emit: func(Event) {}},
		a:      &PipAnalysis{Index: &pip.Client{Index: newCountingIndex(t).URL()}, Project: proj},
		result: &PipResult{Warnings: []string{}}}
	p := PipPin{Name: "requests", Version: "2.31.0", Candidates: []PipCandidate{}}
	r.listCandidates(&p)
	if len(p.Candidates) != 0 || len(r.result.Warnings) != 1 || !strings.HasPrefix(r.result.Warnings[0], "requests: newer releases not listed: ") {
		t.Errorf("candidates %v, warnings %q, want none and one warning naming requests", p.Candidates, r.result.Warnings)
	}
}

func TestPipRankingWarnsWhenAPinnedVersionDoesNotResolveAlone(t *testing.T) {
	a, st, uv := rankScenario(t, nil)
	inner := uv.errOf
	uv.errOf = func(in runner.CompileInput) error {
		if name, version, ok := aloneOf(in); ok && name == "django" && version == "4.2.8" {
			return errors.New("No solution found when resolving dependencies")
		}
		return inner(in)
	}
	if err := a.Run(context.Background(), func(Event) {}); err != nil {
		t.Fatalf("Run: %v", err)
	}
	res, _ := readPipResult(t, st, a)
	i := slices.IndexFunc(res.Pins, func(p PipPin) bool { return p.Name == "django" })
	if i < 0 {
		t.Fatalf("django is not ranked: %+v", res.Pins)
	}
	django := res.Pins[i]
	if !slices.ContainsFunc(res.Warnings, func(w string) bool {
		return strings.HasPrefix(w, "django==4.2.8 does not resolve on its own, so no newer version is proposed: ")
	}) {
		t.Errorf("warnings = %q, want one naming django==4.2.8", res.Warnings)
	}
	if django.Proposed != "" || django.Jump != "5.1.4" || !candidateOf(t, django, "4.2.10").Analysed {
		t.Errorf("django proposed %q, jump %q, 4.2.10 %+v; want no proposal, the jump named and the candidates kept", django.Proposed, django.Jump, candidateOf(t, django, "4.2.10"))
	}
}

func TestPipRankingKeepsCredentialsAndDataPathsOutOfItsWarnings(t *testing.T) {
	const token = "s3cr3ttoken"
	t.Run("newer releases not listed", func(t *testing.T) {
		// Go's HTTP client hides a URL's password in its errors, never a
		// token given as the user name.
		r := &pipRun{stepLog: stepLog{ctx: context.Background(), root: t.TempDir(), emit: func(Event) {}},
			a:      &PipAnalysis{Index: &pip.Client{Index: "http://" + token + "@127.0.0.1:1/simple/"}, Project: store.Project{PipTarget: store.DefaultPipTarget}},
			result: &PipResult{Warnings: []string{}}}
		r.listCandidates(&PipPin{Name: "requests", Version: "2.31.0", Candidates: []PipCandidate{}})
		if len(r.result.Warnings) != 1 || strings.Contains(r.result.Warnings[0], token) || !strings.Contains(r.result.Warnings[0], "://127.0.0.1:1/") {
			t.Errorf("warnings = %q, want one naming the index without its token", r.result.Warnings)
		}
	})
	t.Run("a pinned version that does not resolve alone", func(t *testing.T) {
		a, st, uv := rankScenario(t, nil)
		in := filepath.Join(st.Root(), "tmp", "resolve", "0", "requirements.in")
		inner := uv.errOf
		uv.errOf = func(c runner.CompileInput) error {
			if name, version, ok := aloneOf(c); ok && name == "django" && version == "4.2.8" {
				return fmt.Errorf("fetch http://%s@index.example/simple/django/ for %s: No solution found", token, in)
			}
			return inner(c)
		}
		if err := a.Run(context.Background(), func(Event) {}); err != nil {
			t.Fatalf("Run: %v", err)
		}
		res, raw := readPipResult(t, st, a)
		i := slices.IndexFunc(res.Warnings, func(w string) bool { return strings.HasPrefix(w, "django==4.2.8 does not resolve on its own") })
		if i < 0 {
			t.Fatalf("warnings = %q, want one naming django==4.2.8", res.Warnings)
		}
		if w := res.Warnings[i]; strings.Contains(w, token) || strings.Contains(w, st.Root()) || !strings.Contains(w, "://index.example/") ||
			!strings.Contains(w, " tmp/resolve/0/requirements.in") {
			t.Errorf("warning = %q, want the index without its token and the file under the data directory", w)
		}
		if strings.Contains(string(raw), token) || strings.Contains(string(raw), st.Root()) {
			t.Errorf("pip-result.json holds the token or the data directory: %s", raw)
		}
	})
}

// pageRun returns a run whose index serves requests' page with files, each
// a JSON file entry, the release cut seven days before now.
func pageRun(t *testing.T, files ...string) *pipRun {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/vnd.pypi.simple.v1+json")
		fmt.Fprint(w, `{"meta":{"api-version":"1.1"},"name":"requests","files":[`+strings.Join(files, ",")+`]}`)
	}))
	t.Cleanup(srv.Close)
	return &pipRun{stepLog: stepLog{ctx: context.Background(), emit: func(Event) {}},
		a: &PipAnalysis{Index: &pip.Client{Index: srv.URL + "/simple/"}, Project: store.Project{PipTarget: store.DefaultPipTarget},
			Settings: store.Settings{MinReleaseAgeDays: 7}},
		start: time.Now(), result: &PipResult{Warnings: []string{}}}
}

// pageFile is one file entry of a JSON simple page; uploaded "" leaves the
// upload time out.
func pageFile(name, sha, uploaded string, yanked bool) string {
	f := `{"filename":"` + name + `","url":"/f/` + name + `","hashes":{"sha256":"` + sha + `"}`
	if uploaded != "" {
		f += `,"upload-time":"` + uploaded + `"`
	}
	if yanked {
		f += `,"yanked":true`
	}
	return f + "}"
}

// listHashed lists p's newer releases and stores their hashes, as the
// ranking does for a pin none of whose candidates is analysed.
func listHashed(r *pipRun, p *PipPin) {
	releases := r.listCandidates(p)
	pins := []PipPin{*p}
	r.storeHashes(pins, [][]pip.Release{releases})
	*p = pins[0]
}

func TestPipRankingCountsTheFilesOfARelease(t *testing.T) {
	old := time.Now().AddDate(0, -6, 0).UTC().Format(time.RFC3339)
	wheel := strings.Repeat("ab", 32)
	t.Run("counts the files a release lists with no sha256 for a pin written with --hash", func(t *testing.T) {
		r := pageRun(t, pageFile("requests-2.32.3-py3-none-any.whl", wheel, old, false),
			`{"filename":"requests-2.32.3.tar.gz","url":"/f/requests-2.32.3.tar.gz","hashes":{"md5":"0123"},"upload-time":"`+old+`"}`)
		p := PipPin{Name: "requests", Version: "2.31.0", Hashed: true, Candidates: []PipCandidate{}}
		listHashed(r, &p)
		if len(p.Candidates) != 1 || !slices.Equal(p.Candidates[0].Hashes, []string{wheel}) || p.Candidates[0].Missing != 1 {
			t.Errorf("candidates = %+v, want 2.32.3 with its wheel's hash and one file missing a hash", p.Candidates)
		}
	})
	t.Run("hashes only the files uploaded before the release cut and not yanked, the rest missing", func(t *testing.T) {
		late := time.Now().Add(-24 * time.Hour).UTC().Format(time.RFC3339)
		r := pageRun(t, pageFile("requests-2.32.3-py3-none-any.whl", wheel, old, false),
			pageFile("requests-2.32.3.tar.gz", strings.Repeat("cd", 32), late, false),
			pageFile("requests-2.32.3-cp312-cp312-win_amd64.whl", strings.Repeat("ef", 32), old, true),
			pageFile("requests-2.32.3-cp312-cp312-macosx_11_0_arm64.whl", strings.Repeat("01", 32), "", false))
		p := PipPin{Name: "requests", Version: "2.31.0", Hashed: true, Candidates: []PipCandidate{}}
		listHashed(r, &p)
		if len(p.Candidates) != 1 || len(p.Candidates[0].Blocks) != 0 ||
			!slices.Equal(p.Candidates[0].Hashes, []string{wheel}) || p.Candidates[0].Missing != 3 {
			t.Errorf("candidates = %+v, want 2.32.3 open with its old wheel's hash and the late, yanked and undated files missing", p.Candidates)
		}
	})
}

func TestPipRankingKeepsNoHashesForABlockedCandidate(t *testing.T) {
	a, st, uv := rankScenario(t, func(ix *piptest.Index) {
		ix.Add(piptest.Dist{Name: "requests", Version: "2.31.1", Tag: "py3-none-any", Uploaded: released})
	})
	errOf := uv.errOf
	uv.errOf = func(in runner.CompileInput) error {
		if name, version, ok := aloneOf(in); ok && name == "requests" && version == "2.32.3" {
			return errors.New("No solution found when resolving dependencies")
		}
		return errOf(in)
	}
	requests := rankedRun(t, a, st)["requests"]
	if c := candidateOf(t, requests, "2.32.3"); !slices.Contains(c.Blocks, blockUnresolvable) {
		t.Fatalf("2.32.3 = %+v, want it unresolvable", c)
	}
	for _, c := range requests.Candidates {
		if blocked := len(c.Blocks) > 0; blocked != (len(c.Hashes) == 0) || blocked && c.Missing != 0 {
			t.Errorf("%s blocks %v keeps hashes %v and %d missing, want hashes for an open candidate only", c.Version, c.Blocks, c.Hashes, c.Missing)
		}
	}
}

func TestPipRankingBoundsWhatItStores(t *testing.T) {
	old := time.Now().AddDate(0, -6, 0).UTC().Format(time.RFC3339)
	releases := func(n int) []string {
		files := make([]string, n)
		for i := range files {
			name := fmt.Sprintf("requests-3.0.%d-py3-none-any.whl", i+1)
			files[i] = pageFile(name, fmt.Sprintf("%064x", i+1), old, false)
		}
		return files
	}
	t.Run("lists at most 1,000 newer releases per pin, newest first, and counts the rest", func(t *testing.T) {
		r := pageRun(t, releases(maxListedPerPin+1)...)
		p := PipPin{Name: "requests", Version: "2.31.0", Candidates: []PipCandidate{}}
		r.listCandidates(&p)
		if n := len(p.Candidates); n != maxListedPerPin || p.Candidates[0].Version != "3.0.1001" || p.Candidates[n-1].Version != "3.0.2" || p.LeftOut != 1 {
			t.Errorf("%d candidates, %v first, %d left out; want 1,000 from 3.0.1001 down to 3.0.2 and one left out", n, p.Candidates[0].Version, p.LeftOut)
		}
	})
	t.Run("lists at most 20,000 newer releases per analysis and counts the rest on each pin", func(t *testing.T) {
		r := pageRun(t, releases(3)...)
		r.listed = maxListedPerAnalysis - 2
		first := PipPin{Name: "requests", Version: "2.31.0", Candidates: []PipCandidate{}}
		r.listCandidates(&first)
		next := PipPin{Name: "requests", Version: "2.31.0", Candidates: []PipCandidate{}}
		r.listCandidates(&next)
		if got := versionsOf(first); !slices.Equal(got, []string{"3.0.3", "3.0.2"}) || first.LeftOut != 1 ||
			next.Candidates == nil || len(next.Candidates) != 0 || next.LeftOut != 3 || r.listed != maxListedPerAnalysis {
			t.Errorf("first %v with %d left out, next %v with %d left out, %d listed; want 3.0.3 and 3.0.2, then none and all three left out",
				got, first.LeftOut, versionsOf(next), next.LeftOut, r.listed)
		}
	})
	t.Run("keeps the largest result the bounds allow under half the store's 64 MiB read limit", func(t *testing.T) {
		long := func(c byte, n int) string { return "1." + strings.Repeat(string(c), n-2) }
		fixes := make([]string, 20)
		for i := range fixes {
			fixes[i] = fmt.Sprintf("CVE-2024-%06d", i)
		}
		hashes := make([]string, maxPinHashes)
		for i := range hashes {
			hashes[i] = fmt.Sprintf("%064x", i)
		}
		var pins []PipPin
		analysed, stored := 0, 0
		for range maxListedPerAnalysis / maxListedPerPin {
			p := PipPin{Name: strings.Repeat("n", 100), Version: long('1', 128), Places: []PipPlace{{File: "requirements.txt", Line: 100000}},
				Hashed: true, Proposed: long('2', 128), Jump: long('3', 128), LeftOut: 1 << 30}
			for range maxListedPerPin {
				c := PipCandidate{Version: long('9', 128), Uploaded: "2024-01-01",
					Blocks: []string{blockYanked, blockNoWheel, blockTooRecent, blockUnresolvable}, Missing: maxPinHashes}
				if analysed < maxCandidatesPerAnalysis {
					analysed++
					c.Key, c.Analysed, c.Vector, c.Fixes = true, true, &rank.Vector{1 << 20, 1 << 20, 1 << 20, 1 << 20, 1 << 20}, fixes
				}
				if n := min(maxPinHashes, maxStoredHashes-stored); n > 0 {
					stored += n
					c.Hashes = hashes[:n]
				}
				p.Candidates = append(p.Candidates, c)
			}
			pins = append(pins, p)
		}
		data, err := json.Marshal(PipResult{Pins: pins})
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("pins: %d bytes", len(data))
		if len(data) > 32<<20 || stored != maxStoredHashes || analysed != maxCandidatesPerAnalysis {
			t.Errorf("pins take %d bytes with %d hashes and %d analysed, want at most 32 MiB", len(data), stored, analysed)
		}
	})
	t.Run("keeps no hashes past 200,000 per analysis and counts the files missing", func(t *testing.T) {
		r := pageRun(t, pageFile("requests-2.32.3-py3-none-any.whl", strings.Repeat("ab", 32), old, false),
			pageFile("requests-2.32.3.tar.gz", strings.Repeat("cd", 32), old, false),
			pageFile("requests-2.32.4-py3-none-any.whl", strings.Repeat("ef", 32), old, false))
		r.hashesKept = maxStoredHashes - 1
		p := PipPin{Name: "requests", Version: "2.31.0", Hashed: true, Candidates: []PipCandidate{}}
		listHashed(r, &p)
		if len(p.Candidates) != 2 || len(p.Candidates[0].Hashes) != 1 || p.Candidates[0].Missing != 0 ||
			p.Candidates[1].Hashes != nil || p.Candidates[1].Missing != 2 || r.hashesKept != maxStoredHashes {
			t.Errorf("candidates = %+v, %d hashes kept; want 2.32.4 with its hash and 2.32.3 with none and two files missing", p.Candidates, r.hashesKept)
		}
	})
}

// TestPipRankingStoresTheLikelyChoicesHashesFirst ranks two pins written
// with --hash, each candidate a single wheel: attrs, first by name, lists
// 25.1.0 (analysed as the latest), 24.2.0 and 24.1.0 (not analysed:
// another line, not key), 23.1.2 (does not resolve) and 23.1.1
// (analysed); zipp proposes 3.19.1. Each case lets the analysis store
// room more hashes.
func TestPipRankingStoresTheLikelyChoicesHashesFirst(t *testing.T) {
	for _, tc := range []struct {
		name string
		room int
		kept []string
	}{
		{"the proposed version first", 1, []string{"zipp 3.19.1"}},
		{"then the other analysed versions", 3, []string{"zipp 3.19.1", "attrs 25.1.0", "attrs 23.1.1"}},
		{"then the rest newest first, never a blocked one", 4, []string{"zipp 3.19.1", "attrs 25.1.0", "attrs 23.1.1", "attrs 24.2.0"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sha := strings.Repeat("ab", 32)
			a, _ := newPipAnalysis(t, newCountingIndex(t).URL(), store.DefaultPipTarget,
				reqFile("requirements.txt", "attrs==23.1.0 --hash=sha256:"+sha+"\nzipp==3.19.0 --hash=sha256:"+sha+"\n"))
			a.Settings.MinReleaseAgeDays = 7
			main := resolved("attrs", "23.1.0", "zipp", "3.19.0")
			a.Uv = &fakeUv{
				setOf: func(in runner.CompileInput) []runner.Resolved {
					if name, version, ok := aloneOf(in); ok {
						return resolved(name, version)
					}
					return main
				},
				errOf: func(in runner.CompileInput) error {
					if name, version, ok := aloneOf(in); ok && name == "attrs" && version == "23.1.2" {
						return errors.New("No solution found when resolving dependencies")
					}
					return nil
				},
			}
			ix := serveWheels(t, a, main)
			for _, v := range []string{"23.1.1", "23.1.2", "24.1.0", "24.2.0", "25.1.0"} {
				ix.Add(piptest.Dist{Name: "attrs", Version: v, Tag: "py3-none-any", Uploaded: released})
			}
			ix.Add(piptest.Dist{Name: "zipp", Version: "3.19.1", Tag: "py3-none-any", Uploaded: released})
			a.Trivy = &sbomTrivy{rows: [][5]string{{"zipp", "3.19.0", "CVE-2024-5569", "LOW", "3.19.1"}}}
			r := &pipRun{stepLog: stepLog{ctx: context.Background(), emit: func(Event) {}}, a: a,
				start: time.Now().Truncate(time.Second), resolved: main, result: &PipResult{Warnings: []string{}}}
			if err := r.stepValidate(); err != nil {
				t.Fatalf("validate: %v", err)
			}
			r.pins = r.targetPins()
			r.hashesKept = maxStoredHashes - tc.room
			if err := r.stepCandidates(); err != nil {
				t.Fatalf("stepCandidates: %v", err)
			}
			r.storeHashes(r.result.Pins, r.releases)
			if len(r.result.Pins) != 2 || r.result.Pins[1].Proposed != "3.19.1" {
				t.Fatalf("pins = %+v, want attrs and zipp, zipp proposing 3.19.1", r.result.Pins)
			}
			for _, p := range r.result.Pins {
				for _, c := range p.Candidates {
					want, missing := 0, 1
					switch {
					case slices.Contains(tc.kept, p.Name+" "+c.Version):
						want, missing = 1, 0
					case len(c.Blocks) > 0:
						missing = 0
					}
					if len(c.Hashes) != want || c.Missing != missing {
						t.Errorf("%s %s (key %t, analysed %t, blocks %v) keeps %d hashes and %d missing, want %d and %d",
							p.Name, c.Version, c.Key, c.Analysed, c.Blocks, len(c.Hashes), c.Missing, want, missing)
					}
				}
			}
			if r.hashesKept != maxStoredHashes {
				t.Errorf("%d hashes kept, want %d", r.hashesKept, maxStoredHashes)
			}
		})
	}
}

// TestPipRankingKeepsTheHashesOfTheVersionATakeBackLandsOn ranks two pins
// written with --hash with room for three more hashes: zipp proposes
// 3.19.2, whose set does not resolve, so the proposal goes back to 3.19.1.
// Every version the proposal lands on keeps its hash before attrs's
// analysed 25.1.0, and attrs's 23.1.1 gets none.
func TestPipRankingKeepsTheHashesOfTheVersionATakeBackLandsOn(t *testing.T) {
	sha := strings.Repeat("ab", 32)
	a, _ := newPipAnalysis(t, newCountingIndex(t).URL(), store.DefaultPipTarget,
		reqFile("requirements.txt", "attrs==23.1.0 --hash=sha256:"+sha+"\nzipp==3.19.0 --hash=sha256:"+sha+"\n"))
	a.Settings.MinReleaseAgeDays = 7
	main := resolved("attrs", "23.1.0", "zipp", "3.19.0")
	a.Uv = &fakeUv{
		setOf: func(in runner.CompileInput) []runner.Resolved {
			if name, version, ok := aloneOf(in); ok {
				return resolved(name, version)
			}
			return honoured(main, in)
		},
		errOf: func(in runner.CompileInput) error {
			if _, _, ok := aloneOf(in); !ok && strings.Contains(string(in.Requirements), "zipp==3.19.2") {
				return errors.New("No solution found when resolving dependencies")
			}
			return nil
		},
	}
	ix := serveWheels(t, a, main)
	for _, v := range []string{"23.1.1", "25.1.0"} {
		ix.Add(piptest.Dist{Name: "attrs", Version: v, Tag: "py3-none-any", Uploaded: released})
	}
	for _, v := range []string{"3.19.1", "3.19.2"} {
		ix.Add(piptest.Dist{Name: "zipp", Version: v, Tag: "py3-none-any", Uploaded: released})
	}
	a.Trivy = &sbomTrivy{rows: [][5]string{
		{"zipp", "3.19.0", "CVE-2024-5569", "LOW", "3.19.2"},
		{"zipp", "3.19.1", "CVE-2024-5569", "LOW", "3.19.2"},
	}}
	r := &pipRun{stepLog: stepLog{ctx: context.Background(), emit: func(Event) {}}, a: a,
		start: time.Now().Truncate(time.Second), resolved: main, result: &PipResult{Warnings: []string{}}}
	if err := r.stepValidate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	r.pins = r.targetPins()
	r.hashesKept = maxStoredHashes - 3
	if err := r.stepCandidates(); err != nil {
		t.Fatalf("stepCandidates: %v", err)
	}
	if err := r.stepProposal(); err != nil {
		t.Fatalf("stepProposal: %v", err)
	}
	r.storeHashes(r.result.Pins, r.releases)
	if got := r.result.Pins[1].Proposed; got != "3.19.1" {
		t.Fatalf("zipp proposes %q, want 3.19.1 after the take-back", got)
	}
	kept := []string{"zipp 3.19.2", "zipp 3.19.1", "attrs 25.1.0"}
	for _, p := range r.result.Pins {
		for _, c := range p.Candidates {
			want := 0
			if slices.Contains(kept, p.Name+" "+c.Version) {
				want = 1
			}
			if len(c.Hashes) != want {
				t.Errorf("%s %s (analysed %t) keeps %d hashes, want %d", p.Name, c.Version, c.Analysed, len(c.Hashes), want)
			}
		}
	}
}

func TestPipRankingScansTheCandidatesInChunks(t *testing.T) {
	const deps = 2*candidateScanChunk + 1
	a, st, uv := rankScenario(t, nil)
	tr := a.Trivy.(*sbomTrivy)
	var fill []runner.Resolved
	var rows [][5]string
	for i := range deps {
		name := fmt.Sprintf("dep%03d", i)
		fill = append(fill, runner.Resolved{Name: name, Version: "1.0"})
		rows = append(rows, [5]string{name, "1.0", fmt.Sprintf("CVE-2099-%04d", i), "LOW", ""})
	}
	tr.rows = append(tr.rows, rows...)
	// A report of a whole chunk passes this limit; one of half a chunk
	// does not.
	limit := len(pipTrivyReport(rows[:candidateScanChunk*3/4]...))
	a.reportLimit = int64(limit)
	base := uv.setOf
	uv.setOf = func(in runner.CompileInput) []runner.Resolved {
		if name, version, ok := aloneOf(in); ok && name == "django" {
			return append(resolved(name, version), fill...)
		}
		return base(in)
	}
	django := rankedRun(t, a, st)["django"]
	split := false
	for report, names := range tr.scanned {
		if !strings.HasPrefix(report, "candidates.") {
			continue
		}
		held := map[string]bool{}
		for _, n := range names {
			held[n] = true
		}
		if len(held) > candidateScanChunk {
			t.Errorf("%s covers %d packages, want at most %d", report, len(held), candidateScanChunk)
		}
		split = split || tr.sizes[report] > limit
	}
	if !split {
		t.Errorf("no report passed the limit; the test proves no split")
	}
	sum := 0
	if c := candidateOf(t, django, "4.2.10"); c.Vector != nil {
		for _, n := range c.Vector {
			sum += n
		}
	}
	if sum != deps {
		t.Errorf("django 4.2.10 counts %d CVEs, want the %d of its dependencies across every report", sum, deps)
	}
}

func TestPipRankingRanksAPackagePinnedInTwoFilesOnce(t *testing.T) {
	a, st := newPipAnalysis(t, newCountingIndex(t).URL(), store.DefaultPipTarget,
		reqFile("requirements.txt", "certifi==2023.7.22\ndjango==4.2.8\n"), reqFile("requirements-dev.txt", "django[argon2]==4.2.8\n"))
	main := resolved("certifi", "2023.7.22", "django", "4.2.8")
	uv := &fakeUv{setOf: func(in runner.CompileInput) []runner.Resolved {
		if name, version, ok := aloneOf(in); ok {
			return resolved(name, version)
		}
		return main
	}}
	a.Uv = uv
	a.Trivy = &sbomTrivy{}
	ix := serveWheels(t, a, main)
	ix.Add(piptest.Dist{Name: "django", Version: "4.2.9", Tag: "py3-none-any", Uploaded: released})
	if err := a.Run(context.Background(), func(Event) {}); err != nil {
		t.Fatalf("Run: %v", err)
	}
	res, _ := readPipResult(t, st, a)
	if n := len(slices.DeleteFunc(slices.Clone(res.Pins), func(p PipPin) bool { return p.Name != "django" })); n != 1 {
		t.Fatalf("django ranked %d times, want once: %+v", n, res.Pins)
	}
	pinned := 0
	for _, in := range uv.Calls() {
		if name, version, ok := aloneOf(in); ok && name == "django" && version == "4.2.8" {
			pinned++
		}
	}
	if pinned != 1 {
		t.Errorf("django==4.2.8 resolved alone %d times, want once", pinned)
	}
}

func TestPipRankingLeavesANonKeyCandidateOutsideTheLineNotAnalysed(t *testing.T) {
	a, st, uv := rankScenario(t, func(ix *piptest.Index) {
		ix.Add(piptest.Dist{Name: "urllib3", Version: "2.0.7", Tag: "py3-none-any", Uploaded: released})
	})
	c := candidateOf(t, rankedRun(t, a, st)["urllib3"], "2.0.7")
	if c.Key || c.Analysed || c.Vector != nil || len(c.Blocks) > 0 {
		t.Errorf("urllib3 2.0.7 = %+v, want open, not key and not analysed", c)
	}
	for _, in := range uv.Calls() {
		if name, version, ok := aloneOf(in); ok && name == "urllib3" && version == "2.0.7" {
			t.Errorf("urllib3==2.0.7 was resolved, want it left out of the line's tries")
		}
	}
}
