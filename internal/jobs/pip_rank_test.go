package jobs

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/MorganKryze/sealift/internal/piptest"
	"github.com/MorganKryze/sealift/internal/runner"
	"github.com/MorganKryze/sealift/internal/store"
	"github.com/MorganKryze/sealift/pip"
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

// rankScenario builds an update of four pins: requests with --hash, a
// urllib3 constraint, a date-like certifi and django, each with newer
// releases; numpy is pinned for Windows only. extra adds releases.
func rankScenario(t *testing.T, extra func(ix *piptest.Index)) (*PipAnalysis, *store.Store, *fakeUv) {
	t.Helper()
	probe := piptest.NewIndex(t)
	reqHash := probe.Add(piptest.Dist{Name: "requests", Version: "2.31.0", Tag: "py3-none-any", Uploaded: released}).Sha256
	a, st := newPipAnalysis(t, newCountingIndex(t).URL(), store.DefaultPipTarget,
		reqFile("requirements.txt", "-c constraints.txt\nrequests==2.31.0 --hash=sha256:"+reqHash+"\ncertifi==2023.7.22\ndjango==4.2.8\nnumpy==1.26.4 ; sys_platform == \"win32\"\n"),
		reqFile("constraints.txt", "urllib3==1.26.18\n"))
	a.Settings.MinReleaseAgeDays = 7
	main := resolved("certifi", "2023.7.22", "django", "4.2.8", "requests", "2.31.0", "urllib3", "1.26.18")
	uv := &fakeUv{lock: "", setOf: func(in runner.CompileInput) []runner.Resolved {
		if name, version, ok := aloneOf(in); ok {
			return resolved(name, version)
		}
		return main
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
	a.Trivy = &cannedTrivy{report: pipTrivyReport(
		[5]string{"requests", "2.31.0", "CVE-2024-35195", "MEDIUM", "2.32.0"},
		[5]string{"urllib3", "1.26.18", "CVE-2024-37891", "MEDIUM", "1.26.19, 2.2.2"},
		[5]string{"urllib3", "1.26.19", "CVE-2025-50181", "LOW", "2.5.0"},
		[5]string{"certifi", "2023.7.22", "CVE-2024-39689", "LOW", "2024.7.4"},
		[5]string{"django", "4.2.8", "CVE-2024-24680", "HIGH", "4.2.10"},
		[5]string{"django", "4.2.9", "CVE-2024-24680", "HIGH", "4.2.10"},
	)}
	return a, st, uv
}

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
}

func TestPipRankingLeavesALocalVersionOut(t *testing.T) {
	a, st, _ := rankScenario(t, func(ix *piptest.Index) {
		ix.Add(piptest.Dist{Name: "requests", Version: "2.32.6+local", Tag: "py3-none-any", Uploaded: released})
	})
	if got := versionsOf(rankedRun(t, a, st)["requests"]); slices.Contains(got, "2.32.6+local") || len(got) != 6 {
		t.Errorf("candidates = %v, want the six public releases and no local version", got)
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
	t.Run("analyses at most 30 candidates per pin and 1,500 per analysis and marks the rest not analysed", func(t *testing.T) {
		const pins, releases = 52, 31
		var data strings.Builder
		var main []runner.Resolved
		for i := range pins {
			name := fmt.Sprintf("pkg%02d", i)
			fmt.Fprintf(&data, "%s==1.0.0\n", name)
			main = append(main, runner.Resolved{Name: name, Version: "1.0.0"})
		}
		a, st := newPipAnalysis(t, newCountingIndex(t).URL(), store.DefaultPipTarget, reqFile("requirements.txt", data.String()))
		a.Uv = &fakeUv{setOf: func(in runner.CompileInput) []runner.Resolved {
			if name, version, ok := aloneOf(in); ok {
				return resolved(name, version)
			}
			return main
		}}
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
		if total != 1500 {
			t.Errorf("%d analysed in all, want 1,500", total)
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
