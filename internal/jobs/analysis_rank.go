package jobs

import (
	"bytes"
	"cmp"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/MorganKryze/sealift/npm"
	"github.com/MorganKryze/sealift/rank"
)

// cvesOf lists the vulnerabilities index holds for keys, once per id and
// package: one id found in two packages has two entries, each with its own
// fix, where rank.Index.Set and VectorOf keep the id once. The list is
// sorted by severity, critical to unknown, then id, package name and
// version, so it never depends on the lockfile's order.
func cvesOf(index rank.Index, keys []string) []CVE {
	type occurrence struct{ id, key string }
	var findings []rank.Finding
	seen := map[occurrence]bool{}
	for _, key := range keys {
		for _, f := range index[key] {
			if o := (occurrence{f.ID, key}); !seen[o] {
				seen[o] = true
				findings = append(findings, f)
			}
		}
	}
	slices.SortFunc(findings, func(a, b rank.Finding) int {
		return cmp.Or(cmp.Compare(a.Severity, b.Severity), strings.Compare(a.ID, b.ID),
			strings.Compare(a.Package, b.Package), strings.Compare(a.Version, b.Version))
	})
	cves := make([]CVE, len(findings))
	for i, f := range findings {
		cves[i] = CVE{ID: f.ID, Severity: severityText(f.Severity), Package: f.Package + "@" + f.Version, FixedIn: f.FixedVersion}
	}
	return cves
}

// severityText renders sev the way Trivy prints it (upper case ASCII)
// through rank.Severity.MarshalText, falling back to String's own
// out-of-range guard rather than propagating an error a vulnerability
// count has no use for.
func severityText(sev rank.Severity) string {
	text, err := sev.MarshalText()
	if err != nil {
		return sev.String()
	}
	return string(text)
}

// stepRank is step 8: it builds each dependency's ranked result from its
// resolved candidates and writes candidates.json. A failure writing that
// file fails the job: a done analysis with no candidates.json would leave
// the interface with nothing to show for it, and no way to tell that
// apart from an analysis that genuinely found nothing to rank.
func (r *run) stepRank(deps []depInfo, outcomes []candidateOutcome, combinedIndex rank.Index) error {
	return r.runStep("rank", func() error {
		byDep := groupOutcomesByDep(outcomes)
		policy := rank.Policy{
			Now:           time.Now(),
			MinReleaseAge: time.Duration(r.a.Settings.MinReleaseAgeDays) * 24 * time.Hour,
			TargetNode:    r.a.Project.Target.Node,
		}
		for _, d := range deps {
			// Candidates starts as an empty slice, not nil: the contract
			// marks it a required array, and a dependency with nothing
			// newer to offer must still serialise it as [].
			dr := DependencyResult{Name: d.dep.Name, Current: d.dep.Version, CVEs: []CVE{}, Candidates: []Candidate{}}
			if d.warning != "" {
				r.warn(d.dep.Name + ": " + d.warning)
				r.result.Dependencies = append(r.result.Dependencies, dr)
				continue
			}
			group := byDep[d.dep.Name]
			r.rankDependency(&dr, d, group, combinedIndex, policy)
			r.result.Dependencies = append(r.result.Dependencies, dr)
		}
		r.setFamilies(deps)
		r.setAdvisories(combinedIndex)
		return r.a.Store.WriteJSON(filepath.Join(r.a.Dir, "candidates.json"), r.result)
	})
}

// setAdvisories fills r.result's advisory table from index, once per id
// that a cves list of the result names. It walks the lists in result order,
// each dependency's current version before its candidates, so the first
// wording of an id wins and the same report always gives the same table.
func (r *run) setAdvisories(index rank.Index) {
	table := map[string]Advisory{}
	seen := map[string]bool{}
	add := func(cves []CVE) {
		for _, c := range cves {
			if _, ok := table[c.ID]; ok {
				continue
			}
			for _, f := range index[c.Package] {
				if f.ID == c.ID {
					if !seen[c.ID] {
						seen[c.ID] = true
						r.logDropped(f)
					}
					addAdvisory(table, r.root, f)
					break
				}
			}
		}
	}
	for _, dr := range r.result.Dependencies {
		add(dr.CVEs)
		for _, cand := range dr.Candidates {
			add(cand.CVEs)
		}
	}
	if len(table) > 0 {
		r.result.Advisories = table
	}
}

// logDropped logs the kinds of character the cleaning drops from f's
// title and description, never the text: an id whose wording carries an
// escape or a bidi control is worth a look in the database.
func (r *stepLog) logDropped(f rank.Finding) {
	if !rank.ValidID(f.ID) {
		return
	}
	if kinds := droppedKinds(f.Title + f.Description); len(kinds) > 0 {
		r.log(f.ID + ": advisory text dropped " + strings.Join(kinds, ", ") + " characters")
	}
}

// setFamilies groups the jumps of r.result's dependencies, each at the same
// index in deps, into families, and names each member's family. A package
// listed under two dependency kinds reaches here twice under one name, and
// rank.Families keeps one entry per name: the first jump stands for the
// name, and a later entry with the same jump adds only the peers the first
// does not declare. A later entry with another jump adds nothing, since its
// peers say nothing about the first jump.
func (r *run) setFamilies(deps []depInfo) {
	var jumpers []rank.Jumper
	at := map[string]int{}
	for i, dr := range r.result.Dependencies {
		if dr.Jump == "" {
			continue
		}
		peers := deps[i].packument.Versions[dr.Jump].PeerDependencies
		j, seen := at[dr.Name]
		if !seen {
			at[dr.Name] = len(jumpers)
			jumpers = append(jumpers, rank.Jumper{Name: dr.Name, Current: dr.Current, Jump: dr.Jump, JumpPeers: maps.Clone(peers)})
			continue
		}
		if jumpers[j].Jump != dr.Jump {
			continue
		}
		for name, rng := range peers {
			if _, ok := jumpers[j].JumpPeers[name]; !ok {
				if jumpers[j].JumpPeers == nil {
					jumpers[j].JumpPeers = map[string]string{}
				}
				jumpers[j].JumpPeers[name] = rng
			}
		}
	}

	r.result.Families = []Family{}
	familyOf := map[string]string{}
	for _, f := range rank.Families(jumpers) {
		r.result.Families = append(r.result.Families, Family{Name: f.Name, Members: f.Members})
		for _, m := range f.Members {
			familyOf[m] = f.Name
		}
	}
	for i := range r.result.Dependencies {
		dr := &r.result.Dependencies[i]
		name, inFamily := familyOf[dr.Name]
		j, jumps := at[dr.Name]
		if inFamily && jumps && dr.Jump == jumpers[j].Jump {
			dr.Family = name
		}
	}
}

func groupOutcomesByDep(outcomes []candidateOutcome) map[string][]candidateOutcome {
	byDep := make(map[string][]candidateOutcome)
	for _, o := range outcomes {
		byDep[o.task.dep.Name] = append(byDep[o.task.dep.Name], o)
	}
	return byDep
}

// rankDependency fills dr's vector, candidates and best version from
// group, the current-plus-candidate outcomes step 6 resolved for it.
func (r *run) rankDependency(dr *DependencyResult, d depInfo, group []candidateOutcome, combinedIndex rank.Index, policy rank.Policy) {
	var currentMeta npm.VersionMeta
	if d.packument.Versions != nil {
		currentMeta = d.packument.Versions[d.dep.Version]
	}
	currentFacts := factsOf(d.dep.Version, currentMeta, d.packument, r.a.Project.Target)

	var current candidateOutcome
	var others []candidateOutcome
	for _, o := range group {
		if o.task.current {
			current = o
		} else {
			others = append(others, o)
		}
	}
	if current.err != nil {
		// The current version's own isolated resolution failed, so there is
		// nothing to compare candidates against: dr.Vector would stay at its
		// zero value, and rank.Best would read that zero as "no CVEs", never
		// finding a candidate worse than it. Warn instead of leaving the
		// dependency looking clean, and propose nothing below. The jump
		// compares candidates only, so it is still named.
		r.warn(fmt.Sprintf("%s: the current version %s does not resolve: %v", d.dep.Name, d.dep.Version, current.err))
	} else {
		keys := keysOf(current.pkgs)
		dr.Vector = Vector(rank.VectorOf(combinedIndex.Set(keys)))
		dr.CVEs = cvesOf(combinedIndex, keys)
	}
	currentFacts.Resolves = current.err == nil

	// d.newer is already ascending SemVer order (npm.NewerStable); step 6
	// reordered it key-first, so recover the ascending order from d.newer's
	// own index rather than comparing version strings.
	ascending := make(map[string]int, len(d.newer))
	for i, v := range d.newer {
		ascending[v] = i
	}
	slices.SortFunc(others, func(a, b candidateOutcome) int {
		return ascending[a.task.version] - ascending[b.task.version]
	})

	var rankCandidates []rank.Candidate
	for _, o := range others {
		meta := d.packument.Versions[o.task.version]
		facts := factsOf(o.task.version, meta, d.packument, r.a.Project.Target)
		facts.Resolves = o.err == nil
		hits := rank.Signals(currentFacts, facts, policy)
		if o.err != nil {
			hits = append([]rank.Hit{{Signal: rank.Unresolvable, Evidence: cause(r.root, o.err)}}, hits...)
		} else {
			hits = append(r.maliciousHits(o.pkgs), hits...)
		}

		var vec Vector
		cves := []CVE{}
		if o.err == nil {
			keys := keysOf(o.pkgs)
			vec = Vector(rank.VectorOf(combinedIndex.Set(keys)))
			cves = cvesOf(combinedIndex, keys)
		}
		published := ""
		if t, ok := d.packument.Published(o.task.version); ok {
			published = t.Format(time.RFC3339)
		}
		dr.Candidates = append(dr.Candidates, Candidate{
			Version:   o.task.version,
			Vector:    vec,
			CVEs:      cves,
			Signals:   toSignals(hits),
			Key:       o.task.key,
			Resolved:  o.err == nil,
			Published: published,
		})
		rankCandidates = append(rankCandidates, rank.Candidate{Version: o.task.version, Vector: rank.Vector(vec), Hits: hits})

		names := make([]string, len(hits))
		for i, h := range hits {
			names[i] = string(h.Signal)
		}
		r.emit(Event{Kind: "candidate", Data: mustJSON(candidateData{
			Dependency: d.dep.Name, Version: o.task.version, Vector: vec, Signals: names,
		})})
	}

	best, hasBest, jump, hasJump := rank.Propose(d.dep.Version, rank.Vector(dr.Vector), rankCandidates, r.a.Review.ProposeOtherMajors)
	if hasBest && current.err == nil {
		dr.Best = best.Version
	}
	if hasJump {
		dr.Jump = jump.Version
	}
}

// stepCheckCombined is step 9: it resolves the project with every best
// candidate at once. A conflict is shown with pnpm's output and recorded as
// a warning; candidates stay selectable, so the job does not fail.
func (r *run) stepCheckCombined(manifest npm.Manifest) {
	// Deliberately discarded: this step's own comment already covers the
	// pnpm conflict path, and it is the last of the nine steps, so even a
	// filesystem failure inside it has no later step whose own success it
	// could put in doubt the way steps 6 and 8 would.
	_ = r.runStep("check-combined", func() error {
		overrides := make(map[string]string)
		for _, dr := range r.result.Dependencies {
			if dr.Best != "" {
				overrides[dr.Name] = dr.Best
			}
		}
		lockRaw, output, err := r.a.resolve(r.ctx, buildFullManifest(manifest, overrides))
		if err != nil {
			r.log("pnpm: " + output)
			r.warn(fmt.Sprintf("the best candidates together do not resolve: %v", err))
			return nil
		}
		if warning := peerWarning(r.projectOutput, output); warning != "" {
			r.log("pnpm: " + output)
			r.warn(warning)
		}
		parsed, perr := npm.ParseLockfile(bytes.NewReader(lockRaw))
		if perr != nil {
			return fmt.Errorf("parse combined lockfile: %w", perr)
		}
		if werr := os.MkdirAll(filepath.Join(r.a.Dir, "combined"), 0o770); werr != nil {
			return werr
		}
		if werr := writeNew(filepath.Join(r.a.Dir, "combined", "pnpm-lock.yaml"), lockRaw); werr != nil {
			return werr
		}
		pkgs := platformOf(r.a.Project.Target).Filter(parsed)
		findings, serr := r.a.scanPackages(r.ctx, pkgs, filepath.Join(r.a.Dir, "combined.trivy.json"))
		if serr != nil {
			return fmt.Errorf("scan combined: %w", serr)
		}
		after := Vector(rank.VectorOf(rank.NewIndex(findings).Set(keysOf(pkgs))))
		r.result.After = &after
		return nil
	})
}

// peerWarning names the peer dependencies the best candidates leave unmet
// that the project as given does not. pnpm only warns on them and exits 0,
// so the resolution succeeds, and the install on the air-gapped side then
// runs with a peer it did not ask for. It returns "" when there is none.
func peerWarning(projectOutput, combinedOutput string) string {
	before := map[string]bool{}
	for _, issue := range peerIssues(projectOutput) {
		before[peerKey(issue)] = true
	}
	var added []string
	for _, issue := range peerIssues(combinedOutput) {
		if !before[peerKey(issue)] {
			added = append(added, issue)
		}
	}
	if len(added) == 0 {
		return ""
	}
	return "the best candidates together leave peer dependencies unmet: " + strings.Join(added, "; ")
}

// peerKey names an issue by the package that wants the peer and the peer's
// name, leaving out both versions: an issue the project already has stays
// the same issue when a proposal moves either version.
func peerKey(issue string) string {
	parent, rest, _ := strings.Cut(issue, ": ")
	if i := strings.LastIndex(parent, " "); i > 0 {
		parent = parent[:i]
	}
	kind, spec, ok := strings.Cut(rest, " peer ")
	if !ok {
		return issue
	}
	spec, _, _ = strings.Cut(spec, ":")
	if i := strings.LastIndex(spec, "@"); i > 0 {
		spec = spec[:i]
	}
	return parent + " " + kind + " " + spec
}

// peerIssues lists the unmet or missing peers in pnpm's output, each after
// the package that wants it. pnpm 10 prints them as a tree; later versions
// print a one-line summary, which counts as one issue.
func peerIssues(output string) []string {
	var issues []string
	parent := ""
	for _, line := range strings.Split(output, "\n") {
		if _, rest, ok := strings.Cut(line, "\u2500\u252c "); ok {
			parent = strings.TrimSpace(rest)
			continue
		}
		if _, rest, ok := strings.Cut(line, "\u2715 "); ok && strings.Contains(rest, "peer") {
			issues = append(issues, parent+": "+strings.TrimSpace(rest))
		}
	}
	if len(issues) == 0 && strings.Contains(output, "Issues with peer dependencies found") {
		issues = append(issues, "pnpm reports peer dependency issues")
	}
	return issues
}
