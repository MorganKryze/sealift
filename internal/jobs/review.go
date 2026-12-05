package jobs

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/MorganKryze/sealift/archive"
	"github.com/MorganKryze/sealift/internal/policy"
	"github.com/MorganKryze/sealift/rank"
)

// ReasonKind names what a reason answers for.
type ReasonKind string

// The kinds of reason an npm selection may need. A peer-mismatch reason
// names one package an add brings.
const (
	MajorJumpReason     ReasonKind = "major-jump"
	CVEWithoutFixReason ReasonKind = "cve-without-fix"
	PeerMismatchReason  ReasonKind = "peer-mismatch"
	// MissingReason names one dependency the analysis left out because
	// the registry or index did not hold it, for npm and pip alike.
	MissingReason ReasonKind = "missing"
)

// Reason is why a selection takes its dependencies out of their line, or
// keeps a CVE that no version fixes. One reason covers a family or a lone
// jump, or every such CVE of one dependency.
type Reason struct {
	Kind         ReasonKind `json:"kind"`
	Dependencies []string   `json:"dependencies"`
	Text         string     `json:"text"`
}

// ErrInvalidReasons reports a selection whose reasons are missing, refused
// by the policy, unreadable or covering nothing. No problem repeats a
// reason's text.
type ErrInvalidReasons struct {
	Problems []string
}

func (e *ErrInvalidReasons) Error() string {
	return "jobs: the export's reasons do not fit its selection: " + strings.Join(e.Problems, "; ")
}

// asked is what one dependency of a selection asks a reason for.
type asked struct {
	dep      DependencyResult
	jumps    []string // selected versions outside the current line
	kept     string   // the version an install keeps, the current one when none is selected
	keptCVEs []CVE
	held     []held // the versions of this entry the archive holds
	leftOut  bool   // the archive holds no version of this entry: the project keeps the current one
	peers    []PeerConflict
}

// held is one version the archive holds, with its CVEs.
type held struct {
	version string
	cves    []CVE
	noFix   []string // ids of its CVEs that no version fixes
	// heldNoFix is, for an add, the ids of CVEs without fix on packages
	// the project held: no reason asked, refused under refuse.
	heldNoFix []string
}

// maxReasonTextRunes is the contract's maxLength on a reason's text, which
// counts characters before trimming.
const maxReasonTextRunes = 1200

func askedOf(r Result, req ExportRequest) []asked {
	out := make([]asked, 0, len(r.Dependencies))
	for _, d := range r.Dependencies {
		if req.IncludeProject {
			d.CVEs = append(slices.Clone(d.CVEs), projectCVEs(r, d, req)...)
		}
		a := asked{dep: d}
		selected := req.Selection[d.Name]
		for _, v := range selected {
			if v != d.Current && !rank.SameLine(d.Current, v) && !slices.Contains(a.jumps, v) {
				a.jumps = append(a.jumps, v)
			}
		}
		holds := slices.Clone(selected)
		if req.IncludeProject {
			// The project tree ships its lockfile, which pins the current
			// version: a frozen install keeps it.
			holds = append(holds, d.Current)
		}
		for _, v := range holds {
			if slices.ContainsFunc(a.held, func(h held) bool { return h.version == v }) {
				continue
			}
			// A version of another entry of the same name is that entry's.
			if h, ok := heldOf(d, v); ok {
				a.held = append(a.held, h)
			}
		}
		// An entry none of the selected versions belongs to keeps its
		// current version in the project, even when the name has others.
		a.leftOut = len(a.held) == 0
		if a.leftOut {
			holds = []string{d.Current}
			h, _ := heldOf(d, d.Current)
			a.held = []held{h}
		}
		a.kept, a.keptCVEs, _ = pickedCVEs(d, holds)
		if a.kept == "" {
			a.kept, a.keptCVEs = d.Current, d.CVEs
		}
		out = append(out, a)
	}
	return out
}

// addAsked is what an add's selection asks a reason for: only what the add
// brings. A selected package's CVEs count unless they sit on a package the
// project held before the add, a selected move counts as a jump when it
// leaves its line, and each conflict a selected version carries asks its
// reason. The export packs each candidate's own lockfile, which may
// resolve a version the combined one never held, so a CVE is exempt only
// on a key the add recorded as held. The project's own packages,
// conflicts and CVEs are left to its updates.
func addAsked(r Result, req ExportRequest) []asked {
	projectHeld := map[string]bool{}
	for _, key := range r.Add.Held {
		projectHeld[key] = true
	}
	var out []asked
	for _, d := range r.Dependencies {
		a := asked{dep: d}
		for _, v := range req.Selection[d.Name] {
			c, ok := findCandidate(d.Candidates, v)
			if v == d.Current || !ok || slices.ContainsFunc(a.held, func(h held) bool { return h.version == v }) {
				continue
			}
			// An added package has no current version, so it leaves no line.
			if d.Current != "" && !rank.SameLine(d.Current, v) {
				a.jumps = append(a.jumps, v)
			}
			h := held{version: v}
			for _, cve := range slices.Concat(c.CVEs, hiddenCVEs(r.Add, req.Selection, d.Name, c.CVEs)) {
				if projectHeld[cve.Package] && cve.Package != d.Name+"@"+v {
					if withoutFix(cve) && !slices.Contains(h.heldNoFix, cve.ID) {
						h.heldNoFix = append(h.heldNoFix, cve.ID)
					}
					continue
				}
				h.cves = append(h.cves, cve)
				if withoutFix(cve) && !slices.Contains(h.noFix, cve.ID) {
					h.noFix = append(h.noFix, cve.ID)
				}
			}
			a.held = append(a.held, h)
			a.kept, a.keptCVEs = v, h.cves
			for _, p := range r.Add.Peers {
				if p.Dependency == d.Name && p.Version == v {
					a.peers = append(a.peers, p)
				}
			}
		}
		if len(a.held) > 0 {
			out = append(out, a)
		}
	}
	return out
}

// hiddenCVEs is what the probe scans find on the packages selection
// signs under name that name's own probe scan, seen, missed: a package
// another probe took first, or a left-out move's version, ships with
// name once that one is left out.
func hiddenCVEs(add *AddResult, selection map[string][]string, name string, seen []CVE) []CVE {
	var out []CVE
	for _, p := range signedOf(add, selection) {
		if p.Via != name {
			continue
		}
		for _, c := range p.CVEs {
			known := func(o CVE) bool { return o.ID == c.ID && o.Package == c.Package }
			if !slices.ContainsFunc(seen, known) && !slices.ContainsFunc(out, known) {
				out = append(out, c)
			}
		}
	}
	return out
}

// heldOf is version v of d with its CVEs, false when d lists no such version.
func heldOf(d DependencyResult, v string) (held, bool) {
	h := held{version: v, cves: d.CVEs}
	if v != d.Current {
		c, ok := findCandidate(d.Candidates, v)
		if !ok {
			return held{}, false
		}
		h.cves = c.CVEs
	}
	for _, c := range h.cves {
		if withoutFix(c) && !slices.Contains(h.noFix, c.ID) {
			h.noFix = append(h.noFix, c.ID)
		}
	}
	return h, true
}

// projectCVEs is what the lockfile's scan finds on d's current tree that
// d's own scan missed: a finding on d at its current version, on a package
// d's scan already places under d, or, when no dependency's scan places
// it, on a package the lockfile holds under d.
func projectCVEs(r Result, d DependencyResult, req ExportRequest) []CVE {
	var out []CVE
	for _, f := range req.ProjectFindings {
		if !underDependency(d, f) && (scanPlaced(r, f) || !slices.Contains(req.ProjectHolders[f.Package+"@"+f.Version], d.Name)) {
			continue
		}
		c := CVE{ID: f.ID, Severity: severityText(f.Severity), Package: f.Package + "@" + f.Version, FixedIn: f.FixedVersion}
		known := func(o CVE) bool { return o.ID == c.ID && packageName(o.Package) == f.Package }
		if !slices.ContainsFunc(d.CVEs, known) && !slices.ContainsFunc(out, known) {
			out = append(out, c)
		}
	}
	return out
}

// underDependency is true when finding f sits in d's current tree as far
// as the analysis knows it.
func underDependency(d DependencyResult, f rank.Finding) bool {
	if f.Package == d.Name {
		return f.Version == d.Current
	}
	return slices.ContainsFunc(d.CVEs, func(c CVE) bool { return packageName(c.Package) == f.Package })
}

// scanPlaced is true when some dependency's own scan places finding f.
func scanPlaced(r Result, f rank.Finding) bool {
	return slices.ContainsFunc(r.Dependencies, func(d DependencyResult) bool { return underDependency(d, f) })
}

// lockKeysToPlace is each "name@version" of the lockfile's findings that
// no dependency's scan places, with a fix or without: cves.after counts
// them all, so the lockfile's tree must place them all in review.left.
func lockKeysToPlace(r Result, findings []rank.Finding) []string {
	var keys []string
	for _, f := range findings {
		key := f.Package + "@" + f.Version
		if !scanPlaced(r, f) && !slices.Contains(keys, key) {
			keys = append(keys, key)
		}
	}
	return keys
}

// unplacedWithoutFix words, per package, the lockfile's CVEs without a fix
// that neither a dependency's scan nor the lockfile's tree places under a
// direct dependency the analysis holds.
func unplacedWithoutFix(r Result, req ExportRequest) []string {
	var order []string
	ids := map[string][]string{}
	for _, f := range req.ProjectFindings {
		if strings.TrimSpace(f.FixedVersion) != "" || scanPlaced(r, f) {
			continue
		}
		holders := req.ProjectHolders[f.Package+"@"+f.Version]
		if slices.ContainsFunc(r.Dependencies, func(d DependencyResult) bool { return slices.Contains(holders, d.Name) }) {
			continue
		}
		key := f.Package + " " + f.Version
		if _, ok := ids[key]; !ok {
			order = append(order, key)
		}
		if !slices.Contains(ids[key], f.ID) {
			ids[key] = append(ids[key], f.ID)
		}
	}
	out := make([]string, 0, len(order))
	for _, key := range order {
		out = append(out, fmt.Sprintf("the project tree keeps %s with %s, which no version fixes, and no direct dependency's tree in the lockfile holds it, so it cannot cross", key, andList(ids[key])))
	}
	return out
}

// noFix is true when a version a holds keeps a CVE no version fixes.
func (a asked) noFix() bool {
	return slices.ContainsFunc(a.held, func(h held) bool { return len(h.noFix) > 0 })
}

// withoutFix is true for a CVE no version fixes, and for one whose fix was
// never recorded, as in an analysis of sealift 0.7.0.
func withoutFix(c CVE) bool {
	return strings.TrimSpace(c.FixedIn) == ""
}

// coverage maps each kind to the dependencies a reason covers, and each of
// those to the index of the first reason that names it.
type coverage map[ReasonKind]map[string]int

// cover matches the reasons to what the selection asks, and words a
// problem for each reason that is unreadable or covers nothing.
func cover(r Result, asks []asked, sc *signalCover, reasons []Reason) (coverage, []string) {
	known := map[string]bool{}
	for _, d := range r.Dependencies {
		known[d.Name] = true
	}
	// A name listed under two dependency kinds has two entries: it needs
	// what either of them needs.
	needs := map[ReasonKind]map[string]bool{MajorJumpReason: {}, CVEWithoutFixReason: {}, PeerMismatchReason: {}, MissingReason: {}, PinReason: {}}
	for _, p := range r.Pins {
		known[p.Name] = true
		needs[PinReason][p.Name] = true
	}
	for _, w := range r.Without {
		known[w.Name] = true
		needs[MissingReason][w.Name] = true
	}
	for _, a := range asks {
		needs[MajorJumpReason][a.dep.Name] = needs[MajorJumpReason][a.dep.Name] || len(a.jumps) > 0
		needs[CVEWithoutFixReason][a.dep.Name] = needs[CVEWithoutFixReason][a.dep.Name] || a.noFix()
		needs[PeerMismatchReason][a.dep.Name] = needs[PeerMismatchReason][a.dep.Name] || len(a.peers) > 0
	}
	covered := coverage{MajorJumpReason: {}, CVEWithoutFixReason: {}, PeerMismatchReason: {}, MissingReason: {}, PinReason: {}}
	var problems []string
	for i, reason := range reasons {
		if reason.Kind == SignalReason && sc != nil {
			problems = append(problems, sc.take(i, reason)...)
			continue
		}
		if needs[reason.Kind] == nil {
			problems = append(problems, fmt.Sprintf("reason %d has an unknown kind", i+1))
			continue
		}
		at := fmt.Sprintf("reason %d (%s)", i+1, reason.Kind)
		if utf8.RuneCountInString(reason.Text) > maxReasonTextRunes {
			problems = append(problems, fmt.Sprintf("%s: the reason is longer than %d characters before trimming", at, maxReasonTextRunes))
		} else if err := archive.CheckReason(reason.Text); err != nil {
			problems = append(problems, at+": "+err.Error())
		}
		if len(reason.Dependencies) == 0 {
			problems = append(problems, at+" names no dependency")
			continue
		}
		if n := len(reason.Dependencies); reason.Kind == PeerMismatchReason && n > 1 {
			problems = append(problems, fmt.Sprintf("%s names %d packages, and a peer-mismatch reason covers one", at, n))
			continue
		}
		if n := len(reason.Dependencies); reason.Kind == PinReason && n > 1 {
			problems = append(problems, fmt.Sprintf("%s names %d dependencies, and a pin reason covers one", at, n))
			continue
		}
		if n := len(reason.Dependencies); reason.Kind == MissingReason && n > 1 {
			problems = append(problems, fmt.Sprintf("%s names %d dependencies, and a missing reason covers one", at, n))
			continue
		}
		// An unknown name is caller text: the problem leaves it out.
		unknown := slices.ContainsFunc(reason.Dependencies, func(name string) bool { return !known[name] })
		if unknown {
			problems = append(problems, at+" names a dependency the analysis does not hold")
		}
		coversSome := false
		for _, name := range reason.Dependencies {
			if _, done := covered[reason.Kind][name]; needs[reason.Kind][name] && !done {
				covered[reason.Kind][name] = i
				coversSome = true
			}
		}
		if !coversSome && !unknown {
			problems = append(problems, at+" covers nothing the selection takes")
		}
	}
	return covered, problems
}

// CheckReasons returns one worded problem for each jump, CVE without fix
// or peer conflict the request carries with no reason or against the
// policy, and for each reason that is unreadable or covers nothing. Every
// selected version counts for a jump. For CVEs, each version the archive
// holds counts on its own: the selected ones, and the current one when the
// project tree ships. A dependency the archive leaves out keeps its current
// version in the project: its CVEs ask a reason, and the policy never
// refuses them. An add asks only for what it brings (addAsked). Empty when
// the export may go.
func CheckReasons(r Result, req ExportRequest, p policy.Review) []string {
	return checkOf(r, req, p).problems
}

// checkOf is CheckReasons with each need, refusal and reason problem
// apart. The review is left for the caller.
func checkOf(r Result, req ExportRequest, p policy.Review) ReviewCheck {
	asks := askedOf(r, req)
	if r.Add != nil {
		asks = addAsked(r, req)
	}
	sc := newSignalCover(r.Signals, req.Shipped, func(name string) string { return name })
	covered, reasonProblems := cover(r, asks, sc, req.Reasons)
	var c ReviewCheck
	refuse := func(words string) {
		c.problems = append(c.problems, words)
		c.Refusals = append(c.Refusals, words)
	}
	// No reason lifts an OSV malicious entry, and no policy key softens it.
	for _, m := range maliciousShipped(r.Malicious, req.Shipped) {
		if m.Held && req.IncludeProject {
			// Another selection keeps the project's tree, and so the entry.
			refuse(maliciousWords(m) + ", and the project's own tree holds it: replace package.json and analyse again")
			continue
		}
		refuse(maliciousWords(m) + ": select versions whose trees do not hold it")
	}
	if words := droppedSignals(r.Signals, r.SignalsChecked); words != "" {
		refuse(words)
	}
	// The archive never carries a left-out dependency, so its reason is
	// asked whatever the selection, and no policy key refuses it.
	for _, w := range sortedWithout(r.Without) {
		_, ok := covered[MissingReason][w.Name]
		c.need(ReasonNeed{Kind: MissingReason, Dependencies: []string{w.Name}, Version: w.Version, Covered: ok}, missingWords(w))
	}
	pinNeeds(r, covered, &c)
	for _, a := range asks {
		d := a.dep
		for _, v := range a.jumps {
			_, ok := covered[MajorJumpReason][d.Name]
			if p.MajorJump == policy.Refuse {
				refuse(fmt.Sprintf("review.majorJump is refuse: %s %s to %s cannot cross", d.Name, d.Current, v))
				continue
			}
			c.need(ReasonNeed{Kind: MajorJumpReason, Dependencies: []string{d.Name}, Version: v, From: d.Current, Covered: ok},
				fmt.Sprintf("%s %s to %s leaves %s and needs a reason", d.Name, d.Current, v, lineWords(d.Current)))
		}
		_, ok := covered[CVEWithoutFixReason][d.Name]
		for _, h := range a.held {
			if p.CVEWithoutFix == policy.Refuse && !a.leftOut {
				// The refusal counts what the tree ships, held or not.
				if ids := slices.Concat(h.noFix, h.heldNoFix); len(ids) > 0 {
					refuse(fmt.Sprintf("review.cveWithoutFix is refuse: %s %s keeps %s, which no version fixes, and cannot cross", d.Name, h.version, andList(ids)))
				}
				continue
			}
			if len(h.noFix) == 0 {
				continue
			}
			c.need(ReasonNeed{Kind: CVEWithoutFixReason, Dependencies: []string{d.Name}, Version: h.version, CVEs: h.noFix, Covered: ok},
				fmt.Sprintf("%s %s keeps %s, which no version fixes, and needs a reason", d.Name, h.version, andList(h.noFix)))
		}
		_, ok = covered[PeerMismatchReason][d.Name]
		for _, pc := range a.peers {
			if p.PeerMismatch == policy.Refuse {
				refuse("review.peerMismatch is refuse: " + peerFact(pc))
				continue
			}
			c.need(ReasonNeed{Kind: PeerMismatchReason, Dependencies: []string{d.Name}, Version: pc.Version, Peer: pc.Peer, PeerVersion: pc.ProjectVersion, Covered: ok},
				fmt.Sprintf("%s %s does not accept %s %s as its peer and needs a reason", pc.Dependency, pc.Version, pc.Peer, pc.ProjectVersion))
		}
	}
	// A lockfile package the walk cannot place has no dependency for a
	// reason to name: the export fails closed, whatever the policy.
	if req.IncludeProject {
		for _, words := range unplacedWithoutFix(r, req) {
			refuse(words)
		}
	}
	sc.need(&c)
	// A name listed twice may word one problem twice.
	c.problems = append(slices.Compact(c.problems), reasonProblems...)
	c.Refusals = slices.Compact(c.Refusals)
	c.ReasonProblems = reasonProblems
	return c
}

// peerFact words a peer conflict as the refusal states it: no release of
// the package accepts the project's version, or the version taken does not.
func peerFact(c PeerConflict) string {
	if c.Accepting == "" {
		return fmt.Sprintf("no %s release accepts %s %s", c.Dependency, c.Peer, c.ProjectVersion)
	}
	return fmt.Sprintf("%s %s does not accept %s %s", c.Dependency, c.Version, c.Peer, c.ProjectVersion)
}

// lineWords names the line a current version belongs to.
func lineWords(current string) string {
	switch line := rank.LineOf(current); {
	case line == "":
		return "its line"
	case strings.Contains(line, "."):
		return "line " + line
	default:
		return "major " + line
	}
}

func andList(items []string) string {
	if len(items) < 2 {
		return strings.Join(items, "")
	}
	return strings.Join(items[:len(items)-1], ", ") + " and " + items[len(items)-1]
}

// ReviewOf is the review a manifest signs for a request whose reasons
// CheckReasons accepts. projected is the estimate summary.md prints, nil
// when the project scan could not be read. An add's review reads the same
// asks as CheckReasons (addAsked), and signs the packages the add brings
// and each peer conflict it carries.
// The review names no person: the import attaches who brought the archive
// in.
func ReviewOf(r Result, req ExportRequest, projected *rank.Vector) archive.Review {
	asks := askedOf(r, req)
	if r.Add != nil {
		asks = addAsked(r, req)
	}
	reasons := req.Reasons
	sc := newSignalCover(r.Signals, req.Shipped, func(name string) string { return name })
	covered, _ := cover(r, asks, sc, reasons)
	reasonFor := func(kind ReasonKind, name string) (int, string) {
		i, ok := covered[kind][name]
		if !ok {
			return -1, ""
		}
		return i, strings.TrimSpace(reasons[i].Text)
	}

	review := archive.Review{
		CVEs:    archive.ReviewCVEs{Before: [5]int(r.Before)},
		Updates: []archive.ReviewUpdate{},
		Kept:    []archive.ReviewKept{},
		Jumps:   []archive.ReviewJump{},
		Left:    []archive.ReviewCVE{},
	}
	if projected != nil {
		after := [5]int(*projected)
		review.CVEs.After = &after
	}
	if r.Add != nil {
		review.Added = addedOf(r.Add, req.Selection)
	}
	jumpAt := map[string]int{}
	for _, a := range asks {
		d := a.dep
		version, cves := a.kept, a.keptCVEs

		switch {
		case d.Current == "":
			// An added package has no line to leave, keep or move within.
		case len(a.jumps) > 0:
			i, text := reasonFor(MajorJumpReason, d.Name)
			// A family moves as one jump per reason given for it; a lone
			// dependency is a jump of its own.
			key := "dependency " + d.Name
			if d.Family != "" {
				key = fmt.Sprintf("family %d %s", i, d.Family)
			}
			at, ok := jumpAt[key]
			if !ok {
				at = len(review.Jumps)
				jumpAt[key] = at
				review.Jumps = append(review.Jumps, archive.ReviewJump{Family: d.Family, Packages: []archive.ReviewMove{}, Reason: text})
			}
			for _, v := range a.jumps {
				review.Jumps[at].Packages = append(review.Jumps[at].Packages, archive.ReviewMove{Name: d.Name, From: d.Current, To: v})
			}
		case d.Jump != "":
			review.Kept = append(review.Kept, archive.ReviewKept{Name: d.Name, Version: version, Jump: d.Jump})
		}

		updated := version != d.Current && rank.SameLine(d.Current, version)
		if updated {
			review.Updates = append(review.Updates, archive.ReviewUpdate{
				Name: d.Name, From: d.Current, To: version,
				Fixed: cveCounts(fixedBy(d.CVEs, cves)), Left: cveCounts(cves),
			})
		}
		if d.Current != "" && !updated && len(a.jumps) == 0 && d.Jump == "" {
			review.Unchanged++
		}

		_, text := reasonFor(CVEWithoutFixReason, d.Name)
		for _, h := range a.held {
			for _, c := range h.cves {
				left := archive.ReviewCVE{
					Dependency: d.Name, Version: h.version, ID: c.ID,
					Severity: severityText(rank.ParseSeverity(c.Severity)),
					Package:  packageName(c.Package), FixedIn: shortFixedIn(c.FixedIn),
				}
				if withoutFix(c) {
					left.Reason = text
				}
				if !slices.Contains(review.Left, left) {
					review.Left = append(review.Left, left)
				}
			}
		}

		_, text = reasonFor(PeerMismatchReason, d.Name)
		for _, c := range a.peers {
			review.Peers = append(review.Peers, archive.ReviewPeer{
				Dependency: c.Dependency, Version: c.Version, Peer: c.Peer,
				Range: signedRange(c.Range), ProjectVersion: c.ProjectVersion, Reason: text,
			})
		}
	}
	review.Missing = missingOf(r.Without, reasons)
	review.SignalsChecked = signedCheck(r.SignalsChecked)
	review.Signals = sc.signed(r.Signals, reasons)
	review.Pins = signedPins(r.Pins, reasonFor)
	if r.Add != nil {
		// The asks of an add are the packages it brings: the unchanged
		// count is the project's packages the add leaves as they were,
		// the figure Review shows.
		review.Unchanged = r.Add.Unchanged
	}
	return review
}

// sortedWithout is a copy of without sorted by name.
func sortedWithout(without []MissingDependency) []MissingDependency {
	return slices.SortedFunc(slices.Values(without), func(a, b MissingDependency) int { return cmp.Compare(a.Name, b.Name) })
}

// missingWords is the problem of a left-out dependency no reason covers.
func missingWords(w MissingDependency) string {
	return fmt.Sprintf("%s %s is not on %s and needs a reason", w.Name, w.Version, w.Registry)
}

// missingOf signs each dependency of without with its registry and the
// trimmed text of the first missing reason that names it alone, sorted by
// dependency; nil when without is empty.
func missingOf(without []MissingDependency, reasons []Reason) []archive.ReviewMissing {
	var out []archive.ReviewMissing
	for _, w := range sortedWithout(without) {
		m := archive.ReviewMissing{Dependency: w.Name, Version: w.Version, Registry: w.Registry}
		for _, reason := range reasons {
			if reason.Kind == MissingReason && slices.Equal(reason.Dependencies, []string{w.Name}) {
				m.Reason = strings.TrimSpace(reason.Text)
				break
			}
		}
		out = append(out, m)
	}
	return out
}

// maxFixedInBytes is the import's bound on a review's text fields.
const maxFixedInBytes = 256

// shortFixedIn keeps the versions of a Trivy fixedIn that fit the import's
// bound, whole ones only, so a long list never fails the export. The
// archive's Trivy report keeps the full value. A lone version past the
// bound is cut on a character.
func shortFixedIn(fixedIn string) string {
	if len(fixedIn) <= maxFixedInBytes {
		return fixedIn
	}
	if i := strings.LastIndex(fixedIn[:min(len(fixedIn), maxFixedInBytes+2)], ", "); i > 0 {
		return fixedIn[:i]
	}
	cut := maxFixedInBytes
	for cut > 0 && !utf8.RuneStart(fixedIn[cut]) {
		cut--
	}
	return fixedIn[:cut]
}

// signedRange fits a peer range to the import's rule on a review's text:
// a space for each space character, no other unprintable one, and within
// maxFixedInBytes, cut on a character and marked "..." when longer. The
// analysis keeps the range it recorded.
func signedRange(rng string) string {
	rng = strings.Map(func(r rune) rune {
		switch {
		case unicode.IsSpace(r):
			return ' '
		case !unicode.IsPrint(r):
			return -1
		}
		return r
	}, rng)
	if len(rng) <= maxFixedInBytes {
		return rng
	}
	cut := maxFixedInBytes - len("...")
	for cut > 0 && !utf8.RuneStart(rng[cut]) {
		cut--
	}
	return rng[:cut] + "..."
}

// fixedBy returns the CVEs of before that none of after carries.
func fixedBy(before, after []CVE) []CVE {
	var fixed []CVE
	for _, c := range before {
		if !slices.ContainsFunc(after, func(o CVE) bool { return o.ID == c.ID }) {
			fixed = append(fixed, c)
		}
	}
	return fixed
}

// cveCounts counts distinct ids by severity, the most serious one winning,
// as a Vector does.
func cveCounts(cves []CVE) [5]int {
	worst := map[string]rank.Severity{}
	for _, c := range cves {
		sev := rank.ParseSeverity(c.Severity)
		if prev, ok := worst[c.ID]; !ok || sev < prev {
			worst[c.ID] = sev
		}
	}
	var v [5]int
	for _, sev := range worst {
		v[sev]++
	}
	return v
}

// packageName drops the version from a CVE's "name@version" package.
func packageName(pkg string) string {
	if i := strings.LastIndex(pkg, "@"); i > 0 {
		return pkg[:i]
	}
	return pkg
}

// SignalReason names, as name@version, one shipped package with a
// supply-chain signal, or every package of one signal group.
const SignalReason ReasonKind = "signal"

// signalWords names each signal kind as the review page does.
var signalWords = map[SignalKind]string{
	NewPublisher:   "New publisher",
	ProvenanceGone: "Provenance gone",
	LookAlike:      "Look-alike",
	NewPackage:     "New package",
	InstallScript:  "Install script",
}

// signalAsk is one signal reason a selection asks.
type signalAsk struct {
	keys  []string // name@version, sorted
	group string   // "<scope> <account>" or ""
	words string   // the need, worded as the export refuses it
}

// signalAsks is one ask per signalled package shipped holds, except that
// two or more packages of one npm scope whose only signal is New
// publisher, naming one account, share one ask.
func signalAsks(signalled []Signalled, shipped map[string]bool) []signalAsk {
	groups := map[string][]Signalled{}
	var asks []signalAsk
	for _, s := range signalled {
		if !shipped[s.Name+"@"+s.Version] || len(s.Signals) == 0 {
			continue
		}
		if g := signalGroup(s); g != "" {
			groups[g] = append(groups[g], s)
			continue
		}
		asks = append(asks, singleAsk(s))
	}
	for g, members := range groups {
		if len(members) < 2 {
			asks = append(asks, singleAsk(members[0]))
			continue
		}
		a := signalAsk{group: g}
		for _, s := range members {
			a.keys = append(a.keys, s.Name+"@"+s.Version)
		}
		slices.Sort(a.keys)
		scope, account, _ := strings.Cut(g, " ")
		a.words = fmt.Sprintf("%d packages of %s with %s %s need one reason", len(members), scope, signalWords[NewPublisher], account)
		asks = append(asks, a)
	}
	slices.SortFunc(asks, func(a, b signalAsk) int { return cmp.Compare(a.keys[0], b.keys[0]) })
	return asks
}

// signalGroup is the group a package may share an ask with, "" when its
// signals are other than one New publisher of a scoped name.
func signalGroup(s Signalled) string {
	scope, _, scoped := strings.Cut(s.Name, "/")
	if !scoped || !strings.HasPrefix(scope, "@") {
		return ""
	}
	account := ""
	for _, sig := range s.Signals {
		if sig.Kind != NewPublisher || sig.Facts.Publisher == "" || (account != "" && account != sig.Facts.Publisher) {
			return ""
		}
		account = sig.Facts.Publisher
	}
	return scope + " " + account
}

func singleAsk(s Signalled) signalAsk {
	var kinds []string
	for _, sig := range s.Signals {
		if w := signalWords[sig.Kind]; !slices.Contains(kinds, w) {
			kinds = append(kinds, w)
		}
	}
	return signalAsk{keys: []string{s.Name + "@" + s.Version}, words: fmt.Sprintf("%s %s has %s, and needs a reason", s.Name, s.Version, andList(kinds))}
}

// maliciousShipped is each OSV entry naming a version shipped holds.
func maliciousShipped(m []Malicious, shipped map[string]bool) []Malicious {
	var out []Malicious
	for _, e := range m {
		if shipped[e.Name+"@"+e.Version] {
			out = append(out, e)
		}
	}
	return out
}

// maliciousWords is the cause the seal is refused for on entry e.
func maliciousWords(e Malicious) string {
	return fmt.Sprintf("OSV malicious packages lists %s %s as %s", e.Name, e.Version, e.ID)
}

// droppedSignals words the refusal of an analysis whose reads counted
// signalled packages past those kept, "" when they kept them all. The
// record lost which packages those were, so no reason can name one, and
// the export fails closed whatever it selects.
func droppedSignals(kept []Signalled, reads ...*SignalsChecked) string {
	dropped := 0
	for _, checked := range reads {
		if checked != nil && checked.Count > 0 {
			dropped += checked.Count
		}
	}
	if dropped == 0 {
		return ""
	}
	return fmt.Sprintf("the analysis kept %d of %d signalled packages, and no reason can cover the rest: split the project and analyse each part",
		len(kept), len(kept)+dropped)
}

// signalCover matches the signal reasons to the asks: a reason covers the
// ask whose keys it names exactly. norm folds a name as the ecosystem
// compares names.
type signalCover struct {
	asks    []signalAsk
	shipped map[string]bool // name@version, as the analysis spells it
	norm    func(string) string
	by      map[int]int // each covered ask's index to its reason's
}

func newSignalCover(signalled []Signalled, shipped map[string]bool, norm func(string) string) *signalCover {
	return &signalCover{asks: signalAsks(signalled, shipped), shipped: shipped, norm: norm, by: map[int]int{}}
}

func (sc *signalCover) normKey(key string) string {
	at := strings.LastIndex(key, "@")
	if at <= 0 {
		return sc.norm(key)
	}
	return sc.norm(key[:at]) + key[at:]
}

// take records reason i, and words what is wrong with it.
func (sc *signalCover) take(i int, reason Reason) []string {
	at := fmt.Sprintf("reason %d (%s)", i+1, reason.Kind)
	problems := textProblems(at, reason.Text)
	if len(reason.Dependencies) == 0 {
		return append(problems, at+" names no package")
	}
	keys := make([]string, len(reason.Dependencies))
	for k, d := range reason.Dependencies {
		keys[k] = sc.normKey(d)
	}
	slices.Sort(keys)
	j := slices.IndexFunc(sc.asks, func(a signalAsk) bool {
		return slices.Equal(keys, slices.Sorted(slices.Values(sc.normKeys(a.keys))))
	})
	if j < 0 {
		// An unknown key is caller text: the problem leaves it out.
		return append(problems, at+" covers nothing the selection ships")
	}
	if _, done := sc.by[j]; done {
		return append(problems, at+" repeats the reason for "+sc.asks[j].name())
	}
	sc.by[j] = i
	return problems
}

func (sc *signalCover) normKeys(keys []string) []string {
	out := make([]string, len(keys))
	for i, k := range keys {
		out[i] = sc.normKey(k)
	}
	return out
}

// name is the package or group an ask is for, as a problem names it.
func (a signalAsk) name() string {
	if a.group != "" {
		return a.group
	}
	at := strings.LastIndex(a.keys[0], "@")
	return a.keys[0][:at] + " " + a.keys[0][at+1:]
}

// need records each ask in c, covered or not.
func (sc *signalCover) need(c *ReviewCheck) {
	for j, a := range sc.asks {
		_, covered := sc.by[j]
		n := ReasonNeed{Kind: SignalReason, Dependencies: a.keys, Group: a.group, Covered: covered}
		if a.group == "" {
			n.Version = a.keys[0][strings.LastIndex(a.keys[0], "@")+1:]
		}
		c.need(n, a.words)
	}
}

// textProblems words what is wrong with a reason's text.
func textProblems(at, text string) []string {
	if utf8.RuneCountInString(text) > maxReasonTextRunes {
		return []string{fmt.Sprintf("%s: the reason is longer than %d characters before trimming", at, maxReasonTextRunes)}
	}
	if err := archive.CheckReason(text); err != nil {
		return []string{at + ": " + err.Error()}
	}
	return nil
}

// signed is each signalled package an ask holds, with its facts and the
// trimmed text of the reason that covers its ask, and each other shipped
// package with facts not read, with no reason, worst first as
// orderSignalled sorts; nil when none ships. Names are folded by norm, as
// the manifest's packages are. The facts are signed as the analysis
// stored them: the seal reads no registry.
func (sc *signalCover) signed(signalled []Signalled, reasons []Reason) []archive.ReviewSignalled {
	askOf := map[string]int{}
	for j, a := range sc.asks {
		for _, k := range a.keys {
			askOf[k] = j
		}
	}
	var kept []Signalled
	for _, s := range signalled {
		key := s.Name + "@" + s.Version
		if _, ok := askOf[key]; ok || (sc.shipped[key] && len(s.NotRead) > 0) {
			kept = append(kept, s)
		}
	}
	if len(kept) == 0 {
		return nil
	}
	orderSignalled(kept)
	out := make([]archive.ReviewSignalled, len(kept))
	for i, s := range kept {
		reason := ""
		if j, asked := askOf[s.Name+"@"+s.Version]; asked {
			if k, ok := sc.by[j]; ok {
				reason = strings.TrimSpace(reasons[k].Text)
			}
		}
		out[i] = archive.ReviewSignalled{Name: sc.norm(s.Name), Version: s.Version, Signals: signedSignals(s.Signals), NotRead: slices.Clone(s.NotRead), Reason: reason}
		for _, p := range s.Path {
			out[i].Path = append(out[i].Path, sc.norm(p))
		}
	}
	return out
}

// signedSignals is a package's signals in the order of their kinds, then
// by the day seen.
func signedSignals(signals []PackageSignal) []archive.ReviewSignal {
	sorted := slices.Clone(signals)
	slices.SortStableFunc(sorted, func(a, b PackageSignal) int {
		return cmp.Or(cmp.Compare(slices.Index(kindOrder, a.Kind), slices.Index(kindOrder, b.Kind)), strings.Compare(a.Seen, b.Seen))
	})
	out := make([]archive.ReviewSignal, len(sorted))
	for i, s := range sorted {
		src := s.Source
		// The store bounds no project name, and the import keeps out a
		// review whose source names one past its rule: such a name is
		// left out, as the import drops the review's own project.
		if archive.CheckSourceProject(src.Project) != nil {
			src.Project = ""
		}
		out[i] = archive.ReviewSignal{
			Kind: string(s.Kind), Seen: s.Seen,
			Source: archive.ReviewSource{Kind: src.Kind, Host: src.Host, List: src.List, Project: src.Project, Crossing: src.Crossing},
			Facts:  signedFacts(s.Facts),
		}
	}
	return out
}

func signedFacts(f Facts) archive.ReviewFacts {
	out := archive.ReviewFacts{
		Publisher: f.Publisher, Published: f.Published, EarlierCount: f.EarlierCount, Attested: f.Attested,
		Repository: f.Repository, Like: f.Like, Rule: f.Rule, Edits: f.Edits, Rank: f.Rank, Downloads: f.Downloads,
		Period: f.Period, Created: f.Created, Versions: f.Versions, Script: f.Script, Command: f.Command,
		Previous: f.Previous, NotRead: slices.Clone(f.NotRead), Roles: signedRoles(f.Roles), Recorded: signedRoles(f.Recorded),
	}
	for _, r := range f.Earlier {
		out.Earlier = append(out.Earlier, archive.ReviewRun(r))
	}
	if f.Before != nil {
		before := archive.ReviewAttested(*f.Before)
		out.Before = &before
	}
	return out
}

func signedRoles(roles []PipRole) []archive.ReviewRole {
	var out []archive.ReviewRole
	for _, r := range roles {
		out = append(out, archive.ReviewRole(r))
	}
	return out
}

// signedCheck is the signals check a review signs, its lists sorted; nil
// for an analysis that read no signals.
func signedCheck(c *SignalsChecked) *archive.ReviewSignalsChecked {
	if c == nil {
		return nil
	}
	out := &archive.ReviewSignalsChecked{Day: c.Day, Registry: c.Registry, OSV: c.OSV}
	if len(c.Lists) > 0 {
		out.Lists = slices.Sorted(slices.Values(c.Lists))
	}
	return out
}
