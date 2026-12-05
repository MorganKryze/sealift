package jobs

import (
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/MorganKryze/sealift/archive"
	"github.com/MorganKryze/sealift/internal/policy"
	"github.com/MorganKryze/sealift/pip"
	"github.com/MorganKryze/sealift/rank"
)

// YankedReason is why a pip export carries a release its index yanked.
const YankedReason ReasonKind = "yanked"

// pipAsk is what one package of a pip set asks a reason for. A pip export
// carries the whole set, so every package asks for itself.
type pipAsk struct {
	pkg     PipPackage
	jump    bool     // a pin that leaves the line of its base
	from    string   // that base: the previous crossing's version, else the file's
	noFix   []string // ids of its CVEs that no version fixes
	noWheel []string // ids of its CVEs whose fix has no wheel for the target
	yanked  bool
	held    bool // an add's: the project held it before, so it asks nothing
}

func pipAsksOf(r PipResult) []pipAsk {
	// Held only at a name@version the project held: a package the add
	// moves, or one an analysis recorded no held list for, asks.
	held := map[string]bool{}
	if r.Add != nil {
		for _, key := range r.Add.Held {
			held[key] = true
		}
	}
	out := make([]pipAsk, 0, len(r.Packages))
	for _, p := range r.Packages {
		a := pipAsk{pkg: p, yanked: p.Yanked != nil}
		a.from, a.jump = pipJumpOf(r, p)
		a.held = held[pip.Normalize(p.Name)+"@"+p.Version]
		for _, c := range p.CVEs {
			switch {
			case pipWithoutFix(c) && !slices.Contains(a.noFix, c.ID):
				a.noFix = append(a.noFix, c.ID)
			case !pipWithoutFix(c) && c.NoWheelFix != nil && !slices.Contains(a.noWheel, c.ID):
				a.noWheel = append(a.noWheel, c.ID)
			}
		}
		out = append(out, a)
	}
	return out
}

// pipJumpOf returns the version a package's jump counts from and whether
// it leaves that version's line. Only a pin asks: a package no file pins
// follows the resolution. The base is the version the previous crossing
// held, else the one the file pins.
func pipJumpOf(r PipResult, p PipPackage) (string, bool) {
	if len(p.Files) == 0 {
		return "", false
	}
	if p.Previous != nil {
		return p.Previous.Version, p.Previous.MajorJump
	}
	if pin := pinNamed(r.Pins, p.Name); pin != nil {
		return pin.Version, !pip.SameLine(pin.Version, p.Version)
	}
	return "", false
}

// pinNamed is the ranked pin of name, nil when none is.
func pinNamed(pins []PipPin, name string) *PipPin {
	key := pip.Normalize(name)
	if i := slices.IndexFunc(pins, func(p PipPin) bool { return p.Name == key }); i >= 0 {
		return &pins[i]
	}
	return nil
}

// pipWithoutFix is true for a CVE no version fixes, and for one whose
// fixing versions are all blank.
func pipWithoutFix(c PipFinding) bool {
	return !slices.ContainsFunc(c.FixedVersions, func(v string) bool { return strings.TrimSpace(v) != "" })
}

// needs is true when a carries what kind asks a reason for, and the add,
// when there is one, brings it.
func (a pipAsk) needs(kind ReasonKind) bool {
	return !a.held && a.carries(kind)
}

func (a pipAsk) carries(kind ReasonKind) bool {
	switch kind {
	case MajorJumpReason:
		return a.jump
	case CVEWithoutFixReason:
		return len(a.noFix)+len(a.noWheel) > 0
	case YankedReason:
		return a.yanked
	}
	return false
}

func (a pipAsk) jumpWords() string {
	return fmt.Sprintf("%s %s to %s is a major jump", a.pkg.Name, a.from, a.pkg.Version)
}

func (a pipAsk) noFixWords() string {
	var parts []string
	if len(a.noFix) > 0 {
		parts = append(parts, andList(a.noFix)+", which no version fixes")
	}
	if len(a.noWheel) > 0 {
		parts = append(parts, andList(a.noWheel)+", whose fix has no wheel for the target")
	}
	return fmt.Sprintf("%s %s keeps %s", a.pkg.Name, a.pkg.Version, strings.Join(parts, ", and "))
}

func (a pipAsk) yankedWords() string {
	return fmt.Sprintf("%s %s is yanked on the index", a.pkg.Name, a.pkg.Version)
}

// pipCover matches the reasons to the set's packages and to the pins
// without leaves out, by kind and normalized name, and words a problem for each reason that is
// unreadable, names other than one package of the set, repeats a reason
// or covers nothing. A problem names a package only once the set holds it.
func pipCover(asks []pipAsk, without []MissingDependency, sc *signalCover, reasons []Reason) (map[ReasonKind]map[string]int, []string) {
	at := make(map[string]int, len(asks))
	for i, a := range asks {
		at[pip.Normalize(a.pkg.Name)] = i
	}
	leftOut := map[string]bool{}
	for _, w := range without {
		leftOut[w.Name] = true
	}
	covered := map[ReasonKind]map[string]int{MajorJumpReason: {}, CVEWithoutFixReason: {}, YankedReason: {}, MissingReason: {}}
	var problems []string
	for i, reason := range reasons {
		if reason.Kind == SignalReason && sc != nil {
			problems = append(problems, sc.take(i, reason)...)
			continue
		}
		if covered[reason.Kind] == nil {
			problems = append(problems, fmt.Sprintf("reason %d has an unknown kind", i+1))
			continue
		}
		label := fmt.Sprintf("reason %d (%s)", i+1, reason.Kind)
		if utf8.RuneCountInString(reason.Text) > maxReasonTextRunes {
			problems = append(problems, fmt.Sprintf("%s: the reason is longer than %d characters before trimming", label, maxReasonTextRunes))
		} else if err := archive.CheckReason(reason.Text); err != nil {
			problems = append(problems, label+": "+err.Error())
		}
		if n := len(reason.Dependencies); n != 1 {
			if n == 0 {
				problems = append(problems, label+" names no package")
			} else {
				problems = append(problems, fmt.Sprintf("%s names %d packages, and a pip reason covers one", label, n))
			}
			continue
		}
		key := pip.Normalize(reason.Dependencies[0])
		if _, done := covered[MissingReason][key]; reason.Kind == MissingReason && leftOut[key] {
			if done {
				problems = append(problems, fmt.Sprintf("%s repeats the reason for %s", label, key))
			} else {
				covered[MissingReason][key] = i
			}
			continue
		}
		ai, ok := at[key]
		if !ok {
			// An unknown name is caller text: the problem leaves it out.
			problems = append(problems, label+" names a package the analysis does not hold")
			continue
		}
		name := asks[ai].pkg.Name
		switch _, done := covered[reason.Kind][key]; {
		case !asks[ai].needs(reason.Kind):
			problems = append(problems, fmt.Sprintf("%s covers nothing the set needs: %s needs no such reason", label, name))
		case done:
			problems = append(problems, fmt.Sprintf("%s repeats the reason for %s", label, name))
		default:
			covered[reason.Kind][key] = i
		}
	}
	return covered, problems
}

// CheckPipReasons returns one worded problem per reason a pip set needs
// and lacks, and per reason that is unreadable, repeated or covers
// nothing; empty when the export may go. It reads the set as the analysis
// recorded it, so an analysis that recorded no previous crossing and no
// yanked mark asks only for its CVEs without fix. pipRefusals applies the
// refuse rules.
func CheckPipReasons(r PipResult, reasons []Reason) []string {
	return pipCheckOf(r, reasons).problems
}

// pipCheckOf is CheckPipReasons with each need and reason problem apart.
// A reason names the package itself, never the one that brings it.
func pipCheckOf(r PipResult, reasons []Reason) ReviewCheck {
	asks := pipAsksOf(r)
	shipped := pipShipped(r)
	sc := newSignalCover(r.Signals, shipped, pip.Normalize)
	covered, reasonProblems := pipCover(asks, r.Without, sc, reasons)
	var c ReviewCheck
	for _, m := range maliciousShipped(r.Malicious, shipped) {
		words := maliciousWords(m) + ": change its pin and analyse again"
		c.problems = append(c.problems, words)
		c.Refusals = append(c.Refusals, words)
	}
	if words := droppedSignals(r.Signals, r.SignalsChecked, r.chosenChecked); words != "" {
		c.problems = append(c.problems, words)
		c.Refusals = append(c.Refusals, words)
	}
	// The archive never carries a left-out pin, so its reason is asked
	// whatever the set, and no policy key refuses it.
	for _, w := range sortedWithout(r.Without) {
		_, ok := covered[MissingReason][w.Name]
		c.need(ReasonNeed{Kind: MissingReason, Dependencies: []string{w.Name}, Version: w.Version, Covered: ok}, missingWords(w))
	}
	for _, a := range asks {
		key := pip.Normalize(a.pkg.Name)
		ask := func(kind ReasonKind, need ReasonNeed, words func() string) {
			if !a.needs(kind) {
				return
			}
			_, need.Covered = covered[kind][key]
			need.Kind, need.Dependencies, need.Version = kind, []string{a.pkg.Name}, a.pkg.Version
			c.need(need, words())
		}
		ask(MajorJumpReason, ReasonNeed{From: a.from}, func() string {
			return a.jumpWords() + " and needs a reason"
		})
		ask(CVEWithoutFixReason, ReasonNeed{CVEs: slices.Concat(a.noFix, a.noWheel)}, func() string { return a.noFixWords() + ", and needs a reason" })
		ask(YankedReason, ReasonNeed{}, func() string { return a.yankedWords() + " and needs a reason" })
	}
	sc.need(&c)
	c.problems = append(c.problems, reasonProblems...)
	c.ReasonProblems = reasonProblems
	return c
}

// pipShipped is every signalled and listed package that Packages holds at
// that version, spelled as the signal or the entry spells it. The signals
// and the OSV entries also name packages only the proposed set holds, and
// a set never ships those.
func pipShipped(r PipResult) map[string]bool {
	held := map[string][]string{}
	for _, p := range r.Packages {
		held[pip.Normalize(p.Name)] = append(held[pip.Normalize(p.Name)], p.Version)
	}
	shipped := map[string]bool{}
	ship := func(name, version string) {
		if slices.ContainsFunc(held[pip.Normalize(name)], func(v string) bool { return pip.SameVersion(v, version) }) {
			shipped[name+"@"+version] = true
		}
	}
	for _, s := range r.Signals {
		ship(s.Name, s.Version)
	}
	for _, m := range r.Malicious {
		ship(m.Name, m.Version)
	}
	return shipped
}

// pipRefusals words the refusal of a set under each refuse rule, nil when
// none applies. Each rule names at most shownProblems packages.
func pipRefusals(r PipResult, p policy.Review) error {
	asks := pipAsksOf(r)
	var parts []string
	for _, rule := range []struct {
		key   string
		rule  policy.Rule
		kind  ReasonKind
		words func(pipAsk) string
	}{
		{"review.majorJump", p.MajorJump, MajorJumpReason, func(a pipAsk) string { return a.jumpWords() + " and cannot cross" }},
		{"review.cveWithoutFix", p.CVEWithoutFix, CVEWithoutFixReason, func(a pipAsk) string { return a.noFixWords() + ", and cannot cross" }},
		{"review.yanked", p.Yanked, YankedReason, func(a pipAsk) string { return a.yankedWords() + " and cannot cross" }},
	} {
		if rule.rule != policy.Refuse {
			continue
		}
		var items []string
		// The refusal counts what the set ships, held before an add or not.
		for _, a := range asks {
			if a.carries(rule.kind) {
				items = append(items, rule.words(a))
			}
		}
		if len(items) == 0 {
			continue
		}
		if len(items) > shownProblems {
			items = append(items[:shownProblems], fmt.Sprintf("and %d more", len(items)-shownProblems))
		}
		parts = append(parts, rule.key+" is refuse: "+strings.Join(items, "; "))
	}
	if len(parts) == 0 {
		return nil
	}
	return &pipRefusal{text: "jobs: " + strings.Join(parts, "; "), class: ErrPipNotExportable}
}

// pipBlockedRefusal names the packages of a set the target cannot install
// from a wheel: those without a wheel and those the blocking list names,
// each once. Nil when there are none.
func pipBlockedRefusal(r PipResult) error {
	var names []string
	seen := map[string]bool{}
	add := func(name, version string) {
		if key := pip.Normalize(name); !seen[key] {
			seen[key] = true
			names = append(names, name+" "+version)
		}
	}
	for _, p := range r.Packages {
		if p.Wheel == nil {
			add(p.Name, p.Version)
		}
	}
	for _, b := range r.Blocking {
		add(b.Name, b.Version)
	}
	if len(names) == 0 {
		return nil
	}
	n := len(names)
	if n > shownProblems {
		names = append(names[:shownProblems], fmt.Sprintf("%d more", n-shownProblems))
	}
	return &pipRefusal{
		text:  fmt.Sprintf("jobs: %d %s no wheel for the target, so the set cannot cross: %s", n, plural(n, "package has", "packages have"), andList(names)),
		class: ErrPipNotExportable,
	}
}

// PipReviewOf is the review a pip export signs for reasons CheckPipReasons
// accepts. cves.before counts the previous crossing's set as this
// analysis scanned it, the packages that left included; with no previous
// crossing, the set the files pin when another set ships, else it equals
// cves.after. A pin taken out of its line is a jump; any other package
// that moved, a package pulled in across its major included, is an
// update; a pin kept on its line while a jump stands is kept; every CVE
// the set keeps is left. A package held at the version it is compared
// with is unchanged; with no previous crossing and the pins as written
// none is, since nothing was compared. Names are normalized, as the
// manifest's packages are.
func PipReviewOf(r PipResult, reasons []Reason) archive.Review {
	asks := pipAsksOf(r)
	sc := newSignalCover(r.Signals, pipShipped(r), pip.Normalize)
	covered, _ := pipCover(asks, r.Without, sc, reasons)
	reasonFor := func(kind ReasonKind, key string) string {
		if i, ok := covered[kind][key]; ok {
			return strings.TrimSpace(reasons[i].Text)
		}
		return ""
	}

	// The set the files pin, by name, when another set ships: a first
	// crossing compares with it.
	pinned := map[string]PipPackage{}
	for _, q := range r.pinned {
		pinned[pip.Normalize(q.Name)] = q
	}
	var before, after []CVE
	review := archive.Review{
		Updates: []archive.ReviewUpdate{},
		Kept:    []archive.ReviewKept{},
		Jumps:   []archive.ReviewJump{},
		Left:    []archive.ReviewCVE{},
	}
	if r.Add != nil {
		review.Added = pipAddedOf(r.Add)
	}
	for _, a := range asks {
		p := a.pkg
		name := pip.Normalize(p.Name)
		cves := pipCVEs(p.CVEs)
		after = append(after, cves...)
		if a.held {
			// An add's review lists only what it brings; the project's
			// packages count in the totals and as unchanged.
			if p.Previous != nil {
				before = append(before, pipCVEs(p.Previous.CVEs)...)
			}
			review.Unchanged++
			continue
		}
		var base string
		var earlier []CVE
		compared := false
		switch prev := p.Previous; {
		case r.Previous != nil && prev != nil:
			base, earlier, compared = prev.Version, pipCVEs(prev.CVEs), true
			before = append(before, earlier...)
		case r.Previous == nil:
			if q, ok := pinned[name]; ok {
				base, earlier, compared = q.Version, pipCVEs(q.CVEs), true
			}
		}
		switch {
		case a.jump:
			review.Jumps = append(review.Jumps, archive.ReviewJump{
				Packages: []archive.ReviewMove{{Name: name, From: a.from, To: p.Version}},
				Reason:   reasonFor(MajorJumpReason, name),
			})
		case !compared:
			// No comparison for this package: the pins as written on a
			// first crossing, or a package new since the previous one.
		case pip.SameVersion(base, p.Version):
			review.Unchanged++
		default:
			review.Updates = append(review.Updates, archive.ReviewUpdate{
				Name: name, From: base, To: p.Version,
				Fixed: cveCounts(fixedBy(earlier, cves)), Left: cveCounts(cves),
			})
		}
		if pin := pinNamed(r.Pins, name); pin != nil && pin.Jump != "" && !a.jump && !pip.SameVersion(pin.Jump, p.Version) {
			review.Kept = append(review.Kept, archive.ReviewKept{Name: name, Version: p.Version, Jump: pin.Jump})
		}

		text := reasonFor(CVEWithoutFixReason, name)
		for _, c := range p.CVEs {
			left := archive.ReviewCVE{
				Dependency: name, Version: p.Version, ID: c.ID,
				Severity: severityText(rank.ParseSeverity(c.Severity)),
				Package:  name, FixedIn: shortFixedIn(strings.Join(c.FixedVersions, ", ")),
			}
			switch {
			case pipWithoutFix(c):
				left.FixedIn, left.Reason = "", text
			case c.NoWheelFix != nil:
				left.Reason = text
			}
			if !slices.Contains(review.Left, left) {
				review.Left = append(review.Left, left)
			}
		}
		if p.Yanked != nil {
			review.Yanked = append(review.Yanked, archive.ReviewYanked{
				Dependency: name, Version: p.Version, IndexReason: p.Yanked.Reason, Reason: reasonFor(YankedReason, name),
			})
		}
	}
	switch {
	case r.Previous != nil:
		for _, gone := range r.Removed {
			before = append(before, pipCVEs(gone.CVEs)...)
		}
	case r.pinned != nil:
		for _, q := range r.pinned {
			before = append(before, pipCVEs(q.CVEs)...)
		}
	default:
		before = after
	}
	afterCounts := cveCounts(after)
	review.CVEs = archive.ReviewCVEs{Before: cveCounts(before), After: &afterCounts}
	// A left-out pin is recorded normalized: its reason may spell it
	// otherwise.
	normalized := slices.Clone(reasons)
	for i, reason := range normalized {
		if reason.Kind == MissingReason && len(reason.Dependencies) == 1 {
			normalized[i].Dependencies = []string{pip.Normalize(reason.Dependencies[0])}
		}
	}
	review.Missing = missingOf(r.Without, normalized)
	review.SignalsChecked = signedCheck(r.SignalsChecked)
	review.ChosenChecked = signedCheck(r.chosenChecked)
	review.Signals = sc.signed(r.Signals, reasons)
	return review
}

// pipAddedOf signs what a pip add brings, its names and vias normalized
// as the manifest's packages are. A pip export carries the whole set, so
// nothing the add brings is left out.
func pipAddedOf(add *AddResult) []archive.ReviewAdded {
	normalized := &AddResult{Packages: make([]AddedPackage, len(add.Packages))}
	all := map[string][]string{}
	for i, p := range add.Packages {
		name := pip.Normalize(p.Name)
		normalized.Packages[i] = AddedPackage{Name: name, Version: p.Version}
		if p.Via != "" {
			normalized.Packages[i].Via = pip.Normalize(p.Via)
		}
		for _, v := range p.Vias {
			normalized.Packages[i].Vias = append(normalized.Packages[i].Vias, pip.Normalize(v))
		}
		all[name] = append(all[name], p.Version)
	}
	return addedOf(normalized, all)
}

// pipCVEs gives a package's findings the shape the review's counts read.
func pipCVEs(findings []PipFinding) []CVE {
	out := make([]CVE, len(findings))
	for i, f := range findings {
		out[i] = CVE{ID: f.ID, Severity: f.Severity}
	}
	return out
}
