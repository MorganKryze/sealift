package rank

import (
	"cmp"
	"slices"
	"strings"
)

// Order is how an ecosystem compares versions and measures a move between
// two of them, so that npm and pip rank candidates with one algorithm.
// An Order reads its line from Jump, except SemVer, which reads it from
// npm's caret range.
type Order struct {
	// Compare orders two versions: -1, 0 or 1.
	Compare func(a, b string) int
	// Jump classifies a move: OtherMajor when it leaves the line, or when
	// either string is not a version.
	Jump func(from, to string) Jump
	// line, when set, reads the line in place of Jump: npm's caret range
	// is narrower than its major below 1.0.0.
	line func(from, to string) bool
}

// SemVer is npm's order: semver precedence, JumpOf, and the caret range
// as the line.
var SemVer = Order{Compare: compareVersions, Jump: JumpOf, line: SameLine}

// Best returns the unblocked candidate with the lowest vector. Ties go to
// the smallest jump from current, then to the lower version. It returns
// false when no unblocked candidate has a lower vector than current.
func (o Order) Best(current string, currentVector Vector, candidates []Candidate) (Candidate, bool) {
	first, ok := o.firstOpen(current, candidates)
	if !ok || first.Vector.Compare(currentVector) >= 0 {
		return Candidate{}, false
	}
	return first, true
}

// Propose picks the best candidate inside current's line, or among every
// candidate when otherLines is set, and names the jump: the first unblocked
// candidate outside the line in Best's order, whether or not it has fewer
// vulnerabilities than current.
func (o Order) Propose(current string, currentVector Vector, candidates []Candidate, otherLines bool) (best Candidate, hasBest bool, jump Candidate, hasJump bool) {
	var inLine, outside []Candidate
	for _, c := range candidates {
		if o.inLine(current, c.Version) {
			inLine = append(inLine, c)
		} else {
			outside = append(outside, c)
		}
	}
	if otherLines {
		inLine = candidates
	}
	best, hasBest = o.Best(current, currentVector, inLine)
	jump, hasJump = o.firstOpen(current, outside)
	return best, hasBest, jump, hasJump
}

// KeyVersions picks the candidates to resolve first: for each fixed version
// the scanner reports, the lowest candidate at or above it; then the latest
// patch, the latest in the current major, and the latest overall. newer
// must be ascending in the order's Compare.
func (o Order) KeyVersions(current string, newer, fixed []string) []string {
	var keys []string
	add := func(v string) {
		if v != "" && !slices.Contains(keys, v) {
			keys = append(keys, v)
		}
	}
	for _, list := range fixed {
		for _, f := range strings.Split(list, ",") {
			f = strings.TrimSpace(f)
			if !o.isVersion(f) {
				continue
			}
			for _, v := range newer {
				if o.isVersion(v) && o.Compare(v, f) >= 0 {
					add(v)
					break
				}
			}
		}
	}
	var patch, minor string
	for _, v := range newer {
		switch o.Jump(current, v) {
		case SameMinor:
			patch, minor = v, v
		case SameMajor:
			minor = v
		case OtherMajor:
		}
	}
	add(patch)
	add(minor)
	if len(newer) > 0 {
		add(newer[len(newer)-1])
	}
	return keys
}

// firstOpen returns the unblocked candidate Best's order puts first.
func (o Order) firstOpen(current string, candidates []Candidate) (Candidate, bool) {
	var open []Candidate
	for _, c := range candidates {
		if !c.Blocked() {
			open = append(open, c)
		}
	}
	if len(open) == 0 {
		return Candidate{}, false
	}
	return slices.MinFunc(open, func(a, b Candidate) int {
		return cmp.Or(
			a.Vector.Compare(b.Vector),
			cmp.Compare(o.Jump(current, a.Version), o.Jump(current, b.Version)),
			o.Compare(a.Version, b.Version),
		)
	}), true
}

func (o Order) inLine(from, to string) bool {
	if o.line != nil {
		return o.line(from, to)
	}
	return o.Jump(from, to) != OtherMajor
}

// isVersion relies on Jump's rule that a string which is not a version
// leaves every line, its own included.
func (o Order) isVersion(v string) bool { return o.Jump(v, v) != OtherMajor }
