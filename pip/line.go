package pip

import "strings"

// SameLine reports whether two versions share a line: the same epoch, and
// the same first release segment unless either is 1000 or more (a date).
// It is false when either string is not a version.
func SameLine(from, to string) bool {
	a, okA := lineVersion(from)
	b, okB := lineVersion(to)
	if !okA || !okB || a.epoch != b.epoch {
		return false
	}
	return dateLike(a.release[0]) || dateLike(b.release[0]) || a.release[0] == b.release[0]
}

// SameMinor reports whether two versions share their epoch and first two release segments.
// A missing second segment reads as 0. It is false when either string is not a version.
func SameMinor(from, to string) bool {
	a, okA := lineVersion(from)
	b, okB := lineVersion(to)
	return okA && okB && a.epoch == b.epoch &&
		a.release[0] == b.release[0] && segment(a.release, 1) == segment(b.release, 1)
}

// lineVersion reads a version as PEP 440 normalizes it, with surrounding
// spaces and a leading v allowed.
func lineVersion(s string) (version, bool) {
	return parseVersion(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(s)), "v"))
}

// dateLike reports whether a release segment is 1000 or more, as the year
// of 2023.11.17 is: such a segment moves every year. Segments carry no
// leading zeros, so four digits mean 1000 or more.
func dateLike(segment string) bool { return len(segment) >= 4 }

func segment(release []string, i int) string {
	if i < len(release) {
		return release[i]
	}
	return "0"
}
