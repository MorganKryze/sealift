package pip

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode"
)

// maxReleaseHashes bounds the files of a release, with or without a sha256,
// whose --hash options a pin gets: a release listing more keeps its pin
// without hashes.
const maxReleaseHashes = 300

const hashOption = "--hash=sha256:"

// maxSeparatorBytes bounds the spacing copied from the file between two new
// --hash options; a wider one is written as one option per line, or one space.
const maxSeparatorBytes = 24

// maxHashBytes is what one new --hash option may add to a file, its
// separator included: a moved pin grows its file by at most 300 of them.
const maxHashBytes = len(hashOption) + 64 + maxSeparatorBytes

// Move is the version a pin moves to, with the files of that release as the
// index listed them.
type Move struct {
	Version string
	Hashes  []string // sha256 hex of each file of the release that had one
	Missing int      // files of the release the index listed without a sha256
}

// HashState says what a rewrite did to a pin's --hash options.
type HashState string

// The states of a moved pin that carried --hash options.
const (
	HashesRewritten HashState = "rewritten"
	HashesPartial   HashState = "partial" // some file of the release had no sha256
	HashesDropped   HashState = "dropped" // no file had one, or the release lists over 300 files
)

// Change is one moved pin in a rewritten file.
type Change struct {
	Name     string // the pin's spelling in the file
	Line     int    // its first physical line in the original
	From, To string
	Hashes   HashState // "" when the pin carried no --hash
	Before   []string  // its physical lines as written
	After    []string  // as rewritten
}

// Rewritten is a requirements file with its moved pins rewritten.
type Rewritten struct {
	Name    string
	Text    []byte
	Changes []Change // in line order
}

// Rewrite returns each file holding a moved pin, rewritten; moves are keyed by
// normalized name; files with no moved pin are not returned. A moved pin
// changes its version and its --hash options; every other byte stays.
func Rewrite(files []File, moves map[string]Move) ([]Rewritten, error) {
	checked, err := checkMoves(moves)
	if err != nil {
		return nil, err
	}
	if _, probs := ParseFiles(files); len(probs) > 0 {
		p := probs[0]
		return nil, fmt.Errorf("%s:%d: %s", p.File, p.Line, p.Reason)
	}
	var out []Rewritten
	for _, f := range files {
		r, err := rewriteFile(f, checked)
		if err != nil {
			return nil, err
		}
		if len(r.Changes) > 0 {
			out = append(out, r)
		}
	}
	slices.SortFunc(out, func(a, b Rewritten) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

// checkMoves refuses a version or a hash that could not be written as is, and
// gives each move its hashes lower-cased, sorted and once each.
func checkMoves(moves map[string]Move) (map[string]Move, error) {
	checked := make(map[string]Move, len(moves))
	for _, key := range slices.Sorted(maps.Keys(moves)) {
		m := moves[key]
		if key == "" || !ValidName(key) || Normalize(key) != key {
			return nil, fmt.Errorf("move of %q: the key is not a normalized project name", cleanText(key))
		}
		if !IsExactVersion(m.Version) {
			return nil, fmt.Errorf("move of %s: %q is not an exact version", cleanText(key), cleanText(m.Version))
		}
		hashes := make([]string, 0, len(m.Hashes))
		for _, h := range m.Hashes {
			if !isSHA256Hex(h) {
				return nil, fmt.Errorf("move of %s: %q is not a sha256 hex digest", cleanText(key), cleanText(h))
			}
			hashes = append(hashes, strings.ToLower(h))
		}
		slices.Sort(hashes)
		m.Hashes = slices.Compact(hashes)
		checked[key] = m
	}
	return checked, nil
}

func rewriteFile(f File, moves map[string]Move) (Rewritten, error) {
	r := Rewritten{Name: f.Name}
	text := string(f.Data)
	body := strings.TrimPrefix(text, byteOrderMark)
	if len(moves) == 0 || strings.Trim(body, "\r") == "" {
		return r, nil
	}
	lines := physicalLines(body)
	starts := make([]int, len(lines)+1)
	for i, l := range lines {
		starts[i+1] = starts[i] + len(l)
	}
	var spans []pinSpan
	var plans [][]edit
	size, count := len(text), len(lines)
	for _, l := range logicalLines(lines) {
		if l.text == "" || strings.HasPrefix(l.text, "-") {
			continue
		}
		pin, reason := parseRequirement(l.text)
		if reason != "" {
			return r, fmt.Errorf("%s:%d: %s", f.Name, l.first+1, reason)
		}
		m, ok := moves[pin.Key]
		if !ok || SameVersion(pin.Version, m.Version) {
			continue
		}
		s := pinSpan{body: body, lines: lines, starts: starts, l: l}
		c, edits, err := s.plan(pin, m)
		if err != nil {
			return r, fmt.Errorf("%s:%d: %w", f.Name, l.first+1, err)
		}
		for _, e := range edits {
			size += e.size() - (e.to - e.from)
			count += e.newlines() - strings.Count(body[e.from:e.to], "\n")
		}
		spans = append(spans, s)
		plans = append(plans, edits)
		r.Changes = append(r.Changes, c)
	}
	if len(spans) == 0 {
		return r, nil
	}
	if bound := len(text) + len(spans)*maxReleaseHashes*maxHashBytes; size > bound {
		return r, fmt.Errorf("%s: the rewritten file would be %d bytes, over the %d its %d moved pins allow", f.Name, size, bound, len(spans))
	}
	// The developer keeps the rewritten file and uploads it again, so it must
	// stay within what the parser accepts.
	if size > MaxFileBytes {
		return r, fmt.Errorf("%s: the rewritten file would be %d bytes, over the %d a requirements file may hold", f.Name, size, MaxFileBytes)
	}
	if count > MaxLines {
		return r, fmt.Errorf("%s: the rewritten file would have %d lines, over the %d a requirements file may hold", f.Name, count, MaxLines)
	}

	var b strings.Builder
	b.Grow(size)
	b.WriteString(text[:len(text)-len(body)])
	bounds := make([][2]int, len(spans))
	done := 0
	for i, s := range spans {
		b.WriteString(body[done:s.start()])
		bounds[i][0] = b.Len()
		at := s.start()
		for _, e := range plans[i] {
			b.WriteString(body[at:e.from])
			e.writeTo(&b)
			at = e.to
		}
		b.WriteString(body[at:s.end()])
		bounds[i][1] = b.Len()
		done = s.end()
	}
	b.WriteString(body[done:])
	out := b.String()
	for i, s := range spans {
		c := &r.Changes[i]
		after := out[bounds[i][0]:bounds[i][1]]
		if reason := readsBack(after, Normalize(c.Name), c.To, plans[i][len(plans[i])-1].hashes); reason != "" {
			return r, fmt.Errorf("%s:%d: the rewritten pin of %s %s", f.Name, c.Line, c.Name, reason)
		}
		c.Before = splitLines(body[s.start():s.end()])
		c.After = splitLines(after)
	}
	r.Text = []byte(out)
	return r, nil
}

// pinSpan is one pin's logical line, mapped back to the bytes of its file.
type pinSpan struct {
	body   string
	lines  []string
	starts []int
	l      logicalLine
}

func (s pinSpan) start() int { return s.starts[s.l.first] }

func (s pinSpan) end() int {
	last := s.lines[s.l.last]
	return s.starts[s.l.last] + len(strings.TrimSuffix(strings.TrimSuffix(last, "\n"), "\r"))
}

// at returns the file offset of byte j of the logical line's text.
func (s pinSpan) at(j int) int {
	j += s.l.lead
	for k, n := range s.l.parts {
		if j < n {
			line := s.l.first + k
			return s.starts[line] + column(s.lines[line], j)
		}
		j -= n
	}
	return s.end()
}

// past returns the file offset just after byte j-1 of the logical line's text.
func (s pinSpan) past(j int) int { return s.at(j-1) + 1 }

// column returns where the c-th byte of a line read without its carriage
// returns sits in the line as written.
func column(line string, c int) int {
	if !strings.Contains(line, "\r") {
		return c
	}
	for i := 0; i < len(line); i++ {
		if line[i] == '\r' {
			continue
		}
		if c == 0 {
			return i
		}
		c--
	}
	return len(line)
}

// edit replaces the file's bytes from..to with a version, or with one
// --hash option per hash, joined by sep.
type edit struct {
	from, to int
	text     string
	hashes   []string
	sep      string
}

func (e edit) size() int {
	if len(e.hashes) == 0 {
		return len(e.text)
	}
	return len(e.hashes)*(len(hashOption)+64) + (len(e.hashes)-1)*len(e.sep)
}

func (e edit) newlines() int {
	if len(e.hashes) == 0 {
		return strings.Count(e.text, "\n")
	}
	return (len(e.hashes) - 1) * strings.Count(e.sep, "\n")
}

func (e edit) writeTo(b *strings.Builder) {
	b.WriteString(e.text)
	for i, h := range e.hashes {
		if i > 0 {
			b.WriteString(e.sep)
		}
		b.WriteString(hashOption)
		b.WriteString(h)
	}
}

// plan finds the pin's version and --hash options in the file and returns
// the edits that move it. The last edit holds the hashes written, if any.
func (s pinSpan) plan(pin Pin, m Move) (Change, []edit, error) {
	text := s.l.text
	optAt := len(text)
	if loc := optionStartRE.FindStringIndex(text); loc != nil {
		optAt = loc[0]
	}
	spec, _, _ := strings.Cut(text[:optAt], ";")
	eq := strings.Index(spec, "==")
	if eq < 0 {
		return Change{}, nil, fmt.Errorf("no == in the pin of %s", pin.Key)
	}
	rest := spec[eq+2:]
	vs := eq + 2 + len(rest) - len(strings.TrimLeftFunc(rest, unicode.IsSpace))
	ve := vs + len(pin.Version)
	if ve > len(spec) || spec[vs:ve] != pin.Version {
		return Change{}, nil, fmt.Errorf("the version of %s is not where the parser read it", pin.Key)
	}
	edits := []edit{{from: s.at(vs), to: s.past(ve), text: m.Version}}
	c := Change{Name: pin.Name, Line: s.l.first + 1, From: pin.Version, To: m.Version}

	opts := hashOptions(text, optAt)
	if len(opts) == 0 {
		return c, edits, nil
	}
	first, last := opts[0], opts[len(opts)-1]
	before := len(strings.TrimRightFunc(text[:first[0]], unicode.IsSpace))
	if len(m.Hashes) == 0 || len(m.Hashes)+m.Missing > maxReleaseHashes {
		c.Hashes = HashesDropped
		return c, append(edits, edit{from: s.past(before), to: s.past(last[1])}), nil
	}
	c.Hashes = HashesRewritten
	if m.Missing > 0 {
		c.Hashes = HashesPartial
	}
	// New options are spaced as the file spaced its first two, or its first
	// one from the pin when it had one.
	gap := s.body[s.past(before):s.at(first[0])]
	if len(opts) > 1 {
		gap = s.body[s.past(first[1]):s.at(opts[1][0])]
	}
	h := edit{from: s.at(first[0]), to: s.past(last[1]), hashes: m.Hashes, sep: boundedSeparator(withoutComments(gap))}
	return c, append(edits, h), nil
}

// hashOptions returns where each --hash option sits in a parsed pin's text,
// its value included; the parser accepts no other option after a pin.
func hashOptions(text string, from int) [][2]int {
	var fields [][2]int
	start := -1
	for i, r := range text[from:] {
		switch {
		case !unicode.IsSpace(r) && start < 0:
			start = i
		case unicode.IsSpace(r) && start >= 0:
			fields = append(fields, [2]int{from + start, from + i})
			start = -1
		}
	}
	if start >= 0 {
		fields = append(fields, [2]int{from + start, len(text)})
	}
	var opts [][2]int
	for i := 0; i < len(fields); i++ {
		f := fields[i]
		if !strings.Contains(text[f[0]:f[1]], "=") && i+1 < len(fields) {
			i++
			f[1] = fields[i][1]
		}
		opts = append(opts, f)
	}
	return opts
}

// withoutComments drops the comments of the lines a separator crosses, so a
// comment on an old hash is not copied beside every new one.
func withoutComments(sep string) string {
	if !strings.Contains(sep, "#") {
		return sep
	}
	parts := strings.SplitAfter(sep, "\n")
	for i, p := range parts[:len(parts)-1] {
		end := "\n"
		if strings.HasSuffix(p, "\r\n") {
			end = "\r\n"
		}
		parts[i] = strings.TrimRight(commentRE.ReplaceAllString(strings.TrimSuffix(p, end), ""), " \t") + end
	}
	return strings.Join(parts, "")
}

// boundedSeparator keeps a separator up to maxSeparatorBytes and writes a
// wider one as a continuation with its line end and four spaces, or a space.
func boundedSeparator(sep string) string {
	switch {
	case len(sep) <= maxSeparatorBytes:
		return sep
	case strings.Contains(sep, "\r\n"):
		return " \\\r\n    "
	case strings.Contains(sep, "\n"):
		return " \\\n    "
	}
	return " "
}

// readsBack says why a rewritten span would not parse, within the parser's
// line bound, as one pin with the version and hashes it was given.
func readsBack(span, key, version string, hashes []string) string {
	var pins []Pin
	for _, l := range logicalLines(physicalLines(span)) {
		if l.text == "" {
			continue
		}
		if l.raw > MaxLineBytes {
			return fmt.Sprintf("would be longer than %d bytes", MaxLineBytes)
		}
		p, reason := parseRequirement(l.text)
		if reason != "" {
			return "does not parse: " + reason
		}
		pins = append(pins, p)
	}
	if len(pins) != 1 || pins[0].Key != key || pins[0].Version != version || !slices.Equal(pins[0].Hashes, hashes) {
		return fmt.Sprintf("does not read back as %s==%s", key, version)
	}
	return ""
}

func splitLines(s string) []string {
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = strings.TrimSuffix(l, "\r")
	}
	return lines
}
