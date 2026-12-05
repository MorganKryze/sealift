package archive

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/MorganKryze/sealift/npm"
	"github.com/MorganKryze/sealift/pip"
)

// MaxReasonRunes is the longest reason, in characters once trimmed.
const MaxReasonRunes = 300

// maxReasonBytes bounds a reason's raw text before it is read: 1,200
// characters of 4 bytes, the export's own bound before trimming.
const maxReasonBytes = 4800

// maxProjectRunes and maxProjectBytes bound a review's project name: 100
// characters once trimmed, and 214 bytes, npm's bound on a package name.
const (
	maxProjectRunes = 100
	maxProjectBytes = 214
)

// maxReviewEntries bounds each list of a review: 100,000 entries.
const maxReviewEntries = 100_000

// Review is what an export decided and why, signed with its manifest under
// the key review. Count vectors hold critical, high, medium, low and unknown,
// in that order.
type Review struct {
	// Project is the name of the project the export ran for, as the
	// connected side's store holds it. A review written by 0.7.0 or earlier
	// has none.
	Project string `json:"project,omitempty"`
	// CVEDatabase is the UTC day, YYYY-MM-DD, of the CVE database the
	// counts were measured against. A review written by 0.8.0 or earlier
	// has none.
	CVEDatabase string         `json:"cveDatabase,omitempty"`
	CVEs        ReviewCVEs     `json:"cves"`
	Updates     []ReviewUpdate `json:"updates"`
	Kept        []ReviewKept   `json:"kept"`
	Jumps       []ReviewJump   `json:"jumps"`
	Left        []ReviewCVE    `json:"left"`
	Unchanged   int            `json:"unchanged"`
	// Yanked is left out when the set carries no yanked release, so such a
	// review, npm's among them, keeps the bytes it had before the list.
	Yanked []ReviewYanked `json:"yanked,omitempty"`
	Added  []ReviewAdded  `json:"added,omitempty"`
	// Peers are the peer conflicts an add carries, each with its reason.
	// An update's review has none, so it keeps the bytes it had before
	// the list.
	Peers []ReviewPeer `json:"peers,omitempty"`
	// Missing are the dependencies the analysis left out because the
	// registry or index did not hold them, sorted by dependency. A review
	// that leaves none out keeps the bytes it had before the list.
	Missing []ReviewMissing `json:"missing,omitempty"`
	// SignalsChecked says when and against what the supply-chain signals
	// were read. A review written by 0.11.0 or earlier, or of an analysis
	// that read none, has none.
	SignalsChecked *ReviewSignalsChecked `json:"signalsChecked,omitempty"`
	// ChosenChecked says when and against what a kept chosen set read
	// the signals of the packages only it holds. A review whose set read
	// none, or written by 0.11.0 or earlier, has none.
	ChosenChecked *ReviewSignalsChecked `json:"chosenChecked,omitempty"`
	// Signals are the shipped packages with a supply-chain signal, each
	// with the facts read and its reason, worst first, then by name and
	// version. A review with none keeps the bytes it had before the list.
	Signals []ReviewSignalled `json:"signals,omitempty"`
	// Pins are the hidden dependencies held to another version than the
	// resolve would take, each with its reason, sorted by name.
	Pins []ReviewPin `json:"pins,omitempty"`
	// Dropped names the optional fields the import read and dropped for
	// breaking their rule, "review.project" and "review.cveDatabase", so
	// the caller can log them. It is never written.
	Dropped []string `json:"-"`
}

// ReviewCVEs counts the project's CVEs before the selection and once it
// applies; After is nil when the project scan could not be read.
type ReviewCVEs struct {
	Before [5]int  `json:"before"`
	After  *[5]int `json:"after,omitempty"`
}

// ReviewUpdate is a dependency the selection moves within its line, with the
// CVEs the move fixes and those it leaves.
type ReviewUpdate struct {
	Name  string `json:"name"`
	From  string `json:"from"`
	To    string `json:"to"`
	Fixed [5]int `json:"fixed"`
	Left  [5]int `json:"left"`
}

// ReviewKept is a dependency kept on its line, with the version outside the
// line it could take.
type ReviewKept struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Jump    string `json:"jump"`
}

// ReviewJump is a family, or a lone dependency, the selection takes out of
// its line, with the reason given for it.
type ReviewJump struct {
	Family   string       `json:"family,omitempty"`
	Packages []ReviewMove `json:"packages"`
	Reason   string       `json:"reason"`
}

// ReviewMove is one dependency of a jump.
type ReviewMove struct {
	Name string `json:"name"`
	From string `json:"from"`
	To   string `json:"to"`
}

// ReviewCVE is a CVE the project keeps, with the versions that fix it or the
// reason given when none does.
type ReviewCVE struct {
	Dependency string `json:"dependency"`
	Version    string `json:"version"`
	ID         string `json:"id"`
	Severity   string `json:"severity"`
	Package    string `json:"package"`
	FixedIn    string `json:"fixedIn"`
	Reason     string `json:"reason,omitempty"`
}

// ReviewYanked is a release its index has yanked that a pip export carries,
// with the index's reason, if it gave one, and the reason given for it.
type ReviewYanked struct {
	Dependency  string `json:"dependency"`
	Version     string `json:"version"`
	IndexReason string `json:"indexReason,omitempty"`
	Reason      string `json:"reason"`
}

// ReviewAdded is a package an add brings: one it names, or a hidden one
// whose Via names the package the add names, or the dependency it moves,
// that brings it.
type ReviewAdded struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Via     string `json:"via,omitempty"`
}

// maxRangeBytes bounds a peer conflict's range, as the manifest bounds
// its other text.
const maxRangeBytes = 256

// ReviewPeer is a peer conflict an add carries: the package and the
// version it takes, the peer whose range excludes the version the project
// holds, and the reason given for carrying it.
type ReviewPeer struct {
	Dependency     string `json:"dependency"`
	Version        string `json:"version"`
	Peer           string `json:"peer"`
	Range          string `json:"range"`
	ProjectVersion string `json:"projectVersion"`
	Reason         string `json:"reason"`
}

// maxRegistryBytes bounds a registry's host: a 253-byte host name and a
// port.
const maxRegistryBytes = 261

// ReviewMissing is a dependency the archive does not carry: its version,
// the host of the registry or index that did not hold it, and the reason
// given for leaving it out.
type ReviewMissing struct {
	Dependency string `json:"dependency"`
	Version    string `json:"version"`
	Registry   string `json:"registry"`
	Reason     string `json:"reason"`
}

// maxIndexReasonRunes bounds the index's reason for a yanked release, as
// the analysis records it.
const maxIndexReasonRunes = 200

// CheckReason is the one rule a reason's text follows, at export and at
// import: 1 to MaxReasonRunes characters once trimmed, printable characters
// only. The error repeats none of the text.
func CheckReason(text string) error {
	if rule := reasonRule(text); rule != "" {
		return errors.New("the reason " + rule)
	}
	return nil
}

// CheckSourceProject is the rule a signal source's project name follows
// at import: at most 214 bytes and 100 characters, printable characters
// only. The error repeats none of the name.
func CheckSourceProject(name string) error {
	if rule := textRule("the project", name, maxProjectBytes, maxProjectRunes); rule != "" {
		return errors.New(rule)
	}
	return nil
}

// CheckReview reads r as the import of ecosystem e reads a signed review, so
// a writer can tell before it signs whether the import will keep it out. The
// error names the field and repeats no value.
func CheckReview(r Review, e Ecosystem) error {
	var rules nameRules
	switch e {
	case NPM:
		rules = npmNames
	case Pip:
		rules = pipNames
	default:
		return fmt.Errorf("no review rules for the ecosystem %q", e)
	}
	// The check reads the bytes a writer signs, through the import's own
	// reader, so the two cannot drift apart.
	data, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if _, problem := readReview(data, rules); problem != "" {
		return errors.New(problem)
	}
	return nil
}

// reasonRule names the rule text breaks, or returns "". Line and paragraph
// separators, bidirectional and other format characters are not printable,
// so a reason printed into a table or a terminal stays one plain line. The
// no-break spaces French and CJK typography put in a sentence pass.
func reasonRule(text string) string {
	if len(text) > maxReasonBytes {
		return fmt.Sprintf("is longer than %d bytes", maxReasonBytes)
	}
	if !utf8.ValidString(text) || strings.IndexFunc(text, func(r rune) bool { return !reasonRune(r) }) >= 0 {
		return "holds a control, line-separating, bidirectional or format character"
	}
	trimmed := strings.TrimSpace(text)
	if trimmed == "" {
		return "is empty"
	}
	if utf8.RuneCountInString(trimmed) > MaxReasonRunes {
		return fmt.Sprintf("is longer than %d characters", MaxReasonRunes)
	}
	return ""
}

// indexReasonRule names the rule an index's yank reason breaks, or returns
// "": empty, or at most maxIndexReasonRunes characters a reason may hold.
func indexReasonRule(text string) string {
	if len(text) > utf8.UTFMax*maxIndexReasonRunes || utf8.RuneCountInString(text) > maxIndexReasonRunes {
		return fmt.Sprintf("is longer than %d characters", maxIndexReasonRunes)
	}
	if !utf8.ValidString(text) || strings.IndexFunc(text, func(r rune) bool { return !reasonRune(r) }) >= 0 {
		return "holds a control, line-separating, bidirectional or format character"
	}
	return ""
}

func reasonRune(r rune) bool {
	return unicode.IsPrint(r) || r == '\u00a0' || r == '\u202f' || r == '\u3000'
}

// nameRules reads names and versions as a manifest of one ecosystem does.
type nameRules struct {
	name, version func(string) bool
}

var (
	npmNames = nameRules{name: npm.ValidName, version: npm.IsExactVersion}
	pipNames = nameRules{name: pip.ValidName, version: pip.IsExactVersion}
)

var severities = []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"}

// rawReview keeps a missing vector apart from a zero one, and a vector of
// the wrong length apart from a short one Go would pad with zeros.
type rawReview struct {
	// Project and CVEDatabase are raw so a value of the wrong type drops
	// that field only.
	Project     json.RawMessage `json:"project"`
	CVEDatabase json.RawMessage `json:"cveDatabase"`
	CVEs        *struct {
		Before []*int `json:"before"`
		After  []*int `json:"after"`
	} `json:"cves"`
	Updates []struct {
		Name  string `json:"name"`
		From  string `json:"from"`
		To    string `json:"to"`
		Fixed []*int `json:"fixed"`
		Left  []*int `json:"left"`
	} `json:"updates"`
	Kept    []ReviewKept    `json:"kept"`
	Jumps   []ReviewJump    `json:"jumps"`
	Left    []ReviewCVE     `json:"left"`
	Yanked  []ReviewYanked  `json:"yanked"`
	Added   []ReviewAdded   `json:"added"`
	Peers   []ReviewPeer    `json:"peers"`
	Missing []ReviewMissing `json:"missing"`
	// SignalsChecked is raw so it is read only when the review carries it.
	SignalsChecked *ReviewSignalsChecked `json:"signalsChecked"`
	ChosenChecked  *ReviewSignalsChecked `json:"chosenChecked"`
	Signals        []ReviewSignalled     `json:"signals"`
	Pins           []ReviewPin           `json:"pins"`
	// Unchanged is a pointer so a negative count is told apart from none.
	Unchanged *int `json:"unchanged"`
}

// readReview reads the review a manifest carries. An absent or null review
// is not carried: nil and "". A review that does not decode or check is kept
// out: nil and the problem, which names the field and repeats no value. It
// never refuses the manifest.
func readReview(data json.RawMessage, rules nameRules) (*Review, string) {
	data = bytes.TrimSpace(data)
	if len(data) == 0 || string(data) == "null" {
		return nil, ""
	}
	if data[0] != '{' {
		return nil, "review is not an object"
	}
	var raw rawReview
	if err := json.Unmarshal(data, &raw); err != nil {
		var typ *json.UnmarshalTypeError
		if errors.As(err, &typ) && typ.Field != "" {
			return nil, fmt.Sprintf("review.%s has the wrong type", typ.Field)
		}
		return nil, "review is unreadable"
	}
	r, problem := checkReview(raw, rules)
	if problem != "" {
		return nil, problem
	}
	return r, ""
}

func checkReview(raw rawReview, rules nameRules) (*Review, string) {
	for _, l := range []struct {
		name string
		n    int
	}{{"updates", len(raw.Updates)}, {"kept", len(raw.Kept)}, {"jumps", len(raw.Jumps)}, {"left", len(raw.Left)}, {"yanked", len(raw.Yanked)}, {"added", len(raw.Added)}, {"peers", len(raw.Peers)}, {"missing", len(raw.Missing)}, {"signals", len(raw.Signals)}, {"pins", len(raw.Pins)}} {
		if l.n > maxReviewEntries {
			return nil, fmt.Sprintf("review.%s holds more than %d entries", l.name, maxReviewEntries)
		}
	}
	r := &Review{}
	var dropped bool
	if r.Project, dropped = readProject(raw.Project); dropped {
		r.Dropped = append(r.Dropped, "review.project")
	}
	if r.CVEDatabase, dropped = readCVEDatabase(raw.CVEDatabase); dropped {
		r.Dropped = append(r.Dropped, "review.cveDatabase")
	}
	if raw.CVEs == nil || raw.CVEs.Before == nil {
		return nil, "review.cves.before is missing"
	}
	var problem string
	if r.CVEs.Before, problem = vector("review.cves.before", raw.CVEs.Before); problem != "" {
		return nil, problem
	}
	if raw.CVEs.After != nil {
		after, problem := vector("review.cves.after", raw.CVEs.After)
		if problem != "" {
			return nil, problem
		}
		r.CVEs.After = &after
	}
	if raw.Unchanged != nil {
		if *raw.Unchanged < 0 {
			return nil, "review.unchanged is negative"
		}
		r.Unchanged = *raw.Unchanged
	}
	if raw.Updates != nil {
		r.Updates = make([]ReviewUpdate, len(raw.Updates))
	}
	for i, u := range raw.Updates {
		at := fmt.Sprintf("review.updates[%d]", i)
		if problem := rules.move(at, ReviewMove{Name: u.Name, From: u.From, To: u.To}); problem != "" {
			return nil, problem
		}
		fixed, problem := vector(at+".fixed", u.Fixed)
		if problem != "" {
			return nil, problem
		}
		left, problem := vector(at+".left", u.Left)
		if problem != "" {
			return nil, problem
		}
		r.Updates[i] = ReviewUpdate{Name: u.Name, From: u.From, To: u.To, Fixed: fixed, Left: left}
	}
	for i, k := range raw.Kept {
		at := fmt.Sprintf("review.kept[%d]", i)
		problem := firstProblem(rules.packageName(at+".name", k.Name), rules.exactVersion(at+".version", k.Version))
		if problem == "" && k.Jump != "" {
			problem = rules.exactVersion(at+".jump", k.Jump)
		}
		if problem != "" {
			return nil, problem
		}
	}
	r.Kept = raw.Kept
	for i, j := range raw.Jumps {
		if problem := rules.jump(fmt.Sprintf("review.jumps[%d]", i), j); problem != "" {
			return nil, problem
		}
	}
	r.Jumps = raw.Jumps
	for i, c := range raw.Left {
		if problem := rules.cve(fmt.Sprintf("review.left[%d]", i), c); problem != "" {
			return nil, problem
		}
	}
	r.Left = raw.Left
	for i, y := range raw.Yanked {
		if problem := rules.yanked(fmt.Sprintf("review.yanked[%d]", i), y); problem != "" {
			return nil, problem
		}
	}
	r.Yanked = raw.Yanked
	names := map[string]bool{}
	for _, a := range raw.Added {
		if a.Via == "" {
			names[a.Name] = true
		}
	}
	for _, u := range r.Updates {
		names[u.Name] = true
	}
	for _, j := range r.Jumps {
		for _, m := range j.Packages {
			names[m.Name] = true
		}
	}
	for i, a := range raw.Added {
		if problem := rules.added(fmt.Sprintf("review.added[%d]", i), a, names); problem != "" {
			return nil, problem
		}
	}
	r.Added = raw.Added
	for i, p := range raw.Peers {
		if problem := rules.peer(fmt.Sprintf("review.peers[%d]", i), p); problem != "" {
			return nil, problem
		}
	}
	r.Peers = raw.Peers
	for i, m := range raw.Missing {
		if problem := rules.missing(fmt.Sprintf("review.missing[%d]", i), m); problem != "" {
			return nil, problem
		}
	}
	r.Missing = raw.Missing
	if raw.SignalsChecked != nil {
		if problem := raw.SignalsChecked.check("review.signalsChecked"); problem != "" {
			return nil, problem
		}
	}
	r.SignalsChecked = raw.SignalsChecked
	if raw.ChosenChecked != nil {
		if problem := raw.ChosenChecked.check("review.chosenChecked"); problem != "" {
			return nil, problem
		}
	}
	r.ChosenChecked = raw.ChosenChecked
	for i, s := range raw.Signals {
		if problem := rules.signalled(fmt.Sprintf("review.signals[%d]", i), s); problem != "" {
			return nil, problem
		}
	}
	r.Signals = raw.Signals
	for i, p := range raw.Pins {
		if problem := rules.pin(fmt.Sprintf("review.pins[%d]", i), p); problem != "" {
			return nil, problem
		}
	}
	r.Pins = raw.Pins
	return r, ""
}

// readProject reads the project's name a review carries, trimmed. It
// returns "" when the review carries none, and "" and dropped for one that
// breaks the rule: a string of at most maxProjectBytes, 1 to
// maxProjectRunes characters once trimmed, of the characters a reason
// holds. A name that breaks it never keeps the review out.
func readProject(data json.RawMessage) (name string, dropped bool) {
	if absent(data) {
		return "", false
	}
	if json.Unmarshal(data, &name) != nil || len(name) > maxProjectBytes {
		return "", true
	}
	if strings.IndexFunc(name, func(r rune) bool { return !reasonRune(r) }) >= 0 {
		return "", true
	}
	name = strings.TrimSpace(name)
	if n := utf8.RuneCountInString(name); n == 0 || n > maxProjectRunes {
		return "", true
	}
	return name, false
}

// readCVEDatabase reads the CVE database's day a review carries. It returns
// "" when the review carries none, and "" and dropped for one that is not
// a calendar date written YYYY-MM-DD. A day that breaks it never keeps the
// review out.
func readCVEDatabase(data json.RawMessage) (day string, dropped bool) {
	if absent(data) {
		return "", false
	}
	// The length check comes first, so a long value is never parsed and a
	// day written with a JSON escape never passes.
	if len(data) != len(`"`+time.DateOnly+`"`) || json.Unmarshal(data, &day) != nil {
		return "", true
	}
	if _, err := time.Parse(time.DateOnly, day); err != nil {
		return "", true
	}
	return day, false
}

// absent tells an optional field the review does not carry, missing or
// null, from one it carries.
func absent(data json.RawMessage) bool {
	data = bytes.TrimSpace(data)
	return len(data) == 0 || string(data) == "null"
}

func (rules nameRules) yanked(at string, y ReviewYanked) string {
	problem := firstProblem(rules.packageName(at+".dependency", y.Dependency), rules.exactVersion(at+".version", y.Version))
	if problem != "" {
		return problem
	}
	if rule := indexReasonRule(y.IndexReason); rule != "" {
		return at + ".indexReason " + rule
	}
	if rule := reasonRule(y.Reason); rule != "" {
		return at + ".reason " + rule
	}
	return ""
}

// added reads a package an add brings. A hidden one's via names a package
// of names: one the add names, or a dependency the review moves.
func (rules nameRules) added(at string, a ReviewAdded, names map[string]bool) string {
	problem := firstProblem(rules.packageName(at+".name", a.Name), rules.exactVersion(at+".version", a.Version))
	if problem == "" && a.Via != "" {
		problem = rules.packageName(at+".via", a.Via)
		if problem == "" && !names[a.Via] {
			problem = at + ".via names no added package"
		}
	}
	return problem
}

// peer reads a peer conflict: its range is text of at most maxRangeBytes,
// and may be empty, as npm's range for any version is.
func (rules nameRules) peer(at string, p ReviewPeer) string {
	problem := firstProblem(
		rules.packageName(at+".dependency", p.Dependency),
		rules.exactVersion(at+".version", p.Version),
		rules.packageName(at+".peer", p.Peer),
		rules.exactVersion(at+".projectVersion", p.ProjectVersion),
	)
	if problem != "" {
		return problem
	}
	if len(p.Range) > maxRangeBytes {
		return fmt.Sprintf("%s.range is longer than %d bytes", at, maxRangeBytes)
	}
	if err := checkText(at+".range", p.Range); err != nil {
		return err.Error()
	}
	if rule := reasonRule(p.Reason); rule != "" {
		return at + ".reason " + rule
	}
	return ""
}

// missing reads a dependency the archive does not carry: its registry is
// a host name or address with an optional port, and nothing else.
func (rules nameRules) missing(at string, m ReviewMissing) string {
	problem := firstProblem(rules.packageName(at+".dependency", m.Dependency), rules.exactVersion(at+".version", m.Version))
	if problem != "" {
		return problem
	}
	if problem := hostRule(at+".registry", m.Registry); problem != "" {
		return problem
	}
	if rule := reasonRule(m.Reason); rule != "" {
		return at + ".reason " + rule
	}
	return ""
}

// hostRune reports whether r may appear in a host name, a bracketed IPv6
// address or a port.
func hostRune(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune(".-:[]", r)
}

func (rules nameRules) jump(at string, j ReviewJump) string {
	if j.Family != "" {
		if err := checkText(at+".family", j.Family); err != nil {
			return err.Error()
		}
	}
	if len(j.Packages) == 0 {
		return at + ".packages is empty"
	}
	if len(j.Packages) > maxReviewEntries {
		return fmt.Sprintf("%s.packages holds more than %d entries", at, maxReviewEntries)
	}
	for i, m := range j.Packages {
		if problem := rules.move(fmt.Sprintf("%s.packages[%d]", at, i), m); problem != "" {
			return problem
		}
	}
	if rule := reasonRule(j.Reason); rule != "" {
		return at + ".reason " + rule
	}
	return ""
}

func (rules nameRules) cve(at string, c ReviewCVE) string {
	problem := firstProblem(rules.packageName(at+".dependency", c.Dependency), rules.exactVersion(at+".version", c.Version))
	if problem != "" {
		return problem
	}
	if c.ID == "" {
		return at + ".id is missing"
	}
	if err := checkText(at+".id", c.ID); err != nil {
		return err.Error()
	}
	if !slices.Contains(severities, c.Severity) {
		return at + ".severity is not one of " + strings.Join(severities, ", ")
	}
	// A CVE recorded before the package was kept with it has none.
	if c.Package != "" {
		if problem := rules.packageName(at+".package", c.Package); problem != "" {
			return problem
		}
	}
	if err := checkText(at+".fixedIn", c.FixedIn); err != nil {
		return err.Error()
	}
	if c.Reason != "" {
		if rule := reasonRule(c.Reason); rule != "" {
			return at + ".reason " + rule
		}
	}
	return ""
}

func (rules nameRules) move(at string, m ReviewMove) string {
	return firstProblem(
		rules.packageName(at+".name", m.Name),
		rules.exactVersion(at+".from", m.From),
		rules.exactVersion(at+".to", m.To),
	)
}

func (rules nameRules) packageName(field, value string) string {
	switch {
	case value == "":
		return field + " is missing"
	case len(value) > maxTextBytes:
		return fmt.Sprintf("%s is longer than %d bytes", field, maxTextBytes)
	case !rules.name(value):
		return field + " is not a valid package name"
	}
	return ""
}

func (rules nameRules) exactVersion(field, value string) string {
	switch {
	case value == "":
		return field + " is missing"
	case len(value) > maxVersionBytes:
		return fmt.Sprintf("%s is longer than %d bytes", field, maxVersionBytes)
	case !rules.version(value):
		return field + " is not an exact version"
	}
	return ""
}

func vector(field string, counts []*int) ([5]int, string) {
	var v [5]int
	if len(counts) != len(v) {
		return v, field + " does not hold 5 counts"
	}
	for i, n := range counts {
		if n == nil {
			return v, field + " holds a null count"
		}
		if *n < 0 {
			return v, field + " holds a negative count"
		}
		v[i] = *n
	}
	return v, ""
}

func firstProblem(problems ...string) string {
	for _, p := range problems {
		if p != "" {
			return p
		}
	}
	return ""
}

// ReviewSignalsChecked says when and against what the signals were read:
// the UTC day, the registry or index host, OSV's host and each popular
// list's version.
type ReviewSignalsChecked struct {
	Day      string   `json:"day"`
	Registry string   `json:"registry"`
	OSV      string   `json:"osv"`
	Lists    []string `json:"lists,omitempty"`
}

// ReviewSignalled is a shipped package with its signals, the facts of it
// that were not read, and the reason given for carrying it. Path runs
// from a direct dependency to the package's parent; a direct dependency
// has none. A package with no signal holds what was not read and no
// reason: none is asked for it.
type ReviewSignalled struct {
	Name    string         `json:"name"`
	Version string         `json:"version"`
	Path    []string       `json:"path,omitempty"`
	Signals []ReviewSignal `json:"signals"`
	NotRead []string       `json:"notRead,omitempty"`
	Reason  string         `json:"reason"`
}

// ReviewSignal is one signal: its kind, the UTC day it was seen, where its
// facts were read and the facts as read.
type ReviewSignal struct {
	Kind   string       `json:"kind"`
	Seen   string       `json:"seen"`
	Source ReviewSource `json:"source"`
	Facts  ReviewFacts  `json:"facts"`
}

// ReviewSource is where a signal's facts were read: a registry or index
// host, a popular list's version, or a project and its last crossing.
type ReviewSource struct {
	Kind     string `json:"kind"`
	Host     string `json:"host,omitempty"`
	List     string `json:"list,omitempty"`
	Project  string `json:"project,omitempty"`
	Crossing string `json:"crossing,omitempty"`
}

// ReviewFacts are a signal's raw facts: each kind sets its own fields.
// Dates are UTC days or RFC 3339 instants in UTC to the second; no field
// holds an age, a ratio or a score.
type ReviewFacts struct {
	Publisher    string          `json:"publisher,omitempty"`
	Published    string          `json:"published,omitempty"`
	Earlier      []ReviewRun     `json:"earlier,omitempty"`
	EarlierCount int             `json:"earlierCount,omitempty"`
	Attested     *bool           `json:"attested,omitempty"`
	Repository   string          `json:"repository,omitempty"`
	Before       *ReviewAttested `json:"before,omitempty"`
	Like         string          `json:"like,omitempty"`
	Rule         string          `json:"rule,omitempty"`
	Edits        int             `json:"edits,omitempty"`
	Rank         int             `json:"rank,omitempty"`
	Downloads    int64           `json:"downloads,omitempty"`
	Period       string          `json:"period,omitempty"`
	Created      string          `json:"created,omitempty"`
	Versions     int             `json:"versions,omitempty"`
	Script       string          `json:"script,omitempty"`
	Command      string          `json:"command,omitempty"`
	Previous     string          `json:"previous,omitempty"`
	NotRead      []string        `json:"notRead,omitempty"`
	Roles        []ReviewRole    `json:"roles,omitempty"`
	Recorded     []ReviewRole    `json:"recorded,omitempty"`
}

// ReviewRun is a stretch of consecutive earlier versions with one
// publisher.
type ReviewRun struct {
	From       string `json:"from"`
	To         string `json:"to"`
	Count      int    `json:"count"`
	FirstDate  string `json:"firstDate"`
	LastDate   string `json:"lastDate"`
	Publisher  string `json:"publisher"`
	Repository string `json:"repository,omitempty"`
	Workflow   string `json:"workflow,omitempty"`
}

// ReviewAttested is what an earlier version's attestation said.
type ReviewAttested struct {
	Version    string `json:"version"`
	Published  string `json:"published,omitempty"`
	Repository string `json:"repository,omitempty"`
	Workflow   string `json:"workflow,omitempty"`
	Ref        string `json:"ref,omitempty"`
	BuiltBy    string `json:"builtBy,omitempty"`
	Statement  string `json:"statement,omitempty"`
	LogIndex   int64  `json:"logIndex,omitempty"`
}

// ReviewRole is an account and its role on a PyPI project.
type ReviewRole struct {
	Role string `json:"role"`
	User string `json:"user"`
}

// ReviewPin is a hidden dependency held to another version than the
// resolve would take, with its path and reason.
type ReviewPin struct {
	Name   string   `json:"name"`
	From   string   `json:"from"`
	To     string   `json:"to"`
	Path   []string `json:"path,omitempty"`
	Reason string   `json:"reason"`
}

// SignalKinds are the five signal kinds a review may sign, in the order a
// package's worst signal ranks.
var SignalKinds = []string{"new-publisher", "provenance-gone", "look-alike", "new-package", "install-script"}

var sourceKinds = []string{"registry", "popular", "project"}

// Bounds on what a registry or index can make a signed signal hold.
const (
	maxSignalsPerPackage = 7 // one of each kind, and an install script for each of preinstall, install and postinstall
	maxPathNames         = 100
	maxRunsSigned        = 20
	maxNotRead           = 20
	maxRolesSigned       = 100
	maxLists             = 10
	maxAccountRunes      = 100
	maxCommandRunes      = 200
	maxRefBytes          = 255
)

func (c *ReviewSignalsChecked) check(at string) string {
	if !isDay(c.Day) {
		return at + ".day is not a UTC day"
	}
	if problem := firstProblem(hostRule(at+".registry", c.Registry), hostRule(at+".osv", c.OSV)); problem != "" {
		return problem
	}
	if len(c.Lists) > maxLists {
		return fmt.Sprintf("%s.lists holds more than %d entries", at, maxLists)
	}
	for i, l := range c.Lists {
		if problem := textRule(fmt.Sprintf("%s.lists[%d]", at, i), l, maxRefBytes, 0); problem != "" {
			return problem
		}
	}
	return ""
}

func (rules nameRules) signalled(at string, s ReviewSignalled) string {
	problem := firstProblem(rules.packageName(at+".name", s.Name), rules.exactVersion(at+".version", s.Version), rules.path(at+".path", s.Path))
	if problem != "" {
		return problem
	}
	switch {
	case len(s.Signals) == 0 && len(s.NotRead) == 0:
		return at + ".signals is empty"
	case len(s.Signals) > maxSignalsPerPackage:
		return fmt.Sprintf("%s.signals holds more than %d entries", at, maxSignalsPerPackage)
	}
	for i, sig := range s.Signals {
		if problem := signal(fmt.Sprintf("%s.signals[%d]", at, i), sig); problem != "" {
			return problem
		}
	}
	if problem := notRead(at+".notRead", s.NotRead); problem != "" {
		return problem
	}
	if len(s.Signals) == 0 {
		if s.Reason != "" {
			return at + ".reason is set on a package with no signal"
		}
		return ""
	}
	if rule := reasonRule(s.Reason); rule != "" {
		return at + ".reason " + rule
	}
	return ""
}

// notRead checks a list of facts not read against its bounds.
func notRead(at string, list []string) string {
	if len(list) > maxNotRead {
		return fmt.Sprintf("%s holds more than %d entries", at, maxNotRead)
	}
	for i, n := range list {
		if problem := textRule(fmt.Sprintf("%s[%d]", at, i), n, maxTextBytes, 0); problem != "" {
			return problem
		}
	}
	return ""
}

func (rules nameRules) pin(at string, p ReviewPin) string {
	problem := firstProblem(
		rules.packageName(at+".name", p.Name),
		rules.exactVersion(at+".from", p.From),
		rules.exactVersion(at+".to", p.To),
		rules.path(at+".path", p.Path),
	)
	if problem != "" {
		return problem
	}
	if rule := reasonRule(p.Reason); rule != "" {
		return at + ".reason " + rule
	}
	return ""
}

func (rules nameRules) path(at string, names []string) string {
	if len(names) > maxPathNames {
		return fmt.Sprintf("%s holds more than %d entries", at, maxPathNames)
	}
	for i, n := range names {
		if problem := rules.packageName(fmt.Sprintf("%s[%d]", at, i), n); problem != "" {
			return problem
		}
	}
	return ""
}

func signal(at string, s ReviewSignal) string {
	if !slices.Contains(SignalKinds, s.Kind) {
		return at + ".kind is not one of " + strings.Join(SignalKinds, ", ")
	}
	if !isDay(s.Seen) {
		return at + ".seen is not a UTC day"
	}
	src := s.Source
	if !slices.Contains(sourceKinds, src.Kind) {
		return at + ".source.kind is not one of " + strings.Join(sourceKinds, ", ")
	}
	if src.Host != "" {
		if problem := hostRule(at+".source.host", src.Host); problem != "" {
			return problem
		}
	}
	if src.Crossing != "" && !isDay(src.Crossing) {
		return at + ".source.crossing is not a UTC day"
	}
	problem := firstProblem(
		textRule(at+".source.list", src.List, maxRefBytes, 0),
		textRule(at+".source.project", src.Project, maxProjectBytes, maxProjectRunes),
	)
	if problem != "" {
		return problem
	}
	return facts(at+".facts", s.Facts)
}

func facts(at string, f ReviewFacts) string {
	problem := firstProblem(
		textRule(at+".publisher", f.Publisher, 0, maxAccountRunes),
		instantRule(at+".published", f.Published),
		countRule(at+".earlierCount", int64(f.EarlierCount)),
		textRule(at+".repository", f.Repository, maxRefBytes, 0),
		// A popular name may be one npm no longer accepts, such as an
		// upper-case one: it is text here.
		textRule(at+".like", f.Like, maxTextBytes, 0),
		textRule(at+".rule", f.Rule, maxTextBytes, 0),
		countRule(at+".edits", int64(f.Edits)),
		countRule(at+".rank", int64(f.Rank)),
		countRule(at+".downloads", f.Downloads),
		textRule(at+".period", f.Period, maxTextBytes, 0),
		instantRule(at+".created", f.Created),
		countRule(at+".versions", int64(f.Versions)),
		textRule(at+".script", f.Script, maxTextBytes, 0),
		textRule(at+".command", f.Command, 0, maxCommandRunes),
		textRule(at+".previous", f.Previous, maxVersionBytes, 0),
	)
	if problem != "" {
		return problem
	}
	if len(f.Earlier) > maxRunsSigned {
		return fmt.Sprintf("%s.earlier holds more than %d entries", at, maxRunsSigned)
	}
	for i, r := range f.Earlier {
		if problem := runRule(fmt.Sprintf("%s.earlier[%d]", at, i), r); problem != "" {
			return problem
		}
	}
	if f.Before != nil {
		if problem := attestedRule(at+".before", *f.Before); problem != "" {
			return problem
		}
	}
	if problem := notRead(at+".notRead", f.NotRead); problem != "" {
		return problem
	}
	for _, l := range []struct {
		name  string
		roles []ReviewRole
	}{{"roles", f.Roles}, {"recorded", f.Recorded}} {
		if len(l.roles) > maxRolesSigned {
			return fmt.Sprintf("%s.%s holds more than %d entries", at, l.name, maxRolesSigned)
		}
		for i, r := range l.roles {
			field := fmt.Sprintf("%s.%s[%d]", at, l.name, i)
			if problem := firstProblem(textRule(field+".role", r.Role, 0, maxAccountRunes), textRule(field+".user", r.User, 0, maxAccountRunes)); problem != "" {
				return problem
			}
		}
	}
	return ""
}

func runRule(at string, r ReviewRun) string {
	switch {
	case r.FirstDate == "" && r.LastDate == "":
		// A version the project held that the registry does not date is
		// a run of its own with no dates.
	case !isDay(r.FirstDate):
		return at + ".firstDate is not a UTC day"
	case !isDay(r.LastDate):
		return at + ".lastDate is not a UTC day"
	}
	return firstProblem(
		textRule(at+".from", r.From, maxVersionBytes, 0),
		textRule(at+".to", r.To, maxVersionBytes, 0),
		countRule(at+".count", int64(r.Count)),
		textRule(at+".publisher", r.Publisher, 0, maxAccountRunes),
		textRule(at+".repository", r.Repository, maxRefBytes, 0),
		textRule(at+".workflow", r.Workflow, maxRefBytes, 0),
	)
}

func attestedRule(at string, a ReviewAttested) string {
	if a.Statement != "" && !isDigest(a.Statement) {
		return at + ".statement is not 64 lowercase hex digits"
	}
	return firstProblem(
		textRule(at+".version", a.Version, maxVersionBytes, 0),
		instantRule(at+".published", a.Published),
		textRule(at+".repository", a.Repository, maxRefBytes, 0),
		textRule(at+".workflow", a.Workflow, maxRefBytes, 0),
		textRule(at+".ref", a.Ref, maxRefBytes, 0),
		textRule(at+".builtBy", a.BuiltBy, maxRefBytes, 0),
		countRule(at+".logIndex", a.LogIndex),
	)
}

// textRule names the rule a fact's text breaks, or returns "": at most
// maxBytes bytes and maxRunes characters where each is set, printable
// characters only. An empty text passes: the field was not read.
func textRule(field, text string, maxBytes, maxRunes int) string {
	switch {
	case maxBytes > 0 && len(text) > maxBytes:
		return fmt.Sprintf("%s is longer than %d bytes", field, maxBytes)
	case maxRunes > 0 && (len(text) > utf8.UTFMax*maxRunes || utf8.RuneCountInString(text) > maxRunes):
		return fmt.Sprintf("%s is longer than %d characters", field, maxRunes)
	case !utf8.ValidString(text) || strings.IndexFunc(text, func(r rune) bool { return !reasonRune(r) }) >= 0:
		return field + " holds a control, line-separating, bidirectional or format character"
	}
	return ""
}

func countRule(field string, n int64) string {
	if n < 0 {
		return field + " is negative"
	}
	return ""
}

// instantRule passes an empty text or an RFC 3339 instant in UTC to the
// second, written as Go writes it.
func instantRule(field, text string) string {
	if text == "" {
		return ""
	}
	if t, err := time.Parse(time.RFC3339, text); err != nil || t.UTC().Format(time.RFC3339) != text {
		return field + " is not a UTC instant to the second"
	}
	return ""
}

func hostRule(field, host string) string {
	switch {
	case host == "":
		return field + " is missing"
	case len(host) > maxRegistryBytes:
		return fmt.Sprintf("%s is longer than %d bytes", field, maxRegistryBytes)
	case strings.IndexFunc(host, func(r rune) bool { return !hostRune(r) }) >= 0:
		return field + " is not a host name with an optional port"
	}
	return ""
}

func isDay(text string) bool {
	if len(text) != len(time.DateOnly) {
		return false
	}
	_, err := time.Parse(time.DateOnly, text)
	return err == nil
}

func isDigest(text string) bool {
	return len(text) == 64 && strings.IndexFunc(text, func(r rune) bool { return (r < '0' || r > '9') && (r < 'a' || r > 'f') }) < 0
}
