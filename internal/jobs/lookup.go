package jobs

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/Masterminds/semver/v3"

	"github.com/MorganKryze/sealift/internal/osv"
	"github.com/MorganKryze/sealift/internal/popular"
	"github.com/MorganKryze/sealift/internal/store"
	"github.com/MorganKryze/sealift/npm"
	"github.com/MorganKryze/sealift/pip"
)

// lookupTimeout bounds one lookup, its wait for a slot included.
const lookupTimeout = 45 * time.Second

const (
	// maxLookupName and maxLookupVersion bound what a lookup reads before
	// any request: npm's own limit on a name, which the pip parser shares,
	// and a version longer than any a registry publishes.
	maxLookupName    = pip.MaxNameBytes
	maxLookupVersion = 64
	// maxProjectID bounds a project id: a longer one names no directory
	// on common file systems. An error cuts it at shownProjectID.
	maxProjectID   = 255
	shownProjectID = 64
	// maxMajors bounds the majors a lookup lists.
	maxMajors = 20
	// publisherLimit and licenceLimit cut the registry's texts, in runes.
	publisherLimit = 100
	licenceLimit   = 200
)

// ErrLookupRequest reports a lookup that names no known ecosystem, or
// another one than its project's.
var ErrLookupRequest = errors.New("jobs: lookup")

// LookupRequest names one package to look up, and the project it would
// be added to, "" for none.
type LookupRequest struct {
	Ecosystem     store.Ecosystem
	ProjectID     string
	Name, Version string
}

// LookupState says what the registry or the index answered.
type LookupState string

// The states of a lookup.
const (
	LookupFound        LookupState = "found"
	LookupUnknown      LookupState = "unknown"
	LookupTooNew       LookupState = "too-new"
	LookupMalformed    LookupState = "malformed"
	LookupNotAvailable LookupState = "not-available"
	LookupRefused      LookupState = "refused"
)

// Refusal says why the version a lookup takes cannot cross.
type Refusal struct {
	Kind        string      // "malicious" or "no-wheel"
	Entries     []Malicious // OSV's entries naming the version, for malicious
	Python      string      // the target's Python, for no-wheel
	Platform    string      // the target's platform, for no-wheel
	Alternative string      // "<name>-binary" when the index holds it with a wheel
	Files       string      // for no-wheel: "source-only", "other-platforms", "requires-python" or "no-files"
	// For files requires-python, the wheel's Requires-Python and the
	// lowest Python that installs it, empty when the specifier names none.
	RequiresPython, LowestPython string
}

// Publisher is who published a version: State is "named",
// "no-attestation" or "not-available".
type Publisher struct {
	State string `json:"state"`
	Name  string `json:"name,omitempty"`
}

// Licence is the licence a version states: State is "stated",
// "not-stated" or "not-available".
type Licence struct{ State, Expression string }

// Lookup is what the registry or the index says of a package. Version is
// the version taken, or the named one; Accepted the newest version the
// instance accepts, inside the named major; Published is RFC 3339 in UTC.
type Lookup struct {
	Name, Version, Published, Rule, Accepted string
	Ecosystem                                store.Ecosystem
	State                                    LookupState
	Publisher                                Publisher
	Licence                                  Licence
	Majors                                   []string        // the newest accepted version of each major, newest first, at most 20
	Tree                                     *Tree           // nil when pnpm, uv or the CVE database is not ready, when the resolve, a packument or the scan fails, or when the tree did not resolve in time
	Signals                                  []PackageSignal // nil when the facts were not checked
	Refused                                  *Refusal
	CheckedAt                                string // RFC 3339 in UTC; "" when the facts were not checked
}

const notAvailable = "not-available"

var projectIDRE = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// lookupSlots bounds the lookups that run at once. The bound is read at
// each wait, so a change of the resolve parallelism applies to the next.
type lookupSlots struct {
	mu   sync.Mutex
	busy int
	free chan struct{} // closed when a slot frees, then replaced
}

func (l *lookupSlots) acquire(ctx context.Context, limit int) error {
	for {
		l.mu.Lock()
		if l.busy < limit {
			l.busy++
			l.mu.Unlock()
			return nil
		}
		if l.free == nil {
			l.free = make(chan struct{})
		}
		free := l.free
		l.mu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-free:
		}
	}
}

func (l *lookupSlots) release() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.busy--
	if l.free != nil {
		close(l.free)
		l.free = nil
	}
}

// Lookup reads the deployment's registry or index for one package, outside
// the job queue: at most the resolve parallelism of lookups run at once,
// and each stops after lookupTimeout. The name and the version are checked
// before any request. A source that does not answer leaves its facts
// "not-available"; an error means a request the caller must fix: an
// unknown ecosystem or project.
func (s *Service) Lookup(ctx context.Context, req LookupRequest) (Lookup, error) {
	out := Lookup{
		Name: req.Name, Version: req.Version, Ecosystem: req.Ecosystem, State: LookupNotAvailable,
		Publisher: Publisher{State: notAvailable}, Licence: Licence{State: notAvailable},
	}
	if req.Ecosystem != store.NPM && req.Ecosystem != store.Pip {
		return Lookup{}, fmt.Errorf("%w: the ecosystem must be npm or pip", ErrLookupRequest)
	}
	var project *store.Project
	if req.ProjectID != "" {
		if len(req.ProjectID) > maxProjectID || !projectIDRE.MatchString(req.ProjectID) {
			return Lookup{}, fmt.Errorf("%w: no project %q", store.ErrNotFound, cleanText(req.ProjectID, shownProjectID))
		}
		p, err := s.store.Project(req.ProjectID)
		if err != nil {
			return Lookup{}, err
		}
		if p.Ecosystem != req.Ecosystem {
			return Lookup{}, fmt.Errorf("%w: the project is a %s project, the lookup names %s", ErrLookupRequest, p.Ecosystem, req.Ecosystem)
		}
		project = &p
	}
	if rule := lookupRule(req); rule != "" {
		out.Name, out.Version = cleanText(req.Name, maxLookupName), cleanText(req.Version, maxLookupVersion)
		out.State, out.Rule = LookupMalformed, rule
		return out, nil
	}
	// QueueAdd refuses a package the project holds: Check says so first,
	// as a rule the row breaks. A set that cannot be read leaves the
	// refusal to QueueAdd.
	if project != nil {
		if set, err := s.projectSet(*project); err == nil {
			if _, held := set.Versions[set.key(req.Name)]; held {
				out.State, out.Rule = LookupMalformed, req.Name+" is already in the project. Update moves it."
				return out, nil
			}
		}
	}

	limit := s.lookupLimit
	if limit == 0 {
		limit = lookupTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	if err := s.lookups.acquire(ctx, s.store.Settings().ResolveParallelism); err != nil {
		logNoAnswer(req, "slot", err)
		return out, nil
	}
	defer s.lookups.release()

	cut := s.ageCut()
	if req.Ecosystem == store.NPM {
		s.lookupNPM(ctx, req, project, cut, &out)
	} else {
		s.lookupPip(ctx, req, project, cut, &out)
	}
	// The tree, and the project's set it reads, share the lookup's slot
	// and time: past either, or when the set cannot be read, the
	// registry's facts stand and the tree reads not available.
	if out.State == LookupFound {
		tree, err := s.lookupTree(ctx, req.Ecosystem, project, Pin{Name: out.Name, Version: out.Version})
		if err == nil {
			out.Tree = &tree
		} else if !errors.Is(err, errTreeNotReady) {
			logNoAnswer(req, "tree", err)
		}
	}
	return out, nil
}

// lookupTree resolves pin's tree against project's set, or against an
// empty one when project is nil. The set's read is not interruptible, so
// the deadline is checked once it ends.
func (s *Service) lookupTree(ctx context.Context, eco store.Ecosystem, project *store.Project, pin Pin) (Tree, error) {
	set := s.emptySet(eco)
	if project != nil {
		var err error
		if set, err = s.projectSet(*project); err != nil {
			return Tree{}, err
		}
		if err := ctx.Err(); err != nil {
			return Tree{}, err
		}
	}
	return s.resolveTree(ctx, set, pin)
}

// lookupRule names the rule a name or a version breaks, or returns "".
func lookupRule(req LookupRequest) string {
	if req.Ecosystem == store.NPM {
		switch {
		case !npm.ValidName(req.Name):
			return "An npm name is at most 214 characters: letters, digits, - . _ and ~, with an optional @scope/"
		case req.Version != "" && (len(req.Version) > maxLookupVersion || !npm.IsExactVersion(req.Version)):
			return "An npm version is exact, such as 1.2.3, in at most 64 characters"
		}
		return ""
	}
	switch {
	case len(req.Name) > maxLookupName || !pip.ValidName(req.Name):
		return "A PyPI name is at most 214 characters: letters, digits, - . and _, starting and ending with a letter or digit"
	case req.Version != "" && (len(req.Version) > maxLookupVersion || !pip.IsExactVersion(req.Version)):
		return "A pip version is exact, such as 1.2.3, with no wildcard or local part, in at most 64 characters"
	}
	return ""
}

func (s *Service) lookupNPM(ctx context.Context, req LookupRequest, project *store.Project, cut time.Time, out *Lookup) {
	p, err := s.reg.Packument(ctx, req.Name)
	if errors.Is(err, npm.ErrNotFound) {
		out.State = LookupUnknown
		return
	}
	if err != nil {
		logNoAnswer(req, "packument", err)
		return
	}
	versions := make([]string, 0, len(p.Versions))
	for v := range p.Versions {
		versions = append(versions, v)
	}
	_, exists := p.Versions[req.Version]
	if !settle(store.NPM, out, versions, p.Published, cut, req.Version, exists) {
		// npm leaves a taken-down package with only its security holder:
		// OSV says why, so the lookup asks it about that version.
		if _, held := p.Versions[npmSecurityHolder]; held && req.Version == "" && out.State == LookupNotAvailable && out.Accepted == "" {
			out.Version = npmSecurityHolder
			if _, refused, _ := s.refuseMalicious(ctx, req, out); !refused {
				out.Version = ""
			}
		}
		return
	}
	meta := p.Versions[out.Version]
	if name := cleanText(meta.NPMUser.Name, publisherLimit); name != "" {
		out.Publisher = Publisher{State: "named", Name: name}
	}
	out.Licence = statedLicence(meta.Licence())
	s.lookupSignals(ctx, req, project, p, out)
}

// lookupSignals asks OSV about the version a lookup takes, refusing it
// when the malicious-packages list names it, then reads its signals from
// p. A source that does not answer, or a fact the read leaves unread,
// leaves the facts unchecked, with no check time: Analyse stays open, and
// the add's analysis asks again.
func (s *Service) lookupSignals(ctx context.Context, req LookupRequest, project *store.Project, p npm.Packument, out *Lookup) {
	at, refused, ok := s.refuseMalicious(ctx, req, out)
	if refused || !ok {
		return
	}
	held := map[string][]string{}
	name := ""
	if project != nil {
		set, err := s.projectSet(*project)
		if err != nil {
			logNoAnswer(req, "signals", err)
			return
		}
		for n, v := range set.Versions {
			held[n] = append(held[n], v)
		}
		name = project.Name
	}
	read := signalReader{
		reg: s.reg, rule: s.Review.NewPackage, project: name,
		day: at.Format(time.DateOnly), now: at, list: popular.Of(store.NPM), held: held,
		registry: Source{Kind: "registry", Host: hostOf(s.reg.Registry)},
	}
	found, err := read.one(ctx, out.Name, out.Version, p)
	if err != nil {
		logNoAnswer(req, "signals", err)
		return
	}
	// A lookup has no field to name what was not read, and signals read
	// without it would pass for the whole answer.
	if found != nil && len(found.NotRead) > 0 {
		return
	}
	out.Signals = []PackageSignal{}
	if found != nil {
		out.Signals = found.Signals
	}
	out.CheckedAt = instant(at)
}

// npmSecurityHolder is the version npm publishes in place of a package it
// took down.
const npmSecurityHolder = "0.0.1-security"

// refuseMalicious asks OSV about the version out takes and refuses it when
// the malicious-packages list names it. ok is false when OSV is not set
// or does not answer; at is the time of the answer.
func (s *Service) refuseMalicious(ctx context.Context, req LookupRequest, out *Lookup) (at time.Time, refused, ok bool) {
	s.mu.Lock()
	client := s.osv
	s.mu.Unlock()
	if client == nil {
		return at, false, false
	}
	pkg := osv.Package{Ecosystem: "npm", Name: out.Name, Version: out.Version}
	listed, err := client.Malicious(ctx, []osv.Package{pkg}, 1)
	if err != nil {
		logNoAnswer(req, "osv", err)
		return at, false, false
	}
	now := time.Now
	if s.now != nil {
		now = s.now
	}
	at = now().UTC()
	if entries := maliciousOf(pkg, listed[pkg], false); len(entries) > 0 {
		out.State, out.Refused, out.CheckedAt = LookupRefused, &Refusal{Kind: "malicious", Entries: entries}, instant(at)
		return at, true, true
	}
	return at, false, true
}

// OSVHost is the host the service asks OSV at, "" with no client.
func (s *Service) OSVHost() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.osv == nil {
		return ""
	}
	return hostOf(cmp.Or(s.osv.URL, osv.DefaultURL))
}

func (s *Service) lookupPip(ctx context.Context, req LookupRequest, project *store.Project, cut time.Time, out *Lookup) {
	s.mu.Lock()
	index := s.index
	s.mu.Unlock()
	if index == nil {
		return
	}
	page, err := index.Page(ctx, req.Name)
	var releases []pip.Release
	if err == nil {
		releases = page.Releases()
	}
	if errors.Is(err, pip.ErrNotFound) {
		out.State = LookupUnknown
		return
	}
	if err != nil {
		logNoAnswer(req, "page", err)
		return
	}
	named, exists := "", false
	files := map[string][]pip.IndexFile{}
	dates := map[string]time.Time{}
	var versions []string
	for _, r := range releases {
		isNamed := req.Version != "" && pip.SameVersion(r.Version, req.Version)
		if isNamed {
			named, exists = r.Version, true
		}
		// pip installs a release whose every file is yanked only when its
		// version is pinned.
		if !isNamed && allYanked(r.Files) {
			continue
		}
		versions = append(versions, r.Version)
		files[r.Version] = r.Files
		// A release with no wheel dates from its first file, so Check can
		// take it and refuse it.
		dated := slices.DeleteFunc(slices.Clone(r.Files), func(f pip.IndexFile) bool { return !isWheel(f) })
		if len(dated) == 0 {
			dated = r.Files
		}
		if t, ok := firstUpload(dated); ok {
			dates[r.Version] = t
		}
	}
	if req.Version != "" && !exists {
		named = req.Version
	}
	published := func(v string) (time.Time, bool) { t, ok := dates[v]; return t, ok }
	// The analysis keeps only wheels uploaded strictly before the cut, so
	// a release dates from its first wheel and one on the cut is young.
	if !settle(store.Pip, out, versions, published, cut.Add(-time.Nanosecond), named, exists) {
		return
	}
	chosen := files[out.Version]
	slices.SortStableFunc(chosen, func(a, b pip.IndexFile) int { return boolOrder(isWheel(b), isWheel(a)) })
	// A page with no provenance key, or no core metadata key, leaves its
	// fact not available with no request: the index's own choice.
	if chosen[0].ProvenanceKey {
		repo, attested, err := index.Publisher(ctx, chosen[0])
		switch {
		case err != nil:
			logNoAnswer(req, "provenance", err)
		case attested:
			out.Publisher = Publisher{State: "named", Name: cleanText(repo, publisherLimit)}
		default:
			out.Publisher = Publisher{State: "no-attestation"}
		}
	}
	for _, f := range chosen {
		if f.Metadata {
			licence, err := index.Licence(ctx, f)
			if err != nil {
				logNoAnswer(req, "metadata", err)
			} else {
				out.Licence = statedLicence(licence)
			}
			break
		}
	}
	if out.State != LookupFound {
		return
	}
	target := s.addPipTarget()
	if project != nil {
		target = project.PipTarget
	}
	platform := platformOfPip(target)
	wheel, kind := pip.ChooseWheel(chosen, platform)
	s.lookupPipSignals(ctx, req, project, page, wheel, kind == "", out)
	if out.State != LookupFound {
		return
	}
	if kind != "" {
		out.State = LookupRefused
		out.Refused = &Refusal{Kind: "no-wheel", Python: target.Python, Platform: target.OS + " " + target.CPU, Files: string(kind),
			Alternative: binaryOf(ctx, index, out.Name, out.Version, platform)}
		out.Refused.RequiresPython, out.Refused.LowestPython = pip.NeedsPython(chosen, platform)
	}
}

// binaryOf is "<name>-binary" when the index holds it at version with a
// wheel platform installs, "" otherwise or when the index does not answer.
func binaryOf(ctx context.Context, index *pip.Client, name, version string, platform pip.Platform) string {
	alt := pip.Normalize(name) + "-binary"
	if len(alt) > maxLookupName || !pip.ValidName(alt) {
		return ""
	}
	releases, err := index.Releases(ctx, alt)
	if err != nil {
		return ""
	}
	for _, r := range releases {
		if pip.SameVersion(r.Version, version) {
			if _, kind := pip.ChooseWheel(r.Files, platform); kind == "" {
				return alt
			}
		}
	}
	return ""
}

// logNoAnswer records why a step of a lookup gave no answer, by kind. It
// never logs the error itself, whose address may carry credentials. A
// lookup its caller left is not recorded.
func logNoAnswer(req LookupRequest, step string, err error) {
	if errors.Is(err, context.Canceled) {
		return
	}
	attrs := []any{"ecosystem", string(req.Ecosystem), "name", req.Name, "step", step}
	var pipStatus *pip.StatusError
	var npmStatus *npm.StatusError
	var urlErr *url.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		attrs = append(attrs, "kind", "timeout")
	case errors.Is(err, pip.ErrRefused):
		attrs = append(attrs, "kind", "address-refused")
	case errors.Is(err, pip.ErrTooLarge), errors.Is(err, npm.ErrTooLarge):
		attrs = append(attrs, "kind", "too-large")
	case errors.As(err, &pipStatus):
		attrs = append(attrs, "kind", "status", "code", pipStatus.Code)
	case errors.As(err, &npmStatus):
		attrs = append(attrs, "kind", "status", "code", npmStatus.Code)
	case errors.As(err, &urlErr):
		attrs = append(attrs, "kind", "unreachable")
	default:
		attrs = append(attrs, "kind", "unreadable")
	}
	slog.Warn("jobs: a lookup step gave no answer", attrs...)
}

// settle sets the state, the version, its date, the accepted version and
// the majors of a lookup, and reports whether the version's facts are to
// be read: when it is found or too new.
func settle(eco store.Ecosystem, out *Lookup, versions []string, published func(string) (time.Time, bool), cut time.Time, named string, exists bool) bool {
	taken, majors, tooNew := acceptedVersions(eco, versions, published, cut, named)
	out.Majors, out.Accepted = majors, taken
	switch {
	case named == "" && taken != "":
		out.State, out.Version = LookupFound, taken
	case named == "" && tooNew:
		out.State = LookupTooNew
		return false
	case named == "":
		return false
	case !exists:
		out.State = LookupUnknown
		return false
	case taken == named:
		out.State = LookupFound
	case tooNew:
		out.State, out.Version = LookupTooNew, named
	default:
		return false
	}
	if t, ok := published(out.Version); ok {
		out.Published = t.UTC().Format(time.RFC3339)
	}
	return true
}

func statedLicence(expression string) Licence {
	if text := cleanText(expression, licenceLimit); text != "" {
		return Licence{State: "stated", Expression: text}
	}
	return Licence{State: "not-stated"}
}

// acceptedVersions applies the age rule to versions: a version is
// accepted when its date is known and at least the age old (published at
// or before cut), and a pre-release only when it is the named one. With
// no name, taken is the newest accepted version; with one, the named
// version when accepted, else the newest accepted inside its major, and
// tooNew reports a named version published after cut or, with no name,
// releases all published after cut. majors holds the newest accepted
// release of each major, newest first, at most 20.
func acceptedVersions(eco store.Ecosystem, versions []string, published func(string) (time.Time, bool), cut time.Time, named string) (taken string, majors []string, tooNew bool) {
	rules := versionRulesOf(eco)
	var sorted []string
	for _, v := range versions {
		if rules.valid(v) {
			sorted = append(sorted, v)
		}
	}
	slices.SortFunc(sorted, func(a, b string) int { return rules.compare(b, a) })
	namedMajor := ""
	if named != "" && rules.valid(named) {
		namedMajor = rules.major(named)
	}
	seen := map[string]bool{}
	for _, v := range sorted {
		date, ok := published(v)
		young := ok && date.After(cut)
		if young && (v == named || named == "" && !rules.pre(v)) {
			tooNew = true
		}
		if !ok || date.After(cut) || (rules.pre(v) && v != named) {
			continue
		}
		if v == named {
			taken = v
		}
		if rules.pre(v) {
			continue
		}
		major := rules.major(v)
		if taken == "" && (named == "" || major == namedMajor) {
			taken = v
		}
		if !seen[major] && len(majors) < maxMajors {
			seen[major] = true
			majors = append(majors, v)
		}
	}
	if named == "" && taken != "" {
		tooNew = false
	}
	return taken, majors, tooNew
}

// versionRules orders and classifies the versions of one ecosystem.
type versionRules struct {
	valid   func(string) bool
	compare func(a, b string) int
	pre     func(string) bool
	major   func(string) string
}

func versionRulesOf(eco store.Ecosystem) versionRules {
	if eco == store.Pip {
		return versionRules{valid: pip.IsExactVersion, compare: pip.CompareVersions, pre: pip.PreRelease, major: pip.Major}
	}
	parse := func(v string) *semver.Version {
		parsed, err := semver.StrictNewVersion(v)
		if err != nil {
			return nil
		}
		return parsed
	}
	return versionRules{
		valid:   func(v string) bool { return parse(v) != nil },
		compare: func(a, b string) int { return parse(a).Compare(parse(b)) },
		pre:     func(v string) bool { return parse(v).Prerelease() != "" },
		major:   func(v string) string { return strconv.FormatUint(parse(v).Major(), 10) },
	}
}

func allYanked(files []pip.IndexFile) bool {
	for _, f := range files {
		if !f.Yanked {
			return false
		}
	}
	return true
}

// firstUpload is the earliest upload time of a release's files: the
// release's date. A release with no dated file has none.
func firstUpload(files []pip.IndexFile) (time.Time, bool) {
	var first time.Time
	for _, f := range files {
		if !f.UploadTime.IsZero() && (first.IsZero() || f.UploadTime.Before(first)) {
			first = f.UploadTime
		}
	}
	return first, !first.IsZero()
}

func isWheel(f pip.IndexFile) bool {
	_, err := pip.ParseWheelName(f.Filename)
	return err == nil
}

func boolOrder(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return 1
	default:
		return -1
	}
}
