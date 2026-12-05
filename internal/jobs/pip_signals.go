package jobs

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/MorganKryze/sealift/internal/osv"
	"github.com/MorganKryze/sealift/internal/policy"
	"github.com/MorganKryze/sealift/internal/popular"
	"github.com/MorganKryze/sealift/internal/store"
	"github.com/MorganKryze/sealift/pip"
)

// PipRole is an account with a role on a pip project, as the index lists
// it.
type PipRole struct {
	Role string `json:"role"`
	User string `json:"user"`
}

// stepReadSignals reads, for each package the previous sealed crossing did
// not hold, the index's facts and its roles, and for every package of the
// set, OSV's malicious entries, into
// the result scan built. A page or OSV that does not answer stops the step
// with the cause; roles or a provenance that do not answer are recorded as
// not read and raise nothing. With no OSV client the step fails. The step
// then writes the result, so a failed write shows its cause.
func (r *pipRun) stepReadSignals() error {
	return r.runStep("read-signals", func() error {
		if r.a.OSV == nil {
			return errNoOSV
		}
		ctx, cancel := context.WithTimeoutCause(r.ctx, signalReadTimeout,
			fmt.Errorf("the signals read stopped after %s", signalReadTimeout))
		defer cancel()
		if err := r.readSignals(ctx); err != nil {
			return err
		}
		if err := r.a.Store.WriteJSON(r.resultPath(), r.result); err != nil {
			return fmt.Errorf("write the analysis result: %w", err)
		}
		return nil
	})
}

// pipEntering is the packages of result with a wheel whose name@version
// the previous sealed crossing did not hold: every such package when there
// is none. A package with no wheel crosses no file, and blocking names it.
func pipEntering(result PipResult) []PipPackage {
	var out []PipPackage
	for _, p := range result.Packages {
		if p.Wheel != nil && (result.Previous == nil || p.Previous == nil || !pip.SameVersion(p.Previous.Version, p.Version)) {
			out = append(out, p)
		}
	}
	return out
}

func (r *pipRun) readSignals(ctx context.Context) error {
	res := r.result
	now := time.Now
	if r.a.now != nil {
		now = r.a.now
	}
	at := now().UTC()
	list := popular.Of(store.Pip)
	read := pipSignalReader{
		index: r.a.Index, pages: r.indexFiles, rule: r.a.Review.NewPackage, day: at.Format(time.DateOnly), now: at, list: list,
		indexSource: Source{Kind: "registry", Host: hostOf(r.a.Index.Index)},
		project:     Source{Kind: "project", Project: r.a.Project.Name},
	}
	// The proposed set's packages the pinned set does not hold at their
	// version cross too when the proposal is sealed: read them the same way.
	var proposed []int
	if res.Proposed != nil {
		for i, p := range res.Proposed.Packages {
			if !slices.ContainsFunc(res.Packages, func(q PipPackage) bool { return q.Name == p.Name && pip.SameVersion(q.Version, p.Version) }) {
				proposed = append(proposed, i)
			}
		}
	}
	only := make([]PipPackage, len(proposed))
	for i, at := range proposed {
		only[i] = res.Proposed.Packages[at]
	}
	for _, p := range slices.Concat(res.Packages, only) {
		read.hold(p.Name)
	}
	for _, name := range r.alsoHeld {
		read.hold(name)
	}
	if res.Previous != nil {
		roles, err := lastSealedRoles(r.a.Store, res.Previous)
		if err != nil {
			return fmt.Errorf("read the roles the previous crossing recorded: %w", err)
		}
		read.recorded = roles
		// A package held at the same version is not read again: it keeps
		// the roles the last sealed crossing recorded, so the next
		// crossing still has them to compare with.
		for i, p := range res.Packages {
			if p.Previous != nil && pip.SameVersion(p.Previous.Version, p.Version) {
				res.Packages[i].Roles = roles[pip.Normalize(p.Name)]
			}
		}
		for i, p := range only {
			if p.Previous != nil && pip.SameVersion(p.Previous.Version, p.Version) {
				only[i].Roles = roles[pip.Normalize(p.Name)]
			}
		}
		read.crossing = Source{Kind: "project", Project: res.Previous.ProjectName, Crossing: res.Previous.SealedAt.UTC().Format(time.DateOnly)}
		for _, p := range res.Removed {
			read.hold(p.Name)
		}
	}
	checked := &SignalsChecked{Day: read.day, Registry: read.indexSource.Host,
		OSV: hostOf(cmp.Or(r.a.OSV.URL, osv.DefaultURL)), Lists: []string{list.Version()}}
	entering := pipEntering(*res)
	pinnedEntering := len(entering)
	entering = append(entering, pipEntering(PipResult{Packages: only, Previous: res.Previous})...)
	parallel := max(r.a.Settings.ResolveParallelism, 1)

	// OSV is asked about every package the set ships: a version the last
	// crossing held and OSV lists since must refuse the seal too.
	asked := make([]osv.Package, len(res.Packages)+len(only))
	held := map[osv.Package]bool{}
	for i, p := range slices.Concat(res.Packages, only) {
		asked[i] = osv.Package{Ecosystem: "PyPI", Name: p.Name, Version: p.Version}
		held[asked[i]] = res.Previous != nil && p.Previous != nil && pip.SameVersion(p.Previous.Version, p.Version)
	}
	listed, err := r.a.OSV.Malicious(ctx, asked, parallel)
	if err != nil {
		return err
	}
	for _, p := range asked {
		res.Malicious = append(res.Malicious, maliciousOf(p, listed[p], held[p])...)
	}
	slices.SortFunc(res.Malicious, func(a, b Malicious) int {
		return cmp.Or(strings.Compare(a.Name, b.Name), strings.Compare(a.Version, b.Version), strings.Compare(a.ID, b.ID))
	})

	found := make([]*Signalled, len(entering))
	roles := make([][]PipRole, len(entering))
	if err := limited(ctx, len(entering), parallel, func(ctx context.Context, i int) error {
		var err error
		found[i], roles[i], err = read.one(ctx, entering[i])
		return err
	}); err != nil {
		return err
	}
	var all []Signalled
	for i, p := range entering {
		kept := roles[i]
		if kept == nil {
			// Roles not read keep those the last sealed crossing recorded,
			// so the next crossing still has them to compare with.
			kept = read.recorded[pip.Normalize(p.Name)]
		}
		if i < pinnedEntering {
			at := slices.IndexFunc(res.Packages, func(q PipPackage) bool { return q.Name == p.Name })
			res.Packages[at].Roles = kept
		} else {
			at := slices.IndexFunc(only, func(q PipPackage) bool { return q.Name == p.Name })
			only[at].Roles = kept
		}
		if found[i] != nil {
			all = append(all, *found[i])
		}
	}
	for i, at := range proposed {
		res.Proposed.Packages[at] = only[i]
	}
	if res.Proposed != nil {
		// A package the pinned set holds at the same version has its roles.
		for i, p := range res.Proposed.Packages {
			if j := slices.IndexFunc(res.Packages, func(q PipPackage) bool { return q.Name == p.Name && pip.SameVersion(q.Version, p.Version) }); j >= 0 {
				res.Proposed.Packages[i].Roles = res.Packages[j].Roles
			}
		}
	}
	orderSignalled(all)
	res.Signals, checked.Count = keepSignalled(all)
	res.SignalsChecked = checked
	return nil
}

type pipSignalReader struct {
	index       *pip.Client
	pages       map[string]indexPage // the pages choose-wheels read, by name@version
	rule        policy.NewPackage
	day         string
	now         time.Time
	list        *popular.List
	folds       map[string][]string  // the set's names and those of the last sealed crossing, normalized, by fold
	recorded    map[string][]PipRole // the roles the last sealed crossing recorded, by name; nil with none
	indexSource Source
	project     Source // this project, for a look-alike of a name it holds
	crossing    Source // the last sealed crossing, for a new publisher
}

// one reads the signals of p, nil when it raises none and records nothing
// as not read, and the roles the index serves for it, nil when not read.
func (s pipSignalReader) one(ctx context.Context, p PipPackage) (*Signalled, []PipRole, error) {
	page := s.pages[p.Name+"@"+p.Version].page
	if page == nil {
		return nil, nil, fmt.Errorf("the index's page of %s was not read", p.Name)
	}
	releases := page.Releases()
	i := slices.IndexFunc(releases, func(r pip.Release) bool { return pip.SameVersion(r.Version, p.Version) })
	if i < 0 {
		return nil, nil, fmt.Errorf("the index's page of %s lists no release %s", p.Name, p.Version)
	}
	this := releases[i]
	// An index may leave upload times out: the dates and the facts that
	// follow from them are then not read.
	published, dated := firstUpload(this.Files)
	out := &Signalled{Name: p.Name, Version: p.Version, Direct: len(p.Files) > 0}
	if dated {
		out.Published = instant(published)
	} else {
		out.NotRead = append(out.NotRead, notReadOf("upload time", p.Version))
	}
	add := func(kind SignalKind, src Source, f Facts) {
		out.Signals = append(out.Signals, PackageSignal{Kind: kind, Seen: s.day, Source: src, Facts: f})
	}
	// Releases with no dated file are left out of the earlier ones.
	type earlierRelease struct {
		release pip.Release
		at      time.Time
	}
	var earlier []earlierRelease
	created := published
	for _, r := range releases {
		at, ok := firstUpload(r.Files)
		if !ok {
			continue
		}
		if at.Before(created) {
			created = at
		}
		if dated && at.Before(published) {
			earlier = append(earlier, earlierRelease{r, at})
		}
	}
	slices.SortFunc(earlier, func(a, b earlierRelease) int {
		return cmp.Or(a.at.Compare(b.at), pip.CompareVersions(a.release.Version, b.release.Version))
	})
	for _, e := range earlier[max(len(earlier)-maxDates, 0):] {
		out.Dates = append(out.Dates, e.at.UTC().Format(time.DateOnly))
	}

	roles, served, err := s.index.Roles(ctx, p.Name)
	if ctx.Err() != nil {
		return nil, nil, context.Cause(ctx)
	}
	var kept []PipRole
	// An empty list names no account, so it reads as roles not read: the
	// last sealed ones carry forward.
	if err != nil || !served || len(roles) == 0 {
		out.NotRead = append(out.NotRead, "roles")
	} else {
		kept = make([]PipRole, len(roles))
		for i, r := range roles {
			kept[i] = PipRole{Role: r.Role, User: r.User}
		}
		before := s.recorded[pip.Normalize(p.Name)]
		if len(before) == 0 && p.Previous != nil {
			// A crossing sealed before roles were recorded leaves nothing
			// to compare a version change with.
			out.NotRead = append(out.NotRead, "roles: no earlier record")
		}
		if len(before) > 0 {
			var fresh []PipRole
			for _, r := range kept {
				if !slices.ContainsFunc(before, func(b PipRole) bool { return b.User == r.User }) {
					fresh = append(fresh, r)
				}
			}
			if len(fresh) > 0 {
				add(NewPublisher, s.crossing, Facts{Roles: fresh, Recorded: before})
			}
		}
	}

	// The release before is the one the last sealed crossing held, else
	// the latest dated before this one.
	var before *pip.Release
	if p.Previous != nil {
		if j := slices.IndexFunc(releases, func(r pip.Release) bool { return pip.SameVersion(r.Version, p.Previous.Version) }); j >= 0 {
			before = &releases[j]
		}
	}
	if before == nil && len(earlier) > 0 {
		before = &earlier[len(earlier)-1].release
	}
	if before != nil {
		if err := s.provenance(ctx, p, this, *before, add, out); err != nil {
			return nil, nil, err
		}
	}

	isNew := dated && s.isNew(created, len(releases))
	lists := signalReader{list: s.list}
	fold := popular.Fold(store.Pip, p.Name)
	var others []string
	for _, n := range s.folds[fold] {
		if n != pip.Normalize(p.Name) && !slices.Contains(others, n) {
			others = append(others, n)
		}
	}
	slices.Sort(others)
	switch {
	case len(others) > 0:
		add(LookAlike, s.project, Facts{Like: others[0], Rule: sameFoldRule})
	default:
		if like, ok := s.list.SameFold(p.Name); ok {
			add(LookAlike, lists.listSource(), lists.standing(Facts{Like: like.Name, Rule: sameFoldRule}, like))
		} else if like, edits, ok := s.list.Near(p.Name); ok && isNew {
			add(LookAlike, lists.listSource(), lists.standing(Facts{Like: like.Name, Edits: edits}, like))
		}
	}
	if isNew {
		add(NewPackage, s.indexSource, Facts{Created: instant(created), Versions: len(releases)})
	}

	if len(out.Signals) == 0 && len(out.NotRead) == 0 {
		return nil, kept, nil
	}
	if out.Signals == nil {
		out.Signals = []PackageSignal{}
	}
	return out, kept, nil
}

// provenance raises Provenance gone when the file the analysis chose
// carries no PEP 740 provenance and a file of the release before did, or
// both do and name different repositories. A page with no provenance key
// serves none, and raises nothing. A provenance that does not answer is
// recorded as not read.
func (s pipSignalReader) provenance(ctx context.Context, p PipPackage, this, before pip.Release, add func(SignalKind, Source, Facts), out *Signalled) error {
	if p.Wheel == nil {
		return nil
	}
	i := slices.IndexFunc(this.Files, func(f pip.IndexFile) bool { return f.Filename == p.Wheel.File })
	if i < 0 || !this.Files[i].ProvenanceKey {
		return nil
	}
	chosen := this.Files[i]
	files := slices.Clone(before.Files)
	slices.SortFunc(files, func(a, b pip.IndexFile) int { return strings.Compare(a.Filename, b.Filename) })
	j := slices.IndexFunc(files, func(f pip.IndexFile) bool { return f.Provenance != "" })
	if j < 0 {
		return nil
	}
	b := &Attested{Version: before.Version}
	if at, ok := firstUpload(before.Files); ok {
		b.Published = instant(at)
	}
	prevRepo, _, prevErr := s.index.Publisher(ctx, files[j])
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	if prevErr == nil {
		b.Repository = cutBytes(prevRepo, maxRepository)
	}
	if chosen.Provenance == "" {
		f := Facts{Attested: new(bool), Before: b}
		if prevErr != nil {
			f.NotRead = []string{notReadOf("provenance", before.Version)}
		}
		add(ProvenanceGone, s.indexSource, f)
		return nil
	}
	repo, _, err := s.index.Publisher(ctx, chosen)
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	if prevErr != nil {
		out.NotRead = append(out.NotRead, notReadOf("provenance", before.Version))
	}
	if err != nil {
		out.NotRead = append(out.NotRead, notReadOf("provenance", p.Version))
	}
	if prevErr != nil || err != nil || repo == prevRepo {
		return nil
	}
	attested := true
	add(ProvenanceGone, s.indexSource, Facts{Attested: &attested, Repository: cutBytes(repo, maxRepository), Before: b})
	return nil
}

// maxRepository bounds a repository an index names, in bytes, as the
// signed review does.
const maxRepository = 255

// isNew applies the policy's new-package rule to a project whose first
// file was uploaded at created and which lists count releases.
func (s pipSignalReader) isNew(created time.Time, count int) bool {
	young := s.rule.Days > 0 && created.After(s.now.Add(-time.Duration(s.rule.Days)*24*time.Hour))
	few := s.rule.Versions > 0 && count < s.rule.Versions
	return young || few
}

// lookupPipSignals asks OSV about the pip version a lookup takes, refusing
// it when the malicious-packages list names it, then reads its signals
// from page, the one the lookup read. hasWheel says whether wheel is the
// file the analysis would choose. As for npm, a source that does not
// answer, or a fact left unread, leaves the facts unchecked.
func (s *Service) lookupPipSignals(ctx context.Context, req LookupRequest, project *store.Project, page *pip.Page, wheel pip.IndexFile, hasWheel bool, out *Lookup) {
	s.mu.Lock()
	client, index := s.osv, s.index
	s.mu.Unlock()
	if client == nil {
		return
	}
	pkg := osv.Package{Ecosystem: "PyPI", Name: out.Name, Version: out.Version}
	listed, err := client.Malicious(ctx, []osv.Package{pkg}, 1)
	if err != nil {
		logNoAnswer(req, "osv", err)
		return
	}
	now := time.Now
	if s.now != nil {
		now = s.now
	}
	at := now().UTC()
	if entries := maliciousOf(pkg, listed[pkg], false); len(entries) > 0 {
		out.State, out.Refused, out.CheckedAt = LookupRefused, &Refusal{Kind: "malicious", Entries: entries}, instant(at)
		return
	}
	list := popular.Of(store.Pip)
	key := out.Name + "@" + out.Version
	read := pipSignalReader{
		index: index, pages: map[string]indexPage{key: {page: page}}, rule: s.Review.NewPackage,
		day: at.Format(time.DateOnly), now: at, list: list,
		indexSource: Source{Kind: "registry", Host: hostOf(index.Index)},
	}
	if project != nil {
		set, err := s.projectSet(*project)
		if err != nil {
			logNoAnswer(req, "signals", err)
			return
		}
		for n := range set.Versions {
			read.hold(n)
		}
		read.project = Source{Kind: "project", Project: project.Name}
		previous, earlier, err := previousCrossing(s.store, *project, at)
		if err != nil {
			logNoAnswer(req, "signals", err)
			return
		}
		if previous != nil {
			if read.recorded, err = lastSealedRoles(s.store, previous); err != nil {
				logNoAnswer(req, "signals", err)
				return
			}
			read.crossing = Source{Kind: "project", Project: previous.ProjectName, Crossing: previous.SealedAt.UTC().Format(time.DateOnly)}
			for _, p := range earlier {
				read.hold(p.Name)
			}
		}
	}
	p := PipPackage{Name: out.Name, Version: out.Version}
	if hasWheel {
		p.Wheel = &PipWheel{File: wheel.Filename}
	}
	found, _, err := read.one(ctx, p)
	if err != nil {
		logNoAnswer(req, "signals", err)
		return
	}
	if found != nil && len(found.NotRead) > 0 {
		return
	}
	out.Signals = []PackageSignal{}
	if found != nil {
		out.Signals = found.Signals
	}
	out.CheckedAt = instant(at)
}

// hold adds name to the names an entering package is compared with.
func (s *pipSignalReader) hold(name string) {
	if s.folds == nil {
		s.folds = map[string][]string{}
	}
	fold := popular.Fold(store.Pip, name)
	s.folds[fold] = append(s.folds[fold], pip.Normalize(name))
}
