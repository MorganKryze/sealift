package jobs

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/MorganKryze/sealift/internal/osv"
	"github.com/MorganKryze/sealift/internal/runner"
	"github.com/MorganKryze/sealift/internal/store"
	"github.com/MorganKryze/sealift/pip"
)

// ErrSelectionLimit refuses a chosen set past the ones an analysis keeps.
var ErrSelectionLimit = fmt.Errorf("jobs: this analysis keeps %d chosen sets; analyse again to choose more", maxKeptSelections)

// ErrSelectionNotResolved is a kept set whose resolve has not ended
// resolved: running, failed or interrupted.
var ErrSelectionNotResolved = errors.New("jobs: the chosen set is not resolved")

// errServiceClosed ends the chosen sets resolving or waiting when the
// service closes.
var errServiceClosed = errors.New("the server stopped before the chosen set resolved")

// Close stops every chosen set's resolve, running or waiting for the pool.
func (s *Service) Close() { s.end(errServiceClosed) }

// ErrSelectionRefused is a selection that names something the analysis
// cannot resolve: Cause names the rule and the item.
type ErrSelectionRefused struct{ Cause string }

func (e *ErrSelectionRefused) Error() string { return e.Cause }

func refuseSelection(format string, args ...any) error {
	return &ErrSelectionRefused{Cause: fmt.Sprintf(format, args...)}
}

const (
	// maxKeptSelections bounds the chosen sets one analysis keeps, each
	// a resolve, a scan and a pip-set.json on disk.
	maxKeptSelections = 50
	// selectionTimeout bounds one chosen set's resolve, its wheels, its
	// scan and its signals.
	selectionTimeout = 5 * time.Minute
	// maxSelectionSetBytes bounds the pip-set.json read back, as the
	// store bounds every file it reads.
	maxSelectionSetBytes = 64 << 20
)

// PipSelectionSet is a resolved chosen set, as pip-set.json keeps it: its
// packages, and the signals and OSV entries of the packages it holds.
type PipSelectionSet struct {
	Packages  []PipPackage `json:"packages"` // sorted by name
	Signals   []Signalled  `json:"signals,omitempty"`
	Malicious []Malicious  `json:"malicious,omitempty"`
	// Advisories holds, by CVE id, what each CVE its packages name does:
	// the export reads it and never scans.
	Advisories map[string]Advisory `json:"advisories,omitempty"`
	// SignalsChecked is the analysis's read, which the signals of the
	// packages it held come from. ChosenChecked is the read of the
	// packages only this set holds; absent when it holds none.
	SignalsChecked *SignalsChecked `json:"signalsChecked,omitempty"`
	ChosenChecked  *SignalsChecked `json:"chosenChecked,omitempty"`
}

// SelectionKey is the lowercase hex sha256 of a checked selection's
// canonical JSON: normalized names, sorted.
func SelectionKey(sel map[string]string) string {
	canon := make(map[string]string, len(sel))
	for name, version := range sel {
		canon[pip.Normalize(name)] = version
	}
	data, err := json.Marshal(canon)
	if err != nil {
		panic("jobs: a map of strings failed to marshal: " + err.Error())
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// checkSelection checks sel against the analysis's ranked pins and returns
// the pins the chosen set moves, by normalized name with the index's
// spelling of each version. An empty selection moves nothing: the pins as
// written. A pin a non-empty one does not name moves as the proposal moves
// it, the Review's starting point; a pin named at its pinned version stays.
func checkSelection(result PipResult, sel map[string]string) (map[string]string, error) {
	if len(sel) > len(result.Pins) {
		return nil, refuseSelection("the selection names %d packages; this analysis ranks %d pins", len(sel), len(result.Pins))
	}
	out := map[string]string{}
	if len(sel) > 0 {
		out = proposalOf(result)
	}
	seen := map[string]bool{}
	for _, name := range slices.Sorted(maps.Keys(sel)) {
		version := sel[name]
		if !pip.ValidName(name) {
			return nil, refuseSelection("%q is not a package name", name)
		}
		key := pip.Normalize(name)
		if seen[key] {
			return nil, refuseSelection("%s is named twice", key)
		}
		seen[key] = true
		i := slices.IndexFunc(result.Pins, func(p PipPin) bool { return p.Name == key })
		if i < 0 {
			return nil, refuseSelection("%s is not a ranked pin of this analysis", key)
		}
		pin := result.Pins[i]
		if !pip.IsExactVersion(version) {
			return nil, refuseSelection("%s %q is not an exact version", key, version)
		}
		if pip.SameVersion(version, pin.Version) {
			delete(out, key)
			continue
		}
		j := slices.IndexFunc(pin.Candidates, func(c PipCandidate) bool { return pip.SameVersion(c.Version, version) })
		if j < 0 {
			return nil, refuseSelection("%s %s is neither its pinned version %s nor one of its candidates", key, version, pin.Version)
		}
		if c := pin.Candidates[j]; len(c.Blocks) > 0 {
			return nil, refuseSelection("%s %s cannot be chosen: %s", key, c.Version, strings.Join(c.Blocks, ", "))
		}
		out[key] = pin.Candidates[j].Version
	}
	return out, nil
}

// proposalOf is the analysis's proposal as a selection.
func proposalOf(result PipResult) map[string]string {
	out := map[string]string{}
	for _, p := range result.Pins {
		if p.Proposed != "" {
			out[p.Name] = p.Proposed
		}
	}
	return out
}

func (s *Service) clock() time.Time {
	if s.now != nil {
		return s.now().UTC()
	}
	return time.Now().UTC()
}

// ResolveSelection checks a pip review's selection against its analysis
// and, when it moves pins other than the proposal does, resolves the
// whole chosen set in the background, held to the analysis's target and
// release cut and read from the server's current index. It answers the set's record at once, and true
// when nothing is left to resolve: the set was kept before, or the
// selection is the proposal or the pins as written, which make no record.
// A set kept resolved comes with its packages, read as Selection reads
// them; the proposal and the pins as written come with none.
func (s *Service) ResolveSelection(projectID, analysisID string, sel map[string]string) (store.SelectionInfo, *PipSelectionSet, bool, error) {
	info, kept, recorded, err := s.resolveSelection(projectID, analysisID, sel)
	if err != nil || !recorded || info.State != store.SelectionResolved {
		return info, nil, kept, err
	}
	// Read once the project's lock is let go, as a set reads up to 64 MiB.
	// A resolved set stays resolved, so the record read again is the same.
	info, set, err := s.Selection(projectID, analysisID, info.Key)
	if err != nil {
		return store.SelectionInfo{}, nil, false, err
	}
	return info, set, true, nil
}

// resolveSelection is ResolveSelection without the set's read; recorded is
// true when the answer is a kept record, false for the proposal and the
// pins as written.
func (s *Service) resolveSelection(projectID, analysisID string, sel map[string]string) (store.SelectionInfo, bool, bool, error) {
	s.mu.Lock()
	uv, index, osvClient := s.uv, s.index, s.osv
	s.mu.Unlock()
	if uv == nil || index == nil {
		return store.SelectionInfo{}, false, false, ErrPipNotSetUp
	}
	// Held as a job is queued, so a delete or a cache purge either ends
	// before the set is counted or finds it resolving.
	unlock := s.lockProject(projectID)
	defer unlock()
	s.queueing.RLock()
	defer s.queueing.RUnlock()
	project, err := s.store.Project(projectID)
	if err != nil {
		return store.SelectionInfo{}, false, false, err
	}
	info, err := s.store.AnalysisInfo(projectID, analysisID)
	if err != nil {
		return store.SelectionInfo{}, false, false, err
	}
	if project.Ecosystem != store.Pip {
		return store.SelectionInfo{}, false, false, refuseSelection("only a pip analysis resolves a chosen set")
	}
	if info.State != store.Done {
		return store.SelectionInfo{}, false, false, fmt.Errorf("%w: analysis %s is %s", ErrAnalysisNotDone, analysisID, info.State)
	}
	var result PipResult
	if err := json.Unmarshal(info.PipResult, &result); err != nil {
		return store.SelectionInfo{}, false, false, fmt.Errorf("%w: analysis %s has no readable result", ErrPipNotExportable, analysisID)
	}
	chosen, err := checkSelection(result, sel)
	if err != nil {
		return store.SelectionInfo{}, false, false, err
	}
	key := SelectionKey(chosen)
	if len(chosen) == 0 || maps.Equal(chosen, proposalOf(result)) {
		return store.SelectionInfo{Key: key, Selection: chosen, State: store.SelectionResolved, Started: info.CreatedAt}, true, false, nil
	}
	if result.ReleaseCut == nil || result.PinCut == nil {
		return store.SelectionInfo{}, false, false, refuseSelection("this analysis did not record its release cut; analyse again to choose versions")
	}

	s.selections.Lock()
	defer s.selections.Unlock()
	kept, err := s.store.Selection(projectID, analysisID, key)
	switch {
	case err == nil && !resolvesAgain(kept):
		return kept, kept.State != store.SelectionRunning, true, nil
	case err != nil && !errors.Is(err, store.ErrNotFound):
		return store.SelectionInfo{}, false, false, err
	case err != nil:
		all, err := s.store.Selections(projectID, analysisID)
		if err != nil {
			return store.SelectionInfo{}, false, false, err
		}
		if len(all) >= maxKeptSelections {
			return store.SelectionInfo{}, false, false, ErrSelectionLimit
		}
	}
	rec := store.SelectionInfo{Key: key, Selection: chosen, State: store.SelectionRunning, Started: s.clock()}
	// Written whole before the resolve starts, so a restart finds it
	// running and the sweep marks it interrupted.
	if err := s.store.WriteSelection(projectID, analysisID, rec); err != nil {
		return store.SelectionInfo{}, false, false, err
	}
	run := selectionRun{project: project, analysis: info, result: result, rec: rec, uv: uv, index: index, osv: osvClient}
	s.mu.Lock()
	s.resolving[projectID]++
	s.mu.Unlock()
	// The limit runs from the queueing, so a set waiting for the pool
	// reads running for that long at most.
	limit := cmp.Or(s.selectionLimit, selectionTimeout)
	ctx, cancel := context.WithTimeoutCause(s.life, limit,
		fmt.Errorf("the resolve of the chosen set stopped after its time limit of %s", limit))
	go s.runSelection(ctx, cancel, run)
	return rec, false, true, nil
}

// resolvesAgain is true for a kept set a new ask resolves again: one a
// stop marked interrupted, or one that failed for a cause other than a
// conflict (the index, a tool, its time limit), which another try may
// pass.
func resolvesAgain(kept store.SelectionInfo) bool {
	return kept.State == store.SelectionInterrupted || kept.State == store.SelectionFailed && !kept.Conflict
}

// selectionRun is what one chosen set's resolve reads.
type selectionRun struct {
	project  store.Project
	analysis store.AnalysisInfo
	result   PipResult
	rec      store.SelectionInfo
	uv       runner.Uv
	index    *pip.Client
	osv      *osv.Client
}

// runSelection resolves one chosen set on the service's pool of one and
// writes its record again, whole, when it ends: the set first, then the
// record that says it is resolved. A set the service's close stops reads
// interrupted, as the startup sweep would mark it.
func (s *Service) runSelection(ctx context.Context, cancel context.CancelFunc, run selectionRun) {
	defer cancel()
	rec := run.rec
	set, named, err := s.resolveOnPool(ctx, run)
	if err == nil {
		err = s.store.WriteSelectionSet(run.project.ID, run.analysis.ID, rec.Key, set)
	}
	ended := s.clock()
	rec.Ended = &ended
	rec.State = store.SelectionResolved
	switch {
	case err == nil:
	case errors.Is(context.Cause(ctx), errServiceClosed):
		rec.State, rec.Ended = store.SelectionInterrupted, nil
	default:
		rec.Conflict = ctx.Err() == nil && errors.As(err, new(setConflict))
		if ctx.Err() != nil {
			err = context.Cause(ctx)
		}
		rec.State = store.SelectionFailed
		rec.Cause = cleanText(causeText(s.store.Root(), err.Error()), maxCauseRunes)
		rec.Pins = named
	}
	if werr := s.store.WriteSelection(run.project.ID, run.analysis.ID, rec); werr != nil {
		slog.Warn("jobs: could not record the end of a chosen set's resolve", "key", rec.Key, "error", werr)
	}
	// Nothing writes under the project past this point.
	s.mu.Lock()
	if s.resolving[run.project.ID]--; s.resolving[run.project.ID] == 0 {
		delete(s.resolving, run.project.ID)
	}
	s.mu.Unlock()
	if s.selectionDone != nil {
		s.selectionDone(rec)
	}
}

// resolveOnPool waits for the pool's one slot, or for ctx to end, then
// resolves the chosen set.
func (s *Service) resolveOnPool(ctx context.Context, run selectionRun) (PipSelectionSet, []string, error) {
	select {
	case s.selectionSlot <- struct{}{}:
	case <-ctx.Done():
		return PipSelectionSet{}, nil, context.Cause(ctx)
	}
	defer func() { <-s.selectionSlot }()
	return s.resolveChosen(ctx, run)
}

// resolveChosen resolves the chosen set as the analysis resolved its
// proposal, from the analysis's copy of the requirements files, its index,
// target, release cut and blocked pins, then chooses its wheels, scans it
// and reads the signals of the packages the analysis did not hold. On a
// set that does not resolve, it names the pins uv's cause names.
func (s *Service) resolveChosen(ctx context.Context, run selectionRun) (PipSelectionSet, []string, error) {
	res := run.result
	dir, err := s.store.NewResolveDir()
	if err != nil {
		return PipSelectionSet{}, nil, err
	}
	defer os.RemoveAll(dir)
	r := s.chosenRun(ctx, run, dir)
	project := r.a.Project
	if err := r.readAnalysisSet(filepath.Join(project.Dir, "analyses", run.analysis.ID), res); err != nil {
		return PipSelectionSet{}, nil, err
	}
	if r.uvBin, err = s.tools.EnsureUv(ctx, res.Target.UvVer); err != nil {
		return PipSelectionSet{}, nil, fmt.Errorf("install uv %s: %w", res.Target.UvVer, err)
	}
	chosen := run.rec.Selection
	set, err := r.resolveProposal(filepath.Join(dir, "set"), chosen)
	if err != nil {
		var named []string
		if errors.As(err, new(setConflict)) {
			named = r.pinsMentioned(err.Error())
		}
		return PipSelectionSet{}, named, err
	}
	r.result = &PipResult{Packages: res.Packages, Previous: res.Previous, Removed: res.Removed, Advisories: maps.Clone(res.Advisories)}
	if err := r.keepProposal(dir, set, chosen, nil); err != nil {
		return PipSelectionSet{}, nil, err
	}
	pkgs, advisories := r.result.Proposed.Packages, r.result.Advisories
	out, err := r.chosenSignals(res, pkgs)
	if err != nil {
		return PipSelectionSet{}, nil, err
	}
	out.Advisories = advisoriesOf(pkgs, advisories)
	return out, nil, nil
}

// chosenRun is the run that resolves a chosen set in dir: the analysis's
// index, target and cuts, and its start at the analysis's pin cut, so the
// set compares with the crossing the analysis compared with, never an
// export sealed after it.
func (s *Service) chosenRun(ctx context.Context, run selectionRun, dir string) *pipRun {
	res := run.result
	start := *res.PinCut
	project := run.project
	project.PipTarget = res.Target
	settings := s.store.Settings()
	a := &PipAnalysis{
		Store: s.store, Tools: s.tools, Uv: run.uv, Trivy: s.trivy, Index: run.index, OSV: run.osv,
		Project: project, Review: s.Review, Dir: dir, ID: run.analysis.ID, now: s.now,
		Settings: store.Settings{
			// The messages name the age in days; the cut itself is the
			// analysis's, as heldCut below.
			MinReleaseAgeDays:  int(start.Sub(*res.ReleaseCut) / (24 * time.Hour)),
			ResolveParallelism: settings.ResolveParallelism,
		},
	}
	r := &pipRun{stepLog: stepLog{ctx: ctx, root: s.store.Root(), emit: func(Event) {}}, a: a, createdAt: start, start: start, heldCut: res.ReleaseCut}
	return r
}

// advisoriesOf keeps, of all, the advisory of each CVE pkgs name, at
// their version or the previous crossing's; nil when none.
func advisoriesOf(pkgs []PipPackage, all map[string]Advisory) map[string]Advisory {
	var out map[string]Advisory
	for _, p := range pkgs {
		cves := p.CVEs
		if p.Previous != nil {
			cves = slices.Concat(cves, p.Previous.CVEs)
		}
		for _, c := range cves {
			if a, ok := all[c.ID]; ok {
				if out == nil {
					out = map[string]Advisory{}
				}
				out[c.ID] = a
			}
		}
	}
	return out
}

// readAnalysisSet parses the analysis's copy of its requirements files and
// takes its left-out and blocked pins, as the analysis resolved them.
func (r *pipRun) readAnalysisSet(analysisDir string, res PipResult) error {
	files := make([]pip.File, 0, len(res.Files))
	for _, name := range res.Files {
		if name != addFile && store.ValidRequirementsName(name) != nil {
			return fmt.Errorf("the analysis names a requirements file %q the store does not allow", name)
		}
		data, err := store.ReadRegularFile(filepath.Join(analysisDir, "requirements", name), maxSelectionSetBytes)
		if err != nil {
			return fmt.Errorf("read the analysis's copy of %s: %w", name, withoutPath(err))
		}
		files = append(files, pip.File{Name: name, Data: data})
	}
	set, problems := pip.ParseFiles(files)
	if len(problems) > 0 {
		return fmt.Errorf("the analysis's copy of the requirements files no longer reads: %s", formatPipProblem(problems[0]))
	}
	set.Requirements, r.without = dropPins(set.Requirements, res.Without)
	r.set, r.files = set, res.Files
	r.pins = r.targetPins()
	r.blocking = res.Blocking
	return nil
}

// pinsMentioned lists, sorted, the pins of the set uv's cause names.
func (r *pipRun) pinsMentioned(msg string) []string {
	msg = strings.ToLower(msg)
	var out []string
	for _, p := range slices.Concat(r.set.Requirements, r.set.Constraints) {
		if mentionAt(msg, p.Key) >= 0 && !slices.Contains(out, p.Key) {
			out = append(out, p.Key)
		}
	}
	slices.Sort(out)
	return out
}

// chosenSignals reads the signals of the chosen set's packages that
// neither the pinned nor the proposed set held at their version, under the
// rules Analyse reads them by, and carries the analysis's for the others.
func (r *pipRun) chosenSignals(res PipResult, pkgs []PipPackage) (PipSelectionSet, error) {
	analysed := func(p PipPackage) *PipPackage {
		var proposed []PipPackage
		if res.Proposed != nil {
			proposed = res.Proposed.Packages
		}
		for _, list := range [][]PipPackage{res.Packages, proposed} {
			if i := slices.IndexFunc(list, func(q PipPackage) bool { return q.Name == p.Name && pip.SameVersion(q.Version, p.Version) }); i >= 0 {
				return &list[i]
			}
		}
		return nil
	}
	var fresh []PipPackage
	out := PipSelectionSet{Packages: pkgs, SignalsChecked: res.SignalsChecked}
	for i, p := range pkgs {
		r.alsoHeld = append(r.alsoHeld, p.Name)
		if q := analysed(p); q != nil {
			pkgs[i].Roles = q.Roles
			for _, sig := range res.Signals {
				if sig.Name == p.Name && pip.SameVersion(sig.Version, p.Version) {
					out.Signals = append(out.Signals, sig)
				}
			}
			for _, m := range res.Malicious {
				if m.Name == p.Name && pip.SameVersion(m.Version, p.Version) {
					out.Malicious = append(out.Malicious, m)
				}
			}
			continue
		}
		fresh = append(fresh, p)
	}
	if len(fresh) == 0 {
		return out, nil
	}
	if r.a.OSV == nil {
		return PipSelectionSet{}, errNoOSV
	}
	r.result = &PipResult{Packages: fresh, Previous: res.Previous, Removed: res.Removed}
	ctx, cancel := context.WithTimeoutCause(r.ctx, signalReadTimeout,
		fmt.Errorf("the signals read stopped after %s", signalReadTimeout))
	defer cancel()
	if err := r.readSignals(ctx); err != nil {
		return PipSelectionSet{}, fmt.Errorf("read the signals of the chosen set: %w", err)
	}
	for _, p := range r.result.Packages {
		pkgs[slices.IndexFunc(pkgs, func(q PipPackage) bool { return q.Name == p.Name })].Roles = p.Roles
	}
	out.Signals = append(out.Signals, r.result.Signals...)
	out.Malicious = append(out.Malicious, r.result.Malicious...)
	orderSignalled(out.Signals)
	slices.SortFunc(out.Malicious, func(a, b Malicious) int {
		return cmp.Or(strings.Compare(a.Name, b.Name), strings.Compare(a.Version, b.Version), strings.Compare(a.ID, b.ID))
	})
	out.ChosenChecked = r.result.SignalsChecked
	return out, nil
}

// SelectionSet reads the packages of a resolved chosen set, for the
// export to ship without resolving.
func (s *Service) SelectionSet(projectID, analysisID, key string) ([]PipPackage, error) {
	_, set, err := s.Selection(projectID, analysisID, key)
	if err != nil {
		return nil, err
	}
	if set == nil {
		return nil, ErrSelectionNotResolved
	}
	return set.Packages, nil
}

// Selection reads a chosen set's record and, once it resolved, its set;
// the set is nil otherwise.
func (s *Service) Selection(projectID, analysisID, key string) (store.SelectionInfo, *PipSelectionSet, error) {
	info, err := s.store.Selection(projectID, analysisID, key)
	if err != nil {
		return store.SelectionInfo{}, nil, err
	}
	if info.State != store.SelectionResolved {
		return info, nil, nil
	}
	f, err := s.store.SelectionSet(projectID, analysisID, key)
	if err != nil {
		return store.SelectionInfo{}, nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxSelectionSetBytes+1))
	if err != nil {
		return store.SelectionInfo{}, nil, fmt.Errorf("read the chosen set: %w", withoutPath(err))
	}
	if len(data) > maxSelectionSetBytes {
		return store.SelectionInfo{}, nil, errors.New("the chosen set is larger than 64 MiB")
	}
	var set PipSelectionSet
	if err := json.Unmarshal(data, &set); err != nil {
		return store.SelectionInfo{}, nil, fmt.Errorf("read the chosen set: %w", err)
	}
	return info, &set, nil
}
