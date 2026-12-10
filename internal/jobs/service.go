package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/MorganKryze/sealift/internal/osv"
	"github.com/MorganKryze/sealift/internal/policy"
	"github.com/MorganKryze/sealift/internal/runner"
	"github.com/MorganKryze/sealift/internal/store"
	"github.com/MorganKryze/sealift/internal/tools"
	"github.com/MorganKryze/sealift/npm"
	"github.com/MorganKryze/sealift/pip"
	"github.com/MorganKryze/sealift/rank"
)

// ErrAnalysisNotDone reports a QueueExport call naming an analysis that
// has not reached state done: queued, running, failed or cancelled all
// leave nothing ranked yet to select from.
var ErrAnalysisNotDone = errors.New("jobs: analysis is not done")

// ErrNoProjectScan reports an export of the project tree whose analysis
// has no readable scan of the project's lockfile, so the CVEs it ships
// cannot be checked against the review policy.
var ErrNoProjectScan = errors.New("jobs: no readable project scan")

// ErrNothingToExport reports a QueueExport call that selects no version and
// leaves out the current tree: the archive would hold no package at all.
var ErrNothingToExport = errors.New("jobs: the export selects no version and leaves out the current project, so it would pack nothing")

// ErrAddProjectTree reports an add's export asked to ship the project tree.
// An add asks reasons only for what it brings, so the project's own
// packages would cross unchecked.
var ErrAddProjectTree = errors.New("jobs: an add's export packs the packages the add brings and their trees, never the project tree")

// ErrTargetChanged reports an export of an npm analysis whose project now
// targets another platform. The analysis read signals and asked OSV only
// of the builds its own platform installs, so the export would ship
// builds nothing checked.
var ErrTargetChanged = errors.New("jobs: the project's target platform changed after the analysis")

// ErrInvalidSelection reports a QueueExport call whose selection names one
// or more versions the analysis did not resolve. Bad holds every
// offending "name@version" entry: a validation failure lists every
// offense, not just the first.
type ErrInvalidSelection struct {
	Bad []string
}

func (e *ErrInvalidSelection) Error() string {
	return fmt.Sprintf("jobs: selection names versions the analysis did not resolve: %s", strings.Join(e.Bad, ", "))
}

// trackedJob is one analysis or export Service has submitted to the queue
// and has not yet finalized. It is shared, by pointer, across every index
// Service looks it up by, so a single finalize step removes it from all
// of them together.
type trackedJob struct {
	queueID    string
	kind       string // "analysis" or "export"
	storeID    string
	projectID  string
	analysisID string              // set for kind "export"; the analysis it was exported from
	selection  map[string][]string // set for kind "export"; what it was asked for
	pending    *store.Pending
}

// jobKey identifies a tracked job the way a route does: its project, its
// kind and its directory id. The directory id alone is not unique across
// projects or kinds, since store.NewDir only guards against a collision
// within one project's one kind directory; two projects analysed in the
// same second, or an analysis and an export in the same second, can share
// one. Keying on the triple is what lets Cancel and LiveState tell those
// apart and refuse a lookup made through the wrong route.
type jobKey struct {
	projectID string
	kind      string
	storeID   string
}

// Service turns an HTTP request into a queued job. Handlers hold a
// *Service and never touch the queue or the store layout themselves.
//
// Analysis commits its own directory on every path, including failure and
// cancellation, but Export leaves a successful run's directory pending for
// its caller to commit, and neither job ever runs when the queue drops it
// before it starts (cancelled while still queued). Service's background
// goroutine is what finalizes that directory once the queue reports the
// job done: an analysis that never started holds the queued record
// QueueAnalysis seeded, an export that never started gets a cancelled
// record, and both are committed so the cancel stays on screen; a
// non-empty directory Export left ready gets committed too, and a
// directory a job already committed itself is gone by the time this looks.
// The same step reconciles an analysis' status.json to the queue's own
// account of how the job ended: the queue, not the job, has the last
// word, since the job derives its own guess from ctx.Err() alone and can
// race the same cancel/natural-finish ambiguity queue.go's own state
// derivation exists to avoid.
type Service struct {
	store *store.Store
	queue *Queue
	tools *tools.Manager
	pnpm  runner.Pnpm
	trivy runner.Trivy
	reg   *npm.Client

	// Review holds the policy's review rules, copied into each analysis
	// the Service queues. Set it before the first one.
	Review policy.Review
	// PipTarget is the policy's pip target, which a pip add with no
	// project resolves for; the zero value takes store.DefaultPipTarget.
	// Set it before the first add or lookup.
	PipTarget store.PipTarget

	mu          sync.Mutex
	uv          runner.Uv   // nil until SetPip
	index       *pip.Client // nil until SetPip
	osv         *osv.Client // nil until SetOSV
	byQueueID   map[string]*trackedJob
	byJobKey    map[jobKey]*trackedJob
	byProjectID map[string]*trackedJob // the one job Service is tracking for a project, queued or running
	// projectLocks holds a lock per project while one of its jobs is
	// being queued or the project deleted (see DeleteProject).
	projectLocks map[string]*projectLock
	// queueing is held for reading while a job is queued, from NewDir to
	// its tracking, and for writing while the shared caches are purged
	// (see PurgeIfIdle), so no job is queued between the purge's check
	// and its removal.
	queueing sync.RWMutex
	// afterNewDir, when set by a test, runs once a queued job has its
	// directory and before the service tracks it.
	afterNewDir func()
	// beforeSubmit, when set by a test, runs as QueueAdd or queueAnalysis
	// submits its job, with the pending directory.
	beforeSubmit func(dir string)
	// beforeSeed, when set by a test, runs as a queue writes the queued
	// status.json, with the pending directory.
	beforeSeed func(dir string)
	// afterFinalize, when set by a test, runs once a job's directory is
	// committed and the job is no longer tracked, with its store id.
	afterFinalize func(id string)

	// lookups bounds the lookups that run at once (see Lookup). now, the
	// clock of their age rule, and lookupLimit, their time bound, are set
	// by tests; time.Now and lookupTimeout apply when they are not.
	lookups     lookupSlots
	now         func() time.Time
	lookupLimit time.Duration

	// selections is held while a chosen set is looked up, counted and
	// recorded, so one selection starts one resolve. selectionSlot is the
	// pool of one its resolves run on, outside the job queue: a chosen
	// set waits for no analysis or export. selectionLimit, the time bound
	// of one resolve, and selectionDone, called once its record is
	// written again, are set by tests.
	selections    sync.Mutex
	selectionSlot chan struct{}
	// resolving counts, by project, the chosen sets resolving or waiting
	// for the pool, which HasJob reports as jobs. Guarded by mu.
	resolving      map[string]int
	selectionLimit time.Duration
	selectionDone  func(store.SelectionInfo)
	// life ends with Close; every chosen set's resolve derives from it.
	life context.Context
	end  context.CancelCauseFunc
}

// NewService builds a Service and registers it as the queue's finalize
// hook (see Queue.SetFinalizer): every job's directory and, for an
// analysis, its status.json get finalized synchronously as part of the
// queue's own worker step, not through a Subscribe channel a slow reader
// could make the queue drop.
func NewService(st *store.Store, q *Queue, tm *tools.Manager, pnpm runner.Pnpm, trivy runner.Trivy, reg *npm.Client) *Service {
	s := &Service{
		store:         st,
		queue:         q,
		tools:         tm,
		pnpm:          pnpm,
		trivy:         trivy,
		reg:           reg,
		byQueueID:     make(map[string]*trackedJob),
		byJobKey:      make(map[jobKey]*trackedJob),
		byProjectID:   make(map[string]*trackedJob),
		projectLocks:  make(map[string]*projectLock),
		selectionSlot: make(chan struct{}, 1),
		resolving:     map[string]int{},
	}
	s.life, s.end = context.WithCancelCause(context.Background())
	q.SetFinalizer(s.finalize)
	return s
}

// SetPip gives the Service what a pip analysis needs: the resolver and the
// package index. Without it, QueueAnalysis refuses a pip project.
func (s *Service) SetPip(uv runner.Uv, index *pip.Client) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.uv, s.index = uv, index
}

// SetOSV gives the Service the client that asks OSV which packages its
// malicious-packages list names.
func (s *Service) SetOSV(c *osv.Client) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.osv = c
}

// QueueAnalysis reserves a directory for a new analysis of project and
// submits it to the queue, returning its queued state at once. The
// project's ecosystem picks the job. The analysis job itself owns
// committing that directory, on every path including failure and
// cancellation.
func (s *Service) QueueAnalysis(projectID string) (store.AnalysisInfo, error) {
	return s.queueAnalysis(projectID, "", nil, nil)
}

// RetryAnalysis queues the analysis analysisID of project again: its add,
// moves included, when it is an add that stopped, an update otherwise,
// leaving out what that update left out.
func (s *Service) RetryAnalysis(projectID, analysisID string) (store.AnalysisInfo, error) {
	return s.queueAnalysis(projectID, analysisID, nil, nil)
}

// queueAnalysis queues an update of project, or the analysis retry names
// again. names, when not nil, are the dependencies the update leaves out
// (see AnalyseWithout); pins, when not nil, the hidden dependencies it
// holds (see AnalyseWithPins). A retry keeps the retried analysis' pins.
func (s *Service) queueAnalysis(projectID, retry string, names []string, pins []PinRequest) (store.AnalysisInfo, error) {
	unlock := s.lockProject(projectID)
	defer unlock()
	s.queueing.RLock()
	defer s.queueing.RUnlock()
	project, err := s.store.Project(projectID)
	if err != nil {
		return store.AnalysisInfo{}, err
	}
	settings := s.store.Settings()
	s.mu.Lock()
	uv, index := s.uv, s.index
	s.mu.Unlock()
	if project.Ecosystem == store.Pip && (uv == nil || index == nil) {
		return store.AnalysisInfo{}, errors.New("jobs: this server is not set up to analyse pip projects")
	}
	if retry != "" && names == nil && pins == nil {
		add, err := s.stoppedAdd(projectID, retry)
		if err != nil {
			return store.AnalysisInfo{}, err
		}
		if add != nil {
			return s.queueAddLocked(project, *add)
		}
	}
	if names != nil || pins != nil {
		s.mu.Lock()
		_, busy := s.byProjectID[projectID]
		s.mu.Unlock()
		if busy {
			return store.AnalysisInfo{}, fmt.Errorf("%w: wait for its analysis or export to end", store.ErrBusy)
		}
	}
	without, err := s.withoutFor(project, retry, names)
	if err != nil {
		return store.AnalysisInfo{}, err
	}
	pinned, err := s.pinsFor(project, retry, pins)
	if err != nil {
		return store.AnalysisInfo{}, err
	}

	pending, err := s.store.NewDir("analyses", projectID)
	if err != nil {
		return store.AnalysisInfo{}, err
	}
	if s.afterNewDir != nil {
		s.afterNewDir()
	}

	// A job the queue drops while still queued never runs, so nothing else
	// writes into the directory. Leaving it empty would have finalizePending
	// discard it and the analysis vanish; a queued status.json and an empty
	// log.txt make it a record the reconciler turns into "cancelled". A
	// running job overwrites status.json and appends to log.txt itself.
	// Written whole before the queued status, so a restart that keeps the
	// queued analysis, and Start again on it, find the same list.
	if len(without) > 0 {
		if err := s.store.WriteJSON(filepath.Join(pending.Path(), "without.json"), without); err != nil {
			_ = pending.Discard()
			return store.AnalysisInfo{}, fmt.Errorf("jobs: write without.json: %w", err)
		}
	}
	if len(pinned) > 0 {
		if err := s.store.WriteJSON(filepath.Join(pending.Path(), "pins.json"), pinned); err != nil {
			_ = pending.Discard()
			return store.AnalysisInfo{}, fmt.Errorf("jobs: write pins.json: %w", err)
		}
	}
	createdAt, _ := store.JobCreatedAt(pending.ID())
	if err := s.seedPending(pending, createdAt, project); err != nil {
		_ = pending.Discard()
		return store.AnalysisInfo{}, err
	}

	var job Job = &Analysis{
		Store:    s.store,
		Tools:    s.tools,
		Pnpm:     s.pnpm,
		Trivy:    s.trivy,
		Registry: s.reg,
		OSV:      s.osv,
		Project:  project,
		Settings: settings,
		Review:   s.Review,
		Dir:      pending.Path(),
		ID:       pending.ID(),
		Without:  without,
		Pins:     pinned,
	}
	if project.Ecosystem == store.Pip {
		job = &PipAnalysis{
			Store:    s.store,
			Tools:    s.tools,
			Uv:       uv,
			Trivy:    s.trivy,
			Index:    index,
			OSV:      s.osv,
			Project:  project,
			Settings: settings,
			Review:   s.Review,
			Dir:      pending.Path(),
			ID:       pending.ID(),
			Without:  without,
		}
	}
	if s.beforeSubmit != nil {
		s.beforeSubmit(pending.Path())
	}
	// Registered before the worker can start the job: tracking it after
	// Submit returns races a job that has already finished, and the
	// finalize hook would find nothing to finalize.
	if _, err := s.queue.SubmitWith(job, func(queueID string) {
		s.track(queueID, "analysis", projectID, "", pending)
	}); err != nil {
		s.untrackPending(projectID, "analysis", pending.ID())
		_ = pending.Discard()
		return store.AnalysisInfo{}, err
	}

	return store.AnalysisInfo{ID: pending.ID(), ProjectID: projectID, State: store.Queued, CreatedAt: createdAt}, nil
}

// seedPending writes the queued status.json and an empty log.txt into a
// pending analysis directory.
func (s *Service) seedPending(pending *store.Pending, createdAt time.Time, project store.Project) error {
	if s.beforeSeed != nil {
		s.beforeSeed(pending.Path())
	}
	status := statusFile{State: store.Queued, CreatedAt: createdAt, Target: project.Target}
	if project.Ecosystem == store.Pip {
		target := project.PipTarget
		status.Target, status.PipTarget = store.Target{}, &target
	}
	if err := s.store.WriteJSON(filepath.Join(pending.Path(), "status.json"), status); err != nil {
		return fmt.Errorf("jobs: write queued status.json: %w", err)
	}
	if err := s.store.WriteFile(filepath.Join(pending.Path(), "log.txt"), nil); err != nil {
		return fmt.Errorf("jobs: create log.txt: %w", err)
	}
	return nil
}

// QueueExport reserves a directory for a new export of analysisID and
// submits it to the queue, returning its queued state at once. analysisID
// must name a done analysis with a readable ranking.json: the export never
// resolves anything itself, so it has nothing to fall back to otherwise.
// The selection and its reasons are validated against that analysis' own
// result and the review policy before anything is reserved, so a bad
// selection never reaches the queue only to fail deep inside the job once
// the HTTP response is gone.
// The project's ecosystem picks Export or PipExport. Unlike Analysis, an
// export leaves a successful run's directory for Service's finalizer to
// commit.
func (s *Service) QueueExport(projectID, analysisID string, req ExportRequest) (store.ExportInfo, error) {
	unlock := s.lockProject(projectID)
	defer unlock()
	s.queueing.RLock()
	defer s.queueing.RUnlock()
	project, err := s.store.Project(projectID)
	if err != nil {
		return store.ExportInfo{}, err
	}
	if project.Ecosystem == store.Pip {
		return s.queuePipExport(project, analysisID, req)
	}
	result, req, err := s.prepareExport(project, analysisID, req)
	if err != nil {
		return store.ExportInfo{}, err
	}
	if problems := CheckReasons(result, req, s.Review); len(problems) > 0 {
		return store.ExportInfo{}, &ErrInvalidReasons{Problems: problems}
	}

	settings := s.store.Settings()

	pending, err := s.store.NewDir("exports", projectID)
	if err != nil {
		return store.ExportInfo{}, err
	}

	job := &Export{
		Store:    s.store,
		Registry: s.reg,
		Trivy:    s.trivy,
		Project:  project,
		Settings: settings,
		Analysis: AnalysisRef{ID: analysisID, Dir: filepath.Join(project.Dir, "analyses", analysisID), Result: result},
		Request:  req,
		Review:   s.Review,
		OSV:      s.osv,
		Dir:      pending.Path(),
		ID:       pending.ID(),
	}
	return s.submitExport(job, projectID, analysisID, req.Selection, pending)
}

// queuePipExport is QueueExport for a pip project: the server needs its
// package index, the export carries the analysis's whole set, so it takes
// no selection, and every package needs the wheel the analysis chose. It
// then applies the refuse rules, then checks the reasons, all against the
// stored analysis and the rules of the server's start. A refusal reserves
// nothing.
func (s *Service) queuePipExport(project store.Project, analysisID string, req ExportRequest) (store.ExportInfo, error) {
	result, index, err := s.preparePipExport(project, analysisID, req)
	if err != nil {
		return store.ExportInfo{}, err
	}
	if problems := CheckPipReasons(result, req.Reasons); len(problems) > 0 {
		return store.ExportInfo{}, &ErrInvalidReasons{Problems: problems}
	}

	pending, err := s.store.NewDir("exports", project.ID)
	if err != nil {
		return store.ExportInfo{}, err
	}
	job := &PipExport{
		Store:     s.store,
		Index:     index,
		Trivy:     s.trivy,
		Project:   project,
		Settings:  s.store.Settings(),
		Analysis:  PipAnalysisRef{ID: analysisID, Dir: filepath.Join(project.Dir, "analyses", analysisID), Result: result},
		Reasons:   req.Reasons,
		Selection: req.Selection,
		OSV:       s.osv,
		Dir:       pending.Path(),
		ID:        pending.ID(),
	}
	return s.submitExport(job, project.ID, analysisID, req.Selection, pending)
}

// prepareExport reads an npm analysis for an export of req and applies
// every refusal that comes before the reasons. QueueExport and
// CheckExport share it, so the check refuses what the export refuses.
func (s *Service) prepareExport(project store.Project, analysisID string, req ExportRequest) (Result, ExportRequest, error) {
	analysisInfo, err := s.store.AnalysisInfo(project.ID, analysisID)
	if err != nil {
		return Result{}, req, err
	}
	if analysisInfo.State != store.Done {
		return Result{}, req, fmt.Errorf("%w: analysis %s is %s", ErrAnalysisNotDone, analysisID, analysisInfo.State)
	}
	var result Result
	if err := json.Unmarshal(analysisInfo.Result, &result); err != nil {
		return Result{}, req, fmt.Errorf("jobs: analysis %s has no usable ranking result: %w", analysisID, err)
	}
	// An analysis from before the signals read none for any build, so
	// another platform opens no gap there and it exports as it did.
	if result.SignalsChecked != nil && platformOf(project.Target) != platformOf(result.Target) {
		return Result{}, req, fmt.Errorf("%w, from %s to %s: analyse again", ErrTargetChanged, platformWords(result.Target), platformWords(project.Target))
	}
	if result.Add != nil && req.IncludeProject {
		return Result{}, req, ErrAddProjectTree
	}
	if bad := ValidateSelection(result, req.Selection); len(bad) > 0 {
		return Result{}, req, &ErrInvalidSelection{Bad: bad}
	}
	if result.Add != nil {
		if err := addSelectionProblem(result, req.Selection); err != nil {
			return Result{}, req, err
		}
	}
	if !req.IncludeProject && !selectsAnyVersion(req.Selection) {
		return Result{}, req, ErrNothingToExport
	}
	if req.IncludeProject {
		findings, err := projectFindings(filepath.Join(project.Dir, "analyses", analysisID))
		if err != nil {
			return Result{}, req, err
		}
		req.ProjectFindings = findings
		if keys := lockKeysToPlace(result, req.ProjectFindings); len(keys) > 0 {
			holders, err := projectHolders(filepath.Join(project.Dir, "analyses", analysisID), keys)
			if err != nil {
				return Result{}, req, err
			}
			req.ProjectHolders = holders
		}
	}
	if len(result.Signals) > 0 || len(result.Malicious) > 0 {
		shipped, err := shippedKeys(filepath.Join(project.Dir, "analyses", analysisID), platformOf(project.Target), req)
		if err != nil {
			return Result{}, req, err
		}
		req.Shipped = shipped
	}
	return result, req, nil
}

// preparePipExport reads a pip analysis for an export of req and applies
// every refusal that comes before the reasons, the refuse rules included.
// It refuses with ErrPipNotSetUp before anything else, and returns the
// index it checked with the result. QueueExport and CheckExport share it.
func (s *Service) preparePipExport(project store.Project, analysisID string, req ExportRequest) (PipResult, *pip.Client, error) {
	s.mu.Lock()
	index := s.index
	s.mu.Unlock()
	if index == nil {
		return PipResult{}, nil, ErrPipNotSetUp
	}
	result, err := s.effectivePipResult(project, analysisID, req.Selection)
	if err != nil {
		return PipResult{}, nil, err
	}
	if len(result.Packages) == 0 {
		return PipResult{}, nil, fmt.Errorf("%w: analysis %s lists no package", ErrPipNotExportable, analysisID)
	}
	if err := pipBlockedRefusal(result); err != nil {
		return PipResult{}, nil, err
	}
	if err := pipRefusals(result, s.Review); err != nil {
		return PipResult{}, nil, err
	}
	return result, index, nil
}

// ErrPipSetNotResolved refuses a pip selection whose kept set has not
// resolved: it resolves, failed, was interrupted, or was never asked for.
var ErrPipSetNotResolved = errors.New("jobs: the set with these choices is not resolved yet")

// SetNotResolvedNeed is the need review-check answers while the set of a
// pip selection is not resolved. No reason covers it.
const SetNotResolvedNeed ReasonKind = "set-not-resolved"

// pipSetNotResolved is ErrPipSetNotResolved for one chosen set: its moved
// pins and what became of its resolve.
type pipSetNotResolved struct {
	chosen map[string]string
	words  string
}

func (e *pipSetNotResolved) Error() string {
	var pins []string
	for _, name := range slices.Sorted(maps.Keys(e.chosen)) {
		pins = append(pins, name+" "+e.chosen[name])
	}
	return "jobs: the set with " + andList(pins) + " " + e.words
}

func (e *pipSetNotResolved) Is(target error) bool { return target == ErrPipSetNotResolved }

// check is review-check's answer while the set is not resolved: its one
// need, uncovered, and its state as the refusal.
func (e *pipSetNotResolved) check() ReviewCheck {
	words := strings.TrimPrefix(e.Error(), "jobs: ")
	var c ReviewCheck
	c.need(ReasonNeed{Kind: SetNotResolvedNeed, Dependencies: slices.Sorted(maps.Keys(e.chosen))}, words)
	c.Refusals = []string{words}
	return c
}

// effectivePipResult returns the result the export, the check and the
// review read for a selection: the pins as written, the proposed set or a
// kept set, with Packages replaced. It reads the kept set and never
// resolves; a selection with no resolved set is ErrPipSetNotResolved, and
// one that maps to no set of the analysis ErrPipSelection with its reason.
func (s *Service) effectivePipResult(project store.Project, analysisID string, sel map[string][]string) (PipResult, error) {
	info, err := s.store.AnalysisInfo(project.ID, analysisID)
	if err != nil {
		return PipResult{}, err
	}
	if info.State != store.Done {
		return PipResult{}, fmt.Errorf("%w: analysis %s is %s", ErrAnalysisNotDone, analysisID, info.State)
	}
	var result PipResult
	if err := json.Unmarshal(info.PipResult, &result); err != nil {
		return PipResult{}, fmt.Errorf("%w: analysis %s has no readable result", ErrPipNotExportable, analysisID)
	}
	if len(sel) == 0 {
		return result, nil
	}
	one := make(map[string]string, len(sel))
	for name, versions := range sel {
		if len(versions) != 1 {
			return PipResult{}, fmt.Errorf("%w: a pip selection names one version per pin", ErrPipSelection)
		}
		one[name] = versions[0]
	}
	chosen, err := checkSelection(result, one)
	if err != nil {
		return PipResult{}, fmt.Errorf("%w: %w", ErrPipSelection, err)
	}
	if len(chosen) == 0 {
		return result, nil
	}
	pinned := result.Packages
	if result.Proposed != nil && maps.Equal(chosen, proposalOf(result)) {
		result.Packages = result.Proposed.Packages
	} else {
		kept, set, err := s.Selection(project.ID, analysisID, SelectionKey(chosen))
		switch {
		case errors.Is(err, store.ErrNotFound):
			return PipResult{}, &pipSetNotResolved{chosen: chosen, words: "was never resolved: choose the versions again"}
		case err != nil:
			return PipResult{}, err
		case set == nil:
			return PipResult{}, &pipSetNotResolved{chosen: chosen, words: notResolvedWords(kept)}
		}
		result.Packages, result.Advisories = set.Packages, set.Advisories
		result.Signals, result.Malicious = set.Signals, set.Malicious
		result.chosenChecked = set.ChosenChecked
	}
	result.pinned = pinned
	result.Removed = removedFrom(result, pinned)
	result.Blocking = blockingIn(result.Blocking, result.Packages)
	return result, nil
}

// notResolvedWords says where a kept set's resolve stands.
func notResolvedWords(kept store.SelectionInfo) string {
	switch kept.State {
	case store.SelectionRunning:
		return "is resolving: check again once it resolves"
	case store.SelectionFailed:
		return "does not resolve: " + kept.Cause
	default:
		return "was interrupted: choose the versions again"
	}
}

// removedFrom is the previous crossing's packages a shipped set no longer
// holds: those the analysis found gone and those only the pinned set held.
func removedFrom(r PipResult, pinned []PipPackage) []PipRemoved {
	if r.Previous == nil {
		return r.Removed
	}
	holds := func(name string) bool {
		return slices.ContainsFunc(r.Packages, func(p PipPackage) bool { return pip.Normalize(p.Name) == pip.Normalize(name) })
	}
	var out []PipRemoved
	for _, gone := range r.Removed {
		if !holds(gone.Name) {
			out = append(out, gone)
		}
	}
	for _, q := range pinned {
		if q.Previous != nil && !holds(q.Name) {
			out = append(out, PipRemoved{Name: q.Name, Version: q.Previous.Version, CVEs: q.Previous.CVEs})
		}
	}
	slices.SortFunc(out, func(a, b PipRemoved) int { return strings.Compare(pip.Normalize(a.Name), pip.Normalize(b.Name)) })
	return out
}

// blockingIn keeps the blocked packages a shipped set does not hold at
// another version: a pin the set moved off its blocked version no longer
// blocks.
func blockingIn(blocking []PipBlocking, pkgs []PipPackage) []PipBlocking {
	out := []PipBlocking{}
	for _, b := range blocking {
		moved := slices.ContainsFunc(pkgs, func(p PipPackage) bool {
			return pip.Normalize(p.Name) == pip.Normalize(b.Name) && !pip.SameVersion(p.Version, b.Version)
		})
		if !moved {
			out = append(out, b)
		}
	}
	return out
}

// submitExport queues an export job whose directory pending holds, and
// returns its queued state. A job the queue refuses gives its directory
// back. selection is what the export was asked for, which a cancel before
// it runs records.
func (s *Service) submitExport(job Job, projectID, analysisID string, selection map[string][]string, pending *store.Pending) (store.ExportInfo, error) {
	if s.afterNewDir != nil {
		s.afterNewDir()
	}
	// Registered before the worker can start the job: tracking it after
	// Submit returns races a job that has already finished, and the
	// finalize hook would find nothing to finalize.
	if _, err := s.queue.SubmitWith(job, func(queueID string) {
		s.trackJob(&trackedJob{queueID: queueID, kind: "export", storeID: pending.ID(), projectID: projectID, analysisID: analysisID, selection: selection, pending: pending})
	}); err != nil {
		s.untrackPending(projectID, "export", pending.ID())
		_ = pending.Discard()
		return store.ExportInfo{}, err
	}

	createdAt, _ := store.JobCreatedAt(pending.ID())
	return store.ExportInfo{
		ID: pending.ID(), ProjectID: projectID, AnalysisID: analysisID, State: store.Queued, CreatedAt: createdAt,
	}, nil
}

// Cancel stops the analysis or export named id under project projectID,
// translating it to the queue's own job id. kind must be "analysis" or
// "export", the route id was reached through. It reports
// store.ErrNotFound once the job has ended and Service is no longer
// tracking it, and equally when id is tracked but under a different
// project or kind: the store, not Service, holds the truth once a job
// has ended, and a route must never cancel a job that belongs to another
// kind just because the two share a directory id. analysisID is set only
// for kind "export".
func (s *Service) Cancel(projectID, kind, id string) (analysisID string, err error) {
	s.mu.Lock()
	tj, ok := s.byJobKey[jobKey{projectID: projectID, kind: kind, storeID: id}]
	s.mu.Unlock()
	if !ok {
		return "", store.ErrNotFound
	}
	if err := s.queue.Cancel(tj.queueID); err != nil {
		return "", err
	}
	return tj.analysisID, nil
}

// LiveState reports the state of the analysis or export named id under
// project projectID and kind ("analysis" or "export"): running while the
// queue's current job is it, queued otherwise. ok is false once the job
// has ended, at which point the store holds whatever became of its
// directory, and equally when id is tracked but under a different
// project or kind. analysisID is set only for kind "export".
func (s *Service) LiveState(projectID, kind, id string) (state store.State, analysisID string, ok bool) {
	s.mu.Lock()
	tj, tracked := s.byJobKey[jobKey{projectID: projectID, kind: kind, storeID: id}]
	s.mu.Unlock()
	if !tracked {
		return "", "", false
	}
	if curID, _, curOK := s.queue.Current(); curOK && curID == tj.queueID {
		return store.Running, tj.analysisID, true
	}
	return store.Queued, tj.analysisID, true
}

// LiveForProject reports the one analysis or export Service is still
// tracking for projectID, if any: its id, whether it is an "analysis" or
// an "export", its live state, and, for an export, the analysis it was
// exported from. A project can in principle have more than one job
// queued behind each other; this reports only the most recently queued
// one, which is enough for a project page to show that something is
// happening without a second index keyed by project and time.
func (s *Service) LiveForProject(projectID string) (id, kind string, state store.State, analysisID string, ok bool) {
	s.mu.Lock()
	tj, tracked := s.byProjectID[projectID]
	s.mu.Unlock()
	if !tracked {
		return "", "", "", "", false
	}
	state, analysisID, ok = s.LiveState(tj.projectID, tj.kind, tj.storeID)
	if !ok {
		return "", "", "", "", false
	}
	return tj.storeID, tj.kind, state, analysisID, true
}

// Subscribe wraps the queue's event stream, filling in each event's store
// id: the queue only knows the queue id it assigned at submission, while
// Service is what maps that to the directory id the store and the client
// both use. A per-job cache covers the "end" event, since finalize (which
// untracks the job) runs before the queue publishes it, so the direct
// lookup would otherwise miss on exactly the event a caller most needs
// the store id on.
func (s *Service) Subscribe() (<-chan Event, func()) {
	events, unsubscribe := s.queue.Subscribe()
	out := make(chan Event, replayLimit+2)
	stop := make(chan struct{})
	go func() {
		defer close(out)
		known := make(map[string]string)
		for {
			select {
			case e, ok := <-events:
				if !ok {
					return
				}
				// The queue stamps the id for jobs that carry one; the lookup
				// only covers a job that does not.
				if e.StoreID == "" {
					s.mu.Lock()
					tj, tracked := s.byQueueID[e.Job]
					s.mu.Unlock()
					if tracked {
						known[e.Job] = tj.storeID
					}
					e.StoreID = known[e.Job]
				}
				select {
				case out <- e:
				case <-stop:
					return
				}
			case <-stop:
				return
			}
		}
	}()
	return out, func() {
		unsubscribe()
		close(stop)
	}
}

// track records a just-submitted job under every index the rest of
// Service needs it by. analysisID is set only for kind "export".
func (s *Service) track(queueID, kind, projectID, analysisID string, pending *store.Pending) {
	s.trackJob(&trackedJob{queueID: queueID, kind: kind, storeID: pending.ID(), projectID: projectID, analysisID: analysisID, pending: pending})
}

// trackJob records tj under every index track names.
func (s *Service) trackJob(tj *trackedJob) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.byQueueID[tj.queueID] = tj
	s.byJobKey[jobKey{projectID: tj.projectID, kind: tj.kind, storeID: tj.storeID}] = tj
	s.byProjectID[tj.projectID] = tj
}

// finalize is the queue's finalize hook (see Queue.SetFinalizer). It runs
// synchronously on the queue's own worker goroutine, once per job, so a
// directory commit or a status.json reconciliation can never be dropped
// the way an event on a Subscribe channel can once a slow reader falls
// behind.
//
// The tracked job is only removed from every index once its directory
// has been finalized and, for an analysis, its status.json reconciled:
// a caller polling LiveState until it reports untracked, such as a test
// that then removes the whole data volume, needs that to mean the
// filesystem has genuinely gone quiet, not just that the maps have.
// untrackPending removes a job that never reached the queue, so a failed
// submission leaves no entry behind.
func (s *Service) untrackPending(projectID, kind, storeID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := jobKey{projectID: projectID, kind: kind, storeID: storeID}
	tj, ok := s.byJobKey[key]
	if !ok {
		return
	}
	delete(s.byJobKey, key)
	delete(s.byQueueID, tj.queueID)
	if s.byProjectID[projectID] == tj {
		delete(s.byProjectID, projectID)
	}
}

func (s *Service) finalize(info FinalizeInfo) error {
	s.mu.Lock()
	tj, ok := s.byQueueID[info.ID]
	s.mu.Unlock()
	if !ok {
		return nil
	}

	if tj.kind == "export" && info.State == store.Cancelled {
		s.recordQueuedExportCancel(tj)
	}
	err := s.finalizeDir(tj, info.State, info.Err)

	s.mu.Lock()
	delete(s.byQueueID, info.ID)
	delete(s.byJobKey, jobKey{projectID: tj.projectID, kind: tj.kind, storeID: tj.storeID})
	// A newer job for the same project may already have replaced this
	// entry; only clear it if it is still the one this finalize call is
	// about.
	if s.byProjectID[tj.projectID] == tj {
		delete(s.byProjectID, tj.projectID)
	}
	s.mu.Unlock()
	if s.afterFinalize != nil {
		s.afterFinalize(tj.storeID)
	}
	return err
}

// recordQueuedExportCancel writes the cancelled status.json of an export
// the queue dropped before it ran, so finalizePending commits it instead of
// discarding an empty directory. A directory that already holds files was
// written by a run, which left its own status.json. A failed write keeps
// today's discard.
func (s *Service) recordQueuedExportCancel(tj *trackedJob) {
	entries, err := os.ReadDir(tj.pending.Path())
	if err != nil || len(entries) > 0 {
		return
	}
	status := exportStatusFile{State: store.Cancelled, AnalysisID: tj.analysisID, Steps: []stepRecord{}, Selection: recordedSelection(tj.selection)}
	if err := s.store.WriteJSON(filepath.Join(tj.pending.Path(), "status.json"), status); err != nil {
		slog.Warn("jobs: write cancelled export status.json", "error", err)
	}
}

// finalizeDir publishes the job's directory with its final state. A
// directory still pending (the queue dropped the job before it ran, an
// analysis whose own commit failed, or an export that left its files for
// this hook) gets its status.json rewritten before the rename, so the
// record is published in one step and a crash or a failed write cannot
// leave it published with a stale state. An analysis that ran has already
// committed itself, so its published status.json is rewritten in place.
//
// Only an analysis that never started is discarded when its state cannot
// be rewritten: its directory holds a queued record and an empty log, and
// published as "queued" it would stay there, since nothing runs it. Any
// other directory holds a run's log and results, so it is published even
// when the rewrite fails, and the startup sweep settles its state.
//
// An analysis that failed without starting wrote no step of its own, so
// its record gets one, prepare, carrying runErr: without it the screen
// would show a failure with no cause.
func (s *Service) finalizeDir(tj *trackedJob, state store.State, runErr error) error {
	reconcile := tj.kind == "analysis" || tj.kind == "export"
	if _, err := os.Stat(tj.pending.Path()); err != nil {
		if !reconcile {
			return nil
		}
		return reconcileStatus(s.store, tj.pending.Final(), state)
	}
	if reconcile {
		// Judged before the rewrite, which replaces the state it reads.
		neverStarted := tj.kind == "analysis" && s.neverStarted(tj.pending.Path())
		fields := map[string]any{"state": state}
		if neverStarted && state == store.Failed && runErr != nil {
			fields["steps"] = []stepRecord{{Name: "prepare", State: string(store.Failed), Error: cause(s.store.Root(), runErr)}}
		}
		if err := rewriteStatus(s.store, tj.pending.Path(), fields); err != nil {
			if neverStarted {
				return errors.Join(err, tj.pending.Discard())
			}
			return errors.Join(err, finalizePending(tj.pending))
		}
	}
	return finalizePending(tj.pending)
}

// neverStarted reports whether the analysis directory dir still holds the
// queued status.json QueueAnalysis seeded. A running job replaces it with
// its own on its first write, so any other state, or a status.json that
// cannot be read, means the job started and dir may hold its run.
func (s *Service) neverStarted(dir string) bool {
	var status struct {
		State store.State `json:"state"`
	}
	if err := s.store.ReadJSON(filepath.Join(dir, "status.json"), &status); err != nil {
		return false
	}
	return status.State == store.Queued
}

// reconcileStatus overwrites the status.json in dir with the queue's own
// authoritative outcome in its "state" field, leaving every other field
// untouched. It does nothing when dir holds no status.json (a done export
// writes none). A job that never started still has the status.json its
// queueing seeded, so its outcome is rewritten here too.
func reconcileStatus(st *store.Store, dir string, state store.State) error {
	return rewriteStatus(st, dir, map[string]any{"state": state})
}

// rewriteStatus sets each of set's fields in the status.json in dir and
// leaves the others as they are. It does nothing when dir holds no
// status.json.
func rewriteStatus(st *store.Store, dir string, set map[string]any) error {
	path := filepath.Join(dir, "status.json")
	var fields map[string]json.RawMessage
	if err := st.ReadJSON(path, &fields); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	for name, value := range set {
		encoded, err := json.Marshal(value)
		if err != nil {
			return err
		}
		fields[name] = encoded
	}
	return st.WriteJSON(path, fields)
}

// finalizePending decides what a job leaves behind once it has ended,
// returning any error committing or discarding it hit so the caller can
// log it: a failed commit here loses a finished export outright, so it
// must not disappear silently. A directory with any file in it is
// committed, an empty one discarded. Analysis commits itself whatever the
// outcome, so this finds one of its directories only when the job never
// started (the queue dropped it while still queued) or its own commit
// failed; both hold files, so both are committed. Export leaves its
// directory non-empty on every outcome (a done run's files, or a failed or
// cancelled run's status.json, see Export.Run), so this commits it; only a
// job that never started leaves an export directory empty.
func finalizePending(pending *store.Pending) error {
	entries, err := os.ReadDir(pending.Path())
	if err != nil {
		return nil // already committed or discarded by the job itself
	}
	if len(entries) == 0 {
		return pending.Discard()
	}
	return pending.Commit()
}

// recordedSelection is sel as status.json keeps it: a request that named no
// selection asked for an empty one, which reads apart from a record
// written before the selection was kept.
func recordedSelection(sel map[string][]string) map[string][]string {
	if sel == nil {
		return map[string][]string{}
	}
	return sel
}

func selectsAnyVersion(sel map[string][]string) bool {
	for _, versions := range sel {
		if len(versions) > 0 {
			return true
		}
	}
	return false
}

// projectFindings reads the analysis's scan of the project's lockfile. A
// missing or unreadable one is ErrNoProjectScan. The cause names the file
// alone: the page shows it, and the data path stays in the log.
func projectFindings(analysisDir string) ([]rank.Finding, error) {
	f, err := openRegularFile(filepath.Join(analysisDir, "project.trivy.json"))
	if err != nil {
		slog.Warn("jobs: unreadable project scan", "dir", analysisDir, "error", err)
		return nil, fmt.Errorf("%w: project.trivy.json is missing or unreadable", ErrNoProjectScan)
	}
	defer f.Close()
	findings, err := rank.ReadTrivyJSON(f)
	if err != nil {
		return nil, fmt.Errorf("%w: project.trivy.json: %w", ErrNoProjectScan, err)
	}
	return findings, nil
}

// projectHolders reads the analysis's project lockfile into the direct
// dependencies that hold each of keys. An unreadable lockfile places
// nothing, so a CVE without a fix only it would place refuses the export.
// A lockfile too large to walk fails the export with its cause.
func projectHolders(analysisDir string, keys []string) (map[string][]string, error) {
	f, err := openRegularFile(filepath.Join(analysisDir, "project", "pnpm-lock.yaml"))
	if err != nil {
		return nil, nil
	}
	defer f.Close()
	holders, err := npm.LockHolders(f, keys)
	if errors.Is(err, npm.ErrLockTooLarge) {
		return nil, fmt.Errorf("jobs: project lockfile of analysis %s: %w", filepath.Base(analysisDir), err)
	}
	if err != nil {
		slog.Warn("jobs: unreadable project lockfile", "dir", analysisDir, "error", err)
		return nil, nil
	}
	return holders, nil
}

// platformWords words t's platform as the export summary does, such as
// "linux/x64 glibc".
func platformWords(t store.Target) string {
	return cleanName(strings.TrimSpace(t.OS + "/" + t.CPU + " " + t.Libc))
}

// shippedKeys reads the lockfiles the export packs into the "name@version"
// keys the archive would carry: those platform accepts, as the export's
// package list keeps. An unreadable lockfile fails the check, as it would
// fail the package list.
func shippedKeys(analysisDir string, platform npm.Platform, req ExportRequest) (map[string]bool, error) {
	e := &Export{Analysis: AnalysisRef{Dir: analysisDir}}
	paths := []string{}
	for _, name := range sortedKeys(req.Selection) {
		for _, version := range req.Selection[name] {
			paths = append(paths, e.candidateLockfilePath(name, version))
		}
	}
	if req.IncludeProject {
		paths = append(paths, filepath.Join(analysisDir, "project", "pnpm-lock.yaml"))
	}
	shipped := map[string]bool{}
	for _, path := range paths {
		pkgs, err := e.readLockfile(path)
		if err != nil {
			return nil, err
		}
		for _, p := range platform.Filter(pkgs) {
			shipped[p.Key()] = true
		}
	}
	return shipped, nil
}
