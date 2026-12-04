package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/MorganKryze/sealift/internal/osv"
	"github.com/MorganKryze/sealift/internal/policy"
	"github.com/MorganKryze/sealift/internal/runner"
	"github.com/MorganKryze/sealift/internal/store"
	"github.com/MorganKryze/sealift/internal/tools"
	"github.com/MorganKryze/sealift/npm"
)

// Analysis resolves a project's dependencies, scans them for known
// vulnerabilities, and ranks newer versions of each direct dependency
// against it. It implements Job.
type Analysis struct {
	Store    *store.Store
	Tools    *tools.Manager
	Pnpm     runner.Pnpm
	Trivy    runner.Trivy
	Registry *npm.Client
	OSV      *osv.Client // nil stops the analysis at read-signals
	Project  store.Project
	Settings store.Settings
	Review   policy.Review
	Dir      string // the pending analyses/<id> directory
	ID       string
	Add      *Add // the add this analysis takes; nil for an update
	// Without lists the dependencies of the set this update leaves out,
	// as without.json holds them; nil when it leaves none out.
	Without []MissingDependency
	// Pins holds hidden dependencies at an earlier publisher's version in
	// every resolve, as pins.json holds them; nil when it pins none.
	Pins []PinChoice

	now func() time.Time // the age rule's clock for an add's pins; time.Now when nil

	pnpmCJS string // the pnpm of Project.Target, once prepare-tools installed it
}

// Result is what an analysis writes to candidates.json and ranking.json, and
// what the API returns. Field names match the contract's schemas.
type Result struct {
	Target       store.Target        `json:"target"`
	Before       Vector              `json:"before"`
	After        *Vector             `json:"after"` // nil when step 9 (check-combined) never measured it
	Dependencies []DependencyResult  `json:"dependencies"`
	Warnings     []string            `json:"warnings"`
	Families     []Family            `json:"families"`             // sorted by name; a result without the key predates families
	Advisories   map[string]Advisory `json:"advisories,omitempty"` // by CVE id; a result without the key predates advisories
	Add          *AddResult          `json:"add,omitempty"`        // an add's; absent for an update and before adds
	Without      []MissingDependency `json:"without,omitempty"`    // the dependencies left out; absent when none, and before sealift could leave one out
	// The signals of the packages an update brings, the MAL- entries OSV
	// lists for them, and when and against what they were read; absent
	// when not read, and before sealift read them.
	Signals        []Signalled     `json:"signals,omitempty"`
	Malicious      []Malicious     `json:"malicious,omitempty"`
	SignalsChecked *SignalsChecked `json:"signalsChecked,omitempty"`
	// The version Pin offers for each hidden signalled package, by
	// name@version, and the pins every resolve held; absent when none,
	// and before sealift could pin.
	PinOffers map[string]PinOffer `json:"pinOffers,omitempty"`
	Pins      []PinChoice         `json:"pins,omitempty"`
}

// Advisory is what one CVE does, from the Trivy report, cleaned and bounded.
type Advisory struct {
	Title     string `json:"title,omitempty"`
	Summary   string `json:"summary,omitempty"`
	Published string `json:"published,omitempty"` // RFC 3339, UTC, to the second
}

// Family is a group of dependencies whose jumps must move together, named
// after the member the others name and the line of its jump ("react 19").
type Family struct {
	Name    string   `json:"name"`
	Members []string `json:"members"` // sorted
}

// DependencyResult is one direct dependency: its current vulnerability
// vector and every newer version considered for it.
type DependencyResult struct {
	Name       string      `json:"name"`
	Current    string      `json:"current"`
	Best       string      `json:"best,omitempty"`   // empty when no candidate it may propose improves on current
	Vector     Vector      `json:"vector"`           // the current version's vector
	CVEs       []CVE       `json:"cves"`             // the vulnerabilities behind vector, once per id and package, sorted severity, id, package
	Candidates []Candidate `json:"candidates"`       // ascending by version
	Jump       string      `json:"jump,omitempty"`   // the first unblocked candidate outside the current line
	Family     string      `json:"family,omitempty"` // the family Jump moves with; empty when it moves alone
}

// Candidate is one newer version of a dependency, with its vulnerability
// vector and the signals it carries.
type Candidate struct {
	Version   string   `json:"version"`
	Vector    Vector   `json:"vector"`
	CVEs      []CVE    `json:"cves"` // the vulnerabilities behind vector, once per id and package, sorted severity, id, package
	Signals   []Signal `json:"signals"`
	Key       bool     `json:"key"`
	Resolved  bool     `json:"resolved"`
	Published string   `json:"published,omitempty"` // RFC 3339, empty when the registry has none
}

// CVE is one vulnerability behind a Vector count, by id and severity as
// Trivy reports it (upper case: CRITICAL, HIGH, MEDIUM, LOW, UNKNOWN), with
// the package it was found in and the versions that fix it there. An id
// found in two packages makes two entries, which the Vector counts once.
type CVE struct {
	ID       string `json:"id"`
	Severity string `json:"severity"`
	Package  string `json:"package,omitempty"` // name@version
	FixedIn  string `json:"fixedIn"`           // as Trivy prints it, "" when no fix is known
	// FixPublished says whether the registry or the index publishes a
	// version FixedIn names; absent when not read, and outside a lookup.
	FixPublished *bool `json:"fixPublished,omitempty"`
}

// Signal is one fact about a candidate version worth the user's attention.
type Signal struct {
	Name     string `json:"name"`
	Evidence string `json:"evidence"`
	Blocking bool   `json:"blocking"`
}

// Vector is rank.Vector in its JSON form: five counts, critical to unknown.
type Vector [5]int

// Kind identifies this job to the queue and names the id it assigns
// ("analysis-1", "analysis-2", ...).
func (a *Analysis) Kind() string { return "analysis" }

// StoreID names the job by its store directory id, which the client uses.
func (a *Analysis) StoreID() string { return a.ID }

// ProjectID is the id of the project the job runs for.
func (a *Analysis) ProjectID() string { return a.Project.ID }

// statusFile is the on-disk shape of status.json: state, step timings, tool
// versions, the vulnerability database's date and the target. The queue,
// not this job, has the last word on the final state of a job (it tells
// "cancelled" apart from "failed"), so State here is this job's own
// best-effort account for a reader of the committed directory alone.
//
// Named statusFile, not analysisStatus: the export job, also in
// internal/jobs, already declares its own analysisStatus, a narrower
// read-only view of this same file, in export.go.
//
// An npm analysis writes Target and a pip one PipTarget and UvVersion, so
// an npm status.json keeps the keys it had before pip existed.
type statusFile struct {
	State        store.State      `json:"state"`
	CreatedAt    time.Time        `json:"createdAt"`
	Steps        []stepRecord     `json:"steps"`
	PnpmVersion  string           `json:"pnpmVersion"`
	UvVersion    string           `json:"uvVersion,omitempty"`
	TrivyVersion string           `json:"trivyVersion"`
	TrivyDBDate  time.Time        `json:"trivyDbDate"`
	Target       store.Target     `json:"target,omitzero"`
	PipTarget    *store.PipTarget `json:"pipTarget,omitempty"`
	Missing      *Missing         `json:"missing,omitempty"` // set only on a failed resolve; absent before sealift recorded it
}

// stepRecord is one entry of status.json's step timings.
type stepRecord struct {
	Name       string `json:"name"`
	State      string `json:"state"`
	DurationMs int64  `json:"durationMs"`
	Error      string `json:"error,omitempty"`
}

// stepData is the payload of a "step" event.
type stepData struct {
	Name       string      `json:"name"`
	State      store.State `json:"state"`
	DurationMs int64       `json:"durationMs"`
	Error      string      `json:"error,omitempty"`
}

// cause is err's message as a job records it for a client, in status.json
// and in a step event: a path under the data directory root reads relative
// to it, whatever kind of error named the path, and a URL carries no
// credentials. The server log keeps the paths.
func cause(root string, err error) string {
	return causeText(root, err.Error())
}

// causeText is cause for an error's message.
func causeText(root, msg string) string {
	msg = runner.StripURLCredentials(msg)
	if root == "" {
		return msg
	}
	return relativeToRoot(msg, filepath.Clean(root))
}

// relativeToRoot rewrites each path in msg that starts at root: root/x
// reads x and root alone reads ".". A path starts at the text's start or
// after whitespace, a quote, "(", "=" or ":", and root must end at a
// separator or where the path ends, so /srv/data/x, a URL's /data/ or a
// sibling such as /data2 stay as they are.
func relativeToRoot(msg, root string) string {
	re := regexp.MustCompile(`(?:^|[\s"'(=:])(` + regexp.QuoteMeta(root) + `)`)
	sep := string(filepath.Separator)
	var b strings.Builder
	last := 0
	for _, m := range re.FindAllStringSubmatchIndex(msg, -1) {
		start, end := m[2], m[3]
		switch {
		case strings.HasPrefix(msg[end:], sep):
			b.WriteString(msg[last:start])
			last = end + len(sep)
		case end == len(msg) || strings.ContainsRune(" \t\n\"'),:;", rune(msg[end])):
			b.WriteString(msg[last:start] + ".")
			last = end
		}
	}
	b.WriteString(msg[last:])
	return b.String()
}

// progressData is the payload of a "progress" event. Step names the step
// this progress belongs to, so a client keys it by name instead of by how
// many step events it has seen so far: the latter breaks for a subscriber
// that only replays the tail of a long run's history. CacheHits is set
// only by an export's download step; an analysis never sets it, so it
// stays omitted rather than printed as a stray zero. EstimatedRemainingMs
// is set only once resolving candidates has a rate to project from (see
// progressWithRemaining); every other progress source leaves it absent
// rather than printing a guess it never computed.
type progressData struct {
	Step                 string `json:"step"`
	Done                 int    `json:"done"`
	Total                int    `json:"total"`
	EstimatedRemainingMs *int64 `json:"estimatedRemainingMs,omitempty"`
	CacheHits            *int   `json:"cacheHits,omitempty"`
}

// candidateData is the payload of a "candidate" event.
type candidateData struct {
	Dependency string   `json:"dependency"`
	Version    string   `json:"version"`
	Vector     Vector   `json:"vector"`
	Signals    []string `json:"signals"`
}

// logData is the payload of a "log" event.
type logData struct {
	Line string `json:"line"`
}

// mustJSON marshals v, which is always one of this file's payload types and
// therefore always encodable; a marshal failure here would be a programming
// error, not a runtime condition callers can act on.
func mustJSON(v any) json.RawMessage {
	data, err := json.Marshal(v)
	if err != nil {
		panic(fmt.Sprintf("jobs: marshal event payload: %v", err))
	}
	return data
}

// stepLog records a job's steps and log lines: one "step" event and one
// status.json entry per step, and each log line in log.txt and as an event.
// The npm and pip analyses share it.
type stepLog struct {
	ctx     context.Context
	root    string
	emit    func(Event)
	logFile *os.File
	steps   []stepRecord
}

// run holds the state one Run call thread through its steps: the step
// log, the accumulating result and pnpm's output for the project.
type run struct {
	stepLog
	a      *Analysis
	result *Result
	// projectOutput is pnpm's output for the project as given, kept so
	// step 9 reports only the peer issues the proposals bring.
	projectOutput string
	// missing is what the registry lacks, once the project's resolve
	// failed on it.
	missing *Missing
	// malicious holds OSV's entries by name@version, once read.
	malicious map[string][]Malicious
	// pin is what the pin offers read, gathered with the signals.
	pin pinInput
}

// warn records msg as one of the result's warnings, cleaned as a failure
// cause is: a warning often quotes an error.
func (r *run) warn(msg string) {
	r.result.Warnings = append(r.result.Warnings, causeText(r.root, msg))
}

// runStep runs fn, emits exactly one "step" event for name and records its
// timing in status.json, regardless of whether fn succeeds.
func (l *stepLog) runStep(name string, fn func() error) error {
	start := time.Now()
	err := fn()
	state := store.Done
	switch {
	case l.ctx.Err() != nil:
		state = store.Cancelled
	case err != nil:
		state = store.Failed
	}
	duration := time.Since(start).Milliseconds()
	message := ""
	if state == store.Failed {
		message = cause(l.root, err)
	}
	l.steps = append(l.steps, stepRecord{Name: name, State: string(state), DurationMs: duration, Error: message})
	l.emit(Event{Kind: "step", Data: mustJSON(stepData{Name: name, State: state, DurationMs: duration, Error: message})})
	return err
}

// log writes line to log.txt and emits a matching "log" event, after
// dropping any URL credentials, so no call site has to remember to.
func (l *stepLog) log(line string) {
	line = runner.StripURLCredentials(line)
	fmt.Fprintln(l.logFile, line)
	l.emit(Event{Kind: "log", Data: mustJSON(logData{Line: line})})
}

// progress emits a "progress" event for step, the step name it belongs
// to: the same name that step's own "step" event carries, so a client can
// key progress and steps by the same field.
func (l *stepLog) progress(step string, done, total int) {
	l.emit(Event{Kind: "progress", Data: mustJSON(progressData{Step: step, Done: done, Total: total})})
}

// progressWithRemaining is progress plus an estimate of the time left,
// computed by remaining from elapsed. Only stepResolveCandidates' caller
// has a meaningful elapsed clock (the other progress sources finish in a
// handful of steps, too few to rate), so every other step keeps calling
// progress instead.
func (r *run) progressWithRemaining(step string, done, total int, elapsed time.Duration) {
	data := progressData{Step: step, Done: done, Total: total}
	if done > 0 {
		ms := remaining(elapsed, done, total).Milliseconds()
		data.EstimatedRemainingMs = &ms
	}
	r.emit(Event{Kind: "progress", Data: mustJSON(data)})
}

// remaining estimates the time left to finish total items, having done
// some of them in elapsed: elapsed is wall-clock time since the step
// started, already measured while every worker ran at once, so
// elapsed/done is already the mean wall-clock time per item at whatever
// concurrency the step runs at; dividing by the worker count again would
// double-count it. It returns zero when done is zero (one data point is
// not yet a rate) or when nothing remains.
func remaining(elapsed time.Duration, done, total int) time.Duration {
	if done <= 0 || total <= done {
		return 0
	}
	return elapsed * time.Duration(total-done) / time.Duration(done)
}

// commitAnalysis writes status.json into the pending .tmp directory dir and
// renames it into place. Analyses keep their directory whatever the
// outcome, unlike exports, so this rename is unconditional.
func commitAnalysis(st *store.Store, dir string, status statusFile) error {
	if err := st.WriteJSON(filepath.Join(dir, "status.json"), status); err != nil {
		return fmt.Errorf("jobs: write status.json: %w", err)
	}
	final := strings.TrimSuffix(dir, ".tmp")
	if err := os.Rename(dir, final); err != nil {
		return fmt.Errorf("jobs: commit analysis directory: %w", err)
	}
	return nil
}

// Run executes the analysis' nine steps in order, stopping at the first
// step whose failure the table marks as fatal. It always commits the
// pending directory, even on failure or cancellation, so a failed, cancelled
// or interrupted analysis keeps its directory and log.
func (a *Analysis) Run(ctx context.Context, emit func(Event)) (err error) {
	// An error returned before the first write becomes the cause the
	// analysis is published with, so it names no server path.
	logFile, ferr := openLog(filepath.Join(a.Dir, "log.txt"))
	if ferr != nil {
		return fmt.Errorf("jobs: open log.txt: %w", withoutPath(ferr))
	}
	defer logFile.Close()

	createdAt := time.Now().UTC()
	// Written before the first step, so a crash leaves this file behind
	// with state running for the startup sweep (store.MarkRunningInterrupted)
	// to find: commit only ever writes the terminal outcome, which without
	// this early write means nothing on disk ever holds the running state
	// the sweep looks for.
	if werr := a.Store.WriteJSON(filepath.Join(a.Dir, "status.json"), statusFile{
		State:     store.Running,
		CreatedAt: createdAt,
		Target:    a.Project.Target,
	}); werr != nil {
		return fmt.Errorf("jobs: write initial status.json: %w", withoutPath(werr))
	}

	r := &run{
		stepLog: stepLog{ctx: ctx, root: a.Store.Root(), emit: emit, logFile: logFile},
		a:       a,
		// Dependencies and Warnings start as empty slices, not nil: the
		// contract marks both required arrays, and a client that trusts it
		// must never see null for an analysis that simply found nothing to
		// report.
		result: &Result{Target: a.Project.Target, Dependencies: []DependencyResult{}, Warnings: []string{}},
	}

	trivyVersion, trivyDBDate := "", time.Time{}
	defer func() {
		state := store.Done
		switch {
		case ctx.Err() != nil:
			state = store.Cancelled
		case err != nil:
			state = store.Failed
		}
		status := statusFile{
			State:        state,
			CreatedAt:    createdAt,
			Steps:        r.steps,
			PnpmVersion:  a.Project.Target.PnpmVer,
			TrivyVersion: trivyVersion,
			TrivyDBDate:  trivyDBDate,
			Target:       a.Project.Target,
		}
		if state == store.Failed {
			status.Missing = r.missing
		}
		commitErr := commitAnalysis(a.Store, a.Dir, status)
		if commitErr != nil {
			err = errors.Join(err, commitErr)
		}
	}()

	manifest, err := r.stepValidate()
	if err != nil {
		return err
	}

	trivyVersion, trivyDBDate, err = r.stepPrepareTools()
	if err != nil {
		return err
	}

	if a.Add != nil {
		if err := r.runAdd(manifest); err != nil {
			return err
		}
		if werr := a.Store.WriteJSON(filepath.Join(a.Dir, "ranking.json"), r.result); werr != nil {
			return fmt.Errorf("jobs: write ranking.json: %w", werr)
		}
		return nil
	}

	projectPkgs, err := r.stepResolveProject(manifest)
	if err != nil {
		return err
	}

	beforeIndex, err := r.stepScanProject(projectPkgs)
	if err != nil {
		return err
	}

	deps := r.stepListCandidates(manifest)

	outcomes, err := r.stepResolveCandidates(deps, manifest, beforeIndex)
	if err != nil {
		return err
	}

	combinedIndex, err := r.stepScanCandidates(outcomes)
	if err != nil {
		return err
	}

	if err := r.stepReadSignals(projectPkgs, outcomes); err != nil {
		return err
	}

	if err := r.stepRank(deps, outcomes, combinedIndex); err != nil {
		return err
	}

	r.stepCheckCombined(manifest)
	r.result.PinOffers = pinOffers(*r.result, r.pin)
	r.result.Pins = a.Pins

	if werr := a.Store.WriteJSON(filepath.Join(a.Dir, "ranking.json"), r.result); werr != nil {
		return fmt.Errorf("jobs: write ranking.json: %w", werr)
	}
	return nil
}
