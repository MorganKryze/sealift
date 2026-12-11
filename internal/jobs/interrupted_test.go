package jobs

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/MorganKryze/sealift/internal/runner"
	"github.com/MorganKryze/sealift/internal/store"
	"github.com/MorganKryze/sealift/npm"
)

// stalledPnpm blocks every resolve until its context ends, then fails the
// way the real runner does, wrapping the context's error.
type stalledPnpm struct {
	once    sync.Once
	started chan struct{}
}

func (p *stalledPnpm) Resolve(ctx context.Context, _ runner.ResolveInput) (runner.ResolveResult, error) {
	p.once.Do(func() { close(p.started) })
	<-ctx.Done()
	return runner.ResolveResult{Output: "killed"}, fmt.Errorf("pnpm install: %w", ctx.Err())
}

// brokenPnpm fails every resolve with an error of its own, and output
// that names no missing package, so the analysis asks no registry.
type brokenPnpm struct{}

func (brokenPnpm) Resolve(context.Context, runner.ResolveInput) (runner.ResolveResult, error) {
	return runner.ResolveResult{Output: "out of memory"}, errors.New("pnpm install: exit status 137")
}

// newRunningService returns a Service whose npm analyses run their real
// steps against pnpm, with the queue it closes on stop.
func newRunningService(t *testing.T, pnpm runner.Pnpm) (*Service, *store.Store, store.Project) {
	t.Helper()
	st, proj, pending := newAnalysisProject(t, `{"name":"demo","dependencies":{"foo":"1.0.0"}}`)
	if err := pending.Discard(); err != nil {
		t.Fatalf("Discard: %v", err)
	}
	q := NewQueue(testLogger())
	t.Cleanup(q.Close)
	svc := NewService(st, q, newTestToolsManager(t, st), pnpm, &fakeTrivy{db: map[string][]fakeFinding{}}, &npm.Client{})
	svc.SetOSV(quietOSV(t))
	return svc, st, proj
}

// stopService stops svc as the server's shutdown does.
func stopService(svc *Service) {
	svc.queue.Close()
	svc.Close()
}

func TestAServerStopMarksARunningAnalysisInterrupted(t *testing.T) {
	pnpm := &stalledPnpm{started: make(chan struct{})}
	svc, st, project := newRunningService(t, pnpm)
	info, err := svc.QueueAnalysis(project.ID)
	if err != nil {
		t.Fatalf("QueueAnalysis: %v", err)
	}
	<-pnpm.started

	stopService(svc)

	got, err := st.AnalysisInfo(project.ID, info.ID)
	if err != nil {
		t.Fatalf("AnalysisInfo: %v", err)
	}
	if got.State != store.Interrupted {
		t.Errorf("state = %q, want interrupted", got.State)
	}
	if got.Failure != nil {
		t.Errorf("Failure = %+v, want no failure cause", got.Failure)
	}
	if got.NeverStarted {
		t.Error("NeverStarted = true, want false for a run the stop cut")
	}
}

func TestAServerStopMarksARunningPipAnalysisInterrupted(t *testing.T) {
	a, st := newPipAnalysis(t, newCountingIndex(t).URL(), store.DefaultPipTarget, reqFile("requirements.txt", "requests==2.32.3\n"))
	serveWheels(t, a, nil)
	if err := os.RemoveAll(a.Dir); err != nil {
		t.Fatal(err)
	}
	q := NewQueue(testLogger())
	t.Cleanup(q.Close)
	svc := NewService(st, q, a.Tools, noopPnpm{}, &fakeTrivy{}, &npm.Client{})
	svc.SetOSV(quietOSV(t))
	uv := &fakeUv{block: true, started: make(chan struct{})}
	svc.SetPip(uv, a.Index)

	info, err := svc.QueueAnalysis(a.Project.ID)
	if err != nil {
		t.Fatalf("QueueAnalysis: %v", err)
	}
	<-uv.started

	stopService(svc)

	got, err := st.AnalysisInfo(a.Project.ID, info.ID)
	if err != nil {
		t.Fatalf("AnalysisInfo: %v", err)
	}
	if got.State != store.Interrupted || got.Failure != nil {
		t.Errorf("state = %q, failure = %+v, want interrupted with no failure cause", got.State, got.Failure)
	}
}

func TestACancelledRunningAnalysisStillReadsCancelled(t *testing.T) {
	pnpm := &stalledPnpm{started: make(chan struct{})}
	svc, st, project := newRunningService(t, pnpm)
	info, err := svc.QueueAnalysis(project.ID)
	if err != nil {
		t.Fatalf("QueueAnalysis: %v", err)
	}
	<-pnpm.started

	if _, err := svc.Cancel(project.ID, "analysis", info.ID); err != nil {
		t.Fatalf("Cancel: %v", err)
	}
	waitForTerminal(t, svc, project.ID, "analysis", info.ID)

	got, err := st.AnalysisInfo(project.ID, info.ID)
	if err != nil {
		t.Fatalf("AnalysisInfo: %v", err)
	}
	if got.State != store.Cancelled {
		t.Errorf("state = %q, want cancelled", got.State)
	}
}

func TestAFailedStepStillReadsFailedWithItsCause(t *testing.T) {
	svc, st, project := newRunningService(t, brokenPnpm{})
	info, err := svc.QueueAnalysis(project.ID)
	if err != nil {
		t.Fatalf("QueueAnalysis: %v", err)
	}
	waitForTerminal(t, svc, project.ID, "analysis", info.ID)
	stopService(svc)

	got, err := st.AnalysisInfo(project.ID, info.ID)
	if err != nil {
		t.Fatalf("AnalysisInfo: %v", err)
	}
	if got.State != store.Failed {
		t.Errorf("state = %q, want failed", got.State)
	}
	if got.Failure == nil || !strings.Contains(got.Failure.Message, "exit status 137") {
		t.Errorf("Failure = %+v, want the failed step and its cause", got.Failure)
	}
}

func TestQueueCloseEndsTheRunningJobInterrupted(t *testing.T) {
	cases := []struct {
		name string
		end  func(ctx context.Context) error
		want store.State
	}{
		{"a job that returns the cancel", func(ctx context.Context) error { return fmt.Errorf("step: %w", ctx.Err()) }, store.Interrupted},
		{"a job that returns the cause", context.Cause, store.Interrupted},
		{"a job that fails for its own reason", func(context.Context) error { return errors.New("disk full") }, store.Failed},
		{"a job that finishes", func(context.Context) error { return nil }, store.Done},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			q := NewQueue(testLogger())
			var mu sync.Mutex
			var finalized []store.State
			q.SetFinalizer(func(info FinalizeInfo) error {
				mu.Lock()
				defer mu.Unlock()
				finalized = append(finalized, info.State)
				return nil
			})
			job := &fakeJob{kind: "fake", started: make(chan struct{}), run: func(ctx context.Context, _ func(Event)) error {
				<-ctx.Done()
				return tc.end(ctx)
			}}
			if _, err := q.Submit(job); err != nil {
				t.Fatalf("Submit: %v", err)
			}
			<-job.started

			q.Close()

			mu.Lock()
			defer mu.Unlock()
			if len(finalized) != 1 || finalized[0] != tc.want {
				t.Errorf("finalized states = %v, want [%s]", finalized, tc.want)
			}
		})
	}
}

func TestAServerStopMarksARunningExportInterrupted(t *testing.T) {
	svc, st := newTestService(t)
	project := mustCreateProject(t, st)
	pending, err := st.NewDir("exports", project.ID)
	if err != nil {
		t.Fatalf("NewDir: %v", err)
	}
	const analysisID = "20260917T101502Z"
	sel := map[string][]string{"widgets": {"1.1.0"}}
	run := func(ctx context.Context, _ func(Event)) error {
		<-ctx.Done()
		// As Export.failed records a run its context ended.
		status := exportStatusFile{State: store.Cancelled, AnalysisID: analysisID, Steps: []stepRecord{{Name: "download", State: string(store.Cancelled)}}, Selection: sel}
		if err := st.WriteJSON(filepath.Join(pending.Path(), "status.json"), status); err != nil {
			t.Errorf("WriteJSON: %v", err)
		}
		return ctx.Err()
	}
	job := storeIDJob{fakeJob: &fakeJob{kind: "export", started: make(chan struct{}), run: run}, id: pending.ID()}
	if _, err := svc.queue.SubmitWith(job, func(queueID string) {
		svc.track(queueID, "export", project.ID, analysisID, pending)
	}); err != nil {
		t.Fatalf("Submit(export): %v", err)
	}
	<-job.started

	stopService(svc)

	info, err := st.ExportInfo(project.ID, pending.ID())
	if err != nil {
		t.Fatalf("ExportInfo: %v", err)
	}
	if info.State != store.Interrupted || info.Failure != nil {
		t.Errorf("state = %q, failure = %+v, want interrupted with no failure cause", info.State, info.Failure)
	}
	// Start again seals the selection the run was asked for.
	if !reflect.DeepEqual(info.Selection, sel) {
		t.Errorf("selection = %v, want %v kept through the interrupt", info.Selection, sel)
	}
}
