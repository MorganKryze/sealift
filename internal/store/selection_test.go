package store

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// selectionKey is a key as the job service builds one: 64 lowercase hex
// digits.
func selectionKey(c byte) string { return strings.Repeat(string(c), 64) }

// committedAnalysis makes a committed analysis directory of proj-1.
func committedAnalysis(t *testing.T, s *Store, id string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(s.Root(), "projects", "proj-1", "analyses", id), dirMode); err != nil {
		t.Fatal(err)
	}
}

func TestWriteSelectionWritesTheRecordWholeBeforeItsResolveStarts(t *testing.T) {
	s := openTestStore(t)
	committedAnalysis(t, s, "20261204T100000Z")
	started := time.Date(2026, 12, 4, 10, 1, 0, 0, time.UTC)
	info := SelectionInfo{Key: selectionKey('a'), Selection: map[string]string{"urllib3": "2.2.3"}, State: SelectionRunning, Started: started}
	if err := s.WriteSelection("proj-1", "20261204T100000Z", info); err != nil {
		t.Fatalf("WriteSelection: %v", err)
	}
	got, err := s.Selection("proj-1", "20261204T100000Z", info.Key)
	if err != nil {
		t.Fatalf("Selection: %v", err)
	}
	if got.Key != info.Key || got.State != SelectionRunning || got.Selection["urllib3"] != "2.2.3" || !got.Started.Equal(started) || got.Ended != nil {
		t.Errorf("read back %+v, want the running record as written", got)
	}
	entries, err := os.ReadDir(filepath.Join(s.Root(), "projects", "proj-1", "selections", "20261204T100000Z", info.Key))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "selection.json" {
		t.Errorf("the set's directory holds %v, want selection.json alone and no temporary file", entries)
	}
}

func TestSelectionReadsBackTheSetItKept(t *testing.T) {
	s := openTestStore(t)
	committedAnalysis(t, s, "20261204T100000Z")
	key := selectionKey('b')
	set := []map[string]string{{"name": "urllib3", "version": "2.2.3"}}
	if err := s.WriteSelectionSet("proj-1", "20261204T100000Z", key, set); err != nil {
		t.Fatalf("WriteSelectionSet: %v", err)
	}
	f, err := s.SelectionSet("proj-1", "20261204T100000Z", key)
	if err != nil {
		t.Fatalf("SelectionSet: %v", err)
	}
	defer f.Close()
	data, err := io.ReadAll(f)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"version": "2.2.3"`) {
		t.Errorf("pip-set.json = %s, want the set written", data)
	}
	if _, err := s.SelectionSet("proj-1", "20261204T100000Z", selectionKey('c')); !errors.Is(err, ErrNotFound) {
		t.Errorf("a set never kept: err = %v, want ErrNotFound", err)
	}
}

func TestSelectionsListsTheSetsOfOneAnalysisOnly(t *testing.T) {
	s := openTestStore(t)
	for _, id := range []string{"20261204T100000Z", "20261204T110000Z"} {
		committedAnalysis(t, s, id)
	}
	at := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	for i, w := range []struct {
		analysis string
		key      byte
	}{{"20261204T100000Z", 'b'}, {"20261204T100000Z", 'a'}, {"20261204T110000Z", 'c'}} {
		info := SelectionInfo{Key: selectionKey(w.key), Selection: map[string]string{}, State: SelectionResolved, Started: at.Add(time.Duration(i) * time.Minute)}
		if err := s.WriteSelection("proj-1", w.analysis, info); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.Selections("proj-1", "20261204T100000Z")
	if err != nil {
		t.Fatalf("Selections: %v", err)
	}
	if len(got) != 2 || got[0].Key != selectionKey('b') || got[1].Key != selectionKey('a') {
		t.Errorf("listed %+v, want the two sets of the first analysis, oldest first", got)
	}
	none, err := s.Selections("proj-1", "20261204T120000Z")
	if err != nil || len(none) != 0 {
		t.Errorf("an analysis with no set: %+v, %v; want none and no error", none, err)
	}
}

func TestDeleteAnalysisRemovesItsSets(t *testing.T) {
	s := openTestStore(t)
	committedAnalysis(t, s, "20261204T100000Z")
	committedAnalysis(t, s, "20261204T110000Z")
	for _, id := range []string{"20261204T100000Z", "20261204T110000Z"} {
		if err := s.WriteSelection("proj-1", id, SelectionInfo{Key: selectionKey('a'), State: SelectionResolved}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.DeleteAnalysis("proj-1", "20261204T100000Z"); err != nil {
		t.Fatalf("DeleteAnalysis: %v", err)
	}
	if _, err := os.Stat(filepath.Join(s.Root(), "projects", "proj-1", "selections", "20261204T100000Z")); !os.IsNotExist(err) {
		t.Errorf("the deleted analysis's sets: stat err = %v, want them gone", err)
	}
	if _, err := s.Selection("proj-1", "20261204T110000Z", selectionKey('a')); err != nil {
		t.Errorf("the other analysis's set: %v, want it kept", err)
	}
}

func TestWriteSelectionRefusesAnAnalysisThatDoesNotExistOrAKeyThatLeavesItsDirectory(t *testing.T) {
	s := openTestStore(t)
	committedAnalysis(t, s, "20261204T100000Z")
	if err := s.WriteSelection("proj-1", "20261204T090000Z", SelectionInfo{Key: selectionKey('a')}); !errors.Is(err, ErrNotFound) {
		t.Errorf("no such analysis: err = %v, want ErrNotFound", err)
	}
	if err := s.WriteSelection("proj-1", "20261204T100000Z", SelectionInfo{Key: "../x"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("a key with ..: err = %v, want ErrNotFound", err)
	}
}

// The tools account can write every directory under projects/. A link at
// any directory of a set's path, to another project or out of the data
// volume, must carry no read, write, sweep or removal to its target.
func TestSelectionsRefuseALinkInTheSetsPath(t *testing.T) {
	const aid = "20261204T100000Z"
	key := selectionKey('c')
	full := filepath.Join("selections", aid, key)
	for _, at := range []string{"selections", filepath.Join("selections", aid), full} {
		for _, target := range []string{"outside the volume", "another project"} {
			t.Run(at+" to "+target, func(t *testing.T) {
				s := openTestStore(t)
				committedAnalysis(t, s, aid)
				linked := t.TempDir()
				if target == "another project" {
					linked = filepath.Join(s.Root(), "projects", "proj-2", "notes")
				}
				rest, err := filepath.Rel(at, full)
				if err != nil {
					t.Fatal(err)
				}
				planted := filepath.Join(linked, rest)
				record := []byte(`{"key":"` + key + `","state":"running"}`)
				if err := os.MkdirAll(planted, dirMode); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(planted, "selection.json"), record, fileMode); err != nil {
					t.Fatal(err)
				}
				link := filepath.Join(s.Root(), "projects", "proj-1", at)
				if err := os.MkdirAll(filepath.Dir(link), dirMode); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(linked, link); err != nil {
					t.Fatal(err)
				}

				info := SelectionInfo{Key: key, Selection: map[string]string{"zipp": "3.19.2"}, State: SelectionResolved}
				if err := s.WriteSelection("proj-1", aid, info); err == nil {
					t.Error("WriteSelection through the link succeeded, want a refusal")
				}
				if err := s.WriteSelectionSet("proj-1", aid, key, []string{}); err == nil {
					t.Error("WriteSelectionSet through the link succeeded, want a refusal")
				}
				if got, err := s.Selection("proj-1", aid, key); err == nil {
					t.Errorf("Selection read %+v through the link, want a refusal", got)
				}
				if got, err := s.Selections("proj-1", aid); err == nil && len(got) != 0 {
					t.Errorf("Selections listed %+v through the link, want none", got)
				}
				if n, err := s.MarkRunningInterrupted(); n != 0 || err != nil {
					t.Errorf("the sweep changed %d files (err %v) through the link, want none", n, err)
				}
				_ = s.DeleteAnalysis("proj-1", aid)

				got, err := os.ReadFile(filepath.Join(planted, "selection.json"))
				if err != nil || string(got) != string(record) {
					t.Errorf("the link's target holds %q (err %v), want %q untouched", got, err, record)
				}
				if _, err := os.Stat(filepath.Join(planted, "pip-set.json")); !os.IsNotExist(err) {
					t.Errorf("a set was written through the link: stat err = %v", err)
				}
			})
		}
	}
}

// A delete that removed the analysis and then failed on its sets leaves
// them for the next delete to remove.
func TestDeleteAnalysisRemovesTheSetsOfAnAnalysisAlreadyGone(t *testing.T) {
	s := openTestStore(t)
	const aid = "20261204T100000Z"
	committedAnalysis(t, s, aid)
	if err := s.WriteSelection("proj-1", aid, SelectionInfo{Key: selectionKey('a'), State: SelectionResolved}); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(s.Root(), "projects", "proj-1", "analyses", aid)); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteAnalysis("proj-1", aid); !errors.Is(err, ErrNotFound) {
		t.Errorf("DeleteAnalysis of an analysis already gone: %v, want ErrNotFound", err)
	}
	if _, err := os.Stat(filepath.Join(s.Root(), "projects", "proj-1", "selections", aid)); !os.IsNotExist(err) {
		t.Errorf("the gone analysis's sets: stat err = %v, want them removed", err)
	}
}

// The projects root alone follows a link that stays in its own directory,
// so the set's path refuses that one as well.
func TestWriteSelectionRefusesALinkThatStaysInItsProject(t *testing.T) {
	s := openTestStore(t)
	const aid = "20261204T100000Z"
	committedAnalysis(t, s, aid)
	project := filepath.Join(s.Root(), "projects", "proj-1")
	if err := os.Mkdir(filepath.Join(project, "notes"), dirMode); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("notes", filepath.Join(project, "selections")); err != nil {
		t.Fatal(err)
	}
	if err := s.WriteSelection("proj-1", aid, SelectionInfo{Key: selectionKey('d'), State: SelectionRunning}); err == nil {
		t.Error("WriteSelection through selections -> notes succeeded, want a refusal")
	}
	if entries, err := os.ReadDir(filepath.Join(project, "notes")); err != nil || len(entries) != 0 {
		t.Errorf("notes/ holds %v (err %v), want it empty", entries, err)
	}
}

func TestWriteSelectionHoldsOffADeleteOfItsAnalysisUntilItEnds(t *testing.T) {
	s := openTestStore(t)
	const aid = "20261204T100000Z"
	committedAnalysis(t, s, aid)
	deleted := make(chan error, 1)
	s.afterSetCheck = func() {
		s.afterSetCheck = nil
		go func() { deleted <- s.DeleteAnalysis("proj-1", aid) }()
		// The delete waits for the write; past this wait, the write goes on
		// whatever the delete did.
		select {
		case err := <-deleted:
			deleted <- err
		case <-time.After(200 * time.Millisecond):
		}
	}
	err := s.WriteSelection("proj-1", aid, SelectionInfo{Key: selectionKey('e'), State: SelectionRunning})
	if err != nil {
		t.Fatalf("WriteSelection: %v", err)
	}
	if err := <-deleted; err != nil {
		t.Fatalf("DeleteAnalysis: %v", err)
	}
	if _, err := os.Stat(filepath.Join(s.Root(), "projects", "proj-1", "selections", aid)); !os.IsNotExist(err) {
		t.Errorf("the deleted analysis's sets: stat err = %v, want none left", err)
	}
}

func TestWriteSelectionAfterItsProjectsDeleteFindsNothing(t *testing.T) {
	s := openTestStore(t)
	const aid = "20261204T100000Z"
	committedAnalysis(t, s, aid)
	if err := s.DeleteProjectUnguarded("proj-1"); err != nil {
		t.Fatal(err)
	}
	err := s.WriteSelection("proj-1", aid, SelectionInfo{Key: selectionKey('f'), State: SelectionRunning})
	if !errors.Is(err, ErrNotFound) {
		t.Errorf("WriteSelection after the project's delete: err = %v, want ErrNotFound", err)
	}
	if _, err := os.Stat(filepath.Join(s.Root(), "projects", "proj-1")); !os.IsNotExist(err) {
		t.Errorf("projects/proj-1 after the write: stat err = %v, want none", err)
	}
}

func TestSelectionRefusesALinkAtTheRecordOrTheSet(t *testing.T) {
	s := openTestStore(t)
	const aid = "20261204T100000Z"
	committedAnalysis(t, s, aid)
	key := selectionKey('a')
	if err := s.WriteSelection("proj-1", aid, SelectionInfo{Key: key, State: SelectionResolved}); err != nil {
		t.Fatal(err)
	}
	if err := s.WriteSelectionSet("proj-1", aid, key, map[string]any{"packages": []any{}}); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(s.Root(), "projects", "proj-1", "selections", aid, key)
	for _, name := range []string{"selection.json", "pip-set.json"} {
		if err := os.Rename(filepath.Join(dir, name), filepath.Join(dir, "kept-"+name)); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("kept-"+name, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.Selection("proj-1", aid, key); !errors.Is(err, errFileLinked) {
		t.Errorf("Selection through a link at selection.json: err = %v, want the link refused", err)
	}
	if f, err := s.SelectionSet("proj-1", aid, key); !errors.Is(err, errFileLinked) {
		if f != nil {
			_ = f.Close()
		}
		t.Errorf("SelectionSet through a link at pip-set.json: err = %v, want the link refused", err)
	}
}

// The resolve writes a set's record running, then its packages, then the
// record again, each through a rename; a GET reads them meanwhile. Every
// read sees one whole version of each file.
func TestSelectionReadsAWholeRecordWhileItsResolveRewritesIt(t *testing.T) {
	s := openTestStore(t)
	const aid = "20261204T100000Z"
	committedAnalysis(t, s, aid)
	key := selectionKey('d')
	running := SelectionInfo{Key: key, Selection: map[string]string{"urllib3": "2.2.3"}, State: SelectionRunning}
	resolved := running
	resolved.State = SelectionResolved
	if err := s.WriteSelection("proj-1", aid, running); err != nil {
		t.Fatal(err)
	}
	set := map[string]any{"packages": []map[string]string{{"name": "urllib3", "version": "2.2.3"}}}
	if err := s.WriteSelectionSet("proj-1", aid, key, set); err != nil {
		t.Fatal(err)
	}

	var done atomic.Bool
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 4 {
		wg.Go(func() {
			for !done.Load() {
				info, err := s.Selection("proj-1", aid, key)
				if err == nil && info.State != SelectionRunning && info.State != SelectionResolved {
					err = errors.New("state " + string(info.State))
				}
				if err != nil {
					errs <- err
					return
				}
				f, err := s.SelectionSet("proj-1", aid, key)
				if err != nil {
					errs <- err
					return
				}
				_ = f.Close()
			}
		})
	}
	defer func() { done.Store(true); wg.Wait() }()
	for range 30 {
		if err := s.WriteSelection("proj-1", aid, running); err != nil {
			t.Fatal(err)
		}
		if err := s.WriteSelectionSet("proj-1", aid, key, set); err != nil {
			t.Fatal(err)
		}
		if err := s.WriteSelection("proj-1", aid, resolved); err != nil {
			t.Fatal(err)
		}
	}
	done.Store(true)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("a read during the resolve's writes: %v", err)
	}
}

// replaceRecord renames a new record of state onto the kept set's
// selection.json, as a writer does.
func replaceRecord(t *testing.T, dir string, key string, state SelectionState) {
	t.Helper()
	data := []byte(`{"key":"` + key + `","state":"` + string(state) + `"}`)
	tmp := filepath.Join(dir, "next.json")
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, filepath.Join(dir, "selection.json")); err != nil {
		t.Fatal(err)
	}
}

// keptRecord writes a running record for one set and returns its
// directory.
func keptRecord(t *testing.T, s *Store, aid, key string) string {
	t.Helper()
	committedAnalysis(t, s, aid)
	if err := s.WriteSelection("proj-1", aid, SelectionInfo{Key: key, State: SelectionRunning}); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(s.Root(), "projects", "proj-1", "selections", aid, key)
}

func TestSelectionReadsTheNewRecordWhenARenameLandsDuringItsOpen(t *testing.T) {
	s := openTestStore(t)
	const aid = "20261204T100000Z"
	key := selectionKey('e')
	dir := keptRecord(t, s, aid, key)
	afterOpenIn = func(string) {
		afterOpenIn = nil
		replaceRecord(t, dir, key, SelectionResolved)
	}
	t.Cleanup(func() { afterOpenIn = nil })
	info, err := s.Selection("proj-1", aid, key)
	if err != nil {
		t.Fatal(err)
	}
	if info.State != SelectionResolved {
		t.Errorf("state = %q, want the record renamed in during the open, %q", info.State, SelectionResolved)
	}
}

func TestSelectionFailsWithoutNotFoundWhenEveryOpenMeetsARename(t *testing.T) {
	s := openTestStore(t)
	const aid = "20261204T100000Z"
	key := selectionKey('f')
	dir := keptRecord(t, s, aid, key)
	calls := 0
	afterOpenIn = func(string) {
		calls++
		replaceRecord(t, dir, key, SelectionResolved)
	}
	t.Cleanup(func() { afterOpenIn = nil })
	_, err := s.Selection("proj-1", aid, key)
	if err == nil || errors.Is(err, ErrNotFound) || errors.Is(err, fs.ErrNotExist) {
		t.Errorf("err = %v, want a plain error: the set exists", err)
	}
	if calls != openTries {
		t.Errorf("opens = %d, want %d", calls, openTries)
	}
}

func TestSelectionRefusesADirectoryThatTookTheRecordsNameDuringItsOpen(t *testing.T) {
	s := openTestStore(t)
	const aid = "20261204T100000Z"
	key := selectionKey('g')
	dir := keptRecord(t, s, aid, key)
	calls := 0
	afterOpenIn = func(string) {
		calls++
		path := filepath.Join(dir, "selection.json")
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { afterOpenIn = nil })
	_, err := s.Selection("proj-1", aid, key)
	if !errors.Is(err, errNotRegular) {
		t.Errorf("err = %v, want the directory refused", err)
	}
	if calls != 1 {
		t.Errorf("opens = %d, want 1: a directory is refused, not opened again", calls)
	}
}
