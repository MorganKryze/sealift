package store

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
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
