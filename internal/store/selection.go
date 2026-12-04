package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// SelectionState is where the resolve of a chosen set stands.
type SelectionState string

// The states of a chosen set. The startup sweep marks a running one
// interrupted, as it does an analysis.
const (
	SelectionRunning     SelectionState = SelectionState(Running)
	SelectionResolved    SelectionState = "resolved"
	SelectionFailed      SelectionState = "failed"
	SelectionInterrupted SelectionState = SelectionState(Interrupted)
)

// SelectionInfo is the record of a set a review's choices resolved,
// kept beside its analysis under its key.
type SelectionInfo struct {
	Key       string            `json:"key"`
	Selection map[string]string `json:"selection"`
	State     SelectionState    `json:"state"`
	Cause     string            `json:"cause,omitempty"`
	Pins      []string          `json:"pins,omitempty"` // the pins uv's cause names
	Started   time.Time         `json:"started"`
	Ended     *time.Time        `json:"ended,omitempty"`
}

const (
	selectionFile = "selection.json"
	selectionSet  = "pip-set.json"
)

// selectionDir is projects/<projectID>/selections/<analysisID>/<key>, each
// part checked: the sets live beside the analysis, which never changes.
func (s *Store) selectionDir(projectID, analysisID, key string) (string, error) {
	for _, id := range []string{projectID, analysisID, key} {
		if err := validID(id); err != nil {
			return "", err
		}
	}
	return filepath.Join(s.root, "projects", projectID, "selections", analysisID, key), nil
}

// Selection reads the record of one kept set, ErrNotFound when there is
// none.
func (s *Store) Selection(projectID, analysisID, key string) (SelectionInfo, error) {
	dir, err := s.selectionDir(projectID, analysisID, key)
	if err != nil {
		return SelectionInfo{}, err
	}
	var info SelectionInfo
	if err := readJSONFile(filepath.Join(dir, selectionFile), &info); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return SelectionInfo{}, ErrNotFound
		}
		return SelectionInfo{}, err
	}
	return info, nil
}

// Selections reads the records of every set kept for one analysis, oldest
// first, ties by key. A record that does not read is left out.
func (s *Store) Selections(projectID, analysisID string) ([]SelectionInfo, error) {
	for _, id := range []string{projectID, analysisID} {
		if err := validID(id); err != nil {
			return nil, err
		}
	}
	entries, err := os.ReadDir(filepath.Join(s.root, "projects", projectID, "selections", analysisID))
	if errors.Is(err, os.ErrNotExist) {
		return []SelectionInfo{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("store: list the kept sets: %w", err)
	}
	out := []SelectionInfo{}
	for _, e := range entries {
		if !e.IsDir() || validID(e.Name()) != nil {
			continue
		}
		info, err := s.Selection(projectID, analysisID, e.Name())
		if err != nil {
			continue
		}
		out = append(out, info)
	}
	slices.SortFunc(out, func(a, b SelectionInfo) int {
		if c := a.Started.Compare(b.Started); c != 0 {
			return c
		}
		return strings.Compare(a.Key, b.Key)
	})
	return out, nil
}

// WriteSelection writes the record of a kept set whole, through a
// temporary file and a rename, beside a committed analysis.
func (s *Store) WriteSelection(projectID, analysisID string, info SelectionInfo) error {
	dir, err := s.newSelectionDir(projectID, analysisID, info.Key)
	if err != nil {
		return err
	}
	return writeJSONFile(filepath.Join(dir, selectionFile), info, fileMode)
}

// WriteSelectionSet writes a kept set's packages whole, as pip-set.json.
func (s *Store) WriteSelectionSet(projectID, analysisID, key string, set any) error {
	dir, err := s.newSelectionDir(projectID, analysisID, key)
	if err != nil {
		return err
	}
	return writeJSONFile(filepath.Join(dir, selectionSet), set, fileMode)
}

// newSelectionDir makes a set's directory, ErrNotFound when its analysis
// is not committed: a set never outlives the analysis it was chosen from.
func (s *Store) newSelectionDir(projectID, analysisID, key string) (string, error) {
	dir, err := s.selectionDir(projectID, analysisID, key)
	if err != nil {
		return "", err
	}
	if st, err := os.Stat(filepath.Join(s.root, "projects", projectID, "analyses", analysisID)); err != nil || !st.IsDir() {
		return "", fmt.Errorf("%w: no analysis %s", ErrNotFound, analysisID)
	}
	if err := os.MkdirAll(dir, dirMode); err != nil {
		return "", fmt.Errorf("store: create the set's directory: %w", err)
	}
	return dir, nil
}

// SelectionSet opens a kept set's pip-set.json, ErrNotFound when the set
// has none.
func (s *Store) SelectionSet(projectID, analysisID, key string) (*os.File, error) {
	if _, err := s.selectionDir(projectID, analysisID, key); err != nil {
		return nil, err
	}
	return s.openProjectFile(filepath.Join(projectID, "selections", analysisID, key, selectionSet))
}

// deleteSelections removes every set kept for an analysis.
func (s *Store) deleteSelections(projectID, analysisID string) error {
	dir := filepath.Join(s.root, "projects", projectID, "selections", analysisID)
	if err := os.RemoveAll(dir); err != nil {
		return fmt.Errorf("store: delete the kept sets: %w", err)
	}
	return nil
}
