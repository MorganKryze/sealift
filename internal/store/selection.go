package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strings"
	"syscall"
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
	// Conflict is set on a failed set whose pins uv cannot install
	// together; absent for a failure another try may pass.
	Conflict bool       `json:"conflict,omitempty"`
	Started  time.Time  `json:"started"`
	Ended    *time.Time `json:"ended,omitempty"`
}

const (
	selectionFile = "selection.json"
	selectionSet  = "pip-set.json"
)

// errLinked refuses a link where a kept set's path needs a directory.
var errLinked = errors.New("a link stands where a directory belongs")

// errFileLinked refuses a link at a kept set's record or package list.
var errFileLinked = errors.New("a link stands where a file belongs")

// errNotRegular refuses an entry other than a regular file at a kept
// set's file.
var errNotRegular = errors.New("not a regular file")

// openDir opens name, one directory in parent, as a root of its own, and
// makes it first when create is set. The tools account can write every
// directory under projects/, and a link followed there would carry a read,
// a write or a removal to another project or out of the data volume, so a
// link is refused wherever it stands, even one that stays inside parent.
func openDir(parent *os.Root, name string, create bool) (*os.Root, error) {
	if create {
		if err := parent.Mkdir(name, dirMode); err != nil && !errors.Is(err, fs.ErrExist) {
			return nil, err
		}
	}
	dir, err := parent.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	opened, err := dir.Stat(".")
	var found fs.FileInfo
	if err == nil {
		found, err = parent.Lstat(name)
	}
	if err == nil && !os.SameFile(opened, found) {
		err = fmt.Errorf("%s: %w", name, errLinked)
	}
	if err != nil {
		_ = dir.Close()
		return nil, err
	}
	return dir, nil
}

// openDirs opens the directories names under parent one at a time
// through openDir. The caller closes what it returns; parent stays open.
func openDirs(parent *os.Root, create bool, names ...string) (*os.Root, error) {
	dir := parent
	for _, name := range names {
		next, err := openDir(dir, name, create)
		if dir != parent {
			_ = dir.Close()
		}
		if err != nil {
			return nil, err
		}
		dir = next
	}
	return dir, nil
}

// readIn reads name in dir, refusing a link, anything but a regular file
// and a file above storedFileLimit.
func readIn(dir *os.Root, name string) ([]byte, error) {
	f, err := openIn(dir, name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	return readOpened(f, st, name, storedFileLimit)
}

// openTries bounds the opens of one file a rename can cut short. A job
// writes its record a few times, seconds apart, so the last open meets a
// rename only when a writer replaces the file in a loop.
const openTries = 3

// afterOpenIn is a test's hook between openIn's open of name and its look
// at the entry there.
var afterOpenIn func(name string)

// openIn opens name in dir for reading, refusing a link. The root follows
// a link that stays in dir, so the file opened is compared with the entry
// at name: a link there is refused, as is anything else but a regular
// file. A regular file other than the one opened is a writer's rename
// between the two looks, so the open runs again and reads the new version
// whole. O_NONBLOCK keeps a FIFO from holding the open until a type check
// refuses it.
func openIn(dir *os.Root, name string) (*os.File, error) {
	for range openTries {
		f, err := dir.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
		if err != nil {
			return nil, err
		}
		if afterOpenIn != nil {
			afterOpenIn(name)
		}
		opened, err := f.Stat()
		var found fs.FileInfo
		if err == nil {
			found, err = dir.Lstat(name)
		}
		switch {
		case err != nil:
		case os.SameFile(opened, found):
			return f, nil
		case found.Mode()&fs.ModeSymlink != 0:
			err = fmt.Errorf("%s: %w", name, errFileLinked)
		case !found.Mode().IsRegular():
			err = fmt.Errorf("%s: %w", name, errNotRegular)
		}
		_ = f.Close()
		if err != nil {
			return nil, err
		}
	}
	return nil, fmt.Errorf("%s was replaced on each of %d opens", name, openTries)
}

// setDir opens projects/<projectID>/selections/<analysisID>/<key>, each id
// checked, ErrNotFound when it does not exist.
func (s *Store) setDir(projectID, analysisID, key string) (*os.Root, error) {
	for _, id := range []string{projectID, analysisID, key} {
		if err := validID(id); err != nil {
			return nil, err
		}
	}
	dir, err := openDirs(s.projects, false, projectID, "selections", analysisID, key)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: open the kept set %s: %w", key, err)
	}
	return dir, nil
}

// Selection reads the record of one kept set, ErrNotFound when there is
// none.
func (s *Store) Selection(projectID, analysisID, key string) (SelectionInfo, error) {
	dir, err := s.setDir(projectID, analysisID, key)
	if err != nil {
		return SelectionInfo{}, err
	}
	defer dir.Close()
	data, err := readIn(dir, selectionFile)
	if errors.Is(err, fs.ErrNotExist) {
		return SelectionInfo{}, ErrNotFound
	}
	var info SelectionInfo
	if err == nil {
		err = json.Unmarshal(data, &info)
	}
	if err != nil {
		return SelectionInfo{}, fmt.Errorf("store: read the kept set %s: %w", key, err)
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
	dir, err := openDirs(s.projects, false, projectID, "selections", analysisID)
	if errors.Is(err, fs.ErrNotExist) {
		return []SelectionInfo{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("store: list the kept sets: %w", err)
	}
	out := []SelectionInfo{}
	for _, key := range dirNames(dir) {
		info, err := s.Selection(projectID, analysisID, key)
		if err != nil {
			continue
		}
		out = append(out, info)
	}
	_ = dir.Close()
	slices.SortFunc(out, func(a, b SelectionInfo) int {
		if c := a.Started.Compare(b.Started); c != 0 {
			return c
		}
		return strings.Compare(a.Key, b.Key)
	})
	return out, nil
}

// dirNames lists the directories in dir whose names are valid ids. A link
// lists as a link, so it is left out.
func dirNames(dir *os.Root) []string {
	d, err := dir.Open(".")
	if err != nil {
		return nil
	}
	defer d.Close()
	entries, err := d.ReadDir(-1)
	if err != nil {
		return nil
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() && validID(e.Name()) == nil {
			names = append(names, e.Name())
		}
	}
	return names
}

// WriteSelection writes the record of a kept set whole, through a
// temporary file and a rename, beside a committed analysis.
func (s *Store) WriteSelection(projectID, analysisID string, info SelectionInfo) error {
	return s.writeInSet(projectID, analysisID, info.Key, selectionFile, info)
}

// WriteSelectionSet writes a kept set's packages whole, as pip-set.json.
func (s *Store) WriteSelectionSet(projectID, analysisID, key string, set any) error {
	return s.writeInSet(projectID, analysisID, key, selectionSet, set)
}

// writeInSet writes v as name in a set's directory, made first, and
// ErrNotFound when the set's analysis is not committed: a set never
// outlives the analysis it was chosen from. setsMu keeps a delete of the
// analysis from running between the check and the write, and the project
// is opened, never made, so a write after its delete finds nothing.
func (s *Store) writeInSet(projectID, analysisID, key, name string, v any) error {
	for _, id := range []string{projectID, analysisID, key} {
		if err := validID(id); err != nil {
			return err
		}
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("store: marshal %s: %w", name, err)
	}
	s.setsMu.Lock()
	defer s.setsMu.Unlock()
	project, err := openDirs(s.projects, false, projectID)
	if err != nil {
		return fmt.Errorf("%w: no project %s: %w", ErrNotFound, projectID, err)
	}
	defer project.Close()
	analyses, err := openDirs(project, false, "analyses", analysisID)
	if err != nil {
		return fmt.Errorf("%w: no analysis %s: %w", ErrNotFound, analysisID, err)
	}
	_ = analyses.Close()
	if s.afterSetCheck != nil {
		s.afterSetCheck()
	}
	dir, err := openDirs(project, true, "selections", analysisID, key)
	if err != nil {
		return fmt.Errorf("store: create the set's directory: %w", err)
	}
	defer dir.Close()
	return atomicWriteIn(dir, name, data, fileMode)
}

// SelectionSet opens a kept set's pip-set.json, ErrNotFound when the set
// has none.
func (s *Store) SelectionSet(projectID, analysisID, key string) (*os.File, error) {
	dir, err := s.setDir(projectID, analysisID, key)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	f, err := openIn(dir, selectionSet)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: open the kept set %s: %w", key, err)
	}
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("store: the kept set %s is not a regular file", key)
	}
	return f, nil
}

// deleteSelections removes every set kept for an analysis. RemoveAll
// removes a link it finds as a link, and selections/ is opened refusing
// one, so nothing outside the project's sets goes.
func (s *Store) deleteSelections(projectID, analysisID string) error {
	sets, err := openDirs(s.projects, false, projectID, "selections")
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err == nil {
		err = sets.RemoveAll(analysisID)
		_ = sets.Close()
	}
	if err != nil {
		return fmt.Errorf("store: delete the kept sets: %w", err)
	}
	return nil
}
