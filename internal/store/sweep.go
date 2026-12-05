package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
)

// runningJSON, queuedJSON and interruptedJSON are the State constants as
// they appear in a status.json's "state" field, so the sweep can compare and
// rewrite them without importing the status schema internal/jobs owns.
var (
	runningJSON     = jsonString(Running)
	queuedJSON      = jsonString(Queued)
	interruptedJSON = jsonString(Interrupted)
)

func jsonString(s State) string {
	b, err := json.Marshal(s)
	if err != nil {
		panic("store: State failed to marshal: " + err.Error()) // a string type cannot fail here.
	}
	return string(b)
}

// MarkRunningInterrupted is the startup sweep: every analyses/<id> or
// exports/<id> status.json, and every kept set's selection.json, still in
// state running belongs to a job the previous process never finished, so
// it moves to state interrupted. It returns how many files it changed.
func (s *Store) MarkRunningInterrupted() (int, error) {
	pattern := filepath.Join(s.root, "projects", "*", "*", "*", "status.json")
	matches, err := filepath.Glob(pattern)
	if err != nil {
		return 0, fmt.Errorf("store: list status files: %w", err)
	}

	changed := s.markSetsInterrupted()
	for _, path := range matches {
		did, err := markIfRunning(path)
		if err != nil {
			// One damaged status.json must not stop the server from
			// starting, or from sweeping every other analysis and export
			// that is readable.
			slog.Warn("store: skipping a damaged status.json", "path", path, "error", err)
			continue
		}
		if did {
			changed++
		}
	}
	return changed, nil
}

// RemoveOrphanDirs settles every analyses/<id>.tmp or exports/<id>.tmp
// directory left under any project. A .tmp directory can only exist while
// its job is running: Analysis commits its own on every path, including
// failure and cancellation, before Run returns, and Export leaves one only
// for the queue's finalize hook to commit while the server is still up. A
// .tmp directory found at startup therefore belongs to a job the previous
// process never got to finish.
//
// An analysis .tmp whose status.json holds a state other than running was
// started and marked, so it is renamed to analyses/<id>, the commit the
// dead process never did, and shows as interrupted once
// MarkRunningInterrupted has run first. An analysis .tmp still queued never
// started: keepQueued marks it interrupted and never started, and it is
// renamed the same way, so the developer's request stays to start again;
// one whose rewrite fails stays a .tmp, still queued, for the next start.
// A .tmp still in state running is one MarkRunningInterrupted could not
// rewrite (a full disk, a directory it cannot write to): committing it
// would list a job that does not exist, so it is removed like an analysis
// .tmp with no or an unreadable status.json, every export .tmp and a
// directory whose rename fails. It returns how many it removed;
// a renamed directory is kept, so it does not count.
func (s *Store) RemoveOrphanDirs() (int, error) {
	// Only these two folders hold job directories. A wider glob would also
	// match a requirements file a pip project stores under a name ending
	// in .tmp.
	var matches []string
	for _, folder := range []string{"analyses", "exports"} {
		found, err := filepath.Glob(filepath.Join(s.root, "projects", "*", folder, "*.tmp"))
		if err != nil {
			return 0, fmt.Errorf("store: list orphan directories: %w", err)
		}
		matches = append(matches, found...)
	}

	removed := 0
	for _, dir := range matches {
		if filepath.Base(filepath.Dir(dir)) == "analyses" {
			switch settleAnalysis(dir) {
			case leave:
				continue
			case keep:
				final := strings.TrimSuffix(dir, ".tmp")
				err := os.Rename(dir, final)
				if err == nil {
					continue
				}
				slog.Warn("store: could not keep an interrupted analysis, removing it", "path", dir, "error", err)
			}
		}
		if err := os.RemoveAll(dir); err != nil {
			// One directory this process cannot remove (permissions, a
			// stray open file) must not stop the server from starting, or
			// from clearing every other orphan that is removable.
			slog.Warn("store: could not remove an orphan directory", "path", dir, "error", err)
			continue
		}
		removed++
	}
	return removed, nil
}

// settlement is what the sweep does with an analysis .tmp.
type settlement int

const (
	remove settlement = iota
	keep
	// leave is a queued analysis whose rewrite failed: still queued, it
	// cannot be committed, and the next start may rewrite it.
	leave
)

// settleAnalysis decides the analysis .tmp at dir: keep one that started and
// was marked, or one still queued that keepQueued rewrote.
func settleAnalysis(dir string) settlement {
	if settledAnalysis(dir) {
		return keep
	}
	kept, err := keepQueued(dir)
	var rewrite *rewriteError
	switch {
	case errors.As(err, &rewrite):
		slog.Warn("store: could not keep a queued analysis, leaving it for the next start", "path", dir, "error", err)
		return leave
	case err != nil:
		slog.Warn("store: could not keep a queued analysis, removing it", "path", dir, "error", err)
		return remove
	case kept:
		slog.Warn("store: kept an analysis a restart found still queued", "path", dir)
		return keep
	}
	return remove
}

// rewriteError is a queued analysis keepQueued read whole but could not
// write.
type rewriteError struct{ err error }

func (e *rewriteError) Error() string { return e.err.Error() }
func (e *rewriteError) Unwrap() error { return e.err }

// keepQueued rewrites dir's status.json from queued to interrupted and sets
// neverStarted, keeping every other field as it was, and creates an empty
// log.txt when the service had not written one yet. It reports false when
// the state is not queued.
func keepQueued(dir string) (bool, error) {
	path := filepath.Join(dir, "status.json")
	raw, err := ReadRegularFile(path, storedFileLimit)
	if err != nil {
		return false, fmt.Errorf("store: read %s: %w", path, err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return false, fmt.Errorf("store: unmarshal %s: %w", path, err)
	}
	if state, ok := fields["state"]; !ok || string(state) != queuedJSON {
		return false, nil
	}

	fields["state"] = json.RawMessage(interruptedJSON)
	fields["neverStarted"] = json.RawMessage("true")
	data, err := json.Marshal(fields)
	if err != nil {
		return false, fmt.Errorf("store: marshal %s: %w", path, err)
	}
	if err := createEmpty(filepath.Join(dir, "log.txt")); err != nil {
		return false, &rewriteError{err}
	}
	if err := atomicWriteFile(path, data, fileMode); err != nil {
		return false, &rewriteError{err}
	}
	return true, nil
}

// createEmpty creates an empty file at path unless a file is there. O_EXCL
// refuses a link put in its place, so nothing outside dir is written.
func createEmpty(path string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, fileMode)
	if errors.Is(err, fs.ErrExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("store: create %s: %w", path, err)
	}
	return f.Close()
}

// settledAnalysis reports whether dir holds a readable status.json whose
// state is no longer running: an analysis that started and was marked, safe
// to commit under its final name. A queued status.json is the one the
// service seeds before the job starts: committed as is, it would stay
// queued with nothing to run it, so keepQueued rewrites it first.
func settledAnalysis(dir string) bool {
	raw, err := ReadRegularFile(filepath.Join(dir, "status.json"), storedFileLimit)
	if err != nil {
		return false
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return false
	}
	state, ok := fields["state"]
	return ok && string(state) != runningJSON && string(state) != queuedJSON
}

// markSetsInterrupted is the sweep over the kept sets' selection.json. It
// walks projects/ a directory at a time through openDir, so a link at any
// directory of a set's path is skipped, and it returns how many it changed.
func (s *Store) markSetsInterrupted() int {
	changed := 0
	for _, projectID := range dirNames(s.projects) {
		sets, err := openDirs(s.projects, false, projectID, "selections")
		if err != nil {
			continue
		}
		for _, analysisID := range dirNames(sets) {
			analysis, err := openDirs(sets, false, analysisID)
			if err != nil {
				continue
			}
			for _, key := range dirNames(analysis) {
				dir, err := openDirs(analysis, false, key)
				if err != nil {
					continue
				}
				did, err := markIn(dir, selectionFile)
				_ = dir.Close()
				if err != nil {
					slog.Warn("store: skipping a damaged kept set", "project", projectID, "key", key, "error", err)
				}
				if did {
					changed++
				}
			}
			_ = analysis.Close()
		}
		_ = sets.Close()
	}
	return changed
}

// markIfRunning flips one status.json's "state" field to interrupted,
// leaving every other field untouched, and reports whether it did.
func markIfRunning(path string) (bool, error) {
	dir, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return false, fmt.Errorf("store: read %s: %w", path, err)
	}
	defer dir.Close()
	return markIn(dir, filepath.Base(path))
}

// markIn is markIfRunning for name in dir, a directory already open.
func markIn(dir *os.Root, name string) (bool, error) {
	path := filepath.Join(dir.Name(), name)
	raw, err := readIn(dir, name)
	if err != nil {
		return false, fmt.Errorf("store: read %s: %w", path, err)
	}

	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return false, fmt.Errorf("store: unmarshal %s: %w", path, err)
	}
	state, ok := fields["state"]
	if !ok || string(state) != runningJSON {
		return false, nil
	}

	fields["state"] = json.RawMessage(interruptedJSON)
	data, err := json.Marshal(fields)
	if err != nil {
		return false, fmt.Errorf("store: marshal %s: %w", path, err)
	}
	if err := atomicWriteIn(dir, name, data, fileMode); err != nil {
		return false, err
	}
	return true, nil
}
