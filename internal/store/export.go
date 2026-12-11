package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/MorganKryze/sealift/archive"
)

// ExportInfo summarizes one export for the API: its identity, the analysis
// it came from, its state, and the files ready to download once it is
// done. A committed export directory can hold any terminal state: a
// successful one reports Done from manifest.json alone, while a failed or
// cancelled one keeps its directory too, with a status.json its run wrote
// on its way out, or the queue's cancel before it ran (see internal/jobs).
type ExportInfo struct {
	ID         string
	ProjectID  string
	AnalysisID string
	State      State
	CreatedAt  time.Time
	Files      []string
	// ArchiveSize is the archive's bytes as manifest.json records them, 0
	// when it records none.
	ArchiveSize int64
	// Failure names the first step status.json recorded as failed, and
	// why, for a failed export. Nil for a done or cancelled one.
	Failure *StepFailure
	// Requirements are the requirements files a pip seal rewrote; nil for
	// an export that moved no pin, an npm export, and an export written
	// before rewritten files.
	Requirements *RequirementsInfo `json:"requirements,omitempty"`
	// RequirementsErr is why requirements.json, present, did not read;
	// Requirements is then nil though the seal may have rewritten files.
	RequirementsErr error `json:"-"`
	// Selection is what a failed, cancelled or interrupted export was
	// asked for, as status.json keeps it, so sealing again can send it.
	// Nil for a done export and for a record written before it was kept;
	// an empty map asked for the proposal.
	Selection map[string][]string
}

// RequirementsInfo is what a pip seal did to the project's requirements
// files, as requirements.json in the export's directory keeps it.
type RequirementsInfo struct {
	Files     []RequirementsChange `json:"files"` // changed files, by name
	Unchanged int                  `json:"unchanged"`
	// InArchive is false when the changed files pass the bound the
	// manifest carries, or break a rule the import checks.
	InArchive bool      `json:"inArchive"`
	ReadAt    time.Time `json:"readAt"` // the analysis's index read
}

// RequirementsChange is one rewritten file and its moved pins, in line
// order.
type RequirementsChange struct {
	Name   string            `json:"name"`
	SHA256 string            `json:"sha256"`
	Pins   []RequirementsPin `json:"pins"`
	// Constraints marks a file reached through -c, whose pins are
	// constraints.
	Constraints bool `json:"constraints,omitempty"`
}

// RequirementsPin is one moved pin of a rewritten file: its spelling, its
// first line in the file as read, its versions, what became of its --hash
// options ("rewritten", "partial", "dropped", or "" with none), and its
// physical lines before and after.
type RequirementsPin struct {
	Name   string   `json:"name"`
	Line   int      `json:"line"`
	From   string   `json:"from"`
	To     string   `json:"to"`
	Major  bool     `json:"major,omitempty"`
	Hashes string   `json:"hashes,omitempty"`
	Before []string `json:"before"`
	After  []string `json:"after"`
}

// requirementsInfoLimit bounds requirements.json read back. The 32
// rewritten files hold up to 1 MiB each, every moved pin keeps its lines
// before and after, and JSON can spell one byte in six, so
// WriteRequirementsInfo leaves the lines out past it.
const requirementsInfoLimit = 16 << 20

// WriteRequirementsInfo writes requirements.json into an export's
// directory. Past the bound the store reads back, it writes every moved
// pin without its lines, so the export still lists its rewritten files.
func (s *Store) WriteRequirementsInfo(dir string, info RequirementsInfo) error {
	path := filepath.Join(dir, "requirements.json")
	data, err := json.MarshalIndent(info, "", "  ")
	if err == nil && len(data) > requirementsInfoLimit {
		files := make([]RequirementsChange, len(info.Files))
		for i, f := range info.Files {
			pins := make([]RequirementsPin, len(f.Pins))
			for j, p := range f.Pins {
				p.Before, p.After = []string{}, []string{}
				pins[j] = p
			}
			f.Pins = pins
			files[i] = f
		}
		info.Files = files
		data, err = json.MarshalIndent(info, "", "  ")
	}
	if err != nil {
		return fmt.Errorf("store: marshal requirements.json: %w", err)
	}
	if len(data) > requirementsInfoLimit {
		return fmt.Errorf("store: requirements.json would pass %d bytes without the pins' lines", requirementsInfoLimit)
	}
	return atomicWriteFile(path, data, fileMode)
}

// exportManifest is the subset of manifest.json this package reads back.
// internal/report owns the full shape; reading only these fields here
// avoids a store -> report -> store import cycle (report.Manifest embeds
// store.Target).
type exportManifest struct {
	AnalysisID string    `json:"analysisId"`
	CreatedAt  time.Time `json:"createdAt"`
	// Raw, so an archive entry of another shape leaves the export listed
	// with no size instead of failing the whole read.
	Archive json.RawMessage `json:"archive"`
}

// exportStatus is the subset of a failed or cancelled export's status.json
// this package reads back. internal/jobs writes the full shape.
type exportStatus struct {
	State      State               `json:"state"`
	AnalysisID string              `json:"analysisId"`
	Steps      []analysisStepRow   `json:"steps"`
	Selection  map[string][]string `json:"selection"`
}

// Exports lists every committed export of a project, newest first.
func (s *Store) Exports(projectID string) ([]ExportInfo, error) {
	if err := validID(projectID); err != nil {
		return nil, err
	}
	parent := filepath.Join(s.root, "projects", projectID, "exports")
	entries, err := os.ReadDir(parent)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("store: list %s: %w", parent, err)
	}

	infos := make([]ExportInfo, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() || strings.HasSuffix(e.Name(), ".tmp") {
			continue
		}
		info, err := readExportInfo(projectID, e.Name(), filepath.Join(parent, e.Name()))
		if err != nil {
			slog.Warn("store: skipping a damaged export entry", "project", projectID, "id", e.Name(), "error", err)
			continue
		}
		infos = append(infos, info)
	}
	sort.Slice(infos, func(i, j int) bool { return infos[i].ID > infos[j].ID })
	return infos, nil
}

// ExportInfo reads one committed export by ID.
func (s *Store) ExportInfo(projectID, id string) (ExportInfo, error) {
	if err := validID(projectID); err != nil {
		return ExportInfo{}, err
	}
	if err := validID(id); err != nil {
		return ExportInfo{}, err
	}
	dir := filepath.Join(s.root, "projects", projectID, "exports", id)
	if _, err := os.Stat(dir); err != nil {
		if os.IsNotExist(err) {
			return ExportInfo{}, ErrNotFound
		}
		return ExportInfo{}, fmt.Errorf("store: stat %s: %w", dir, err)
	}
	return readExportInfo(projectID, id, dir)
}

// DeleteExport removes a committed export directory.
func (s *Store) DeleteExport(projectID, id string) error {
	return s.deleteJobDir(projectID, "exports", id)
}

// ExportFile opens one file inside a committed export directory for
// reading, refusing a name that is not a plain file name: no path
// separator, no "..", nothing that could join outside the export
// directory. A name that holds anything but a regular file is not found,
// as readExportInfo leaves it out of Files.
func (s *Store) ExportFile(projectID, exportID, name string) (*os.File, error) {
	if err := validID(projectID); err != nil {
		return nil, err
	}
	if err := validID(exportID); err != nil {
		return nil, err
	}
	if err := validID(name); err != nil {
		return nil, err
	}
	return s.openProjectFile(filepath.Join(projectID, "exports", exportID, name))
}

// ExportRequirement opens one requirements file a pip seal rewrote, under
// the export's requirements/ directory. A name the store would not keep
// for a project is not found.
func (s *Store) ExportRequirement(projectID, exportID, name string) (*os.File, error) {
	if err := validID(projectID); err != nil {
		return nil, err
	}
	if err := validID(exportID); err != nil {
		return nil, err
	}
	if !archive.ValidRequirementsName(name) {
		return nil, ErrNotFound
	}
	return s.openProjectFile(filepath.Join(projectID, "exports", exportID, "requirements", name))
}

// readRequirementsInfo reads an export's requirements.json; nil when the
// export has none.
func readRequirementsInfo(path string) (*RequirementsInfo, error) {
	data, err := ReadRegularFile(path, requirementsInfoLimit)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var req RequirementsInfo
	if err := json.Unmarshal(data, &req); err != nil {
		return nil, err
	}
	return &req, nil
}

// readExportInfo reads manifest.json for the analysis ID and creation
// time, and lists every regular file in dir for Files. A missing or
// unreadable manifest.json still yields an ExportInfo: CreatedAt falls
// back to the ID's own timestamp, and AnalysisID stays empty.
//
// status.json, present only for a failed, cancelled or interrupted
// export, overrides State and AnalysisID, fills Failure by the same
// first-failed-step rule readAnalysisInfo uses, and fills Selection. It
// is excluded from Files: it is bookkeeping for this package, not one of
// the export's own deliverables.
func readExportInfo(projectID, id, dir string) (ExportInfo, error) {
	createdAt, err := JobCreatedAt(id)
	if err != nil {
		return ExportInfo{}, fmt.Errorf("store: %s is not a valid export id: %w", id, err)
	}

	info := ExportInfo{ID: id, ProjectID: projectID, State: Done, CreatedAt: createdAt}
	var manifest exportManifest
	if err := readJSONFile(filepath.Join(dir, "manifest.json"), &manifest); err == nil {
		info.AnalysisID = manifest.AnalysisID
		if !manifest.CreatedAt.IsZero() {
			info.CreatedAt = manifest.CreatedAt
		}
		var archive struct {
			Size int64 `json:"size"`
		}
		if json.Unmarshal(manifest.Archive, &archive) == nil && archive.Size > 0 {
			info.ArchiveSize = archive.Size
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return info, fmt.Errorf("store: read manifest.json for %s: %w", id, err)
	}

	var status exportStatus
	if err := readJSONFile(filepath.Join(dir, "status.json"), &status); err == nil {
		info.State = status.State
		if status.AnalysisID != "" {
			info.AnalysisID = status.AnalysisID
		}
		info.Selection = status.Selection
		for _, step := range status.Steps {
			if step.State == string(Failed) {
				info.Failure = &StepFailure{Step: step.Name, Message: step.Error}
				break
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return info, fmt.Errorf("store: read status.json for %s: %w", id, err)
	}

	// The archive and its reports stand without the requirements index, so
	// an index that does not read hides the rewritten files, not the export.
	if req, err := readRequirementsInfo(filepath.Join(dir, "requirements.json")); err != nil {
		slog.Warn("store: leaving out an export's unreadable requirements index", "project", projectID, "id", id, "error", err)
		info.RequirementsErr = fmt.Errorf("store: read requirements.json for %s: %w", id, err)
	} else {
		info.Requirements = req
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		return info, fmt.Errorf("store: list %s: %w", dir, err)
	}
	for _, e := range entries {
		// requirements.json indexes the requirements/ directory, which
		// has routes of its own.
		if e.Type().IsRegular() && e.Name() != "status.json" && e.Name() != "requirements.json" {
			info.Files = append(info.Files, e.Name())
		}
	}
	sort.Strings(info.Files)
	return info, nil
}
