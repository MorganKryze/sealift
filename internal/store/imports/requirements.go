package imports

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/MorganKryze/sealift/archive"
)

// The requirements files an import keeps sit in requirementsDir beside its
// record, outside the kept review, indexed by requirementsIndex. The index
// sits beside the directory so no kept file name can take its place.
const (
	requirementsDir   = "requirements"
	requirementsIndex = "requirements.json"
)

// maxRequirementsIndex bounds requirements.json read back: 32 names of at
// most 128 bytes with their sizes, and a problem of a line.
const maxRequirementsIndex = 64 << 10

// RequirementsEntry is one requirements file an import keeps.
type RequirementsEntry struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
}

type keptRequirements struct {
	Files   []RequirementsEntry `json:"files"`
	Problem string              `json:"problem,omitempty"`
}

// KeepRequirements keeps the requirements files a signed manifest carries,
// checked again by the manifest's rules, or the problem that kept them out:
// a list that breaks a rule keeps none and names the rule. The first call
// that has something to keep writes; later ones change nothing.
func (s *Store) KeepRequirements(user, id string, files []archive.RequirementsFile, problem string) error {
	if !ValidUser(user) || !ValidID(id) {
		return ErrNotFound
	}
	if problem == "" {
		problem = archive.CheckRequirements(files)
	}
	kept := keptRequirements{Files: []RequirementsEntry{}, Problem: problem}
	if problem == "" {
		for _, f := range files {
			kept.Files = append(kept.Files, RequirementsEntry{Name: f.Name, Size: int64(len(f.Text))})
		}
		slices.SortFunc(kept.Files, func(a, b RequirementsEntry) int { return strings.Compare(a.Name, b.Name) })
	}
	if len(kept.Files) == 0 && problem == "" {
		return nil
	}
	data, err := json.Marshal(kept)
	if err != nil {
		return fmt.Errorf("imports: %w", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.read(user, id); err != nil {
		return err
	}
	dir := s.dir(user, id)
	if _, err := os.Lstat(filepath.Join(dir, requirementsIndex)); err == nil {
		return nil
	}
	// The files are in place before the index names them.
	if len(kept.Files) > 0 {
		if err := os.Mkdir(filepath.Join(dir, requirementsDir), 0o700); err != nil && !errors.Is(err, os.ErrExist) {
			return fmt.Errorf("imports: %w", err)
		}
		for _, f := range files {
			// A kept name starts with a letter or a digit, so a temporary
			// name that starts with a dot never lands on another kept file.
			tmp := filepath.Join(dir, requirementsDir, "."+f.Name+".tmp")
			if err := writeThrough(tmp, filepath.Join(dir, requirementsDir, f.Name), []byte(f.Text)); err != nil {
				return err
			}
		}
	}
	if err := writeWhole(filepath.Join(dir, requirementsIndex), data); err != nil {
		return err
	}
	if problem != "" {
		s.log.Warn("kept the signed requirements files out", "user", user, "id", id, "problem", problem)
	}
	return nil
}

// Requirements lists the requirements files the import keeps, by name,
// with the problem that kept a list out; none and "" when the manifest
// carried no list or the import predates kept files.
func (s *Store) Requirements(user, id string) ([]RequirementsEntry, string, error) {
	kept, err := s.keptRequirements(user, id)
	if err != nil {
		return nil, "", err
	}
	return kept.Files, kept.Problem, nil
}

// RequirementsOnDisk names the files kept in requirements/ with their
// sizes, by name, read from the directory rather than the index, for an
// import whose index does not read. A temporary name is left out.
func (s *Store) RequirementsOnDisk(user, id string) ([]RequirementsEntry, error) {
	if !ValidUser(user) || !ValidID(id) {
		return nil, ErrNotFound
	}
	entries, err := os.ReadDir(filepath.Join(s.dir(user, id), requirementsDir))
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("imports: %w", err)
	}
	var out []RequirementsEntry
	for _, e := range entries {
		if !e.Type().IsRegular() || !archive.ValidRequirementsName(e.Name()) {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, RequirementsEntry{Name: e.Name(), Size: info.Size()})
	}
	return out, nil
}

// Requirement opens a requirements file the import keeps. A name the index
// does not list is not found.
func (s *Store) Requirement(user, id, name string) (*os.File, error) {
	if !archive.ValidRequirementsName(name) {
		return nil, ErrNotFound
	}
	kept, err := s.keptRequirements(user, id)
	if err != nil {
		return nil, err
	}
	if !slices.ContainsFunc(kept.Files, func(e RequirementsEntry) bool { return e.Name == name }) {
		return nil, ErrNotFound
	}
	// The root keeps the read inside the import's directory, links included.
	root, err := os.OpenRoot(s.dir(user, id))
	if err != nil {
		return nil, fmt.Errorf("imports: %w", err)
	}
	defer root.Close()
	f, err := root.Open(filepath.Join(requirementsDir, name))
	if err != nil {
		return nil, fmt.Errorf("imports: a kept requirements file is missing: %w", err)
	}
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		f.Close()
		return nil, fmt.Errorf("imports: a kept requirements file is not a file")
	}
	return f, nil
}

func (s *Store) keptRequirements(user, id string) (keptRequirements, error) {
	if !ValidUser(user) || !ValidID(id) {
		return keptRequirements{}, ErrNotFound
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.read(user, id); err != nil {
		return keptRequirements{}, err
	}
	f, err := os.Open(filepath.Join(s.dir(user, id), requirementsIndex))
	if errors.Is(err, os.ErrNotExist) {
		return keptRequirements{}, nil
	}
	if err != nil {
		return keptRequirements{}, fmt.Errorf("imports: %w", err)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxRequirementsIndex+1))
	if err != nil {
		return keptRequirements{}, fmt.Errorf("imports: %w", err)
	}
	if len(b) > maxRequirementsIndex {
		return keptRequirements{}, fmt.Errorf("imports: the requirements index is larger than %d bytes", maxRequirementsIndex)
	}
	var kept keptRequirements
	if err := json.Unmarshal(b, &kept); err != nil {
		return keptRequirements{}, fmt.Errorf("imports: damaged requirements index: %w", err)
	}
	return kept, nil
}
