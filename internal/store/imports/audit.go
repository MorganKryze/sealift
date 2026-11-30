package imports

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/MorganKryze/sealift/internal/importer"
)

// MaxAuditImports bounds the records Range reads for one answer.
const MaxAuditImports = 1000

// named is an import known by its directory alone: its user, its id and the
// second the id names, the second it was created.
type named struct {
	user, id string
	created  time.Time
}

// Range lists every user's imports created from from up to to, to left out,
// newest first: by the second the id names, then by id, then by user. It
// matches the range on directory names before it reads any record, reads at
// most limit records (MaxAuditImports when limit is out of 1 to
// MaxAuditImports), and returns how many imports of the range it left out.
// It reads no kept review. A damaged record is logged, left out and counted
// in damaged. It holds the store's lock only to list the folders: a record
// is replaced by a rename, so a read without the lock finds the old record
// or the new one whole, and the import that runs never waits on the audit.
func (s *Store) Range(from, to time.Time, limit int) (imps []Import, more, damaged int, err error) {
	if limit < 1 || limit > MaxAuditImports {
		limit = MaxAuditImports
	}
	var found []named
	s.mu.Lock()
	err = s.eachNamed(func(n named) {
		if !n.created.Before(from) && n.created.Before(to) {
			found = append(found, n)
		}
	})
	s.mu.Unlock()
	if err != nil {
		return nil, 0, 0, err
	}
	slices.SortFunc(found, func(a, b named) int {
		if c := b.created.Compare(a.created); c != 0 {
			return c
		}
		if c := strings.Compare(b.id, a.id); c != 0 {
			return c
		}
		return strings.Compare(a.user, b.user)
	})
	if len(found) > limit {
		more, found = len(found)-limit, found[:limit]
	}
	imps = make([]Import, 0, len(found))
	for _, n := range found {
		imp, err := s.readForAudit(n.user, n.id)
		if errors.Is(err, ErrNotFound) {
			// Removed since its folder was listed.
			continue
		}
		if err != nil {
			s.log.Warn("skipping a damaged import", "user", n.user, "id", n.id, "err", err)
			damaged++
			continue
		}
		imps = append(imps, imp)
	}
	return imps, more, damaged, nil
}

// Census counts the imports of every user and finds when the oldest was
// created, from directory names alone.
func (s *Store) Census() (count int, oldest *time.Time, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	err = s.eachNamed(func(n named) {
		count++
		if oldest == nil || n.created.Before(*oldest) {
			oldest = &n.created
		}
	})
	if err != nil {
		return 0, nil, err
	}
	return count, oldest, nil
}

// eachNamed calls fn for every import directory of every user, reading no
// file.
func (s *Store) eachNamed(fn func(named)) error {
	users, err := os.ReadDir(s.root)
	if err != nil {
		return fmt.Errorf("imports: %w", err)
	}
	for _, u := range users {
		if !u.IsDir() || !ValidUser(u.Name()) {
			continue
		}
		ids, err := os.ReadDir(filepath.Join(s.root, u.Name()))
		if err != nil {
			s.log.Warn("skipping an unreadable user folder", "user", u.Name(), "err", err)
			continue
		}
		for _, d := range ids {
			if !d.IsDir() || !ValidID(d.Name()) {
				continue
			}
			// ValidID admits digits that name no time, such as a 13th month.
			created, err := time.Parse(idLayout, d.Name()[:len(idLayout)])
			if err != nil {
				continue
			}
			fn(named{user: u.Name(), id: d.Name(), created: created})
		}
	}
	return nil
}

// The audit's shape of a record: each package keeps the fields that say
// whether it is in Nexus, so a month of records with long package lists
// costs the answer their files and states alone.
type (
	auditImport struct {
		Import
		Attempts []auditAttempt `json:"attempts"`
	}
	auditAttempt struct {
		Attempt
		Report auditReport `json:"report"`
	}
	auditReport struct {
		importer.Report
		Packages []auditPackage `json:"packages"`
	}
	auditPackage struct {
		File   string         `json:"file"`
		State  importer.State `json:"state"`
		Kind   importer.Kind  `json:"kind"`
		Reason interruption   `json:"reason"`
	}
)

// interruption keeps a package's reason only when it says, as a record of
// sealift 0.4.0 does, that the attempt stopped before the package.
type interruption string

func (r *interruption) UnmarshalJSON(b []byte) error {
	switch string(b) {
	case `"interrupted"`:
		*r = "interrupted"
	case `"not reached"`:
		*r = "not reached"
	}
	return nil
}

// readForAudit reads the record of user's import id in the audit's shape,
// without the store's lock.
func (s *Store) readForAudit(user, id string) (Import, error) {
	b, err := os.ReadFile(filepath.Join(s.dir(user, id), recordFile))
	if errors.Is(err, os.ErrNotExist) {
		return Import{}, ErrNotFound
	}
	if err != nil {
		return Import{}, fmt.Errorf("imports: %w", err)
	}
	var rec auditImport
	if err := json.Unmarshal(b, &rec); err != nil {
		return Import{}, fmt.Errorf("imports: damaged record: %w", err)
	}
	imp := rec.Import
	imp.Attempts = make([]Attempt, len(rec.Attempts))
	for i, a := range rec.Attempts {
		imp.Attempts[i] = a.Attempt
		imp.Attempts[i].Report = a.Report.Report
		pkgs := make([]importer.Result, len(a.Report.Packages))
		for j, p := range a.Report.Packages {
			pkgs[j] = importer.Result{File: p.File, State: p.State, Kind: p.Kind, Reason: string(p.Reason)}
		}
		imp.Attempts[i].Report.Packages = pkgs
	}
	return checked(imp, user, id)
}
