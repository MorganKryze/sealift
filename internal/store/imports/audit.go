package imports

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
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
// It reads no kept review. A damaged record is logged and left out. It holds
// the store's lock for one record at a time, so the import that runs and
// every other call wait for one read at most.
func (s *Store) Range(from, to time.Time, limit int) (imps []Import, more int, err error) {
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
		return nil, 0, err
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
		s.mu.Lock()
		imp, err := s.read(n.user, n.id)
		s.mu.Unlock()
		if err != nil {
			s.log.Warn("skipping a damaged import", "user", n.user, "id", n.id, "err", err)
			continue
		}
		imps = append(imps, imp)
	}
	return imps, more, nil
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
