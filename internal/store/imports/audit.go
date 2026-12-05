package imports

import (
	"bytes"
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

// What one audit answer carries of the kept reviews: at most
// maxAuditCarried items and maxAuditRowBytes per row, maxAuditBytes in all.
// Past them a row counts what it leaves out; the report lists it whole.
const (
	maxAuditCarried  = 50
	maxAuditRowBytes = 32 << 10
	maxAuditBytes    = 4 << 20
)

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
func (s *Store) Range(from, to time.Time, limit int) (imps []Audited, more, damaged int, err error) {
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
	imps = make([]Audited, 0, len(found))
	budget := maxAuditBytes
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
		budget -= capCarried(&imp, budget)
		imps = append(imps, imp)
	}
	return imps, more, damaged, nil
}

// capCarried keeps the items of a's carried list that fit the row's bounds
// and budget, counts the others in CarriedMore, and returns the bytes it
// kept. Past the bounds it takes the next item of each kind in turn, so
// sixty signalled packages leave a row's CVEs in view; the kept items stay
// in the record's order.
func capCarried(a *Audited, budget int) int {
	if a.Kept == nil || len(a.Kept.Carried) == 0 {
		return 0
	}
	room := min(budget, maxAuditRowBytes)
	all, used := a.Kept.Carried, 0
	var kinds []string
	queue := map[string][]int{}
	for i, c := range all {
		if _, ok := queue[c.Kind]; !ok {
			kinds = append(kinds, c.Kind)
		}
		queue[c.Kind] = append(queue[c.Kind], i)
	}
	keep := make([]bool, len(all))
	n := 0
	for took := true; took && n < maxAuditCarried; {
		took = false
		for _, kind := range kinds {
			q := queue[kind]
			if len(q) == 0 || n == maxAuditCarried {
				continue
			}
			size := carriedBytes(all[q[0] : q[0]+1])
			if used+size > room {
				// A kind keeps its first items: one that does not fit ends it.
				queue[kind] = nil
				continue
			}
			used += size
			keep[q[0]] = true
			queue[kind] = q[1:]
			n++
			took = true
		}
	}
	kept := *a.Kept
	kept.Carried = make([]Carried, 0, n)
	for i, c := range all {
		if keep[i] {
			kept.Carried = append(kept.Carried, c)
		}
	}
	a.Kept = &kept
	a.CarriedMore = len(all) - n
	return used
}

// carriedBytes is about what items take in memory and in the answer.
func carriedBytes(items []Carried) int {
	n := 0
	for _, c := range items {
		n += 64 + len(c.Kind) + len(c.Subject) + len(c.From) + jsonLen(c.Reason)
		for _, id := range c.IDs {
			n += 16 + len(id)
		}
		if p := c.Peer; p != nil {
			n += 48 + len(p.Name) + jsonLen(p.Range) + len(p.ProjectVersion)
		}
		for _, sig := range c.Facts {
			src, f := sig.Source, sig.Fact
			n += 224 + len(sig.Kind) + len(sig.Seen) +
				jsonLen(src.Kind) + jsonLen(src.Host) + jsonLen(src.List) + jsonLen(src.Project) + jsonLen(src.Crossing) +
				jsonLen(f.Account) + jsonLen(f.Role) + jsonLen(f.Repository) + jsonLen(f.Like) + jsonLen(f.Created) + jsonLen(f.Script)
		}
	}
	return n
}

// jsonLen is the length of s once JSON escapes it: <, > and & take six
// bytes each, a quote or a backslash two.
func jsonLen(s string) int {
	return len(s) + 5*strings.Count(s, "<") + 5*strings.Count(s, ">") + 5*strings.Count(s, "&") + strings.Count(s, `"`) + strings.Count(s, `\`)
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

// Audited is an import as the audit reads it: its record without the
// package lists, and the count of packages in Nexus they give.
type Audited struct {
	Import
	// Listed is how many packages the latest attempt that lists any lists;
	// InNexus how many of them are in Nexus: found there, or published by an
	// earlier attempt and not reached by this one.
	Listed, InNexus int
	// CarriedMore counts the carried items the audit leaves out of Kept.
	CarriedMore int
}

// The audit's shape of a record. Its attempts decode one package at a time
// into a tally, so an audit holds one record's bytes and no package list.
type (
	auditImport struct {
		Import
		Attempts auditAttempts `json:"attempts"`
	}
	auditAttempts struct {
		list      []Attempt
		published map[string]bool
		listed    tally
	}
	auditAttempt struct {
		Attempt
		Report auditReport `json:"report"`
	}
	auditReport struct {
		importer.Report
		Packages *tally `json:"packages"`
	}
	auditPackage struct {
		File   string         `json:"file"`
		State  importer.State `json:"state"`
		Kind   importer.Kind  `json:"kind"`
		Reason interruption   `json:"reason"`
	}
	tally struct {
		published map[string]bool
		total, in int
	}
)

func (as *auditAttempts) UnmarshalJSON(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	if t, err := dec.Token(); err != nil || t != json.Delim('[') {
		return fmt.Errorf("attempts: not a list")
	}
	for dec.More() {
		t := tally{published: as.published}
		a := auditAttempt{Report: auditReport{Packages: &t}}
		if err := dec.Decode(&a); err != nil {
			return err
		}
		a.Attempt.Report = a.Report.Report
		a.Attempt.Report.Packages = nil
		as.list = append(as.list, a.Attempt)
		if t.total > 0 {
			as.listed = t
		}
	}
	return nil
}

// UnmarshalJSON counts a package list against the files earlier attempts
// published, then adds the files this one published.
func (t *tally) UnmarshalJSON(b []byte) error {
	if string(b) == "null" {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	if d, err := dec.Token(); err != nil || d != json.Delim('[') {
		return fmt.Errorf("packages: not a list")
	}
	var mine []string
	for dec.More() {
		var p auditPackage
		if err := dec.Decode(&p); err != nil {
			return err
		}
		t.total++
		switch {
		case p.State == importer.Published:
			t.in++
			mine = append(mine, p.File)
		case p.State == importer.Present:
			t.in++
		case t.published[p.File] && unreached(p):
			t.in++
		}
	}
	for _, f := range mine {
		t.published[f] = true
	}
	return nil
}

// unreached reports whether the attempt stopped before p ended: pending, or
// failed as interrupted, which a record of sealift 0.4.0 says in its reason.
func unreached(p auditPackage) bool {
	switch {
	case p.State == importer.Pending:
		return true
	case p.State != importer.Failed:
		return false
	case p.Kind != "":
		return p.Kind == importer.KindInterrupted
	}
	return p.Reason != ""
}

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
func (s *Store) readForAudit(user, id string) (Audited, error) {
	b, err := os.ReadFile(filepath.Join(s.dir(user, id), recordFile))
	if errors.Is(err, os.ErrNotExist) {
		return Audited{}, ErrNotFound
	}
	if err != nil {
		return Audited{}, fmt.Errorf("imports: %w", err)
	}
	rec := auditImport{Attempts: auditAttempts{published: map[string]bool{}}}
	if err := json.Unmarshal(b, &rec); err != nil {
		return Audited{}, fmt.Errorf("imports: damaged record: %w", err)
	}
	imp := rec.Import
	if imp.User != user {
		// checked answers ErrNotFound, which the audit reads as removed.
		return Audited{}, fmt.Errorf("imports: the record names user %q", imp.User)
	}
	imp.Attempts = rec.Attempts.list
	imp, err = checked(imp, user, id)
	if err != nil {
		return Audited{}, err
	}
	return Audited{Import: imp, Listed: rec.Attempts.listed.total, InNexus: rec.Attempts.listed.in}, nil
}
