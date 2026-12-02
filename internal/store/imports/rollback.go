package imports

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

// ErrNotARecord answers a file that is not an import record: not one JSON
// value, a formatVersion other than 1, or no list of attempts.
var ErrNotARecord = errors.New("not an import record")

// The rollback list reads its own view of a record. Times stay the strings
// stored, so a record from any release prints as it was written.
type rollbackRecord struct {
	FormatVersion *float64           `json:"formatVersion"`
	Attempts      []*rollbackAttempt `json:"attempts"`
}

type rollbackAttempt struct {
	N         int     `json:"n"`
	StartedAt *string `json:"startedAt"`
	EndedAt   *string `json:"endedAt"`
	Report    *struct {
		Packages []*rollbackPackage `json:"packages"`
	} `json:"report"`
}

type rollbackPackage struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	State   string `json:"state"`
	Kind    string `json:"kind"`
	Reason  string `json:"reason"`
}

// tried is a package some attempt did not publish, with one line per such
// attempt.
type tried struct {
	id       string
	lines    []string
	failed   bool
	uploaded bool
}

// RollbackList writes what one import published, for a rollback in Nexus,
// from the import record r holds: the packages published, then those that
// failed and may have reached Nexus, then those that failed before any
// upload. Each package appears once, in the order the record first names it.
// It writes nothing to w for an error.
func RollbackList(r io.Reader, w io.Writer) error {
	rec, err := readRollbackRecord(r)
	if err != nil {
		return err
	}
	var published []string
	isPublished := map[string]bool{}
	var order []*tried
	seen := map[string]*tried{}
	for _, a := range rec.Attempts {
		if a == nil {
			return fmt.Errorf("%w: an attempt is null", ErrNotARecord)
		}
		if a.Report == nil {
			continue
		}
		for _, p := range a.Report.Packages {
			if p == nil {
				return fmt.Errorf("%w: a package is null", ErrNotARecord)
			}
			id := p.Name + "@" + p.Version
			if p.State == "published" {
				if !isPublished[id] {
					isPublished[id] = true
					published = append(published, id)
				}
				continue
			}
			t := seen[id]
			if t == nil {
				t = &tried{id: id}
				seen[id] = t
				order = append(order, t)
			}
			t.lines = append(t.lines, fmt.Sprintf("  attempt %d: state=%s kind=%s reason=%s started=%s ended=%s",
				a.N, p.State, orDash(p.Kind), quoteReason(p.Reason), storedTime(a.StartedAt), storedTime(a.EndedAt)))
			if p.State == "pending" || p.State == "failed" {
				t.failed = true
				t.uploaded = t.uploaded || !failedBeforeUpload(p)
			}
		}
	}

	var b strings.Builder
	b.WriteString("Published by this import:\n")
	for _, id := range published {
		b.WriteString(id + "\n")
	}
	section := func(title string, uploaded bool) {
		b.WriteString("\n" + title + "\n")
		for _, t := range order {
			if isPublished[t.id] || !t.failed || t.uploaded != uploaded {
				continue
			}
			b.WriteString(t.id + "\n")
			for _, line := range t.lines {
				b.WriteString(line + "\n")
			}
		}
	}
	section("Possibly published, check each in Nexus first:", true)
	section("Never uploaded, nothing to remove:", false)
	_, err = io.WriteString(w, b.String())
	return err
}

// readRollbackRecord decodes the one JSON value r holds. A syntax or type
// error is ErrNotARecord; a read error is returned as it is.
func readRollbackRecord(r io.Reader) (rollbackRecord, error) {
	notARecord := func(err error) error {
		var syntax *json.SyntaxError
		var typ *json.UnmarshalTypeError
		if errors.As(err, &syntax) || errors.As(err, &typ) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return fmt.Errorf("%w: %w", ErrNotARecord, err)
		}
		return err
	}
	var rec rollbackRecord
	dec := json.NewDecoder(r)
	if err := dec.Decode(&rec); err != nil {
		return rec, notARecord(err)
	}
	if _, err := dec.Token(); err != io.EOF {
		if err == nil {
			return rec, fmt.Errorf("%w: data after the record", ErrNotARecord)
		}
		return rec, notARecord(err)
	}
	if rec.FormatVersion == nil || *rec.FormatVersion != FormatVersion || rec.Attempts == nil {
		return rec, ErrNotARecord
	}
	return rec, nil
}

// A failure of one of these kinds happens before the upload. Any other may
// have reached Nexus: a read-back can fail on the import's own side (local),
// records from 0.4.0 carry no kind, and a pending package was never swept.
var neverUploaded = map[string]bool{"conflict": true, "mismatch": true, "source": true}

// failedBeforeUpload reports whether p failed before its upload. The
// repository check runs before the upload too, whatever kind it files its
// failure under.
func failedBeforeUpload(p *rollbackPackage) bool {
	return p.State == "failed" && (neverUploaded[p.Kind] || strings.HasPrefix(p.Reason, "repository check failed:"))
}

// lineSeparators undoes the encoder's escapes of U+2028 and U+2029, which
// the 0.9.0 list printed raw. An escaped backslash is matched first, so a
// reason holding the text \u2028 keeps it quoted.
var lineSeparators = strings.NewReplacer(`\\`, `\\`, `\u2028`, "\u2028", `\u2029`, "\u2029")

// quoteReason quotes a reason as the 0.9.0 list did with JSON.stringify:
// HTML characters raw, control characters escaped. An empty reason is "-".
func quoteReason(reason string) string {
	if reason == "" {
		return "-"
	}
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(reason) // a string into a strings.Builder cannot fail
	return lineSeparators.Replace(strings.TrimSuffix(b.String(), "\n"))
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// storedTime is a time as the record stores it, "-" when it is null or
// absent. An empty string stays empty, as the 0.9.0 list printed it.
func storedTime(s *string) string {
	if s == nil {
		return "-"
	}
	return *s
}
