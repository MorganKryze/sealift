package imports

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"

	"github.com/MorganKryze/sealift/archive"
)

// reviewFile holds the signed review an import kept, beside its record.
const reviewFile = "review.json"

// maxKeptReview bounds review.json: the review comes from a manifest of at
// most archive.MaxManifestSize bytes. Written again without HTML escapes it
// stays within twice that, unless the manifest held invalid UTF-8: the
// decoder turns each bad byte into U+FFFD, up to three times as long. Keep
// keeps a larger review out with its problem.
const maxKeptReview = 2 * archive.MaxManifestSize

// The kinds of a carried item.
const (
	carriedCVE     = "cve"
	carriedJump    = "jump"
	carriedYanked  = "yanked"
	carriedPeer    = "peer"
	carriedMissing = "missing"
	carriedSignal  = "signal"
	carriedPin     = "pin"
)

// Kept is what an import kept of the signed review, at the first attempt
// whose signature verified and whose manifest parsed. Neither Review nor
// Problem is set when the manifest carried no review.
type Kept struct {
	Review  bool      `json:"review"`            // review.json holds the signed review
	Problem string    `json:"problem,omitempty"` // names the field, repeats no value
	Dropped []string  `json:"dropped,omitempty"`
	Carried []Carried `json:"carried"`
	// SignalsChecked is false for a review sealed before signals, and for
	// every record written before sealift kept it.
	SignalsChecked bool `json:"signalsChecked,omitempty"`
}

// Carried is one thing the review carries with a reason: a dependency the
// archive does not carry, a signalled package with its count of signals
// and each signal in short, a pin with the version the resolve would have
// taken, the CVEs of one dependency and version, a jump, a yanked release,
// or a peer conflict an add carries, whose Peer names the peer.
type Carried struct {
	Kind    string   `json:"kind"` // missing, signal, pin, cve, jump, yanked or peer
	Subject string   `json:"subject"`
	IDs     []string `json:"ids,omitempty"`
	Moves   int      `json:"moves,omitempty"`
	Signals int      `json:"signals,omitempty"`
	// Facts is nil on a signal item written before sealift kept them.
	Facts  []CarriedSignal `json:"facts,omitempty"`
	From   string          `json:"from,omitempty"`
	Reason string          `json:"reason"`
	Peer   *CarriedPeer    `json:"peer,omitempty"`
}

// CarriedSignal is one signal of a carried signalled package, as an audit
// row opens it: its kind, the UTC day it was seen, where its facts were
// read and its fact in short, each within the signed review's bounds.
type CarriedSignal struct {
	Kind   string               `json:"kind"`
	Seen   string               `json:"seen"`
	Source archive.ReviewSource `json:"source"`
	Fact   CarriedFact          `json:"fact"`
}

// CarriedFact is a signal's fact in short, as signed; each kind sets its
// own fields. A new publisher sets the account that published the version,
// or on PyPI the first account with a new role, its role and how many
// other new roles there are; a provenance gone, whether the version is
// attested and the repository that built it; a look-alike, the name it
// looks like; a new package, when it was created; an install script, the
// script it adds.
type CarriedFact struct {
	Account    string `json:"account,omitempty"`
	Role       string `json:"role,omitempty"`
	Others     int    `json:"others,omitempty"`
	Attested   *bool  `json:"attested,omitempty"`
	Repository string `json:"repository,omitempty"`
	Like       string `json:"like,omitempty"`
	Created    string `json:"created,omitempty"`
	Script     string `json:"script,omitempty"`
}

// CarriedPeer is the peer of a carried peer conflict: its name, the range
// the package accepts and the version the project holds outside it.
type CarriedPeer struct {
	Name           string `json:"name"`
	Range          string `json:"range"`
	ProjectVersion string `json:"projectVersion"`
}

// errKept stops Keep's update once the import keeps a review.
var errKept = errors.New("imports: the import already keeps its review")

// Keep records what running attempt n read of the signed review: the review
// itself in review.json, or the problem that kept it out, with the items it
// carries. Only the first call of an import writes; later ones change
// nothing.
func (s *Store) Keep(user, id string, n int, review *archive.Review, problem string) error {
	var data []byte
	if review != nil {
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(review); err != nil {
			return fmt.Errorf("imports: %w", err)
		}
		data = buf.Bytes()
		if len(data) > maxKeptReview {
			review, data, problem = nil, nil, fmt.Sprintf("review is larger than the %d bytes an import keeps", maxKeptReview)
		}
	}
	kept := &Kept{Review: review != nil, Problem: problem, Carried: carriedOf(review)}
	if review != nil {
		kept.Dropped = review.Dropped
		kept.SignalsChecked = review.SignalsChecked != nil
	}
	_, err := s.update(user, id, func(imp *Import) (string, error) {
		if _, err := running(imp, n); err != nil {
			return "", err
		}
		if imp.Kept != nil {
			return "", errKept
		}
		// The file is in place before the record names it.
		if data != nil {
			if err := writeWhole(filepath.Join(s.dir(user, id), reviewFile), data); err != nil {
				return "", err
			}
		}
		imp.Kept = kept
		return "", nil
	})
	if errors.Is(err, errKept) {
		return nil
	}
	if err != nil {
		return err
	}
	if kept.Problem != "" {
		s.log.Warn("kept a signed review out", "user", user, "id", id, "problem", kept.Problem)
	}
	if len(kept.Dropped) > 0 {
		s.log.Warn("dropped a signed field", "user", user, "id", id, "fields", kept.Dropped)
	}
	return nil
}

// KeptReview reads the signed review the import keeps, or nil when its
// record keeps none. It holds the store's lock only to read the record:
// review.json is written once, before the record names it, so the import
// that runs never waits on the review's decoding.
func (s *Store) KeptReview(user, id string) (*archive.Review, error) {
	if !ValidUser(user) || !ValidID(id) {
		return nil, ErrNotFound
	}
	s.mu.Lock()
	imp, err := s.read(user, id)
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if imp.Kept == nil || !imp.Kept.Review {
		return nil, nil
	}
	f, err := os.Open(filepath.Join(s.dir(user, id), reviewFile))
	if err != nil {
		return nil, fmt.Errorf("imports: %w", err)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxKeptReview+1))
	if err != nil {
		return nil, fmt.Errorf("imports: %w", err)
	}
	if len(b) > maxKeptReview {
		return nil, fmt.Errorf("imports: the kept review is larger than %d bytes", maxKeptReview)
	}
	var r archive.Review
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("imports: damaged kept review: %w", err)
	}
	return &r, nil
}

// carriedOf lists what r carries with a reason: each dependency the
// archive does not carry, then, in the review's order, each signalled
// package with its signals in short, each pin with the version the resolve
// would have taken, the CVEs of each dependency and version under one
// reason, each jump with the number of packages it moves, each yanked
// release, each peer conflict.
func carriedOf(r *archive.Review) []Carried {
	out := []Carried{}
	if r == nil {
		return out
	}
	// A dependency the archive lacks comes first: an audit row keeps each
	// kind's first items, and a build fails on this one before any other.
	for _, m := range r.Missing {
		out = append(out, Carried{Kind: carriedMissing, Subject: m.Dependency + "@" + m.Version, Reason: m.Reason})
	}
	// Signals and pins come before the CVEs: they are what a CVE database
	// does not see.
	for _, sp := range r.Signals {
		if len(sp.Signals) == 0 {
			continue // facts not read ask no reason
		}
		facts := make([]CarriedSignal, len(sp.Signals))
		for i, sig := range sp.Signals {
			facts[i] = CarriedSignal{Kind: sig.Kind, Seen: sig.Seen, Source: sig.Source, Fact: shortFact(sig)}
		}
		out = append(out, Carried{Kind: carriedSignal, Subject: sp.Name + "@" + sp.Version, Signals: len(sp.Signals), Facts: facts, Reason: sp.Reason})
	}
	for _, p := range r.Pins {
		out = append(out, Carried{Kind: carriedPin, Subject: p.Name + "@" + p.To, From: p.From, Reason: p.Reason})
	}
	type cveKey struct{ subject, reason string }
	at := map[cveKey]int{}
	for _, l := range r.Left {
		if l.Reason == "" {
			continue
		}
		k := cveKey{l.Dependency + "@" + l.Version, l.Reason}
		i, ok := at[k]
		if !ok {
			i = len(out)
			at[k] = i
			out = append(out, Carried{Kind: carriedCVE, Subject: k.subject, Reason: l.Reason})
		}
		// One advisory filed on two packages of a dependency counts once.
		if !slices.Contains(out[i].IDs, l.ID) {
			out[i].IDs = append(out[i].IDs, l.ID)
		}
	}
	for _, j := range r.Jumps {
		subject := j.Family
		if subject == "" && len(j.Packages) > 0 {
			subject = j.Packages[0].Name
		}
		out = append(out, Carried{Kind: carriedJump, Subject: subject, Moves: len(j.Packages), Reason: j.Reason})
	}
	for _, y := range r.Yanked {
		out = append(out, Carried{Kind: carriedYanked, Subject: y.Dependency + "@" + y.Version, Reason: y.Reason})
	}
	for _, p := range r.Peers {
		out = append(out, Carried{
			Kind: carriedPeer, Subject: p.Dependency + "@" + p.Version, Reason: p.Reason,
			Peer: &CarriedPeer{Name: p.Peer, Range: p.Range, ProjectVersion: p.ProjectVersion},
		})
	}
	return out
}

// shortFact keeps of a signal's facts the ones an audit row shows.
func shortFact(s archive.ReviewSignal) CarriedFact {
	f := s.Facts
	switch s.Kind {
	case "new-publisher":
		if len(f.Roles) > 0 {
			return CarriedFact{Account: f.Roles[0].User, Role: f.Roles[0].Role, Others: len(f.Roles) - 1}
		}
		return CarriedFact{Account: f.Publisher}
	case "provenance-gone":
		return CarriedFact{Attested: f.Attested, Repository: f.Repository}
	case "look-alike":
		return CarriedFact{Like: f.Like}
	case "new-package":
		return CarriedFact{Created: f.Created}
	case "install-script":
		return CarriedFact{Script: f.Script}
	}
	return CarriedFact{}
}
