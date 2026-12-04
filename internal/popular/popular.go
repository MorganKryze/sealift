// Package popular holds the most downloaded names of npm and PyPI, frozen
// in the binary, and the rules that compare a package's name with them.
package popular

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/MorganKryze/sealift/internal/store"
	"github.com/MorganKryze/sealift/pip"
)

var (
	//go:embed npm.json
	npmFile []byte
	//go:embed pypi.json
	pypiFile []byte
)

// Name is a list name, its rank on the list from 1, and its download
// count over the list's period where the source gives one (PyPI's; npm's
// list ranks names without counts).
type Name struct {
	Name      string
	Rank      int
	Downloads int64
}

// MarshalJSON writes the name as the file holds it: [name, downloads]
// with a count, the bare name without. The rank is the line's place.
func (n Name) MarshalJSON() ([]byte, error) {
	if n.Downloads == 0 {
		return json.Marshal(n.Name)
	}
	return json.Marshal([2]any{n.Name, n.Downloads})
}

// UnmarshalJSON reads a bare name or a [name, downloads] pair.
func (n *Name) UnmarshalJSON(data []byte) error {
	if err := json.Unmarshal(data, &n.Name); err == nil {
		return nil
	}
	var pair []json.RawMessage
	if err := json.Unmarshal(data, &pair); err != nil {
		return err
	}
	if len(pair) != 2 {
		return errors.New("a name is a name or a [name, downloads] pair")
	}
	if err := json.Unmarshal(pair[0], &n.Name); err != nil {
		return err
	}
	return json.Unmarshal(pair[1], &n.Downloads)
}

// Source is where a list's names come from, the day the generator read
// it, and what its licence asks of a copy: the holder's credit, a link to
// the licence, the notice it requires, and the changes made.
type Source struct {
	URL        string `json:"url"`
	Version    string `json:"version,omitempty"` // as the source dates itself
	Sha256     string `json:"sha256"`            // of the answer read
	Read       string `json:"read"`
	Licence    string `json:"licence"`
	LicenceURL string `json:"licence_url"`
	Holder     string `json:"holder"`
	Notice     string `json:"notice,omitempty"`
	Changes    string `json:"changes"`
}

// File is an embedded list as the generator writes it.
type File struct {
	Ecosystem store.Ecosystem `json:"ecosystem"`
	Date      string          `json:"date"`
	Period    string          `json:"period,omitempty"`
	Sources   []Source        `json:"sources"`
	Names     []Name          `json:"names"`
}

// UnmarshalJSON reads a file and ranks its names in the file's order.
func (f *File) UnmarshalJSON(data []byte) error {
	type file File
	if err := json.Unmarshal(data, (*file)(f)); err != nil {
		return err
	}
	for i := range f.Names {
		f.Names[i].Rank = i + 1
	}
	return nil
}

// List is an ecosystem's most downloaded names, read from its file.
type List struct {
	Ecosystem store.Ecosystem
	Date      string // YYYY-MM-DD, the day the sources were read
	Period    string // "month" for PyPI's counts, empty for npm's ranks
	Sha256    string // of the embedded file's bytes
	Names     []Name // by rank, most downloaded first; at most 10,000

	once  sync.Once
	keys  map[string]bool
	folds []string
}

var (
	lists    = map[store.Ecosystem][]byte{store.NPM: npmFile, store.Pip: pypiFile}
	parsed   = map[store.Ecosystem]*List{}
	parsedMu sync.Mutex
)

// Of returns the list embedded for eco, nil for an ecosystem with none.
func Of(eco store.Ecosystem) *List {
	parsedMu.Lock()
	defer parsedMu.Unlock()
	if l, ok := parsed[eco]; ok {
		return l
	}
	data, ok := lists[eco]
	if !ok {
		return nil
	}
	l, err := load(eco, data)
	if err != nil {
		// The files ship in the binary, so this is a build defect.
		panic(fmt.Sprintf("popular: the embedded %s list does not read: %v", eco, err))
	}
	parsed[eco] = l
	return l
}

// load parses data as the list of eco.
func load(eco store.Ecosystem, data []byte) (*List, error) {
	l, err := parse(data)
	if err != nil {
		return nil, err
	}
	if l.Ecosystem != eco {
		return nil, fmt.Errorf("the file holds the %s list", l.Ecosystem)
	}
	return l, nil
}

func parse(data []byte) (*List, error) {
	var f File
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	return &List{Ecosystem: f.Ecosystem, Date: f.Date, Period: f.Period, Sha256: hex.EncodeToString(sum[:]), Names: f.Names}, nil
}

// Version names the list by its date and the sha256 of its file.
func (l *List) Version() string {
	return l.Date + " sha256:" + l.Sha256
}

// Fold is name lowercased, after PEP 503 for pip, with ".", "-" and "_"
// removed. An npm scope stays part of the name.
func Fold(eco store.Ecosystem, name string) string {
	name = strings.ToLower(name)
	if eco == store.Pip {
		name = pip.Normalize(name)
	}
	return strings.NewReplacer(".", "", "-", "", "_", "").Replace(name)
}

// key is the name an ecosystem treats as the same package: PEP 503 for
// pip, the name itself for npm.
func key(eco store.Ecosystem, name string) string {
	if eco == store.Pip {
		return pip.Normalize(name)
	}
	return name
}

func (l *List) index() {
	l.once.Do(func() {
		l.keys = make(map[string]bool, len(l.Names))
		l.folds = make([]string, len(l.Names))
		for i, n := range l.Names {
			l.keys[key(l.Ecosystem, n.Name)] = true
			l.folds[i] = Fold(l.Ecosystem, n.Name)
		}
	})
}

// SameFold returns the best ranked list name that folds as name does
// and is another package.
func (l *List) SameFold(name string) (Name, bool) {
	l.index()
	k, f := key(l.Ecosystem, name), Fold(l.Ecosystem, name)
	for i, n := range l.Names {
		if l.folds[i] == f && key(l.Ecosystem, n.Name) != k {
			return n, true
		}
	}
	return Name{}, false
}

// longName is the length from which a list name lies near at two edits.
const longName = 12

// Near returns the list name closest to name's fold, one edit away, or two
// for a list name of 12 characters or more, with its number of edits. A
// name on the list is near none, and a name that folds as a list name is
// SameFold's case. Ties go to the best ranked.
func (l *List) Near(name string) (Name, int, bool) {
	l.index()
	if l.keys[key(l.Ecosystem, name)] {
		return Name{}, 0, false
	}
	f := Fold(l.Ecosystem, name)
	var best Name
	bestEdits := 0
	for i, n := range l.Names {
		limit := 1
		if len(n.Name) >= longName {
			limit = 2
		}
		if bestEdits != 0 && limit > bestEdits-1 {
			limit = bestEdits - 1
		}
		if limit < 1 || abs(len(l.folds[i])-len(f)) > limit {
			continue
		}
		if d := Edits(f, l.folds[i], limit); d >= 1 && d <= limit {
			best, bestEdits = n, d
		}
	}
	return best, bestEdits, bestEdits != 0
}

// Edits is the optimal string alignment distance between a and b:
// insertions, deletions, substitutions and swaps of two neighbours, each
// one edit. It stops at limit+1. Names are ASCII, so it compares bytes.
func Edits(a, b string, limit int) int {
	if abs(len(a)-len(b)) > limit {
		return limit + 1
	}
	prev2 := make([]int, len(b)+1)
	prev := make([]int, len(b)+1)
	cur := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur[0] = i
		lowest := cur[0]
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			d := min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
			if i > 1 && j > 1 && a[i-1] == b[j-2] && a[i-2] == b[j-1] {
				d = min(d, prev2[j-2]+1)
			}
			cur[j] = d
			lowest = min(lowest, d)
		}
		if lowest > limit {
			return limit + 1
		}
		prev2, prev, cur = prev, cur, prev2
	}
	return min(prev[len(b)], limit+1)
}

func abs(n int) int {
	if n < 0 {
		return -n
	}
	return n
}
