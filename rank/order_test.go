package rank

import (
	"slices"
	"testing"

	"github.com/MorganKryze/sealift/pip"
)

// pep440 reads versions as pip does: a line is an epoch and a first
// release segment, or a date.
var pep440 = Order{
	Compare: pip.CompareVersions,
	Jump: func(from, to string) Jump {
		switch {
		case !pip.SameLine(from, to):
			return OtherMajor
		case pip.SameMinor(from, to):
			return SameMinor
		}
		return SameMajor
	},
}

// proposal is what Propose answers, "" for none.
type proposal struct{ best, jump string }

func propose(o Order, current string, currentVector Vector, candidates []Candidate, otherLines bool) proposal {
	best, hasBest, jump, hasJump := o.Propose(current, currentVector, candidates, otherLines)
	var p proposal
	if hasBest {
		p.best = best.Version
	}
	if hasJump {
		p.jump = jump.Version
	}
	return p
}

func TestOrderPropose(t *testing.T) {
	blocked := []Hit{{Signal: Deprecated}}
	for _, tc := range []struct {
		name       string
		current    string
		vector     Vector
		candidates []Candidate
		otherLines bool
		want       proposal
	}{
		{
			name:    "proposes the fewest CVEs inside the line under PEP 440 order",
			current: "2.31.0",
			vector:  Vector{0, 1, 0, 0, 0},
			candidates: []Candidate{
				{Version: "2.32.0", Vector: Vector{0, 0, 1, 0, 0}},
				{Version: "2.32.3"},
				{Version: "3.0.0"},
			},
			want: proposal{best: "2.32.3", jump: "3.0.0"},
		},
		{
			name:       "proposes the fewest CVEs inside a 0.x line under PEP 440 order",
			current:    "0.21",
			vector:     Vector{0, 0, 2, 0, 0},
			candidates: []Candidate{{Version: "0.33", Vector: Vector{0, 0, 1, 0, 0}}, {Version: "0.27.2", Vector: Vector{0, 0, 1, 1, 0}}},
			want:       proposal{best: "0.33"},
		},
		{
			name:       "proposes the fewest CVEs inside a date-like line under PEP 440 order",
			current:    "2023.7.22",
			vector:     Vector{0, 1, 0, 0, 0},
			candidates: []Candidate{{Version: "2024.8.30"}, {Version: "1!2024.8.30"}},
			want:       proposal{best: "2024.8.30", jump: "1!2024.8.30"},
		},
		{
			name:    "breaks ties by the smallest jump then the lowest version",
			current: "1.11.5",
			vector:  Vector{0, 1, 0, 0, 0},
			candidates: []Candidate{
				{Version: "1.12.0"},
				{Version: "1.11.30"},
				{Version: "1.11.29"},
				{Version: "2.0.0"},
			},
			otherLines: true,
			want:       proposal{best: "1.11.29", jump: "2.0.0"},
		},
		{
			name:    "names the first open version outside the line as the jump",
			current: "1.26.20",
			vector:  Vector{0, 1, 0, 0, 0},
			candidates: []Candidate{
				{Version: "1.26.21", Vector: Vector{0, 1, 0, 0, 0}},
				{Version: "2.0.0", Hits: blocked},
				{Version: "2.0.1", Vector: Vector{0, 0, 1, 0, 0}},
				{Version: "3.0.0"},
				{Version: "2.2.3"},
			},
			want: proposal{jump: "2.2.3"},
		},
		{
			name:    "searches every line when other lines are allowed",
			current: "1.26.20",
			vector:  Vector{0, 1, 0, 0, 0},
			candidates: []Candidate{
				{Version: "1.26.21", Vector: Vector{0, 1, 0, 0, 0}},
				{Version: "2.2.3"},
			},
			otherLines: true,
			want:       proposal{best: "2.2.3", jump: "2.2.3"},
		},
		{
			name:    "proposes nothing when no candidate has fewer CVEs",
			current: "1.26.20",
			vector:  Vector{0, 0, 1, 0, 0},
			candidates: []Candidate{
				{Version: "1.26.21", Vector: Vector{0, 0, 1, 0, 0}},
				{Version: "2.2.3", Vector: Vector{0, 1, 0, 0, 0}},
				{Version: "1.26.22", Hits: blocked},
			},
			otherLines: true,
			want:       proposal{jump: "2.2.3"},
		},
		{
			name:    "orders 1.10 after 1.9 and 2.0.0rc1 before 2.0.0",
			current: "1.8",
			vector:  Vector{0, 1, 0, 0, 0},
			candidates: []Candidate{
				{Version: "1.10"},
				{Version: "1.9"},
				{Version: "2.0.0"},
				{Version: "2.0.0rc1"},
			},
			want: proposal{best: "1.9", jump: "2.0.0rc1"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := propose(pep440, tc.current, tc.vector, tc.candidates, tc.otherLines); got != tc.want {
				t.Errorf("Propose = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestOrderLeavesTheLineWhenTheEpochDiffers(t *testing.T) {
	t.Run("proposes nothing outside the epoch's line", func(t *testing.T) {
		got := propose(pep440, "1.0", Vector{0, 1, 0, 0, 0}, []Candidate{{Version: "1!1.0"}}, false)
		if want := (proposal{jump: "1!1.0"}); got != want {
			t.Errorf("Propose = %+v, want %+v", got, want)
		}
	})
}

func TestOrderKeyVersions(t *testing.T) {
	t.Run("picks the key versions under PEP 440 order", func(t *testing.T) {
		newer := []string{"1.8.1", "1.9", "1.10", "2.0.0rc1", "2.0.0"}
		got := pep440.KeyVersions("1.8.0", newer, []string{"1.10", "not a version"})
		if want := []string{"1.10", "1.8.1", "2.0.0"}; !slices.Equal(got, want) {
			t.Errorf("KeyVersions = %v, want %v", got, want)
		}
	})
	for _, tc := range []struct {
		name         string
		current      string
		newer, fixed []string
		want         []string
	}{
		{"skips a fixed string that is not a version", "1.8", []string{"1.9", "1.10", "2.0.0"}, []string{"not a version"}, []string{"1.10", "2.0.0"}},
		{"skips a newer string that is not a version", "1.8", []string{"not a version", "1.9", "1.10"}, []string{"1.0"}, []string{"1.9", "1.10"}},
		{"keeps a same-minor latest once", "4.21.2", []string{"4.21.3", "5.0.0"}, nil, []string{"4.21.3", "5.0.0"}},
		{"leaves the line from 100.1 to 101.0", "100.1", []string{"100.2", "101.0"}, nil, []string{"100.2", "101.0"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := pep440.KeyVersions(tc.current, tc.newer, tc.fixed); !slices.Equal(got, tc.want) {
				t.Errorf("KeyVersions(%q, %v, %v) = %v, want %v", tc.current, tc.newer, tc.fixed, got, tc.want)
			}
		})
	}
}

func TestSemVerOrder(t *testing.T) {
	t.Run("gives the same answers as Propose for semver through SemVer", func(t *testing.T) {
		blocked := []Hit{{Signal: TooRecent}}
		sets := []struct {
			current    string
			vector     Vector
			candidates []Candidate
		}{
			{"4.17.1", Vector{0, 1, 0, 0, 0}, []Candidate{{Version: "4.17.3", Vector: Vector{0, 0, 1, 0, 0}}, {Version: "4.22.3"}, {Version: "5.1.0"}}},
			{"4.17.1", Vector{0, 1, 0, 0, 0}, []Candidate{{Version: "4.22.3", Hits: blocked}, {Version: "5.1.0"}}},
			{"0.18.0", Vector{0, 1, 0, 0, 0}, []Candidate{{Version: "0.18.5"}, {Version: "1.2.0", Vector: Vector{0, 0, 1, 0, 0}}, {Version: "1.0.0"}, {Version: "0.19.4"}, {Version: "0.19.1"}}},
			{"0.0.3", Vector{0, 0, 1, 0, 0}, []Candidate{{Version: "0.0.4"}, {Version: "0.1.0"}, {Version: "1.0.0", Hits: blocked}}},
			{"4.21.2", Vector{0, 1, 0, 0, 0}, []Candidate{{Version: "5.0.0"}, {Version: "4.22.0"}, {Version: "4.21.5"}}},
			{"4.21.2", Vector{0, 0, 0, 1, 0}, []Candidate{{Version: "4.22.0", Vector: Vector{0, 0, 0, 1, 0}}}},
			{"4.21.2", Vector{1, 0, 0, 0, 0}, []Candidate{{Version: "4.22.0", Hits: blocked}}},
			{"4.21.2", Vector{1, 0, 0, 0, 0}, nil},
		}
		for _, s := range sets {
			for _, otherLines := range []bool{false, true} {
				b, hb, j, hj := Propose(s.current, s.vector, s.candidates, otherLines)
				want := proposal{}
				if hb {
					want.best = b.Version
				}
				if hj {
					want.jump = j.Version
				}
				if got := propose(SemVer, s.current, s.vector, s.candidates, otherLines); got != want {
					t.Errorf("SemVer.Propose(%s, %v, otherLines %t) = %+v, Propose gives %+v", s.current, s.candidates, otherLines, got, want)
				}
			}
			wantBest, wantOK := Best(s.current, s.vector, s.candidates)
			if got, ok := SemVer.Best(s.current, s.vector, s.candidates); ok != wantOK || got.Version != wantBest.Version {
				t.Errorf("SemVer.Best(%s, %v) = %q (%t), Best gives %q (%t)", s.current, s.candidates, got.Version, ok, wantBest.Version, wantOK)
			}
		}
		for _, k := range []struct {
			current      string
			newer, fixed []string
		}{
			{"4.21.2", []string{"4.21.3", "4.22.0", "4.22.1", "4.22.3", "5.0.0", "5.2.1"}, []string{"4.22.1, 5.0.0-beta.3", "not-a-version"}},
			{"0.18.0", []string{"0.18.1", "0.19.0", "0.20.0", "1.0.0"}, []string{"0.19.0"}},
			{"0.0.3", []string{"0.0.4", "0.1.0"}, nil},
			{"1.0.0", nil, nil},
		} {
			want := KeyVersions(k.current, k.newer, k.fixed)
			if got := SemVer.KeyVersions(k.current, k.newer, k.fixed); !slices.Equal(got, want) {
				t.Errorf("SemVer.KeyVersions(%s, %v, %v) = %v, KeyVersions gives %v", k.current, k.newer, k.fixed, got, want)
			}
		}
	})
}
