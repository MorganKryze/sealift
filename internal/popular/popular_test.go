package popular

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/MorganKryze/sealift/internal/store"
	"github.com/MorganKryze/sealift/npm"
	"github.com/MorganKryze/sealift/pip"
)

// listOf builds a list of eco holding names, the first the most downloaded.
func listOf(t *testing.T, eco store.Ecosystem, names ...string) *List {
	t.Helper()
	f := File{Ecosystem: eco, Date: "2026-12-03", Period: "week"}
	for i, n := range names {
		f.Names = append(f.Names, Name{Name: n, Downloads: int64(1000 - i)})
	}
	data, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	l, err := parse(data)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestFoldsReactDomSpellingsToOneName(t *testing.T) {
	for _, name := range []string{"react_dom", "react-dom", "React.Dom", "reactdom", "react__dom"} {
		if got := Fold(store.NPM, name); got != "reactdom" {
			t.Errorf("Fold(npm, %q) = %q, want reactdom", name, got)
		}
	}
	l := listOf(t, store.NPM, "react-dom", "lodash")
	got, ok := l.SameFold("react_dom")
	if !ok || got.Name != "react-dom" {
		t.Errorf("SameFold(react_dom) = %+v, %v; want react-dom", got, ok)
	}
	if got, ok := l.SameFold("react-dom"); ok {
		t.Errorf("SameFold(react-dom) = %+v, want nothing for the list's own name", got)
	}
	if got, ok := l.SameFold("lodahs"); ok {
		t.Errorf("SameFold(lodahs) = %+v, want nothing for another fold", got)
	}
}

func TestFoldsAPipNameAfterPEP503(t *testing.T) {
	for _, name := range []string{"Typing_Extensions", "typing-extensions", "typing.extensions", "typing--extensions"} {
		if got := Fold(store.Pip, name); got != "typingextensions" {
			t.Errorf("Fold(pip, %q) = %q, want typingextensions", name, got)
		}
	}
	l := listOf(t, store.Pip, "typing-extensions", "requests")
	if got, ok := l.SameFold("Typing_Extensions"); ok {
		t.Errorf("SameFold(Typing_Extensions) = %+v; PEP 503 makes it the list's own name", got)
	}
	if got, ok := l.SameFold("typingextensions"); !ok || got.Name != "typing-extensions" {
		t.Errorf("SameFold(typingextensions) = %+v, %v; want typing-extensions", got, ok)
	}
}

func TestFindsAPopularNameOneLetterAway(t *testing.T) {
	l := listOf(t, store.NPM, "lodash", "express")
	for _, c := range []struct{ name, want string }{
		{"lodas", "lodash"},   // deletion
		{"lodassh", "lodash"}, // insertion
		{"lodasx", "lodash"},  // substitution
		{"exxpress", "express"},
		{"Lodas", "lodash"},
	} {
		got, edits, ok := l.Near(c.name)
		if !ok || got.Name != c.want || edits != 1 {
			t.Errorf("Near(%q) = %+v, %d, %v; want %s at 1 edit", c.name, got, edits, ok, c.want)
		}
		if got.Rank == 0 {
			t.Errorf("Near(%q) gives no rank", c.name)
		}
	}
	if got, _, ok := l.Near("left-pad"); ok {
		t.Errorf("Near(left-pad) = %+v, want nothing", got)
	}
}

func TestCountsASwapOfNeighboursAsOneEdit(t *testing.T) {
	if got := Edits("lodash", "lodahs", 2); got != 1 {
		t.Errorf("Edits(lodash, lodahs) = %d, want 1", got)
	}
	if got := Edits("ab", "ba", 2); got != 1 {
		t.Errorf("Edits(ab, ba) = %d, want 1", got)
	}
	got, edits, ok := listOf(t, store.NPM, "lodash").Near("lodahs")
	if !ok || got.Name != "lodash" || edits != 1 {
		t.Errorf("Near(lodahs) = %+v, %d, %v; want lodash at 1 edit", got, edits, ok)
	}
}

func TestEditsStopsPastItsLimit(t *testing.T) {
	for _, c := range []struct {
		a, b  string
		limit int
		want  int
	}{
		{"", "", 1, 0},
		{"abc", "abc", 1, 0},
		{"kitten", "sitting", 5, 3},
		{"kitten", "sitting", 1, 2},
		{"a", "abcdef", 2, 3},
		{"ca", "abc", 3, 3},
	} {
		if got := Edits(c.a, c.b, c.limit); got != c.want {
			t.Errorf("Edits(%q, %q, %d) = %d, want %d", c.a, c.b, c.limit, got, c.want)
		}
	}
}

func TestKeepsTheScopeInTheDistance(t *testing.T) {
	if got := Fold(store.NPM, "@Types/React_Dom"); got != "@types/reactdom" {
		t.Errorf("Fold(@Types/React_Dom) = %q, want @types/reactdom", got)
	}
	l := listOf(t, store.NPM, "lodash", "@types/node")
	if got, _, ok := l.Near("@acme/lodahs"); ok {
		t.Errorf("Near(@acme/lodahs) = %+v; the scope is part of the name", got)
	}
	got, edits, ok := l.Near("@typess/node")
	if !ok || got.Name != "@types/node" || edits != 1 {
		t.Errorf("Near(@typess/node) = %+v, %d, %v; want @types/node at 1 edit", got, edits, ok)
	}
}

func TestFindsANameTwoLettersAwayOnlyWhenThePopularOneHas12CharactersOrMore(t *testing.T) {
	l := listOf(t, store.NPM, "autoprefixer", "querystring", "lodash")
	got, edits, ok := l.Near("autoprafixor")
	if !ok || got.Name != "autoprefixer" || edits != 2 {
		t.Errorf("Near(autoprafixor) = %+v, %d, %v; want autoprefixer at 2 edits", got, edits, ok)
	}
	for _, name := range []string{"quarystrinq", "lodaxx"} {
		if got, edits, ok := l.Near(name); ok {
			t.Errorf("Near(%q) = %+v at %d edits; two edits count only from 12 characters", name, got, edits)
		}
	}
	if got, edits, ok := l.Near("autoprefixr"); !ok || got.Name != "autoprefixer" || edits != 1 {
		t.Errorf("Near(autoprefixr) = %+v, %d, %v; want autoprefixer at 1 edit", got, edits, ok)
	}
}

func TestFindsNothingForANameOnTheList(t *testing.T) {
	l := listOf(t, store.NPM, "react", "preact")
	for _, name := range []string{"react", "preact"} {
		if got, _, ok := l.Near(name); ok {
			t.Errorf("Near(%q) = %+v, want nothing for a name on the list", name, got)
		}
	}
	p := listOf(t, store.Pip, "typing-extensions", "typing-extension")
	if got, _, ok := p.Near("Typing_Extensions"); ok {
		t.Errorf("Near(Typing_Extensions) = %+v, want nothing for a name on the list after PEP 503", got)
	}
}

func TestNamesTheListByItsDateAndTheSha256OfItsBytes(t *testing.T) {
	data := []byte(`{"ecosystem":"npm","date":"2026-12-03","period":"week","sources":[],"names":[["react",10]]}`)
	l, err := parse(data)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	want := "2026-12-03 sha256:" + hex.EncodeToString(sum[:])
	if got := l.Version(); got != want {
		t.Errorf("Version() = %q, want %q", got, want)
	}
	for eco, file := range map[store.Ecosystem]string{store.NPM: "npm.json", store.Pip: "pypi.json"} {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(raw)
		if got := Of(eco).Sha256; got != hex.EncodeToString(sum[:]) {
			t.Errorf("Of(%s).Sha256 = %s, want the sha256 of %s", eco, got, file)
		}
	}
}

func TestReadsEachEmbeddedListWithAtMost10000NamesInRankOrder(t *testing.T) {
	day := regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
	for eco, valid := range map[store.Ecosystem]func(string) bool{
		store.NPM: npm.ValidName,
		store.Pip: func(n string) bool { return pip.ValidName(n) && pip.Normalize(n) == n },
	} {
		l := Of(eco)
		if l == nil {
			t.Fatalf("Of(%s) = nil", eco)
		}
		if l.Ecosystem != eco || !day.MatchString(l.Date) || (eco == store.Pip) != (l.Period == "month") {
			t.Errorf("Of(%s) = %s %s %s", eco, l.Ecosystem, l.Date, l.Period)
		}
		if len(l.Names) < 1000 || len(l.Names) > 10000 {
			t.Errorf("Of(%s) holds %d names, want 1,000 to 10,000", eco, len(l.Names))
		}
		seen := map[string]bool{}
		for i, n := range l.Names {
			if !valid(n.Name) || n.Rank != i+1 || seen[n.Name] {
				t.Errorf("Of(%s) name %d = %+v, want a valid unique name ranked %d", eco, i, n, i+1)
			}
			seen[n.Name] = true
			if eco == store.Pip && n.Downloads < 1 {
				t.Errorf("Of(pip) name %d = %+v, want a download count", i, n)
			}
			if eco == store.NPM && n.Downloads != 0 {
				t.Errorf("Of(npm) name %d = %+v, want no download count", i, n)
			}
			if eco == store.Pip && i > 0 {
				prev := l.Names[i-1]
				if prev.Downloads < n.Downloads || (prev.Downloads == n.Downloads && prev.Name >= n.Name) {
					t.Errorf("Of(%s) names %d and %d out of order: %+v then %+v", eco, i-1, i, prev, n)
				}
			}
		}
	}
	if Of("cargo") != nil {
		t.Error("Of(cargo) gives a list")
	}
}

func TestRanksAnNPMNameWithoutADownloadCount(t *testing.T) {
	data := []byte(`{"ecosystem":"npm","date":"2026-12-03","sources":[],"names":["semver","debug"]}`)
	l, err := parse(data)
	if err != nil {
		t.Fatal(err)
	}
	want := []Name{{Name: "semver", Rank: 1}, {Name: "debug", Rank: 2}}
	if len(l.Names) != 2 || l.Names[0] != want[0] || l.Names[1] != want[1] {
		t.Errorf("names = %+v, want %+v", l.Names, want)
	}
	got, edits, ok := l.Near("debgu")
	if !ok || edits != 1 || got.Rank != 2 || got.Downloads != 0 {
		t.Errorf("Near(debgu) = %+v, %d, %v; want debug ranked 2 with no count", got, edits, ok)
	}
}

func TestRanksAPyPINameAndKeepsItsCount(t *testing.T) {
	data := []byte(`{"ecosystem":"pip","date":"2026-12-03","period":"month","sources":[],"names":[["boto3",30],["packaging",20]]}`)
	l, err := parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if want := (Name{Name: "packaging", Rank: 2, Downloads: 20}); l.Names[1] != want {
		t.Errorf("name 2 = %+v, want %+v", l.Names[1], want)
	}
}

func TestNearKeepsTheFewestEditsWhereverTheyRank(t *testing.T) {
	for _, names := range [][]string{
		{"abcdefghijkl", "abcdefghijklm"},
		{"abcdefghijklm", "abcdefghijkl"},
	} {
		l := listOf(t, store.NPM, names...)
		got, edits, ok := l.Near("abcdefghijkx")
		if !ok || got.Name != "abcdefghijkl" || edits != 1 {
			t.Errorf("list %v: Near(abcdefghijkx) = %q %d %v, want abcdefghijkl at 1 edit", names, got.Name, edits, ok)
		}
	}
}

func TestNearBreaksATieForTheBestRanked(t *testing.T) {
	l := listOf(t, store.NPM, "lodash", "lodasx")
	if got, edits, ok := l.Near("lodasq"); !ok || got.Name != "lodash" || got.Rank != 1 || edits != 1 {
		t.Errorf("Near(lodasq) = %+v %d %v, want lodash, rank 1, 1 edit", got, edits, ok)
	}
}

func TestNearCountsTheListNamesOwnCharactersForTheTwoEditRule(t *testing.T) {
	// content-type has 12 characters, its fold contenttype 11.
	l := listOf(t, store.NPM, "content-type")
	if got, edits, ok := l.Near("contnt-typ"); !ok || got.Name != "content-type" || edits != 2 {
		t.Errorf("Near(contnt-typ) = %q %d %v, want content-type at 2 edits", got.Name, edits, ok)
	}
}

func TestLoadRefusesAFileOfAnotherEcosystemAndSaysWhy(t *testing.T) {
	if _, err := load(store.Pip, npmFile); err == nil || !strings.Contains(err.Error(), "holds the npm list") {
		t.Errorf("load(pip, npm.json) = %v, want an error naming the npm list", err)
	}
	if _, err := load(store.NPM, []byte("{")); err == nil {
		t.Error("load of a broken file returned no error")
	}
}

func TestRecordsEachEmbeddedListsSha256InSHA256SUMS(t *testing.T) {
	sums, err := os.ReadFile("SHA256SUMS")
	if err != nil {
		t.Fatal(err)
	}
	for eco, file := range map[store.Ecosystem]string{store.NPM: "npm.json", store.Pip: "pypi.json"} {
		if line := Of(eco).Sha256 + "  " + file + "\n"; !strings.Contains(string(sums), line) {
			t.Errorf("SHA256SUMS = %q, want the line %q", sums, line)
		}
	}
}

func TestEachEmbeddedListCarriesItsSourcesLicenceNotice(t *testing.T) {
	for _, eco := range []store.Ecosystem{store.NPM, store.Pip} {
		var f File
		if err := json.Unmarshal(lists[eco], &f); err != nil {
			t.Fatal(err)
		}
		for _, s := range f.Sources {
			if s.Holder == "" || s.LicenceURL == "" || s.Changes == "" || len(s.Sha256) != 64 {
				t.Errorf("%s source %s lacks its holder, licence link, changes or sha256: %+v", eco, s.URL, s)
			}
			if s.Licence == "MIT" && !strings.Contains(s.Notice, "Copyright (c) Titus Wormer") {
				t.Errorf("%s source %s lacks the MIT copyright and permission notice", eco, s.URL)
			}
		}
	}
}
