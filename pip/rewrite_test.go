package pip

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
	"time"
)

// hx is a sha256 hex digest made of one repeated character, so a test reads
// which hash went where.
func hx(c byte) string { return strings.Repeat(string(c), 64) }

func opt(c byte) string { return "--hash=sha256:" + hx(c) }

func fixture(t *testing.T, name string) File {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "rewrite", name))
	if err != nil {
		t.Fatal(err)
	}
	return File{Name: name, Data: data}
}

func rewriteOne(t *testing.T, f File, moves map[string]Move) Rewritten {
	t.Helper()
	out, err := Rewrite([]File{f}, moves)
	if err != nil {
		t.Fatalf("Rewrite: %v", err)
	}
	if len(out) != 1 {
		t.Fatalf("rewritten files = %d, want 1", len(out))
	}
	return out[0]
}

func replaceOnce(t *testing.T, s, old, repl string) string {
	t.Helper()
	if strings.Count(s, old) != 1 {
		t.Fatalf("%q appears %d times in the fixture", old, strings.Count(s, old))
	}
	return strings.Replace(s, old, repl, 1)
}

func TestRewriteChangesOnlyTheMovedPinsVersion(t *testing.T) {
	f := fixture(t, "plain.txt")
	got, err := Rewrite([]File{f}, map[string]Move{
		"requests": {Version: "2.32.3", Hashes: []string{hx('8')}},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []Rewritten{{
		Name: "plain.txt",
		Text: []byte(replaceOnce(t, string(f.Data), "requests==2.31.0", "requests==2.32.3")),
		Changes: []Change{{
			Name: "requests", Line: 3, From: "2.31.0", To: "2.32.3",
			Before: []string{"requests==2.31.0   # keep in step with urllib3"},
			After:  []string{"requests==2.32.3   # keep in step with urllib3"},
		}},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}
}

func TestRewriteKeepsEveryOtherByteOfTheFile(t *testing.T) {
	f := fixture(t, "hashes.txt")
	got := rewriteOne(t, f, map[string]Move{
		"requests": {Version: "2.32.3", Hashes: []string{hx('9'), hx('8')}},
		"urllib3":  {Version: "2.2.3", Hashes: []string{hx('b'), hx('a')}},
	})
	want := string(f.Data)
	want = replaceOnce(t, want,
		"requests==2.31.0 \\\n    "+opt('3')+" \\\n    "+opt('4')+"\n",
		"requests==2.32.3 \\\n    "+opt('8')+" \\\n    "+opt('9')+"\n")
	want = replaceOnce(t, want,
		"urllib3==2.2.2 "+opt('5')+" "+opt('6')+"\n",
		"urllib3==2.2.3 "+opt('a')+" "+opt('b')+"\n")
	if string(got.Text) != want {
		t.Fatalf("text:\n%s\nwant:\n%s", got.Text, want)
	}
	if len(got.Changes) != 2 || got.Changes[0].Line != 6 || got.Changes[1].Line != 10 {
		t.Fatalf("changes = %+v", got.Changes)
	}
	for _, c := range got.Changes {
		if c.Hashes != HashesRewritten {
			t.Errorf("%s hashes = %q, want rewritten", c.Name, c.Hashes)
		}
	}
}

func TestRewriteKeepsCRLFLineEndsAndAByteOrderMark(t *testing.T) {
	f := fixture(t, "crlf-bom.txt")
	got := rewriteOne(t, f, map[string]Move{
		"requests": {Version: "2.32.3", Hashes: []string{hx('9'), hx('8')}},
	})
	want := "\xef\xbb\xbfcertifi==2024.8.30\r\n" +
		"requests==2.32.3 \\\r\n    " + opt('8') + " \\\r\n    " + opt('9') + "\r\n" +
		"urllib3==2.2.2\r\n"
	if string(got.Text) != want {
		t.Fatalf("text = %q\nwant   %q", got.Text, want)
	}
	c := got.Changes[0]
	if !reflect.DeepEqual(c.Before, []string{"requests==2.31.0 \\", "    " + opt('3')}) {
		t.Errorf("before = %q", c.Before)
	}
	if !reflect.DeepEqual(c.After, []string{"requests==2.32.3 \\", "    " + opt('8') + " \\", "    " + opt('9')}) {
		t.Errorf("after = %q", c.After)
	}
}

func TestRewriteKeepsThePinsSpellingExtrasMarkerAndComment(t *testing.T) {
	f := fixture(t, "markers-extras.txt")
	got := rewriteOne(t, f, map[string]Move{
		"requests": {Version: "2.32.3"},
		"orjson":   {Version: "3.10.12"},
	})
	want := string(f.Data)
	want = replaceOnce(t, want, "]==2.31.0 ;", "]==2.32.3 ;")
	want = replaceOnce(t, want, "orjson == 3.10.7 ;", "orjson == 3.10.12 ;")
	if string(got.Text) != want {
		t.Fatalf("text:\n%s\nwant:\n%s", got.Text, want)
	}
	if got.Changes[0].Name != "Requests" || got.Changes[1].Name != "orjson" {
		t.Errorf("names = %q, %q", got.Changes[0].Name, got.Changes[1].Name)
	}
	wantAfter := `Requests[socks, security]==2.32.3 ; python_version >= "3.8"  # proxies through SOCKS`
	if !reflect.DeepEqual(got.Changes[0].After, []string{wantAfter}) {
		t.Errorf("after = %q", got.Changes[0].After)
	}
}

func TestRewriteRewritesAPinSpreadOverContinuationLines(t *testing.T) {
	data := "certifi==2024.8.30\n" +
		"requests \\\n" +
		"    ==2.31.0 \\\n" +
		"    " + opt('3') + " \\\n" +
		"    " + opt('4') + "  # both wheels\n" +
		"urllib3==2.2.2\n"
	got := rewriteOne(t, File{Name: "r.txt", Data: []byte(data)}, map[string]Move{
		"requests": {Version: "2.32.3", Hashes: []string{hx('8'), hx('9'), hx('a')}},
	})
	after := []string{
		"requests \\",
		"    ==2.32.3 \\",
		"    " + opt('8') + " \\",
		"    " + opt('9') + " \\",
		"    " + opt('a') + "  # both wheels",
	}
	want := "certifi==2024.8.30\n" + strings.Join(after, "\n") + "\nurllib3==2.2.2\n"
	if string(got.Text) != want {
		t.Fatalf("text:\n%s\nwant:\n%s", got.Text, want)
	}
	c := got.Changes[0]
	if c.Line != 2 || len(c.Before) != 4 || !reflect.DeepEqual(c.After, after) {
		t.Fatalf("change = %+v", c)
	}
}

func TestRewriteWritesOneHashPerFileOfTheReleaseSorted(t *testing.T) {
	got := rewriteOne(t, File{Name: "r.txt", Data: []byte("requests==2.31.0 " + opt('3') + "\n")}, map[string]Move{
		"requests": {Version: "2.32.3", Hashes: []string{strings.ToUpper(hx('b')), hx('9'), hx('b'), hx('a')}},
	})
	want := "requests==2.32.3 " + opt('9') + " " + opt('a') + " " + opt('b') + "\n"
	if string(got.Text) != want {
		t.Fatalf("text = %q\nwant   %q", got.Text, want)
	}
	if got.Changes[0].Hashes != HashesRewritten {
		t.Errorf("hashes = %q", got.Changes[0].Hashes)
	}
}

func TestRewriteLaysOutTheHashesAsTheFileLaidThemOut(t *testing.T) {
	tests := []struct {
		name, data, want string
		hashes           []string
	}{
		{
			"one per line from a single hash",
			"requests==2.31.0 \\\n    " + opt('3') + "\n",
			"requests==2.32.3 \\\n    " + opt('8') + " \\\n    " + opt('9') + "\n",
			[]string{hx('8'), hx('9')},
		},
		{
			"on the pin's line with two spaces",
			"requests==2.31.0  " + opt('3') + "  " + opt('4') + "\n",
			"requests==2.32.3  " + opt('8') + "  " + opt('9') + "  " + opt('a') + "\n",
			[]string{hx('8'), hx('9'), hx('a')},
		},
		{
			"an option and its value apart",
			"requests==2.31.0 --hash sha256:" + hx('3') + "\n",
			"requests==2.32.3 " + opt('8') + " " + opt('9') + "\n",
			[]string{hx('8'), hx('9')},
		},
		{
			"tab indents, fewer hashes",
			"requests==2.31.0 \\\n\t" + opt('3') + " \\\n\t" + opt('4') + "\n",
			"requests==2.32.3 \\\n\t" + opt('8') + "\n",
			[]string{hx('8')},
		},
		{
			"two options on one line after the pin's continuation",
			"requests==2.31.0 \\\n    " + opt('3') + "  " + opt('4') + "\n",
			"requests==2.32.3 \\\n    " + opt('8') + "  " + opt('9') + "\n",
			[]string{hx('8'), hx('9')},
		},
		{
			"an indented pin",
			"  requests==2.31.0 " + opt('3') + "\n",
			"  requests==2.32.3 " + opt('8') + " " + opt('9') + "\n",
			[]string{hx('8'), hx('9')},
		},
		{
			"a lone carriage return before the version",
			"requests==\r2.31.0\n",
			"requests==\r2.32.3\n",
			nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := rewriteOne(t, File{Name: "r.txt", Data: []byte(tt.data)}, map[string]Move{
				"requests": {Version: "2.32.3", Hashes: tt.hashes},
			})
			if string(got.Text) != tt.want {
				t.Fatalf("text = %q\nwant   %q", got.Text, tt.want)
			}
		})
	}
}

func TestRewriteSpacesTheHashesPlainlyPastALongSeparator(t *testing.T) {
	indent := strings.Repeat(" ", 40)
	tests := []struct{ name, data, want string }{
		{
			"spaces on the pin's line",
			"requests==2.31.0 " + opt('3') + strings.Repeat(" ", 15000) + opt('4') + "\n",
			"requests==2.32.3 " + opt('8') + " " + opt('9') + "\n",
		},
		{
			"a deep indent on the next line",
			"requests==2.31.0 \\\n" + indent + opt('3') + "\n",
			"requests==2.32.3 \\\n" + indent + opt('8') + " \\\n    " + opt('9') + "\n",
		},
		{
			"a deep indent after a CRLF",
			"requests==2.31.0 \\\r\n" + indent + opt('3') + "\r\n",
			"requests==2.32.3 \\\r\n" + indent + opt('8') + " \\\r\n    " + opt('9') + "\r\n",
		},
		{
			"a separator of 24 bytes stays",
			"requests==2.31.0 \\\n" + strings.Repeat(" ", 21) + opt('3') + "\n",
			"requests==2.32.3 \\\n" + strings.Repeat(" ", 21) + opt('8') + " \\\n" + strings.Repeat(" ", 21) + opt('9') + "\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := rewriteOne(t, File{Name: "r.txt", Data: []byte(tt.data)}, map[string]Move{
				"requests": {Version: "2.32.3", Hashes: []string{hx('8'), hx('9')}},
			})
			if string(got.Text) != tt.want {
				t.Fatalf("text = %.200q\nwant   %.200q", got.Text, tt.want)
			}
		})
	}
}

// A moved pin may grow its file by 300 options of 102 bytes, separator
// included. Here the separator sits at its 24-byte bound and the version
// grows by 126 bytes: 24 bytes past what the pin may add.
func TestRewriteRefusesAFilePastItsSizeBoundNamingIt(t *testing.T) {
	hashes := make([]string, 300)
	for i := range hashes {
		hashes[i] = fmt.Sprintf("%064x", i)
	}
	data := []byte("requests==2 \\\n" + strings.Repeat(" ", 21) + opt('3') + "\n")
	version := "1" + strings.Repeat(".0", 63)
	got, err := Rewrite([]File{{Name: "r.txt", Data: data}}, map[string]Move{"requests": {Version: version, Hashes: hashes}})
	if err == nil {
		t.Fatalf("no error, got %d bytes", len(got[0].Text))
	}
	for _, w := range []string{"r.txt", "bytes"} {
		if !strings.Contains(err.Error(), w) {
			t.Errorf("error %q lacks %q", err, w)
		}
	}
	got, err = Rewrite([]File{{Name: "r.txt", Data: data}}, map[string]Move{"requests": {Version: version[:len(version)-24], Hashes: hashes}})
	if err != nil || len(got) != 1 {
		t.Fatalf("at the bound: %v", err)
	}
}

func TestRewriteSaysPartialWhenSomeFileOfTheReleaseHasNoSha256(t *testing.T) {
	got := rewriteOne(t, File{Name: "r.txt", Data: []byte("requests==2.31.0 \\\n    " + opt('3') + "\n")}, map[string]Move{
		"requests": {Version: "2.32.3", Hashes: []string{hx('8')}, Missing: 2},
	})
	if want := "requests==2.32.3 \\\n    " + opt('8') + "\n"; string(got.Text) != want {
		t.Fatalf("text = %q\nwant   %q", got.Text, want)
	}
	if got.Changes[0].Hashes != HashesPartial {
		t.Errorf("hashes = %q, want partial", got.Changes[0].Hashes)
	}
}

func TestRewriteDropsTheOptionsWhenNoFileHasASha256(t *testing.T) {
	tests := []struct {
		name, data, want string
		after            []string
	}{
		{
			"one per line",
			"requests==2.31.0 \\\n    " + opt('3') + " \\\n    " + opt('4') + "\nurllib3==2.2.2\n",
			"requests==2.32.3\nurllib3==2.2.2\n",
			[]string{"requests==2.32.3"},
		},
		{
			"on the pin's line, before a comment",
			"requests==2.31.0 " + opt('3') + "  # pinned\n",
			"requests==2.32.3  # pinned\n",
			[]string{"requests==2.32.3  # pinned"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := rewriteOne(t, File{Name: "r.txt", Data: []byte(tt.data)}, map[string]Move{
				"requests": {Version: "2.32.3", Missing: 3},
			})
			if string(got.Text) != tt.want {
				t.Fatalf("text = %q\nwant   %q", got.Text, tt.want)
			}
			c := got.Changes[0]
			if c.Hashes != HashesDropped || !reflect.DeepEqual(c.After, tt.after) {
				t.Errorf("change = %+v", c)
			}
		})
	}
}

func TestRewriteLeavesAFileWithNoMovedPinOut(t *testing.T) {
	files := []File{
		{Name: "b.txt", Data: []byte("urllib3==2.2.2\n")},
		{Name: "a.txt", Data: []byte("requests==2.31.0\n")},
		{Name: "c.txt", Data: []byte("certifi==2024.8.30\n")},
	}
	got, err := Rewrite(files, map[string]Move{
		"requests": {Version: "2.32.3"},
		"certifi":  {Version: "2024.08.30"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Name != "a.txt" {
		t.Fatalf("rewritten = %+v", got)
	}
	none, err := Rewrite(files, nil)
	if err != nil || len(none) != 0 {
		t.Fatalf("no moves: %+v, %v", none, err)
	}
}

func TestRewriteRewritesAConstraintPinInItsFile(t *testing.T) {
	files := []File{
		{Name: "requirements.txt", Data: []byte("-c constraints.txt\nrequests==2.31.0\n")},
		{Name: "constraints.txt", Data: []byte("# shared\nurllib3==2.2.2\n")},
	}
	got, err := Rewrite(files, map[string]Move{"urllib3": {Version: "2.2.3"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Name != "constraints.txt" || string(got[0].Text) != "# shared\nurllib3==2.2.3\n" {
		t.Fatalf("rewritten = %+v", got)
	}
	if got[0].Changes[0].Line != 2 {
		t.Errorf("line = %d", got[0].Changes[0].Line)
	}
}

func TestRewriteRefusesAMoveToAVersionThatIsNotExactNamingIt(t *testing.T) {
	plain := []File{{Name: "r.txt", Data: []byte("requests==2.31.0\n")}}
	tests := []struct {
		name  string
		files []File
		move  Move
		words []string
	}{
		{"wildcard", plain, Move{Version: "2.*"}, []string{"requests", `"2.*"`}},
		{"local version", plain, Move{Version: "2.32.3+local"}, []string{"requests", `"2.32.3+local"`}},
		{"empty", plain, Move{}, []string{"requests", `""`}},
		{"a line end", plain, Move{Version: "2.32.3\nevil==1.0"}, []string{"requests", "not an exact version"}},
		{"a hash that is not sha256 hex", plain, Move{Version: "2.32.3", Hashes: []string{"md5:abc"}}, []string{"requests", "sha256"}},
		{"a file that does not parse", []File{{Name: "r.txt", Data: []byte("x==1\nrequests>=2\n")}}, Move{Version: "2.32.3"}, []string{"r.txt:2", "pin with =="}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Rewrite(tt.files, map[string]Move{"requests": tt.move})
			if err == nil {
				t.Fatalf("no error, got %+v", got)
			}
			for _, w := range tt.words {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("error %q lacks %q", err, w)
				}
			}
		})
	}
}

func TestRewriteWritesAtMost300HashesPerPin(t *testing.T) {
	hashes := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf("%064x", i)
		}
		return out
	}
	data := []byte("requests==2.31.0 " + opt('3') + "\n")
	at := rewriteOne(t, File{Name: "r.txt", Data: data}, map[string]Move{"requests": {Version: "2.32.3", Hashes: hashes(300)}})
	if n := strings.Count(string(at.Text), "--hash="); n != 300 || at.Changes[0].Hashes != HashesRewritten {
		t.Fatalf("300 files: %d options, state %q", n, at.Changes[0].Hashes)
	}
	over := rewriteOne(t, File{Name: "r.txt", Data: data}, map[string]Move{"requests": {Version: "2.32.3", Hashes: hashes(301)}})
	if string(over.Text) != "requests==2.32.3\n" || over.Changes[0].Hashes != HashesDropped {
		t.Fatalf("301 files: %q, state %q", over.Text, over.Changes[0].Hashes)
	}
}

func TestRewriteReadsBackItsOwnRewriteAt300HashesPerPin(t *testing.T) {
	hashes := make([]string, 300)
	for i := range hashes {
		hashes[i] = fmt.Sprintf("%064x", i)
	}
	tests := []struct{ name, data string }{
		{"one per line", "requests==2.31.0 \\\n    " + opt('3') + "\n"},
		{"one per line after a CRLF", "requests==2.31.0 \\\r\n    " + opt('3') + "\r\n"},
		{"a separator at its bound", "requests==2.31.0 \\\n" + strings.Repeat(" ", 21) + opt('3') + "\n"},
		{"on the pin's line", "requests==2.31.0 " + opt('3') + "\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := rewriteOne(t, File{Name: "r.txt", Data: []byte(tt.data)}, map[string]Move{
				"requests": {Version: "2.32.3", Hashes: hashes},
			})
			set, probs := ParseFiles([]File{{Name: "r.txt", Data: got.Text}})
			if len(probs) > 0 {
				t.Fatalf("the rewritten file does not parse: %+v", probs)
			}
			if len(set.Requirements) != 1 || set.Requirements[0].Version != "2.32.3" || !reflect.DeepEqual(set.Requirements[0].Hashes, hashes) {
				t.Fatalf("pins = %+v", set.Requirements)
			}
		})
	}
}

func TestRewriteRefusesAPinPastTheParsersLineBoundNamingIt(t *testing.T) {
	spaces := MaxLineBytes - 20000
	if spaces <= 0 {
		t.Fatalf("a line of %d bytes cannot hold 300 hashes", MaxLineBytes)
	}
	hashes := make([]string, 300)
	for i := range hashes {
		hashes[i] = fmt.Sprintf("%064x", i)
	}
	data := []byte("requests==2.31.0" + strings.Repeat(" ", spaces) + opt('3') + "\n")
	got, err := Rewrite([]File{{Name: "r.txt", Data: data}}, map[string]Move{"requests": {Version: "2.32.3", Hashes: hashes}})
	if err == nil {
		t.Fatalf("no error, got %d bytes", len(got[0].Text))
	}
	for _, w := range []string{"r.txt:1", "requests", fmt.Sprint(MaxLineBytes)} {
		if !strings.Contains(err.Error(), w) {
			t.Errorf("error %q lacks %q", err, w)
		}
	}
}

// hashes300 is a release of 300 files, distinct per seed.
func hashes300(seed int) []string {
	out := make([]string, 300)
	for i := range out {
		out[i] = fmt.Sprintf("%032x%032x", seed, i)
	}
	return out
}

// manyPins writes n pins, each with one --hash after sep, and moves each to
// a release of 300 files.
func manyPins(n int, sep string) (File, map[string]Move) {
	var b strings.Builder
	moves := map[string]Move{}
	for i := range n {
		name := fmt.Sprintf("pkg%03d", i)
		fmt.Fprintf(&b, "%s==1.0%s--hash=sha256:%064x\n", name, sep, i)
		moves[name] = Move{Version: "1.1", Hashes: hashes300(i)}
	}
	return File{Name: "r.txt", Data: []byte(b.String())}, moves
}

// commentLines is n bytes of comment lines, none past the parser's line bound.
func commentLines(n int) string {
	var b strings.Builder
	for n > 0 {
		l := min(n, 1000)
		if l == 1 {
			b.WriteString("\n")
		} else {
			b.WriteString("#" + strings.Repeat("x", l-2) + "\n")
		}
		n -= l
	}
	return b.String()
}

const onePerLine = " \\\n    "

// atLineBound pads one pin moved to 300 hashes, one per line, with comment
// lines so the rewritten file has MaxLines plus over lines: the pin takes
// its own line and one per hash.
func atLineBound(over int) (File, map[string]Move) {
	f, moves := manyPins(1, onePerLine)
	f.Data = append(f.Data, strings.Repeat("#\n", MaxLines-301+over)...)
	return f, moves
}

// atSizeBound pads one pin moved to 300 hashes on its line with comment
// lines so the rewritten file has MaxFileBytes plus over bytes.
func atSizeBound(t *testing.T, over int) (File, map[string]Move) {
	f, moves := manyPins(1, " ")
	pin := rewriteOne(t, f, moves)
	f.Data = append(f.Data, commentLines(MaxFileBytes-len(pin.Text)+over)...)
	return f, moves
}

func TestRewriteKeepsAWholeFileWithinTheParsersBounds(t *testing.T) {
	many, manyMoves := manyPins(30, onePerLine)
	lines, lineMoves := atLineBound(0)
	size, sizeMoves := atSizeBound(t, 0)
	tests := []struct {
		name  string
		f     File
		moves map[string]Move
	}{
		{"30 pins moved to 300 hashes, one per line", many, manyMoves},
		{"lines at the bound", lines, lineMoves},
		{"bytes at the bound", size, sizeMoves},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := rewriteOne(t, tt.f, tt.moves)
			set, probs := ParseFiles([]File{{Name: "r.txt", Data: got.Text}})
			if len(probs) > 0 {
				t.Fatalf("the rewritten file does not parse: %+v", probs[0])
			}
			if len(set.Requirements) != len(tt.moves) {
				t.Fatalf("read back %d pins, want %d", len(set.Requirements), len(tt.moves))
			}
			for _, p := range set.Requirements {
				m := tt.moves[p.Key]
				if p.Version != m.Version || !reflect.DeepEqual(p.Hashes, m.Hashes) {
					t.Fatalf("%s read back as %s with %d hashes", p.Key, p.Version, len(p.Hashes))
				}
			}
		})
	}
}

func TestRewriteRefusesAFilePastTheParsersBoundsNamingThem(t *testing.T) {
	lines, lineMoves := atLineBound(1)
	size, sizeMoves := atSizeBound(t, 1)
	tall, tallMoves := manyPins(40, onePerLine)
	wide, wideMoves := manyPins(45, " ")
	tests := []struct {
		name  string
		f     File
		moves map[string]Move
		bound int
	}{
		{"one line past the bound", lines, lineMoves, MaxLines},
		{"40 pins moved to 300 hashes, one per line", tall, tallMoves, MaxLines},
		{"one byte past the bound", size, sizeMoves, MaxFileBytes},
		{"45 pins moved to 300 hashes on their lines", wide, wideMoves, MaxFileBytes},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Rewrite([]File{tt.f}, tt.moves)
			if err == nil {
				t.Fatalf("no error, got %d bytes", len(got[0].Text))
			}
			for _, w := range []string{"r.txt", fmt.Sprint(tt.bound)} {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("error %q lacks %q", err, w)
				}
			}
		})
	}
}

// The most pins the parser takes, each with a hash and each moved, 7 of
// them to a release of 300 files: about 1,030,000 bytes written, just under
// the parser's file bound.
func TestRewriteCostStaysBounded(t *testing.T) {
	var b strings.Builder
	moves := map[string]Move{}
	for i := range MaxPins {
		name := fmt.Sprintf("pkg%04d", i)
		fmt.Fprintf(&b, "%s==1.0.0 --hash=sha256:%064x\n", name, i)
		n := 2
		if i%800 == 0 {
			n = 300
		}
		hashes := make([]string, n)
		for j := range hashes {
			hashes[j] = fmt.Sprintf("%032x%032x", i, j)
		}
		moves[name] = Move{Version: "1.1.0", Hashes: hashes}
	}
	checkRewriteCost(t, []File{{Name: "r.txt", Data: []byte(b.String())}}, moves)
}

// Pins whose two options sit 15,000 spaces apart, each moved to a release
// of 300 files: copying that separator 299 times would write 179 MB.
func TestRewriteCostStaysBoundedWithLongSeparators(t *testing.T) {
	var b strings.Builder
	moves := map[string]Move{}
	gap := strings.Repeat(" ", 15000)
	for i := range 40 {
		name := fmt.Sprintf("pkg%02d", i)
		fmt.Fprintf(&b, "%s==1.0 --hash=sha256:%064x%s--hash=sha256:%064x\n", name, 2*i, gap, 2*i+1)
		hashes := make([]string, 300)
		for j := range hashes {
			hashes[j] = fmt.Sprintf("%032x%032x", i, j)
		}
		moves[name] = Move{Version: "1.1", Hashes: hashes}
	}
	checkRewriteCost(t, []File{{Name: "r.txt", Data: []byte(b.String())}}, moves)
}

// checkRewriteCost rewrites a file once for its size, against the stored
// size plus 300 options of 102 bytes per pin, then measures the rewrite.
func checkRewriteCost(t *testing.T, files []File, moves map[string]Move) {
	t.Helper()
	if len(files[0].Data) > MaxFileBytes {
		t.Fatalf("fixture of %d bytes exceeds the parser's bound", len(files[0].Data))
	}
	once, err := Rewrite(files, moves)
	if err != nil {
		t.Fatal(err)
	}
	if bound := len(files[0].Data) + len(moves)*300*102; len(once[0].Text) > bound {
		t.Fatalf("rewrite wrote %d bytes, want at most %d", len(once[0].Text), bound)
	}
	var runErr error
	res := testing.Benchmark(func(b *testing.B) {
		for range b.N {
			if _, err := Rewrite(files, moves); err != nil {
				runErr = err
			}
		}
	})
	if runErr != nil {
		t.Fatal(runErr)
	}
	d, mb := time.Duration(res.NsPerOp()), res.AllocedBytesPerOp()
	t.Logf("one rewrite: %v, %d bytes allocated", d, mb)
	// The race detector drops pooled regexp state at random, so every
	// match allocates afresh and runs several times slower: a race build
	// checks for a blow-up only, a plain build checks the bounds.
	limit, alloc := time.Second, int64(64<<20)
	if raceEnabled() {
		limit, alloc = 10*time.Second, 2<<30
	}
	if d > limit {
		t.Errorf("rewrite took %v, want under %v", d, limit)
	}
	if mb > alloc {
		t.Errorf("rewrite allocated %d bytes, want under %d", mb, alloc)
	}
}

func raceEnabled() bool {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return false
	}
	for _, s := range info.Settings {
		if s.Key == "-race" {
			return s.Value == "true"
		}
	}
	return false
}

func TestRewriteRefusesABackslashBeforeAComment(t *testing.T) {
	t.Run("refuses a backslash before a comment between old hashes, as pip does", func(t *testing.T) {
		data := "requests==2.31.0 \\\n    " + opt('3') + " \\  # wheel\n    " + opt('4') + "\n"
		_, err := Rewrite([]File{{Name: "r.txt", Data: []byte(data)}}, map[string]Move{
			"requests": {Version: "2.32.3", Hashes: []string{hx('8'), hx('9')}},
		})
		if err == nil || !strings.Contains(err.Error(), "r.txt:") {
			t.Fatalf("error = %v, want a refusal naming r.txt", err)
		}
	})
}

func TestRewriteRefusesAMoveKeyedByAName(t *testing.T) {
	t.Run("refuses a move keyed by a name that is not normalized, naming it", func(t *testing.T) {
		for _, key := range []string{"Requests", "zope_interface", "a..b", ""} {
			_, err := Rewrite([]File{{Name: "r.txt", Data: []byte("requests==2.31.0\n")}}, map[string]Move{
				key: {Version: "2.32.3"},
			})
			if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("%q", key)) {
				t.Errorf("key %q: error = %v, want a refusal naming it", key, err)
			}
		}
	})
}

func TestRewriteDropsTheOptionsPast300FilesCountingThoseWithoutASha256(t *testing.T) {
	t.Run("drops the options of a release of 299 files with a sha256 and 2 without", func(t *testing.T) {
		got := rewriteOne(t, File{Name: "r.txt", Data: []byte("requests==2.31.0 " + opt('3') + "\n")}, map[string]Move{
			"requests": {Version: "2.32.3", Hashes: hashes300(1)[:299], Missing: 2},
		})
		if string(got.Text) != "requests==2.32.3\n" || got.Changes[0].Hashes != HashesDropped {
			t.Fatalf("%d bytes written, hashes %q, want the options dropped", len(got.Text), got.Changes[0].Hashes)
		}
	})
	t.Run("keeps a release of 299 files with a sha256 and 1 without", func(t *testing.T) {
		got := rewriteOne(t, File{Name: "r.txt", Data: []byte("requests==2.31.0 " + opt('3') + "\n")}, map[string]Move{
			"requests": {Version: "2.32.3", Hashes: hashes300(1)[:299], Missing: 1},
		})
		if got.Changes[0].Hashes != HashesPartial {
			t.Fatalf("hashes = %q, want partial", got.Changes[0].Hashes)
		}
	})
}

func TestRewriteReturnsTwoRewrittenFilesSortedByName(t *testing.T) {
	got, err := Rewrite([]File{
		{Name: "b.txt", Data: []byte("-r a.txt\nurllib3==2.2.2\n")},
		{Name: "a.txt", Data: []byte("requests==2.31.0\n")},
	}, map[string]Move{"requests": {Version: "2.32.3"}, "urllib3": {Version: "2.2.3"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Name != "a.txt" || got[1].Name != "b.txt" {
		t.Fatalf("rewritten = %+v, want a.txt then b.txt", got)
	}
}

func TestRewriteCountsAByteOrderMarkInTheFileBound(t *testing.T) {
	build := func(size int) []byte {
		head := byteOrderMark + "requests==2.31.0\n"
		var b strings.Builder
		b.WriteString(head)
		for b.Len() < size {
			n := min(size-b.Len(), 1000)
			b.WriteString("#" + strings.Repeat("x", n-2) + "\n")
		}
		if b.Len() != size {
			t.Fatalf("built %d bytes, want %d", b.Len(), size)
		}
		return []byte(b.String())
	}
	move := map[string]Move{"requests": {Version: "2.31.10"}}
	if _, err := Rewrite([]File{{Name: "r.txt", Data: build(MaxFileBytes - 1)}}, move); err != nil {
		t.Errorf("a rewrite of exactly %d bytes, its byte order mark included: %v", MaxFileBytes, err)
	}
	if _, err := Rewrite([]File{{Name: "r.txt", Data: build(MaxFileBytes)}}, move); err == nil || !strings.Contains(err.Error(), fmt.Sprint(MaxFileBytes)) {
		t.Errorf("a rewrite one byte past, its byte order mark included: error = %v", err)
	}
}

func TestRewriteChecksTheLineBoundWithOneOldHashPerLine(t *testing.T) {
	// The rewritten pin's raw bytes: the pin's line with its padding and
	// " \\", then two options of 4 + 78 bytes, the first with " \\".
	build := func(pad int) []byte {
		return []byte("requests==2.31.0" + strings.Repeat(" ", pad) + " \\\n    " + opt('3') + " \\\n    " + opt('4') + "\n")
	}
	fixed := len("requests==2.31.10") + 2 + 4 + 78 + 2 + 4 + 78
	move := map[string]Move{"requests": {Version: "2.31.10", Hashes: []string{hx('8'), hx('9')}}}
	if _, err := Rewrite([]File{{Name: "r.txt", Data: build(MaxLineBytes - fixed)}}, move); err != nil {
		t.Errorf("a pin of exactly %d bytes: %v", MaxLineBytes, err)
	}
	if _, err := Rewrite([]File{{Name: "r.txt", Data: build(MaxLineBytes - fixed + 1)}}, move); err == nil || !strings.Contains(err.Error(), "r.txt:1") {
		t.Errorf("a pin one byte past: error = %v", err)
	}
}

func TestRewriteStopsOnAProblemOnlyTheWholeSetShows(t *testing.T) {
	t.Run("refuses a set whose include is missing, naming its line", func(t *testing.T) {
		_, err := Rewrite([]File{{Name: "r.txt", Data: []byte("-r other.txt\nrequests==2.31.0\n")}}, map[string]Move{
			"requests": {Version: "2.32.3"},
		})
		if err == nil || !strings.Contains(err.Error(), "r.txt:1") {
			t.Fatalf("error = %v, want a refusal naming r.txt:1", err)
		}
	})
}

func TestReadsBackRefusesASpanThatDoesNotHoldTheMove(t *testing.T) {
	for _, tc := range []struct{ name, span, version string }{
		{"another version", "requests==2.32.2 " + opt('8'), "2.32.3"},
		{"another hash", "requests==2.32.3 " + opt('9'), "2.32.3"},
		{"two pins", "requests==2.32.3 " + opt('8') + "\nurllib3==2.2.3", "2.32.3"},
		{"no pin", "# requests==2.32.3", "2.32.3"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if readsBack(tc.span, "requests", tc.version, []string{hx('8')}) == "" {
				t.Errorf("readsBack accepted %q", tc.span)
			}
		})
	}
	if reason := readsBack("requests==2.32.3 "+opt('8'), "requests", "2.32.3", []string{hx('8')}); reason != "" {
		t.Errorf("readsBack refused the move it holds: %s", reason)
	}
}

// FuzzRewrite moves every pin a file holds: the rewrite refuses, or gives
// text the parser reads back with the new versions, every line outside the
// moved pins unchanged.
func FuzzRewrite(f *testing.F) {
	for _, seed := range []string{
		"requests==2.31.0\n",
		"\xef\xbb\xbfa==1\r\nb==2 \\\r\n  " + opt('3') + "\r\n",
		"Requests[socks]==2.31.0 ; python_version >= \"3.8\" \\\n    " + opt('3') + " \\\n    " + opt('4') + "  # c\n",
		"-c c.txt\na \\\n  == 1.0 \\\n  " + opt('3') + "  # c\n",
		"a==1 \\  # c\nb==2\n",
	} {
		f.Add([]byte(seed), "2.0.1", uint8(2))
	}
	f.Fuzz(func(t *testing.T, data []byte, to string, n uint8) {
		files := []File{{Name: "r.txt", Data: data}, {Name: "c.txt", Data: []byte("")}}
		set, probs := ParseFiles(files)
		if len(probs) > 0 {
			if _, err := Rewrite(files, map[string]Move{"a": {Version: "1"}}); err == nil {
				t.Fatalf("Rewrite accepted a file the parser refuses: %v", probs[0])
			}
			return
		}
		moves := map[string]Move{}
		hashes := make([]string, int(n)%4)
		for i := range hashes {
			hashes[i] = fmt.Sprintf("%064x", i+1)
		}
		for _, p := range set.Requirements {
			moves[p.Key] = Move{Version: to, Hashes: hashes}
		}
		out, err := Rewrite(files, moves)
		if err != nil {
			return
		}
		for _, r := range out {
			after, probs := ParseFiles([]File{{Name: r.Name, Data: r.Text}, {Name: "c.txt", Data: []byte("")}})
			if len(probs) > 0 {
				t.Fatalf("rewritten %q does not parse: %v", r.Text, probs[0])
			}
			for _, p := range after.Requirements {
				if !SameVersion(p.Version, to) && moves[p.Key].Version != "" && p.File == r.Name {
					t.Errorf("%s reads %s, want %s", p.Key, p.Version, to)
				}
			}
			old := splitLines(strings.TrimPrefix(string(data), byteOrderMark))
			got := splitLines(strings.TrimPrefix(string(r.Text), byteOrderMark))
			i, j := 0, 0
			for _, c := range r.Changes {
				for ; i < c.Line-1; i, j = i+1, j+1 {
					if old[i] != got[j] {
						t.Fatalf("line %d changed outside the moved pins: %q to %q", i+1, old[i], got[j])
					}
				}
				i, j = i+len(c.Before), j+len(c.After)
			}
			if !slices.Equal(old[i:], got[j:]) {
				t.Fatalf("lines after the last moved pin changed: %q to %q", old[i:], got[j:])
			}
		}
	})
}
