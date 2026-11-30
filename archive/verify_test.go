package archive

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/iotest"
)

const (
	alphaBody    = "alpha"
	betaBody     = "beta"
	alphaFile    = "alpha-1.0.0.tgz"
	betaFile     = "s-beta-2.0.0.tgz"
	otherSHA256  = "0000000000000000000000000000000000000000000000000000000000000000"
	otherSRISeed = "some other bytes"
)

type item struct {
	name     string
	typeflag byte
	body     string
	link     string
}

func reg(name, body string) item { return item{name: name, typeflag: tar.TypeReg, body: body} }

func baseItems() []item {
	return []item{
		{name: "out/", typeflag: tar.TypeDir},
		reg("out/"+alphaFile, alphaBody),
		reg("out/"+betaFile, betaBody),
	}
}

func build(t *testing.T, items []item) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, it := range items {
		h := &tar.Header{Name: it.name, Typeflag: it.typeflag, Mode: 0o644, Linkname: it.link}
		if it.typeflag == tar.TypeDir {
			h.Mode = 0o755
		}
		if it.typeflag == tar.TypeReg {
			h.Size = int64(len(it.body))
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if it.typeflag == tar.TypeReg {
			if _, err := tw.Write([]byte(it.body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func sri(body string) string {
	sum := sha512.Sum512([]byte(body))
	return "sha512-" + base64.StdEncoding.EncodeToString(sum[:])
}

func shipped(body string) string {
	sum := sha512.Sum512([]byte(body))
	return hex.EncodeToString(sum[:])
}

// fixture is a valid archive, its manifest and its options. The manifest lists
// the scoped package first, so manifest order differs from archive order.
type fixture struct {
	data []byte
	m    Manifest
	opts VerifyOptions
}

func newFixture(t *testing.T, items []item) fixture {
	t.Helper()
	data := build(t, items)
	sum := sha256.Sum256(data)
	return fixture{
		data: data,
		m: Manifest{
			FormatVersion: 2, ToolVersion: "0.3.0", AnalysisID: "a1", CreatedAt: "2026-09-23T12:04:24Z",
			Target:  Target{OS: "linux", CPU: "x64", Libc: "glibc", Node: "22.17.1", PnpmVer: "10.34.5"},
			Archive: Summary{SHA256: hex.EncodeToString(sum[:]), Size: int64(len(data))},
			Packages: []Package{
				{Name: "@s/beta", Version: "2.0.0", File: betaFile, OriginalIntegrity: sri(otherSRISeed), ShippedSHA512: shipped(betaBody), PublishConfigStripped: true},
				{Name: "alpha", Version: "1.0.0", File: alphaFile, OriginalIntegrity: sri(alphaBody), ShippedSHA512: shipped(alphaBody)},
			},
		},
		opts: VerifyOptions{Dir: t.TempDir()},
	}
}

func (f fixture) verify() ([]Checked, error) {
	return Verify(bytes.NewReader(f.data), f.m, f.opts)
}

func without(items []item, name string) []item {
	return slices.DeleteFunc(slices.Clone(items), func(it item) bool { return it.name == name })
}

func replace(items []item, name string, with item) []item {
	items = slices.Clone(items)
	for i := range items {
		if items[i].name == name {
			items[i] = with
		}
	}
	return items
}

func TestVerifyRefuses(t *testing.T) {
	tests := []struct {
		name   string
		items  func() []item
		edit   func(f *fixture)
		reason string
	}{
		{name: "size", edit: func(f *fixture) { f.m.Archive.Size++ }, reason: "archive size"},
		{name: "size larger than declared", edit: func(f *fixture) { f.m.Archive.Size-- }, reason: "archive size"},
		{name: "sha256", edit: func(f *fixture) { f.m.Archive.SHA256 = otherSHA256 }, reason: "differs from the manifest"},
		{name: "expected sha256", edit: func(f *fixture) { f.opts.ExpectedSHA256 = otherSHA256 }, reason: "expected sha256"},
		{
			name:   "unlisted",
			items:  func() []item { return append(baseItems(), reg("out/extra.tgz", "x")) },
			reason: "out/extra.tgz is not listed",
		},
		{
			name:   "absent",
			items:  func() []item { return without(baseItems(), "out/"+alphaFile) },
			reason: alphaFile + " is absent",
		},
		{
			name:   "shipped sha512",
			items:  func() []item { return replace(baseItems(), "out/"+alphaFile, reg("out/"+alphaFile, "tampered")) },
			reason: alphaFile + " does not match its shipped sha512",
		},
		{
			name:   "original integrity",
			edit:   func(f *fixture) { f.m.Packages[1].OriginalIntegrity = sri(otherSRISeed) },
			reason: alphaFile + " does not match its original integrity",
		},
		{
			name:   "not an archive",
			items:  func() []item { return nil },
			edit:   func(f *fixture) { f.data = []byte("plain text"); f.m.Archive = digestOf(f.data) },
			reason: "not a gzip-compressed tar",
		},
		{
			name:   "truncated",
			edit:   func(f *fixture) { f.data = f.data[:len(f.data)-20]; f.m.Archive = digestOf(f.data) },
			reason: "could not read the archive",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			items := baseItems()
			if tt.items != nil {
				items = tt.items()
			}
			f := newFixture(t, items)
			if tt.edit != nil {
				tt.edit(&f)
			}
			_, err := f.verify()
			assertRefusal(t, err, tt.reason)
		})
	}
}

func digestOf(data []byte) Summary {
	sum := sha256.Sum256(data)
	return Summary{SHA256: hex.EncodeToString(sum[:]), Size: int64(len(data))}
}

func TestVerifyRefusesEntries(t *testing.T) {
	long := strings.Repeat("n", 252) + ".tgz"
	tests := []struct {
		name   string
		items  func() []item
		limits Limits
		reason string
	}{
		{
			name:   "absolute",
			items:  func() []item { return replace(baseItems(), "out/"+alphaFile, reg("/out/"+alphaFile, alphaBody)) },
			reason: "absolute path",
		},
		{
			name:   "dot dot",
			items:  func() []item { return replace(baseItems(), "out/"+alphaFile, reg("out/../"+alphaFile, alphaBody)) },
			reason: "parent directory",
		},
		{
			name:   "dot dot out of the archive",
			items:  func() []item { return append(baseItems(), reg("out/../../etc/cron.d/x", "x")) },
			reason: "parent directory",
		},
		{
			name:   "outside out",
			items:  func() []item { return append(baseItems(), reg("other/"+alphaFile, alphaBody)) },
			reason: "outside out/",
		},
		{
			name:   "dot slash prefix",
			items:  func() []item { return replace(baseItems(), "out/"+alphaFile, reg("./out/"+alphaFile, alphaBody)) },
			reason: "outside out/",
		},
		{
			name:   "subdirectory file",
			items:  func() []item { return append(baseItems(), reg("out/sub/"+alphaFile, alphaBody)) },
			reason: "subdirectory",
		},
		{
			name: "symlink under a listed name",
			items: func() []item {
				return replace(baseItems(), "out/"+betaFile, item{name: "out/" + betaFile, typeflag: tar.TypeSymlink, link: "/etc/passwd"})
			},
			reason: "not a regular file",
		},
		{
			name: "hardlink under a listed name",
			items: func() []item {
				return replace(baseItems(), "out/"+alphaFile, item{name: "out/" + alphaFile, typeflag: tar.TypeLink, link: "out/" + betaFile})
			},
			reason: "not a regular file",
		},
		{
			name:   "out/signature.key is not listed",
			items:  func() []item { return append(baseItems(), reg("out/signature.key", "k")) },
			reason: "out/signature.key is not listed",
		},
		{
			name:   "directory other than out",
			items:  func() []item { return append(baseItems(), item{name: "out/sub/", typeflag: tar.TypeDir}) },
			reason: "directory other than out/",
		},
		{
			name:   "duplicate entry",
			items:  func() []item { return append(baseItems(), reg("out/"+alphaFile, alphaBody)) },
			reason: "appears twice",
		},
		{
			name:   "duplicate out directory",
			items:  func() []item { return append(baseItems(), item{name: "out/", typeflag: tar.TypeDir}) },
			reason: "appears twice",
		},
		{name: "entries", items: baseItems, limits: Limits{Entries: 2}, reason: "more than 2 entries"},
		{name: "unpacked", items: baseItems, limits: Limits{Unpacked: 4}, reason: "more than 4 bytes unpacked"},
		{name: "name bytes", items: baseItems, limits: Limits{NameBytes: 10}, reason: "longer than 10 bytes"},
		{
			name:   "name bytes by default",
			items:  func() []item { return append(baseItems(), reg("out/"+long, "x")) },
			reason: "longer than 255 bytes",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t, tt.items())
			f.opts.Limits = tt.limits
			_, err := f.verify()
			assertRefusal(t, err, tt.reason)
		})
	}
}

// buildEnding is build with a last header that declares size bytes and ends
// the archive there, as an archive does when it lies about its entry.
func buildEnding(t *testing.T, items []item, last *tar.Header, body []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, it := range items {
		h := &tar.Header{Name: it.name, Typeflag: it.typeflag, Mode: 0o644}
		if it.typeflag == tar.TypeDir {
			h.Mode = 0o755
		}
		if it.typeflag == tar.TypeReg {
			h.Size = int64(len(it.body))
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(it.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Flush(); err != nil {
		t.Fatal(err)
	}
	// A second writer emits the last header and stops short of its body.
	if err := tar.NewWriter(gz).WriteHeader(last); err != nil {
		t.Fatal(err)
	}
	if _, err := gz.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestVerifyRefusesSizesThatOverflow(t *testing.T) {
	items := []item{{name: "out/", typeflag: tar.TypeDir}, reg("out/"+alphaFile, alphaBody)}
	tests := []struct {
		name string
		size int64
	}{
		{"largest size", math.MaxInt64},
		{"one past the room left", DefaultLimits.Unpacked - int64(len(alphaBody)) + 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t, baseItems())
			f.data = buildEnding(t, items, &tar.Header{Name: "out/" + betaFile, Typeflag: tar.TypeReg, Mode: 0o644, Size: tt.size}, []byte(betaBody))
			f.m.Archive = digestOf(f.data)
			_, err := f.verify()
			assertRefusal(t, err, "bytes unpacked")
			entries, _ := os.ReadDir(f.opts.Dir)
			for _, e := range entries {
				if e.Name() == betaFile {
					t.Errorf("%s was written before the bound refused it", betaFile)
				}
			}
		})
	}
}

// paxRecord is one "length key=value\n" record of a PAX extended header.
func paxRecord(key, value string) string {
	n := len(key) + len(value) + 3
	for {
		s := fmt.Sprintf("%d %s=%s\n", n, key, value)
		if len(s) == n {
			return s
		}
		n = len(s)
	}
}

// sparseArchive holds one PAX 1.0 sparse entry named name that expands to
// realsize bytes of zeros. The tar writer cannot emit one, so the extended
// header is a regular entry whose type flag and checksum are patched.
func sparseArchive(t *testing.T, name string, realsize int) []byte {
	t.Helper()
	records := paxRecord("GNU.sparse.major", "1") + paxRecord("GNU.sparse.minor", "0") +
		paxRecord("GNU.sparse.name", name) + paxRecord("GNU.sparse.realsize", strconv.Itoa(realsize))
	var raw bytes.Buffer
	tw := tar.NewWriter(&raw)
	if err := tw.WriteHeader(&tar.Header{Name: "out/PaxHeader", Typeflag: tar.TypeReg, Size: int64(len(records))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte(records)); err != nil {
		t.Fatal(err)
	}
	// The sparse map is a block that lists no data segment.
	block := append([]byte("0\n"), make([]byte, 510)...)
	if err := tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(block))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(block); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	data := raw.Bytes()
	retype(data, tar.TypeXHeader)
	return gzipped(t, data)
}

// retype gives the first header block of data another type flag and fixes
// its checksum.
func retype(data []byte, typeflag byte) {
	data[156] = typeflag
	for i := 148; i < 156; i++ {
		data[i] = ' '
	}
	sum := 0
	for _, c := range data[:512] {
		sum += int(c)
	}
	copy(data[148:], fmt.Sprintf("%06o\x00 ", sum))
}

// metaHeaders is count consecutive tar meta headers of one type, each
// carrying data, as an archive may place before any entry. The tar writer
// emits at most one per entry, so the header is a regular entry retyped.
func metaHeaders(t *testing.T, typeflag byte, count int, data string) []byte {
	t.Helper()
	hdr := &tar.Header{Name: "meta", Typeflag: tar.TypeReg, Size: int64(len(data))}
	if typeflag == tar.TypeGNULongName {
		hdr.Format = tar.FormatGNU
	}
	var raw bytes.Buffer
	tw := tar.NewWriter(&raw)
	if err := tw.WriteHeader(hdr); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte(data)); err != nil {
		t.Fatal(err)
	}
	if err := tw.Flush(); err != nil {
		t.Fatal(err)
	}
	one := raw.Bytes()
	retype(one, typeflag)
	return bytes.Repeat(one, count)
}

func TestVerifyRefusesSparseEntries(t *testing.T) {
	f := newFixture(t, baseItems())
	f.data = sparseArchive(t, "out/"+alphaFile, 1<<20)
	f.m.Archive = digestOf(f.data)
	_, err := f.verify()
	assertRefusal(t, err, "is a sparse file")
}

// gzipped compresses tar bytes into one gzip member.
func gzipped(t *testing.T, tarBytes []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write(tarBytes); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func gunzipped(t *testing.T, data []byte) []byte {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(gz)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestVerifyRefusesADamagedGzipTrailer(t *testing.T) {
	f := newFixture(t, baseItems())
	// The last 8 bytes are the CRC-32 and the length of the content.
	f.data[len(f.data)-8] ^= 0xff
	f.m.Archive = digestOf(f.data)
	_, err := f.verify()
	assertRefusal(t, err, "invalid checksum")
}

func TestVerifyRefusesDataAfterTheTarEnd(t *testing.T) {
	tests := []struct {
		name  string
		extra func() []byte
	}{
		{"zeros beyond the padding", func() []byte { return make([]byte, maxTrailingBytes+1) }},
		{"entry after the end marker", func() []byte { return gunzipped(t, build(t, []item{reg("out/late.tgz", "x")})) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t, baseItems())
			f.data = gzipped(t, append(gunzipped(t, f.data), tt.extra()...))
			f.m.Archive = digestOf(f.data)
			_, err := f.verify()
			assertRefusal(t, err, "after the end of the tar")
		})
	}
}

func TestVerifyRefusesMetaHeadersBeyondTheBound(t *testing.T) {
	tests := []struct {
		name     string
		typeflag byte
		data     string
	}{
		{"extended headers", tar.TypeXHeader, paxRecord("comment", strings.Repeat("a", 4000))},
		{"long names", tar.TypeGNULongName, "out/" + strings.Repeat("\x00", 4000)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t, baseItems())
			f.data = gzipped(t, append(metaHeaders(t, tt.typeflag, 64, tt.data), gunzipped(t, f.data)...))
			f.m.Archive = digestOf(f.data)

			// Under the default bound the same archive is valid, so the
			// refusal below comes from the cap on the inflated stream.
			if _, err := f.verify(); err != nil {
				t.Fatalf("Verify under the default limits: %v", err)
			}
			f.opts.Limits = Limits{Entries: 3, Unpacked: 1 << 10}
			f.opts.Dir = t.TempDir()
			_, err := f.verify()
			assertRefusal(t, err, "bytes of tar data")
		})
	}
}

func TestVerifyAcceptsTarFramingWithinTheBound(t *testing.T) {
	// A name over 100 bytes costs a PAX header and its data on top of the
	// entry's own header and padding.
	name := strings.Repeat("n", 247) + ".tgz"
	items := replace(baseItems(), "out/"+alphaFile, reg("out/"+name, alphaBody))
	f := newFixture(t, items)
	f.m.Packages[1].File = name
	f.opts.Limits = Limits{Entries: 3, Unpacked: int64(len(alphaBody) + len(betaBody)), NameBytes: 255}
	if _, err := f.verify(); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

func TestVerifyAcceptsLimitsAtTheMaximum(t *testing.T) {
	f := newFixture(t, baseItems())
	f.opts.Limits = Limits{Entries: math.MaxInt, Unpacked: math.MaxInt64, NameBytes: math.MaxInt32}
	if _, err := f.verify(); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

func TestReadFailuresKeepTheirReason(t *testing.T) {
	past := refuse("past the bound")
	broken := errors.New("disk gone")
	tests := []struct {
		name   string
		err    error
		reason string
	}{
		{"refusal", past, "past the bound"},
		{"wrapped refusal", fmt.Errorf("read: %w", past), "past the bound"},
		{"other error", broken, "could not read the archive: disk gone"},
	}
	reads := map[string]func(r io.Reader) error{
		"tarball": func(r io.Reader) error {
			_, err := copyFile(r, expected{file: alphaFile}, t.TempDir())
			return err
		},
	}
	for read, fn := range reads {
		for _, tt := range tests {
			t.Run(read+"/"+tt.name, func(t *testing.T) {
				r := io.MultiReader(strings.NewReader("part"), iotest.ErrReader(tt.err))
				var got *Refusal
				if err := fn(r); !errors.As(err, &got) || got.Reason != tt.reason {
					t.Errorf("error = %v, want the reason %q", err, tt.reason)
				}
			})
		}
	}
}

func TestStreamBound(t *testing.T) {
	tests := []struct {
		name   string
		limits Limits
		want   int64
	}{
		{"defaults", DefaultLimits, 10<<30 + 10000*(4<<10+255) + 1<<10},
		{"small", Limits{Entries: 4, Unpacked: 1 << 10, NameBytes: 10}, 1<<10 + 4*(4<<10+10) + 1<<10},
		{"unpacked at the maximum", Limits{Entries: 4, Unpacked: math.MaxInt64, NameBytes: 10}, math.MaxInt64},
		{"entries at the maximum", Limits{Entries: math.MaxInt, Unpacked: 1, NameBytes: 10}, math.MaxInt64},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.limits.streamBound(); got != tt.want {
				t.Errorf("streamBound = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestBoundedReader(t *testing.T) {
	tests := []struct {
		name  string
		limit int64
		size  int
		fails bool
	}{
		{"empty", 0, 0, false},
		{"exactly the limit", 10, 10, false},
		{"one byte past", 10, 11, true},
		{"far past", 10, 1000, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			errBound := errors.New("past the bound")
			r := &boundedReader{r: bytes.NewReader(make([]byte, tt.size)), left: tt.limit, err: errBound}
			got, err := io.ReadAll(r)
			if tt.fails != errors.Is(err, errBound) {
				t.Fatalf("error = %v, want the bound error: %v", err, tt.fails)
			}
			if !tt.fails && (err != nil || len(got) != tt.size) {
				t.Errorf("read %d bytes (%v), want %d", len(got), err, tt.size)
			}
			if tt.fails && int64(len(got)) > tt.limit {
				t.Errorf("passed %d bytes on, the limit is %d", len(got), tt.limit)
			}
		})
	}
}

func TestVerifyRefusesAGzipMemberAfterTheFirst(t *testing.T) {
	f := newFixture(t, baseItems())
	f.data = append(f.data, gzipped(t, make([]byte, 4<<20))...)
	f.m.Archive = digestOf(f.data)
	_, err := f.verify()
	assertRefusal(t, err, "after the end of the tar")
}

func TestVerifyAcceptsTarPadding(t *testing.T) {
	f := newFixture(t, baseItems())
	f.data = gzipped(t, append(gunzipped(t, f.data), make([]byte, maxTrailingBytes)...))
	f.m.Archive = digestOf(f.data)
	if _, err := f.verify(); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

func TestVerifyRefusesWritesNothingOutsideDir(t *testing.T) {
	f := newFixture(t, replace(baseItems(), "out/"+alphaFile, reg("out/../escape.tgz", alphaBody)))
	if _, err := f.verify(); err == nil {
		t.Fatal("want a refusal")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(f.opts.Dir), "escape.tgz")); err == nil {
		t.Error("an entry escaped the directory")
	}
}

func TestVerifyStrippedSkipsOriginalIntegrity(t *testing.T) {
	tests := []struct {
		name     string
		stripped bool
		reason   string
	}{
		{"stripped", true, ""},
		{"not stripped", false, "original integrity"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t, baseItems())
			f.m.Packages[1].OriginalIntegrity = sri(otherSRISeed)
			f.m.Packages[1].PublishConfigStripped = tt.stripped
			_, err := f.verify()
			if tt.reason == "" {
				if err != nil {
					t.Fatalf("Verify: %v", err)
				}
				return
			}
			assertRefusal(t, err, tt.reason)
		})
	}
}

func TestVerifyAccepts(t *testing.T) {
	f := newFixture(t, baseItems())
	f.opts.ExpectedSHA256 = strings.ToUpper(f.m.Archive.SHA256)

	got, err := f.verify()
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if len(got) != 2 || got[0].Package.File != betaFile || got[1].Package.File != alphaFile {
		t.Fatalf("checked = %+v, want the manifest order beta, alpha", got)
	}
	for i, body := range []string{betaBody, alphaBody} {
		c := got[i]
		if want := filepath.Join(f.opts.Dir, c.Package.File); c.Path != want {
			t.Errorf("path = %q, want %q", c.Path, want)
		}
		data, err := os.ReadFile(c.Path)
		if err != nil || string(data) != body {
			t.Errorf("%s holds %q (%v), want %q", c.Path, data, err, body)
		}
		info, err := os.Stat(c.Path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("%s mode = %v, want 0600", c.Path, info.Mode().Perm())
		}
		if hex.EncodeToString(c.SHA512) != shipped(body) {
			t.Errorf("%s digest = %x, want %s", c.Path, c.SHA512, shipped(body))
		}
	}
	entries, err := os.ReadDir(f.opts.Dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Errorf("Dir holds %d files, want only the 2 packages", len(entries))
	}
}

func TestVerifyAcceptsAnArchiveWithoutTheDirectoryEntry(t *testing.T) {
	f := newFixture(t, without(baseItems(), "out/"))
	if _, err := f.verify(); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

func TestVerifyLocalFailureIsNotARefusal(t *testing.T) {
	f := newFixture(t, baseItems())
	f.opts.Dir = filepath.Join(f.opts.Dir, "missing")
	_, err := f.verify()
	if err == nil {
		t.Fatal("want an error")
	}
	var r *Refusal
	if errors.As(err, &r) {
		t.Errorf("a full or missing directory read as a refusal: %v", err)
	}
}

func TestVerifyDoesNotOverwrite(t *testing.T) {
	f := newFixture(t, baseItems())
	path := filepath.Join(f.opts.Dir, alphaFile)
	if err := os.WriteFile(path, []byte("planted"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := f.verify(); err == nil {
		t.Fatal("want an error")
	}
	if data, _ := os.ReadFile(path); string(data) != "planted" {
		t.Errorf("an existing file was overwritten: %q", data)
	}
}

func TestVerifyRefusesRelativeDir(t *testing.T) {
	for _, dir := range []string{"", "work", "./work"} {
		t.Run("dir="+dir, func(t *testing.T) {
			f := newFixture(t, baseItems())
			f.opts.Dir = dir
			_, err := f.verify()
			if err == nil || !strings.Contains(err.Error(), "needs an absolute directory") {
				t.Fatalf("error %v, want one containing %q", err, "needs an absolute directory")
			}
			var r *Refusal
			if errors.As(err, &r) {
				t.Errorf("a bad directory read as a refusal: %v", err)
			}
		})
	}
}

// noise returns n bytes gzip cannot shrink.
func noise(n int) string {
	var b []byte
	sum := sha256.Sum256([]byte("noise"))
	for len(b) < n {
		b = append(b, sum[:]...)
		sum = sha256.Sum256(sum[:])
	}
	return string(b[:n])
}

// measuredRefusal returns the refusal err holds, failing the test on any
// other error.
func measuredRefusal(t *testing.T, err error) *Refusal {
	t.Helper()
	var r *Refusal
	if !errors.As(err, &r) {
		t.Fatalf("want a *Refusal, got %T: %v", err, err)
	}
	return r
}

func TestVerifyNamesTheMeasuredSHA256OnARefusalAfterTheArchiveWasRead(t *testing.T) {
	tests := []struct {
		name   string
		items  func() []item
		edit   func(f *fixture)
		reason string
	}{
		{name: "size", edit: func(f *fixture) { f.m.Archive.Size++ }, reason: "archive size"},
		{name: "sha256", edit: func(f *fixture) { f.m.Archive.SHA256 = otherSHA256 }, reason: "differs from the manifest"},
		{name: "expected sha256", edit: func(f *fixture) { f.opts.ExpectedSHA256 = otherSHA256 }, reason: "expected sha256"},
		{
			name:   "an entry refused by the scan",
			items:  func() []item { return append(baseItems(), reg("out/extra.tgz", "x")) },
			reason: "out/extra.tgz is not listed",
		},
		{
			// The scan stops at the entry's header, far from the end, so
			// only the drain reads the rest of the archive.
			name: "an entry refused 256 KiB before the end",
			items: func() []item {
				return append(baseItems()[:1], reg("out/extra.tgz", noise(256<<10)), reg("out/"+alphaFile, alphaBody), reg("out/"+betaFile, betaBody))
			},
			reason: "out/extra.tgz is not listed",
		},
		{
			name:   "a tarball refused by its digest",
			items:  func() []item { return replace(baseItems(), "out/"+alphaFile, reg("out/"+alphaFile, "tampered")) },
			reason: alphaFile + " does not match its shipped sha512",
		},
		{
			name:   "not an archive",
			items:  func() []item { return nil },
			edit:   func(f *fixture) { f.data = []byte("plain text"); f.m.Archive = digestOf(f.data) },
			reason: "not a gzip-compressed tar",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			items := baseItems()
			if tt.items != nil {
				items = tt.items()
			}
			f := newFixture(t, items)
			if tt.edit != nil {
				tt.edit(&f)
			}
			_, err := f.verify()
			assertRefusal(t, err, tt.reason)
			if want := digestOf(f.data).SHA256; measuredRefusal(t, err).SHA256 != want {
				t.Errorf("refusal sha256 = %q, want the archive's %q", measuredRefusal(t, err).SHA256, want)
			}
		})
	}
	t.Run("pip", func(t *testing.T) {
		f := newPipFixture(t, pipItems())
		f.m.Archive.SHA256 = otherSHA256
		_, err := f.verify()
		assertRefusal(t, err, "differs from the manifest")
		if want := digestOf(f.data).SHA256; measuredRefusal(t, err).SHA256 != want {
			t.Errorf("refusal sha256 = %q, want the archive's %q", measuredRefusal(t, err).SHA256, want)
		}
	})
}

func TestVerifyNamesNoSHA256OnARefusalBeforeTheArchiveIsRead(t *testing.T) {
	tests := []struct {
		name   string
		verify func(t *testing.T) error
		reason string
	}{
		{"a shipped digest that is not hex", func(t *testing.T) error {
			f := newFixture(t, baseItems())
			f.m.Packages[0].ShippedSHA512 = "not hex"
			_, err := f.verify()
			return err
		}, "shippedSha512 is not hex"},
		{"an unusable integrity", func(t *testing.T) error {
			f := newFixture(t, baseItems())
			f.m.Packages[1].OriginalIntegrity = "md5-owned"
			_, err := f.verify()
			return err
		}, "originalIntegrity is not usable"},
		{"a wheel sha256 that is not hex", func(t *testing.T) error {
			f := newPipFixture(t, pipItems())
			f.m.Packages[0].SHA256 = "not hex"
			_, err := f.verify()
			return err
		}, "sha256 is not hex"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.verify(t)
			assertRefusal(t, err, tt.reason)
			if got := measuredRefusal(t, err).SHA256; got != "" {
				t.Errorf("refusal sha256 = %q, want none before the archive is read", got)
			}
		})
	}
}

// An archive longer than its manifest says is read only to one byte past
// the declared size, so the digest covers part of the file and is not named.
func TestVerifyNamesNoSHA256WhenTheArchiveRunsPastItsDeclaredSize(t *testing.T) {
	f := newFixture(t, baseItems())
	f.m.Archive.Size--
	_, err := f.verify()
	assertRefusal(t, err, "archive size")
	if got := measuredRefusal(t, err).SHA256; got != "" {
		t.Errorf("refusal sha256 = %q, want none for a digest of part of the file", got)
	}
}
