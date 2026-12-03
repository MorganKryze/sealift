// Command gen rebuilds the popular-name lists from public rankings:
//
//	go run ./internal/popular/gen -out internal/popular
//
// It reads the network, so it runs by hand before a release and its diff
// is reviewed; neither CI nor the tests run it.
package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/MorganKryze/sealift/internal/popular"
	"github.com/MorganKryze/sealift/internal/store"
	"github.com/MorganKryze/sealift/npm"
	"github.com/MorganKryze/sealift/pip"
)

// allowed are the licences under which a source's data may ship in a
// GPL-3.0 binary.
var allowed = []string{"MIT", "ISC", "BSD-2-Clause", "BSD-3-Clause", "Apache-2.0", "CC0-1.0", "CC-BY-4.0", "Unlicense"}

const maxNames = 10000

// maxAnswer bounds a source's answer.
const maxAnswer = 16 << 20

// source is a ranking and what its licence asks of a copy.
type source struct{ URL, Licence, LicenceURL, Holder, Notice, Changes string }

const mitNotice = `Copyright (c) Titus Wormer <tituswormer@gmail.com>

Permission is hereby granted, free of charge, to any person obtaining
a copy of this software and associated documentation files (the
'Software'), to deal in the Software without restriction, including
without limitation the rights to use, copy, modify, merge, publish,
distribute, sublicense, and/or sell copies of the Software, and to
permit persons to whom the Software is furnished to do so, subject to
the following conditions:

The above copyright notice and this permission notice shall be
included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED 'AS IS', WITHOUT WARRANTY OF ANY KIND,
EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
`

type sources struct{ npm, pypi source }

// defaults are the sources and the licences their own pages state, read
// by hand: the gate below trusts these lines. npm's downloads API refuses
// bulk reads, so npm's list holds ranks only. The npm ranking is pinned
// to its 1.13.0 commit; the PyPI dataset is the latest monthly dump.
var defaults = sources{
	npm: source{
		URL:        "https://raw.githubusercontent.com/wooorm/npm-high-impact/9e29478332833af97b0e96801a5187cfd3c28382/lib/top-download.js",
		Licence:    "MIT",
		LicenceURL: "https://github.com/wooorm/npm-high-impact/blob/9e29478332833af97b0e96801a5187cfd3c28382/license",
		Holder:     "Titus Wormer, npm-high-impact",
		Notice:     mitNotice,
		Changes:    "kept the first 10,000 names npm accepts, in the ranking's order",
	},
	pypi: source{
		URL:        "https://hugovk.dev/top-pypi-packages/top-pypi-packages.min.json",
		Licence:    "CC-BY-4.0",
		LicenceURL: "https://creativecommons.org/licenses/by/4.0/",
		Holder:     "Hugo van Kemenade and contributors, top-pypi-packages (https://github.com/hugovk/top-pypi-packages)",
		Changes:    "renamed each project to its PEP 503 name, merged the names that then match keeping the larger count, kept the 10,000 most downloaded",
	},
}

type generator struct {
	client *http.Client
	today  string
	max    int
	src    sources
}

func main() {
	out := flag.String("out", "", "the directory the lists are written to")
	only := flag.String("ecosystem", "", "npm or pip; both when empty")
	flag.Parse()
	if *out == "" {
		fmt.Fprintln(os.Stderr, "gen: -out is required")
		os.Exit(2)
	}
	ecos := []store.Ecosystem{store.NPM, store.Pip}
	if *only != "" {
		ecos = []store.Ecosystem{store.Ecosystem(*only)}
	}
	g := generator{client: &http.Client{Timeout: time.Minute}, today: time.Now().UTC().Format(time.DateOnly), max: maxNames, src: defaults}
	if err := g.run(context.Background(), *out, ecos); err != nil {
		fmt.Fprintln(os.Stderr, "gen:", err)
		os.Exit(1)
	}
}

// run checks every source's licence before it reads any, then writes one
// file per ecosystem into out.
func (g generator) run(ctx context.Context, out string, ecos []store.Ecosystem) error {
	type job struct {
		file  string
		srcs  []source
		build func(context.Context) (popular.File, error)
	}
	var jobs []job
	for _, eco := range ecos {
		switch eco {
		case store.NPM:
			jobs = append(jobs, job{"npm.json", []source{g.src.npm}, g.npm})
		case store.Pip:
			jobs = append(jobs, job{"pypi.json", []source{g.src.pypi}, g.pypi})
		default:
			return fmt.Errorf("no list for the ecosystem %q", eco)
		}
	}
	for _, j := range jobs {
		for _, s := range j.srcs {
			if !slices.Contains(allowed, s.Licence) {
				return fmt.Errorf("%s: licence %q is not one of %s", s.URL, s.Licence, strings.Join(allowed, ", "))
			}
		}
	}
	for _, j := range jobs {
		f, err := j.build(ctx)
		if err != nil {
			return err
		}
		if err := write(filepath.Join(out, j.file), f); err != nil {
			return err
		}
	}
	return writeSums(out)
}

// writeSums records the sha256 of each list in out, so a test can hold
// the embedded bytes to the reviewed ones.
func writeSums(out string) error {
	var b strings.Builder
	for _, file := range []string{"npm.json", "pypi.json"} {
		data, err := os.ReadFile(filepath.Join(out, file))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		fmt.Fprintf(&b, "%s  %s\n", hex.EncodeToString(sum[:]), file)
	}
	return os.WriteFile(filepath.Join(out, "SHA256SUMS"), []byte(b.String()), 0o644)
}

func (g generator) record(s source, body []byte, version string) popular.Source {
	sum := sha256.Sum256(body)
	return popular.Source{
		URL: s.URL, Version: version, Sha256: hex.EncodeToString(sum[:]), Read: g.today,
		Licence: s.Licence, LicenceURL: s.LicenceURL, Holder: s.Holder, Notice: s.Notice, Changes: s.Changes,
	}
}

var quoted = regexp.MustCompile(`'([^']*)'`)

// npm reads the ranking's names, most downloaded first, and keeps the
// first g.max that npm accepts, in the ranking's order.
func (g generator) npm(ctx context.Context) (popular.File, error) {
	body, err := g.get(ctx, g.src.npm.URL)
	if err != nil {
		return popular.File{}, err
	}
	var names []popular.Name
	seen := map[string]bool{}
	for _, m := range quoted.FindAllSubmatch(body, -1) {
		name := string(m[1])
		if !npm.ValidName(name) || seen[name] {
			continue
		}
		seen[name] = true
		names = append(names, popular.Name{Name: name, Rank: len(names) + 1})
		if len(names) == g.max {
			break
		}
	}
	return popular.File{
		Ecosystem: store.NPM, Date: g.today,
		Sources: []popular.Source{g.record(g.src.npm, body, "")},
		Names:   names,
	}, nil
}

// pypi reads the top-packages dataset and keeps each project under its
// PEP 503 name.
func (g generator) pypi(ctx context.Context) (popular.File, error) {
	body, err := g.get(ctx, g.src.pypi.URL)
	if err != nil {
		return popular.File{}, err
	}
	var data struct {
		Updated string `json:"last_update"`
		Rows    []struct {
			Downloads int64  `json:"download_count"`
			Project   string `json:"project"`
		} `json:"rows"`
	}
	if err := json.Unmarshal(body, &data); err != nil {
		return popular.File{}, fmt.Errorf("%s: %w", g.src.pypi.URL, err)
	}
	counts := map[string]int64{}
	for _, r := range data.Rows {
		if !pip.ValidName(r.Project) || r.Downloads < 1 {
			continue
		}
		name := pip.Normalize(r.Project)
		counts[name] = max(counts[name], r.Downloads)
	}
	names := make([]popular.Name, 0, len(counts))
	for n, d := range counts {
		names = append(names, popular.Name{Name: n, Downloads: d})
	}
	return popular.File{
		Ecosystem: store.Pip, Date: g.today, Period: "month",
		Sources: []popular.Source{g.record(g.src.pypi, body, data.Updated)},
		Names:   g.top(names),
	}, nil
}

// top sorts names most downloaded first, then by name, keeps g.max and
// ranks them.
func (g generator) top(names []popular.Name) []popular.Name {
	slices.SortFunc(names, func(a, b popular.Name) int {
		return cmp.Or(cmp.Compare(b.Downloads, a.Downloads), cmp.Compare(a.Name, b.Name))
	})
	names = names[:min(len(names), g.max)]
	for i := range names {
		names[i].Rank = i + 1
	}
	return names
}

func (g generator) get(ctx context.Context, address string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	resp, err := g.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", address, errors.Unwrap(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %w", address, errors.New(resp.Status))
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", address, err)
	}
	if len(body) > maxAnswer {
		return nil, fmt.Errorf("%s: answer larger than %d bytes", address, maxAnswer)
	}
	return body, nil
}

// write puts one source and one name per line, so a rebuild reads as a
// diff.
func write(path string, f popular.File) error {
	var b bytes.Buffer
	fields := map[string]any{"ecosystem": f.Ecosystem, "date": f.Date}
	if f.Period != "" {
		fields["period"] = f.Period
	}
	head, err := json.Marshal(fields)
	if err != nil {
		return err
	}
	fmt.Fprintf(&b, "{\n  %s,\n  \"sources\": [", strings.TrimSuffix(strings.TrimPrefix(string(head), "{"), "}"))
	if err := lines(&b, f.Sources); err != nil {
		return err
	}
	b.WriteString(",\n  \"names\": [")
	if err := lines(&b, f.Names); err != nil {
		return err
	}
	b.WriteString("\n}\n")
	if !json.Valid(b.Bytes()) {
		return errors.New("the list does not encode as JSON")
	}
	return os.WriteFile(path, b.Bytes(), 0o644)
}

func lines[T any](b *bytes.Buffer, items []T) error {
	for i, item := range items {
		line, err := json.Marshal(item)
		if err != nil {
			return err
		}
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString("\n    ")
		b.Write(line)
	}
	b.WriteString("\n  ]")
	return nil
}
