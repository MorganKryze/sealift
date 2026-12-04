// Package osv asks OSV which package versions its malicious-packages list
// names.
package osv

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/MorganKryze/sealift/npm"
	"github.com/MorganKryze/sealift/pip"
)

// DefaultURL is the public OSV API.
const DefaultURL = "https://api.osv.dev"

// Bounds on what OSV can make the client hold.
const (
	maxBatch       = 1000    // packages in one querybatch, OSV's own limit
	maxBatchAnswer = 8 << 20 // bytes in one querybatch answer
	maxEntryAnswer = 1 << 20 // bytes in one entry
	maxPages       = 10      // querybatch rounds for one batch's next pages
	maxSummary     = 300     // characters in a summary
)

var malID = regexp.MustCompile(`^MAL-[0-9]{4}-[0-9]{1,10}$`)

var errOffHost = errors.New("refused a redirect to another scheme or host")

// Package is one version of a package: Ecosystem is "npm" or "PyPI".
type Package struct{ Ecosystem, Name, Version string }

// Entry is one entry of OSV's malicious-packages list. The dates are UTC,
// to the second; Published is zero when OSV gives none.
type Entry struct {
	ID, Summary         string
	Published, Modified time.Time
}

// Client reads OSV at URL, DefaultURL when empty, and refuses a redirect
// to another scheme or host.
type Client struct {
	URL  string
	HTTP *http.Client // defaults to a client whose calls end after a minute
}

// defaultHTTP keeps a stalled OSV from holding a step past its own bound
// when the caller gives no client.
var defaultHTTP = &http.Client{Timeout: time.Minute}

func (c *Client) httpClient() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return defaultHTTP
}

// Malicious returns the MAL- entries OSV lists for each package, withdrawn
// entries left out, each package's entries sorted by id. A package OSV
// lists nothing for is absent. It asks at most 1,000 packages a call and
// runs at most parallel calls at once. Any answer it cannot read whole is
// an error and no result: a partial answer would read as nothing listed.
func (c *Client) Malicious(ctx context.Context, pkgs []Package, parallel int) (map[Package][]Entry, error) {
	pkgs = slices.Clone(pkgs)
	for _, p := range pkgs {
		if err := check(p); err != nil {
			return nil, err
		}
	}
	slices.SortFunc(pkgs, func(a, b Package) int {
		return cmp.Or(strings.Compare(a.Ecosystem, b.Ecosystem), strings.Compare(a.Name, b.Name), strings.Compare(a.Version, b.Version))
	})
	pkgs = slices.Compact(pkgs)
	var batches [][]Package
	for len(pkgs) > 0 {
		n := min(len(pkgs), maxBatch)
		batches = append(batches, pkgs[:n])
		pkgs = pkgs[n:]
	}

	ids := make([][][]string, len(batches))
	err := each(ctx, len(batches), parallel, func(ctx context.Context, i int) error {
		var err error
		ids[i], err = c.batch(ctx, batches[i])
		return err
	})
	if err != nil {
		return nil, err
	}

	var unique []string
	for _, batch := range ids {
		for _, found := range batch {
			unique = append(unique, found...)
		}
	}
	slices.Sort(unique)
	unique = slices.Compact(unique)
	entries := make([]*Entry, len(unique))
	err = each(ctx, len(unique), parallel, func(ctx context.Context, i int) error {
		var err error
		entries[i], err = c.entry(ctx, unique[i])
		return err
	})
	if err != nil {
		return nil, err
	}
	byID := make(map[string]Entry, len(unique))
	for i, id := range unique {
		if entries[i] != nil {
			byID[id] = *entries[i]
		}
	}

	out := map[Package][]Entry{}
	for b, batch := range batches {
		for j, p := range batch {
			for _, id := range ids[b][j] {
				if e, ok := byID[id]; ok {
					out[p] = append(out[p], e)
				}
			}
		}
	}
	for p := range out {
		slices.SortFunc(out[p], func(a, b Entry) int { return strings.Compare(a.ID, b.ID) })
		out[p] = slices.CompactFunc(out[p], func(a, b Entry) bool { return a.ID == b.ID })
	}
	return out, nil
}

func check(p Package) error {
	switch p.Ecosystem {
	case "npm":
		if npm.ValidName(p.Name) && npm.IsExactVersion(p.Version) {
			return nil
		}
	case "PyPI":
		if pip.ValidName(p.Name) && pip.IsExactVersion(p.Version) {
			return nil
		}
	default:
		return fmt.Errorf("OSV: %q is not an ecosystem sealift asks about", p.Ecosystem)
	}
	return fmt.Errorf("OSV: %q %q is not a %s package name and exact version", p.Name, p.Version, p.Ecosystem)
}

// each runs fn for 0 to n-1, at most parallel at once, and returns the
// first error, cancelling the others.
func each(ctx context.Context, n, parallel int, fn func(context.Context, int) error) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	sem := make(chan struct{}, max(parallel, 1))
	var wg sync.WaitGroup
	for i := range n {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
		}
		if ctx.Err() != nil {
			break
		}
		wg.Go(func() {
			defer func() { <-sem }()
			if err := fn(ctx, i); err != nil {
				cancel(err)
			}
		})
	}
	wg.Wait()
	return context.Cause(ctx)
}

type batchQuery struct {
	Package struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	} `json:"package"`
	Version   string `json:"version"`
	PageToken string `json:"page_token,omitempty"`
}

// batch returns the MAL- ids OSV lists for each package of pkgs, following
// each package's next pages.
func (c *Client) batch(ctx context.Context, pkgs []Package) ([][]string, error) {
	found := make([][]string, len(pkgs))
	pending := make([]int, len(pkgs))
	for i := range pending {
		pending[i] = i
	}
	tokens := make([]string, len(pkgs))
	for round := 0; len(pending) > 0; round++ {
		if round == maxPages {
			return nil, fmt.Errorf("OSV: more than %d pages of results for one batch", maxPages)
		}
		queries := make([]batchQuery, len(pending))
		for k, i := range pending {
			queries[k].Package.Name, queries[k].Package.Ecosystem = pkgs[i].Name, pkgs[i].Ecosystem
			queries[k].Version, queries[k].PageToken = pkgs[i].Version, tokens[i]
		}
		body, err := json.Marshal(map[string]any{"queries": queries})
		if err != nil {
			return nil, err
		}
		raw, err := c.do(ctx, http.MethodPost, "/v1/querybatch", body, maxBatchAnswer)
		if err != nil {
			return nil, err
		}
		var answer struct {
			Results []struct {
				Vulns []struct {
					ID string `json:"id"`
				} `json:"vulns"`
				NextPageToken string `json:"next_page_token"`
			} `json:"results"`
		}
		if err := json.Unmarshal(raw, &answer); err != nil {
			return nil, fmt.Errorf("OSV: the batch answer is not JSON: %w", err)
		}
		if len(answer.Results) != len(queries) {
			return nil, fmt.Errorf("OSV: answered %d results for %d packages", len(answer.Results), len(queries))
		}
		var next []int
		for k, r := range answer.Results {
			i := pending[k]
			for _, v := range r.Vulns {
				if !strings.HasPrefix(v.ID, "MAL-") {
					continue
				}
				if !malID.MatchString(v.ID) {
					return nil, fmt.Errorf("OSV: answered a MAL- id it cannot read for %s", pkgs[i].Name)
				}
				found[i] = append(found[i], v.ID)
			}
			if r.NextPageToken != "" {
				tokens[i] = r.NextPageToken
				next = append(next, i)
			}
		}
		pending = next
	}
	return found, nil
}

// entry reads one entry, nil when it is withdrawn.
func (c *Client) entry(ctx context.Context, id string) (*Entry, error) {
	raw, err := c.do(ctx, http.MethodGet, "/v1/vulns/"+url.PathEscape(id), nil, maxEntryAnswer)
	if err != nil {
		return nil, fmt.Errorf("%w (entry %s)", err, id)
	}
	var doc struct {
		ID        string          `json:"id"`
		Summary   string          `json:"summary"`
		Published *time.Time      `json:"published"`
		Modified  *time.Time      `json:"modified"`
		Withdrawn json.RawMessage `json:"withdrawn"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("OSV: the entry %s cannot be read: %w", id, err)
	}
	switch {
	case doc.ID != id:
		return nil, fmt.Errorf("OSV: asked for the entry %s, answered another", id)
	case doc.Modified == nil:
		return nil, fmt.Errorf("OSV: the entry %s has no modified date", id)
	case len(doc.Withdrawn) > 0 && string(doc.Withdrawn) != "null":
		var at time.Time
		if err := json.Unmarshal(doc.Withdrawn, &at); err != nil {
			return nil, fmt.Errorf("OSV: the entry %s has a withdrawn date it cannot read", id)
		}
		return nil, nil
	}
	e := &Entry{ID: id, Summary: printable(doc.Summary), Modified: doc.Modified.UTC().Truncate(time.Second)}
	if doc.Published != nil {
		e.Published = doc.Published.UTC().Truncate(time.Second)
	}
	return e, nil
}

// do sends one request and reads its answer within limit bytes.
func (c *Client) do(ctx context.Context, method, path string, body []byte, limit int64) ([]byte, error) {
	base := c.URL
	if base == "" {
		base = DefaultURL
	}
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimSuffix(base, "/")+path, rd)
	if err != nil {
		return nil, fmt.Errorf("OSV: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := onHost(c.httpClient(), req.URL).Do(req)
	if err != nil {
		switch {
		case ctx.Err() != nil:
			return nil, fmt.Errorf("OSV: %w", context.Cause(ctx))
		case errors.Is(err, errOffHost):
			return nil, fmt.Errorf("OSV: %w", errOffHost)
		}
		return nil, fmt.Errorf("OSV: no answer: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("OSV: answered %s", resp.Status)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("OSV: the answer was cut short: %w", err)
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("OSV: an answer over the %d MiB bound", limit>>20)
	}
	return raw, nil
}

// onHost is hc refusing a redirect whose scheme or host is not first's,
// so a redirect cannot take a call off the address the deployment set.
func onHost(hc *http.Client, first *url.URL) *http.Client {
	checked := *hc
	checked.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errors.New("more than 10 redirects")
		}
		if req.URL.User != nil || req.URL.Scheme != first.Scheme || !strings.EqualFold(req.URL.Host, first.Host) {
			return errOffHost
		}
		return nil
	}
	return &checked
}

// printable is s without control, format or invalid characters, cut to
// maxSummary characters.
func printable(s string) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if r == utf8.RuneError || !unicode.IsPrint(r) {
			continue
		}
		if n == maxSummary {
			break
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}
