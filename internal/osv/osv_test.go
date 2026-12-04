package osv

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The answers below quote api.osv.dev as it answered on 2026-12-03: a
// querybatch on squaredev-next-online-payments-example 99.0.0, anjelo-pogi
// 1.0.0 and requests 2.32.3, then GET /v1/vulns/MAL-2024-1 and MAL-2023-100
// with details, affected, credits and database_specific dropped.
const (
	batchAnswer = `{"results":[{"vulns":[{"id":"MAL-2024-1","modified":"2024-01-01T00:40:41Z"}]},{"vulns":[{"id":"MAL-2023-100","modified":"2023-11-08T04:18:33.634910Z"}]},{"vulns":[{"id":"GHSA-9hjg-9r4m-mvj7","modified":"2026-10-19T20:00:04.716114Z"},{"id":"GHSA-gc5v-m9x4-r6x2","modified":"2026-09-10T03:50:39.207922Z"},{"id":"PYSEC-2026-1872","modified":"2026-07-07T17:47:00.332079Z"},{"id":"PYSEC-2026-2275","modified":"2026-07-13T07:15:43.964902Z"}]}]}`
	mal2024     = `{"id":"MAL-2024-1","summary":"Malicious code in squaredev-next-online-payments-example (npm)","modified":"2024-01-01T00:40:41Z","published":"2024-01-01T00:40:41Z","schema_version":"1.5.0"}`
	mal2023     = `{"id":"MAL-2023-100","summary":"Malicious code in anjelo-pogi (npm)","modified":"2023-11-08T04:18:33.634910Z","published":"2023-07-14T00:57:06Z","schema_version":"1.5.0"}`
)

var (
	squaredev = Package{"npm", "squaredev-next-online-payments-example", "99.0.0"}
	anjelo    = Package{"npm", "anjelo-pogi", "1.0.0"}
	requests  = Package{"PyPI", "requests", "2.32.3"}
)

type query struct {
	Package struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	} `json:"package"`
	Version   string `json:"version"`
	PageToken string `json:"page_token"`
}

// fakeOSV answers querybatch with batch for each call and the entries by id.
func fakeOSV(t *testing.T, batch func(qs []query) string, entries map[string]string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/querybatch":
			var body struct {
				Queries []query `json:"queries"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			fmt.Fprint(w, batch(body.Queries))
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/vulns/"):
			e, ok := entries[strings.TrimPrefix(r.URL.Path, "/v1/vulns/")]
			if !ok {
				http.NotFound(w, r)
				return
			}
			fmt.Fprint(w, e)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestMaliciousKeepsMALEntriesOnly(t *testing.T) {
	var asked []string
	var mu sync.Mutex
	srv := fakeOSV(t, func(qs []query) string {
		if len(qs) != 3 || qs[0].Package.Ecosystem != "PyPI" || qs[1].Package.Name != "anjelo-pogi" || qs[2].Version != "99.0.0" {
			return `{"results":[]}`
		}
		// The fake answers in the order the client asks, sorted.
		return `{"results":[{"vulns":[{"id":"GHSA-9hjg-9r4m-mvj7"},{"id":"PYSEC-2026-1872"}]},{"vulns":[{"id":"MAL-2023-100"}]},{"vulns":[{"id":"MAL-2024-1"}]}]}`
	}, map[string]string{"MAL-2024-1": mal2024, "MAL-2023-100": mal2023})
	c := &Client{URL: srv.URL, HTTP: &http.Client{Transport: recordGets(&mu, &asked)}}

	got, err := c.Malicious(context.Background(), []Package{squaredev, anjelo, requests}, 4)
	if err != nil {
		t.Fatal(err)
	}
	want := map[Package][]Entry{
		squaredev: {{ID: "MAL-2024-1", Summary: "Malicious code in squaredev-next-online-payments-example (npm)",
			Published: time.Date(2024, 1, 1, 0, 40, 41, 0, time.UTC), Modified: time.Date(2024, 1, 1, 0, 40, 41, 0, time.UTC)}},
		anjelo: {{ID: "MAL-2023-100", Summary: "Malicious code in anjelo-pogi (npm)",
			Published: time.Date(2023, 7, 14, 0, 57, 6, 0, time.UTC), Modified: time.Date(2023, 11, 8, 4, 18, 33, 0, time.UTC)}},
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("Malicious = %v\nwant %v", got, want)
	}
	for _, id := range asked {
		if !strings.HasPrefix(id, "MAL-") {
			t.Errorf("read the entry %s, want MAL- entries only", id)
		}
	}
}

// recordGets passes every request on and records the entry each GET reads.
func recordGets(mu *sync.Mutex, ids *[]string) http.RoundTripper {
	return roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodGet {
			mu.Lock()
			*ids = append(*ids, strings.TrimPrefix(r.URL.Path, "/v1/vulns/"))
			mu.Unlock()
		}
		return http.DefaultTransport.RoundTrip(r)
	})
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestMaliciousSkipsAWithdrawnEntry(t *testing.T) {
	withdrawn := strings.Replace(mal2023, `"schema_version"`, `"withdrawn":"2024-02-01T00:00:00Z","schema_version"`, 1)
	srv := fakeOSV(t, func([]query) string {
		return `{"results":[{"vulns":[{"id":"MAL-2023-100"}]},{"vulns":[{"id":"MAL-2024-1"}]}]}`
	}, map[string]string{"MAL-2024-1": mal2024, "MAL-2023-100": withdrawn})
	got, err := (&Client{URL: srv.URL}).Malicious(context.Background(), []Package{squaredev, anjelo}, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || len(got[squaredev]) != 1 || got[anjelo] != nil {
		t.Errorf("Malicious = %v, want MAL-2024-1 only: MAL-2023-100 is withdrawn", got)
	}
}

func TestMaliciousCutsASummaryTo300Characters(t *testing.T) {
	long := strings.Repeat("é", 320)
	entry := strings.Replace(mal2024, `"Malicious code in squaredev-next-online-payments-example (npm)"`, `"\u0007`+long+`"`, 1)
	srv := fakeOSV(t, func([]query) string { return `{"results":[{"vulns":[{"id":"MAL-2024-1"}]}]}` },
		map[string]string{"MAL-2024-1": entry})
	got, err := (&Client{URL: srv.URL}).Malicious(context.Background(), []Package{squaredev}, 1)
	if err != nil {
		t.Fatal(err)
	}
	if s := got[squaredev][0].Summary; s != strings.Repeat("é", 300) {
		t.Errorf("summary = %d characters %q, want 300 printable characters", len([]rune(s)), s)
	}
}

func TestMaliciousAsksAtMost1000PackagesABatchAndFollowsTheNextPage(t *testing.T) {
	var (
		mu       sync.Mutex
		sizes    []int
		tokens   []string
		inFlight atomic.Int32
		most     atomic.Int32
	)
	srv := fakeOSV(t, func(qs []query) string {
		n := inFlight.Add(1)
		defer inFlight.Add(-1)
		for {
			m := most.Load()
			if n <= m || most.CompareAndSwap(m, n) {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
		mu.Lock()
		sizes = append(sizes, len(qs))
		mu.Unlock()
		results := make([]string, len(qs))
		for i, q := range qs {
			switch {
			case q.Package.Name == "p-0042" && q.PageToken == "":
				results[i] = `{"vulns":[{"id":"GHSA-xxxx-xxxx-xxxx"}],"next_page_token":"page2"}`
			case q.Package.Name == "p-0042":
				mu.Lock()
				tokens = append(tokens, q.PageToken)
				mu.Unlock()
				results[i] = `{"vulns":[{"id":"MAL-2024-1"}]}`
			default:
				results[i] = `{}`
			}
		}
		return `{"results":[` + strings.Join(results, ",") + `]}`
	}, map[string]string{"MAL-2024-1": mal2024})

	pkgs := make([]Package, 2500)
	for i := range pkgs {
		pkgs[i] = Package{"npm", fmt.Sprintf("p-%04d", i), "1.0.0"}
	}
	got, err := (&Client{URL: srv.URL}).Malicious(context.Background(), pkgs, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[Package{"npm", "p-0042", "1.0.0"}][0].ID != "MAL-2024-1" {
		t.Errorf("Malicious = %v, want MAL-2024-1 on p-0042 from its second page", got)
	}
	total := 0
	for _, n := range sizes {
		if n > 1000 {
			t.Errorf("a batch asked %d packages, want at most 1,000", n)
		}
		total += n
	}
	if total != 2501 || len(tokens) != 1 || tokens[0] != "page2" {
		t.Errorf("batches = %v, page tokens %q; want 2,500 packages then p-0042 again with page2", sizes, tokens)
	}
	if m := most.Load(); m > 2 {
		t.Errorf("%d batches ran at once, want at most 2", m)
	}
}

func TestMaliciousRefusesAnAnswerPastItsBound(t *testing.T) {
	pad := strings.Repeat(" ", maxBatchAnswer)
	srv := fakeOSV(t, func([]query) string { return `{"results":[{}]}` + pad }, nil)
	if got, err := (&Client{URL: srv.URL}).Malicious(context.Background(), []Package{squaredev}, 1); err == nil || got != nil || !strings.Contains(err.Error(), "8 MiB") {
		t.Errorf("a batch answer past 8 MiB = %v, %v; want a refusal naming the bound", got, err)
	}
	big := strings.Replace(mal2024, `"schema_version"`, `"details":"`+strings.Repeat("x", maxEntryAnswer)+`","schema_version"`, 1)
	srv = fakeOSV(t, func([]query) string { return `{"results":[{"vulns":[{"id":"MAL-2024-1"}]}]}` }, map[string]string{"MAL-2024-1": big})
	if got, err := (&Client{URL: srv.URL}).Malicious(context.Background(), []Package{squaredev}, 1); err == nil || got != nil || !strings.Contains(err.Error(), "1 MiB") {
		t.Errorf("an entry past 1 MiB = %v, %v; want a refusal naming the bound", got, err)
	}
}

func TestMaliciousFollowsAtMost10PagesABatch(t *testing.T) {
	for _, c := range []struct {
		name  string
		pages int
		ok    bool
	}{
		{"10 pages", 10, true},
		{"11 pages", 11, false},
		{"12 pages", 12, false},
		{"pages without end", 1000, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			var rounds, gets atomic.Int32
			srv := fakeOSV(t, func([]query) string {
				if int(rounds.Add(1)) < c.pages {
					return `{"results":[{"vulns":[],"next_page_token":"again"}]}`
				}
				return `{"results":[{"vulns":[{"id":"MAL-2024-1"}]}]}`
			}, map[string]string{"MAL-2024-1": mal2024})
			counted := srv.Config.Handler
			srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet {
					gets.Add(1)
				}
				counted.ServeHTTP(w, r)
			})
			got, err := (&Client{URL: srv.URL}).Malicious(context.Background(), []Package{squaredev}, 1)
			if !c.ok && gets.Load() != 0 {
				t.Errorf("OSV got %d entry reads past the page bound, want 0", gets.Load())
			}
			if c.ok && (err != nil || len(got[squaredev]) != 1) {
				t.Errorf("Malicious = %v, %v; want MAL-2024-1 from the 10th page", got, err)
			}
			if !c.ok && (err == nil || got != nil || !strings.Contains(err.Error(), "10 pages")) {
				t.Errorf("Malicious = %v, %v; want a refusal naming the 10-page bound", got, err)
			}
			if n := rounds.Load(); n > 10 {
				t.Errorf("OSV asked %d times for one batch, want at most 10", n)
			}
		})
	}
}

// TestMaliciousFailsOnABatchItCannotReadWhole covers the answers that must
// never read as "nothing listed".
func TestMaliciousFailsOnABatchItCannotReadWhole(t *testing.T) {
	two := []Package{squaredev, anjelo}
	listed := `{"results":[{},{"vulns":[{"id":"MAL-2024-1"}]}]}`
	withdrawn := func(at string) map[string]string {
		return map[string]string{"MAL-2024-1": strings.Replace(mal2024, `"schema_version"`, `"withdrawn":`+at+`,"schema_version"`, 1)}
	}
	for _, c := range []struct {
		name    string
		batch   string
		status  int
		entries map[string]string
		says    string
	}{
		{"fewer results than packages", `{"results":[{"vulns":[{"id":"MAL-2024-1"}]}]}`, 200, nil, "OSV"},
		{"more results than packages", `{"results":[{},{},{}]}`, 200, nil, "OSV"},
		{"no results", `{}`, 200, nil, "OSV"},
		{"not JSON", `<html>`, 200, nil, "OSV"},
		{"cut short", `{"results":[{},{"vulns":[`, 200, nil, "OSV"},
		{"an error status over a whole answer", listed, http.StatusServiceUnavailable, map[string]string{"MAL-2024-1": mal2024}, "503"},
		{"an entry that does not answer", listed, 200, map[string]string{}, "OSV"},
		{"an entry with another id", listed, 200, map[string]string{"MAL-2024-1": mal2023}, "OSV"},
		{"an entry with no modified date", listed, 200,
			map[string]string{"MAL-2024-1": `{"id":"MAL-2024-1","summary":"s"}`}, "OSV"},
		{"a withdrawn text that is not a date", listed, 200, withdrawn(`"soon"`), "withdrawn"},
		{"a withdrawn number", listed, 200, withdrawn(`1`), "withdrawn"},
		{"a MAL- id it cannot read", `{"results":[{},{"vulns":[{"id":"MAL-2024-1/../x"}]}]}`, 200, nil, "OSV"},
		{"a MAL- id with no number", `{"results":[{},{"vulns":[{"id":"MAL-2024-"}]}]}`, 200, nil, "OSV"},
	} {
		t.Run(c.name, func(t *testing.T) {
			var gets atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet {
					gets.Add(1)
					e, ok := c.entries[strings.TrimPrefix(r.URL.Path, "/v1/vulns/")]
					if !ok {
						http.NotFound(w, r)
						return
					}
					fmt.Fprint(w, e)
					return
				}
				w.WriteHeader(c.status)
				fmt.Fprint(w, c.batch)
			}))
			defer srv.Close()
			got, err := (&Client{URL: srv.URL}).Malicious(context.Background(), two, 2)
			if err == nil || got != nil {
				t.Errorf("Malicious = %v, %v; want an error and no answer", got, err)
			}
			if err != nil && (!strings.Contains(err.Error(), "OSV") || !strings.Contains(err.Error(), c.says)) {
				t.Errorf("err = %v, want OSV and %q named", err, c.says)
			}
			if strings.HasPrefix(c.name, "a MAL- id") && gets.Load() != 0 {
				t.Errorf("OSV got %d entry reads for an id it cannot read, want 0", gets.Load())
			}
		})
	}
}

func TestMaliciousRefusesARedirectOffOSVsHost(t *testing.T) {
	var hits atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Method == http.MethodPost {
			fmt.Fprint(w, `{"results":[{}]}`)
			return
		}
		fmt.Fprint(w, mal2024)
	}))
	defer other.Close()
	for _, path := range []string{"/v1/querybatch", "/v1/vulns/MAL-2024-1"} {
		t.Run(path, func(t *testing.T) {
			hits.Store(0)
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == path {
					http.Redirect(w, r, other.URL+r.URL.Path, http.StatusTemporaryRedirect)
					return
				}
				fmt.Fprint(w, `{"results":[{"vulns":[{"id":"MAL-2024-1"}]}]}`)
			}))
			defer srv.Close()
			got, err := (&Client{URL: srv.URL, HTTP: srv.Client()}).Malicious(context.Background(), []Package{squaredev}, 1)
			if err == nil || got != nil || !strings.Contains(err.Error(), "redirect") {
				t.Errorf("Malicious redirected from https to http on another host = %v, %v; want a refusal naming the redirect", got, err)
			}
			if n := hits.Load(); n != 0 {
				t.Errorf("the other host got %d requests, want 0", n)
			}
		})
	}
}

func TestClientDefaultsToAnHTTPClientWithATimeout(t *testing.T) {
	if hc := (&Client{}).httpClient(); hc == http.DefaultClient || hc.Timeout <= 0 {
		t.Errorf("a Client with no HTTP client sends through %+v, want one with a timeout", hc)
	}
	own := &http.Client{}
	if hc := (&Client{HTTP: own}).httpClient(); hc != own {
		t.Error("a Client with its own HTTP client does not send through it")
	}
}

func TestMaliciousRefusesAPackageItCannotName(t *testing.T) {
	var asked atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { asked.Add(1) }))
	defer srv.Close()
	for _, p := range []Package{
		{"npm", "../x", "1.0.0"},
		{"npm", "left-pad", "^1.0.0"},
		{"PyPI", "a/b", "1.0"},
		{"PyPI", "requests", ">=2"},
		{"crates.io", "rustdecimal", "1.0.0"},
	} {
		if _, err := (&Client{URL: srv.URL}).Malicious(context.Background(), []Package{p}, 1); err == nil {
			t.Errorf("Malicious(%v) = nil error, want a refusal", p)
		}
	}
	if n := asked.Load(); n != 0 {
		t.Errorf("OSV asked %d times, want 0", n)
	}
	got, err := (&Client{URL: srv.URL}).Malicious(context.Background(), nil, 1)
	if err != nil || len(got) != 0 || asked.Load() != 0 {
		t.Errorf("no package = %v, %v after %d requests; want nothing asked", got, err, asked.Load())
	}
}

func TestMaliciousStopsAtItsContext(t *testing.T) {
	held := make(chan struct{})
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		held <- struct{}{}
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	defer close(release)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := (&Client{URL: srv.URL}).Malicious(ctx, []Package{squaredev}, 1)
		done <- err
	}()
	<-held
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("err = %v, want context.Canceled", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Malicious still runs after its context ended")
	}
}

func TestMaliciousReadsEachEntryOnce(t *testing.T) {
	var mu sync.Mutex
	var asked []string
	srv := fakeOSV(t, func([]query) string {
		return `{"results":[{"vulns":[{"id":"MAL-2024-1"}]},{"vulns":[{"id":"MAL-2024-1"}]}]}`
	}, map[string]string{"MAL-2024-1": mal2024})
	c := &Client{URL: srv.URL, HTTP: &http.Client{Transport: recordGets(&mu, &asked)}}
	got, err := c.Malicious(context.Background(), []Package{squaredev, anjelo}, 2)
	if err != nil || len(got) != 2 {
		t.Fatalf("Malicious = %v, %v", got, err)
	}
	if len(asked) != 1 {
		t.Errorf("entries read = %q, want MAL-2024-1 once", asked)
	}
}
