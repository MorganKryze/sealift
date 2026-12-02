package jobs

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MorganKryze/sealift/internal/piptest"
	"github.com/MorganKryze/sealift/npm"
	"github.com/MorganKryze/sealift/pip"
)

func TestPipExportRefusesALeftOutPinTheIndexNowNamesOrAnotherIndex(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(ix *piptest.Index, f *pipFixture)
		want string
	}{
		{"the index now names the pin", func(ix *piptest.Index, _ *pipFixture) {
			ix.Add(piptest.Dist{Name: "pandas", Version: "2.2.3", Tag: "py3-none-any", Uploaded: released})
		}, "pandas 2.2.3 is now on HOST; analyse again"},
		{"the index host changed", func(_ *piptest.Index, f *pipFixture) {
			f.ref.Result.Without[0].Registry = "pypi.org"
		}, "the analysis found pandas 2.2.3 missing on pypi.org, and the registry is now HOST; analyse again"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ix := piptest.NewIndex(t)
			f := donePipAnalysis(t, ix)
			f.ref.Result.Without = []MissingDependency{{Name: "pandas", Version: "2.2.3", Registry: hostOf(ix.URL), Direct: true}}
			tc.edit(ix, &f)
			exp := f.newPipExport(t)
			exp.Index = &pip.Client{Index: ix.URL}
			err := exp.Run(context.Background(), noopEmit)
			want := strings.ReplaceAll(tc.want, "HOST", hostOf(ix.URL))
			if !errors.Is(err, ErrLeftOut) || !strings.Contains(err.Error(), want) {
				t.Fatalf("Run = %v, want ErrLeftOut with %q", err, want)
			}
			if _, err := os.Stat(filepath.Join(exp.Dir, "manifest.json")); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("a refused export left a manifest: %v", err)
			}
		})
	}
}

// failingServer answers every request with status, or holds it until the
// client gives up when status is 0, and counts the requests.
func failingServer(t *testing.T, status int) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		if status == 0 {
			<-r.Context().Done()
			return
		}
		w.WriteHeader(status)
	}))
	t.Cleanup(srv.Close)
	return srv, &n
}

func TestTheRecheckRefusesWhenTheRegistryOrIndexDoesNotAnswer(t *testing.T) {
	defer func(d time.Duration) { missingReadTimeout = d }(missingReadTimeout)
	missingReadTimeout = 100 * time.Millisecond
	for _, status := range []int{500, 503, 403, 429, 0} {
		for _, eco := range []string{"npm", "pip"} {
			t.Run(fmt.Sprintf("%s %d", eco, status), func(t *testing.T) {
				srv, _ := failingServer(t, status)
				withCreds := strings.Replace(srv.URL, "http://", "http://reader:s3cret@", 1)
				host := hostOf(srv.URL)
				list := []MissingDependency{{Name: "pandas", Version: "2.2.3", Registry: host, Direct: true}}
				var err error
				if eco == "npm" {
					err = stillMissingOnNPM(context.Background(), &npm.Client{Registry: withCreds, Attempts: 1}, list)
				} else {
					err = stillMissingOnIndex(context.Background(), &pip.Client{Index: withCreds + "/simple"}, list)
				}
				want := "could not ask " + host + " whether it still lacks pandas 2.2.3"
				if err == nil || !strings.Contains(err.Error(), want) {
					t.Fatalf("recheck = %v, want a refusal with %q", err, want)
				}
				for _, leak := range []string{"s3cret", "reader", "http://", "/simple"} {
					if strings.Contains(err.Error(), leak) {
						t.Errorf("the cause %q names %q, want the host only", err, leak)
					}
				}
			})
		}
	}
}

func TestTheExportRefusesAStoredLeftOutListPastItsBounds(t *testing.T) {
	var eleven []MissingDependency
	for i := range 11 {
		eleven = append(eleven, MissingDependency{Name: fmt.Sprintf("dep-%d", i), Version: "1.0.0", Registry: "registry.npmjs.org", Direct: true})
	}
	for name, list := range map[string][]MissingDependency{
		"eleven entries":     eleven,
		"a non-direct entry": {{Name: "xlsx", Version: "0.20.3", Registry: "registry.npmjs.org"}},
		"a range version":    {{Name: "xlsx", Version: "^0.20.3", Registry: "registry.npmjs.org", Direct: true}},
	} {
		t.Run(name, func(t *testing.T) {
			srv, n := failingServer(t, 404)
			if err := stillMissingOnNPM(context.Background(), &npm.Client{Registry: srv.URL, Attempts: 1}, list); !errors.Is(err, ErrWithout) {
				t.Errorf("npm recheck = %v, want ErrWithout", err)
			}
			if err := stillMissingOnIndex(context.Background(), &pip.Client{Index: srv.URL}, list); !errors.Is(err, ErrWithout) {
				t.Errorf("pip recheck = %v, want ErrWithout", err)
			}
			if got := n.Load(); got != 0 {
				t.Errorf("the export asked %d times about a list it should refuse unread", got)
			}
		})
	}
}

func TestRefusesARetryThatLeavesOutExactlyHalfTheSet(t *testing.T) {
	f := newMissingFixture(t)
	f.writeAnalysis(t, "20261201T110000Z", "cancelled", "",
		`[{"name":"dayjs","version":"1.11.13","registry":"registry.npmjs.org","direct":true},{"name":"xlsx","version":"0.20.3","registry":"registry.npmjs.org","direct":true}]`)
	four := `{"name":"shop","dependencies":{"xlsx":"0.20.3","react":"18.2.0","dayjs":"1.11.13","lodash":"4.17.21"}}`
	if err := os.WriteFile(filepath.Join(f.project.Dir, "package.json"), []byte(four), 0o664); err != nil {
		t.Fatal(err)
	}
	before := f.analyses(t)
	_, err := f.svc.RetryAnalysis(f.project.ID, "20261201T110000Z")
	if !errors.Is(err, ErrWithout) || !strings.Contains(fmt.Sprint(err), "2 left out must be fewer than half of the 4 dependencies") {
		t.Errorf("RetryAnalysis = %v, want it refused: two of four left out", err)
	}
	if after := f.analyses(t); !slices.Equal(before, after) {
		t.Errorf("analyses %v after the refusal, want %v: nothing queued", after, before)
	}
}
