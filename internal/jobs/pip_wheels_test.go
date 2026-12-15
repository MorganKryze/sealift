package jobs

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/MorganKryze/sealift/archive"
	"github.com/MorganKryze/sealift/internal/piptest"
	"github.com/MorganKryze/sealift/internal/store"
)

func TestCheckPinsRecordsEveryBlockedPinAndGoesOn(t *testing.T) {
	ix := piptest.NewIndex(t)
	ix.Add(piptest.Dist{Name: "docopt", Version: "0.6.2"})
	ix.Add(piptest.Dist{Name: "pywin32", Version: "306", Tag: "cp311-cp311-win_amd64"})
	requests := ix.Add(piptest.Dist{Name: "requests", Version: "2.32.3", Tag: "py3-none-any"})
	a, st := newPipAnalysis(t, ix.URL, store.DefaultPipTarget,
		reqFile("requirements.txt", "docopt==0.6.2\nrequests==2.32.3\n"),
		reqFile("requirements-win.txt", "# windows only\npywin32==306\n"))
	uv := &fakeUv{lock: "requests==2.32.3\n", set: resolved("requests", "2.32.3")}
	a.Uv = uv
	trivy := &cannedTrivy{report: pipTrivyReport()}
	a.Trivy = trivy

	if err := a.Run(context.Background(), func(Event) {}); err != nil {
		t.Fatalf("Run: %v", err)
	}
	status, _ := readStatus(t, st, a)
	if status.State != store.Done {
		t.Errorf("state = %q, want done", status.State)
	}
	want := []string{"validate:done", "prepare-tools:done", "check-pins:done", "resolve:done", "choose-wheels:done", "scan:done", "list-candidates:done", "resolve-candidates:done", "scan-candidates:done", "rank:done", "read-signals:done"}
	if !slices.Equal(stepNames(status.Steps), want) {
		t.Fatalf("steps = %v, want %v", stepNames(status.Steps), want)
	}
	calls := uv.Calls()
	if len(calls) != 1 {
		t.Fatalf("uv ran %d times, want once", len(calls))
	}
	if in := string(calls[0].Requirements); !strings.Contains(in, "requests==2.32.3") || strings.Contains(in, "docopt") || strings.Contains(in, "pywin32") {
		t.Errorf("uv read %q, want requests alone: the blocked lines stay out", in)
	}
	log := pipLog(t, a)
	for _, want := range []string{
		"docopt==0.6.2 (requirements.txt): source distribution only",
		"pywin32==306 (requirements-win.txt): wheels for other platforms only",
	} {
		if !strings.Contains(log, want) {
			t.Errorf("log = %q, want %q", log, want)
		}
	}

	res, _ := readPipResult(t, st, a)
	wantBlocking := []PipBlocking{
		{Name: "docopt", Version: "0.6.2", Kind: "source-only", Detail: "source distribution only",
			PinnedAt: []PipPlace{{File: "requirements.txt", Line: 1}}},
		{Name: "pywin32", Version: "306", Kind: "other-platforms", Detail: "wheels for other platforms only",
			PinnedAt: []PipPlace{{File: "requirements-win.txt", Line: 2}}},
	}
	if !reflect.DeepEqual(res.Blocking, wantBlocking) {
		t.Errorf("blocking = %+v, want %+v", res.Blocking, wantBlocking)
	}
	if got := packageNames(res.Packages); !slices.Equal(got, []string{"docopt", "pywin32", "requests"}) {
		t.Fatalf("packages = %v, want docopt, pywin32 and requests", got)
	}
	for _, p := range res.Packages {
		switch {
		case p.Name == "requests" && (p.Wheel == nil || p.Wheel.File != requests.Filename):
			t.Errorf("requests wheel = %+v, want %s", p.Wheel, requests.Filename)
		case p.Name != "requests" && p.Wheel != nil:
			t.Errorf("%s wheel = %+v, want none: the target cannot install it", p.Name, p.Wheel)
		}
	}
	if got, want := scannedPurls(t, trivy), []string{"pkg:pypi/docopt@0.6.2", "pkg:pypi/pywin32@306", "pkg:pypi/requests@2.32.3"}; !slices.Equal(got, want) {
		t.Errorf("scanned purls = %v, want %v", got, want)
	}
}

func TestCheckPinsRecordsAHashMismatchAndGoesOn(t *testing.T) {
	ix := piptest.NewIndex(t)
	generic := ix.Add(piptest.Dist{Name: "requests", Version: "2.32.3", Tag: "py3-none-any"})
	native := ix.Add(piptest.Dist{Name: "requests", Version: "2.32.3", Tag: "cp311-cp311-manylinux_2_17_x86_64"})
	other := strings.Repeat("ab", 32)
	cases := []struct {
		name     string
		hashes   []string
		wantFile string // the recorded wheel; empty when check-pins blocks the pin
	}{
		{"hashes listing no wheel", []string{other}, ""},
		{"hashes listing the preferred wheel", []string{native.Sha256}, native.Filename},
		{"hashes listing only a less preferred wheel", []string{generic.Sha256, other}, generic.Filename},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			line := "requests==2.32.3"
			for _, h := range c.hashes {
				line += " --hash=sha256:" + h
			}
			a, st := newPipAnalysis(t, ix.URL, store.DefaultPipTarget, reqFile("requirements.txt", line+"\n"))
			uv := &fakeUv{lock: "x==1\n"}
			if c.wantFile != "" {
				uv.set = resolved("requests", "2.32.3")
			}
			a.Uv = uv

			if err := a.Run(context.Background(), func(Event) {}); err != nil {
				t.Fatalf("Run: %v", err)
			}
			status, _ := readStatus(t, st, a)
			if status.State != store.Done {
				t.Errorf("state = %q, want done", status.State)
			}
			res, _ := readPipResult(t, st, a)
			if len(res.Packages) != 1 || res.Packages[0].Name != "requests" {
				t.Fatalf("packages = %+v, want requests", res.Packages)
			}
			if c.wantFile != "" {
				if w := res.Packages[0].Wheel; w == nil || w.File != c.wantFile {
					t.Errorf("wheel = %+v, want %s recorded", w, c.wantFile)
				}
				if len(res.Blocking) != 0 {
					t.Errorf("blocking = %+v, want none", res.Blocking)
				}
				return
			}
			if w := res.Packages[0].Wheel; w != nil {
				t.Errorf("wheel = %+v, want none: no wheel matches the hashes", w)
			}
			log := pipLog(t, a)
			for _, want := range []string{"requests==2.32.3 (requirements.txt)", "the --hash options in requirements.txt", native.Filename} {
				if !strings.Contains(log, want) {
					t.Errorf("log = %q, want %q", log, want)
				}
			}
			if len(res.Blocking) != 1 || res.Blocking[0].Kind != "hash-mismatch" || res.Blocking[0].Name != "requests" {
				t.Errorf("blocking = %+v, want requests as a hash mismatch", res.Blocking)
			}
			if calls := uv.Calls(); len(calls) != 1 || strings.Contains(string(calls[0].Requirements), "requests") {
				t.Errorf("uv calls = %+v, want one, with the blocked line left out", calls)
			}
		})
	}
}

// The outputs below come from uv, run against a fake index.
func TestBlockingFromUvOutput(t *testing.T) {
	cases := []struct {
		name   string
		output string
		want   PipBlocking
		ok     bool
	}{
		{
			name: "a source-only package",
			output: "error: No solution found when resolving dependencies\n" +
				"  cause: Because docopt==0.6.2 has no usable wheels and you require docopt==0.6.2, we can conclude that your requirements are unsatisfiable.\n\n" +
				"hint: Wheels are required for `docopt` because building from source is disabled for all packages (i.e., with `--no-build`)\n",
			want: PipBlocking{Name: "docopt", Version: "0.6.2", Kind: "source-only", Detail: "source distribution only"},
			ok:   true,
		},
		{
			name: "a transitive package with wheels for another platform",
			output: "error: No solution found when resolving dependencies\n" +
				"  cause: Because pywin32==306 has no wheels with a matching platform tag (e.g., `manylinux_2_28_x86_64`) and all versions of omega depend on pywin32==306, we can conclude that all versions of omega cannot be used.\n" +
				"         And because you require omega==1.0.0, we can conclude that your requirements are unsatisfiable.\n\n" +
				"hint: Wheels are available for `pywin32` (v306) on the following platform: `win_amd64`\n",
			want: PipBlocking{Name: "pywin32", Version: "306", Kind: "other-platforms", Detail: "wheels for other platforms only"},
			ok:   true,
		},
		{
			name: "a package with wheels for another interpreter",
			output: "error: No solution found when resolving dependencies\n" +
				"  cause: Because numpy==2.0.0 has no wheels with a matching Python implementation tag (e.g., `cp311`) and all versions of kappa depend on numpy==2.0.0, we can conclude that all versions of kappa cannot be used.\n" +
				"         And because you require kappa==1.0.0, we can conclude that your requirements are unsatisfiable.\n\n" +
				"hint: You require CPython 3.11 (`cp311`), but we only found wheels for `numpy` (v2.0.0) with the following Python implementation tag: `cp312`\n",
			want: PipBlocking{Name: "numpy", Version: "2.0.0", Kind: "other-platforms", Detail: "wheels for other platforms only"},
			ok:   true,
		},
		{
			name: "a conflict between pins",
			output: "error: No solution found when resolving dependencies\n" +
				"  cause: Because mypy==1.11.2 depends on mypy-extensions>=1.1.0 and you require mypy-extensions==1.0.0, we can conclude that your requirements are unsatisfiable.\n",
		},
		{name: "no output", output: ""},
		{
			name:   "a name that is no package name",
			output: "  cause: Because ../x==1.0 has no usable wheels and you require it.\n",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, ok := blockingFromUv(c.output)
			if ok != c.ok || !reflect.DeepEqual(got, c.want) {
				t.Errorf("blockingFromUv = %+v, %v; want %+v, %v", got, ok, c.want, c.ok)
			}
		})
	}
}

func TestPipAnalysisRecordsTheBlockingPackageUvNames(t *testing.T) {
	ix := piptest.NewIndex(t)
	ix.Add(piptest.Dist{Name: "omega", Version: "1.0.0", Tag: "py3-none-any"})
	a, st := newPipAnalysis(t, ix.URL, store.DefaultPipTarget, reqFile("requirements.txt", "omega==1.0.0\n"))
	output := "error: No solution found when resolving dependencies\n" +
		"  cause: Because eps==1.0.0 has no usable wheels and all versions of omega depend on eps==1.0.0, we can conclude that all versions of omega cannot be used.\n"
	a.Uv = &fakeUv{output: output, err: errors.New("uv pip compile: No solution found when resolving dependencies: exit status 1")}

	if err := a.Run(context.Background(), func(Event) {}); err == nil {
		t.Fatal("Run succeeded, want the resolve failure")
	}
	status, _ := readStatus(t, st, a)
	if want := []string{"validate:done", "prepare-tools:done", "check-pins:done", "resolve:failed"}; !slices.Equal(stepNames(status.Steps), want) {
		t.Fatalf("steps = %v, want %v", stepNames(status.Steps), want)
	}
	res, _ := readPipResult(t, st, a)
	want := []PipBlocking{{Name: "eps", Version: "1.0.0", Kind: "source-only", Detail: "source distribution only"}}
	if !reflect.DeepEqual(res.Blocking, want) {
		t.Errorf("blocking = %+v, want %+v", res.Blocking, want)
	}
}

// uv gives no set when it stops on a package with no wheel, so nothing can
// be scanned: the analysis fails, and its result lists every package known
// to block, the pins check-pins found included, and no package.
func TestResolverBlockingStillFailsTheAnalysis(t *testing.T) {
	ix := piptest.NewIndex(t)
	ix.Add(piptest.Dist{Name: "omega", Version: "1.0.0", Tag: "py3-none-any"})
	ix.Add(piptest.Dist{Name: "docopt", Version: "0.6.2"})
	a, st := newPipAnalysis(t, ix.URL, store.DefaultPipTarget, reqFile("requirements.txt", "docopt==0.6.2\nomega==1.0.0\n"))
	output := "error: No solution found when resolving dependencies\n" +
		"  cause: Because eps==1.0.0 has no usable wheels and all versions of omega depend on eps==1.0.0, we can conclude that all versions of omega cannot be used.\n"
	a.Uv = &fakeUv{output: output, err: errors.New("uv pip compile: No solution found when resolving dependencies: exit status 1")}

	if err := a.Run(context.Background(), func(Event) {}); err == nil {
		t.Fatal("Run succeeded, want the resolve failure")
	}
	status, _ := readStatus(t, st, a)
	if status.State != store.Failed {
		t.Errorf("state = %q, want failed", status.State)
	}
	if want := []string{"validate:done", "prepare-tools:done", "check-pins:done", "resolve:failed"}; !slices.Equal(stepNames(status.Steps), want) {
		t.Fatalf("steps = %v, want %v", stepNames(status.Steps), want)
	}
	if log := pipLog(t, a); !strings.Contains(log, "eps==1.0.0: source distribution only") {
		t.Errorf("log = %q, want it to name eps", log)
	}
	res, _ := readPipResult(t, st, a)
	want := []PipBlocking{
		{Name: "docopt", Version: "0.6.2", Kind: "source-only", Detail: "source distribution only",
			PinnedAt: []PipPlace{{File: "requirements.txt", Line: 1}}},
		{Name: "eps", Version: "1.0.0", Kind: "source-only", Detail: "source distribution only"},
	}
	if !reflect.DeepEqual(res.Blocking, want) {
		t.Errorf("blocking = %+v, want %+v", res.Blocking, want)
	}
	if res.Packages == nil || len(res.Packages) != 0 {
		t.Errorf("packages = %#v, want an empty list: nothing was scanned", res.Packages)
	}
}

// A step that fails after check-pins blocked a pin still leaves a result
// naming it, so the failure does not hide what the files must change.
func TestAFailedAnalysisStillRecordsEachBlockedPin(t *testing.T) {
	ix := piptest.NewIndex(t)
	ix.Add(piptest.Dist{Name: "docopt", Version: "0.6.2"})
	ix.Add(piptest.Dist{Name: "requests", Version: "2.32.3", Tag: "py3-none-any"})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/urllib3/") {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		ix.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	conflict := "error: No solution found when resolving dependencies\n" +
		"  cause: Because requests==2.32.3 depends on idna<4 and you require idna==4.0, we can conclude that your requirements are unsatisfiable.\n"
	cases := []struct {
		name   string
		uv     *fakeUv
		trivy  *cannedTrivy // nil keeps the default
		failed string
	}{
		{"a resolution conflict", &fakeUv{output: conflict, err: errors.New("uv pip compile: No solution found when resolving dependencies: exit status 1")}, nil, "resolve"},
		{"an index error on a resolved package", &fakeUv{lock: "x==1\n", set: resolved("requests", "2.32.3", "urllib3", "2.2.3")}, nil, "choose-wheels"},
		{"a scan failure", &fakeUv{lock: "x==1\n", set: resolved("requests", "2.32.3")}, &cannedTrivy{scanErr: errors.New("exit status 1")}, "scan"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a, st := newPipAnalysis(t, srv.URL+"/simple/", store.DefaultPipTarget, reqFile("requirements.txt", "docopt==0.6.2\nrequests==2.32.3\n"))
			a.Uv = c.uv
			if c.trivy != nil {
				a.Trivy = c.trivy
			}

			if err := a.Run(context.Background(), func(Event) {}); err == nil {
				t.Fatalf("Run succeeded, want %s to fail", c.failed)
			}
			status, _ := readStatus(t, st, a)
			if status.State != store.Failed {
				t.Errorf("state = %q, want failed", status.State)
			}
			if got := stepNames(status.Steps); len(got) == 0 || got[len(got)-1] != c.failed+":failed" {
				t.Fatalf("steps = %v, want %s failing last", got, c.failed)
			}
			res, _ := readPipResult(t, st, a)
			want := []PipBlocking{{Name: "docopt", Version: "0.6.2", Kind: "source-only", Detail: "source distribution only",
				PinnedAt: []PipPlace{{File: "requirements.txt", Line: 1}}}}
			if !reflect.DeepEqual(res.Blocking, want) {
				t.Errorf("blocking = %+v, want %+v", res.Blocking, want)
			}
			if res.Packages == nil || len(res.Packages) != 0 {
				t.Errorf("packages = %#v, want an empty list: no scan stands behind them", res.Packages)
			}
		})
	}
}

// A frozen file pins every package, so a pin with no wheel is often one
// another pin needs. uv gets it as a constraint, which holds it at its
// version without requiring it; a resolution that still brings it back at
// another version fails on the blocked pin, never on a changed pin.
func TestABlockedPinAnotherPackageNeedsFailsTheAnalysis(t *testing.T) {
	ix := piptest.NewIndex(t)
	ix.Add(piptest.Dist{Name: "zeta", Version: "1.0.0", Tag: "py3-none-any", Requires: []string{"gamma>=1.0"}})
	ix.Add(piptest.Dist{Name: "gamma", Version: "1.0.0"})
	ix.Add(piptest.Dist{Name: "gamma", Version: "1.1.0", Tag: "py3-none-any"})
	a, st := newPipAnalysis(t, ix.URL, store.DefaultPipTarget, reqFile("requirements.txt", "zeta==1.0.0\ngamma==1.0.0\n"))
	uv := &fakeUv{lock: "gamma==1.1.0\nzeta==1.0.0\n", set: resolved("gamma", "1.1.0", "zeta", "1.0.0")}
	a.Uv = uv

	if err := a.Run(context.Background(), func(Event) {}); err == nil {
		t.Fatal("Run succeeded, want resolve to fail on gamma")
	}
	status, _ := readStatus(t, st, a)
	if want := []string{"validate:done", "prepare-tools:done", "check-pins:done", "resolve:failed"}; !slices.Equal(stepNames(status.Steps), want) {
		t.Fatalf("steps = %v, want %v", stepNames(status.Steps), want)
	}
	msg := status.Steps[3].Error
	want := "1 package has no wheel the target can install and another package needs it: gamma==1.0.0 (requirements.txt): source distribution only"
	if msg != want {
		t.Errorf("resolve error = %q, want %q", msg, want)
	}
	calls := uv.Calls()
	if len(calls) != 1 {
		t.Fatalf("uv ran %d times, want once", len(calls))
	}
	in := calls[0]
	if string(in.Requirements) != "zeta==1.0.0\n" || string(in.Constraints) != "gamma==1.0.0\n" {
		t.Errorf("uv input = %q and %q, want zeta required and gamma held to its version", in.Requirements, in.Constraints)
	}
	if !slices.Equal(in.Exempt, []string{"gamma", "zeta"}) {
		t.Errorf("exempt = %v, want gamma and zeta: the age must not hide gamma's version from uv", in.Exempt)
	}
	res, _ := readPipResult(t, st, a)
	wantBlocking := []PipBlocking{{Name: "gamma", Version: "1.0.0", Kind: "source-only", Detail: "source distribution only",
		PinnedAt: []PipPlace{{File: "requirements.txt", Line: 2}}}}
	if !reflect.DeepEqual(res.Blocking, wantBlocking) {
		t.Errorf("blocking = %+v, want %+v", res.Blocking, wantBlocking)
	}
	if res.Packages == nil || len(res.Packages) != 0 {
		t.Errorf("packages = %#v, want an empty list: no scan stands behind them", res.Packages)
	}
}

// uv never sees a constraint's --hash options, so choose-wheels is the only
// step that holds a constraint reaching the set to them.
func TestChooseWheelsHoldsAConstraintToItsHashes(t *testing.T) {
	ix := piptest.NewIndex(t)
	ix.Add(piptest.Dist{Name: "omega", Version: "1.0.0", Tag: "py3-none-any"})
	generic := ix.Add(piptest.Dist{Name: "eps", Version: "1.0.0", Tag: "py3-none-any"})
	native := ix.Add(piptest.Dist{Name: "eps", Version: "1.0.0", Tag: "cp311-cp311-manylinux_2_17_x86_64"})
	other := strings.Repeat("ab", 32)
	cases := []struct {
		name     string
		hashes   []string
		wantFile string // the recorded wheel; empty when choose-wheels blocks eps
	}{
		{"hashes listing no wheel", []string{other}, ""},
		{"hashes listing only a less preferred wheel", []string{generic.Sha256, other}, generic.Filename},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			line := "eps==1.0.0"
			for _, h := range c.hashes {
				line += " --hash=sha256:" + h
			}
			a, st := newPipAnalysis(t, ix.URL, store.DefaultPipTarget,
				reqFile("requirements.txt", "omega==1.0.0\n-c constraints.txt\n"),
				reqFile("constraints.txt", line+"\n"))
			a.Uv = &fakeUv{lock: "x==1\n", set: resolved("eps", "1.0.0", "omega", "1.0.0")}

			if err := a.Run(context.Background(), func(Event) {}); err != nil {
				t.Fatalf("Run: %v", err)
			}
			res, _ := readPipResult(t, st, a)
			i := slices.IndexFunc(res.Packages, func(p PipPackage) bool { return p.Name == "eps" })
			if i < 0 {
				t.Fatalf("packages = %+v, want eps", res.Packages)
			}
			if c.wantFile != "" {
				if res.Packages[i].Wheel == nil || res.Packages[i].Wheel.File != c.wantFile {
					t.Errorf("packages = %+v, want eps recorded as %s", res.Packages, c.wantFile)
				}
				return
			}
			if w := res.Packages[i].Wheel; w != nil {
				t.Errorf("eps wheel = %+v, want none: no wheel matches the hashes", w)
			}
			log := pipLog(t, a)
			for _, want := range []string{"eps==1.0.0 (constraints.txt)", "the --hash options in constraints.txt", native.Filename} {
				if !strings.Contains(log, want) {
					t.Errorf("log = %q, want %q", log, want)
				}
			}
			if len(res.Blocking) != 1 || res.Blocking[0].Kind != "hash-mismatch" || res.Blocking[0].Name != "eps" ||
				!reflect.DeepEqual(res.Blocking[0].PinnedAt, []PipPlace{{File: "constraints.txt", Line: 1}}) {
				t.Errorf("blocking = %+v, want eps as a hash mismatch pinned at constraints.txt line 1", res.Blocking)
			}
		})
	}
}

// uv resolves against every file the index lists, so a transitive package
// can reach the set with no wheel the target installs. It stays in the set
// without a wheel and in blocking, and the analysis goes on.
func TestChooseWheelsKeepsABlockedPackageWithoutAWheel(t *testing.T) {
	ix := piptest.NewIndex(t)
	omega := ix.Add(piptest.Dist{Name: "omega", Version: "1.0.0", Tag: "py3-none-any"})
	ix.Add(piptest.Dist{Name: "eps", Version: "1.0.0", Uploaded: released})
	ix.Add(piptest.Dist{Name: "zeta", Version: "2.0.0", Tag: "cp311-cp311-win_amd64", Uploaded: released})
	ix.Add(piptest.Dist{Name: "iota", Version: "3.0.2", Tag: "py3-none-any", RequiresPython: ">=3.11.5", Uploaded: released})
	a, st := newPipAnalysis(t, ix.URL, store.DefaultPipTarget, reqFile("requirements.txt", "omega==1.0.0\n"))
	a.Uv = &fakeUv{lock: "x==1\n", set: resolved("eps", "1.0.0", "iota", "3.0.2", "omega", "1.0.0", "theta", "3.0.0", "zeta", "2.0.0")}

	if err := a.Run(context.Background(), func(Event) {}); err != nil {
		t.Fatalf("Run: %v", err)
	}
	status, _ := readStatus(t, st, a)
	if status.State != store.Done {
		t.Errorf("state = %q, want done", status.State)
	}
	want := []string{"validate:done", "prepare-tools:done", "check-pins:done", "resolve:done", "choose-wheels:done", "scan:done", "list-candidates:done", "resolve-candidates:done", "scan-candidates:done", "rank:done", "read-signals:done"}
	if !slices.Equal(stepNames(status.Steps), want) {
		t.Fatalf("steps = %v, want %v", stepNames(status.Steps), want)
	}
	log := pipLog(t, a)
	for _, want := range []string{
		"eps==1.0.0: source distribution only",
		"iota==3.0.2: wheels that need Python >=3.11.5, and the target runs 3.11.2",
		"theta==3.0.0: no files on the index",
		"zeta==2.0.0: wheels for other platforms only",
	} {
		if !strings.Contains(log, want) {
			t.Errorf("log = %q, want %q", log, want)
		}
	}
	res, _ := readPipResult(t, st, a)
	wantBlocking := []PipBlocking{
		{Name: "eps", Version: "1.0.0", Kind: "source-only", Detail: "source distribution only"},
		{Name: "iota", Version: "3.0.2", Kind: "requires-python", Detail: "wheels that need Python >=3.11.5, and the target runs 3.11.2", RequiresPython: ">=3.11.5", LowestPython: "3.11.5"},
		{Name: "theta", Version: "3.0.0", Kind: "no-files", Detail: "no files on the index"},
		{Name: "zeta", Version: "2.0.0", Kind: "other-platforms", Detail: "wheels for other platforms only"},
	}
	if !reflect.DeepEqual(res.Blocking, wantBlocking) {
		t.Errorf("blocking = %+v, want %+v", res.Blocking, wantBlocking)
	}
	if got := packageNames(res.Packages); !slices.Equal(got, []string{"eps", "iota", "omega", "theta", "zeta"}) {
		t.Fatalf("packages = %v, want every package of the set", got)
	}
	for _, p := range res.Packages {
		switch {
		case p.Name == "omega" && (p.Wheel == nil || p.Wheel.File != omega.Filename):
			t.Errorf("omega wheel = %+v, want %s", p.Wheel, omega.Filename)
		case p.Name != "omega" && p.Wheel != nil:
			t.Errorf("%s wheel = %+v, want none", p.Name, p.Wheel)
		}
	}
}

// A constraint limits a package only when something requires it, and a
// marker can leave a requirement out for the target: neither is installed,
// so neither needs a wheel.
func TestCheckPinsSkipsPinsTheTargetDoesNotInstall(t *testing.T) {
	cases := []struct {
		name  string
		files []store.RequirementsFile
	}{
		{"a constraint nothing requires", []store.RequirementsFile{
			reqFile("requirements.txt", "requests==2.32.3\n-c constraints.txt\n"),
			reqFile("constraints.txt", "pywin32==306\n"),
		}},
		{"a requirement marked for another platform", []store.RequirementsFile{
			reqFile("requirements.txt", "requests==2.32.3\npywin32==306 ; sys_platform == \"win32\"\n"),
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ix := piptest.NewIndex(t)
			ix.Add(piptest.Dist{Name: "requests", Version: "2.32.3", Tag: "py3-none-any"})
			ix.Add(piptest.Dist{Name: "pywin32", Version: "306", Tag: "cp311-cp311-win_amd64"})
			a, st := newPipAnalysis(t, ix.URL, store.DefaultPipTarget, c.files...)
			a.Uv = &fakeUv{lock: "requests==2.32.3\n", set: resolved("requests", "2.32.3")}

			if err := a.Run(context.Background(), func(Event) {}); err != nil {
				t.Fatalf("Run: %v", err)
			}
			if status, _ := readStatus(t, st, a); status.State != store.Done {
				t.Errorf("state = %q, want done", status.State)
			}
			if n := ix.Requests("/simple/pywin32/"); n != 0 {
				t.Errorf("the pywin32 page was read %d times, want 0: the target never installs it", n)
			}
		})
	}
}

func TestPipAnalysisRecordsOneWheelPerPackage(t *testing.T) {
	ix := piptest.NewIndex(t)
	// The generic wheel comes first on the page, so taking the first file
	// that fits would record it.
	ix.Add(piptest.Dist{Name: "numpy", Version: "2.1.0", Tag: "py3-none-any"})
	native := ix.Add(piptest.Dist{Name: "numpy", Version: "2.1.0", Tag: "cp311-cp311-manylinux_2_17_x86_64"})
	ix.Add(piptest.Dist{Name: "numpy", Version: "2.1.0", Tag: "cp312-cp312-manylinux_2_17_x86_64"})
	ix.Add(piptest.Dist{Name: "numpy", Version: "2.1.0"})
	certifi := ix.Add(piptest.Dist{Name: "certifi", Version: "2024.8.30", Tag: "py3-none-any", Uploaded: released})
	a, st := newPipAnalysis(t, ix.URL, store.DefaultPipTarget, reqFile("requirements.txt", "numpy==2.1.0\n"))
	a.Uv = &fakeUv{lock: "x==1\n", set: resolved("certifi", "2024.8.30", "numpy", "2.1.0")}

	if err := a.Run(context.Background(), func(Event) {}); err != nil {
		t.Fatalf("Run: %v", err)
	}
	res, _ := readPipResult(t, st, a)
	want := map[string]PipWheel{
		"certifi": {File: certifi.Filename, URL: certifi.URL, Sha256: certifi.Sha256, Size: certifi.Size, UploadedAt: &released},
		"numpy":   {File: native.Filename, URL: native.URL, Sha256: native.Sha256, Size: native.Size},
	}
	if len(res.Packages) != 2 {
		t.Fatalf("packages = %+v, want certifi and numpy", res.Packages)
	}
	for _, p := range res.Packages {
		if p.Wheel == nil || !reflect.DeepEqual(*p.Wheel, want[p.Name]) {
			t.Errorf("%s wheel = %+v, want %+v", p.Name, p.Wheel, want[p.Name])
		}
	}
	if !strings.HasPrefix(native.URL, "http://127.0.0.1") || !strings.HasSuffix(native.URL, "/files/"+native.Filename) {
		t.Errorf("wheel URL = %q, want the index's absolute file URL", native.URL)
	}
	if len(res.Blocking) != 0 {
		t.Errorf("blocking = %+v, want none", res.Blocking)
	}
}

func TestPipAnalysisMarksAYankedReleaseWithACleanReason(t *testing.T) {
	cases := []struct {
		name   string
		yanked string
		want   string
	}{
		{"with a reason", "broken connection pool", "broken connection pool"},
		{"with no reason", "-", ""},
		{"with only a line feed as the reason", "\n", ""},
		{"with only a tab as the reason", "\t", ""},
		{"with control characters in the reason", "bad\u202e\x1b[31m pool", "bad[31m pool"},
		{"with a line separator in the reason", "first line\u2028second line", "first line second line"},
		{"with no-break spaces in the reason", "see\u00a0issue\u202f12\u3000now", "see\u00a0issue\u202f12\u3000now"},
		{"with a URL carrying credentials in the reason", "moved to http://alice:s3cret@host/", "moved to http://host/"},
		{"with a reason of 300 characters", strings.Repeat("x", 300), strings.Repeat("x", 200)},
		{"with a reason of 201 characters", strings.Repeat("x", 201), strings.Repeat("x", 200)},
		{"with a reason of 250 two-byte characters", strings.Repeat("\u00e9", 250), strings.Repeat("\u00e9", 200)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ix := piptest.NewIndex(t)
			ix.Add(piptest.Dist{Name: "redis", Version: "5.0.8", Tag: "py3-none-any", Yanked: c.yanked})
			a, st := newPipAnalysis(t, ix.URL, store.DefaultPipTarget, reqFile("requirements.txt", "redis==5.0.8\n"))
			a.Uv = &fakeUv{lock: "redis==5.0.8\n", set: resolved("redis", "5.0.8")}

			if err := a.Run(context.Background(), func(Event) {}); err != nil {
				t.Fatalf("Run: %v", err)
			}
			res, _ := readPipResult(t, st, a)
			if len(res.Packages) != 1 || res.Packages[0].Yanked == nil {
				t.Fatalf("packages = %+v, want redis marked yanked", res.Packages)
			}
			got := res.Packages[0].Yanked.Reason
			if got != c.want {
				t.Errorf("yanked reason = %q, want %q", got, c.want)
			}
			if got != "" {
				if err := archive.CheckReason(got); err != nil {
					t.Errorf("archive.CheckReason(%q) = %v, want the import to accept it", got, err)
				}
			}
		})
	}
}

// The mark on the package replaces the sentence a yanked release used to
// add to the warnings, and a release the index keeps carries no mark.
func TestPipAnalysisWritesNoYankedWarning(t *testing.T) {
	ix := piptest.NewIndex(t)
	ix.Add(piptest.Dist{Name: "redis", Version: "5.0.8", Tag: "py3-none-any", Yanked: "broken connection pool"})
	ix.Add(piptest.Dist{Name: "requests", Version: "2.32.3", Tag: "py3-none-any"})
	a, st := newPipAnalysis(t, ix.URL, store.DefaultPipTarget, reqFile("requirements.txt", "redis==5.0.8\nrequests==2.32.3\n"))
	a.Uv = &fakeUv{lock: "x==1\n", set: resolved("redis", "5.0.8", "requests", "2.32.3")}

	if err := a.Run(context.Background(), func(Event) {}); err != nil {
		t.Fatalf("Run: %v", err)
	}
	res, raw := readPipResult(t, st, a)
	if len(res.Warnings) != 0 {
		t.Errorf("warnings = %q, want none", res.Warnings)
	}
	if len(res.Packages) != 2 || res.Packages[0].Yanked == nil || res.Packages[1].Yanked != nil {
		t.Fatalf("packages = %+v, want redis marked yanked and requests not", res.Packages)
	}
	if n := strings.Count(string(raw), `"yanked"`); n != 1 {
		t.Errorf("pip-result.json = %s, holds %d yanked keys, want 1", raw, n)
	}
}

func TestPipAnalysisRecordsTheWheelUploadTime(t *testing.T) {
	ix := piptest.NewIndex(t)
	ix.Add(piptest.Dist{Name: "delta", Version: "2.0.0", Tag: "py3-none-any", Uploaded: released})
	ix.Add(piptest.Dist{Name: "omega", Version: "1.0.0", Tag: "py3-none-any"})
	a, st := newPipAnalysis(t, ix.URL, store.DefaultPipTarget, reqFile("requirements.txt", "delta==2.0.0\nomega==1.0.0\n"))
	a.Uv = &fakeUv{lock: "x==1\n", set: resolved("delta", "2.0.0", "omega", "1.0.0")}

	if err := a.Run(context.Background(), func(Event) {}); err != nil {
		t.Fatalf("Run: %v", err)
	}
	res, raw := readPipResult(t, st, a)
	if len(res.Packages) != 2 || res.Packages[0].Wheel == nil || res.Packages[1].Wheel == nil {
		t.Fatalf("packages = %+v, want delta and omega with a wheel each", res.Packages)
	}
	if got := res.Packages[0].Wheel.UploadedAt; got == nil || !got.Equal(released) || got.Location() != time.UTC {
		t.Errorf("delta uploadedAt = %v, want %v in UTC", got, released)
	}
	if got := res.Packages[1].Wheel.UploadedAt; got != nil {
		t.Errorf("omega uploadedAt = %v, want absent: the index gives none", got)
	}
	if n := strings.Count(string(raw), `"uploadedAt"`); n != 1 {
		t.Errorf("pip-result.json = %s, holds %d uploadedAt keys, want 1", raw, n)
	}
}

// An index may give an upload time with an offset; the result holds it in
// UTC, as every other time sealift records.
func TestPipAnalysisRecordsAnOffsetUploadTimeInUTC(t *testing.T) {
	ix := piptest.NewIndex(t)
	ix.Add(piptest.Dist{Name: "delta", Version: "2.0.0", Tag: "py3-none-any", Uploaded: released})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := httptest.NewRecorder()
		ix.ServeHTTP(rec, r)
		for k, v := range rec.Header() {
			if k != "Content-Length" {
				w.Header()[k] = v
			}
		}
		w.WriteHeader(rec.Code)
		_, _ = w.Write(bytes.ReplaceAll(rec.Body.Bytes(), []byte(`"2024-09-01T00:00:00Z"`), []byte(`"2024-09-01T02:00:00+02:00"`)))
	}))
	t.Cleanup(srv.Close)
	a, st := newPipAnalysis(t, srv.URL+"/simple/", store.DefaultPipTarget, reqFile("requirements.txt", "delta==2.0.0\n"))
	a.Uv = &fakeUv{lock: "delta==2.0.0\n", set: resolved("delta", "2.0.0")}

	if err := a.Run(context.Background(), func(Event) {}); err != nil {
		t.Fatalf("Run: %v", err)
	}
	_, raw := readPipResult(t, st, a)
	if !bytes.Contains(raw, []byte(`"uploadedAt": "2024-09-01T00:00:00Z"`)) {
		t.Errorf("pip-result.json = %s, want delta uploaded at 2024-09-01T00:00:00Z", raw)
	}
}

// A cancelled run leaves no pip-result.json, even with a blocked pin
// found: the run did not finish, so no list of it reads as a result.
func TestACancelledPipAnalysisWritesNoResult(t *testing.T) {
	ix := piptest.NewIndex(t)
	ix.Add(piptest.Dist{Name: "docopt", Version: "0.6.2"})
	ix.Add(piptest.Dist{Name: "requests", Version: "2.32.3", Tag: "py3-none-any"})
	a, st := newPipAnalysis(t, ix.URL, store.DefaultPipTarget, reqFile("requirements.txt", "docopt==0.6.2\nrequests==2.32.3\n"))
	uv := &fakeUv{block: true, started: make(chan struct{})}
	a.Uv = uv

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx, func(Event) {}) }()
	<-uv.started
	cancel()
	if err := <-done; err == nil {
		t.Fatal("Run returned nil, want the cancellation")
	}
	status, _ := readStatus(t, st, a)
	if status.State != store.Cancelled {
		t.Errorf("state = %q, want cancelled", status.State)
	}
	if _, err := os.Lstat(filepath.Join(strings.TrimSuffix(a.Dir, ".tmp"), "pip-result.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("pip-result.json after a cancel: %v, want none", err)
	}
}

func TestYoungPinWarns(t *testing.T) {
	now := time.Now().UTC()
	cases := []struct {
		name     string
		uploaded time.Time
		want     []string
	}{
		{"a pin uploaded yesterday", now.Add(-24 * time.Hour), []string{
			"delta==2.0.0 was uploaded on " + now.Add(-24*time.Hour).Format(time.DateOnly) + ", within the 14-day minimum release age",
		}},
		{"a pin uploaded a month ago", now.Add(-30 * 24 * time.Hour), nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ix := piptest.NewIndex(t)
			ix.Add(piptest.Dist{Name: "delta", Version: "2.0.0", Tag: "py3-none-any", Uploaded: c.uploaded})
			a, st := newPipAnalysis(t, ix.URL, store.DefaultPipTarget, reqFile("requirements.txt", "delta==2.0.0\n"))
			a.Uv = &fakeUv{lock: "delta==2.0.0\n", set: resolved("delta", "2.0.0")}

			if err := a.Run(context.Background(), func(Event) {}); err != nil {
				t.Fatalf("Run: %v", err)
			}
			res, _ := readPipResult(t, st, a)
			if !slices.Equal(res.Warnings, c.want) {
				t.Errorf("warnings = %q, want %q", res.Warnings, c.want)
			}
		})
	}
}

// uv resolves a package no pin fixes among the files uploaded before the
// minimum release age, so a wheel added to an old release afterwards must
// not be the one recorded. A pin, from either kind of file, stays exempt.
func TestChooseWheelsHoldsUnpinnedPackagesToTheReleaseAge(t *testing.T) {
	now := time.Now().UTC()
	old, young := now.Add(-60*24*time.Hour), now.Add(-time.Hour)
	youngWarning := "eps==1.0.0 was uploaded on " + young.Format(time.DateOnly) + ", within the 14-day minimum release age"
	cases := []struct {
		name        string
		constraint  string // constraints.txt, empty for none
		dists       []piptest.Dist
		wantFile    string // the recorded wheel; empty when choose-wheels blocks eps
		wantWarning []string
		wantBlock   PipBlocking
	}{
		{
			name: "a wheel added to an old release",
			dists: []piptest.Dist{
				{Name: "eps", Version: "1.0.0", Tag: "py3-none-any", Uploaded: old},
				{Name: "eps", Version: "1.0.0", Tag: "cp311-cp311-manylinux_2_17_x86_64", Uploaded: young},
			},
			wantFile: "eps-1.0.0-py3-none-any.whl",
		},
		{
			name: "a wheel with no upload date",
			dists: []piptest.Dist{
				{Name: "eps", Version: "1.0.0", Tag: "py3-none-any", Uploaded: old},
				{Name: "eps", Version: "1.0.0", Tag: "cp311-cp311-manylinux_2_17_x86_64"},
			},
			wantFile: "eps-1.0.0-py3-none-any.whl",
		},
		{
			name: "an old source distribution beside young wheels",
			dists: []piptest.Dist{
				{Name: "eps", Version: "1.0.0", Uploaded: old},
				{Name: "eps", Version: "1.0.0", Tag: "py3-none-any"},
				{Name: "eps", Version: "1.0.0", Tag: "cp311-cp311-manylinux_2_17_x86_64", Uploaded: young},
			},
			wantBlock: PipBlocking{Name: "eps", Version: "1.0.0", Kind: "source-only",
				Detail: "source distribution only, counting only the files uploaded more than 14 days ago"},
		},
		{
			name: "young files only",
			dists: []piptest.Dist{
				{Name: "eps", Version: "1.0.0", Tag: "py3-none-any", Uploaded: young},
			},
			wantBlock: PipBlocking{Name: "eps", Version: "1.0.0", Kind: "no-files",
				Detail: "no files on the index, counting only the files uploaded more than 14 days ago"},
		},
		{
			name:       "a constraint keeps its young wheel and warns",
			constraint: "eps==1.0.0\n",
			dists: []piptest.Dist{
				{Name: "eps", Version: "1.0.0", Tag: "py3-none-any", Uploaded: old},
				{Name: "eps", Version: "1.0.0", Tag: "cp311-cp311-manylinux_2_17_x86_64", Uploaded: young},
			},
			wantFile:    "eps-1.0.0-cp311-cp311-manylinux_2_17_x86_64.whl",
			wantWarning: []string{youngWarning},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ix := piptest.NewIndex(t)
			ix.Add(piptest.Dist{Name: "omega", Version: "1.0.0", Tag: "py3-none-any"})
			for _, d := range c.dists {
				ix.Add(d)
			}
			files := []store.RequirementsFile{reqFile("requirements.txt", "omega==1.0.0\n")}
			if c.constraint != "" {
				files = []store.RequirementsFile{
					reqFile("requirements.txt", "omega==1.0.0\n-c constraints.txt\n"),
					reqFile("constraints.txt", c.constraint),
				}
			}
			a, st := newPipAnalysis(t, ix.URL, store.DefaultPipTarget, files...)
			a.Uv = &fakeUv{lock: "x==1\n", set: resolved("eps", "1.0.0", "omega", "1.0.0")}

			if err := a.Run(context.Background(), func(Event) {}); err != nil {
				t.Fatalf("Run: %v", err)
			}
			res, _ := readPipResult(t, st, a)
			i := slices.IndexFunc(res.Packages, func(p PipPackage) bool { return p.Name == "eps" })
			if i < 0 {
				t.Fatalf("packages = %+v, want eps", res.Packages)
			}
			if c.wantFile != "" {
				if res.Packages[i].Wheel == nil || res.Packages[i].Wheel.File != c.wantFile {
					t.Errorf("packages = %+v, want eps recorded as %s", res.Packages, c.wantFile)
				}
				if !slices.Equal(res.Warnings, c.wantWarning) {
					t.Errorf("warnings = %q, want %q", res.Warnings, c.wantWarning)
				}
				return
			}
			if w := res.Packages[i].Wheel; w != nil {
				t.Errorf("eps wheel = %+v, want none", w)
			}
			if log := pipLog(t, a); !strings.Contains(log, "eps==1.0.0: "+c.wantBlock.Detail) {
				t.Errorf("log = %q, want %q", log, c.wantBlock.Detail)
			}
			if !reflect.DeepEqual(res.Blocking, []PipBlocking{c.wantBlock}) {
				t.Errorf("blocking = %+v, want %+v", res.Blocking, c.wantBlock)
			}
		})
	}
}

func TestChooseWheelsFetchesNoFile(t *testing.T) {
	ix := piptest.NewIndex(t)
	files := []string{
		ix.Add(piptest.Dist{Name: "requests", Version: "2.32.3", Tag: "py3-none-any"}).Filename,
		ix.Add(piptest.Dist{Name: "requests", Version: "2.32.3"}).Filename,
		ix.Add(piptest.Dist{Name: "idna", Version: "3.10", Tag: "py3-none-any", Uploaded: released}).Filename,
		ix.Add(piptest.Dist{Name: "idna", Version: "3.10", Uploaded: released}).Filename,
	}
	a, st := newPipAnalysis(t, ix.URL, store.DefaultPipTarget, reqFile("requirements.txt", "requests==2.32.3\n"))
	a.Uv = &fakeUv{lock: "x==1\n", set: resolved("idna", "3.10", "requests", "2.32.3")}

	if err := a.Run(context.Background(), func(Event) {}); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if status, _ := readStatus(t, st, a); status.State != store.Done {
		t.Fatalf("state = %q, want done", status.State)
	}
	for _, f := range files {
		if n := ix.Requests("/files/" + f); n != 0 {
			t.Errorf("%s was fetched %d times, want 0", f, n)
		}
	}
	for _, page := range []string{"/simple/requests/", "/simple/idna/"} {
		if n := ix.Requests(page); n != 1 {
			t.Errorf("%s was read %d times, want once", page, n)
		}
	}
}

func TestCheckPinsReportsWhatTheIndexAnswers(t *testing.T) {
	cases := []struct {
		name    string
		status  int
		want    string // in the log for a blocked pin, in the step's error otherwise
		blocked bool
	}{
		{"a project the index does not know", http.StatusNotFound, "requests==2.32.3 (requirements.txt): not on 127.0.0.1:", true},
		{"an index error", http.StatusInternalServerError, "read the index page of requests==2.32.3: pip: the index answered status 500", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(c.status) }))
			t.Cleanup(srv.Close)
			a, st := newPipAnalysis(t, srv.URL+"/simple/", store.DefaultPipTarget, reqFile("requirements.txt", "requests==2.32.3\n"))
			uv := &fakeUv{}
			a.Uv = uv

			err := a.Run(context.Background(), func(Event) {})
			status, _ := readStatus(t, st, a)
			_, serr := os.Stat(filepath.Join(strings.TrimSuffix(a.Dir, ".tmp"), "pip-result.json"))
			if c.blocked {
				if err != nil {
					t.Fatalf("Run: %v", err)
				}
				if log := pipLog(t, a); !strings.Contains(log, c.want) {
					t.Errorf("log = %q, want %q", log, c.want)
				}
				if serr != nil {
					t.Errorf("pip-result.json: %v, want it written", serr)
				}
				return
			}
			if err == nil {
				t.Fatal("Run succeeded, want check-pins to fail")
			}
			if len(status.Steps) != 3 || !strings.Contains(status.Steps[2].Error, c.want) {
				t.Errorf("steps = %+v, want check-pins failing with %q", status.Steps, c.want)
			}
			if n := len(uv.Calls()); n != 0 {
				t.Errorf("uv ran %d times, want 0", n)
			}
			if serr == nil {
				t.Error("pip-result.json written, want none: the index never answered")
			}
		})
	}
}

// packageNames lists the names of pkgs in order.
func packageNames(pkgs []PipPackage) []string {
	names := make([]string, len(pkgs))
	for i, p := range pkgs {
		names[i] = p.Name
	}
	return names
}

// scannedPurls lists the package URLs of the SBOM trivy scanned last.
func scannedPurls(t *testing.T, trivy *cannedTrivy) []string {
	t.Helper()
	var doc struct {
		Components []struct {
			PURL string `json:"purl"`
		} `json:"components"`
	}
	if err := json.Unmarshal(trivy.sbom, &doc); err != nil {
		t.Fatalf("decode the scanned SBOM: %v", err)
	}
	purls := make([]string, len(doc.Components))
	for i, c := range doc.Components {
		purls[i] = c.PURL
	}
	return purls
}

// hostOfURL is the host and port of an index address.
func hostOfURL(t *testing.T, address string) string {
	t.Helper()
	u, err := url.Parse(address)
	if err != nil {
		t.Fatal(err)
	}
	return u.Host
}

func TestMarksAPinTheIndexDoesNotKnowAsMissing(t *testing.T) {
	ix := newCountingIndex(t)
	a, st := newPipAnalysis(t, ix.URL(), store.DefaultPipTarget, reqFile("requirements.txt", "ghost==1.0.0\n"))
	a.Uv = &fakeUv{lock: "\n"}
	a.Trivy = &cannedTrivy{report: pipTrivyReport()}
	if err := a.Run(context.Background(), func(Event) {}); err != nil {
		t.Fatalf("Run: %v", err)
	}
	host := hostOfURL(t, ix.URL())
	res, _ := readPipResult(t, st, a)
	want := []PipBlocking{{
		Name: "ghost", Version: "1.0.0", Kind: "missing", Registry: host,
		Detail:   "not on " + host + ", which does not know this project",
		PinnedAt: []PipPlace{{File: "requirements.txt", Line: 1}},
	}}
	if !reflect.DeepEqual(res.Blocking, want) {
		t.Errorf("blocking = %+v, want %+v", res.Blocking, want)
	}
	if log := pipLog(t, a); !strings.Contains(log, "ghost==1.0.0 (requirements.txt): not on "+host+", which does not know this project") {
		t.Errorf("log = %q, want the pin named not on the index", log)
	}
}

// simpleIndex serves JSON simple pages as written, by normalized name, and
// a 404 for any other.
func simpleIndex(t *testing.T, pages map[string]string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		page, ok := pages[strings.Trim(strings.TrimPrefix(r.URL.Path, "/simple/"), "/")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/vnd.pypi.simple.v1+json")
		_, _ = w.Write([]byte(page))
	}))
	t.Cleanup(srv.Close)
	return srv.URL + "/simple/"
}

// simplePage is a JSON simple page with one wheel of name at 1.0.0, and
// versions when api is 1.1.
func simplePage(name, api string, versions ...string) string {
	page := `{"meta":{"api-version":"` + api + `"},"name":"` + name + `","files":[{"filename":"` + name +
		`-1.0.0-py3-none-any.whl","url":"/files/` + name + `-1.0.0-py3-none-any.whl","hashes":{"sha256":"` + strings.Repeat("a", 64) + `"}}]`
	if api == "1.1" {
		page += `,"versions":["` + strings.Join(versions, `","`) + `"]`
	}
	return page + "}"
}

func TestTellsAVersionTheIndexNamesNowhereFromOneItListsWithNoFile(t *testing.T) {
	index := simpleIndex(t, map[string]string{
		"alpha": simplePage("alpha", "1.1", "1.0.0", "2.0.0"),
		"beta":  simplePage("beta", "1.1", "1.0.0"),
		"gamma": simplePage("gamma", "1.0"),
	})
	a, st := newPipAnalysis(t, index, store.DefaultPipTarget, reqFile("requirements.txt", "alpha==2.0.0\nbeta==3.0.0\ngamma==2.0.0\n"))
	a.Uv = &fakeUv{lock: "\n"}
	a.Trivy = &cannedTrivy{report: pipTrivyReport()}
	if err := a.Run(context.Background(), func(Event) {}); err != nil {
		t.Fatalf("Run: %v", err)
	}
	res, _ := readPipResult(t, st, a)
	kinds := map[string]string{}
	for _, b := range res.Blocking {
		kinds[b.Name] = b.Kind
	}
	want := map[string]string{"alpha": "no-files", "beta": "missing", "gamma": "missing"}
	if !maps.Equal(kinds, want) {
		t.Errorf("kinds = %v, want %v: a version the index lists with no file publishes no file, one it names nowhere is not on it", kinds, want)
	}
}

// A page of api-version 1.0 has no versions list: a file of any kind
// that names the version shows the index publishes it.
func TestKeepsNoFilesForAVersionAnOldPageListsOnlyInFilesNoWheelReads(t *testing.T) {
	page := func(name, file string) string {
		return `{"meta":{"api-version":"1.0"},"name":"` + name + `","files":[{"filename":"` + file + `","url":"/files/` + file +
			`","hashes":{"sha256":"` + strings.Repeat("a", 64) + `"}}]}`
	}
	index := simpleIndex(t, map[string]string{
		"alpha": page("alpha", "alpha-2.0.0-py2.7.egg"),
		"beta":  page("beta", "beta-2.0.0.tar.bz2"),
		"gamma": page("gamma", "gamma-2.0.0.tgz"),
	})
	a, st := newPipAnalysis(t, index, store.DefaultPipTarget, reqFile("requirements.txt", "alpha==2.0.0\nbeta==2.0.0\ngamma==2.0.0\n"))
	a.Uv = &fakeUv{lock: "\n"}
	a.Trivy = &cannedTrivy{report: pipTrivyReport()}
	if err := a.Run(context.Background(), func(Event) {}); err != nil {
		t.Fatalf("Run: %v", err)
	}
	res, _ := readPipResult(t, st, a)
	kinds := map[string]string{}
	for _, b := range res.Blocking {
		kinds[b.Name] = b.Kind
	}
	if want := map[string]string{"alpha": "no-files", "beta": "no-files", "gamma": "no-files"}; !maps.Equal(kinds, want) || res.Missing != nil {
		t.Errorf("kinds = %v, missing %+v, want %v and nothing offered as missing", kinds, res.Missing, want)
	}
}
