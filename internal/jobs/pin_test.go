package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/MorganKryze/sealift/internal/runner"
	"github.com/MorganKryze/sealift/internal/store"
	"github.com/MorganKryze/sealift/npm"
)

var pinNow = time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)

// tinyPackument is a hidden dependency whose 1.3.0 comes from a new
// account: 1.2.0 is too young for a 14-day wait, 2.0.0 leaves the ranges.
func tinyPackument() npm.Packument {
	p := npm.Packument{Name: "tiny", Versions: map[string]npm.VersionMeta{}, Time: map[string]json.RawMessage{}}
	for _, v := range []struct{ version, by, at string }{
		{"1.0.0", "alice", "2025-01-10T00:00:00Z"},
		{"1.1.0", "alice", "2025-06-10T00:00:00Z"},
		{"2.0.0", "alice", "2025-07-10T00:00:00Z"},
		{"1.3.0", "mallory", "2026-10-01T00:00:00Z"},
		{"1.2.0", "alice", "2026-11-30T00:00:00Z"},
	} {
		m := npm.VersionMeta{Version: v.version}
		m.NPMUser.Name = v.by
		p.Versions[v.version] = m
		p.Time[v.version] = json.RawMessage(`"` + v.at + `"`)
	}
	return p
}

func askerPackument(name, version string, deps npm.Ranges) npm.Packument {
	return npm.Packument{Name: name, Versions: map[string]npm.VersionMeta{version: {Version: version, Dependencies: deps}}}
}

func tinyInput(ranges ...string) pinInput {
	in := pinInput{
		packuments: map[string]npm.Packument{"tiny": tinyPackument()},
		askers:     map[string][]string{},
		held:       map[string][]string{"tiny": {"1.0.0"}},
		now:        pinNow,
		minDays:    14,
	}
	for i, rng := range ranges {
		name := []string{"parent", "other", "third"}[i]
		in.packuments[name] = askerPackument(name, "1.0.0", npm.Ranges{"tiny": rng})
		in.askers["tiny"] = append(in.askers["tiny"], name+"@1.0.0")
	}
	return in
}

func hiddenTiny() Result {
	return Result{Signals: []Signalled{{Name: "tiny", Version: "1.3.0", Path: []string{"app", "parent"},
		Signals: []PackageSignal{{Kind: NewPublisher, Seen: "2026-12-03", Facts: Facts{Publisher: "mallory"}}}}}}
}

func TestPinOffersTheNewestVersionByAnEarlierAccountEveryAskingRangeAccepts(t *testing.T) {
	got := pinOffers(hiddenTiny(), tinyInput("^1.0.0", ">=1.0.0 <1.3.0"))
	if o := got["tiny@1.3.0"]; o.Version != "1.1.0" || o.Held != "1.0.0" || o.Cause != "" {
		t.Errorf("offer = %+v, want 1.1.0 over the held 1.0.0", o)
	}
}

func TestPinOfferSaysTheHeldVersionsCVEsFixedAboveThePin(t *testing.T) {
	r := hiddenTiny()
	r.Dependencies = []DependencyResult{{Name: "app", Current: "1.0.0", CVEs: []CVE{
		{ID: "CVE-2026-2", Severity: "HIGH", Package: "tiny@1.0.0", FixedIn: "1.4.0"},
		{ID: "CVE-2026-1", Severity: "HIGH", Package: "tiny@1.0.0", FixedIn: "1.0.5"},
		{ID: "CVE-2026-3", Severity: "LOW", Package: "other@1.0.0", FixedIn: "9.0.0"},
	}}}
	if o := pinOffers(r, tinyInput("^1.0.0"))["tiny@1.3.0"]; !slices.Equal(o.CVEs, []string{"CVE-2026-2"}) {
		t.Errorf("offer = %+v, want CVE-2026-2 alone, the one 1.1.0 does not fix", o)
	}
}

func TestPinOfferGivesTheCauseWhenNoVersionFits(t *testing.T) {
	o := pinOffers(hiddenTiny(), tinyInput("^1.0.0", "^1.3.0"))["tiny@1.3.0"]
	want := "no version of tiny by an earlier publisher is 14 days old and accepted by every range that asks for it"
	if o.Version != "" || o.Cause != want {
		t.Errorf("offer = %+v, want the cause %q", o, want)
	}
	o = pinOffers(hiddenTiny(), pinInput{packuments: map[string]npm.Packument{"tiny": tinyPackument()}, askers: map[string][]string{"tiny": {"parent@1.0.0"}}, now: pinNow})["tiny@1.3.0"]
	if o.Version != "" || o.Cause != "the registry's document of parent was not read" {
		t.Errorf("offer = %+v, want the unread asker named", o)
	}
}

func TestPinHoldsThePinnedVersionInEveryResolve(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	pnpm := &fakePnpm{}
	a := &Analysis{Store: st, Pnpm: pnpm, Pins: []PinChoice{{Name: "tiny", From: "1.3.0", To: "1.1.0"}}}
	m := npm.Manifest{Dependencies: []npm.Dependency{{Name: "app", Version: "1.0.0"}}}
	for _, manifest := range [][]byte{
		buildFullManifest(m, nil),
		buildFullManifest(m, map[string]string{"app": "2.0.0"}),
		buildProbeManifest("app", "2.0.0", nil, nil),
	} {
		_, _, _ = a.resolve(t.Context(), manifest)
	}
	if len(pnpm.ages) != 3 {
		t.Fatalf("pnpm ran %d times, want 3", len(pnpm.ages))
	}
	for i, call := range pnpm.ages {
		if len(call.overrides) != 1 || call.overrides["tiny"] != "1.1.0" {
			t.Errorf("resolve %d overrides = %v, want tiny held at 1.1.0", i, call.overrides)
		}
		if strings.Contains(call.manifest, "overrides") {
			t.Errorf("resolve %d manifest = %s, want the overrides in the workspace file alone", i, call.manifest)
		}
	}
}

// lockPnpm answers every resolve with one lockfile.
type lockPnpm struct{ lock string }

func (p lockPnpm) Resolve(context.Context, runner.ResolveInput) (runner.ResolveResult, error) {
	return runner.ResolveResult{Lockfile: []byte(p.lock)}, nil
}

func TestPinFailsAResolveWhoseLockfileHoldsThePinnedPackageAtAnotherVersion(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	const integrity = "    resolution: {integrity: sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==}\n"
	held := "lockfileVersion: '9.0'\npackages:\n  app@1.0.0:\n" + integrity + "  tiny@1.1.0:\n" + integrity
	ignored := held + "  tiny@1.3.0:\n" + integrity
	manifest := buildProbeManifest("app", "1.0.0", nil, nil)
	pins := []PinChoice{{Name: "tiny", From: "1.3.0", To: "1.1.0"}}

	a := &Analysis{Store: st, Pnpm: lockPnpm{held}, Pins: pins}
	if _, _, err := a.resolve(t.Context(), manifest); err != nil {
		t.Errorf("resolve of a lockfile that holds tiny at 1.1.0 = %v, want no error", err)
	}
	a.Pnpm = lockPnpm{ignored}
	_, _, err = a.resolve(t.Context(), manifest)
	if err == nil || err.Error() != "pnpm did not hold tiny at 1.1.0: the lockfile holds tiny 1.3.0" {
		t.Errorf("resolve = %v, want the version pnpm took in place of the pin named", err)
	}
}

// pinFixture is a project whose done analysis offers tiny 1.1.0 in place
// of a hidden 1.3.0, and holds lodash as a signalled direct dependency.
func pinFixture(t *testing.T) missingFixture {
	t.Helper()
	f := newMissingFixture(t)
	writeRanking(t, f, "20261201T120000Z")
	return f
}

const pinRanking = `{"target":{"os":"linux","cpu":"x64","libc":"glibc","node":"22.17.1","pnpmVer":"10.34.5"},"before":[0,0,0,0,0],"dependencies":[],"warnings":[],` +
	`"signals":[{"name":"tiny","version":"1.3.0","path":["react","parent"],"signals":[{"kind":"new-publisher","seen":"2026-12-03","source":{"kind":"registry","host":"registry.npmjs.org"},"facts":{"publisher":"mallory"}}]},` +
	`{"name":"lodash","version":"4.17.22","direct":true,"signals":[{"kind":"new-publisher","seen":"2026-12-03","source":{"kind":"registry","host":"registry.npmjs.org"},"facts":{"publisher":"mallory"}}]}],` +
	`"pinOffers":{"tiny@1.3.0":{"version":"1.1.0","held":"1.0.0"}}}`

func writeRanking(t *testing.T, f missingFixture, id string, extra ...string) {
	t.Helper()
	dir := filepath.Join(f.project.Dir, "analyses", id)
	if err := os.MkdirAll(dir, 0o770); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{"status.json": `{"state":"done"}`, "ranking.json": pinRanking, "package.json": missingProject}
	for i := 0; i+1 < len(extra); i += 2 {
		files[extra[i]] = extra[i+1]
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o664); err != nil {
			t.Fatal(err)
		}
	}
}

// submittedPins records the pins each queued analysis holds as it is
// submitted, read from its pending directory.
func submittedPins(t *testing.T, f missingFixture) *[][]PinChoice {
	t.Helper()
	var got [][]PinChoice
	f.svc.beforeSubmit = func(dir string) {
		raw, err := os.ReadFile(filepath.Join(dir, "pins.json"))
		if errors.Is(err, os.ErrNotExist) {
			got = append(got, nil)
			return
		}
		var list []PinChoice
		if err != nil || json.Unmarshal(raw, &list) != nil {
			t.Errorf("pins.json unreadable at submit: %v", err)
		}
		got = append(got, list)
	}
	return &got
}

var tinyPin = PinChoice{Name: "tiny", From: "1.3.0", To: "1.1.0", Path: []string{"react", "parent"}, Reason: "The earlier maintainer's line."}

func TestPinWritesThePinsWholeBeforeTheJobStarts(t *testing.T) {
	f := pinFixture(t)
	got := submittedPins(t, f)
	if _, err := f.svc.AnalyseWithPins(f.project.ID, "20261201T120000Z", []PinRequest{{Name: "tiny", Version: "1.1.0", Reason: "  The earlier maintainer's line. "}}); err != nil {
		t.Fatal(err)
	}
	if len(*got) != 1 || !slices.EqualFunc((*got)[0], []PinChoice{tinyPin}, pinEqual) {
		t.Errorf("pins at submit = %+v, want tiny 1.3.0 held at 1.1.0 with its reason", *got)
	}
}

func pinEqual(a, b PinChoice) bool {
	return a.Name == b.Name && a.From == b.From && a.To == b.To && slices.Equal(a.Path, b.Path) && a.Reason == b.Reason
}

func TestPinRetriesAnAnalysisWithTheSamePins(t *testing.T) {
	f := pinFixture(t)
	writeRanking(t, f, "20261201T130000Z", "pins.json", `[{"name":"tiny","from":"1.3.0","to":"1.1.0","path":["react","parent"],"reason":"The earlier maintainer's line."}]`)
	got := submittedPins(t, f)
	if _, err := f.svc.RetryAnalysis(f.project.ID, "20261201T130000Z"); err != nil {
		t.Fatal(err)
	}
	if len(*got) != 1 || !slices.EqualFunc((*got)[0], []PinChoice{tinyPin}, pinEqual) {
		t.Errorf("pins at submit = %+v, want the retried analysis' pin", *got)
	}
}

func TestPinStartsAnUpdateFromNewFilesWithNoPin(t *testing.T) {
	f := pinFixture(t)
	writeRanking(t, f, "20261201T130000Z", "pins.json", `[{"name":"tiny","from":"1.3.0","to":"1.1.0","reason":"The earlier maintainer's line."}]`)
	got := submittedPins(t, f)
	if _, err := f.svc.QueueAnalysis(f.project.ID); err != nil {
		t.Fatal(err)
	}
	if len(*got) != 1 || (*got)[0] != nil {
		t.Errorf("pins at submit = %+v, want none", *got)
	}
}

func TestPinKeepsTheProjectsStoredFilesByteForByte(t *testing.T) {
	f := pinFixture(t)
	before, err := os.ReadFile(filepath.Join(f.project.Dir, "package.json"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	r := &run{stepLog: stepLog{ctx: t.Context(), emit: func(Event) {}}, result: &Result{},
		a: &Analysis{Store: f.st, Project: f.project, Dir: dir, Pins: []PinChoice{tinyPin}}}
	if _, err := r.stepValidate(); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Join(f.project.Dir, "package.json"), filepath.Join(dir, "package.json")} {
		if after, err := os.ReadFile(path); err != nil || string(after) != string(before) {
			t.Errorf("%s = %s (%v), want the stored bytes", filepath.Base(filepath.Dir(path)), after, err)
		}
	}
}

func TestPinRefusesAPinTheRetriedAnalysisDoesNotOffer(t *testing.T) {
	f := pinFixture(t)
	before := f.analyses(t)
	_, err := f.svc.AnalyseWithPins(f.project.ID, "20261201T120000Z", []PinRequest{{Name: "tiny", Version: "1.2.0", Reason: "A newer one."}})
	if !errors.Is(err, ErrPin) || !strings.Contains(err.Error(), "analysis 20261201T120000Z does not offer tiny 1.2.0") {
		t.Errorf("AnalyseWithPins = %v, want the version refused", err)
	}
	if after := f.analyses(t); !slices.Equal(after, before) {
		t.Errorf("analyses = %v, want %v: nothing queued", after, before)
	}
}

func TestPinRefusesMoreThan20Pins(t *testing.T) {
	f := pinFixture(t)
	pins := make([]PinRequest, 21)
	for i := range pins {
		pins[i] = PinRequest{Name: "tiny", Version: "1.1.0", Reason: "Held."}
	}
	_, err := f.svc.AnalyseWithPins(f.project.ID, "20261201T120000Z", pins)
	if !errors.Is(err, ErrPin) || !strings.Contains(err.Error(), "at most 20 pins, the request names 21") {
		t.Errorf("AnalyseWithPins = %v, want more than 20 refused", err)
	}
}

func TestPinRefusesAPinOnADirectDependencyOrAnAdd(t *testing.T) {
	f := pinFixture(t)
	_, err := f.svc.AnalyseWithPins(f.project.ID, "20261201T120000Z", []PinRequest{{Name: "lodash", Version: "4.17.21", Reason: "Held."}})
	if !errors.Is(err, ErrPin) || !strings.Contains(err.Error(), "lodash is a direct dependency, which Keep holds") {
		t.Errorf("AnalyseWithPins on a direct dependency = %v, want it refused", err)
	}
	writeRanking(t, f, "20261201T130000Z", "add.json", `{"packages":[{"name":"zod","version":"3.23.8"}]}`)
	_, err = f.svc.AnalyseWithPins(f.project.ID, "20261201T130000Z", []PinRequest{{Name: "tiny", Version: "1.1.0", Reason: "Held."}})
	if !errors.Is(err, ErrPin) || !strings.Contains(err.Error(), "analysis 20261201T130000Z is an add, whose hidden packages go back to Check") {
		t.Errorf("AnalyseWithPins on an add = %v, want it refused", err)
	}
}

func TestPinOfferGivesTheCauseWhenAResolvedTreeNamesThePackageAtItsRoot(t *testing.T) {
	lock := []byte("lockfileVersion: '9.0'\nimporters:\n  .:\n    devDependencies:\n      tiny:\n        specifier: 2.0.0\n        version: 2.0.0\n" +
		"snapshots:\n  parent@1.0.0:\n    dependencies:\n      tiny: 1.3.0\n")
	in := tinyInput("^1.0.0")
	in.askers = map[string][]string{}
	askers, rooted := map[string]map[string]bool{}, map[string]bool{}
	addAskers(lock, map[string]bool{"tiny": true}, askers, rooted)
	in.askers["tiny"] = slices.Sorted(maps.Keys(askers["tiny"]))
	in.rooted = rooted
	o := pinOffers(hiddenTiny(), in)["tiny@1.3.0"]
	want := "a pin would also change tiny where a resolved tree names it as a direct dependency"
	if o.Version != "" || o.Cause != want {
		t.Errorf("offer = %+v, want the cause %q", o, want)
	}
}

func TestPinRefusesAPinOnANameTheProjectNamesItself(t *testing.T) {
	f := pinFixture(t)
	manifest := `{"name":"shop","dependencies":{"xlsx":"0.20.3","react":"18.2.0","lodash":"4.17.21","zod":"3.23.8","dayjs":"1.11.13"},"devDependencies":{"tiny":"2.0.0"}}`
	if err := os.WriteFile(filepath.Join(f.project.Dir, "package.json"), []byte(manifest), 0o664); err != nil {
		t.Fatal(err)
	}
	before := f.analyses(t)
	want := "the project names tiny itself, and a pin holds a hidden dependency only"
	_, err := f.svc.AnalyseWithPins(f.project.ID, "20261201T120000Z", []PinRequest{{Name: "tiny", Version: "1.1.0", Reason: "Held."}})
	if !errors.Is(err, ErrPin) || !strings.Contains(err.Error(), want) {
		t.Errorf("AnalyseWithPins = %v, want %q", err, want)
	}
	writeRanking(t, f, "20261201T130000Z", "pins.json", `[{"name":"tiny","from":"1.3.0","to":"1.1.0","path":["react","parent"],"reason":"Held."}]`)
	before = append(before, "20261201T130000Z")
	if _, err := f.svc.RetryAnalysis(f.project.ID, "20261201T130000Z"); !errors.Is(err, ErrPin) || !strings.Contains(err.Error(), want) {
		t.Errorf("RetryAnalysis = %v, want the carried pin refused with %q", err, want)
	}
	if after := f.analyses(t); !slices.Equal(after, before) {
		t.Errorf("analyses = %v, want %v: nothing queued", after, before)
	}
}

// The account that published the signalled 1.3.0 also published 1.1.5, a
// release every range accepts and old enough for the wait.
func TestPinOfferSkipsEveryVersionTheNewAccountPublished(t *testing.T) {
	in := tinyInput("^1.0.0", ">=1.0.0 <1.3.0")
	p := in.packuments["tiny"]
	m := npm.VersionMeta{Version: "1.1.5"}
	m.NPMUser.Name = "mallory"
	p.Versions["1.1.5"] = m
	p.Time["1.1.5"] = json.RawMessage(`"2026-10-02T00:00:00Z"`)
	if o := pinOffers(hiddenTiny(), in)["tiny@1.3.0"]; o.Version != "1.1.0" || o.Cause != "" {
		t.Errorf("offer = %+v, want alice's 1.1.0 and never mallory's 1.1.5", o)
	}
}

func TestPinRefusesARequestPastTheBoundWithThePinsItCarries(t *testing.T) {
	f := pinFixture(t)
	carried := make([]PinChoice, maxPins)
	for i := range carried {
		carried[i] = PinChoice{Name: fmt.Sprintf("held-%02d", i), From: "2.0.0", To: "1.0.0", Reason: "Held."}
	}
	writeRanking(t, f, "20261201T130000Z", "pins.json", string(mustJSON(carried)))
	_, err := f.svc.AnalyseWithPins(f.project.ID, "20261201T130000Z", []PinRequest{{Name: "tiny", Version: "1.1.0", Reason: "Held."}})
	want := "at most 20 pins, with those analysis 20261201T130000Z held the request makes 21"
	if !errors.Is(err, ErrPin) || !strings.Contains(err.Error(), want) {
		t.Errorf("AnalyseWithPins = %v, want %q", err, want)
	}
}

func TestPinRefusesAReasonTheReasonRulesRefuse(t *testing.T) {
	f := pinFixture(t)
	_, err := f.svc.AnalyseWithPins(f.project.ID, "20261201T120000Z", []PinRequest{{Name: "tiny", Version: "1.1.0", Reason: strings.Repeat("a", maxReasonTextRunes+1)}})
	want := fmt.Sprintf("the reason for tiny is longer than %d characters before trimming", maxReasonTextRunes)
	if !errors.Is(err, ErrPin) || !strings.Contains(err.Error(), want) {
		t.Errorf("AnalyseWithPins = %v, want %q", err, want)
	}
}

func TestPinRefusesPinsThatNameNoAnalysisToRetry(t *testing.T) {
	f := pinFixture(t)
	before := f.analyses(t)
	_, err := f.svc.AnalyseWithPins(f.project.ID, "", []PinRequest{{Name: "tiny", Version: "1.1.0", Reason: "Held."}})
	want := "a request that pins dependencies names the analysis it retries"
	if !errors.Is(err, ErrPin) || !strings.Contains(err.Error(), want) {
		t.Errorf("AnalyseWithPins = %v, want %q", err, want)
	}
	if after := f.analyses(t); !slices.Equal(after, before) {
		t.Errorf("analyses = %v, want %v: nothing queued", after, before)
	}
}

func TestPinRefusesToCarryPinsOntoFilesThatChangedSinceTheRetriedAnalysis(t *testing.T) {
	f := pinFixture(t)
	writeRanking(t, f, "20261201T130000Z", "pins.json", `[{"name":"tiny","from":"1.3.0","to":"1.1.0","path":["react","parent"],"reason":"Held."}]`,
		"package.json", `{"name":"shop","dependencies":{"xlsx":"0.20.2","react":"18.2.0","lodash":"4.17.21","zod":"3.23.8","dayjs":"1.11.13"}}`)
	before := f.analyses(t)
	want := "the project's files changed since analysis 20261201T130000Z, whose pins hold for its files alone; start an update"
	if _, err := f.svc.RetryAnalysis(f.project.ID, "20261201T130000Z"); !errors.Is(err, ErrPin) || !strings.Contains(err.Error(), want) {
		t.Errorf("RetryAnalysis = %v, want %q", err, want)
	}
	if after := f.analyses(t); !slices.Equal(after, before) {
		t.Errorf("analyses = %v, want %v: nothing queued", after, before)
	}
}

func TestPinFailsAnAnalysisWhoseNewTreesAskForThePinnedPackageWithAnotherRange(t *testing.T) {
	reg := newSignalRegistry(t,
		`{"name":"tiny","versions":{"1.0.0":{"version":"1.0.0","_npmUser":{"name":"alice"}},"1.1.0":{"version":"1.1.0","_npmUser":{"name":"alice"}}},"time":{"1.0.0":"2025-01-10T00:00:00Z","1.1.0":"2025-06-10T00:00:00Z"}}`,
		`{"name":"parent","versions":{"1.0.0":{"version":"1.0.0","dependencies":{"tiny":"^1.0.0"},"_npmUser":{"name":"alice"}},"2.0.0":{"version":"2.0.0","dependencies":{"tiny":"^2.0.0"},"_npmUser":{"name":"alice"}}},"time":{"1.0.0":"2025-01-10T00:00:00Z","2.0.0":"2025-07-10T00:00:00Z"}}`)
	r, project := signalRun(reg, noOSV(t), "parent@1.0.0", "tiny@1.0.0")
	r.a.Dir = t.TempDir()
	r.a.Pins = []PinChoice{{Name: "tiny", From: "1.3.0", To: "1.1.0", Reason: "Held."}}
	lock := "lockfileVersion: '9.0'\nsnapshots:\n  parent@2.0.0:\n    dependencies:\n      tiny: 1.1.0\n  tiny@1.1.0: {}\n"
	outcomes := []candidateOutcome{{pkgs: lockPkgs("parent@2.0.0", "tiny@1.1.0"), lock: []byte(lock)}}
	err := r.stepReadSignals(project, outcomes)
	want := "the pin of tiny at 1.1.0 no longer holds: parent@2.0.0 asks for tiny with a range 1.1.0 does not meet; start an update"
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("stepReadSignals = %v, want %q", err, want)
	}
}

func TestPinHoldsWordsWhyACarriedPinNoLongerFits(t *testing.T) {
	pins := []PinChoice{{Name: "tiny", From: "1.3.0", To: "1.1.0"}}
	if cause := pinsHold(pins, tinyInput("^1.0.0")); cause != "" {
		t.Errorf("pinsHold = %q, want none when every range accepts 1.1.0", cause)
	}
	if cause := pinsHold(pins, tinyInput()); cause != "the pin of tiny at 1.1.0 no longer holds: no package in the resolved trees asks for tiny; start an update" {
		t.Errorf("pinsHold = %q, want the missing asker named", cause)
	}
	in := tinyInput("^1.0.0")
	in.rooted = map[string]bool{"tiny": true}
	if cause := pinsHold(pins, in); cause != "the pin of tiny at 1.1.0 no longer holds: a resolved tree names tiny as a direct dependency; start an update" {
		t.Errorf("pinsHold = %q, want the root named", cause)
	}
}

// Cancelled while queued, the analysis read no files and keeps no copy.
func TestPinRetriesAnAnalysisStoppedBeforeItReadTheFilesWithItsPins(t *testing.T) {
	f := pinFixture(t)
	dir := filepath.Join(f.project.Dir, "analyses", "20261201T130000Z")
	if err := os.MkdirAll(dir, 0o770); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"status.json": `{"state":"cancelled"}`, "pins.json": string(mustJSON([]PinChoice{tinyPin}))} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o664); err != nil {
			t.Fatal(err)
		}
	}
	stored := filepath.Join(f.project.Dir, "package.json")
	if err := os.Chtimes(stored, time.Time{}, time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	got := submittedPins(t, f)
	if _, err := f.svc.RetryAnalysis(f.project.ID, "20261201T130000Z"); err != nil {
		t.Fatal(err)
	}
	if len(*got) != 1 || !slices.EqualFunc((*got)[0], []PinChoice{tinyPin}, pinEqual) {
		t.Errorf("pins at submit = %+v, want the cancelled analysis' pin", *got)
	}
	if err := os.Chtimes(stored, time.Time{}, time.Date(2026, 12, 1, 14, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.RetryAnalysis(f.project.ID, "20261201T130000Z"); !errors.Is(err, ErrPin) || !strings.Contains(err.Error(), "the project's files changed since analysis 20261201T130000Z") {
		t.Errorf("RetryAnalysis after a newer package.json = %v, want the change named", err)
	}
}
