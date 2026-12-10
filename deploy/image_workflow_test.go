package deploy

import (
	"bytes"
	"fmt"
	"maps"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// The types below declare every key the workflow uses: the workflow is
// decoded strictly, so a key they do not declare fails every test.
type workflowStep struct {
	Name            string
	ID              string
	If              string
	Uses            string
	With            map[string]any
	Env             map[string]string
	Run             string
	ContinueOnError any `yaml:"continue-on-error"`
}

type workflowJob struct {
	Name        string
	RunsOn      string `yaml:"runs-on"`
	Needs       any
	If          string
	Permissions map[string]string
	Strategy    struct {
		Matrix struct {
			Include []map[string]string
		}
	}
	Steps           []workflowStep
	ContinueOnError any `yaml:"continue-on-error"`
}

type workflow struct {
	Name        string
	On          map[string]any `yaml:"on"`
	Permissions map[string]string
	Jobs        map[string]workflowJob
}

// workflowImage is one image the workflow builds, with its Dockerfile
// target.
type workflowImage struct {
	name, target string
}

var workflowImages = []workflowImage{{"sealift", ""}, {"sealift-import", "importer"}}

const (
	buildPushAction = "docker/build-push-action@"
	releaseGuard    = "startsWith(github.ref, 'refs/tags/v')"
	runTag          = ":${{ github.sha }}-${{ steps.version.outputs.value }}-${{ matrix.arch }}"
	tagBranch       = `if [[ "$REF" == refs/tags/v* ]]; then`
	tagStamp        = "${REF#refs/tags/}"
)

func imageWorkflow(t *testing.T) workflow {
	t.Helper()
	const path = "../.github/workflows/image.yml"
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	d := yaml.NewDecoder(bytes.NewReader(b))
	d.KnownFields(true)
	var w workflow
	if err := d.Decode(&w); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return w
}

func job(t *testing.T, w workflow, name string) workflowJob {
	t.Helper()
	j, ok := w.Jobs[name]
	if !ok {
		t.Fatalf("no job %s", name)
	}
	return j
}

func (j workflowJob) needs() []string {
	switch v := j.Needs.(type) {
	case string:
		return []string{v}
	case []any:
		var out []string
		for _, n := range v {
			out = append(out, fmt.Sprint(n))
		}
		return out
	}
	return nil
}

func (j workflowJob) arches() []string {
	var out []string
	for _, row := range j.Strategy.Matrix.Include {
		out = append(out, row["arch"])
	}
	return out
}

// imageBuild returns the index and the step of j that builds image with
// docker/build-push-action, or -1 when none does or more than one does.
func imageBuild(t *testing.T, j workflowJob, image workflowImage) (int, workflowStep) {
	t.Helper()
	found := -1
	for i, s := range j.Steps {
		if !strings.HasPrefix(s.Uses, buildPushAction) {
			continue
		}
		if target, _ := s.With["target"].(string); target != image.target {
			continue
		}
		if found >= 0 {
			t.Errorf("%s: two steps build the %q target", j.Name, image.target)
			return -1, workflowStep{}
		}
		found = i
	}
	if found < 0 {
		t.Errorf("%s: no step builds %s", j.Name, image.name)
		return -1, workflowStep{}
	}
	return found, j.Steps[found]
}

// scriptLines returns the trimmed lines of one run script.
func scriptLines(run string) []string {
	var lines []string
	for line := range strings.SplitSeq(strings.TrimSpace(run), "\n") {
		lines = append(lines, strings.TrimSpace(line))
	}
	return lines
}

// runLines returns the trimmed lines of every run script of j.
func runLines(j workflowJob) []string {
	var lines []string
	for _, s := range j.Steps {
		lines = append(lines, scriptLines(s.Run)...)
	}
	return lines
}

// ifBranch returns the indexes in lines of the line cond and of the fi that
// closes it, or -1 and -1 when either is missing.
func ifBranch(lines []string, cond string) (open, end int) {
	open = slices.Index(lines, cond)
	if open < 0 {
		return -1, -1
	}
	depth := 0
	for i := open; i < len(lines); i++ {
		switch {
		case strings.HasPrefix(lines[i], "if ") && strings.HasSuffix(lines[i], "; then"):
			depth++
		case lines[i] == "fi":
			if depth--; depth == 0 {
				return open, i
			}
		}
	}
	return -1, -1
}

func runIndex(j workflowJob, line string) int {
	for i, s := range j.Steps {
		for l := range strings.SplitSeq(s.Run, "\n") {
			if strings.TrimSpace(l) == line {
				return i
			}
		}
	}
	return -1
}

func TestImageWorkflowKeepsTheRequiredJobNames(t *testing.T) {
	w := imageWorkflow(t)
	want := []string{"build", "chart", "check-version", "merge-manifest", "smoke-test"}
	if got := slices.Sorted(maps.Keys(w.Jobs)); !slices.Equal(got, want) {
		t.Errorf("jobs = %v, want %v", got, want)
	}
	if got := job(t, w, "smoke-test").Name; got != "smoke test (native amd64)" {
		t.Errorf("smoke-test name = %q, want %q", got, "smoke test (native amd64)")
	}
	build := job(t, w, "build")
	var names []string
	for _, arch := range build.arches() {
		names = append(names, strings.ReplaceAll(build.Name, "${{ matrix.arch }}", arch))
	}
	if want := []string{"build (amd64, native)", "build (arm64, native)"}; !slices.Equal(names, want) {
		t.Errorf("build names = %v, want %v", names, want)
	}
}

func TestImageWorkflowScansBothImages(t *testing.T) {
	smoke := job(t, imageWorkflow(t), "smoke-test")
	check := runIndex(smoke, "sh scripts/image-check.sh sealift:smoke-test sealift-import:smoke-test")
	if check < 0 {
		t.Error("smoke-test does not run scripts/image-check.sh on both images")
	}
	for _, image := range workflowImages {
		local := image.name + ":smoke-test"
		i, s := imageBuild(t, smoke, image)
		if i < 0 {
			continue
		}
		if s.With["load"] != true || s.With["tags"] != local {
			t.Errorf("%s: build loads %v with tags %v, want true and %s", image.name, s.With["load"], s.With["tags"], local)
		}
		scan := runIndex(smoke, "trivy image --exit-code 1 --severity CRITICAL,HIGH --ignore-unfixed --no-progress "+local)
		switch {
		case scan < 0:
			t.Errorf("%s: smoke-test does not scan it with trivy", local)
		case scan < i:
			t.Errorf("%s: scanned before it is built", local)
		}
		if check >= 0 && check < i {
			t.Errorf("%s: image-check runs before it is built", local)
		}
	}
}

func TestImageWorkflowPublishesBothImages(t *testing.T) {
	w := imageWorkflow(t)
	build := job(t, w, "build")
	if want := []string{"amd64", "arm64"}; !slices.Equal(build.arches(), want) {
		t.Errorf("build arches = %v, want %v", build.arches(), want)
	}
	version := slices.IndexFunc(build.Steps, func(s workflowStep) bool { return s.ID == "version" })
	if version < 0 {
		t.Fatal("build has no version step")
	}
	for _, image := range workflowImages {
		i, s := imageBuild(t, build, image)
		if i < 0 {
			continue
		}
		if i < version {
			t.Errorf("%s: built before the version step", image.name)
		}
		if got := fmt.Sprint(s.With["platforms"]); got != "linux/${{ matrix.arch }}" {
			t.Errorf("%s: platforms = %s", image.name, got)
		}
		if got := fmt.Sprint(s.With["push"]); got != "${{ github.event_name != 'pull_request' }}" {
			t.Errorf("%s: push = %s", image.name, got)
		}
		if got := strings.TrimSpace(fmt.Sprint(s.With["build-args"])); got != "VERSION=${{ steps.version.outputs.value }}" {
			t.Errorf("%s: build-args = %q", image.name, got)
		}
	}
	merged := mergeCommands(t, job(t, w, "merge-manifest"))
	if got := slices.Sorted(maps.Keys(merged)); !slices.Equal(got, []string{"sealift", "sealift-import"}) {
		t.Errorf("merge-manifest merges %v, want sealift and sealift-import", got)
	}
}

var ghcrRef = regexp.MustCompile(`ghcr\.io/morgankryze/([a-z-]+):([^"\s]*)`)

// mergeCommand is one docker buildx imagetools create of the merge script:
// the tags it writes and the per-run tags it reads.
type mergeCommand struct {
	tags, sources []string
}

// mergeCommands reads the merge script of j and returns its imagetools
// commands by image. A command whose tags and sources name more than one
// image fails the test.
func mergeCommands(t *testing.T, j workflowJob) map[string]mergeCommand {
	t.Helper()
	script := strings.ReplaceAll(strings.Join(runLines(j), "\n"), "\\\n", " ")
	arrays := map[string][]string{}
	assign := regexp.MustCompile(`^(\w+)\+?=\((.*)\)$`)
	for line := range strings.SplitSeq(script, "\n") {
		if m := assign.FindStringSubmatch(line); m != nil {
			arrays[m[1]] = append(arrays[m[1]], m[2])
		}
	}
	expand := regexp.MustCompile(`"\$\{(\w+)\[@\]\}"`)
	out := map[string]mergeCommand{}
	for line := range strings.SplitSeq(script, "\n") {
		rest, ok := strings.CutPrefix(line, "docker buildx imagetools create ")
		if !ok {
			continue
		}
		var c mergeCommand
		for _, m := range expand.FindAllStringSubmatch(rest, -1) {
			for _, a := range arrays[m[1]] {
				c.tags = append(c.tags, ghcrRefs(a)...)
			}
		}
		c.sources = ghcrRefs(expand.ReplaceAllString(rest, ""))
		images := map[string]bool{}
		for _, ref := range append(slices.Clone(c.tags), c.sources...) {
			images[ghcrRef.FindStringSubmatch(ref)[1]] = true
		}
		if len(images) != 1 {
			t.Errorf("merge-manifest: %q names %d images, want 1", line, len(images))
			continue
		}
		image := slices.Collect(maps.Keys(images))[0]
		if _, dup := out[image]; dup {
			t.Errorf("merge-manifest merges %s twice", image)
		}
		out[image] = c
	}
	return out
}

func ghcrRefs(s string) []string {
	return ghcrRef.FindAllString(s, -1)
}

func TestImageWorkflowTagsEachRunPerImage(t *testing.T) {
	w := imageWorkflow(t)
	build := job(t, w, "build")
	for _, image := range workflowImages {
		if i, s := imageBuild(t, build, image); i >= 0 {
			if want := "ghcr.io/morgankryze/" + image.name + runTag; s.With["tags"] != want {
				t.Errorf("%s: tags = %v, want %s", image.name, s.With["tags"], want)
			}
		}
	}
	merged := mergeCommands(t, job(t, w, "merge-manifest"))
	for _, image := range workflowImages {
		c, ok := merged[image.name]
		if !ok {
			t.Errorf("merge-manifest does not merge %s", image.name)
			continue
		}
		base := "ghcr.io/morgankryze/" + image.name + ":"
		if want := []string{base + "$SHA-$stamp-amd64", base + "$SHA-$stamp-arm64"}; !slices.Equal(c.sources, want) {
			t.Errorf("%s: merges %v, want %v", image.name, c.sources, want)
		}
		if want := []string{base + "$SHA", base + "$version", base + "latest"}; !slices.Equal(c.tags, want) {
			t.Errorf("%s: tags %v, want %v", image.name, c.tags, want)
		}
	}
}

// A tag run and a main run of the same commit push side by side: the tag
// run must stamp its builds and read them back under the tag, never dev.
func TestImageWorkflowStampsATagRunWithItsTag(t *testing.T) {
	w := imageWorkflow(t)
	build := job(t, w, "build")
	version := slices.IndexFunc(build.Steps, func(s workflowStep) bool { return s.ID == "version" })
	if version < 0 {
		t.Fatal("build has no version step")
	}
	step := build.Steps[version]
	if got := step.Env["REF"]; got != "${{ github.ref }}" {
		t.Errorf("version step: REF = %q, want ${{ github.ref }}", got)
	}
	want := []string{
		tagBranch,
		`echo "value=` + tagStamp + `" >> "$GITHUB_OUTPUT"`,
		"else",
		`echo "value=dev" >> "$GITHUB_OUTPUT"`,
		"fi",
	}
	if got := scriptLines(step.Run); !slices.Equal(got, want) {
		t.Errorf("version step runs %q, want %q", got, want)
	}

	merge := job(t, w, "merge-manifest")
	lines := runLines(merge)
	open, end := ifBranch(lines, tagBranch)
	if open < 0 {
		t.Fatal("merge-manifest has no refs/tags/v* branch closed by fi")
	}
	if got := merge.Steps[runIndex(merge, tagBranch)].Env["REF"]; got != "${{ github.ref }}" {
		t.Errorf("merge-manifest: REF = %q, want ${{ github.ref }}", got)
	}
	var dev, tag int
	for i, line := range lines {
		switch {
		case !strings.HasPrefix(line, "stamp="):
		case line == "stamp=dev" && i < open:
			dev++
		case line == `stamp="`+tagStamp+`"` && open < i && i < end:
			tag++
		default:
			t.Errorf("merge-manifest: %q sits where it does not belong", line)
		}
	}
	if dev != 1 || tag != 1 {
		t.Errorf("merge-manifest sets stamp=dev %d times before the refs/tags/v* branch and stamp=%q %d times inside it, want once each", dev, tagStamp, tag)
	}
}

func TestImageWorkflowGuardsTheReleaseJobs(t *testing.T) {
	w := imageWorkflow(t)
	for _, name := range []string{"check-version", "chart"} {
		if got := job(t, w, name).If; got != releaseGuard {
			t.Errorf("%s: if = %q, want %q", name, got, releaseGuard)
		}
	}
	if got := job(t, w, "merge-manifest").If; got != "github.event_name != 'pull_request'" {
		t.Errorf("merge-manifest: if = %q", got)
	}
	lines := runLines(job(t, w, "merge-manifest"))
	open, end := ifBranch(lines, tagBranch)
	if open < 0 {
		t.Fatal("merge-manifest has no refs/tags/v* branch closed by fi")
	}
	release := 0
	for i, line := range lines {
		if !strings.Contains(line, "$version") && !strings.Contains(line, ":latest") && !strings.HasPrefix(line, "version=") {
			continue
		}
		if i <= open || i >= end {
			t.Errorf("merge-manifest: %q sits outside the refs/tags/v* branch", line)
			continue
		}
		release++
	}
	if release == 0 {
		t.Error("merge-manifest adds no release tag in the refs/tags/v* branch")
	}
}

func TestImageWorkflowChecksBothVersionsBeforeTheChart(t *testing.T) {
	w := imageWorkflow(t)
	if got := job(t, w, "chart").needs(); !slices.Equal(got, []string{"check-version"}) {
		t.Errorf("chart needs %v, want check-version", got)
	}
	check := job(t, w, "check-version")
	if got := check.needs(); !slices.Equal(got, []string{"merge-manifest"}) {
		t.Errorf("check-version needs %v, want merge-manifest", got)
	}
	if want := []string{"amd64", "arm64"}; !slices.Equal(check.arches(), want) {
		t.Errorf("check-version arches = %v, want %v", check.arches(), want)
	}
	lines := runLines(check)
	for _, want := range []string{
		"set -euo pipefail",
		`image="ghcr.io/morgankryze/$1:${GITHUB_REF_NAME#v}"`,
		`docker pull --quiet --platform "linux/$ARCH" "$image"`,
		`got=$(docker run --rm --platform "linux/$ARCH" --entrypoint /usr/local/bin/sealift "$image" version)`,
	} {
		if !slices.Contains(lines, want) {
			t.Errorf("check-version does not run %s", want)
		}
	}
	open, end := ifBranch(lines, `if [[ "$got" != "$GITHUB_REF_NAME" ]]; then`)
	if open < 0 {
		t.Error("check-version does not compare the version with the tag")
	} else if got, want := lines[open+1:end], []string{
		`echo "::error::$image on linux/$ARCH reports version $got, want $GITHUB_REF_NAME"`,
		"exit 1",
	}; !slices.Equal(got, want) {
		t.Errorf("check-version on a mismatch runs %q, want %q: the job must fail", got, want)
	}
	for _, image := range workflowImages {
		if !slices.Contains(lines, "check "+image.name) {
			t.Errorf("check-version does not check %s", image.name)
		}
	}
}

func TestImageWorkflowPublishesTheChartAsSealiftImport(t *testing.T) {
	chart := job(t, imageWorkflow(t), "chart")
	if got := chart.needs(); !slices.Equal(got, []string{"check-version"}) {
		t.Errorf("chart needs %v, want check-version only", got)
	}
	lines := runLines(chart)
	for cmd, want := range map[string]string{
		"helm package": `helm package charts/sealift-import --version "$version" --app-version "$version"`,
		"helm push":    `helm push "sealift-import-${version}.tgz" oci://ghcr.io/morgankryze/charts`,
	} {
		var runs []string
		for _, line := range lines {
			if strings.HasPrefix(line, cmd+" ") || strings.Contains(line, "$("+cmd+" ") {
				runs = append(runs, line)
			}
		}
		if len(runs) != 1 || !strings.Contains(runs[0], want) {
			t.Errorf("chart runs %s as %q, want one line with %s", cmd, runs, want)
		}
	}
}

var pinnedAction = regexp.MustCompile(`^[\w.-]+/[\w./-]+@[0-9a-f]{40}$`)

func TestImageWorkflowPinsActionsAndCredentials(t *testing.T) {
	w := imageWorkflow(t)
	if want := map[string]string{"contents": "read"}; !maps.Equal(w.Permissions, want) {
		t.Errorf("permissions = %v, want %v", w.Permissions, want)
	}
	for name, j := range w.Jobs {
		for perm, level := range j.Permissions {
			if level != "read" && (perm != "packages" || level != "write") {
				t.Errorf("%s: permission %s: %s", name, perm, level)
			}
		}
		for _, s := range j.Steps {
			if s.Uses != "" && !pinnedAction.MatchString(s.Uses) {
				t.Errorf("%s: %s is not pinned to a commit", name, s.Uses)
			}
			if strings.HasPrefix(s.Uses, "actions/checkout@") && s.With["persist-credentials"] != false {
				t.Errorf("%s: checkout keeps its credentials", name)
			}
			if readsSecret(s.Run) {
				t.Errorf("%s: %q reads a secret on its command line", name, s.Name)
			}
		}
	}
}

func TestImageWorkflowRunsOnMainTagsAndPullRequests(t *testing.T) {
	want := map[string]any{
		"push":         map[string]any{"branches": []any{"main"}, "tags": []any{"v*"}},
		"pull_request": nil,
	}
	if got := imageWorkflow(t).On; !reflect.DeepEqual(got, want) {
		t.Errorf("on = %v, want %v", got, want)
	}
}

func TestImageWorkflowGrantsEachJobItsOwnPermissions(t *testing.T) {
	publish := map[string]string{"contents": "read", "packages": "write"}
	want := map[string]map[string]string{
		"smoke-test":     nil,
		"build":          publish,
		"merge-manifest": publish,
		"check-version":  {"contents": "read"},
		"chart":          publish,
	}
	for name, j := range imageWorkflow(t).Jobs {
		if perms, ok := want[name]; !ok || !maps.Equal(j.Permissions, perms) {
			t.Errorf("%s: permissions = %v, want %v", name, j.Permissions, perms)
		}
	}
}

// The scans, the image check and the version check block the release only
// while nothing can skip them or let them fail.
func TestImageWorkflowNeverSkipsAChecksFailure(t *testing.T) {
	w := imageWorkflow(t)
	for name, j := range w.Jobs {
		if j.ContinueOnError != nil {
			t.Errorf("%s: continue-on-error = %v", name, j.ContinueOnError)
		}
		for _, s := range j.Steps {
			if s.ContinueOnError != nil {
				t.Errorf("%s: %q: continue-on-error = %v", name, s.Name, s.ContinueOnError)
			}
		}
	}
	if got := job(t, w, "smoke-test").If; got != "" {
		t.Errorf("smoke-test: if = %q, want none", got)
	}
	checks := 0
	for _, name := range []string{"smoke-test", "check-version"} {
		j := job(t, w, name)
		for _, s := range j.Steps {
			if name == "smoke-test" && !strings.Contains(s.Run, "trivy image") && !strings.Contains(s.Run, "scripts/image-check.sh") {
				continue
			}
			checks++
			if s.If != "" {
				t.Errorf("%s: %q: if = %q, want none", name, s.Name, s.If)
			}
		}
	}
	if checks != 4 {
		t.Errorf("found %d check steps, want 2 scans, the image check and the version check", checks)
	}
}

// secretRead matches the secrets context in any form (secrets.X,
// secrets['X'], toJSON(secrets)) and github.token, the same token as
// secrets.GITHUB_TOKEN. Expressions ignore case.
var secretRead = regexp.MustCompile(`(?i)\bsecrets\b|\bgithub\s*(?:\.\s*token\b|\[\s*['"]token['"]\s*\])`)

func readsSecret(expr string) bool {
	return secretRead.MatchString(expr)
}

var envRead = regexp.MustCompile(`(?i)\benv\b`)

func TestReadsSecretCatchesEveryFormOfTheSecretsAndToken(t *testing.T) {
	for _, tc := range []struct {
		expr string
		want bool
	}{
		{"${{ secrets.GITHUB_TOKEN }}", true},
		{"${{ secrets['GITHUB_TOKEN'] }}", true},
		{`${{ secrets["NPM_TOKEN"] }}`, true},
		{"${{ toJSON(secrets) }}", true},
		{"${{ Secrets.GITHUB_TOKEN }}", true},
		{"${{ github.token }}", true},
		{"${{ github . token }}", true},
		{"${{ github['token'] }}", true},
		{"${{ GITHUB.TOKEN }}", true},
		{"${{ github.sha }}", false},
		{"${{ github.ref_name }}", false},
		{"${{ steps.version.outputs.value }}", false},
		{"${{ github.tokenless }}", false},
		{"linux/amd64", false},
	} {
		if got := readsSecret(tc.expr); got != tc.want {
			t.Errorf("readsSecret(%q) = %v, want %v", tc.expr, got, tc.want)
		}
	}
}

func TestImageWorkflowPassesASecretToTheLoginOnly(t *testing.T) {
	for name, j := range imageWorkflow(t).Jobs {
		for _, s := range j.Steps {
			// A secret in the step's env reaches a with value through env.X.
			envSecret := slices.ContainsFunc(slices.Collect(maps.Values(s.Env)), readsSecret)
			for key, v := range s.With {
				login := strings.HasPrefix(s.Uses, "docker/login-action@") && key == "password"
				expr := fmt.Sprint(v)
				if (readsSecret(expr) || envSecret && envRead.MatchString(expr)) && !login {
					t.Errorf("%s: %s: with.%s reads a secret", name, s.Uses, key)
				}
				if login && v != "${{ secrets.GITHUB_TOKEN }}" {
					t.Errorf("%s: login password = %v, want the job's GITHUB_TOKEN", name, v)
				}
			}
		}
	}
}

// A rerun of an older tag's workflow must not move latest back to it.
func TestImageWorkflowMovesLatestToTheHighestTagOnly(t *testing.T) {
	merge := job(t, imageWorkflow(t), "merge-manifest")
	checkout := slices.IndexFunc(merge.Steps, func(s workflowStep) bool { return strings.HasPrefix(s.Uses, "actions/checkout@") })
	switch {
	case checkout < 0:
		t.Fatal("merge-manifest checks out no tags to compare with")
	case merge.Steps[checkout].With["fetch-depth"] != 0:
		t.Errorf("merge-manifest checks out with fetch-depth %v, want 0 to read every tag", merge.Steps[checkout].With["fetch-depth"])
	case checkout > runIndex(merge, tagBranch):
		t.Error("merge-manifest checks out the tags after it merges")
	}
	lines := runLines(merge)
	tagOpen, tagEnd := ifBranch(lines, tagBranch)
	highest := slices.Index(lines, `highest=$(git tag --list 'v*' | grep -xE 'v[0-9]+\.[0-9]+\.[0-9]+' | sort -V | tail -n 1)`)
	open, end := ifBranch(lines, `if [[ "$stamp" == "$highest" ]]; then`)
	if highest < 0 || open < 0 {
		t.Fatal("merge-manifest does not compare the tag with the highest released version")
	}
	if highest < tagOpen || open < highest || end > tagEnd {
		t.Error("merge-manifest compares with the highest version outside the refs/tags/v* branch")
	}
	for i := tagOpen + 1; i < tagEnd; i++ {
		line := lines[i]
		if (strings.HasPrefix(line, "highest=") && i != highest) || (strings.HasPrefix(line, "stamp=") && line != `stamp="${REF#refs/tags/}"`) {
			t.Errorf("merge-manifest reassigns %q inside the refs/tags/v* branch", line)
		}
	}
	latest := 0
	for i, line := range lines {
		if !strings.Contains(line, ":latest") {
			continue
		}
		latest++
		if i <= open || i >= end {
			t.Errorf("merge-manifest: %q moves latest for any tag", line)
		}
	}
	if latest != len(workflowImages) {
		t.Errorf("merge-manifest moves latest on %d lines, want one per image", latest)
	}
}

// Both binaries embed the popular-names lists, whose licences ask for
// their notice beside every copy: each final image carries NOTICE and
// LICENSE.
func TestBothImagesCarryTheNoticeAndTheLicence(t *testing.T) {
	raw, err := os.ReadFile("../Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	stages := map[string]string{}
	name := ""
	for line := range strings.Lines(string(raw)) {
		if strings.HasPrefix(line, "FROM ") {
			fields := strings.Fields(line)
			name = fields[len(fields)-1]
		}
		stages[name] += line
	}
	for _, stage := range []string{"importer", "exporter"} {
		if !strings.Contains(stages[stage], "\nCOPY NOTICE LICENSE /usr/share/doc/sealift/\n") {
			t.Errorf("the %s stage does not copy NOTICE and LICENSE to /usr/share/doc/sealift/", stage)
		}
	}
	for _, f := range []string{"../NOTICE", "../LICENSE"} {
		if _, err := os.Stat(f); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}
}
