package deploy

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

var (
	exporterRef   = regexp.MustCompile(`ghcr\.io/morgankryze/sealift[:@]`)
	exporterRepo  = regexp.MustCompile("image\\.repository.*`ghcr\\.io/morgankryze/sealift`")
	runsNode      = regexp.MustCompile(`\bnode\s+(-|\S+\.m?js)`)
	publishedName = regexp.MustCompile(`published\.mjs`)
	oldChartPath  = regexp.MustCompile(`charts/sealift([^-\w]|$)`)
	oldChartTgz   = regexp.MustCompile(`\bsealift-([0-9]|X\.|<|\$\{)\S*\.tgz`)
)

// importDocProblems lists the lines of an import doc that send the import
// role to the exporter image, run Node, name the removed script, or name the
// chart by its old name, its old path or its old address. In
// deployment.md only the import service's section is held to the image rule,
// because the rest of that page deploys the exporter.
func importDocProblems(name, text string) []string {
	var problems []string
	inImport := name != "deployment.md"
	for i, line := range strings.Split(text, "\n") {
		if name == "deployment.md" && strings.HasPrefix(line, "## ") {
			inImport = line == "## The import service"
		}
		at := func(why string) { problems = append(problems, name+":"+strconv.Itoa(i+1)+": "+why) }
		if inImport && (exporterRef.MatchString(line) || exporterRepo.MatchString(line)) {
			at("the import role runs ghcr.io/morgankryze/sealift-import")
		}
		if runsNode.MatchString(line) {
			at("the importer has no Node")
		}
		if publishedName.MatchString(line) {
			at("published.mjs is gone; sealift rollback-list replaces it")
		}
		if oldChartPath.MatchString(line) || oldChartTgz.MatchString(line) {
			at("the chart is sealift-import, at charts/sealift-import")
		}
	}
	return problems
}

func TestImportDocsNameTheImporterOnly(t *testing.T) {
	for _, name := range []string{"runbook.md", "helm.md", "deployment.md"} {
		data, err := os.ReadFile(filepath.Join("..", "docs", name))
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range importDocProblems(name, string(data)) {
			t.Error(p)
		}
	}
}

func TestImportDocProblemsCatchTheOldLines(t *testing.T) {
	old := map[string]string{
		"runbook.md":    "   docker save --platform linux/amd64 ghcr.io/morgankryze/sealift:0.9.0 -o sealift-0.9.0.image.tar",
		"helm.md":       "| `image.repository` | `ghcr.io/morgankryze/sealift` | The image. Set it to the copy in Harbor |",
		"deployment.md": "## The import service\n    image: ghcr.io/morgankryze/sealift:<a release that carries the import>",
	}
	for name, text := range old {
		if len(importDocProblems(name, text)) == 0 {
			t.Errorf("%s: missed %q", name, text)
		}
	}
	for _, line := range []string{
		"kubectl -n <namespace> exec -i deploy/sealift -- node - /data/imports/<user>/<id>/import.json < sealift/files/published.mjs",
		"  --command -- node -e 'fetch(\"http://sealift.<namespace>.svc:8080/healthz\")'",
	} {
		if len(importDocProblems("runbook.md", line)) == 0 {
			t.Errorf("missed %q", line)
		}
	}
	for _, line := range []string{
		"   helm pull oci://ghcr.io/morgankryze/charts/sealift --version 0.12.0",
		"   shasum -a 256 sealift-0.12.0.tgz sealift-import-0.12.0.image.tar",
		"   helm push sealift-0.12.0.tgz oci://<harbor-host>/<harbor-project>/charts",
		"run `helm package charts/sealift --version X.Y.Z --app-version X.Y.Z` from the tag",
		"helm template sealift sealift-X.Y.Z.tgz -f values.yaml",
		"`charts/sealift/values-example.yaml` lists the drop-ins with placeholders.",
	} {
		if len(importDocProblems("helm.md", line)) == 0 {
			t.Errorf("missed the old chart in %q", line)
		}
	}
	for _, line := range []string{
		"   helm pull oci://ghcr.io/morgankryze/charts/sealift-import --version 0.14.0",
		"   shasum -a 256 sealift-import-0.14.0.tgz sealift-import-0.14.0.image.tar",
		"`charts/sealift-import/values-example.yaml` lists the drop-ins with placeholders.",
	} {
		if p := importDocProblems("helm.md", line); len(p) != 0 {
			t.Errorf("the new chart flagged: %v", p)
		}
	}
	if p := importDocProblems("deployment.md", "## Compose\n    image: ghcr.io/morgankryze/sealift:0.9.0"); len(p) != 0 {
		t.Errorf("the exporter's own compose flagged: %v", p)
	}
}

func readDoc(t *testing.T, parts ...string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(append([]string{".."}, parts...)...))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// section returns the lines from the heading to the next heading of the same
// or a higher level. A line inside a code block that starts with # is kept and
// never read as a heading.
func section(t *testing.T, text, heading string) string {
	t.Helper()
	level := len(heading) - len(strings.TrimLeft(heading, "#"))
	var out []string
	in, fenced := false, false
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, "```") {
			fenced = !fenced
		}
		if !fenced && strings.HasPrefix(line, "#") {
			l := len(line) - len(strings.TrimLeft(line, "#"))
			if line == heading {
				in = true
			} else if in && l <= level && strings.HasPrefix(line[l:], " ") {
				break
			}
		}
		if in {
			out = append(out, line)
		}
	}
	if !in {
		t.Fatalf("no heading %q", heading)
	}
	return strings.Join(out, "\n")
}

// tableRow returns the line of text that starts with start.
func tableRow(t *testing.T, text, start string) string {
	t.Helper()
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, start) {
			return line
		}
	}
	t.Fatalf("no table row %q", start)
	return ""
}

func holds(t *testing.T, where, text string, words ...string) {
	t.Helper()
	for _, w := range words {
		if !strings.Contains(text, w) {
			t.Errorf("%s does not hold %q", where, w)
		}
	}
}

const outerProxyHeading = "### Sign-in at a proxy outside the cluster"

var (
	urlHost    = regexp.MustCompile(`[a-z][a-z0-9+.-]*://([^/\s;"'?)` + "`" + `]+)`)
	hostHeader = regexp.MustCompile(`proxy_set_header Host ([^;\s]+)`)
	domainFlag = regexp.MustCompile(`--[a-z-]*domain=([^\s` + "`" + `]+)`)
	serverName = regexp.MustCompile(`\bserver_name\s+([^;{}]+);`)
	hostField  = regexp.MustCompile(`(?i)\bhost:\s*([^\s'"` + "`" + `]+)`)
	allowed    = regexp.MustCompile(`^(\.?<[a-z0-9-]+>(:[0-9]+)?|\$[a-z_]+.*|127\.0\.0\.1(:[0-9]+)?|[a-z0-9.-]+\.example\.internal(:[0-9]+)?)$`)
)

// foreignHosts lists the hosts of a text that are neither a <name>
// placeholder, an nginx variable, the loopback address nor a name under
// example.internal.
func foreignHosts(text string) []string {
	var found []string
	for _, re := range []*regexp.Regexp{urlHost, hostHeader, domainFlag, serverName, hostField} {
		for _, m := range re.FindAllStringSubmatch(text, -1) {
			for _, host := range strings.Fields(m[1]) {
				if !allowed.MatchString(host) {
					found = append(found, host)
				}
			}
		}
	}
	return found
}

func TestRunbookOuterProxySection(t *testing.T) {
	runbook := readDoc(t, "docs", "runbook.md")
	sec := section(t, section(t, runbook, "## The ingress and sign-in values"), outerProxyHeading)
	holds(t, "the outer proxy section", sec,
		"ingress.auth.enabled: false", "auth_request", "proxy_set_header Host <auth-host>", "error_page 401",
		"/oauth2/start?rd=$scheme://$host$request_uri", "auth_request_set",
		"proxy_set_header X-Auth-Request-Access-Token", "add_header Set-Cookie $auth_cookie always",
		"proxy_buffer_size 16k", "--set-xauthrequest", "--pass-access-token",
		"--cookie-domain=.<base-domain>", "--whitelist-domain=.<base-domain>",
		"absent", "upstream sent too big header", "lab/gateway/gateway.conf", "not proven in the lab",
		"`token.header`")
	// A shared oauth2-proxy widens who can act as a user on the import.
	holds(t, "the outer proxy section", sec, "every host under `.<base-domain>`", "replay it to the import")
	// The service compares aud with keycloak.audience, which defaults to
	// keycloak.clientId, and accepts a match on any entry of an aud list.
	holds(t, "the outer proxy section", sec, "`keycloak.audience`", "is in their `aud`")
	if strings.Contains(sec, "`keycloak.clientId` must equal") || strings.Contains(sec, "`keycloak.clientId` differs") {
		t.Error("the outer proxy section compares aud with keycloak.clientId instead of keycloak.audience")
	}
	if hosts := foreignHosts(sec); len(hosts) > 0 {
		t.Errorf("hosts that are not placeholders: %v", hosts)
	}
	drop := section(t, runbook, "## The drop-in values")
	holds(t, "the drop-in table", drop, "`<front-ca-path>`", "`<auth-host>`", "`<cluster-ingress-http>`", "`<cluster-ingress-https>`", "`<base-domain>`")

	notes, err := filepath.Glob(filepath.Join("..", "charts", "*", "templates", "NOTES.txt"))
	if err != nil || len(notes) == 0 {
		t.Fatalf("no NOTES.txt: %v", err)
	}
	for _, n := range notes {
		data, err := os.ReadFile(n)
		if err != nil {
			t.Fatal(err)
		}
		holds(t, n, string(data), "The runbook's section "+strings.TrimPrefix(outerProxyHeading, "### ")+" shows how.")
	}
	checklist := section(t, runbook, "## The checklist")
	for _, step := range []string{"| 3. ", "| 5. ", "| 9. "} {
		holds(t, "checklist row "+step, tableRow(t, checklist, step), "(#sign-in-at-a-proxy-outside-the-cluster)")
	}
}

func TestForeignHostsCatchARealHost(t *testing.T) {
	for _, line := range []string{
		"proxy_pass http://10.0.0.12;",
		"proxy_set_header Host sso.corp.lan;",
		"--cookie-domain=.corp.lan",
		"error_page 401 = https://auth.corp.lan/oauth2/start;",
		"server_name sso.corp.lan;",
		"server_name <import-host> sso.corp.lan;",
		"curl -H 'Host: imp.corp.lan' https://<import-host>/api/me",
	} {
		if len(foreignHosts(line)) == 0 {
			t.Errorf("missed the host in %q", line)
		}
	}
	ok := "server_name <import-host>; proxy_ssl_server_name on; curl -H 'Host: <import-host>' host: <import-host> proxy_pass http://<cluster-ingress-http>; proxy_set_header Host <auth-host>; --cookie-domain=.<base-domain> rd=$scheme://$host$request_uri http://127.0.0.1:18080/api/me https://import.example.internal/"
	if hosts := foreignHosts(ok); len(hosts) > 0 {
		t.Errorf("placeholders flagged: %v", hosts)
	}
}

// nginxLocations returns the trimmed lines of each location of the first
// nginx code block in text, keyed by the location's line without its brace.
func nginxLocations(t *testing.T, text string) map[string][]string {
	t.Helper()
	start := strings.Index(text, "```nginx\n")
	if start < 0 {
		t.Fatal("no nginx code block")
	}
	block, _, closed := strings.Cut(text[start+len("```nginx\n"):], "```")
	if !closed {
		t.Fatal("the nginx code block is not closed")
	}
	locations := map[string][]string{}
	current := ""
	for _, line := range strings.Split(block, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "location ") && strings.HasSuffix(line, "{"):
			current = strings.TrimSpace(strings.TrimSuffix(line, "{"))
			locations[current] = []string{}
		case line == "}":
			current = ""
		case current != "" && line != "":
			locations[current] = append(locations[current], line)
		}
	}
	return locations
}

func TestRunbookOuterProxyNginxBlock(t *testing.T) {
	sec := section(t, readDoc(t, "docs", "runbook.md"), outerProxyHeading)
	locations := nginxLocations(t, sec)
	want := map[string][]string{
		"location = /oauth2/auth": {
			"internal;",
			"proxy_pass http://<cluster-ingress-http>;",
			"proxy_set_header Host <auth-host>;",
			`proxy_set_header Content-Length "";`,
			"proxy_pass_request_body off;",
			"proxy_buffer_size 16k;",
			"proxy_buffers 4 16k;",
		},
		"location /": {
			"auth_request /oauth2/auth;",
			"error_page 401 = https://<auth-host>/oauth2/start?rd=$scheme://$host$request_uri;",
			"auth_request_set $auth_token $upstream_http_x_auth_request_access_token;",
			"proxy_set_header X-Auth-Request-Access-Token $auth_token;",
			"auth_request_set $auth_cookie $upstream_http_set_cookie;",
			"add_header Set-Cookie $auth_cookie always;",
			"proxy_ssl_server_name on;",
			"proxy_ssl_name $host;",
			"proxy_ssl_verify on;",
			"proxy_ssl_trusted_certificate <front-ca-path>;",
		},
	}
	// nginx refuses a 16k proxy_buffer_size next to the default 4k
	// proxy_buffers, so the table's buffer row names both lines.
	// The subrequest carries the session cookie and its answer the token,
	// so a plain HTTP hop needs a network of its own.
	holds(t, "the outer proxy section", sec, "in clear", "a network that only the front and the cluster share")
	holds(t, "the buffer row", tableRow(t, sec, "| The 16k buffer |"), "`proxy_buffer_size 16k`", "`proxy_buffers 4 16k`")
	if len(locations) != len(want) {
		t.Errorf("the nginx block has %d locations, want the sign-in subrequest's and /", len(locations))
	}
	for location, lines := range want {
		got, ok := locations[location]
		if !ok {
			t.Errorf("the nginx block has no %q", location)
			continue
		}
		for _, line := range lines {
			if !slices.Contains(got, line) {
				t.Errorf("%s does not hold the line %q", location, line)
			}
		}
	}
}

func TestRunbookOuterProxyChecks(t *testing.T) {
	sec := section(t, readDoc(t, "docs", "runbook.md"), outerProxyHeading)
	i := strings.Index(sec, "| Check |")
	if i < 0 {
		t.Fatal("the outer proxy section has no checks table")
	}
	checks := sec[i:]
	holds(t, "the outer proxy checks", checks,
		"grep -c 'nginx.ingress.kubernetes.io/auth-'", "`0`", "`3`", "ingress.auth.url is required",
		"`1/1 Running`", "302", "private window", "403", "a minute", "forged", "`200`",
		"port-forward", "`401`", "`absent`", "issuer", "audience")
	// A 401 to the forged request through the proxy means the forged value
	// reached the service, so the page must call it a failure.
	holds(t, "the outer proxy checks", checks, "a `401` there is a failure")
	for _, c := range []struct {
		row   string
		holds []string
		lacks string
	}{
		{"| 8. A forged header", []string{"`200`"}, "`401`"},
		{"| 9. Past the proxy", []string{"`401`", "`absent`"}, "`200`"},
	} {
		expected := strings.Split(tableRow(t, checks, c.row), " | ")[1]
		holds(t, c.row+"'s expected result", expected, c.holds...)
		if strings.Contains(expected, c.lacks) {
			t.Errorf("%s's expected result holds %s: %q", c.row, c.lacks, expected)
		}
	}
}

func TestTroubleshootingTells403Apart(t *testing.T) {
	sec := section(t, readDoc(t, "docs", "troubleshooting.md"), "### 403 Forbidden at sign-in")
	holds(t, "the 403 note", sec, "before any sign-in page", "after you typed your credentials",
		"ingress controller's log", "oauth2-proxy's log", "email_domains", "Keycloak client", "User refused")
	before := tableRow(t, sec, "- Shown before any sign-in page")
	controller, proxy := strings.Index(before, "ingress controller's log"), strings.Index(before, "oauth2-proxy's log")
	if controller < 0 || proxy < 0 || controller > proxy {
		t.Errorf("a 403 before any sign-in page reads the ingress controller's log first, then oauth2-proxy's: %q", before)
	}
}

func TestHelmPageListsTheSignInSwitch(t *testing.T) {
	helm := readDoc(t, "docs", "helm.md")
	values := section(t, helm, "## Values")
	holds(t, "the values table", values,
		"| `ingress.auth.enabled` | `true` |",
		"| `ingress.auth.url` | required while sign-in is on |",
		"| `ingress.auth.signin` | required while sign-in is on |",
		"`enabled: no`", "`\"false\"`", "| `nameOverride` | empty |")
	holds(t, "the Helm page", helm,
		"the chart `sealift-import`", "oci://ghcr.io/morgankryze/charts/sealift-import")
	holds(t, "the ingress section", section(t, helm, "## The ingress and the network policy"),
		"ingress.auth.enabled", "(runbook.md#sign-in-at-a-proxy-outside-the-cluster)")
	notes, err := filepath.Glob(filepath.Join("..", "charts", "*", "templates", "NOTES.txt"))
	if err != nil || len(notes) == 0 {
		t.Fatalf("no NOTES.txt: %v", err)
	}
	var paragraph string
	for _, line := range strings.Split(readDoc(t, strings.TrimPrefix(notes[0], "../")), "\n") {
		if strings.HasPrefix(line, "Sign-in: ") {
			paragraph = regexp.MustCompile(`{{[^}]*}}`).ReplaceAllString(line, "X-Auth-Request-Access-Token")
		}
	}
	if paragraph == "" {
		t.Fatal("the notes have no sign-in paragraph")
	}
	holds(t, "the notes section", section(t, helm, "## The install notes"), paragraph)
}

func TestSecurityNamesTheSignInSwitch(t *testing.T) {
	sec := readDoc(t, "SECURITY.md")
	holds(t, "the guarantees", section(t, sec, "## What sealift guarantees"),
		"unless `ingress.auth.enabled` is false")
	holds(t, "the limits", section(t, sec, "## What it does not"),
		"With `ingress.auth.enabled: false`, the proxy in front of the cluster sets the header and decides its value: "+
			"a proxy that does not replace it on every request lets the client choose the token.")
	holds(t, "the limits", section(t, sec, "## What it does not"),
		"in clear", "a network that only that proxy and the cluster share", "`proxy_ssl_`",
		"every host under the cookie domain", "replay it to the import")
}

// TestDocsRunNoHelmCommandOnTheOldChart reads the three import docs for a
// helm pull, push or package on the old chart, which stays at 0.12.0.
func TestDocsRunNoHelmCommandOnTheOldChart(t *testing.T) {
	helmCommand := regexp.MustCompile(`helm (pull|push|package)\b`)
	for _, name := range []string{"runbook.md", "helm.md", "deployment.md"} {
		for i, line := range strings.Split(readDoc(t, "docs", name), "\n") {
			if helmCommand.MatchString(line) && (oldChartPath.MatchString(line) || oldChartTgz.MatchString(line)) {
				t.Errorf("%s:%d runs helm on the old chart: %s", name, i+1, line)
			}
		}
	}
}

// TestTroubleshootingGivesTheSettingsReadFixes pins the fix for each cause
// the import names when a settings file cannot be read.
func TestTroubleshootingGivesTheSettingsReadFixes(t *testing.T) {
	doc := readDoc(t, "docs", "troubleshooting.md")
	holds(t, "the permission section", section(t, doc, "### cannot be read: permission denied for uid 10000 gid 2000"),
		"`nexus.passwordFile`", "`settings file`",
		"sudo chown -R root:2000 import", "sudo chmod 750 import", "sudo chmod 640 import/*", "`fsGroup: 2000`")
	holds(t, "the directory section", section(t, doc, "### cannot be read: it is a directory"),
		"remove the directory on the host, copy the file to that path")
}

// TestDocsNameNoUnpublishedImportChart reads the import docs for a
// sealift-import archive older than 0.13.0, the first release of that name.
func TestDocsNameNoUnpublishedImportChart(t *testing.T) {
	unpublished := regexp.MustCompile(`\bsealift-import-0\.([0-9]|1[0-2])\.[0-9]+\.tgz`)
	for _, name := range []string{"runbook.md", "helm.md", "deployment.md", "troubleshooting.md"} {
		for i, line := range strings.Split(readDoc(t, "docs", name), "\n") {
			if m := unpublished.FindString(line); m != "" {
				t.Errorf("%s:%d names %s, a chart never published", name, i+1, m)
			}
		}
	}
}

func TestRunbookNamesTheReleaseSealiftImport(t *testing.T) {
	oldObject := regexp.MustCompile(`(deploy/sealift|svc/sealift|endpoints sealift|ingress sealift)([^-\w]|$)|\bsealift\.<namespace>\.svc`)
	runbook := readDoc(t, "docs", "runbook.md")
	for i, line := range strings.Split(runbook, "\n") {
		// The upgrade from the sealift chart names the Deployment that release kept.
		if strings.Contains(line, "in place of `deploy/sealift-import`") {
			continue
		}
		if m := oldObject.FindString(line); m != "" {
			t.Errorf("runbook.md:%d names %q, where a new install names sealift-import", i+1, m)
		}
	}
	// A release upgraded from the sealift chart keeps its old names.
	holds(t, "the runbook", runbook, "keeps the name `sealift`")
}

func TestUpgradeFromTheSealiftChartSetsTheOverrideFirst(t *testing.T) {
	sec := section(t, section(t, readDoc(t, "docs", "runbook.md"), "## Upgrades"), "### From the sealift chart")
	override, chart := strings.Index(sec, "nameOverride: sealift"), strings.Index(sec, "chart: sealift-import")
	if override < 0 || chart < 0 || override > chart {
		t.Errorf("the upgrade sets nameOverride: sealift at %d and chart: sealift-import at %d, want the override first", override, chart)
	}
	holds(t, "the upgrade from the sealift chart", sec,
		"to create or to delete", "targetRevision",
		// The Application's name is the release's name, so replacing it by
		// the example named sealift-import renders a new empty claim.
		"Keep the Application's name `sealift`", "a new empty claim",
		// The recovery when the override was missed.
		"resync", "by hand", "holds no import",
		// The backup and the check run on the Deployment the release kept.
		"on `deploy/sealift` in place of `deploy/sealift-import`")
}

func TestChangelogMarksTheRenameBreaking(t *testing.T) {
	release := section(t, readDoc(t, "CHANGELOG.md"), "## [0.13.0] - 2026-12-10")
	holds(t, "the 0.13.0 Changed section", section(t, release, "### Changed"),
		"oci://ghcr.io/morgankryze/charts/sealift-import", "nameOverride: sealift", "breaking",
		"`chart:`", "`targetRevision`", "keeps its name `sealift`", "empty claim",
		"Never replace the old Application with the new example named `sealift-import`")
	// Only an unquoted no, off or n reads as false besides false itself.
	holds(t, "the 0.13.0 Added section", section(t, release, "### Added"),
		"A null `enabled` reads as true", "`no`, `off` or `n`",
		// What the install notes print with sign-in off.
		"The install notes then say", "16k")
	if oldChartPath.MatchString(release) {
		t.Error("the Unreleased section names the old chart path or address")
	}
}
