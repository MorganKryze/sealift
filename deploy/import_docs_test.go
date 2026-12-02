package deploy

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

var (
	exporterRef   = regexp.MustCompile(`ghcr\.io/morgankryze/sealift[:@]`)
	exporterRepo  = regexp.MustCompile("image\\.repository.*`ghcr\\.io/morgankryze/sealift`")
	runsNode      = regexp.MustCompile(`\bnode\s+(-|\S+\.m?js)`)
	publishedName = regexp.MustCompile(`published\.mjs`)
)

// importDocProblems lists the lines of an import doc that send the import
// role to the exporter image, run Node, or name the removed script. In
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
	if p := importDocProblems("deployment.md", "## Compose\n    image: ghcr.io/morgankryze/sealift:0.9.0"); len(p) != 0 {
		t.Errorf("the exporter's own compose flagged: %v", p)
	}
}
