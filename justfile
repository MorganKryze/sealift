# List recipes.
default:
    @just --list

# Link the versioned pre-commit hook into .git/hooks.
hooks:
    ln -sf ../../githooks/pre-commit .git/hooks/pre-commit

# Run what CI runs: formatting, vet, lint, go mod tidy, race tests.
check: fmt-check vet lint tidy-check test vulncheck

fmt-check:
    test -z "$(gofmt -l .)"

vet:
    go vet ./...

lint:
    golangci-lint run ./...

# Fail when go mod tidy would change go.mod or go.sum; writes neither.
tidy-check:
    go mod tidy -diff

vulncheck:
    go run golang.org/x/vuln/cmd/govulncheck@v1.9.0 ./...

test:
    go test -race ./...

bench:
    go test -run '^$' -bench . -benchmem ./...

# Regenerate the Go servers and the web client from api/openapi.yaml and api/import.yaml.
generate:
    go run github.com/oapi-codegen/oapi-codegen/v2/cmd/oapi-codegen@v2.8.0 --config api/oapi-codegen.yaml api/openapi.yaml
    go run github.com/oapi-codegen/oapi-codegen/v2/cmd/oapi-codegen@v2.8.0 --config api/oapi-codegen-import.yaml api/import.yaml
    pnpm -C web run generate

# Run tests behind the integration tag: skip cleanly where pnpm or Trivy is absent.
integration:
    go test -tags integration -race ./...

# Build the exporter (sealift:dev) and the importer (sealift-import:dev) for the host's own architecture and load both into the local daemon.
image:
    docker buildx build --load -t sealift:dev .
    docker buildx build --load --target importer -t sealift-import:dev .

# Build both images for both published platforms without loading, to check the Dockerfile cross-builds.
image-check:
    docker buildx build --platform linux/amd64,linux/arm64 .
    docker buildx build --platform linux/amd64,linux/arm64 --target importer .

# Run the end-to-end test: publish the archive to Verdaccio, then pnpm install against it.
e2e:
    docker compose -f test/e2e/docker-compose.yml up --abort-on-container-exit --exit-code-from test
    docker compose -f test/e2e/docker-compose.yml down --volumes

# Run the web app's dev server.
web-dev:
    pnpm -C web run dev

# Run what CI runs on the web app: typecheck, lint, test.
web-check:
    pnpm -C web run typecheck
    pnpm -C web run lint
    pnpm -C web run test

# Check the links and anchors of every Markdown page.
docs:
    node --test scripts/check-docs.test.mjs
    node scripts/check-docs.mjs

# Build the web app for production.
web-build:
    pnpm -C web run build

# Lint the Helm chart and run its render tests; they fail instead of skipping without helm.
chart:
    helm lint --strict charts/sealift-import -f charts/testdata/values.yaml
    SEALIFT_CHART=1 go test -count=1 ./charts/
