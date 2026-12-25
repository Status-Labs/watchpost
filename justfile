set dotenv-load

default:
    @just --list

# Start the local Postgres
db-up:
    docker compose up -d --wait postgres

# Apply database migrations
db-migrate:
    go run ./cmd/watchpost migrate

# Regenerate query and template code after changing .sql or .templ files
generate:
    sqlc generate
    templ generate -log-level error

# Build the stylesheet
css:
    tailwindcss -i internal/assets/styles.css -o internal/assets/static/app.css --minify

# Start Postgres, migrate, and run the app at http://localhost:3000
dev: db-up db-migrate generate css
    go run ./cmd/watchpost serve

# Unit tests, Go and browser JavaScript
test:
    go test -race ./...
    node --test "internal/assets/jstest/*.test.js"

# Everything CI runs
check: generate css
    test -z "$(gofmt -l cmd internal)"
    go vet ./...
    just test
    go build -o bin/watchpost ./cmd/watchpost
    go build -o bin/watchpost-agent ./cmd/watchpost-agent

# Build the agent's downloads into dist/, e.g. `just agent-release v0.1.0`
agent-release version:
    #!/usr/bin/env bash
    set -euo pipefail
    rm -rf dist && mkdir dist
    for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64; do
        CGO_ENABLED=0 GOOS=${target%/*} GOARCH=${target#*/} go build -trimpath -ldflags="-s -w -X main.version={{version}}" \
            -o "dist/watchpost-agent-${target/\//-}" ./cmd/watchpost-agent
    done
    cd dist && sha256sum * > SHA256SUMS

# Run one job against the dev server, e.g. `just job sync-osv`
job name:
    curl -fsS -H "Authorization: Bearer $CRON_SECRET" http://localhost:3000/api/cron/{{name}}
    @echo
