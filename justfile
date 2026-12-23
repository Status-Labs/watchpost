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

# Run one job against the dev server, e.g. `just job sync-osv`
job name:
    curl -fsS -H "Authorization: Bearer $CRON_SECRET" http://localhost:3000/api/cron/{{name}}
    @echo
