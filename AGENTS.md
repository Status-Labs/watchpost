# AGENTS.md

Watchpost: CVE alerts for your tech stack, reported by your AI assistant over MCP. Hosted at `watchpost.now`.

This is a guide for contributors and coding agents. Read `PLAN.md` for what we're building and why.

## Stack

| Area            | Choice                                                        |
| --------------- | ------------------------------------------------------------- |
| Language        | Go (tools pinned in `mise.toml`)                              |
| Web             | `net/http`, templ (server-rendered HTML), htmx, Tailwind CSS  |
| Browser code    | A few plain JavaScript modules. No npm packages, no build step |
| Database        | Postgres (PlanetScale in production), pgx, sqlc, goose        |
| Background work | Jobs inside the server (`internal/jobs`)                      |
| MCP server      | `/api/mcp`, using the official Go SDK                         |
| Hosting         | Docker Compose behind Caddy (`deploy/`)                       |
| CI              | GitHub Actions                                                |
| Task runner     | just (`justfile`)                                             |

Self-hosting and deploys: `docs/self-hosting.md`.

## Commands

- `just dev`: start Postgres (Docker), migrate, and run the app.
- `just job sync-osv`: run one job against the dev server.
- `just generate` after changing `.sql` or `.templ` files, and `just css` after changing classes. Commit the generated files.
- `just check`: generated code, formatting, vet, unit tests and build. CI runs the same.

## Layout

- `cmd/watchpost`: the binary: `serve`, `migrate` and `healthcheck`.
- `cmd/watchpost-agent`, `internal/agent`: a separate program people run on their own servers. It checks installed packages through `/api/check` and posts to Meown, Slack or a webhook. An optional AI mode explains them; it must never decide what gets posted. Standard library and `internal/text` only: no database code or new dependencies.
- `internal/server`: wires everything together; security headers.
- `internal/db`: migrations, sqlc queries and the connection pool. The app connects through a transaction pooler, so never rely on session state: no session advisory locks, temp tables or `SET`.
- `internal/osv`, `internal/kev`: the OSV and CISA KEV syncs.
- `internal/vulns`: the list query, filters, single lookups and the cache.
- `internal/catalog`: ecosystems, and keyword rules for the category filter.
- `internal/stacks`: package validation and stateless checks. `internal/workspace`: saved stacks and alerts.
- `internal/auth`: the OAuth server for MCP apps, tokens, `/connect` and `/key`.
- `internal/mcpserver`: MCP tools. `/api/mcp` has no sign-in and stores nothing; `/api/mcp/workspace` is signed in and keeps stacks.
- `internal/web`: pages, feeds, markdown and the JSON API.
- `internal/assets`: styles, fonts and browser JavaScript. `static/js/lockfiles.js` parses lockfiles for `/check` in the browser, so dropped files never leave the visitor's machine. `static/js/theme.js` sets the light or dark theme before first paint.
- `internal/text`: cleaning and escaping untrusted text.

## Rules that matter for every PR

**Privacy.** We store which software people run, so a leak would be a list of targets.
- Never collect personal info: no emails, names or accounts.
- Store only ecosystem, package name and version for stack items.
- Store only hashes of tokens and keys.

**Untrusted input.**
- Validate all MCP and API input, and cap sizes.
- CVE text from OSV and CISA is untrusted, and MCP clients may have a shell. Render it as plain text, never with `templ.Raw` or `innerHTML`. Escape it in RSS and markdown (`internal/text`). MCP tools return structured fields; free text only from `get_vuln`, sanitized and labeled untrusted.
- Pass values to SQL as parameters, through sqlc where possible. Never put them in the query text.
- The CSP allows only our own scripts and styles: no inline scripts, event handlers or `style` attributes.
- The server never makes requests to user-supplied URLs. Only `watchpost-agent` does, from the user's own machine.

**Tokens and caching.**
- No secret in a URL, a log line or a tool response. Tokens are stored as hashes only.
- Never put workspace data in `ttlcache` or send it with `httpx.PublicCache`. Private routes use `httpx.Private`.
- `/api/mcp` authenticates with `Authorization: Bearer` only, never cookies.

**Secrets.** Secrets live only in env vars (see `.env.example`). Nothing is specific to our deployment: domain, site name and limits are all settings.

**Tests.**
- Unit tests cover the critical paths: auth, validation, escaping, record parsing, sync checkpoints and lockfiles. They need no database or network.
- Never call OSV, CISA or other outside services in tests. Use recorded responses in `fixtures/`.
- Go tests are `*_test.go` next to the code; browser JavaScript tests are in `internal/assets/jstest/`.
- End-to-end tests are planned. Until then, check SQL and sign-in changes by hand against local Postgres.

**UI.** Pages work at phone width (390px) and on desktop, meet WCAG AA contrast, and work with a keyboard. They also work without JavaScript; htmx only makes them faster. Colors come from the tokens in `styles.css`, never raw values, so check both themes.

## Workflow

- Branch off `main` (`feat/…`, `fix/…`, `docs/…`, `chore/…`) and open a PR. Nobody pushes to `main` directly.
- Run the full check before opening a PR.
- Report security issues privately, as described in `SECURITY.md`. Never use public issues.
