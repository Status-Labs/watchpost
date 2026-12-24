# Self-hosting

Watchpost is one small container plus a Postgres database. This guide sets it up on a single server (VPS) with Docker Compose. The same image runs on any container platform; see "Cloud platforms".

## What runs

- **app**: the web app, MCP server and scheduled jobs, in one Go binary.
- **migrate**: applies database migrations before each new version starts, then exits.
- **caddy**: HTTPS certificates, compression and per-IP rate limits. It keeps no access logs.
- **Postgres**: hosted separately. We use PlanetScale Postgres; any Postgres 15 or later works.

## Set up a server

You need a Linux server with [Docker Engine and the Compose plugin](https://docs.docker.com/engine/install/), ports 80 and 443 open, and a domain whose DNS points at it. Put the server in the same region as the database.

1. **Database.** Create a PlanetScale **Postgres** database (not MySQL), then two sets of credentials:
   - The default `postgres` role, for migrations, with port 5432: `DATABASE_URL_UNPOOLED`.
   - A new role with only `pg_read_all_data` and `pg_write_all_data`, for the app, with port 6432: `DATABASE_URL`. The app container never sees the admin login, so a break-in there can't change the schema.

   Usernames look like `name.abc123`. Percent-encode any special characters in the username or password, such as `|` as `%7C`.
2. **Files.** Clone the repo on the server, then:
   ```sh
   cd watchpost/deploy
   cp .env.example .env && chmod 600 .env   # then fill it in
   ```
3. **Start.**
   ```sh
   docker compose pull && docker compose up -d
   ```
   To build the images on the server instead, for example from a fork, run `docker compose up -d --build`.
4. **Check.** `docker compose ps` shows `app` as healthy, and `docker compose logs app` shows `job done` for `sync-osv` and `sync-kev` within a minute or so. The first runs import the last 7 days of OSV data, 500 records per run.

## Try a branch before merging

Published images come only from `main`. To run any other checkout on a server, build it on your machine and send it over SSH:

```sh
deploy/ship.sh user@server
```

The server needs only Docker, and the user must be able to run it. The first run creates `~/watchpost/.env` there for you to fill in; run it again to deploy, and again after each change. Later, `docker compose pull && docker compose up -d` in `~/watchpost` switches to the published images.

## Settings

| Var | Value |
| --- | --- |
| `SITE_ADDRESS` | The domain Caddy serves |
| `SITE_URL` | The same site as a URL. Feeds, sitemaps and OAuth depend on it |
| `DATABASE_URL` | Postgres connection for the app; a pooler is fine |
| `DATABASE_URL_UNPOOLED` | Direct connection for migrations. Defaults to `DATABASE_URL` |
| `SITE_NAME`, `SOURCE_URL` | Optional: your name for the site, and your fork |
| `SCHEDULER` | `off` stops the app running its own jobs |
| `CRON_SECRET` | Turns on `/api/cron/*` for an outside scheduler. At least 32 characters |

## Upgrade

```sh
cd watchpost && git pull && cd deploy
docker compose pull && docker compose up -d
```

Migrations run first, and Caddy holds requests for the few seconds the app takes to restart. To pin or roll back a version, set `WATCHPOST_IMAGE` in `.env` to a `sha-<commit>` tag. Rolling back doesn't undo migrations.

## Scheduled jobs

| Job | When (UTC) |
| --- | --- |
| `sync-osv` | Every 15 minutes, at :02, :17, :32 and :47 |
| `sync-kev` | Hourly, at :07 |
| `cleanup` | Daily, at 04:10 |

They run inside the app, which also catches up when it starts. A lease in the database keeps several instances from running the same job at once. To see the last sync: `select source, last_success_at, last_error from sync_state`.

## Rate limits

Set per IP in `deploy/caddy/Caddyfile`. Rebuild the caddy image after changing them.

| Path | Method | Limit per IP |
| --- | --- | --- |
| `/oauth/register`, `/connect/approve` | POST | 10 per hour each |
| `/key` | POST | 5 per hour |
| `/oauth/token`, `/oauth/revoke` | POST | 60 per hour |
| `/api/mcp`, `/api/check` | POST | 300 per hour |
| Pages, feeds and JSON | GET | 240 per minute |

If you put a CDN or load balancer in front of Caddy, set Caddy's `trusted_proxies`; otherwise every visitor shares the proxy's IP and its limits.

## Backups

PlanetScale takes backups itself; check the schedule and retention on your plan. Losing the vulnerability data is harmless, since the syncs rebuild it. Workspaces can't be rebuilt, but people can report a stack again in seconds.

## Cloud platforms

Any platform that runs containers works (Cloud Run, Fly.io, ECS, Azure Container Apps, Kubernetes):

- Run `ghcr.io/status-labs/watchpost` with the settings above. It listens on `ADDR`, `:3000` by default; `/healthz` is the health check.
- Run the same image with the argument `migrate` as a release step before each deploy.
- The app keeps no local state, so you can run several instances.
- If the platform stops idle instances, set `SCHEDULER=off` and have its scheduler call `GET /api/cron/<job>` with `Authorization: Bearer $CRON_SECRET`.
- Replace Caddy with the platform's TLS and firewall, and recreate the rate limits above there. Without them, scripts can fill the database through the open sign-in endpoints.
