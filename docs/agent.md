# Watchpost agent

`watchpost-agent` runs on your server, checks what's installed against Watchpost, and posts new issues to Meown, Slack or a webhook. It's one small program with no database. Each run does one check and exits, so a timer or cron runs it.

It sends package names and versions to Watchpost, which stores nothing and asks [OSV.dev](https://osv.dev) which ones have known vulnerabilities. App names, file paths and secrets stay on your machine. To keep the package list off `watchpost.now` too, [host your own copy](self-hosting.md).

## Install

Download it for Linux or macOS from [Releases](https://github.com/Status-Labs/watchpost/releases), and check it against `SHA256SUMS`. Or build it with Go:

```sh
go install github.com/Status-Labs/watchpost/cmd/watchpost-agent@latest
```

## Configure

Create `/etc/watchpost-agent.json`:

```json
{
  "apps": [
    { "name": "api", "files": ["/srv/api/bin/api"] },
    { "name": "shop", "files": ["/srv/shop/package-lock.json", "/srv/shop/requirements.txt"] }
  ],
  "watch_names": ["linux kernel", "openssh"],
  "destinations": [
    { "type": "slack", "url_env": "SLACK_WEBHOOK_URL" }
  ]
}
```

| Setting | What it does |
| --- | --- |
| `apps` | What to check. `name` appears in messages; `files` say what the app is made of |
| `watch_names` | Software without version data, such as system packages. New entries in CISA's known exploited list that mention the name are posted, and you check whether they affect you |
| `destinations` | Where to post. Any mix, see below |
| `min_severity` | `critical`, `high`, `medium` (default) or `low`. Unscored and known exploited issues are always posted |
| `ignore` | Advisory or CVE IDs never to post, such as `["CVE-2026-1234"]` |
| `watchpost_url` | Your own Watchpost. Default: `https://watchpost.now` |
| `state_file` | Where to remember what was posted. Default: systemd's state directory, or `~/.local/state/watchpost-agent/state.json` |

**Files** are recognized by how their name ends:

- A program built with Go: the most accurate, since it lists exactly what was built in, including the Go version
- `go.mod`: its Go version is a minimum, so an app built with a newer Go can get alerts that don't apply
- `Cargo.lock`, `package-lock.json`, `npm-shrinkwrap.json`
- `requirements.txt` with exact versions, as `pip freeze` writes it
- `packages.txt`: your own list, one `ecosystem name version` per line, such as `npm lodash 4.17.21`. Ecosystems are spelled as in OSV: `npm`, `PyPI`, `Go`, `crates.io`, `Maven`, `NuGet`, `Packagist`, `RubyGems`, `Hex`, `Pub`, `GitHub Actions`, `Hackage`, `CRAN`, `SwiftURL`

## Destinations

Secrets come from an environment variable (`…_env`) or a file (`…_file`), never the settings file. Give each destination a `name` if two have the same type.

**Meown.** Create a bot, add it to a channel, and find the channel's ID with `meown ls`:

```sh
meown bot create <workspace> watchpost -name Watchpost   # shows the token once
meown bot add watchpost '#security'
```
```json
{ "type": "meown", "server": "https://chat.example.com", "channel_id": 12, "token_env": "MEOWN_TOKEN" }
```

**Slack.** Create an [incoming webhook](https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks/). Its URL is a secret:

```json
{ "type": "slack", "url_env": "SLACK_WEBHOOK_URL" }
```

**Webhook.** Posts JSON to any URL. Use `url_env` or `url_file` if the URL is secret. `secret_env` or `secret_file` is optional and signs each request:

```json
{ "type": "webhook", "url": "https://example.com/hooks/watchpost", "secret_env": "WEBHOOK_SECRET" }
```

The body has `id`, `type` (`alert`, `summary`, `warning`, `recovered` or `test`), `text` and `advisories`. The same alert always has the same `id`, so you can drop repeats. Any 2xx answer counts as received. To verify a request, compute HMAC-SHA256 of `<X-Watchpost-Timestamp>.<raw body>` with your secret, and compare `v1=<hex>` with `X-Watchpost-Signature`. Reject old timestamps.

URLs must use HTTPS, except to the same machine.

## Try it

```sh
watchpost-agent -config /etc/watchpost-agent.json -dry-run      # prints everything, posts nothing
watchpost-agent -config /etc/watchpost-agent.json -test-alert   # posts a test message
```

## Run it every hour

With systemd, put the secrets in `/etc/watchpost-agent.env` (`chmod 600`), then create these two files and run `systemctl enable --now watchpost-agent.timer`:

```ini
# /etc/systemd/system/watchpost-agent.service
[Unit]
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/bin/watchpost-agent
EnvironmentFile=/etc/watchpost-agent.env
DynamicUser=yes
StateDirectory=watchpost-agent
StateDirectoryMode=0700
ProtectHome=yes
NoNewPrivileges=yes
```
```ini
# /etc/systemd/system/watchpost-agent.timer
[Timer]
OnCalendar=hourly
RandomizedDelaySec=10m
Persistent=yes

[Install]
WantedBy=timers.target
```

`DynamicUser` runs it as an unprivileged user, so the files in `apps` must be readable by everyone.

With cron, use `_file` settings for secrets:

```
17 * * * *  /usr/local/bin/watchpost-agent -config ~/.config/watchpost-agent.json 2>> ~/watchpost-agent.log
```

## What it posts

- **First run:** one summary of what's open, or a note that nothing is.
- **After that:** a message per new advisory, once per app and package. It's posted again only if it becomes known exploited. More than 10 new at once become one summary.
- **Problems:** a warning after 3 runs in a row with errors, and a note when it recovers. The log has the details.

Messages leave out advisory descriptions, because anyone can file an advisory and AI assistants may read your chat.

If a destination is down, its messages are sent on the next run. The agent can't tell you that the server itself is down; use an uptime monitor for that.
