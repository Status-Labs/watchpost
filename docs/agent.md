# Watchpost agent

`watchpost-agent` runs on your server, checks what's installed against Watchpost, and posts new issues to Meown, Slack or a webhook. It's one small program with no database. Each run does one check and exits, so a timer or cron runs it.

An AI model can also explain each message and say what to fix first. That's [optional](#ai-mode), and off by default.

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
| `mode` | `direct` (default) posts what Watchpost finds, with no AI. `ai` also has a model explain it, see [AI mode](#ai-mode) |
| `weekly_summary` | A day and time, such as `"monday 09:00"`, to post everything still open, or that nothing is. In the server's time zone, at the first run after that. Off by default |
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

## AI mode

A model looks up new issues through Watchpost's [MCP server](https://watchpost.now/docs), then writes one message that says what to fix first and why:

```json
{
  "mode": "ai",
  "ai": { "provider": "openrouter", "key_env": "OPENROUTER_API_KEY" }
}
```

| `provider` | Signs in with | Default `model` |
| --- | --- | --- |
| `openrouter` | An [OpenRouter](https://openrouter.ai/settings/keys) API key | `anthropic/claude-opus-5.6`. Any OpenRouter model that supports tools works |
| `claude-api` | A [Claude API](https://platform.claude.com/settings/keys) key | `claude-opus-5-6` |
| `claude-code` | [Claude Code](https://code.claude.com/docs/en/setup), installed and signed in by you | Claude Code's own |
| `opencode` | [OpenCode](https://opencode.ai), installed and signed in by you | OpenCode's own. Set it as `provider/model` |

API keys come from `key_env` or `key_file`, never the settings file. For `claude-code` and `opencode`, set `command` to the program's full path if it isn't on the service's `PATH`.

**What the AI can't do**

- **Hide an issue.** Issues are found without it, and every package is in the message, whether the AI mentions it or not.
- **Stop an alert.** If it fails, the plain message is posted with a note.
- **Change the facts.** Severities, versions, suggested updates and links come from Watchpost. Links in the AI's own text are removed.
- **Touch your server.** Its only tools are Watchpost's three read-only lookups. Advisories are written by strangers and could try to trick it, so read its reasons as advice.

**What it's sent:** the names and versions of affected packages, their advisories, and names from `watch_names` that matched. App names, file paths and secrets stay on your machine. On OpenRouter, only companies that don't collect prompts are used. Claude Opus 5.6 keeps prompts for 30 days.

**What it costs:** it runs only when there's something to post, so most hourly runs use no AI. Set a spending limit on the key.

**Claude subscriptions.** `claude-code` starts your own copy of Claude Code, which uses your own sign-in. For a server, [`claude setup-token`](https://code.claude.com/docs/en/authentication) creates a token to put in `CLAUDE_CODE_OAUTH_TOKEN`. Plans are meant for [ordinary, individual use](https://code.claude.com/docs/en/legal-and-compliance), and Anthropic's terms don't say whether a server that's always on counts. An API key is the clear choice there, and [some plans include API credits](https://platform.claude.com/docs/en/about-claude/api-credits-for-subscribers).

A service with `DynamicUser` or `ProtectHome` can't read a sign-in saved in your home folder. Use a token, or run it as a user that's signed in.

## Try it

```sh
watchpost-agent -config /etc/watchpost-agent.json -dry-run      # prints everything, posts nothing
watchpost-agent -config /etc/watchpost-agent.json -test-alert   # posts a test message
watchpost-agent -config /etc/watchpost-agent.json -summary      # posts everything still open now
```

`-dry-run` shows the plain messages. To see what the AI writes without posting it, use `-summary -dry-run`.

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
- **In AI mode:** one message for everything new in that run.
- **Every week,** if `weekly_summary` is set: everything still open.
- **Problems:** a warning after 3 runs in a row with errors, and a note when it recovers. The log has the details.

Plain messages leave out advisory descriptions, because anyone can file an advisory and AI assistants may read your chat.

If a destination is down, its messages are sent on the next run. The agent can't tell you that the server itself is down; use an uptime monitor for that.
