# Discord Scam & Spam Detection Bot

A self-hosted Discord bot built with `discord.py` 2.x that automatically detects and acts on phishing links, scam messages, and rapid spam. Moderators receive interactive alert embeds with one-click action buttons. All configuration is persisted in a local SQLite database.

---

# [TRY THE BOT](https://discord.com/oauth2/authorize?client_id=1540368324540760194)
---
## Features

- **Phishing & scam detection** — typosquatting of major brands (Discord, Steam, …), severe scam phrases (free Nitro, QR-code login, token grabbers), and conditional keyword + URL combos.
- **Spam protection** — configurable message-rate threshold per user per guild.
- **Auto-moderation** — optional auto-delete of flagged messages and auto-timeout of offenders.
- **Moderator alerts** — rich embeds posted to a log channel with Kick / Ban / Timeout 24 h / Dismiss buttons.
- **Per-guild configuration** — custom domain blocklist, keyword blocklist, and domain allowlist via slash commands.
- **Incident statistics** — `/stats` shows total flags, top reasons, and top offending accounts.
- **Zero-downtime schema upgrades** — migration system applies DB changes automatically on startup.

---

## Requirements

- Python 3.10 or newer
- A Discord bot application with **Message Content Intent** and **Server Members Intent** enabled

---

## Installation

```bash
# 1. Clone the repository
git clone https://github.com/Vaiskiainen/scamDetect
cd scamDetect

# 2. Install dependencies
pip install -r requirements.txt

# 3. Create your environment file
cp .env.example .env
#    Open .env and set DISCORD_TOKEN to your bot token.
```

---

## Discord Developer Portal setup

1. Open the [Discord Developer Portal](https://discord.com/developers/applications) and create a new application.
2. Under the **Bot** tab:
   - Copy your bot token and paste it into `.env` as `DISCORD_TOKEN`.
   - Enable **Server Members Intent** and **Message Content Intent** under *Privileged Gateway Intents*.
3. Under **OAuth2 → URL Generator**, select scopes `bot` and `applications.commands`, then select these bot permissions:
   - Send Messages
   - Embed Links
   - Manage Messages
   - Moderate Members
   - Read Message History
4. Open the generated URL in a browser to invite the bot to your server.

---

## Running

```bash
python main.py
```

On first startup the bot will:
1. Create `bot_data.db` and apply the initial schema migration.
2. Load all cogs and sync application (slash) commands globally.
3. Log in and set its status to *Watching for scams*.

Stop the bot cleanly with `Ctrl+C` or by sending `SIGTERM` — the bot finishes in-flight work and closes the database before exiting.

---

## Environment variables

| Variable | Required | Default | Description |
|---|---|---|---|
| `DISCORD_TOKEN` | **yes** | — | Your Discord bot token. |
| `DB_PATH` | no | `bot_data.db` | Path to the SQLite database file. |
| `LOG_LEVEL` | no | `INFO` | Logging verbosity: `DEBUG`, `INFO`, `WARNING`, `ERROR`. |

---

## Slash commands

All commands require **Manage Server** permission.

### Setup

| Command | Description |
|---|---|
| `/setup <channel>` | Set the channel for moderation alert embeds. |

### Settings

| Command | Description |
|---|---|
| `/settings view` | Show current configuration. |
| `/settings set <key> <value>` | Update a setting (see keys below). |

Available setting keys:

| Key | Type | Description |
|---|---|---|
| `auto_delete` | `true`/`false` | Auto-delete flagged messages. |
| `timeout_duration` | integer (seconds) | Auto-timeout duration. `0` disables it. |
| `spam_threshold` | integer | Message count that triggers spam detection. |
| `spam_interval` | integer (seconds) | Time window for the spam threshold. |

### Blocklist

| Command | Description |
|---|---|
| `/blocklist add_domain <domain>` | Block a domain (e.g. `fakesteam.ru`). |
| `/blocklist remove_domain <domain>` | Unblock a domain. |
| `/blocklist list_domains` | List all blocked domains. |
| `/blocklist add_keyword <keyword>` | Block a keyword or phrase. |
| `/blocklist remove_keyword <keyword>` | Unblock a keyword. |
| `/blocklist list_keywords` | List all blocked keywords. |

### Allowlist

| Command | Description |
|---|---|
| `/allowlist add <domain>` | Allow a domain (bypasses brand-similarity checks). |
| `/allowlist remove <domain>` | Remove an allowed domain. |
| `/allowlist list` | List all allowed domains. |

### Statistics

| Command | Description |
|---|---|
| `/stats` | Show total flags, top flag reasons, and top offending accounts. |

---

## Project structure

```
scamDetect/
├── main.py               # Bot entry point — config, logging, startup, shutdown
├── database.py           # Async SQLite layer (aiosqlite) with schema migrations
├── detector.py           # Stateless scam/phishing detection logic
├── cogs/
│   ├── anti_scam.py      # Message listener, spam tracker, auto-mod, alert embeds
│   └── settings.py       # All slash commands for configuration
├── requirements.txt
└── .env.example
```

---

## How detection works

1. **Custom keyword blocklist** — substring match against guild-specific phrases.
2. **Custom domain blocklist** — exact or subdomain match blocks listed domains immediately.
3. **Built-in allowlist** — known-safe domains (discord.com, github.com, …) skip further checks.
4. **Typosquatting detection** — each domain part is compared to brand names (discord, steam, …) using Levenshtein distance ≤ 2.
5. **Severe scam patterns** — regex patterns always flagged regardless of URL presence (e.g. "free Nitro", "scan QR code").
6. **Conditional scam patterns** — regex patterns flagged only when a URL is also present (e.g. "free crypto", "verify your account").


AI was used for writing this readme (I'm very lazy)