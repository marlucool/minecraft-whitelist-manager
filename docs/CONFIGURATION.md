# Configuration

Every setting can be provided in three ways. In this order of precedence:

1. The process environment (systemd `EnvironmentFile`, Docker environment,
   PowerShell `$env:`).
2. A settings file passed with `--config PATH`, the `CONFIG_FILE` variable,
   or `config.env` next to `app.py`.
3. The built-in default.

Settings files use `KEY=value` lines. Comments start with `#`, an optional
`export ` prefix is accepted and values may be quoted. Copy
[`config.example.env`](../config.example.env) to get started.

The format is deliberately small, not a shell script:

- One `KEY=value` per line. A `#` starts a comment only at the start of a line,
  so a value may contain `#`.
- A value may be wrapped in matching single or double quotes; the quotes are
  removed. Everything else is taken literally, so backslashes and `\n` stay as
  they are written.
- A later line with the same key replaces the earlier one.
- Unknown keys are ignored, so the file can carry notes for other tools.

```bash
python app.py --config /etc/minecraft-whitelist-manager.env --check
```

## Required

| Variable | Default | Purpose |
|---|---|---|
| `SESSION_SECRET` | none | Random key that signs the session cookies. Generate with `python -c "import secrets; print(secrets.token_urlsafe(48))"`. The app refuses to start without it. |
| `RCON_PASSWORD` | none | The server's RCON password (`rcon.password` in `server.properties`). The app refuses to start without it. |

## Server connection

| Variable | Default | Purpose |
|---|---|---|
| `RCON_HOST` | `127.0.0.1` | Address of the Minecraft server. Use its LAN address when the server runs on another machine. Never expose RCON publicly. |
| `RCON_PORT` | `25575` | RCON port (`rcon.port` in `server.properties`). |
| `WHITELIST_FILE` | `whitelist.json` in the working directory, otherwise `/tank/minecraft/whitelist.json` | Absolute path to the server's `whitelist.json`, next to `server.properties`. The app only reads it; the server writes it. |

## Web app

| Variable | Default | Purpose |
|---|---|---|
| `APP_HOST` | `127.0.0.1` | Bind address. `0.0.0.0` listens on every interface. `::` enables IPv6 too. Any IP address is accepted, so the app can be bound to a single interface (for example the Tailscale address). |
| `APP_PORT` | `8765` | Listen port. |
| `COOKIE_SECURE` | `true` | Adds the `Secure` flag to the session cookie. Set `false` only for plain HTTP on a trusted LAN. The installers set `false` for LAN use. |
| `TLS_CERT` | empty | PEM certificate for HTTPS. Both `TLS_CERT` and `TLS_KEY` must be set to enable TLS. |
| `TLS_KEY` | empty | PEM private key for HTTPS. |
| `MAX_THREADS` | `32` | Maximum number of concurrent HTTP requests. |

Command-line flags override the file: `--host`, `--port`, `--config` and
`--check`.

## Server features

| Variable | Default | Purpose |
|---|---|---|
| `ENABLE_BEDROCK` | `1` | Set `0` to hide the Bedrock section on a server without Floodgate. |
| `ENABLE_JAVA` | `1` | Set `0` to hide the Java section on a Bedrock-only setup. |
| `FLOODGATE_USERNAME_PREFIX` | `.` | Must match `username-prefix` in `plugins/floodgate/config.yml`, otherwise names are not matched correctly. |

## Timing and storage

| Variable | Default | Purpose |
|---|---|---|
| `VERIFY_TIMEOUT_SECONDS` | `6` | How long to wait for `whitelist.json` to reflect a change before reporting a failure. |
| `RCON_LOCK_TIMEOUT_SECONDS` | `10` | How long a request waits for another whitelist change to finish. Later requests get a "try again" message instead of queueing forever. |
| `PENDING_FILE` | per platform | Where players that could not be whitelisted yet are saved. Linux: `/var/lib/minecraft-whitelist-manager/pending.json`, Windows: `%LOCALAPPDATA%\minecraft-whitelist-manager\pending.json`, macOS: `~/Library/Application Support/minecraft-whitelist-manager/pending.json`. |
| `PENDING_RETRY_SECONDS` | `20` | How often pending players are retried. |

The pending file contains gamertags. Keep it readable by the service account
only; it is written with mode 0600 on Linux and the Windows installer locks
the folder down with an ACL.

## Access control

| Variable | Default | Purpose |
|---|---|---|
| `ALLOWED_HOSTS` | empty | Comma-separated `Host` values that are accepted. Empty accepts loopback, non-public IP addresses (LAN and Tailscale), the machine hostname and `*.ts.net`. Set it to lock the app to specific names, for example `ALLOWED_HOSTS="mine.tailnet.ts.net"`. |
| `ALLOWED_TAILSCALE_USERS` | empty | Comma-separated Tailscale logins. When set, only requests proxied from loopback with a matching `Tailscale-User-Login` header are accepted, which turns the app into a Serve-only deployment. |

## Examples

### Paper server on the same Linux host

```bash
SESSION_SECRET="6rT...generated..."
RCON_PASSWORD="your-rcon-password"
RCON_HOST="127.0.0.1"
RCON_PORT="25575"
WHITELIST_FILE="/tank/minecraft/whitelist.json"
APP_HOST="0.0.0.0"
APP_PORT="8765"
COOKIE_SECURE="false"
```

### Paper server on another machine, reached over the LAN

```bash
RCON_HOST="192.168.1.50"
WHITELIST_FILE="/srv/minecraft/whitelist.json"
```

Keep RCON bound to the server's LAN interface and firewall it; the manager is
the only client that needs it.

### Java-only server (no Floodgate)

```bash
ENABLE_BEDROCK="0"
ENABLE_JAVA="1"
```

### Bedrock server that must not expose the Java section

```bash
ENABLE_BEDROCK="1"
ENABLE_JAVA="0"
FLOODGATE_USERNAME_PREFIX="."
```

### Serve-only through Tailscale

```bash
APP_HOST="127.0.0.1"
COOKIE_SECURE="true"
ALLOWED_HOSTS="mine.tailnet.ts.net"
ALLOWED_TAILSCALE_USERS="admin@example.com,friend@example.com"
```

### HTTPS without Tailscale

```bash
APP_HOST="0.0.0.0"
TLS_CERT="/etc/minecraft-whitelist-manager/cert.pem"
TLS_KEY="/etc/minecraft-whitelist-manager/key.pem"
COOKIE_SECURE="true"
```

Create a certificate with OpenSSL:

```bash
openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
  -keyout /etc/minecraft-whitelist-manager/key.pem \
  -out /etc/minecraft-whitelist-manager/cert.pem \
  -subj "/CN=minecraft.local"
```

### Check a configuration without starting the app

```bash
python app.py --config config.env --check
```

It verifies that the required settings exist, that `whitelist.json` can be
read and parsed, and that RCON accepts the password. The exit code is `0` when
everything is usable.
