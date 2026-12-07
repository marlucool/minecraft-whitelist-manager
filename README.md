# Minecraft Whitelist Manager

A small, dependency-free admin web app for managing a Paper server's **Bedrock (Floodgate) and Java whitelist**.

- Runs anywhere Python does: Linux, Windows, macOS, Docker, or next to the game server. One file, no pip packages.
- Designed for private LAN and Tailscale access.
- Talks to Minecraft through local RCON; never exposes RCON to the network.
- Uses Floodgate's `fwhitelist add` / `fwhitelist remove` commands for Bedrock players and the vanilla `whitelist add` / `whitelist remove` commands for Java players, in separate sections.
- Saves players Floodgate cannot resolve yet and adds them automatically as soon as the player joins the server once.
- Reads the server's `whitelist.json` for the current list.
- Passwordless Enter button; access is controlled by LAN/Tailscale network reachability. Signed session cookie, CSRF protection, and a Host allowlist that blocks DNS rebinding remain.
- The installer binds it to `0.0.0.0` so it listens on all interfaces. Restrict inbound TCP 8765 with the host firewall to trusted LAN/Tailscale sources; do not expose it to the public internet. Running `app.py` without `APP_HOST` binds to `127.0.0.1` only.

> This app does not configure Geyser, Floodgate, server authentication, Playit or the Minecraft whitelist policy for you. Apply and verify those server settings separately before exposing the game server.

## Requirements

- Any host with Python 3.9 or newer (standard library only).
- A Minecraft server (Paper, Spigot, Fabric, Forge or Vanilla) with RCON enabled and listening on loopback.
- Read access to the server's `whitelist.json`.
- Floodgate on the server if you want to manage Bedrock players.

## Install

| Platform | Command | Guide |
|---|---|---|
| Linux (systemd) | `sudo bash ./install.sh` | [Install → Linux](docs/INSTALL.md#linux-with-systemd) |
| Windows | `.\install.ps1 -WhitelistFile "C:\Servers\minecraft\whitelist.json"` | [Install → Windows](docs/INSTALL.md#windows) |
| Docker | `docker compose up -d` | [Install → Docker](docs/INSTALL.md#docker) |
| macOS / manual | `python app.py --config config.env` | [Install → Manual](docs/INSTALL.md#manual-run-any-os) |

Full walkthroughs, including the Proxmox setup, are in
[Installation](docs/INSTALL.md) and [Deployment](docs/DEPLOYMENT.md).

### Linux quickstart

```bash
git clone https://github.com/marlucool/minecraft-whitelist-manager.git /opt/minecraft-whitelist-manager
cd /opt/minecraft-whitelist-manager
sudo bash ./install.sh
```

The installer creates a dedicated service account, installs the app under `/opt`, creates a protected environment file, and registers a hardened systemd service. It prompts for your existing Minecraft RCON password and RCON port, verifies that RCON accepts them, and requires Python 3.9+. Re-run with `SKIP_RCON_CHECK=1` if the Minecraft server is stopped. No website password is required.

Default Minecraft directory: `/tank/minecraft`. On other setups, point `WHITELIST_FILE` at the server's `whitelist.json`.

If the Minecraft server files are owned by a group other than `minecraft`, adjust the service user's read access to `whitelist.json` as described in [Deployment](docs/DEPLOYMENT.md).

## Publish privately with Tailscale

After the service is running:

```bash
sudo tailscale serve --bg http://127.0.0.1:8765
```

Use the HTTPS URL Tailscale reports for your machine. LAN access is also available on TCP 8765. Do not use Funnel, a public reverse proxy, or a router port-forward. Restrict inbound TCP 8765 to trusted LAN and tailnet devices.

To remove the Serve configuration later:

```bash
sudo tailscale serve reset
```

Without Tailscale, set `TLS_CERT` and `TLS_KEY` for HTTPS or put the app behind a reverse proxy.

## Use

1. Open the private Tailscale HTTPS URL.
2. Click **Enter**. There is no website password; anyone who can reach the app over your LAN or tailnet can manage the whitelist.
3. Add or remove players in the **Add Bedrock player** or **Add Java player** section.
4. Check the displayed whitelist and verify the player can join.

Use the player's exact Xbox/Microsoft gamertag. Floodgate's `fwhitelist` command takes the Bedrock gamertag without manually adding the Floodgate username prefix. Java entries use the plain Java username (3-16 characters, letters, digits and underscore).

On a server without Floodgate, set `ENABLE_BEDROCK=0` to hide the Bedrock section; `ENABLE_JAVA=0` hides the Java section.

### Players who have never joined before

Floodgate can only resolve an account once the server has seen the player. If you add a gamertag that the server does not know yet, the manager does **not** drop the request:

- The player is saved in the **Pending additions** list (stored in `PENDING_FILE`, so it survives restarts).
- The manager retries automatically every `PENDING_RETRY_SECONDS` and adds the player as soon as Floodgate can resolve the account — normally right after the player attempts to join once.
- You can cancel a pending entry at any time if the gamertag was a typo.

With `enforce-whitelist=true` the first join attempt is still rejected by the server, but the account becomes known to Floodgate and the pending entry is applied automatically a moment later. The player can then join normally.

## Important server safety checks

Before enabling a public Bedrock Playit tunnel, verify all of the following:

- `online-mode=true` in `server.properties`.
- Geyser has `auth-type: floodgate`.
- Floodgate and Geyser load successfully after a controlled restart.
- `white-list=true` and `enforce-whitelist=true`.
- Only intended players appear in the whitelist.
- The Playit tunnel is **UDP** and targets the actual Geyser Bedrock UDP port.

Back up `server.properties`, `whitelist.json`, and the Geyser/Floodgate configuration before changing them. Do not share the RCON password. There is no website password.

## Configuration

Environment file: `/etc/minecraft-whitelist-manager.env` on Linux, `config.env` elsewhere. See [Configuration](docs/CONFIGURATION.md) for every setting and [config.example.env](config.example.env) for a ready-made template.

Supported variables:

| Variable | App default | Installer value | Purpose |
|---|---|---|---|
| `APP_HOST` | `127.0.0.1` | `0.0.0.0` | Bind address; the installer listens on all interfaces |
| `APP_PORT` | `8765` | `8765` | Local HTTP port |
| `SESSION_SECRET` | required | generated | Random signing key |
| `COOKIE_SECURE` | `true` | `false` | Adds the `Secure` cookie flag; the installer disables it so LAN HTTP sessions work |
| `RCON_HOST` | `127.0.0.1` | `127.0.0.1` | RCON host |
| `RCON_PORT` | `25575` | prompted | RCON port |
| `RCON_PASSWORD` | required | prompted | Minecraft RCON password |
| `WHITELIST_FILE` | `whitelist.json` next to the app, otherwise `/tank/minecraft/whitelist.json` | `$MINECRAFT_DIR/whitelist.json` | Whitelist JSON path |
| `FLOODGATE_USERNAME_PREFIX` | `.` | `.` | Must match Floodgate's `username-prefix` so gamertags are matched exactly |
| `ENABLE_BEDROCK` | `1` | `1` | Set `0` to hide the Bedrock section on a server without Floodgate |
| `ENABLE_JAVA` | `1` | `1` | Set `0` to hide the Java section |
| `TLS_CERT` / `TLS_KEY` | empty | empty | Optional HTTPS instead of Tailscale Serve |
| `VERIFY_TIMEOUT_SECONDS` | `6` | `6` | How long to wait for `whitelist.json` to reflect a change |
| `RCON_LOCK_TIMEOUT_SECONDS` | `10` | `10` | How long a request waits for another whitelist change to finish |
| `MAX_THREADS` | `32` | `32` | Maximum number of concurrent HTTP requests |
| `PENDING_FILE` | per platform | `/var/lib/minecraft-whitelist-manager/pending.json` | Where players that could not be whitelisted yet are saved |
| `PENDING_RETRY_SECONDS` | `20` | `20` | How often the manager retries pending players |
| `ALLOWED_HOSTS` | empty (auto) | empty | Comma-separated trusted `Host` values. Empty accepts loopback, non-public IPs (LAN and Tailscale), the machine hostname and `*.ts.net`; set it to lock the app to specific names |
| `ALLOWED_TAILSCALE_USERS` | empty | empty | Comma-separated Tailscale logins. When set, only loopback `Tailscale-User-Login` requests are accepted (Serve-only mode) |

## Operations

```bash
sudo systemctl status minecraft-whitelist-manager
sudo journalctl -u minecraft-whitelist-manager -n 100 --no-pager
sudo systemctl restart minecraft-whitelist-manager
```

On Windows use the scheduled task `minecraft-whitelist-manager`; in Docker use `docker compose logs -f`.

After pulling repository updates, re-run `sudo bash ./install.sh` to install the new `app.py` and regenerate the systemd unit. The installer keeps an existing environment file unchanged.

## Documentation

- [Installation](docs/INSTALL.md) — Linux, Windows, Docker and manual setups.
- [Configuration](docs/CONFIGURATION.md) — every setting with examples.
- [Deployment](docs/DEPLOYMENT.md) — the full Proxmox walkthrough.
- [Troubleshooting](docs/TROUBLESHOOTING.md) — common errors and what to do.
- [Security](.github/SECURITY.md) — the security model and its limits.

## Limitations

- This is a single-admin tool; it does not implement per-user accounts.
- It manages Bedrock and Java entries. Bedrock entries use Floodgate and Java entries use the server's vanilla `whitelist` command; other plugins that write their own entries are not touched.
- Pending additions are only retried while the service is running; the list itself survives restarts.
- It does not grant operator permissions or execute arbitrary console commands.
- It does not turn on whitelist enforcement automatically.

## License

MIT. See [LICENSE](LICENSE).
