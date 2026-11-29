# Minecraft Whitelist Manager

A small, dependency-free admin web app for managing a Paper server's **Floodgate Bedrock whitelist**.

- Designed for private LAN and Tailscale access.
- Talks to Minecraft through local RCON; never exposes RCON to the network.
- Uses Floodgate's `fwhitelist add` / `fwhitelist remove` commands.
- Reads the server's `whitelist.json` for the current list.
- Passwordless Enter button; access is controlled by LAN/Tailscale network reachability. Signed session cookie and CSRF protection remain.
- Binds to `0.0.0.0` by default so it listens on all interfaces. Restrict inbound TCP 8765 with the host firewall to trusted LAN/Tailscale sources; do not expose it to the public internet.

> This app does not configure Geyser, Floodgate, server authentication, Playit or the Minecraft whitelist policy for you. Apply and verify those server settings separately before exposing the game server.

## Requirements

- Linux host running the Paper server and Floodgate/Geyser.
- Python 3.10+ (standard library only).
- RCON enabled and listening on loopback.
- Tailscale installed and connected.

## Install

Run as root on the Proxmox host (adjust `MINECRAFT_DIR` if your server is elsewhere):

```bash
git clone https://github.com/marlucool/minecraft-whitelist-manager.git /opt/minecraft-whitelist-manager
cd /opt/minecraft-whitelist-manager
sudo bash ./install.sh
```

The installer creates a dedicated service account, installs the app under `/opt`, creates a protected environment file, and registers a systemd service. It prompts only for your existing Minecraft RCON password; no website password is required.

Default Minecraft directory: `/tank/minecraft`.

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

## Use

1. Open the private Tailscale HTTPS URL.
2. Click **Enter**. There is no website password; anyone who can reach the app over your LAN or tailnet can manage the whitelist.
3. Add or remove Bedrock gamertags.
4. Check the displayed whitelist and verify the player can join.

Use the player's exact Xbox/Microsoft gamertag. Floodgate's `fwhitelist` command takes the Bedrock gamertag without manually adding the Floodgate username prefix.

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

Environment file: `/etc/minecraft-whitelist-manager.env`.

Supported variables:

| Variable | Default | Purpose |
|---|---|---|
| `APP_HOST` | `0.0.0.0` | Bind address; all interfaces by default |
| `APP_PORT` | `8765` | Local HTTP port |
| `SESSION_SECRET` | required | Random signing key |
| `COOKIE_SECURE` | `false` | Allows browser sessions over LAN HTTP; use trusted networks only |
| `RCON_HOST` | `127.0.0.1` | RCON host |
| `RCON_PORT` | `25575` | RCON port |
| `RCON_PASSWORD` | required | Minecraft RCON password |
| `WHITELIST_FILE` | `/tank/minecraft/whitelist.json` | Whitelist JSON path |

## Operations

```bash
sudo systemctl status minecraft-whitelist-manager
sudo journalctl -u minecraft-whitelist-manager -n 100 --no-pager
sudo systemctl restart minecraft-whitelist-manager
```

See [Deployment](docs/DEPLOYMENT.md) and [Security](docs/SECURITY.md).

## Limitations

- This is a single-admin tool; it does not implement per-user accounts.
- It manages Floodgate Bedrock entries only. It is not a Java player management UI.
- It does not grant operator permissions or execute arbitrary console commands.
- It does not turn on whitelist enforcement automatically.
