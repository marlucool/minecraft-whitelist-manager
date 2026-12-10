# Troubleshooting

Start with the built-in preflight check. It validates the settings, the
whitelist file and the RCON connection and prints exactly what is wrong:

```bash
python app.py --config /etc/minecraft-whitelist-manager.env --check
```

On Linux the service logs are in the journal:

```bash
sudo journalctl -u minecraft-whitelist-manager -f
```

## The app does not start

| Message | Fix |
|---|---|
| `Missing SESSION_SECRET or RCON_PASSWORD` | Set both in the settings file. Generate a session secret with `python -c "import secrets; print(secrets.token_urlsafe(48))"`. |
| `Whitelist file not found: ...` | `WHITELIST_FILE` must point at the server's `whitelist.json`, next to `server.properties`. |
| `Whitelist file cannot be read` | The service account needs read and directory-traverse access. See [DEPLOYMENT.md](DEPLOYMENT.md). |
| `Address already in use` | Another process uses the port. Change `APP_PORT` or stop the other process. |
| `Permission denied` when writing the pending file | Set `PENDING_FILE` to a writable path, for example `/var/lib/minecraft-whitelist-manager/pending.json`. |

## RCON problems

| Symptom | Fix |
|---|---|
| `Cannot reach RCON at ...` | The server is not listening on that host/port, or it is bound to another interface. Check `rcon.port` and `rcon.bind` in `server.properties`. |
| `RCON authentication failed` | `RCON_PASSWORD` does not match `rcon.password`. Restart the Minecraft server after changing the password. |
| `Unexpected RCON authentication response` | Something else is answering on that port. Confirm the port is really RCON. |
| Works locally but not from a container | Use `host.docker.internal` (or the server's LAN address) instead of `127.0.0.1`; the container has its own loopback. If RCON is bound to `127.0.0.1` on the host, the container cannot reach it at all: bind RCON to an address the container can reach and firewall the port, or use `network_mode: host` on Linux. See [INSTALL.md](INSTALL.md#rcon-from-a-container). |

Never expose RCON to the internet. It gives full server control.

## Docker and RCON

The container reaches the host through `host.docker.internal`, not through the
host's loopback address. A Minecraft server with `rcon.bind=127.0.0.1` is
therefore unreachable from the container, and the symptom is
`Cannot reach RCON at host.docker.internal:25575`.

Check what RCON is bound to:

```bash
grep -E '^rcon\.(port|bind)' /srv/minecraft/server.properties
ss -ltnp | grep 25575
```

Fix it by binding RCON to an address the container can reach (the host's LAN
address or the Docker bridge address) and restricting the port with a
firewall, by moving the Minecraft server into the same Docker network, or by
using `network_mode: host` on Linux. The full table is in
[INSTALL.md](INSTALL.md#rcon-from-a-container).

## Floodgate and Bedrock

| Symptom | Fix |
|---|---|
| `The server does not know the 'fwhitelist' command` | Floodgate is not installed or not loaded. Install the plugin on the server and restart it. On a Java-only server set `ENABLE_BEDROCK=0` to hide the section. |
| `We were unable to find any existing account with the given username` | Floodgate cannot resolve the gamertag yet because the player has never connected. The request is saved in the pending list and applied automatically once the player joins once. |
| The player stays in the pending list | The account is still unknown to Floodgate. Have the player connect once (they are rejected by the whitelist, but the account becomes known), then wait for the next retry. Check `journalctl` for `Pending player is now whitelisted`. |
| Names are shown with a wrong prefix | `FLOODGATE_USERNAME_PREFIX` must match `username-prefix` in `plugins/floodgate/config.yml`. |
| `Geyser`/`Floodgate` errors in the Minecraft log | That is a server-side plugin problem; this app only sends `fwhitelist` commands. |

## Java players

| Symptom | Fix |
|---|---|
| `The server did not add <name>` | The name does not exist or the server cannot reach the Mojang API. Check the exact spelling; names are 3-16 characters of letters, digits and underscore. |
| `That player does not exist` | The server could not resolve the name. Try again or check the server's log. |
| A Java entry is not shown | Only entries present in `whitelist.json` are listed. |

## Access and networking

| Symptom | Fix |
|---|---|
| `421 untrusted host` | The `Host` header is not trusted. Add the hostname or IP to `ALLOWED_HOSTS`, or reach the app through the address it accepts. |
| `421 untrusted host` behind Tailscale Serve | Tailscale rewrites the `Host` header. Set `ALLOWED_HOSTS` to your `*.ts.net` name. |
| The page loads but every request fails | The session cookie is marked `Secure` but the site is served over plain HTTP. Set `COOKIE_SECURE=false` for LAN HTTP. |
| Everyone on the LAN can manage the whitelist | That is by design: the app is passwordless. Use Tailscale Serve with `ALLOWED_TAILSCALE_USERS`, or firewall the port. |
| The app is reachable from the internet | Stop it and review the firewall. The app is meant for private networks only. |

## Pending additions

| Symptom | Fix |
|---|---|
| The pending list is empty but a player is missing | The player was never added. Floodgate may have resolved a different account; add the player again from the app. |
| `could not be written to disk` | The service cannot write `PENDING_FILE`. Fix the permissions or point it at a writable directory. |
| `The pending file ... could not be read` | The pending file is damaged or not readable. The manager keeps the file as it is and refuses to write pending changes, so nothing is lost. Fix the permissions, repair the JSON, or delete the file, and the pending list works again. |
| `Pending entry ... is not a valid player name` | A hand-edited pending file contains a name the manager cannot use. The entry stays in the file and is skipped instead of being retried forever. Remove or correct it. |
| The pending list keeps growing | Each entry is retried every `PENDING_RETRY_SECONDS`. Cancel entries for typos from the UI. |
| I want to forget a gamertag | Cancel it in the UI and delete the pending file. |

## Logs and diagnostics

```bash
# Linux
sudo journalctl -u minecraft-whitelist-manager -n 200 --no-pager
sudo systemctl status minecraft-whitelist-manager

# Windows
Get-ScheduledTask -TaskName minecraft-whitelist-manager | Get-ScheduledTaskInfo

# Docker
docker compose logs -f whitelist-manager
docker inspect --format '{{json .State.Health}}' minecraft-whitelist-manager
```

Query strings are stripped from the request logs, so gamertags never appear
in the journal. Player names appear only in the flash messages of the app.
