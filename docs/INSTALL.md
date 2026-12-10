# Installation

The manager is a single Python file with no dependencies. It talks to the
Minecraft server through RCON and reads the server's `whitelist.json`, so it
runs anywhere Python does: Linux, Windows, macOS, in Docker, or on a small
always-on machine next to the game server.

## Requirements (all platforms)

| Requirement | Notes |
|---|---|
| Python 3.9 or newer | Standard library only, no pip packages |
| Minecraft server with RCON enabled | `enable-rcon=true` and `rcon.password` in `server.properties` |
| Read access to the server's `whitelist.json` | The file sits next to `server.properties` |
| A way to reach the app | Tailscale Serve (recommended), a reverse proxy, or a trusted LAN |

Supported server software: Paper, Spigot, CraftBukkit, Fabric, Forge and
Vanilla all use the same `whitelist.json` format and the same vanilla
`whitelist` command. Bedrock players additionally need the Floodgate plugin
(and Geyser to play).

## Choose your platform

| Platform | Guide | Difficulty |
|---|---|---|
| Linux (Debian/Ubuntu/Proxmox/RHEL) | [Linux with systemd](#linux-with-systemd) | Easy, recommended |
| Windows Server / Windows 10-11 | [Windows](#windows) | Easy |
| Docker on any OS | [Docker](#docker) | Easy |
| macOS or a manual setup | [Manual run](#manual-run-any-os) | Easy |

---

## Linux with systemd

Best for a Proxmox host or a dedicated Linux box next to the server.

```bash
git clone https://github.com/marlucool/minecraft-whitelist-manager.git /opt/minecraft-whitelist-manager
cd /opt/minecraft-whitelist-manager
sudo bash ./install.sh
```

The installer:

1. Checks that Python 3.9+ and `sudo` are available.
2. Creates the `minecraft-whitelist` service account.
3. Installs `app.py` into `/opt/minecraft-whitelist-manager`.
4. Writes `/etc/minecraft-whitelist-manager.env` (mode 0600) with the RCON
   password, a generated session secret and the defaults below.
5. Verifies that RCON accepts the password and port.
6. Registers and starts `minecraft-whitelist-manager.service` with a hardened
   unit (`ProtectSystem=strict`, empty capability set, syscall filter, memory
   and task limits).

Re-running the installer keeps your existing settings file and regenerates the
service unit.

```bash
sudo systemctl status minecraft-whitelist-manager
sudo journalctl -u minecraft-whitelist-manager -f
sudo systemctl restart minecraft-whitelist-manager
```

If the Minecraft server is stopped while you install, use
`sudo SKIP_RCON_CHECK=1 bash ./install.sh` and verify later.

See [DEPLOYMENT.md](DEPLOYMENT.md) for the full Proxmox walkthrough.

---

## Windows

Requires PowerShell 5.1 or newer (Windows 10/11 and Server 2016+ ship with it).

```powershell
git clone https://github.com/marlucool/minecraft-whitelist-manager.git C:\minecraft-whitelist-manager
cd C:\minecraft-whitelist-manager
# Right-click PowerShell, choose "Run as administrator", then:
.\install.ps1 -WhitelistFile "C:\Servers\minecraft\whitelist.json"
```

The script asks for the RCON password, writes
`C:\ProgramData\minecraft-whitelist-manager\config.env` with an ACL that only
allows SYSTEM and Administrators to read it, registers a scheduled task that
starts the service at boot, and checks the RCON connection.

```powershell
Invoke-WebRequest -UseBasicParsing http://127.0.0.1:8765/healthz
Get-ScheduledTask -TaskName minecraft-whitelist-manager | Get-ScheduledTaskInfo
Start-ScheduledTask -TaskName minecraft-whitelist-manager
Stop-ScheduledTask -TaskName minecraft-whitelist-manager
```

Uninstall with `.\install.ps1 -Uninstall`.

If PowerShell blocks the script, run it with
`powershell -ExecutionPolicy Bypass -File .\install.ps1`.

---

## Docker

Works on Linux, Windows and macOS with Docker Desktop or Docker Engine.

```bash
cp .env.example .env
# Fill in SESSION_SECRET and RCON_PASSWORD in .env
docker compose up -d
```

The compose file mounts your server's `whitelist.json` read-only and keeps the
pending list in a named volume. `RCON_HOST` defaults to
`host.docker.internal`, which reaches an RCON server running on the same
machine; use the server's LAN address when it runs elsewhere.

### RCON from a container

A container cannot reach RCON that is bound to the host's loopback address.
`host.docker.internal` resolves to an address of the host (the Docker bridge
gateway or a LAN address), and a Minecraft server with `rcon.bind=127.0.0.1`
only accepts connections on `127.0.0.1` itself. The container's own
`127.0.0.1` is the container, not the host.

Pick one of these setups:

| Setup | What to do |
|---|---|
| Minecraft server on the host | Set `rcon.bind` in `server.properties` to an address the container can reach (the host's LAN address or the Docker bridge address such as `172.17.0.1`), keep `RCON_HOST=host.docker.internal`, and let the firewall accept RCON only from localhost and the Docker bridge. |
| Minecraft server on another machine | Set `RCON_HOST` to that machine's address and allow the port only from the Docker host. |
| Minecraft server in Docker | Put both containers in the same network and set `RCON_HOST` to the Minecraft service name. |
| Linux only, same host | Use `network_mode: host` and `RCON_HOST=127.0.0.1`. The `ports:` section is ignored in that mode, so publish the port with Tailscale Serve or a reverse proxy instead. |

Never bind RCON to `0.0.0.0` on a public interface. RCON gives full control
over the server.

Without compose:

```bash
docker build -t minecraft-whitelist-manager .
docker run -d --name minecraft-whitelist-manager \
  -p 127.0.0.1:8765:8765 \
  -e SESSION_SECRET="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')" \
  -e RCON_PASSWORD="your-rcon-password" \
  -e RCON_HOST="host.docker.internal" \
  -v /srv/minecraft/whitelist.json:/data/whitelist.json:ro \
  -v whitelist-state:/var/lib/minecraft-whitelist-manager \
  --add-host host.docker.internal:host-gateway \
  minecraft-whitelist-manager
```

The container runs as an unprivileged user, ships a health check and only
writes to the state volume.

---

## Manual run (any OS)

Useful on macOS, inside a container, or when you want to try the app first.

```bash
git clone https://github.com/marlucool/minecraft-whitelist-manager.git
cd minecraft-whitelist-manager
cp config.example.env config.env
```

Edit `config.env` and fill in at least `SESSION_SECRET`, `RCON_PASSWORD` and
`WHITELIST_FILE`. Then:

```bash
python app.py --config config.env
```

The app listens on `127.0.0.1:8765` by default. Open
<http://127.0.0.1:8765> and click **Enter**.

Useful flags:

```bash
python app.py --config config.env --host 0.0.0.0 --port 9000  # custom bind
python app.py --config config.env --check                    # preflight only
```

`--check` verifies the settings, reads the whitelist file and authenticates
against RCON. It is what the installers use before enabling the service.

If `config.env` sits next to `app.py` it is loaded automatically, so plain
`python app.py` also works.

### Run it as a service

* **Linux without root**: use `systemd --user` with a unit that runs
  `python app.py --config /home/you/config.env`, or a `tmux`/`screen`
  session.
* **macOS**: create a `launchd` plist in `~/Library/LaunchAgents/` that runs
  `/usr/bin/python3 /path/to/app.py --config /path/to/config.env` and
  `KeepAlive` on success.
* **Windows**: use the scheduled task from `install.ps1`, or `nssm`.

---

## Publishing it privately

The app has no website password: anyone who can reach the port can manage the
whitelist. Keep it private.

```bash
tailscale serve --bg http://127.0.0.1:8765
```

Use the HTTPS URL Tailscale prints. Do not use Funnel, a public reverse proxy
or a router port-forward. For LAN-only use, bind `0.0.0.0` and let the host
firewall restrict TCP 8765 to trusted sources.

Without Tailscale, terminate TLS yourself and set `TLS_CERT` and `TLS_KEY`, or
put the app behind a reverse proxy that terminates HTTPS.

---

## Adapting it to your server

| Your setup | What to change |
|---|---|
| Java-only server, no Bedrock | `ENABLE_BEDROCK=0` hides the Bedrock section |
| Bedrock-only server | `ENABLE_JAVA=0` hides the Java section |
| Floodgate with a different username prefix | `FLOODGATE_USERNAME_PREFIX` must match `plugins/floodgate/config.yml` |
| Server on another machine | `RCON_HOST` and `RCON_PORT` must point at it, and RCON must not be exposed publicly |
| Server directory is elsewhere | `WHITELIST_FILE` must point at the real `whitelist.json` |
| Online-mode off | Java entries still work; the server resolves names differently |
| Hosting panel (Pterodactyl, Apex and similar) | Run the Docker image, or use the manual run with the panel's startup command |

See [CONFIGURATION.md](CONFIGURATION.md) for every setting and
[TROUBLESHOOTING.md](TROUBLESHOOTING.md) for common problems.
