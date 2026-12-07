# Deployment on Proxmox

This is the walkthrough for the original setup: a Paper server with
Floodgate/Geyser on the same Proxmox host, published over Tailscale. For
Windows, Docker, macOS or a manual setup see [INSTALL.md](INSTALL.md).

## 1. Check the server before installing

Run these commands on the Proxmox host:

\`\`\`bash
grep -E '^(online-mode|white-list|enforce-whitelist|enable-rcon|rcon.port)=' /tank/minecraft/server.properties
grep -n -A 12 '^bedrock:' /tank/minecraft/plugins/Geyser-Spigot/config.yml
grep -n -A 4 'auth-type:' /tank/minecraft/plugins/Geyser-Spigot/config.yml
\`\`\`

Expected security posture before exposing the game server:

- \`online-mode=true\`
- \`white-list=true\`
- \`enforce-whitelist=true\`
- Geyser \`auth-type: floodgate\`
- Floodgate and Geyser successfully loaded after restart

Do not paste or share \`rcon.password\` or Floodgate key files.

## 2. Back up configuration

\`\`\`bash
cd /tank/minecraft
backup="/tank/backups/minecraft-config-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$backup"
cp -a server.properties whitelist.json plugins/Geyser-Spigot/config.yml plugins/floodgate/config.yml "$backup"/
echo "Backup: $backup"
\`\`\`

If your Floodgate config is stored at a different path, adjust the copy command. Preserve the backup.

## 3. Install the manager

\`\`\`bash
git clone https://github.com/marlucool/minecraft-whitelist-manager.git /opt/minecraft-whitelist-manager
cd /opt/minecraft-whitelist-manager
sudo bash ./install.sh
\`\`\`

The installer asks only for the existing RCON password and RCON port; there is no website password. It checks that Python 3.9+ is available and that RCON accepts the supplied credentials before enabling the service. If the Minecraft server is stopped, re-run with \`SKIP_RCON_CHECK=1\`. Credentials are written to \`/etc/minecraft-whitelist-manager.env\` with mode 0600.

The same check can be repeated at any time. The environment file is readable by
root only (mode 0600), so run the check as root:

\`\`\`bash
sudo /usr/bin/python3 /opt/minecraft-whitelist-manager/app.py \\
  --config /etc/minecraft-whitelist-manager.env --check
\`\`\`

It prints what is wrong and exits with a non-zero status when something is
unusable. The systemd unit reads the same file itself, so the service itself
never needs to open it.

The service account is named \`minecraft-whitelist\`. If the Minecraft server uses a \`minecraft\` Unix group, the installer adds the service account to it. Otherwise, grant it read/traverse access to the whitelist path using ACLs, for example:

\`\`\`bash
sudo setfacl -m u:minecraft-whitelist:--x /tank
sudo setfacl -m u:minecraft-whitelist:--x /tank/minecraft
sudo setfacl -m u:minecraft-whitelist:r-- /tank/minecraft/whitelist.json
\`\`\`

If ACL tools are unavailable, use a dedicated read-only group rather than making the whitelist world-readable.

The manager matches stored Bedrock names using Floodgate's username prefix (`.` by default). If you changed `username-prefix` in Floodgate's `config.yml`, set `FLOODGATE_USERNAME_PREFIX` in `/etc/minecraft-whitelist-manager.env` to the same value and restart the service.

Java players are managed in their own section with the server's vanilla `whitelist add` / `whitelist remove` commands, so Java accounts do not need Floodgate.

Players that Floodgate cannot resolve yet (a first-time player who has never joined) are saved in `PENDING_FILE`, by default `/var/lib/minecraft-whitelist-manager/pending.json`. The systemd unit creates that directory with `StateDirectory=` and keeps it writable for the service account only; the file itself contains gamertags, so it stays private to the host. The manager retries those players every `PENDING_RETRY_SECONDS` (default 20) and removes them from the list once they are whitelisted.

By default the app accepts `Host` values that are loopback, non-public IP literals (LAN and Tailscale), the machine hostname, or `*.ts.net`; this blocks DNS-rebinding attacks. To lock it to specific names, set `ALLOWED_HOSTS` in the environment file (for example `ALLOWED_HOSTS="mine.tailnet.ts.net,192.168.1.22:8765"`). If you publish only through Tailscale Serve, you can additionally set `ALLOWED_TAILSCALE_USERS` to the Tailscale logins allowed to use it; this rejects direct LAN access. Restart the service after changing either value.

## 4. Verify locally

\`\`\`bash
sudo systemctl status minecraft-whitelist-manager
sudo journalctl -u minecraft-whitelist-manager -n 80 --no-pager
curl -i http://127.0.0.1:8765/healthz
\`\`\`

The health endpoint should return HTTP 200 and \`ok\`. Then open \`http://127.0.0.1:8765/login\` from a trusted browser session. Use the Tailscale HTTPS URL where possible. LAN HTTP sessions are enabled by default; only use trusted LANs.

## 5. Publish over Tailscale only

\`\`\`bash
sudo tailscale serve --bg http://127.0.0.1:8765
sudo tailscale serve status
\`\`\`

Use the HTTPS URL printed by Tailscale. Do not enable Funnel or forward port 8765 on the router. The app binds to 0.0.0.0, so add host firewall rules allowing TCP 8765 only from trusted LAN and tailnet source ranges. Do not leave the port reachable from untrusted networks.

If your installed Tailscale CLI reports different Serve syntax, check \`tailscale serve --help\` and configure an HTTPS Serve handler that proxies to \`http://127.0.0.1:8765\`; do not enable Funnel.

To remove the Serve configuration:

\`\`\`bash
sudo tailscale serve reset
\`\`\`

## 6. Test whitelist operations

1. Confirm the current whitelist displayed in the app.
2. Add one approved Bedrock gamertag.
3. Confirm the Floodgate command succeeds and the entry appears in \`whitelist.json\`.
4. Add one Java username and confirm the vanilla \`whitelist\` command succeeds.
5. Remove that test entry if it should not remain.
6. Confirm an unapproved player cannot join once whitelist enforcement is enabled.

The UI does not edit \`server.properties\` and does not enable whitelist enforcement. It does not manage operator permissions or non-player entries such as service accounts.

## 7. Troubleshooting

\`\`\`bash
sudo systemctl status minecraft-whitelist-manager
sudo journalctl -u minecraft-whitelist-manager -f
sudo ss -lntp | grep 8765
sudo ss -lntp | grep 25575
\`\`\`

Expected listeners: the app on \`0.0.0.0:8765\` (the installer's default) or \`127.0.0.1:8765\` if you set \`APP_HOST\` yourself; RCON on loopback only. Restrict TCP 8765 to trusted LAN/tailnet sources. If RCON listens on all interfaces, correct \`server.properties\`/firewall policy so it is not reachable externally.

If the app reports an RCON error, verify the RCON password and port in the protected environment file and confirm Floodgate is loaded. Do not expose RCON to fix connectivity.

If the whitelist cannot be read, verify the service account's directory traversal and file read permissions.
