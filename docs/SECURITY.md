# Security model

## Network boundary

- The installer binds the HTTP service to `0.0.0.0` (all IPv4 interfaces). Running the app directly defaults to `127.0.0.1`. Host firewall rules must restrict TCP 8765 to trusted LAN and/or tailnet clients.
- Tailscale Serve is the intended private HTTPS ingress.
- Do not use Tailscale Funnel, a public reverse proxy, or router port forwarding. A LAN bind is intentional, but must be firewall-restricted.
- RCON remains a local server-control interface and must never be exposed publicly.

## Access model and request protection

- No website password: clicking **Enter** creates a session.
- Network reachability is the access control. Anyone on a network allowed to reach TCP 8765 can manage the whitelist; restrict LAN access to trusted devices and use Tailscale ACLs for tailnet access.
- Session tokens are signed with an independent random secret and expire after eight hours.
- Session cookies are HttpOnly and SameSite=Strict. The app enables Secure-cookie mode by default; the installer disables it so trusted LAN HTTP sessions work. Use HTTPS where possible.
- Authenticated state-changing POST requests require a session-bound CSRF token and same-origin Origin header. Sign-out is a POST; a GET to `/logout` does not change state.
- `X-Forwarded-Host` is honoured only when the request comes from loopback (Tailscale Serve), so a direct client cannot spoof its origin.
- Responses set no-store, no-sniff, frame denial, referrer policy, and a restrictive content security policy. Query strings are stripped from request logs so gamertags never reach the journal.
- `/healthz` checks that `whitelist.json` is readable and returns 503 when it is not.

Keep `/etc/minecraft-whitelist-manager.env` root-owned and mode 0600. Do not put the RCON secret in Git, shell history, screenshots, chat messages, or issue reports.

## Least privilege

The systemd service runs as \`minecraft-whitelist\`, not root. It requires:

- Read access to \`whitelist.json\`.
- Loopback TCP access to the RCON port.
- Read access to its application code and environment file.

It does not need write access to the Minecraft directory. The server itself applies whitelist changes through RCON.

## Command safety

The application exposes only two game commands: Floodgate \`fwhitelist add\` and \`fwhitelist remove\`. It does not accept arbitrary console commands. Gamertags are validated against a restricted character set before being quoted into the command.

## Known limitations

- Single shared administrator account; no per-user audit identities.
- No MFA is implemented; tailnet membership and ACLs are part of the security boundary.
- The app uses Python's built-in HTTP server behind Tailscale Serve. Do not expose it directly to untrusted networks.
- Because access is passwordless, a malicious page that reaches the service through DNS rebinding could also complete the Enter flow. Keep the service on trusted networks, use Tailscale ACLs, and do not browse untrusted sites from a host with unrestricted access to port 8765.
- The whitelist display reads \`whitelist.json\`; it does not query a separate player database.
- Java (non-Floodgate) entries are read-only in the UI; manage them with the server console.
- A successful RCON response means the command was accepted by the server; the manager additionally verifies the resulting whitelist state before reporting success.

## Incident response

If the RCON password is exposed:

1. Stop the service: \`sudo systemctl stop minecraft-whitelist-manager\`.
2. Rotate the RCON password in Minecraft server configuration.
3. Update the protected environment file or rerun the installer after backing up that file.
4. Restart and verify the service.
5. Review tailnet membership and access controls.
