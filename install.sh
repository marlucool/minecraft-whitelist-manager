#!/usr/bin/env bash
set -euo pipefail
APP_DIR="/opt/minecraft-whitelist-manager"
ENV_FILE="/etc/minecraft-whitelist-manager.env"
SERVICE_FILE="/etc/systemd/system/minecraft-whitelist-manager.service"
MINECRAFT_DIR="\${MINECRAFT_DIR:-/tank/minecraft}"
WHITELIST_FILE="\${WHITELIST_FILE:-$MINECRAFT_DIR/whitelist.json}"

if [[ "$(id -u)" -ne 0 ]]; then echo "Run as root: sudo ./install.sh" >&2; exit 1; fi
if [[ ! -f "$WHITELIST_FILE" ]]; then echo "Cannot find $WHITELIST_FILE. Set MINECRAFT_DIR or WHITELIST_FILE." >&2; exit 1; fi
if [[ ! -f "$(dirname "$0")/app.py" ]]; then echo "Run from the cloned project directory." >&2; exit 1; fi

if ! id minecraft-whitelist >/dev/null 2>&1; then
  useradd --system --home-dir /nonexistent --shell /usr/sbin/nologin minecraft-whitelist
fi
SUPPLEMENTARY_GROUP=""
if getent group minecraft >/dev/null; then
  usermod -a -G minecraft minecraft-whitelist
  SUPPLEMENTARY_GROUP="SupplementaryGroups=minecraft"
fi

install -d -o root -g root -m 0755 "$APP_DIR"
install -o root -g root -m 0644 "$(dirname "$0")/app.py" "$APP_DIR/app.py"
install -o root -g root -m 0644 "$(dirname "$0")/README.md" "$APP_DIR/README.md"
install -d -o root -g root -m 0755 "$APP_DIR/docs"
if [[ -d "$(dirname "$0")/docs" ]]; then
  cp -a "$(dirname "$0")/docs/." "$APP_DIR/docs/"
  chown -R root:root "$APP_DIR/docs"
  find "$APP_DIR/docs" -type f -exec chmod 0644 {} \;
fi

# Grant only the service account the directory traversal and whitelist read access it needs.
if command -v setfacl >/dev/null 2>&1; then
  setfacl -m u:minecraft-whitelist:--x /tank 2>/dev/null || true
  setfacl -m u:minecraft-whitelist:--x "$(dirname "$WHITELIST_FILE")" 2>/dev/null || true
  setfacl -m u:minecraft-whitelist:r-- "$WHITELIST_FILE"
else
  echo "NOTICE: setfacl is unavailable. Ensure minecraft-whitelist can traverse the whitelist directory and read the file."
fi

if [[ ! -f "$ENV_FILE" ]]; then
  echo "Credentials are stored only in $ENV_FILE (mode 600)."
  read -r -s -p "New admin password (minimum 14 characters): " ADMIN_PASSWORD; echo
  if [[ "\${#ADMIN_PASSWORD}" -lt 14 ]]; then echo "Password must be at least 14 characters." >&2; exit 1; fi
  read -r -s -p "Minecraft RCON password: " RCON_PASSWORD; echo
  if [[ -z "$RCON_PASSWORD" || "$RCON_PASSWORD" == *$'\n'* ]]; then echo "RCON password cannot be empty or contain a newline." >&2; exit 1; fi
  read -r -p "RCON port [25575]: " RCON_PORT; RCON_PORT="\${RCON_PORT:-25575}"
  if [[ ! "$RCON_PORT" =~ ^[0-9]+$ ]] || (( RCON_PORT < 1 || RCON_PORT > 65535 )); then echo "Invalid RCON port." >&2; exit 1; fi

  ADMIN_HASH="$(ADMIN_PASSWORD="$ADMIN_PASSWORD" python3 - <<'PY'
import base64, hashlib, os, secrets
password = os.environ["ADMIN_PASSWORD"].encode()
salt = secrets.token_bytes(16)
rounds = 310000
digest = hashlib.pbkdf2_hmac("sha256", password, salt, rounds)
enc = lambda b: base64.urlsafe_b64encode(b).decode()
print(f"pbkdf2_sha256\${rounds}\${enc(salt)}\${enc(digest)}")
PY
)"
  SESSION_SECRET="$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')"
  python3 - "$ENV_FILE" "$ADMIN_HASH" "$SESSION_SECRET" "$RCON_PASSWORD" "$RCON_PORT" "$WHITELIST_FILE" <<'PY'
import sys
path, admin_hash, session_secret, rcon_password, rcon_port, whitelist = sys.argv[1:]
def quote(value):
    if "\n" in value or "\r" in value: raise SystemExit("Newlines are not permitted")
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'
with open(path, "w", encoding="utf-8") as f:
    f.write('APP_HOST="127.0.0.1"\nAPP_PORT="8765"\nCOOKIE_SECURE="true"\n')
    f.write("ADMIN_PASSWORD_HASH=" + quote(admin_hash) + "\n")
    f.write("SESSION_SECRET=" + quote(session_secret) + "\n")
    f.write('RCON_HOST="127.0.0.1"\n')
    f.write("RCON_PORT=" + quote(rcon_port) + "\n")
    f.write("RCON_PASSWORD=" + quote(rcon_password) + "\n")
    f.write("WHITELIST_FILE=" + quote(whitelist) + "\n")
PY
  chmod 0600 "$ENV_FILE"; chown root:root "$ENV_FILE"
  unset ADMIN_PASSWORD RCON_PASSWORD ADMIN_HASH SESSION_SECRET
else
  echo "Existing $ENV_FILE found; keeping credentials unchanged."
fi

cat > "$SERVICE_FILE" <<EOF
[Unit]
Description=Private Minecraft Floodgate Whitelist Manager
After=network.target tailscaled.service
Wants=tailscaled.service

[Service]
Type=simple
User=minecraft-whitelist
Group=minecraft-whitelist
$SUPPLEMENTARY_GROUP
WorkingDirectory=$APP_DIR
EnvironmentFile=$ENV_FILE
ExecStart=/usr/bin/python3 $APP_DIR/app.py
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
ReadOnlyPaths=$APP_DIR $WHITELIST_FILE
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
LockPersonality=true
RestrictSUIDSGID=true
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
UMask=0077

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now minecraft-whitelist-manager
echo "Installed. Check: systemctl status minecraft-whitelist-manager"
echo "Logs: journalctl -u minecraft-whitelist-manager -n 80 --no-pager"
echo "After verifying it works, publish privately: tailscale serve --bg http://127.0.0.1:8765"
echo "If whitelist.json is unreadable, grant the service user read access."
