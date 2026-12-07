#!/usr/bin/env bash
set -euo pipefail
APP_DIR="/opt/minecraft-whitelist-manager"
ENV_FILE="/etc/minecraft-whitelist-manager.env"
SERVICE_FILE="/etc/systemd/system/minecraft-whitelist-manager.service"
MINECRAFT_DIR="${MINECRAFT_DIR:-/tank/minecraft}"
WHITELIST_FILE="${WHITELIST_FILE:-$MINECRAFT_DIR/whitelist.json}"

if [[ "$(id -u)" -ne 0 ]]; then echo "Run as root: sudo ./install.sh" >&2; exit 1; fi
if [[ ! -f "$WHITELIST_FILE" ]]; then echo "Cannot find $WHITELIST_FILE. Set MINECRAFT_DIR or WHITELIST_FILE." >&2; exit 1; fi
if [[ ! -f "$(dirname "$0")/app.py" ]]; then echo "Run from the cloned project directory." >&2; exit 1; fi
if ! command -v python3 >/dev/null 2>&1; then echo "python3 is required." >&2; exit 1; fi
if ! python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 9) else 1)'; then
  echo "Python 3.9 or newer is required (found $(python3 -V 2>&1))." >&2
  exit 1
fi
PYTHON_BIN="$(command -v python3)"

read_env_value() {
  python3 - "$ENV_FILE" "$1" <<'PY'
import shlex
import sys

path, key = sys.argv[1], sys.argv[2]
with open(path, encoding="utf-8") as handle:
    for line in handle:
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        name, _, raw = stripped.partition("=")
        if name.strip() != key:
            continue
        try:
            parts = shlex.split(raw)
        except ValueError:
            parts = [raw.strip().strip('"')]
        print(parts[0] if parts else "")
        break
PY
}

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
if [[ -f "$(dirname "$0")/.github/SECURITY.md" ]]; then
  install -o root -g root -m 0644 "$(dirname "$0")/.github/SECURITY.md" "$APP_DIR/docs/SECURITY.md"
fi
if [[ -f "$(dirname "$0")/LICENSE" ]]; then
  install -o root -g root -m 0644 "$(dirname "$0")/LICENSE" "$APP_DIR/LICENSE"
fi
if [[ -f "$(dirname "$0")/config.example.env" ]]; then
  install -o root -g root -m 0644 "$(dirname "$0")/config.example.env" "$APP_DIR/config.example.env"
fi

# Grant only the service account the directory traversal and whitelist read access it needs.
if command -v setfacl >/dev/null 2>&1; then
  current_dir="$(dirname "$WHITELIST_FILE")"
  while [[ "$current_dir" != "/" && "$current_dir" != "." ]]; do
    setfacl -m u:minecraft-whitelist:--x "$current_dir" 2>/dev/null || true
    current_dir="$(dirname "$current_dir")"
  done
  setfacl -m u:minecraft-whitelist:r-- "$WHITELIST_FILE"
else
  echo "NOTICE: setfacl is unavailable. Ensure minecraft-whitelist can traverse the whitelist directory and read the file."
fi

if [[ ! -f "$ENV_FILE" ]]; then
  echo "Credentials are stored only in $ENV_FILE (mode 600)."
  read -r -s -p "Minecraft RCON password: " RCON_PASSWORD; echo
  if [[ -z "$RCON_PASSWORD" || "$RCON_PASSWORD" == *$'\n'* ]]; then echo "RCON password cannot be empty or contain a newline." >&2; exit 1; fi
  read -r -p "RCON port [25575]: " RCON_PORT; RCON_PORT="${RCON_PORT:-25575}"
  if [[ ! "$RCON_PORT" =~ ^[0-9]+$ ]] || (( RCON_PORT < 1 || RCON_PORT > 65535 )); then echo "Invalid RCON port." >&2; exit 1; fi

  SESSION_SECRET="$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')"
  python3 - "$ENV_FILE" "$RCON_PORT" "$WHITELIST_FILE" 3<<<"$RCON_PASSWORD" 4<<<"$SESSION_SECRET" <<'PY'
import os
import sys
path, rcon_port, whitelist = sys.argv[1:]
rcon_password = os.fdopen(3).read().rstrip("\n")
session_secret = os.fdopen(4).read().rstrip("\n")
def quote(value):
    if "\n" in value or "\r" in value: raise SystemExit("Newlines are not permitted")
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'
with open(path, "w", encoding="utf-8") as f:
    f.write('APP_HOST="0.0.0.0"\nAPP_PORT="8765"\nCOOKIE_SECURE="false"\n')
    f.write("SESSION_SECRET=" + quote(session_secret) + "\n")
    f.write('RCON_HOST="127.0.0.1"\n')
    f.write("RCON_PORT=" + quote(rcon_port) + "\n")
    f.write("RCON_PASSWORD=" + quote(rcon_password) + "\n")
    f.write("WHITELIST_FILE=" + quote(whitelist) + "\n")
    f.write('FLOODGATE_USERNAME_PREFIX="."\n')
    f.write('VERIFY_TIMEOUT_SECONDS="6"\n')
    f.write('RCON_LOCK_TIMEOUT_SECONDS="10"\n')
    f.write('MAX_THREADS="32"\n')
    f.write('PENDING_FILE="/var/lib/minecraft-whitelist-manager/pending.json"\n')
    f.write('PENDING_RETRY_SECONDS="20"\n')
    f.write("# Hide a section when the server does not support it (0 = hidden).\n")
    f.write('ENABLE_BEDROCK="1"\n')
    f.write('ENABLE_JAVA="1"\n')
    f.write("# Optional TLS instead of Tailscale Serve. Create the files first.\n")
    f.write('# TLS_CERT="/etc/minecraft-whitelist-manager/cert.pem"\n')
    f.write('# TLS_KEY="/etc/minecraft-whitelist-manager/key.pem"\n')
    f.write("# Optional comma-separated Host allowlist. Empty = loopback, non-public IPs, hostname and *.ts.net.\n")
    f.write('ALLOWED_HOSTS=""\n')
    f.write("# Optional comma-separated Tailscale logins for Serve-only access. Empty = any tailnet user.\n")
    f.write('ALLOWED_TAILSCALE_USERS=""\n')
PY
  chmod 0600 "$ENV_FILE"; chown root:root "$ENV_FILE"
  unset RCON_PASSWORD SESSION_SECRET
else
  echo "Existing $ENV_FILE found; keeping RCON settings and session secret unchanged."
fi

if [[ "${SKIP_RCON_CHECK:-0}" != "1" ]]; then
  RCON_HOST_VALUE="$(read_env_value RCON_HOST)"; RCON_HOST_VALUE="${RCON_HOST_VALUE:-127.0.0.1}"
  RCON_PORT_VALUE="$(read_env_value RCON_PORT)"; RCON_PORT_VALUE="${RCON_PORT_VALUE:-25575}"
  RCON_PASSWORD_VALUE="$(read_env_value RCON_PASSWORD)"
  if [[ -z "$RCON_PASSWORD_VALUE" ]]; then
    echo "RCON_PASSWORD is missing from $ENV_FILE." >&2
    exit 1
  fi
  echo "Checking RCON at $RCON_HOST_VALUE:$RCON_PORT_VALUE..."
  if ! python3 - "$RCON_HOST_VALUE" "$RCON_PORT_VALUE" 3<<<"$RCON_PASSWORD_VALUE" <<'PY'
import os
import socket
import struct
import sys

host, port_text = sys.argv[1], sys.argv[2]
password = os.fdopen(3).read().rstrip("\n")
try:
    port = int(port_text)
except ValueError:
    raise SystemExit(f"invalid RCON port {port_text!r}")


def packet(request_id, packet_type, body):
    payload = struct.pack("<ii", request_id, packet_type) + body.encode("utf-8") + b"\x00\x00"
    return struct.pack("<i", len(payload)) + payload


def read_exact(sock, length):
    data = bytearray()
    while len(data) < length:
        chunk = sock.recv(length - len(data))
        if not chunk:
            raise ConnectionError("RCON connection closed")
        data.extend(chunk)
    return bytes(data)


def read_packet(sock):
    length = struct.unpack("<i", read_exact(sock, 4))[0]
    if length < 10 or length > 1_000_000:
        raise ValueError("invalid RCON response length")
    header = read_exact(sock, length)[:8]
    return struct.unpack("<ii", header)


try:
    with socket.create_connection((host, port), timeout=5) as sock:
        sock.settimeout(5)
        sock.sendall(packet(1, 3, password))
        for _ in range(3):
            request_id, packet_type = read_packet(sock)
            if request_id == -1:
                raise SystemExit("RCON authentication failed; the password is wrong")
            if request_id == 1 and packet_type == 2:
                break
        else:
            raise SystemExit("unexpected RCON authentication response")
except OSError as exc:
    raise SystemExit(f"cannot reach RCON at {host}:{port}: {exc}")
PY
  then
    echo "RCON preflight failed. Fix the RCON server settings or the password/port in $ENV_FILE." >&2
    echo "Re-run with SKIP_RCON_CHECK=1 to install without checking (for example if the server is stopped)." >&2
    exit 1
  fi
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
Environment=PYTHONDONTWRITEBYTECODE=1
# Pending additions are stored here so they survive restarts.
StateDirectory=minecraft-whitelist-manager
StateDirectoryMode=0700
ExecStart=$PYTHON_BIN $APP_DIR/app.py
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true
PrivateDevices=true
ProtectHome=true
ProtectSystem=strict
# ProtectSystem=strict already makes the whitelist read-only. Binding the
# individual file here could hide the new inode if the server replaces it.
ReadOnlyPaths=$APP_DIR
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
ProtectProc=invisible
ProcSubset=pid
LockPersonality=true
RestrictSUIDSGID=true
RestrictNamespaces=true
RestrictRealtime=true
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
CapabilityBoundingSet=
AmbientCapabilities=
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
MemoryMax=256M
TasksMax=128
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
