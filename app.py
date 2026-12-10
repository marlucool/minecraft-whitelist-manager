#!/usr/bin/env python3
"""Private, single-admin Floodgate whitelist manager. Python standard library only."""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import html
import ipaddress
import json
import logging
import os
import re
import secrets
import select
import signal
import socket
import ssl
import struct
import sys
import threading
import time
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

APP_DIR = os.path.dirname(os.path.abspath(__file__))


def parse_config_file(path: str) -> dict[str, str]:
    """Read a key=value settings file.

    Blank lines and # comments are ignored, an optional "export " prefix is
    accepted and values may be wrapped in single or double quotes.
    """
    values: dict[str, str] = {}
    try:
        # utf-8-sig also accepts a byte order mark, which Windows editors add.
        with open(path, encoding="utf-8-sig") as handle:
            lines = handle.readlines()
    except OSError:
        return values
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("export "):
            stripped = stripped[len("export ") :].strip()
        if "=" not in stripped:
            continue
        key, _, raw = stripped.partition("=")
        key = key.strip()
        if not key:
            continue
        value = raw.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {'"', "'"}:
            value = value[1:-1]
            if value[:1] == '"':
                value = value.replace("\\n", "\n").replace('\\"', '"').replace("\\\\", "\\")
        values[key] = value
    return values


def apply_config_file(path: str) -> list[str]:
    """Apply file settings; real environment variables always win."""
    applied: list[str] = []
    for key, value in parse_config_file(path).items():
        if key not in os.environ:
            os.environ[key] = value
            applied.append(key)
    return applied


def default_config_path() -> str:
    """A config.env next to app.py is picked up automatically."""
    candidate = os.path.join(APP_DIR, "config.env")
    return candidate if os.path.isfile(candidate) else ""


def config_path_from_argv(argv: list[str]) -> str:
    """Find --config before the settings are read, so it can be applied early."""
    for index, item in enumerate(argv):
        if item == "--config" and index + 1 < len(argv):
            return argv[index + 1]
        if item.startswith("--config="):
            return item.split("=", 1)[1]
    return ""


def env_flag(name: str, default: bool = True) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() not in {"0", "false", "no", "off", ""}


def env_int(name: str, default: int, invalid: int | None = None) -> int:
    """Read an integer setting.

    An empty value uses the default. A value that is not a number becomes
    `invalid` when one is given, so the preflight check can report it.
    """
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        return default if invalid is None else invalid


def env_float(name: str, default: float) -> float:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        return float(raw)
    except ValueError:
        return default


def first_existing(paths: list[str]) -> str:
    for path in paths:
        if path and os.path.isfile(path):
            return path
    return ""


def default_pending_path() -> str:
    """Per-platform location for the pending-additions file."""
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
        directory = os.path.join(base, "minecraft-whitelist-manager")
    elif sys.platform == "darwin":
        directory = os.path.join(
            os.path.expanduser("~"), "Library", "Application Support", "minecraft-whitelist-manager"
        )
    else:
        # Matches the systemd StateDirectory used by install.sh.
        directory = "/var/lib/minecraft-whitelist-manager"
    return os.path.join(directory, "pending.json")


# Settings may come from the environment or from a settings file. The file is
# only applied for keys that are not already present in the environment, so a
# systemd EnvironmentFile or a Docker environment always takes precedence.
STARTUP_CONFIG = (
    config_path_from_argv(sys.argv[1:]) or os.getenv("CONFIG_FILE", "") or default_config_path()
)
if STARTUP_CONFIG:
    apply_config_file(STARTUP_CONFIG)


SESSION_SECONDS = 8 * 60 * 60
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
MAX_BODY = 8192
NAME_RE = re.compile(r"^[A-Za-z0-9 _.-]{1,32}$")
JAVA_NAME_RE = re.compile(r"^[A-Za-z0-9_]{3,16}$")
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$")
BEDROCK_UUID_PREFIX = "00000000-0000-0000-0009-"
VERIFY_POLL_INTERVAL_SECONDS = 0.2
RCON_IDLE_TIMEOUT_SECONDS = 0.15
FLASH_SECONDS = 60
REQUEST_TIMEOUT_SECONDS = 15
LOOPBACK_ADDRESSES = {"127.0.0.1", "::1"}


def reload_settings_from_environment() -> None:
    """(Re)read every setting from the environment.

    This runs once at import time and again after a settings file has been
    applied, so a file passed with --config is picked up as well.
    """
    global HOST, PORT, SESSION_SECRET, COOKIE_SECURE, RCON_HOST, RCON_PORT
    global RCON_PASSWORD, WHITELIST_FILE, PENDING_FILE, PENDING_RETRY_SECONDS
    global FLOODGATE_USERNAME_PREFIX, VERIFY_TIMEOUT_SECONDS, RCON_LOCK_TIMEOUT_SECONDS
    global MAX_THREADS, ALLOWED_HOSTS, ALLOWED_TAILSCALE_USERS
    global ENABLE_BEDROCK, ENABLE_JAVA, TLS_CERT, TLS_KEY

    HOST = os.getenv("APP_HOST", "127.0.0.1")
    PORT = env_int("APP_PORT", 8765, invalid=0)
    SESSION_SECRET = os.getenv("SESSION_SECRET", "")
    COOKIE_SECURE = env_flag("COOKIE_SECURE")
    RCON_HOST = os.getenv("RCON_HOST", "127.0.0.1")
    RCON_PORT = env_int("RCON_PORT", 25575, invalid=0)
    RCON_PASSWORD = os.getenv("RCON_PASSWORD", "")
    WHITELIST_FILE = os.getenv("WHITELIST_FILE") or first_existing(
        [os.path.join(os.getcwd(), "whitelist.json"), "/tank/minecraft/whitelist.json"]
    ) or "whitelist.json"
    # Pending additions are stored in the service state directory when the
    # installer sets it up and in a per-platform default otherwise.
    PENDING_FILE = os.getenv("PENDING_FILE") or default_pending_path()
    PENDING_RETRY_SECONDS = max(5.0, env_float("PENDING_RETRY_SECONDS", 20.0))
    # Floodgate prepends this to Bedrock usernames (config.yml username-prefix).
    FLOODGATE_USERNAME_PREFIX = os.getenv("FLOODGATE_USERNAME_PREFIX", ".")
    VERIFY_TIMEOUT_SECONDS = env_float("VERIFY_TIMEOUT_SECONDS", 6.0)
    RCON_LOCK_TIMEOUT_SECONDS = env_float("RCON_LOCK_TIMEOUT_SECONDS", 10.0)
    MAX_THREADS = max(1, env_int("MAX_THREADS", 32))
    # Optional allowlist hardening against DNS rebinding. Entries may be hostnames
    # or host:port pairs. When empty, the defaults below are used.
    ALLOWED_HOSTS = {
        value.strip().lower() for value in os.getenv("ALLOWED_HOSTS", "").split(",") if value.strip()
    }
    # When set, only requests proxied from loopback with a matching
    # Tailscale-User-Login header (Tailscale Serve) are accepted.
    ALLOWED_TAILSCALE_USERS = {
        value.strip().lower()
        for value in os.getenv("ALLOWED_TAILSCALE_USERS", "").split(",")
        if value.strip()
    }
    # Server features can be switched off so the UI only shows what the target
    # server actually supports (for example a Java-only server without Floodgate).
    ENABLE_BEDROCK = env_flag("ENABLE_BEDROCK")
    ENABLE_JAVA = env_flag("ENABLE_JAVA")
    # Optional TLS for setups that do not use Tailscale Serve.
    TLS_CERT = os.getenv("TLS_CERT", "")
    TLS_KEY = os.getenv("TLS_KEY", "")


reload_settings_from_environment()
# RCON mutations share Floodgate whitelist state; do not overlap them.
RCON_LOCK = threading.Lock()
# Pending additions (players Floodgate cannot resolve yet) survive restarts.
PENDING_LOCK = threading.RLock()
PENDING_WAKE = threading.Event()
_PENDING_CACHE: list[dict[str, str]] | None = None
_PENDING_CACHE_PATH: str | None = None
# Set while the pending file exists but cannot be read or parsed. The manager
# refuses to write the file in that state, so a broken file is never silently
# replaced by an empty queue.
_PENDING_LOAD_ERROR: str | None = None
# Pending entries that can never work (for example a hand-edited name). They
# stay in the file, but the worker stops retrying them every cycle.
_PENDING_SKIPPED: set[tuple[str, str]] = set()


def normalize_host(value: str) -> str:
    return value.strip().lower().rstrip(".")


def split_host_port(value: str) -> tuple[str, str]:
    """Split 'host:port', '[::1]:port' or bare host into (host, port)."""
    host = normalize_host(value)
    if host.startswith("["):
        closing = host.find("]")
        if closing != -1:
            return host[1:closing], host[closing + 1 :].lstrip(":")
    elif host.count(":") == 1:
        name, _, port = host.partition(":")
        return name, port
    return host, ""


def default_host_allowed(value: str) -> bool:
    """Accept loopback, non-public IP literals, the machine's hostname and *.ts.net."""
    host, _ = split_host_port(value)
    if not host:
        return False
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        # Non-global includes RFC1918 LANs and Tailscale's 100.64.0.0/10.
        return not address.is_global
    if host.endswith(".ts.net"):
        return True
    machine = normalize_host(socket.gethostname())
    return bool(machine) and host == machine


def valid_bind_host(value: str) -> bool:
    """Accept localhost and any IP literal as a bind address."""
    candidate = value.strip()
    if not candidate:
        return False
    if candidate.lower() == "localhost":
        return True
    try:
        ipaddress.ip_address(candidate)
    except ValueError:
        return False
    return True


def constant_time_equal(left: str, right: str) -> bool:
    """Compare secrets without leaking length, tolerating non-ASCII input."""
    try:
        return hmac.compare_digest(left.encode("utf-8"), right.encode("utf-8"))
    except (UnicodeError, TypeError):
        return False


def session_cookie_value() -> str:
    expires = int(time.time()) + SESSION_SECONDS
    nonce = secrets.token_urlsafe(24)
    payload = f"{expires}.{nonce}"
    signature = hmac.new(SESSION_SECRET.encode(), payload.encode(), hashlib.sha256).hexdigest()
    return f"{payload}.{signature}"


def valid_session(value: str) -> bool:
    try:
        expires_text, nonce, signature = value.split(".", 2)
        payload = f"{expires_text}.{nonce}"
        expected = hmac.new(SESSION_SECRET.encode(), payload.encode(), hashlib.sha256).hexdigest()
        return int(expires_text) >= int(time.time()) and constant_time_equal(signature, expected)
    except (ValueError, TypeError):
        return False


def csrf_for_session(value: str) -> str:
    return hmac.new(SESSION_SECRET.encode(), ("csrf:" + value).encode(), hashlib.sha256).hexdigest()


def flash_value(status: str, message: str) -> str:
    """Signed, self-clearing notice so gamertags never appear in URLs or logs."""
    payload = (
        base64.urlsafe_b64encode(json.dumps({"s": status, "m": message}, separators=(",", ":")).encode())
        .decode()
        .rstrip("=")
    )
    signature = hmac.new(SESSION_SECRET.encode(), ("flash:" + payload).encode(), hashlib.sha256).hexdigest()
    return f"{payload}.{signature}"


def read_flash(value: str) -> tuple[str, str] | None:
    try:
        payload, signature = value.rsplit(".", 1)
        expected = hmac.new(SESSION_SECRET.encode(), ("flash:" + payload).encode(), hashlib.sha256).hexdigest()
        if not constant_time_equal(signature, expected):
            return None
        padded = payload + "=" * (-len(payload) % 4)
        data = json.loads(base64.urlsafe_b64decode(padded.encode()).decode("utf-8"))
        status = str(data.get("s", "info"))
        message = str(data.get("m", ""))[:240]
        return (status if status in {"success", "info", "error"} else "info"), message
    except (ValueError, TypeError, KeyError, UnicodeError, json.JSONDecodeError):
        return None


def login_challenge_value() -> str:
    nonce = secrets.token_urlsafe(32)
    signature = hmac.new(SESSION_SECRET.encode(), ("login:" + nonce).encode(), hashlib.sha256).hexdigest()
    return f"{nonce}.{signature}"


def valid_login_challenge(cookie_value: str, submitted_value: str) -> bool:
    if not cookie_value or not submitted_value:
        return False
    expected = hmac.new(
        SESSION_SECRET.encode(),
        ("login:" + cookie_value.rsplit(".", 1)[0]).encode(),
        hashlib.sha256,
    ).hexdigest()
    try:
        nonce, signature = cookie_value.rsplit(".", 1)
    except ValueError:
        return False
    return constant_time_equal(cookie_value, submitted_value) and constant_time_equal(signature, expected)


def rcon_packet(sock: socket.socket, request_id: int, packet_type: int, body: str) -> None:
    payload = struct.pack("<ii", request_id, packet_type) + body.encode("utf-8") + b"\x00\x00"
    sock.sendall(struct.pack("<i", len(payload)) + payload)


def rcon_read(sock: socket.socket) -> tuple[int, int, str]:
    def read_exact(length: int) -> bytes:
        chunks = bytearray()
        while len(chunks) < length:
            chunk = sock.recv(length - len(chunks))
            if not chunk:
                raise ConnectionError("RCON connection closed")
            chunks.extend(chunk)
        return bytes(chunks)

    length = struct.unpack("<i", read_exact(4))[0]
    if length < 10 or length > 1_000_000:
        raise ValueError("Invalid RCON response length")
    packet = read_exact(length)
    request_id, packet_type = struct.unpack("<ii", packet[:8])
    if packet[-2:] != b"\x00\x00":
        raise ValueError("Invalid RCON response terminator")
    body = packet[8:-2].decode("utf-8", errors="replace")
    return request_id, packet_type, body


def is_bedrock_uuid(uuid: str) -> bool:
    return uuid.casefold().startswith(BEDROCK_UUID_PREFIX)


def validate_identifier(identifier: str) -> None:
    if NAME_RE.fullmatch(identifier):
        return
    if UUID_RE.fullmatch(identifier):
        if is_bedrock_uuid(identifier):
            return
        raise ValueError("Only Floodgate UUIDs (00000000-0000-0000-0009-…) can be managed here.")
    raise ValueError("Enter a valid Bedrock gamertag or whitelist UUID.")


def validate_java_name(name: str) -> None:
    """Accept only vanilla Java usernames so they cannot inject RCON arguments."""
    if not JAVA_NAME_RE.fullmatch(name):
        raise ValueError("Enter a valid Java username (3-16 characters, letters, digits or underscore).")


def player_kind(player: dict[str, str]) -> str:
    """Classify a whitelist.json row as a Bedrock or a Java entry."""
    return "bedrock" if is_bedrock_uuid(player["uuid"]) else "java"


def rcon_command_response(sock: socket.socket, request_id: int) -> str:
    """Collect every response packet for a command, including split replies.

    The RCON protocol has no end-of-response marker that every server
    implementation sends, so the reply is collected until the connection is
    idle for RCON_IDLE_TIMEOUT_SECONDS. Every packet is matched against the
    request id, so a late packet from another command is rejected instead of
    being mixed into the answer.
    """
    chunks: list[str] = []
    while True:
        try:
            response_id, packet_type, body = rcon_read(sock)
        except ConnectionError:
            if chunks:
                break
            raise
        if response_id != request_id:
            raise RuntimeError("Unexpected RCON command response.")
        if packet_type == 0:
            chunks.append(body)
        if not select.select([sock], [], [], RCON_IDLE_TIMEOUT_SECONDS)[0]:
            break
    return "".join(chunks)


def run_rcon_command(command: str) -> str:
    """Authenticate to RCON and run one command, returning the full reply."""
    with socket.create_connection((RCON_HOST, RCON_PORT), timeout=5) as sock:
        sock.settimeout(5)
        rcon_packet(sock, 1, 3, RCON_PASSWORD)
        for _ in range(3):
            auth_id, auth_type, _ = rcon_read(sock)
            if auth_id == -1:
                raise RuntimeError("RCON authentication failed. Check the server RCON settings.")
            if auth_id == 1 and auth_type == 2:
                break
        else:
            raise RuntimeError("Unexpected RCON authentication response.")
        rcon_packet(sock, 2, 2, command)
        return rcon_command_response(sock, 2).strip()


def run_fwhitelist(action: str, gamertag: str) -> str:
    if action not in {"add", "remove"}:
        raise ValueError("Unsupported whitelist operation.")
    validate_identifier(gamertag)
    # The allow-list above excludes quotes, backslashes, semicolons and command separators.
    command = f'fwhitelist {action} "{gamertag}"'
    return run_rcon_command(command)


def run_vanilla_whitelist(action: str, name: str) -> str:
    """Use the server's vanilla whitelist command for Java players."""
    if action not in {"add", "remove"}:
        raise ValueError("Unsupported whitelist operation.")
    validate_java_name(name)
    # JAVA_NAME_RE allows only letters, digits and underscores, so the name can
    # never add command arguments or separators.
    command = f"whitelist {action} {name}"
    return run_rcon_command(command)


def run_whitelist_command(kind: str, action: str, identifier: str) -> str:
    if kind == "bedrock":
        return run_fwhitelist(action, identifier)
    if kind == "java":
        return run_vanilla_whitelist(action, identifier)
    raise ValueError("Unsupported player type.")


def find_bedrock_entry(players: list[dict[str, str]], identifier: str) -> dict[str, str] | None:
    """Find a Bedrock entry by exact UUID or Floodgate-prefixed gamertag."""
    if UUID_RE.fullmatch(identifier):
        return next(
            (
                player
                for player in players
                if is_bedrock_uuid(player["uuid"]) and player["uuid"].casefold() == identifier.casefold()
            ),
            None,
        )

    # Floodgate stores usernames as prefix + gamertag (spaces become underscores).
    expected_names = {
        (FLOODGATE_USERNAME_PREFIX + identifier).casefold(),
        (FLOODGATE_USERNAME_PREFIX + identifier.replace(" ", "_")).casefold(),
    }
    for player in players:
        if not is_bedrock_uuid(player["uuid"]):
            continue
        if player["name"].casefold() in expected_names:
            return player
    return None


def find_java_entry(players: list[dict[str, str]], identifier: str) -> dict[str, str] | None:
    """Find a Java entry by its username (vanilla stores the canonical case)."""
    expected = identifier.casefold()
    for player in players:
        if is_bedrock_uuid(player["uuid"]):
            continue
        if player["name"].casefold() == expected:
            return player
    return None


def find_player_entry(players: list[dict[str, str]], kind: str, identifier: str) -> dict[str, str] | None:
    if kind == "bedrock":
        return find_bedrock_entry(players, identifier)
    if kind == "java":
        return find_java_entry(players, identifier)
    raise ValueError("Unsupported player type.")


def fwhitelist_error(response: str) -> str | None:
    """Recognise explicit Floodgate errors; an empty RCON reply is not success."""
    message = response.strip()
    lowered = message.casefold()
    if "unknown command" in lowered or ("fwhitelist" in lowered and "not a valid" in lowered):
        return (
            "The server does not know the 'fwhitelist' command. Floodgate is not installed or not "
            "loaded on this server, so Bedrock players cannot be whitelisted. Install Floodgate, or "
            "use the Java section if this is a Java-only server."
        )
    error_markers = (
        "unable to find any existing account",
        "unable to find user in our cache",
        "global api is temporarily unavailable",
        "given username is too short",
        "given username is too long",
        "invalid command syntax",
        "unknown command",
        "no permission",
        "you do not have permission",
        "not have permission",
    )
    if any(marker in lowered for marker in error_markers):
        return message
    return None


JAVA_ERROR_MARKERS = (
    "does not exist",
    "unknown command",
    "no permission",
    "not have permission",
    "invalid",
    "failed to add",
    "failed to remove",
)

# Floodgate can only resolve an account once the player has been seen by the
# server. These replies mean "not yet known", not "this request was wrong".
PENDING_ERROR_MARKERS = (
    "unable to find any existing account",
    "unable to find user in our cache",
    "has not joined",
    "hasn't joined",
)


def whitelist_command_error(kind: str, response: str) -> str | None:
    """Recognise explicit server errors; an empty RCON reply is not success."""
    if kind == "bedrock":
        return fwhitelist_error(response)
    if kind == "java":
        message = response.strip()
        lowered = message.casefold()
        if any(marker in lowered for marker in JAVA_ERROR_MARKERS):
            return message
        return None
    raise ValueError("Unsupported player type.")


def is_pending_candidate(kind: str, response: str) -> bool:
    """True when the server could not resolve the account yet."""
    if kind != "bedrock":
        return False
    lowered = response.casefold()
    return any(marker in lowered for marker in PENDING_ERROR_MARKERS)


def _pending_key(kind: str, identifier: str) -> tuple[str, str]:
    return kind, identifier.casefold()


def _load_pending_locked() -> list[dict[str, str]]:
    """Read the pending list from disk once and keep it in memory."""
    global _PENDING_CACHE, _PENDING_CACHE_PATH, _PENDING_LOAD_ERROR
    if _PENDING_CACHE is not None and _PENDING_CACHE_PATH == PENDING_FILE and not _PENDING_LOAD_ERROR:
        return _PENDING_CACHE
    entries: list[dict[str, str]] = []
    try:
        with open(PENDING_FILE, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except FileNotFoundError:
        data = []
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        # The file exists but cannot be used. Treating it as an empty queue
        # would let the next write destroy the entries that are still on disk,
        # so the manager keeps the last known list, refuses to write and waits
        # for the administrator to repair or remove the file.
        _PENDING_LOAD_ERROR = str(exc)
        logging.error(
            "Could not read pending whitelist file %s: %s. Pending writes stay disabled until the file can be read again.",
            PENDING_FILE,
            exc,
        )
        return list(_PENDING_CACHE) if _PENDING_CACHE is not None else []
    _PENDING_LOAD_ERROR = None
    if isinstance(data, list):
        for item in data:
            if not isinstance(item, dict):
                continue
            kind = str(item.get("kind", "bedrock")).strip().lower()
            identifier = str(item.get("identifier", "")).strip()
            if kind in {"bedrock", "java"} and identifier:
                entries.append({"kind": kind, "identifier": identifier})
    _PENDING_CACHE = entries
    _PENDING_CACHE_PATH = PENDING_FILE
    return entries


def pending_file_problem() -> str | None:
    """Return a message when the pending file cannot be read."""
    if not _PENDING_LOAD_ERROR:
        return None
    return f"The pending file {PENDING_FILE} could not be read ({_PENDING_LOAD_ERROR}). Pending changes are disabled so the file is not overwritten."


def _save_pending_locked(entries: list[dict[str, str]]) -> bool:
    """Persist the pending list atomically; never leave a half-written file."""
    global _PENDING_CACHE, _PENDING_CACHE_PATH
    if _PENDING_LOAD_ERROR:
        logging.error(
            "Refusing to write the pending whitelist file %s because it could not be read: %s",
            PENDING_FILE,
            _PENDING_LOAD_ERROR,
        )
        return False
    temporary = f"{PENDING_FILE}.tmp"
    try:
        directory = os.path.dirname(PENDING_FILE)
        if directory:
            os.makedirs(directory, exist_ok=True)
        with open(temporary, "w", encoding="utf-8") as handle:
            json.dump(entries, handle, indent=2)
            handle.write("\n")
            handle.flush()
            try:
                os.fsync(handle.fileno())
            except OSError:
                # Flushing to disk is best effort; the file is still replaced safely.
                pass
        os.replace(temporary, PENDING_FILE)
    except OSError as exc:
        logging.warning("Could not write pending whitelist file %s: %s", PENDING_FILE, exc)
        try:
            os.unlink(temporary)
        except OSError:
            pass
        return False
    # The in-memory copy is only refreshed once the new list is safely on disk,
    # so a failed write never leaves memory and file out of sync.
    _PENDING_CACHE = entries
    _PENDING_CACHE_PATH = PENDING_FILE
    return True


def read_pending() -> list[dict[str, str]]:
    with PENDING_LOCK:
        return [dict(entry) for entry in _load_pending_locked()]


def add_pending(kind: str, identifier: str) -> bool:
    """Remember a player that could not be whitelisted yet."""
    with PENDING_LOCK:
        entries = _load_pending_locked()
        key = _pending_key(kind, identifier)
        if any(_pending_key(entry["kind"], entry["identifier"]) == key for entry in entries):
            return True
        saved = _save_pending_locked(entries + [{"kind": kind, "identifier": identifier}])
        if saved:
            PENDING_WAKE.set()
        return saved


PENDING_REMOVED = "removed"
PENDING_MISSING = "missing"
PENDING_FAILED = "failed"


def discard_pending_result(kind: str, identifier: str) -> str:
    """Remove a pending player and report what happened.

    "removed" - the entry is gone from the pending file.
    "missing" - there was no such entry.
    "failed"  - the file could not be written, so the entry is still saved.
    """
    with PENDING_LOCK:
        entries = _load_pending_locked()
        key = _pending_key(kind, identifier)
        remaining = [
            entry for entry in entries if _pending_key(entry["kind"], entry["identifier"]) != key
        ]
        if len(remaining) == len(entries):
            return PENDING_MISSING
        if not _save_pending_locked(remaining):
            return PENDING_FAILED
        return PENDING_REMOVED


def discard_pending(kind: str, identifier: str) -> bool:
    """Forget a pending player; returns True when an entry was removed and stored."""
    return discard_pending_result(kind, identifier) == PENDING_REMOVED


def queue_pending_entry(kind: str, identifier: str) -> tuple[str, str]:
    """Save a player for later and tell the admin what will happen next."""
    if add_pending(kind, identifier):
        return "info", (
            f"{identifier} is saved as pending. Floodgate cannot resolve the account yet, so the "
            "manager keeps it and adds it automatically as soon as the player joins the server once."
        )
    return "error", (
        f"{identifier} could not be resolved and the pending entry could not be written to disk. "
        "Check the pending file permissions and try again; the request was not saved."
    )


def change_whitelist(
    action: str,
    identifier: str,
    timeout: float = VERIFY_TIMEOUT_SECONDS,
    kind: str = "bedrock",
    queue_on_failure: bool = True,
) -> tuple[str, str]:
    """Run one whitelist mutation and verify the expected state in whitelist.json."""
    if action not in {"add", "remove"}:
        raise ValueError("Unsupported whitelist operation.")
    if kind not in {"bedrock", "java"}:
        raise ValueError("Unsupported player type.")
    if kind == "bedrock" and not ENABLE_BEDROCK:
        raise ValueError("Bedrock whitelisting is disabled (ENABLE_BEDROCK=0).")
    if kind == "java" and not ENABLE_JAVA:
        raise ValueError("Java whitelisting is disabled (ENABLE_JAVA=0).")
    if kind == "bedrock":
        validate_identifier(identifier)
    else:
        validate_java_name(identifier)

    if not RCON_LOCK.acquire(timeout=max(0.0, RCON_LOCK_TIMEOUT_SECONDS)):
        return "error", "Another whitelist change is still running. Try again in a moment."
    try:
        before = read_whitelist_with_retry()
        existing = find_player_entry(before, kind, identifier)
        display_name = existing["name"] if existing else identifier

        if action == "add" and existing:
            discard_pending(kind, identifier)
            return "info", f"{display_name} is already on the whitelist."
        if action == "remove" and not existing:
            return "info", f"{identifier} is not on the whitelist."

        response = run_whitelist_command(kind, action, identifier)
        explicit_error = whitelist_command_error(kind, response)
        if explicit_error:
            if action == "add" and queue_on_failure and is_pending_candidate(kind, response):
                return queue_pending_entry(kind, identifier)
            return "error", explicit_error

        deadline = time.monotonic() + max(0.0, timeout)
        last_read_error: Exception | None = None
        while True:
            try:
                latest_players = read_whitelist()
                last_read_error = None
                now_present = find_player_entry(latest_players, kind, identifier) is not None
                if (action == "add" and now_present) or (action == "remove" and not now_present):
                    if action == "add":
                        added = find_player_entry(latest_players, kind, identifier)
                        discard_pending(kind, identifier)
                        return "success", f"Added {added['name'] if added else identifier} to the whitelist."
                    discard_pending(kind, identifier)
                    return "success", f"Removed {display_name} from the whitelist."
            except (OSError, ValueError, json.JSONDecodeError) as exc:
                last_read_error = exc

            if time.monotonic() >= deadline:
                break
            time.sleep(VERIFY_POLL_INTERVAL_SECONDS)

        if last_read_error:
            return "error", "The command was sent, but the manager could not read whitelist.json to verify the result. Check the manager's file permissions."
        if action == "add":
            if kind == "bedrock" and queue_on_failure:
                # Floodgate could not resolve the account (yet). Keep the
                # request so it is applied as soon as the player joins.
                return queue_pending_entry(kind, identifier)
            if kind == "java":
                return "error", f"The server did not add {identifier}. Check the Java username spelling."
            return "error", (
                f"Floodgate did not add {identifier}. Check the gamertag spelling. "
                "If this is a new player, they may need to join a Geyser server once before Floodgate can resolve their account."
            )
        if kind == "java":
            detail = f" The server replied: {response}" if response else ""
            return "error", f"The server did not remove {display_name}; the whitelist entry is still present.{detail}"
        detail = f" Floodgate replied: {response}" if response else ""
        return "error", f"Floodgate did not remove {display_name}; the whitelist entry is still present.{detail}"
    finally:
        RCON_LOCK.release()


def process_pending_entries() -> None:
    """Retry every pending player; Floodgate resolves them after their first join."""
    for entry in read_pending():
        kind = entry["kind"]
        identifier = entry["identifier"]
        key = _pending_key(kind, identifier)
        if key in _PENDING_SKIPPED:
            continue
        try:
            status, message = change_whitelist(
                "add",
                identifier,
                kind=kind,
                queue_on_failure=False,
                timeout=VERIFY_TIMEOUT_SECONDS,
            )
        except ValueError as exc:
            # The saved entry is not a usable player name (a hand-edited file,
            # for example). Keep it on disk for the administrator, but stop
            # retrying it every cycle.
            _PENDING_SKIPPED.add(key)
            logging.warning("Pending entry %s is not a valid player name and is skipped: %s", identifier, exc)
            continue
        except (OSError, RuntimeError, ConnectionError, socket.timeout) as exc:
            logging.warning("Pending whitelist retry failed for %s: %s", identifier, exc)
            continue
        if status == "success" or (status == "info" and "already on the whitelist" in message.casefold()):
            discard_pending(kind, identifier)
            logging.info("Pending player is now whitelisted: %s", identifier)
        else:
            logging.info("Pending player is still waiting: %s (%s)", identifier, message)


def pending_worker() -> None:
    """Background loop that applies pending players as soon as they can be resolved."""
    while True:
        PENDING_WAKE.wait(timeout=PENDING_RETRY_SECONDS)
        PENDING_WAKE.clear()
        try:
            process_pending_entries()
        except Exception as exc:  # never let the worker thread die
            logging.warning("Pending whitelist worker error: %s", exc)


def read_whitelist() -> list[dict[str, str]]:
    with open(WHITELIST_FILE, "r", encoding="utf-8") as file:
        data = json.load(file)
    if not isinstance(data, list):
        raise ValueError("whitelist.json is not a JSON list")
    players: list[dict[str, str]] = []
    for item in data:
        if isinstance(item, dict):
            name = str(item.get("name", "Unknown"))
            players.append({"name": name, "uuid": str(item.get("uuid", ""))})
    return sorted(players, key=lambda item: item["name"].casefold())


def read_whitelist_with_retry(attempts: int = 3, delay: float = 0.05) -> list[dict[str, str]]:
    """Retry transient parse errors caused by the server rewriting whitelist.json."""
    last_error: Exception | None = None
    for attempt in range(attempts):
        try:
            return read_whitelist()
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            last_error = exc
            if attempt + 1 < attempts:
                time.sleep(delay)
    if last_error is not None:
        raise last_error
    raise RuntimeError("Could not read whitelist.json")


def player_row(player: dict[str, str], session: str) -> str:
    """Render one whitelist row; Bedrock and Java entries can both be removed."""
    kind = player_kind(player)
    identifier = player["uuid"] if kind == "bedrock" else player["name"]
    action = (
        f'<form class="inline" method="post" action="/remove">'
        f'<input type="hidden" name="csrf" value="{csrf_for_session(session)}">'
        f'<input type="hidden" name="kind" value="{kind}">'
        f'<input type="hidden" name="gamertag" value="{html.escape(identifier, quote=True)}">'
        f'<button class="danger" type="submit">Remove</button></form>'
    )
    return (
        f'<div class="player" data-name="{html.escape(player["name"], quote=True)}">'
        f'<div><strong>{html.escape(player["name"])}</strong>'
        f'<div class="small">{html.escape(player["uuid"])}</div></div>'
        f'<div class="row-actions"><span class="tag">{kind.title()}</span>{action}</div></div>'
    )


def pending_row(entry: dict[str, str], session: str) -> str:
    """Render one saved-but-not-yet-applied player."""
    kind = entry["kind"]
    identifier = entry["identifier"]
    action = (
        f'<form class="inline" method="post" action="/pending/cancel">'
        f'<input type="hidden" name="csrf" value="{csrf_for_session(session)}">'
        f'<input type="hidden" name="kind" value="{html.escape(kind, quote=True)}">'
        f'<input type="hidden" name="gamertag" value="{html.escape(identifier, quote=True)}">'
        f'<button class="secondary" type="submit">Cancel</button></form>'
    )
    return (
        f'<div class="player" data-name="{html.escape(identifier, quote=True)}">'
        f'<div><strong>{html.escape(identifier)}</strong>'
        f'<div class="small">Waiting for Floodgate to resolve this account</div></div>'
        f'<div class="row-actions"><span class="tag">{kind.title()}</span>{action}</div></div>'
    )


def page(title: str, body: str, script_nonce: str | None = None) -> bytes:
    script = ""
    if script_nonce:
        safe_nonce = html.escape(script_nonce, quote=True)
        script = f"""<script nonce='{safe_nonce}'>
document.querySelectorAll('form[method="post"]').forEach((form) => {{
  form.addEventListener("submit", () => {{
    const button = form.querySelector('button[type="submit"]');
    const action = form.getAttribute("action") || "";
    if (!button) return;
    button.disabled = true;
    if (action.endsWith("/remove")) button.textContent = "Removing…";
    else if (action.endsWith("/add")) button.textContent = "Adding…";
    else if (action.endsWith("/pending/cancel")) button.textContent = "Cancelling…";
    else if (action.endsWith("/logout")) button.textContent = "Signing out…";
  }}, {{ once: true }});
}});
const filter = document.getElementById("filter");
if (filter) {{
  filter.addEventListener("input", () => {{
    const query = filter.value.trim().toLocaleLowerCase();
    document.querySelectorAll(".player").forEach((row) => {{
      const name = (row.getAttribute("data-name") || "").toLocaleLowerCase();
      row.hidden = query !== "" && !name.includes(query);
    }});
  }});
}}
</script>"""
    doc = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{html.escape(title)} · Minecraft Admin</title>
<style>
:root{{--bg:#10151d;--panel:#19222e;--panel2:#202c3a;--text:#edf3f8;--muted:#9aabba;--line:#2c3a49;--accent:#74c69d;--danger:#ff8b8b}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--text);font:15px/1.5 system-ui,-apple-system,Segoe UI,sans-serif}}
main{{max-width:760px;margin:48px auto;padding:0 20px}}header{{display:flex;justify-content:space-between;align-items:center;margin-bottom:28px}}
h1{{font-size:25px;margin:0}}h2{{font-size:17px;margin:0 0 14px}}p{{color:var(--muted)}}.panel{{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:22px;margin:16px 0}}
label{{display:block;font-weight:600;margin:12px 0 6px}}input{{width:100%;padding:12px 13px;border-radius:9px;border:1px solid var(--line);background:#0e141c;color:var(--text);font:inherit}}
button{{border:0;border-radius:9px;padding:11px 16px;background:var(--accent);color:#102019;font-weight:700;font:inherit;cursor:pointer}}button.secondary{{background:var(--panel2);color:var(--text);border:1px solid var(--line)}}button.danger{{background:#532c32;color:#ffe6e6}}
.actions{{display:flex;gap:10px;flex-wrap:wrap;margin-top:14px}}.player{{display:flex;justify-content:space-between;gap:12px;align-items:center;padding:12px 0;border-bottom:1px solid var(--line)}}.player:last-child{{border:0}}
.row-actions{{display:flex;gap:8px;align-items:center;flex-wrap:wrap;justify-content:flex-end}}
.small{{font-size:12px;color:var(--muted)}}.notice{{border:1px solid var(--line);padding:12px 14px;border-radius:9px;margin:12px 0;font-weight:600}}.notice.success{{background:#173126;border-color:#38634e;color:#c5f4d8}}.notice.error{{background:#351e24;border-color:#74434a;color:#ffd0d0}}.notice.info{{background:var(--panel2);color:var(--text)}}button:disabled{{opacity:.65;cursor:wait}}
a{{color:var(--accent)}}form.inline{{margin:0}}.tag{{color:var(--muted);font-size:12px}}.player[hidden]{{display:none}}.filter{{margin:0 0 12px}}@media(max-width:520px){{main{{margin:24px auto}}.panel{{padding:17px}}header{{align-items:flex-start}}}}
</style></head><body><main>{body}</main>{script}</body></html>"""
    return doc.encode("utf-8")


class Handler(BaseHTTPRequestHandler):
    server_version = "WhitelistManager"
    sys_version = ""
    timeout = REQUEST_TIMEOUT_SECONDS

    def log_message(self, fmt: str, *args: object) -> None:
        # Query strings are stripped: they must never carry gamertags into logs.
        message = re.sub(r"\?[^\s\"]*", "", fmt % args)
        logging.info("%s %s", self.address_string(), message)

    def send_body(
        self,
        content: bytes,
        status: int = 200,
        content_type: str = "text/html; charset=utf-8",
        headers: list[tuple[str, str]] | None = None,
        csp_nonce: str | None = None,
        head_only: bool = False,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=(), interest-cohort=()")
        csp = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
        if csp_nonce:
            csp += f"; script-src 'nonce-{csp_nonce}'"
        self.send_header("Content-Security-Policy", csp)
        for key, value in headers or []:
            self.send_header(key, value)
        self.end_headers()
        if not head_only:
            self.wfile.write(content)

    def send_html(self, content: bytes, status: int = 200, headers: list[tuple[str, str]] | None = None, csp_nonce: str | None = None) -> None:
        self.send_body(content, status=status, headers=headers, csp_nonce=csp_nonce)

    def send_text(self, content: bytes, status: int = 200, head_only: bool = False) -> None:
        self.send_body(content, status=status, content_type="text/plain; charset=utf-8", head_only=head_only)

    def flash_cookie(self, status: str, message: str) -> str:
        value = flash_value(status, message[:240])
        return f"wm_flash={value}; Path=/; Max-Age={FLASH_SECONDS}; HttpOnly; SameSite=Strict" + (
            "; Secure" if COOKIE_SECURE else ""
        )

    def redirect(self, path: str, cookies: str | list[str] | None = None) -> None:
        self.send_response(HTTPStatus.SEE_OTHER)
        self.send_header("Location", path)
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        if cookies:
            for cookie in [cookies] if isinstance(cookies, str) else cookies:
                self.send_header("Set-Cookie", cookie)
        self.end_headers()

    def cookies(self) -> SimpleCookie:
        parsed = SimpleCookie()
        parsed.load(self.headers.get("Cookie", ""))
        return parsed

    def session(self) -> str | None:
        morsel = self.cookies().get("wm_session")
        if not morsel:
            return None
        value = morsel.value
        return value if valid_session(value) else None

    def form_data(self) -> dict[str, str]:
        length = int(self.headers.get("Content-Length", "0"))
        if length < 0 or length > MAX_BODY:
            raise ValueError("Invalid request size.")
        raw = self.rfile.read(length).decode("utf-8", errors="strict")
        return {key: values[-1] for key, values in parse_qs(raw, keep_blank_values=True).items()}

    def request_hosts(self) -> set[str]:
        hosts = {normalize_host(self.headers.get("Host", ""))}
        # Tailscale Serve proxies from loopback and may rewrite Host. Only a
        # local proxy is trusted to provide X-Forwarded-Host.
        client = getattr(self, "client_address", ("", 0))[0]
        if client in LOOPBACK_ADDRESSES:
            forwarded = self.headers.get("X-Forwarded-Host", "")
            if forwarded:
                hosts.add(normalize_host(forwarded.split(",")[0]))
        return {host for host in hosts if host}

    def host_is_allowed(self) -> bool:
        client = getattr(self, "client_address", ("", 0))[0]
        host = normalize_host(self.headers.get("Host", ""))
        forwarded = ""
        if client in LOOPBACK_ADDRESSES:
            forwarded = normalize_host(self.headers.get("X-Forwarded-Host", "").split(",")[0])

        if ALLOWED_TAILSCALE_USERS:
            if client not in LOOPBACK_ADDRESSES:
                return False
            login = self.headers.get("Tailscale-User-Login", "").strip().lower()
            if login not in ALLOWED_TAILSCALE_USERS:
                return False

        candidates = [value for value in (host, forwarded) if value]
        if not candidates:
            return False
        if ALLOWED_HOSTS:
            for candidate in candidates:
                bare, _ = split_host_port(candidate)
                if candidate in ALLOWED_HOSTS or bare in ALLOWED_HOSTS:
                    return True
            return False
        return any(default_host_allowed(candidate) for candidate in candidates)

    def reject_untrusted_host(self) -> bool:
        """Return True after sending 421 when the Host header is not trusted."""
        if self.host_is_allowed():
            return False
        self.send_text(b"untrusted host", HTTPStatus.MISDIRECTED_REQUEST)
        return True

    def origin_is_same(self) -> bool:
        # Prefer the explicit Origin header. Fetch Metadata is a reliable
        # same-origin signal for browser form submissions when Origin is
        # omitted. Referer is the final fallback for older clients.
        hosts = self.request_hosts()
        origin = self.headers.get("Origin")
        if origin:
            parsed = urlsplit(origin)
            return normalize_host(parsed.netloc) in hosts and parsed.scheme in {"https", "http"}

        fetch_site = self.headers.get("Sec-Fetch-Site", "").lower()
        if fetch_site:
            return fetch_site == "same-origin"

        referer = self.headers.get("Referer")
        if not referer:
            return False
        parsed = urlsplit(referer)
        return normalize_host(parsed.netloc) in hosts and parsed.scheme in {"https", "http"}

    def authorized_post(self, form: dict[str, str], session: str) -> bool:
        return self.origin_is_same() and constant_time_equal(form.get("csrf", ""), csrf_for_session(session))

    def do_GET(self) -> None:
        if self.reject_untrusted_host():
            return
        path = urlsplit(self.path).path
        if path == "/healthz":
            try:
                read_whitelist()
            except (OSError, ValueError, json.JSONDecodeError) as exc:
                logging.warning("Health check failed: %s", exc)
                self.send_text(b"whitelist unavailable", 503)
            else:
                self.send_text(b"ok", 200)
            return
        if path == "/logout":
            # Signing out is a POST; a bare GET must not change state.
            self.redirect("/")
            return
        session = self.session()
        if path == "/login":
            if session:
                self.redirect("/")
                return
            challenge = login_challenge_value()
            cookie = f"wm_login={challenge}; Path=/login; Max-Age=300; HttpOnly; SameSite=Strict" + ("; Secure" if COOKIE_SECURE else "")
            self.send_html(page("Enter", f"""
<header><h1>Minecraft Admin</h1><span class="tag">PRIVATE NETWORK</span></header>
<section class="panel"><h2>Welcome</h2><p>Access is controlled by your LAN and Tailscale network. Anyone who can reach this page can manage the whitelist.</p>
<form method="post" action="/login"><input type="hidden" name="challenge" value="{challenge}"><div class="actions"><button type="submit">Enter</button></div></form></section>"""), headers=[("Set-Cookie", cookie)])
            return
        if path != "/":
            self.send_html(page("Not found", "<header><h1>Minecraft Admin</h1></header><section class='panel'><h2>Page not found</h2></section>"), 404)
            return
        if not session:
            self.redirect("/login")
            return

        signout = (
            f'<form class="inline" method="post" action="/logout">'
            f'<input type="hidden" name="csrf" value="{csrf_for_session(session)}">'
            f'<button class="secondary" type="submit">Sign out</button></form>'
        )
        try:
            players = read_whitelist_with_retry()
            entries = "".join(player_row(player, session) for player in players) or '<p>No entries found in whitelist.json.</p>'
            pending = read_pending()
            pending_section = ""
            pending_problem = pending_file_problem()
            if pending_problem:
                pending_section = f"""
<section class="panel"><h2>Pending additions</h2>
<p class="notice error" role="status">{html.escape(pending_problem)}</p></section>"""
            elif pending:
                pending_rows = "".join(pending_row(entry, session) for entry in pending)
                pending_section = f"""
<section class="panel"><h2>Pending additions <span class="tag">({len(pending)})</span></h2>
<p>Saved and waiting. The manager retries automatically and adds each player as soon as Floodgate can resolve the account, which normally happens after the player joins the server once.</p>{pending_rows}</section>"""
            notice = ""
            headers: list[tuple[str, str]] = []
            flash_cookie = self.cookies().get("wm_flash")
            if flash_cookie:
                headers.append(
                    (
                        "Set-Cookie",
                        "wm_flash=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict" + ("; Secure" if COOKIE_SECURE else ""),
                    )
                )
                parsed_flash = read_flash(flash_cookie.value)
                if parsed_flash:
                    flash_status, flash_message = parsed_flash
                    notice = f'<div class="notice {flash_status}" role="status">{html.escape(flash_message)}</div>'
            bedrock_section = ""
            if ENABLE_BEDROCK:
                bedrock_section = f"""
<section class="panel"><h2>Add Bedrock player</h2><p>Enter the player's exact Xbox/Microsoft gamertag. Floodgate handles its own username prefix.</p>
<form method="post" action="/add"><input type="hidden" name="csrf" value="{csrf_for_session(session)}"><input type="hidden" name="kind" value="bedrock">
<label for="gamertag">Gamertag or Floodgate UUID</label><input id="gamertag" name="gamertag" maxlength="36" autocomplete="off" placeholder="Gamertag or 00000000-0000-0000-0009-…" required>
<div class="actions"><button type="submit">Add to whitelist</button></div><p class="small">The manager checks whitelist.json before reporting success. You do not need to refresh manually.</p></form></section>"""
            java_section = ""
            if ENABLE_JAVA:
                java_section = f"""
<section class="panel"><h2>Add Java player</h2><p>Enter the player's Java username (3-16 characters). The server's vanilla <code>whitelist</code> command is used for these.</p>
<form method="post" action="/add"><input type="hidden" name="csrf" value="{csrf_for_session(session)}"><input type="hidden" name="kind" value="java">
<label for="java-name">Java username</label><input id="java-name" name="gamertag" maxlength="16" autocomplete="off" placeholder="Steve" pattern="[A-Za-z0-9_]{{3,16}}" required>
<div class="actions"><button type="submit">Add to whitelist</button></div><p class="small">Java names are matched exactly as the server stores them.</p></form></section>"""
            body = f"""
<header><h1>Minecraft Admin</h1>{signout}</header>
{notice}
{bedrock_section}
{java_section}
{pending_section}
<section class="panel"><h2>Current whitelist <span class="tag">({len(players)})</span></h2>
<div class="filter"><label for="filter">Filter players</label><input id="filter" type="search" autocomplete="off" placeholder="Type part of a name"></div>{entries}
<p class="small">List is read from the server's whitelist.json. Changes are sent over local RCON.</p></section>"""
            script_nonce = secrets.token_urlsafe(18)
            self.send_html(page("Whitelist", body, script_nonce), csp_nonce=script_nonce, headers=headers)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            logging.warning("Could not read whitelist file: %s", exc)
            self.send_html(page("Whitelist unavailable", f'<header><h1>Minecraft Admin</h1>{signout}</header><section class="panel"><h2>Cannot read whitelist</h2><p>Check the configured whitelist path and service-account read permissions. Details are in the service journal.</p></section>'), 500)

    def do_POST(self) -> None:
        if self.reject_untrusted_host():
            return
        path = urlsplit(self.path).path
        try:
            form = self.form_data()
        except (ValueError, UnicodeDecodeError):
            self.send_html(page("Invalid request", "<section class='panel'><h2>Invalid request</h2></section>"), 400)
            return

        if path not in {"/login", "/logout", "/add", "/remove", "/pending/cancel"}:
            self.send_html(page("Not found", "<header><h1>Minecraft Admin</h1></header><section class='panel'><h2>Page not found</h2></section>"), 404)
            return

        if path == "/login":
            # A signed, short-lived, SameSite=Strict challenge avoids relying on
            # browser-specific Origin/Referer headers while preventing login CSRF.
            login_cookie = self.cookies().get("wm_login")
            cookie_value = login_cookie.value if login_cookie else ""
            if not valid_login_challenge(cookie_value, form.get("challenge", "")):
                self.send_html(page("Login expired", "<section class='panel'><h2>Login page expired</h2><p>Reload the page and press Enter again.</p></section>"), 403)
                return
            value = session_cookie_value()
            cookie = f"wm_session={value}; Path=/; Max-Age={SESSION_SECONDS}; HttpOnly; SameSite=Strict" + ("; Secure" if COOKIE_SECURE else "")
            clear_login = "wm_login=; Path=/login; Max-Age=0; HttpOnly; SameSite=Strict" + ("; Secure" if COOKIE_SECURE else "")
            self.redirect("/", [cookie, clear_login])
            return

        session = self.session()
        if path == "/logout":
            if not session:
                self.redirect("/login")
                return
            if not self.authorized_post(form, session):
                self.send_html(page("Request rejected", "<section class='panel'><h2>Request rejected</h2><p>Reload the page and try again.</p></section>"), 403)
                return
            clear_session = "wm_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict" + ("; Secure" if COOKIE_SECURE else "")
            self.redirect("/login", clear_session)
            return

        if not session:
            self.redirect("/login")
            return
        if path not in {"/add", "/remove", "/pending/cancel"} or not self.authorized_post(form, session):
            self.send_html(page("Request rejected", "<section class='panel'><h2>Request rejected</h2><p>Reload the page and try again.</p></section>"), 403)
            return
        kind = form.get("kind", "bedrock").strip().lower() or "bedrock"
        identifier = form.get("gamertag", "").strip()
        if kind not in {"bedrock", "java"}:
            self.redirect("/", self.flash_cookie("error", "Unknown player type."))
            return
        if kind == "bedrock" and not ENABLE_BEDROCK:
            self.redirect("/", self.flash_cookie("error", "Bedrock whitelisting is disabled (ENABLE_BEDROCK=0)."))
            return
        if kind == "java" and not ENABLE_JAVA:
            self.redirect("/", self.flash_cookie("error", "Java whitelisting is disabled (ENABLE_JAVA=0)."))
            return
        if path == "/pending/cancel":
            result = discard_pending_result(kind, identifier)
            if result == PENDING_REMOVED:
                status, message = "info", "Pending entry removed."
            elif result == PENDING_MISSING:
                status, message = "info", "That entry was not pending."
            else:
                status, message = "error", (
                    "The pending entry could not be removed because the pending file could not be "
                    "written. Check the pending file permissions and try again."
                )
            self.redirect("/", self.flash_cookie(status, message))
            return
        action = "add" if path == "/add" else "remove"
        try:
            status, message = change_whitelist(action, identifier, kind=kind)
            self.redirect("/", self.flash_cookie(status, message))
        except (OSError, ValueError, RuntimeError, ConnectionError, socket.timeout) as exc:
            logging.warning("Whitelist operation failed (%s/%s): %s", action, kind, exc)
            self.redirect("/", self.flash_cookie("error", str(exc)))

    def do_HEAD(self) -> None:
        if self.reject_untrusted_host():
            return
        path = urlsplit(self.path).path
        if path != "/healthz":
            self.send_response(HTTPStatus.METHOD_NOT_ALLOWED)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        try:
            read_whitelist()
        except (OSError, ValueError, json.JSONDecodeError):
            self.send_text(b"whitelist unavailable", 503, head_only=True)
        else:
            self.send_text(b"ok", 200, head_only=True)

    def do_OPTIONS(self) -> None:
        self.send_error(HTTPStatus.METHOD_NOT_ALLOWED)


class BoundedThreadingHTTPServer(ThreadingHTTPServer):
    """Threading server with a hard cap so slow clients cannot exhaust memory."""

    daemon_threads = True

    def __init__(self, server_address: tuple[str, int], handler_class: type[BaseHTTPRequestHandler] = Handler, max_threads: int | None = None) -> None:
        super().__init__(server_address, handler_class)
        self._slots = threading.BoundedSemaphore(max_threads if max_threads is not None else MAX_THREADS)

    def process_request(self, request: socket.socket, client_address: tuple[str, int]) -> None:
        self._slots.acquire()
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._slots.release()
            raise

    def process_request_thread(self, request: socket.socket, client_address: tuple[str, int]) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


class IPv6ThreadingHTTPServer(BoundedThreadingHTTPServer):
    address_family = socket.AF_INET6


def build_argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="minecraft-whitelist-manager",
        description="Private web UI for a Minecraft server whitelist.",
    )
    parser.add_argument("--config", metavar="PATH", help="read settings from a key=value file")
    parser.add_argument("--host", metavar="ADDRESS", help="bind address (default APP_HOST)")
    parser.add_argument("--port", metavar="PORT", type=int, help="listen port (default APP_PORT)")
    parser.add_argument(
        "--check",
        action="store_true",
        help="run the preflight checks (settings, whitelist file, RCON) and exit",
    )
    return parser


def preflight_problems() -> list[str]:
    """Everything that would stop the app from working, as readable messages."""
    problems: list[str] = []
    if not SESSION_SECRET:
        problems.append("SESSION_SECRET is missing. Generate one with: python -c \"import secrets; print(secrets.token_urlsafe(48))\"")
    if not RCON_PASSWORD:
        problems.append("RCON_PASSWORD is missing.")
    if not 1 <= PORT <= 65535:
        problems.append(
            f"APP_PORT must be a number between 1 and 65535 (current value: {os.getenv('APP_PORT', PORT)!r})."
        )
    if not 1 <= RCON_PORT <= 65535:
        problems.append(
            f"RCON_PORT must be a number between 1 and 65535 (current value: {os.getenv('RCON_PORT', RCON_PORT)!r})."
        )
    if not valid_bind_host(HOST):
        problems.append(
            "APP_HOST must be an IP address (for example 127.0.0.1, 0.0.0.0 or ::) or localhost."
        )
    if not ENABLE_BEDROCK and not ENABLE_JAVA:
        problems.append("ENABLE_BEDROCK and ENABLE_JAVA are both disabled, so there is nothing to manage.")
    if not os.path.isfile(WHITELIST_FILE):
        problems.append(f"Whitelist file not found: {WHITELIST_FILE}. Set WHITELIST_FILE in the settings file.")
    else:
        try:
            read_whitelist()
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            problems.append(f"Whitelist file cannot be read: {exc}")
    if TLS_CERT and not TLS_KEY:
        problems.append("TLS_CERT is set but TLS_KEY is missing.")
    if TLS_KEY and not TLS_CERT:
        problems.append("TLS_KEY is set but TLS_CERT is missing.")
    with PENDING_LOCK:
        _load_pending_locked()
    pending_problem = pending_file_problem()
    if pending_problem:
        problems.append(pending_problem)
    return problems


def rcon_problem() -> str | None:
    """Return a message when RCON is unreachable or rejects the password."""
    try:
        with socket.create_connection((RCON_HOST, RCON_PORT), timeout=5) as sock:
            sock.settimeout(5)
            rcon_packet(sock, 1, 3, RCON_PASSWORD)
            for _ in range(3):
                auth_id, auth_type, _ = rcon_read(sock)
                if auth_id == -1:
                    return "RCON authentication failed. Check the RCON password."
                if auth_id == 1 and auth_type == 2:
                    return None
            return "Unexpected RCON authentication response."
    except (OSError, ValueError, struct.error) as exc:
        return f"Cannot reach RCON at {RCON_HOST}:{RCON_PORT}: {exc}"


def pending_directory_problem() -> str | None:
    """Warn when the pending file cannot be written (pending adds would be lost)."""
    directory = os.path.dirname(os.path.abspath(PENDING_FILE)) or "."
    if os.path.isdir(directory):
        if os.access(directory, os.W_OK):
            return None
        return f"The pending directory is not writable: {directory}. Set PENDING_FILE to a writable path."
    parent = os.path.dirname(directory)
    if not os.path.isdir(parent) or not os.access(parent, os.W_OK):
        return f"The pending directory does not exist and cannot be created: {directory}. Set PENDING_FILE to a writable path."
    return None


def main(argv: list[str] | None = None) -> None:
    global HOST, PORT
    args = build_argument_parser().parse_args(argv)
    if args.config:
        apply_config_file(args.config)
        # The settings file is applied at import time as well, but a file that
        # is only known now still has to be read into the settings.
        reload_settings_from_environment()
    if args.host:
        HOST = args.host
    if args.port is not None:
        PORT = args.port

    problems = preflight_problems()
    if args.check:
        for problem in problems:
            print(f"ERROR: {problem}", file=sys.stderr)
        rcon_message = rcon_problem() if not problems else None
        if rcon_message:
            print(f"ERROR: {rcon_message}", file=sys.stderr)
        pending_message = pending_directory_problem()
        if pending_message:
            print(f"WARNING: {pending_message}", file=sys.stderr)
        if problems or rcon_message:
            raise SystemExit(1)
        print(f"OK: settings, whitelist file and RCON at {RCON_HOST}:{RCON_PORT} are all usable.")
        return
    if problems:
        raise SystemExit("\n".join(problems))

    pending_message = pending_directory_problem()
    if pending_message:
        logging.warning(pending_message)
    rcon_message = rcon_problem()
    if rcon_message:
        logging.warning("%s The app will start, but whitelist changes will fail.", rcon_message)

    server_class = IPv6ThreadingHTTPServer if ":" in HOST else BoundedThreadingHTTPServer
    server = server_class((HOST, PORT), Handler)
    if TLS_CERT and TLS_KEY:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(TLS_CERT, TLS_KEY)
        server.socket = context.wrap_socket(server.socket, server_side=True)

    stop = threading.Event()

    def request_stop(signum: int, frame: object) -> None:
        logging.info("Received signal %s, shutting down.", signum)
        stop.set()

    for signal_name in ("SIGINT", "SIGTERM"):
        handler = getattr(signal, signal_name, None)
        if handler is not None:
            try:
                signal.signal(handler, request_stop)
            except (OSError, ValueError):
                pass

    PENDING_WAKE.set()
    threading.Thread(target=pending_worker, name="pending-whitelist", daemon=True).start()
    scheme = "https" if TLS_CERT and TLS_KEY else "http"
    print(f"Whitelist Manager listening on {scheme}://{HOST}:{PORT}", flush=True)
    serving = threading.Thread(target=server.serve_forever, name="http-server", daemon=True)
    serving.start()
    try:
        while not stop.wait(timeout=1):
            pass
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
