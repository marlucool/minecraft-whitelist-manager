#!/usr/bin/env python3
"""Private, single-admin Floodgate whitelist manager. Python standard library only."""

from __future__ import annotations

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
import socket
import struct
import threading
import time
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit


HOST = os.getenv("APP_HOST", "127.0.0.1")
PORT = int(os.getenv("APP_PORT", "8765"))
SESSION_SECRET = os.getenv("SESSION_SECRET", "")
COOKIE_SECURE = os.getenv("COOKIE_SECURE", "true").lower() in {"1", "true", "yes"}
RCON_HOST = os.getenv("RCON_HOST", "127.0.0.1")
RCON_PORT = int(os.getenv("RCON_PORT", "25575"))
RCON_PASSWORD = os.getenv("RCON_PASSWORD", "")
WHITELIST_FILE = os.getenv("WHITELIST_FILE", "/tank/minecraft/whitelist.json")
# Pending additions are stored next to the app when it runs outside systemd and
# in the service's state directory when the installer sets it up.
DEFAULT_PENDING_FILE = (
    "/var/lib/minecraft-whitelist-manager/pending.json"
    if os.name != "nt"
    else os.path.join(os.path.dirname(os.path.abspath(__file__)), "pending.json")
)
PENDING_FILE = os.getenv("PENDING_FILE", DEFAULT_PENDING_FILE)
PENDING_RETRY_SECONDS = max(5.0, float(os.getenv("PENDING_RETRY_SECONDS", "20")))
SESSION_SECONDS = 8 * 60 * 60
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
MAX_BODY = 8192
NAME_RE = re.compile(r"^[A-Za-z0-9 _.-]{1,32}$")
JAVA_NAME_RE = re.compile(r"^[A-Za-z0-9_]{3,16}$")
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$")
BEDROCK_UUID_PREFIX = "00000000-0000-0000-0009-"
# Floodgate prepends this to Bedrock usernames (config.yml username-prefix).
FLOODGATE_USERNAME_PREFIX = os.getenv("FLOODGATE_USERNAME_PREFIX", ".")
VERIFY_TIMEOUT_SECONDS = float(os.getenv("VERIFY_TIMEOUT_SECONDS", "6"))
VERIFY_POLL_INTERVAL_SECONDS = 0.2
RCON_IDLE_TIMEOUT_SECONDS = 0.15
RCON_LOCK_TIMEOUT_SECONDS = float(os.getenv("RCON_LOCK_TIMEOUT_SECONDS", "10"))
FLASH_SECONDS = 60
MAX_THREADS = max(1, int(os.getenv("MAX_THREADS", "32")))
REQUEST_TIMEOUT_SECONDS = 15
LOOPBACK_ADDRESSES = {"127.0.0.1", "::1"}
# Optional allowlist hardening against DNS rebinding. Entries may be hostnames
# or host:port pairs. When empty, the defaults below are used.
ALLOWED_HOSTS = {value.strip().lower() for value in os.getenv("ALLOWED_HOSTS", "").split(",") if value.strip()}
# When set, only requests proxied from loopback with a matching
# Tailscale-User-Login header (Tailscale Serve) are accepted.
ALLOWED_TAILSCALE_USERS = {
    value.strip().lower() for value in os.getenv("ALLOWED_TAILSCALE_USERS", "").split(",") if value.strip()
}
# RCON mutations share Floodgate whitelist state; do not overlap them.
RCON_LOCK = threading.Lock()
# Pending additions (players Floodgate cannot resolve yet) survive restarts.
PENDING_LOCK = threading.RLock()
PENDING_WAKE = threading.Event()
_PENDING_CACHE: list[dict[str, str]] | None = None
_PENDING_CACHE_PATH: str | None = None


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
    """Collect every response packet for a command, including split replies."""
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
    global _PENDING_CACHE, _PENDING_CACHE_PATH
    if _PENDING_CACHE is not None and _PENDING_CACHE_PATH == PENDING_FILE:
        return _PENDING_CACHE
    entries: list[dict[str, str]] = []
    try:
        with open(PENDING_FILE, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except FileNotFoundError:
        data = []
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        logging.warning("Could not read pending whitelist file %s: %s", PENDING_FILE, exc)
        data = []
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


def _save_pending_locked(entries: list[dict[str, str]]) -> bool:
    """Persist the pending list atomically; never leave a half-written file."""
    global _PENDING_CACHE, _PENDING_CACHE_PATH
    _PENDING_CACHE = entries
    _PENDING_CACHE_PATH = PENDING_FILE
    temporary = f"{PENDING_FILE}.tmp"
    try:
        directory = os.path.dirname(PENDING_FILE)
        if directory:
            os.makedirs(directory, exist_ok=True)
        with open(temporary, "w", encoding="utf-8") as handle:
            json.dump(entries, handle, indent=2)
            handle.write("\n")
        os.replace(temporary, PENDING_FILE)
        return True
    except OSError as exc:
        logging.warning("Could not write pending whitelist file %s: %s", PENDING_FILE, exc)
        try:
            os.unlink(temporary)
        except OSError:
            pass
        return False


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


def discard_pending(kind: str, identifier: str) -> bool:
    """Forget a pending player; returns True when an entry was removed."""
    with PENDING_LOCK:
        entries = _load_pending_locked()
        key = _pending_key(kind, identifier)
        remaining = [
            entry for entry in entries if _pending_key(entry["kind"], entry["identifier"]) != key
        ]
        if len(remaining) == len(entries):
            return False
        _save_pending_locked(remaining)
        return True


def queue_pending_entry(kind: str, identifier: str) -> tuple[str, str]:
    """Save a player for later and tell the admin what will happen next."""
    if add_pending(kind, identifier):
        return "info", (
            f"{identifier} is saved as pending. Floodgate cannot resolve the account yet, so the "
            "manager keeps it and adds it automatically as soon as the player joins the server once."
        )
    return "error", (
        f"{identifier} could not be resolved and the pending entry could not be written to disk. "
        "The request is kept until the service restarts; check the pending file permissions."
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
        try:
            status, message = change_whitelist(
                "add",
                identifier,
                kind=kind,
                queue_on_failure=False,
                timeout=VERIFY_TIMEOUT_SECONDS,
            )
        except (OSError, ValueError, RuntimeError, ConnectionError, socket.timeout) as exc:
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
            if pending:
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
            body = f"""
<header><h1>Minecraft Admin</h1>{signout}</header>
{notice}
<section class="panel"><h2>Add Bedrock player</h2><p>Enter the player's exact Xbox/Microsoft gamertag. Floodgate handles its own username prefix.</p>
<form method="post" action="/add"><input type="hidden" name="csrf" value="{csrf_for_session(session)}"><input type="hidden" name="kind" value="bedrock">
<label for="gamertag">Gamertag or Floodgate UUID</label><input id="gamertag" name="gamertag" maxlength="36" autocomplete="off" placeholder="Gamertag or 00000000-0000-0000-0009-…" required>
<div class="actions"><button type="submit">Add to whitelist</button></div><p class="small">The manager checks whitelist.json before reporting success. You do not need to refresh manually.</p></form></section>
<section class="panel"><h2>Add Java player</h2><p>Enter the player's Java username (3-16 characters). The server's vanilla <code>whitelist</code> command is used for these.</p>
<form method="post" action="/add"><input type="hidden" name="csrf" value="{csrf_for_session(session)}"><input type="hidden" name="kind" value="java">
<label for="java-name">Java username</label><input id="java-name" name="gamertag" maxlength="16" autocomplete="off" placeholder="Steve" pattern="[A-Za-z0-9_]{{3,16}}" required>
<div class="actions"><button type="submit">Add to whitelist</button></div><p class="small">Java names are matched exactly as the server stores them.</p></form></section>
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
        if path == "/pending/cancel":
            if discard_pending(kind, identifier):
                message = "Pending entry removed."
            else:
                message = "That entry was not pending."
            self.redirect("/", self.flash_cookie("info", message))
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

    def __init__(self, server_address: tuple[str, int], handler_class: type[BaseHTTPRequestHandler] = Handler, max_threads: int = MAX_THREADS) -> None:
        super().__init__(server_address, handler_class)
        self._slots = threading.BoundedSemaphore(max_threads)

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


def main() -> None:
    if not SESSION_SECRET or not RCON_PASSWORD:
        raise SystemExit("Missing SESSION_SECRET or RCON_PASSWORD. See README.md.")
    if not 1 <= PORT <= 65535:
        raise SystemExit("APP_PORT must be between 1 and 65535.")
    if HOST not in {"127.0.0.1", "::1", "localhost", "0.0.0.0"}:
        raise SystemExit("APP_HOST must be 127.0.0.1, ::1, localhost, or 0.0.0.0.")
    server_class = IPv6ThreadingHTTPServer if ":" in HOST else BoundedThreadingHTTPServer
    server = server_class((HOST, PORT), Handler)
    PENDING_WAKE.set()
    threading.Thread(target=pending_worker, name="pending-whitelist", daemon=True).start()
    print(f"Whitelist Manager listening on {HOST}:{PORT}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
