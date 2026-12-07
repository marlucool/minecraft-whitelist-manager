#!/usr/bin/env python3
"""Private, single-admin Floodgate whitelist manager. Python standard library only."""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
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
SESSION_SECONDS = 8 * 60 * 60
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
MAX_BODY = 8192
NAME_RE = re.compile(r"^[A-Za-z0-9 _.-]{1,32}$")
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$")
BEDROCK_UUID_PREFIX = "00000000-0000-0000-0009-"
# Floodgate prepends this to Bedrock usernames (config.yml username-prefix).
FLOODGATE_USERNAME_PREFIX = os.getenv("FLOODGATE_USERNAME_PREFIX", ".")
VERIFY_TIMEOUT_SECONDS = 6.0
VERIFY_POLL_INTERVAL_SECONDS = 0.2
RCON_IDLE_TIMEOUT_SECONDS = 0.15
FLASH_SECONDS = 60
MAX_THREADS = 32
REQUEST_TIMEOUT_SECONDS = 15
LOOPBACK_ADDRESSES = {"127.0.0.1", "::1"}
# RCON mutations share Floodgate whitelist state; do not overlap them.
RCON_LOCK = threading.Lock()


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


def run_fwhitelist(action: str, gamertag: str) -> str:
    if action not in {"add", "remove"}:
        raise ValueError("Unsupported whitelist operation.")
    validate_identifier(gamertag)
    # The allow-list above excludes quotes, backslashes, semicolons and command separators.
    command = f'fwhitelist {action} "{gamertag}"'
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


def change_whitelist(action: str, identifier: str, timeout: float = VERIFY_TIMEOUT_SECONDS) -> tuple[str, str]:
    """Run one Floodgate mutation and verify the expected state in whitelist.json."""
    if action not in {"add", "remove"}:
        raise ValueError("Unsupported whitelist operation.")
    validate_identifier(identifier)

    with RCON_LOCK:
        before = read_whitelist_with_retry()
        existing = find_bedrock_entry(before, identifier)
        display_name = existing["name"] if existing else identifier

        if action == "add" and existing:
            return "info", f"{display_name} is already on the whitelist."
        if action == "remove" and not existing:
            return "info", f"{identifier} is not on the whitelist."

        response = run_fwhitelist(action, identifier)
        explicit_error = fwhitelist_error(response)
        if explicit_error:
            return "error", explicit_error

        deadline = time.monotonic() + max(0.0, timeout)
        last_read_error: Exception | None = None
        while True:
            try:
                latest_players = read_whitelist()
                last_read_error = None
                now_present = find_bedrock_entry(latest_players, identifier) is not None
                if (action == "add" and now_present) or (action == "remove" and not now_present):
                    if action == "add":
                        added = find_bedrock_entry(latest_players, identifier)
                        return "success", f"Added {added['name'] if added else identifier} to the whitelist."
                    return "success", f"Removed {display_name} from the whitelist."
            except (OSError, ValueError, json.JSONDecodeError) as exc:
                last_read_error = exc

            if time.monotonic() >= deadline:
                break
            time.sleep(VERIFY_POLL_INTERVAL_SECONDS)

        if last_read_error:
            return "error", "The command was sent, but the manager could not read whitelist.json to verify the result. Check the manager's file permissions."
        if action == "add":
            return "error", (
                f"Floodgate did not add {identifier}. Check the gamertag spelling. "
                "If this is a new player, they may need to join a Geyser server once before Floodgate can resolve their account."
            )
        detail = f" Floodgate replied: {response}" if response else ""
        return "error", f"Floodgate did not remove {display_name}; the whitelist entry is still present.{detail}"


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
    """Render one whitelist row; only Bedrock entries can be removed by Floodgate."""
    if is_bedrock_uuid(player["uuid"]):
        action = (
            f'<form class="inline" method="post" action="/remove">'
            f'<input type="hidden" name="csrf" value="{csrf_for_session(session)}">'
            f'<input type="hidden" name="gamertag" value="{html.escape(player["uuid"], quote=True)}">'
            f'<button class="danger" type="submit">Remove</button></form>'
        )
    else:
        action = '<span class="tag">Java entry — manage on the server</span>'
    return (
        f'<div class="player"><div><strong>{html.escape(player["name"])}</strong>'
        f'<div class="small">{html.escape(player["uuid"])}</div></div>{action}</div>'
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
    else if (action.endsWith("/logout")) button.textContent = "Signing out…";
  }}, {{ once: true }});
}});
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
.small{{font-size:12px;color:var(--muted)}}.notice{{border:1px solid var(--line);padding:12px 14px;border-radius:9px;margin:12px 0;font-weight:600}}.notice.success{{background:#173126;border-color:#38634e;color:#c5f4d8}}.notice.error{{background:#351e24;border-color:#74434a;color:#ffd0d0}}.notice.info{{background:var(--panel2);color:var(--text)}}button:disabled{{opacity:.65;cursor:wait}}
a{{color:var(--accent)}}form.inline{{margin:0}}.tag{{color:var(--muted);font-size:12px}}@media(max-width:520px){{main{{margin:24px auto}}.panel{{padding:17px}}header{{align-items:flex-start}}}}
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

    def redirect(self, path: str, cookie: str | None = None) -> None:
        self.send_response(HTTPStatus.SEE_OTHER)
        self.send_header("Location", path)
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        if cookie:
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
        hosts = {self.headers.get("Host", "").lower()}
        # Tailscale Serve proxies from loopback and may rewrite Host. Only a
        # local proxy is trusted to provide X-Forwarded-Host.
        client = getattr(self, "client_address", ("", 0))[0]
        if client in LOOPBACK_ADDRESSES:
            forwarded = self.headers.get("X-Forwarded-Host", "")
            if forwarded:
                hosts.add(forwarded.split(",")[0].strip().lower())
        return {host for host in hosts if host}

    def origin_is_same(self) -> bool:
        # Prefer the explicit Origin header. Fetch Metadata is a reliable
        # same-origin signal for browser form submissions when Origin is
        # omitted. Referer is the final fallback for older clients.
        hosts = self.request_hosts()
        origin = self.headers.get("Origin")
        if origin:
            parsed = urlsplit(origin)
            return parsed.netloc.lower() in hosts and parsed.scheme in {"https", "http"}

        fetch_site = self.headers.get("Sec-Fetch-Site", "").lower()
        if fetch_site:
            return fetch_site == "same-origin"

        referer = self.headers.get("Referer")
        if not referer:
            return False
        parsed = urlsplit(referer)
        return parsed.netloc.lower() in hosts and parsed.scheme in {"https", "http"}

    def authorized_post(self, form: dict[str, str], session: str) -> bool:
        return self.origin_is_same() and constant_time_equal(form.get("csrf", ""), csrf_for_session(session))

    def do_GET(self) -> None:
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
        if path == "/login" and not session:
            challenge = login_challenge_value()
            cookie = f"wm_login={challenge}; Path=/login; Max-Age=300; HttpOnly; SameSite=Strict" + ("; Secure" if COOKIE_SECURE else "")
            self.send_html(page("Enter", f"""
<header><h1>Minecraft Admin</h1><span class="tag">PRIVATE NETWORK</span></header>
<section class="panel"><h2>Welcome</h2><p>Access is controlled by your LAN and Tailscale network. Anyone who can reach this page can manage the whitelist.</p>
<form method="post" action="/login"><input type="hidden" name="challenge" value="{challenge}"><div class="actions"><button type="submit">Enter</button></div></form></section>"""), headers=[("Set-Cookie", cookie)])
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
<form method="post" action="/add"><input type="hidden" name="csrf" value="{csrf_for_session(session)}">
<label for="gamertag">Gamertag or Floodgate UUID</label><input id="gamertag" name="gamertag" maxlength="36" autocomplete="off" placeholder="Gamertag or 00000000-0000-0000-0009-…" required>
<div class="actions"><button type="submit">Add to whitelist</button></div><p class="small">The manager checks whitelist.json before reporting success. You do not need to refresh manually.</p></form></section>
<section class="panel"><h2>Current whitelist <span class="tag">({len(players)})</span></h2>{entries}
<p class="small">List is read from the server's whitelist.json. Changes are sent to Floodgate over local RCON.</p></section>"""
            script_nonce = secrets.token_urlsafe(18)
            self.send_html(page("Whitelist", body, script_nonce), csp_nonce=script_nonce, headers=headers)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            logging.warning("Could not read whitelist file: %s", exc)
            self.send_html(page("Whitelist unavailable", f'<header><h1>Minecraft Admin</h1>{signout}</header><section class="panel"><h2>Cannot read whitelist</h2><p>Check the configured whitelist path and service-account read permissions. Details are in the service journal.</p></section>'), 500)

    def do_POST(self) -> None:
        path = urlsplit(self.path).path
        try:
            form = self.form_data()
        except (ValueError, UnicodeDecodeError):
            self.send_html(page("Invalid request", "<section class='panel'><h2>Invalid request</h2></section>"), 400)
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
            self.send_response(HTTPStatus.SEE_OTHER)
            self.send_header("Location", "/")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Set-Cookie", cookie)
            self.send_header("Set-Cookie", clear_login)
            self.end_headers()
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
        if path not in {"/add", "/remove"} or not self.authorized_post(form, session):
            self.send_html(page("Request rejected", "<section class='panel'><h2>Request rejected</h2><p>Reload the page and try again.</p></section>"), 403)
            return
        gamertag = form.get("gamertag", "").strip()
        action = "add" if path == "/add" else "remove"
        try:
            status, message = change_whitelist(action, gamertag)
            self.redirect("/", self.flash_cookie(status, message))
        except (OSError, ValueError, RuntimeError, ConnectionError, socket.timeout) as exc:
            logging.warning("Floodgate whitelist operation failed (%s): %s", action, exc)
            self.redirect("/", self.flash_cookie("error", str(exc)))

    def do_HEAD(self) -> None:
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


def main() -> None:
    if not SESSION_SECRET or not RCON_PASSWORD:
        raise SystemExit("Missing SESSION_SECRET or RCON_PASSWORD. See README.md.")
    if not 1 <= PORT <= 65535:
        raise SystemExit("APP_PORT must be between 1 and 65535.")
    if HOST not in {"127.0.0.1", "::1", "localhost", "0.0.0.0"}:
        raise SystemExit("APP_HOST must be 127.0.0.1, ::1, localhost, or 0.0.0.0.")
    server = BoundedThreadingHTTPServer((HOST, PORT), Handler)
    print(f"Whitelist Manager listening on {HOST}:{PORT}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
