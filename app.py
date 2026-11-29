#!/usr/bin/env python3
"""Private, single-admin Floodgate whitelist manager. Python standard library only."""

from __future__ import annotations

import hashlib
import hmac
import html
import json
import logging
import os
import re
import secrets
import socket
import struct
import threading
import time
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, urlsplit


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
VERIFY_TIMEOUT_SECONDS = 6.0
VERIFY_POLL_INTERVAL_SECONDS = 0.2
# RCON mutations share Floodgate whitelist state; do not overlap them.
RCON_LOCK = threading.Lock()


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
        return int(expires_text) >= int(time.time()) and hmac.compare_digest(signature, expected)
    except (ValueError, TypeError):
        return False


def csrf_for_session(value: str) -> str:
    return hmac.new(SESSION_SECRET.encode(), ("csrf:" + value).encode(), hashlib.sha256).hexdigest()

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
    return hmac.compare_digest(cookie_value, submitted_value) and hmac.compare_digest(signature, expected)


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


def run_fwhitelist(action: str, gamertag: str) -> str:
    if action not in {"add", "remove"} or not (NAME_RE.fullmatch(gamertag) or UUID_RE.fullmatch(gamertag)):
        raise ValueError("Enter a valid Bedrock gamertag or whitelist UUID.")
    # The allow-list above excludes quotes, backslashes, semicolons and command separators.
    command = f'fwhitelist {action} "{gamertag}"'
    with socket.create_connection((RCON_HOST, RCON_PORT), timeout=5) as sock:
        sock.settimeout(5)
        rcon_packet(sock, 1, 3, RCON_PASSWORD)
        auth_id, _, _ = rcon_read(sock)
        if auth_id == -1:
            raise RuntimeError("RCON authentication failed. Check the server RCON settings.")
        if auth_id != 1:
            raise RuntimeError("Unexpected RCON authentication response.")
        rcon_packet(sock, 2, 2, command)
        response_id, _, response = rcon_read(sock)
        if response_id != 2:
            raise RuntimeError("Unexpected RCON command response.")
        return response.strip()


def run_fwhitelist_serialized(action: str, gamertag: str) -> str:
    with RCON_LOCK:
        return run_fwhitelist(action, gamertag)


def find_bedrock_entry(players: list[dict[str, str]], identifier: str) -> dict[str, str] | None:
    """Find a Bedrock entry by exact UUID or Floodgate-prefixed gamertag."""
    if UUID_RE.fullmatch(identifier):
        return next((player for player in players if player["uuid"].casefold() == identifier.casefold()), None)

    expected_names = {identifier.casefold(), identifier.replace(" ", "_").casefold()}
    for player in players:
        if not player["uuid"].casefold().startswith(BEDROCK_UUID_PREFIX):
            continue
        stored_name = player["name"].casefold()
        if any(stored_name.endswith(expected) for expected in expected_names):
            return player
    return None


def fwhitelist_error(response: str) -> str | None:
    """Recognise explicit Floodgate errors; an empty RCON reply is not success."""
    message = response.strip()
    lowered = message.casefold()
    error_markers = (
        "unable to find any existing account",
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
    if not (NAME_RE.fullmatch(identifier) or UUID_RE.fullmatch(identifier)):
        raise ValueError("Enter a valid Bedrock gamertag or whitelist UUID.")

    with RCON_LOCK:
        before = read_whitelist()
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


def page(title: str, body: str, script_nonce: str | None = None) -> bytes:
    script = ""
    if script_nonce:
        safe_nonce = html.escape(script_nonce, quote=True)
        script = f"""<script nonce='{safe_nonce}'>
document.querySelectorAll('form[method="post"]').forEach((form) => {{
  form.addEventListener("submit", () => {{
    const button = form.querySelector('button[type="submit"]');
    if (button) {{
      button.disabled = true;
      button.textContent = form.action.endsWith("/remove") ? "Removing…" : "Adding…";
    }}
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

    def log_message(self, fmt: str, *args: object) -> None:
        # Do not log request bodies, cookies, credentials or gamertags.
        super().log_message(fmt, *args)

    def send_html(self, content: bytes, status: int = 200, headers: list[tuple[str, str]] | None = None, csp_nonce: str | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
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
        self.wfile.write(content)

    def redirect(self, path: str, cookie: str | None = None) -> None:
        self.send_response(HTTPStatus.SEE_OTHER)
        self.send_header("Location", path)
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

    def origin_is_same(self) -> bool:
        # Prefer the explicit Origin header. Fetch Metadata is a reliable
        # same-origin signal for browser form submissions when Origin is
        # omitted. Referer is the final fallback for older clients.
        host = self.headers.get("Host", "").lower()
        origin = self.headers.get("Origin")
        if origin:
            parsed = urlsplit(origin)
            return parsed.netloc.lower() == host and parsed.scheme in {"https", "http"}

        fetch_site = self.headers.get("Sec-Fetch-Site", "").lower()
        if fetch_site:
            return fetch_site == "same-origin"

        referer = self.headers.get("Referer")
        if not referer:
            return False
        parsed = urlsplit(referer)
        return parsed.netloc.lower() == host and parsed.scheme in {"https", "http"}

    def authorized_post(self, form: dict[str, str], session: str) -> bool:
        return self.origin_is_same() and hmac.compare_digest(form.get("csrf", ""), csrf_for_session(session))

    def do_GET(self) -> None:
        path = urlsplit(self.path).path
        if path == "/healthz":
            self.send_html(b"ok", 200)
            return
        if path == "/logout":
            self.redirect("/login", "wm_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict" + ("; Secure" if COOKIE_SECURE else ""))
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
        try:
            players = read_whitelist()
            entries = "".join(
                f'<div class="player"><div><strong>{html.escape(player["name"])}</strong><div class="small">{html.escape(player["uuid"])}</div></div>'
                f'<form class="inline" method="post" action="/remove"><input type="hidden" name="csrf" value="{csrf_for_session(session)}"><input type="hidden" name="gamertag" value="{html.escape(player["uuid"], quote=True)}"><button class="danger" type="submit">Remove</button></form></div>'
                for player in players
            ) or '<p>No entries found in whitelist.json.</p>'
            notice = ""
            query = parse_qs(urlsplit(self.path).query)
            if "message" in query:
                msg = query.get("message", [""])[0]
                status = query.get("status", ["info"])[0]
                if status not in {"success", "info", "error"}:
                    status = "info"
                notice = f'<div class="notice {status}" role="status">{html.escape(msg)}</div>'
            body = f"""
<header><h1>Minecraft Admin</h1><a href="/logout">Sign out</a></header>
{notice}
<section class="panel"><h2>Add Bedrock player</h2><p>Enter the player's exact Xbox/Microsoft gamertag. Floodgate handles its own username prefix.</p>
<form method="post" action="/add"><input type="hidden" name="csrf" value="{csrf_for_session(session)}">
<label for="gamertag">Gamertag</label><input id="gamertag" name="gamertag" maxlength="32" autocomplete="off" placeholder="Player gamertag" required>
<div class="actions"><button type="submit">Add to whitelist</button></div><p class="small">The manager checks whitelist.json before reporting success. You do not need to refresh manually.</p></form></section>
<section class="panel"><h2>Current whitelist <span class="tag">({len(players)})</span></h2>{entries}
<p class="small">List is read from the server's whitelist.json. Changes are sent to Floodgate over local RCON.</p></section>"""
            script_nonce = secrets.token_urlsafe(18)
            self.send_html(page("Whitelist", body, script_nonce), csp_nonce=script_nonce)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            logging.warning("Could not read whitelist file: %s", exc)
            self.send_html(page("Whitelist unavailable", '<header><h1>Minecraft Admin</h1><a href="/logout">Sign out</a></header><section class="panel"><h2>Cannot read whitelist</h2><p>Check the configured whitelist path and service-account read permissions. Details are in the service journal.</p></section>'), 500)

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
        if not session:
            self.redirect("/login")
            return
        if path not in {"/add", "/remove"} or not self.authorized_post(form, session):
            self.send_html(page("Request rejected", "<section class='panel'><h2>Request rejected</h2><p>Reload the page and try again.</p></section>"), 403)
            return
        gamertag = form.get("gamertag", "").strip()
        action = "add" if path == "/add" else "remove"
        try:
            result = run_fwhitelist_serialized(action, gamertag)
            msg = result or f"{action.title()} command completed."
            self.redirect("/?message=" + __import__("urllib.parse", fromlist=["quote"]).quote(msg[:180]))
        except (OSError, ValueError, RuntimeError, ConnectionError, socket.timeout) as exc:
            logging.warning("Floodgate whitelist operation failed (%s): %s", action, exc)
            self.send_html(page("Command failed", '<header><h1>Minecraft Admin</h1><a href="/">Back</a></header><section class="panel"><h2>Floodgate command failed</h2><p>Check that the server is running, RCON is enabled on loopback, and Floodgate is loaded. Inspect the service journal for details.</p></section>'), 502)

    def do_OPTIONS(self) -> None:
        self.send_error(HTTPStatus.METHOD_NOT_ALLOWED)


def main() -> None:
    if not SESSION_SECRET or not RCON_PASSWORD:
        raise SystemExit("Missing SESSION_SECRET or RCON_PASSWORD. See README.md.")
    if HOST not in {"127.0.0.1", "::1", "localhost", "0.0.0.0"}:
        raise SystemExit("APP_HOST must be 127.0.0.1, ::1, localhost, or 0.0.0.0.")
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    server.daemon_threads = True
    print(f"Whitelist Manager listening on {HOST}:{PORT}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
