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
import socket
import struct
import time
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit


HOST = os.getenv("APP_HOST", "127.0.0.1")
PORT = int(os.getenv("APP_PORT", "8765"))
ADMIN_PASSWORD_HASH = os.getenv("ADMIN_PASSWORD_HASH", "")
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
LOGIN_FAILURES: dict[str, list[float]] = {}


def password_matches(candidate: str) -> bool:
    try:
        algorithm, rounds, salt_text, digest_text = ADMIN_PASSWORD_HASH.split("$", 3)
        if algorithm != "pbkdf2_sha256":
            return False
        salt = base64.urlsafe_b64decode(salt_text.encode())
        expected = base64.urlsafe_b64decode(digest_text.encode())
        actual = hashlib.pbkdf2_hmac("sha256", candidate.encode(), salt, int(rounds))
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError):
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
        return int(expires_text) >= int(time.time()) and hmac.compare_digest(signature, expected)
    except (ValueError, TypeError):
        return False


def csrf_for_session(value: str) -> str:
    return hmac.new(SESSION_SECRET.encode(), ("csrf:" + value).encode(), hashlib.sha256).hexdigest()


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
    if action not in {"add", "remove"} or not NAME_RE.fullmatch(gamertag):
        raise ValueError("Enter a gamertag using letters, numbers, spaces, dots, underscores or hyphens (up to 32 characters).")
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
        return response.strip() or "Command sent."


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


def page(title: str, body: str) -> bytes:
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
.small{{font-size:12px;color:var(--muted)}}.notice{{background:var(--panel2);border:1px solid var(--line);padding:12px 14px;border-radius:9px;margin:12px 0}}.error{{border-color:#74434a;color:#ffd0d0}}.success{{border-color:#38634e;color:#c5f4d8}}
a{{color:var(--accent)}}form.inline{{margin:0}}.tag{{color:var(--muted);font-size:12px}}@media(max-width:520px){{main{{margin:24px auto}}.panel{{padding:17px}}header{{align-items:flex-start}}}}
</style></head><body><main>{body}</main></body></html>"""
    return doc.encode("utf-8")


class Handler(BaseHTTPRequestHandler):
    server_version = "WhitelistManager"
    sys_version = ""

    def log_message(self, fmt: str, *args: object) -> None:
        # Do not log request bodies, cookies, credentials or gamertags.
        super().log_message(fmt, *args)

    def send_html(self, content: bytes, status: int = 200, headers: list[tuple[str, str]] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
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
        origin = self.headers.get("Origin")
        if not origin:
            return False
        parsed = urlsplit(origin)
        return parsed.netloc.lower() == self.headers.get("Host", "").lower() and parsed.scheme in {"https", "http"}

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
            self.send_html(page("Sign in", """
<header><h1>Minecraft Admin</h1><span class="tag">PRIVATE</span></header>
<section class="panel"><h2>Sign in</h2><p>Private Floodgate whitelist management.</p>
<form method="post" action="/login"><label for="password">Admin password</label><input id="password" name="password" type="password" autocomplete="current-password" required autofocus>
<div class="actions"><button type="submit">Sign in</button></div></form></section>"""))
            return
        if not session:
            self.redirect("/login")
            return
        try:
            players = read_whitelist()
            entries = "".join(
                f'<div class="player"><div><strong>{html.escape(player["name"])}</strong><div class="small">{html.escape(player["uuid"])}</div></div>'
                f'<form class="inline" method="post" action="/remove"><input type="hidden" name="csrf" value="{csrf_for_session(session)}"><input type="hidden" name="gamertag" value="{html.escape(player["name"], quote=True)}"><button class="danger" type="submit">Remove</button></form></div>'
                for player in players
            ) or '<p>No entries found in whitelist.json.</p>'
            notice = ""
            query = urlsplit(self.path).query
            if "message=" in query:
                from urllib.parse import parse_qs
                msg = parse_qs(query).get("message", [""])[0]
                notice = f'<div class="notice success">{html.escape(msg)}</div>'
            body = f"""
<header><h1>Minecraft Admin</h1><a href="/logout">Sign out</a></header>
{notice}
<section class="panel"><h2>Add Bedrock player</h2><p>Enter the player's exact Xbox/Microsoft gamertag. Floodgate handles its own username prefix.</p>
<form method="post" action="/add"><input type="hidden" name="csrf" value="{csrf_for_session(session)}">
<label for="gamertag">Gamertag</label><input id="gamertag" name="gamertag" maxlength="32" autocomplete="off" placeholder="Player gamertag" required>
<div class="actions"><button type="submit">Add to whitelist</button></div></form></section>
<section class="panel"><h2>Current whitelist <span class="tag">({len(players)})</span></h2>{entries}
<p class="small">List is read from the server's whitelist.json. Changes are sent to Floodgate over local RCON.</p></section>"""
            self.send_html(page("Whitelist", body))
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
            ip = self.client_address[0]
            now = time.time()
            attempts = [stamp for stamp in LOGIN_FAILURES.get(ip, []) if now - stamp < 300]
            LOGIN_FAILURES[ip] = attempts
            if len(attempts) >= 5:
                self.send_html(page("Try later", "<section class='panel'><h2>Too many attempts</h2><p>Wait five minutes and try again.</p></section>"), 429)
                return
            if not password_matches(form.get("password", "")):
                attempts.append(now)
                LOGIN_FAILURES[ip] = attempts
                self.send_html(page("Sign in", '<section class="panel"><h2>Sign-in failed</h2><p>Incorrect password. <a href="/login">Try again</a>.</p></section>'), 401)
                return
            LOGIN_FAILURES.pop(ip, None)
            value = session_cookie_value()
            cookie = f"wm_session={value}; Path=/; Max-Age={SESSION_SECONDS}; HttpOnly; SameSite=Strict" + ("; Secure" if COOKIE_SECURE else "")
            self.redirect("/", cookie)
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
            result = run_fwhitelist(action, gamertag)
            msg = result or f"{action.title()} command completed."
            self.redirect("/?message=" + __import__("urllib.parse", fromlist=["quote"]).quote(msg[:180]))
        except (OSError, ValueError, RuntimeError, ConnectionError, socket.timeout) as exc:
            logging.warning("Floodgate whitelist operation failed (%s): %s", action, exc)
            self.send_html(page("Command failed", '<header><h1>Minecraft Admin</h1><a href="/">Back</a></header><section class="panel"><h2>Floodgate command failed</h2><p>Check that the server is running, RCON is enabled on loopback, and Floodgate is loaded. Inspect the service journal for details.</p></section>'), 502)

    def do_OPTIONS(self) -> None:
        self.send_error(HTTPStatus.METHOD_NOT_ALLOWED)


def main() -> None:
    if not ADMIN_PASSWORD_HASH or not SESSION_SECRET or not RCON_PASSWORD:
        raise SystemExit("Missing required environment variables. See README.md.")
    if HOST not in {"127.0.0.1", "::1", "localhost", "0.0.0.0"}:
        raise SystemExit("APP_HOST must be 127.0.0.1, ::1, localhost, or 0.0.0.0.")
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    server.daemon_threads = True
    print(f"Whitelist Manager listening on {HOST}:{PORT}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
