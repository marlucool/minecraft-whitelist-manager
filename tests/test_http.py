import http.client
import json
import os
import re
import tempfile
import threading
import unittest
from unittest.mock import patch
from urllib.parse import urlencode

import app


class HttpIntegrationTests(unittest.TestCase):
    """Exercise the real request handler over a loopback socket."""

    entry_bedrock = {
        "uuid": "00000000-0000-0000-0009-0123456789ab",
        "name": ".Bedrock",
    }
    entry_java = {
        "uuid": "12345678-1234-1234-1234-123456789abc",
        "name": "JavaPlayer",
    }

    @classmethod
    def setUpClass(cls):
        cls.tempdir = tempfile.TemporaryDirectory()
        cls.whitelist_file = os.path.join(cls.tempdir.name, "whitelist.json")
        with open(cls.whitelist_file, "w", encoding="utf-8") as handle:
            json.dump([cls.entry_bedrock, cls.entry_java], handle)

        cls.patches = [
            patch.object(app, "SESSION_SECRET", "http-integration-test-secret"),
            patch.object(app, "WHITELIST_FILE", cls.whitelist_file),
            patch.object(app, "COOKIE_SECURE", False),
            patch.object(app, "ALLOWED_HOSTS", set()),
            patch.object(app, "ALLOWED_TAILSCALE_USERS", set()),
        ]
        for active_patch in cls.patches:
            active_patch.start()

        cls.server = app.BoundedThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=5)
        for active_patch in reversed(cls.patches):
            active_patch.stop()
        cls.tempdir.cleanup()

    def request(self, method, path, body=None, headers=None, cookie=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        request_headers = {"Host": f"127.0.0.1:{self.port}"}
        request_headers.update(headers or {})
        if cookie:
            request_headers["Cookie"] = cookie
        connection.request(method, path, body=body, headers=request_headers)
        response = connection.getresponse()
        response_body = response.read()
        result = (response.status, response.getheaders(), response_body)
        connection.close()
        return result

    @staticmethod
    def set_cookies(headers):
        return [value.split(";", 1)[0] for key, value in headers if key.lower() == "set-cookie"]

    @staticmethod
    def find_cookie(headers, name):
        prefix = name + "="
        for value in HttpIntegrationTests.set_cookies(headers):
            if value.startswith(prefix):
                return value
        return ""

    def login(self):
        status, headers, body = self.request("GET", "/login")
        self.assertEqual(status, 200)
        challenge = re.search(r'name="challenge" value="([^"]+)"', body.decode("utf-8")).group(1)
        login_cookie = self.find_cookie(headers, "wm_login")
        self.assertTrue(login_cookie)

        status, headers, _ = self.request(
            "POST",
            "/login",
            body=urlencode({"challenge": challenge}),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            cookie=login_cookie,
        )
        self.assertEqual(status, 303)
        self.assertEqual(dict(headers).get("Location"), "/")
        session_cookie = self.find_cookie(headers, "wm_session")
        self.assertTrue(session_cookie)
        return session_cookie

    def csrf_from(self, session_cookie):
        status, _, body = self.request("GET", "/", cookie=session_cookie)
        self.assertEqual(status, 200)
        return re.search(r'name="csrf" value="([0-9a-f]+)"', body.decode("utf-8")).group(1)

    def test_health_is_readable_and_supports_head(self):
        self.assertEqual(self.request("GET", "/healthz")[0], 200)
        self.assertEqual(self.request("HEAD", "/healthz")[0], 200)

    def test_health_returns_503_when_whitelist_is_missing(self):
        with patch.object(app, "WHITELIST_FILE", os.path.join(self.tempdir.name, "missing.json")):
            self.assertEqual(self.request("GET", "/healthz")[0], 503)

    def test_unauthenticated_index_redirects_to_login(self):
        status, headers, _ = self.request("GET", "/")
        self.assertEqual(status, 303)
        self.assertEqual(dict(headers).get("Location"), "/login")

    def test_login_flow_shows_both_kinds_with_remove_buttons(self):
        session_cookie = self.login()
        status, headers, body = self.request("GET", "/", cookie=session_cookie)
        self.assertEqual(status, 200)
        rendered = body.decode("utf-8")
        self.assertIn("Add Bedrock player", rendered)
        self.assertIn("Add Java player", rendered)
        self.assertIn('name="kind" value="bedrock"', rendered)
        self.assertIn('name="kind" value="java"', rendered)
        self.assertIn(f'value="{self.entry_bedrock["uuid"]}"', rendered)
        # Java entries are removed by username, never by UUID.
        self.assertIn('value="JavaPlayer"', rendered)
        self.assertNotIn(f'value="{self.entry_java["uuid"]}"', rendered)
        self.assertIn("Permissions-Policy", dict(headers))
        self.assertIn("Cross-Origin-Resource-Policy", dict(headers))

    def test_authenticated_user_is_redirected_away_from_login(self):
        session_cookie = self.login()
        status, headers, _ = self.request("GET", "/login", cookie=session_cookie)
        self.assertEqual(status, 303)
        self.assertEqual(dict(headers).get("Location"), "/")

    def test_add_rejects_cross_origin_and_non_ascii_csrf(self):
        session_cookie = self.login()
        csrf = self.csrf_from(session_cookie)

        status, _, _ = self.request(
            "POST",
            "/add",
            body=urlencode({"csrf": csrf, "gamertag": "Player"}),
            headers={"Content-Type": "application/x-www-form-urlencoded", "Origin": "http://evil.example"},
            cookie=session_cookie,
        )
        self.assertEqual(status, 403)

        status, _, _ = self.request(
            "POST",
            "/add",
            body=urlencode({"csrf": "é", "gamertag": "Player"}),
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Origin": f"http://127.0.0.1:{self.port}",
            },
            cookie=session_cookie,
        )
        self.assertEqual(status, 403)

    def test_add_uses_a_flash_cookie_and_never_a_query_string(self):
        session_cookie = self.login()
        csrf = self.csrf_from(session_cookie)

        with patch.object(app, "change_whitelist", return_value=("success", "Added .Bedrock")):
            status, headers, _ = self.request(
                "POST",
                "/add",
                body=urlencode({"csrf": csrf, "gamertag": "Bedrock"}),
                headers={
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Origin": f"http://127.0.0.1:{self.port}",
                },
                cookie=session_cookie,
            )

        self.assertEqual(status, 303)
        self.assertEqual(dict(headers).get("Location"), "/")
        flash_cookie = self.find_cookie(headers, "wm_flash")
        self.assertTrue(flash_cookie)

        status, headers, body = self.request("GET", "/", cookie=session_cookie + "; " + flash_cookie)
        self.assertEqual(status, 200)
        self.assertIn('role="status"', body.decode("utf-8"))
        self.assertIn("Added .Bedrock", body.decode("utf-8"))
        self.assertIn("wm_flash=", [cookie for cookie in self.set_cookies(headers) if cookie == "wm_flash="])

    def test_java_add_is_posted_with_the_java_kind(self):
        session_cookie = self.login()
        csrf = self.csrf_from(session_cookie)

        with patch.object(app, "change_whitelist", return_value=("success", "Added Steve")) as change:
            status, headers, _ = self.request(
                "POST",
                "/add",
                body=urlencode({"csrf": csrf, "gamertag": "Steve", "kind": "java"}),
                headers={
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Origin": f"http://127.0.0.1:{self.port}",
                },
                cookie=session_cookie,
            )

        self.assertEqual(status, 303)
        change.assert_called_once_with("add", "Steve", kind="java")
        self.assertEqual(dict(headers).get("Location"), "/")

    def test_bedrock_add_defaults_to_the_bedrock_kind(self):
        session_cookie = self.login()
        csrf = self.csrf_from(session_cookie)

        with patch.object(app, "change_whitelist", return_value=("success", "Added .Bedrock")) as change:
            status, _, _ = self.request(
                "POST",
                "/add",
                body=urlencode({"csrf": csrf, "gamertag": "Bedrock"}),
                headers={
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Origin": f"http://127.0.0.1:{self.port}",
                },
                cookie=session_cookie,
            )

        self.assertEqual(status, 303)
        change.assert_called_once_with("add", "Bedrock", kind="bedrock")

    def test_pending_players_are_listed_and_can_be_cancelled(self):
        session_cookie = self.login()
        csrf = self.csrf_from(session_cookie)
        pending = [{"kind": "bedrock", "identifier": "NewPlayer"}]

        with patch.object(app, "read_pending", return_value=pending):
            status, _, body = self.request("GET", "/", cookie=session_cookie)
            self.assertEqual(status, 200)
            rendered = body.decode("utf-8")
            self.assertIn("Pending additions", rendered)
            self.assertIn("NewPlayer", rendered)
            self.assertIn('action="/pending/cancel"', rendered)

        with patch.object(app, "discard_pending_result", return_value=app.PENDING_REMOVED) as discard:
            status, headers, _ = self.request(
                "POST",
                "/pending/cancel",
                body=urlencode({"csrf": csrf, "gamertag": "NewPlayer", "kind": "bedrock"}),
                headers={
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Origin": f"http://127.0.0.1:{self.port}",
                },
                cookie=session_cookie,
            )

        self.assertEqual(status, 303)
        discard.assert_called_once_with("bedrock", "NewPlayer")
        self.assertTrue(self.find_cookie(headers, "wm_flash"))

    def test_pending_cancel_reports_a_failed_write(self):
        session_cookie = self.login()
        csrf = self.csrf_from(session_cookie)

        with patch.object(app, "discard_pending_result", return_value=app.PENDING_FAILED):
            status, headers, _ = self.request(
                "POST",
                "/pending/cancel",
                body=urlencode({"csrf": csrf, "gamertag": "NewPlayer", "kind": "bedrock"}),
                headers={
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Origin": f"http://127.0.0.1:{self.port}",
                },
                cookie=session_cookie,
            )

        self.assertEqual(status, 303)
        flash = self.find_cookie(headers, "wm_flash")
        self.assertTrue(flash)
        parsed = app.read_flash(flash[len("wm_flash=") :])
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed[0], "error")

    def test_pending_cancel_requires_a_valid_session(self):
        status, _, _ = self.request(
            "POST",
            "/pending/cancel",
            body=urlencode({"gamertag": "NewPlayer", "kind": "bedrock"}),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(status, 303)
        self.assertEqual(dict(self.request("GET", "/")[1]).get("Location"), "/login")

    def test_an_unreadable_pending_file_is_shown_in_the_interface(self):
        session_cookie = self.login()
        problem = "The pending file pending.json could not be read. Pending changes are disabled."
        with patch.object(app, "read_pending", return_value=[]):
            with patch.object(app, "pending_file_problem", return_value=problem):
                status, _, body = self.request("GET", "/", cookie=session_cookie)
        self.assertEqual(status, 200)
        rendered = body.decode("utf-8")
        self.assertIn("could not be read", rendered)
        self.assertIn("Pending changes are disabled", rendered)

    def test_disabled_sections_are_hidden(self):
        session_cookie = self.login()
        with patch.object(app, "ENABLE_BEDROCK", False):
            status, _, body = self.request("GET", "/", cookie=session_cookie)
            self.assertEqual(status, 200)
            rendered = body.decode("utf-8")
            self.assertNotIn("Add Bedrock player", rendered)
            self.assertIn("Add Java player", rendered)

        with patch.object(app, "ENABLE_JAVA", False):
            status, _, body = self.request("GET", "/", cookie=session_cookie)
            rendered = body.decode("utf-8")
            self.assertNotIn("Add Java player", rendered)
            self.assertIn("Add Bedrock player", rendered)

    def test_disabled_section_rejects_a_request(self):
        session_cookie = self.login()
        csrf = self.csrf_from(session_cookie)
        with patch.object(app, "ENABLE_BEDROCK", False):
            status, headers, _ = self.request(
                "POST",
                "/add",
                body=urlencode({"csrf": csrf, "gamertag": "Player", "kind": "bedrock"}),
                headers={
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Origin": f"http://127.0.0.1:{self.port}",
                },
                cookie=session_cookie,
            )
        self.assertEqual(status, 303)
        self.assertTrue(self.find_cookie(headers, "wm_flash"))

    def test_logout_requires_a_post(self):
        session_cookie = self.login()

        status, headers, _ = self.request("GET", "/logout", cookie=session_cookie)
        self.assertEqual(status, 303)
        self.assertEqual(dict(headers).get("Location"), "/")
        self.assertNotIn("wm_session=", self.set_cookies(headers))

        csrf = self.csrf_from(session_cookie)
        status, headers, _ = self.request(
            "POST",
            "/logout",
            body=urlencode({"csrf": csrf}),
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Origin": f"http://127.0.0.1:{self.port}",
            },
            cookie=session_cookie,
        )
        self.assertEqual(status, 303)
        self.assertEqual(dict(headers).get("Location"), "/login")
        self.assertIn("wm_session=", self.set_cookies(headers))

    def test_unknown_paths_return_404(self):
        self.assertEqual(self.request("GET", "/does-not-exist")[0], 404)
        self.assertEqual(
            self.request(
                "POST",
                "/does-not-exist",
                body="",
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )[0],
            404,
        )

    def test_default_host_rules_cover_lan_and_tailscale_addresses(self):
        self.assertTrue(app.default_host_allowed("127.0.0.1:8765"))
        self.assertTrue(app.default_host_allowed("192.168.1.5:8765"))
        self.assertTrue(app.default_host_allowed("100.101.102.103:8765"))
        self.assertTrue(app.default_host_allowed("mine.tailnet.ts.net"))
        self.assertTrue(app.default_host_allowed("localhost:8765"))
        self.assertFalse(app.default_host_allowed("evil.example"))
        self.assertFalse(app.default_host_allowed("8.8.8.8:8765"))

    def test_dns_rebinding_host_is_rejected(self):
        status, _, body = self.request("GET", "/healthz", headers={"Host": "evil.example"})
        self.assertEqual(status, 421)
        self.assertEqual(body, b"untrusted host")

    def test_allowed_hosts_env_overrides_the_defaults(self):
        with patch.object(app, "ALLOWED_HOSTS", {"mine.tailnet.ts.net"}):
            self.assertEqual(self.request("GET", "/healthz")[0], 421)
            status, _, _ = self.request(
                "GET",
                "/healthz",
                headers={"Host": "mine.tailnet.ts.net"},
            )
            self.assertEqual(status, 200)

    def test_tailscale_user_gate_requires_a_matching_header(self):
        with patch.object(app, "ALLOWED_TAILSCALE_USERS", {"admin@example.com"}):
            self.assertEqual(self.request("GET", "/healthz")[0], 421)
            status, _, _ = self.request(
                "GET",
                "/healthz",
                headers={"Tailscale-User-Login": "admin@example.com"},
            )
            self.assertEqual(status, 200)


if __name__ == "__main__":
    unittest.main()
