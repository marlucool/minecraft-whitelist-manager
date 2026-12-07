import os
import socket
import threading
import time
import unittest
from unittest.mock import patch

import app


class AuthTests(unittest.TestCase):
    def setUp(self):
        self.secret = "unit-test-secret-with-enough-entropy"

    def test_session_round_trip_and_expiry(self):
        with patch.object(app, "SESSION_SECRET", self.secret):
            token = app.session_cookie_value()
            self.assertTrue(app.valid_session(token))
            with patch.object(app.time, "time", return_value=4_000_000_000):
                self.assertFalse(app.valid_session(token))


    def test_same_origin_fetch_metadata_when_origin_is_missing(self):
        handler = app.Handler.__new__(app.Handler)
        handler.headers = {"Host": "192.168.1.22:8765", "Sec-Fetch-Site": "same-origin"}
        self.assertTrue(handler.origin_is_same())

    def test_cross_site_fetch_metadata_is_rejected(self):
        handler = app.Handler.__new__(app.Handler)
        handler.headers = {"Host": "192.168.1.22:8765", "Sec-Fetch-Site": "cross-site"}
        self.assertFalse(handler.origin_is_same())

    def test_origin_header_takes_precedence(self):
        handler = app.Handler.__new__(app.Handler)
        handler.headers = {
            "Host": "192.168.1.22:8765",
            "Origin": "http://192.168.1.22:8765",
            "Sec-Fetch-Site": "cross-site",
        }
        self.assertTrue(handler.origin_is_same())

    def test_login_challenge_round_trip(self):
        with patch.object(app, "SESSION_SECRET", self.secret):
            challenge = app.login_challenge_value()
            self.assertTrue(app.valid_login_challenge(challenge, challenge))
            self.assertFalse(app.valid_login_challenge(challenge, challenge + "x"))
            self.assertFalse(app.valid_login_challenge("", challenge))
            self.assertFalse(app.valid_login_challenge(challenge, ""))

    def test_session_tampering_is_rejected(self):
        with patch.object(app, "SESSION_SECRET", self.secret):
            token = app.session_cookie_value()
            self.assertFalse(app.valid_session(token + "x"))

    def test_non_ascii_csrf_is_rejected_without_raising(self):
        handler = app.Handler.__new__(app.Handler)
        handler.headers = {"Host": "192.168.1.22:8765", "Origin": "http://192.168.1.22:8765"}
        handler.client_address = ("192.168.1.50", 1234)
        with patch.object(app, "SESSION_SECRET", self.secret):
            self.assertFalse(handler.authorized_post({"csrf": "é"}, "session"))

    def test_non_ascii_login_challenge_is_rejected_without_raising(self):
        with patch.object(app, "SESSION_SECRET", self.secret):
            self.assertFalse(app.valid_login_challenge("é.é", "é.é"))

    def test_forwarded_host_is_trusted_only_from_loopback(self):
        proxy = app.Handler.__new__(app.Handler)
        proxy.headers = {
            "Host": "127.0.0.1:8765",
            "X-Forwarded-Host": "mine.tailnet.ts.net",
            "Origin": "https://mine.tailnet.ts.net",
        }
        proxy.client_address = ("127.0.0.1", 5000)
        self.assertTrue(proxy.origin_is_same())

        direct = app.Handler.__new__(app.Handler)
        direct.headers = {
            "Host": "192.168.1.22:8765",
            "X-Forwarded-Host": "evil.example",
            "Origin": "https://evil.example",
        }
        direct.client_address = ("192.168.1.50", 5000)
        self.assertFalse(direct.origin_is_same())


class FlashTests(unittest.TestCase):
    def setUp(self):
        self.secret = "unit-test-secret-with-enough-entropy"

    def test_flash_round_trip(self):
        with patch.object(app, "SESSION_SECRET", self.secret):
            value = app.flash_value("success", "Added .Player")
            self.assertEqual(app.read_flash(value), ("success", "Added .Player"))

    def test_flash_tampering_is_rejected(self):
        with patch.object(app, "SESSION_SECRET", self.secret):
            value = app.flash_value("success", "Added .Player")
            self.assertIsNone(app.read_flash(value + "x"))
            self.assertIsNone(app.read_flash("not-a-flash"))

    def test_flash_status_is_whitelisted(self):
        with patch.object(app, "SESSION_SECRET", self.secret):
            value = app.flash_value("bogus", "hello")
            self.assertEqual(app.read_flash(value), ("info", "hello"))


class SerializationTests(unittest.TestCase):
    def test_whitelist_mutations_are_serialized(self):
        guard = threading.Lock()
        metrics = {"active": 0, "maximum": 0, "calls": 0}
        start_together = threading.Barrier(3)

        def fake_rcon(action, gamertag):
            with guard:
                metrics["active"] += 1
                metrics["maximum"] = max(metrics["maximum"], metrics["active"])
            time.sleep(0.03)
            with guard:
                metrics["active"] -= 1
                metrics["calls"] += 1
            return "ok"

        def worker(gamertag):
            start_together.wait()
            app.change_whitelist("add", gamertag, timeout=0)

        with patch.object(app, "read_whitelist", return_value=[]):
            with patch.object(app, "run_fwhitelist", side_effect=fake_rcon):
                threads = [
                    threading.Thread(target=worker, args=("PlayerOne",)),
                    threading.Thread(target=worker, args=("PlayerTwo",)),
                ]
                for thread in threads:
                    thread.start()
                start_together.wait()
                for thread in threads:
                    thread.join(timeout=2)
                    self.assertFalse(thread.is_alive(), "RCON operation did not finish")

        self.assertEqual(metrics["calls"], 2)
        self.assertEqual(metrics["maximum"], 1)


class LoggingTests(unittest.TestCase):
    def test_query_strings_are_stripped_from_logs(self):
        handler = app.Handler.__new__(app.Handler)
        handler.client_address = ("127.0.0.1", 1234)
        handler.path = "/?status=success&message=.SecretGamertag"
        with self.assertLogs(level="INFO") as captured:
            handler.log_message('"%s" %s %s', "GET /?status=success&message=.SecretGamertag HTTP/1.1", "303", "-")
        output = "\n".join(captured.output)
        self.assertNotIn(".SecretGamertag", output)
        self.assertIn("GET", output)


class PageTests(unittest.TestCase):
    def test_submission_buttons_lock_after_first_submit(self):
        rendered = app.page("Whitelist", "<form method='post'></form>", "test-nonce").decode("utf-8")
        self.assertIn("<script nonce='test-nonce'>", rendered)
        self.assertIn("button.disabled = true", rendered)
        self.assertIn("Adding…", rendered)
        self.assertIn("Removing…", rendered)
        self.assertIn("Signing out…", rendered)

    def test_only_bedrock_entries_get_a_remove_button(self):
        bedrock = app.player_row(
            {"name": ".Bedrock", "uuid": "00000000-0000-0000-0009-0123456789ab"},
            "session",
        )
        java = app.player_row(
            {"name": "Java", "uuid": "12345678-1234-1234-1234-123456789abc"},
            "session",
        )
        self.assertIn('action="/remove"', bedrock)
        self.assertNotIn('action="/remove"', java)
        self.assertIn("Java entry", java)


class WhitelistChangeTests(unittest.TestCase):
    entry = {
        "name": ".KMARLUDABEST",
        "uuid": "00000000-0000-0000-0009-01f64635cf05",
    }

    def test_finds_bedrock_entry_by_gamertag_without_prefix(self):
        self.assertEqual(app.find_bedrock_entry([self.entry], "KMARLUDABEST"), self.entry)

    def test_finds_bedrock_entry_by_uuid(self):
        self.assertEqual(
            app.find_bedrock_entry([self.entry], self.entry["uuid"]),
            self.entry,
        )

    def test_does_not_match_a_suffix_of_another_gamertag(self):
        other = {"name": ".PlayerCat", "uuid": "00000000-0000-0000-0009-0123456789ab"}
        self.assertIsNone(app.find_bedrock_entry([other], "Cat"))

    def test_matches_gamertag_with_spaces_as_underscores(self):
        entry = {"name": ".Steve_Jobs", "uuid": "00000000-0000-0000-0009-0123456789ab"}
        self.assertEqual(app.find_bedrock_entry([entry], "Steve Jobs"), entry)

    def test_java_uuid_is_not_found_by_uuid(self):
        java_entry = {"name": "Java", "uuid": "12345678-1234-1234-1234-123456789abc"}
        self.assertIsNone(app.find_bedrock_entry([java_entry], java_entry["uuid"]))

    def test_ignores_java_entry_with_same_name(self):
        java_entry = {"name": ".KMARLUDABEST", "uuid": "12345678-1234-1234-1234-123456789abc"}
        self.assertIsNone(app.find_bedrock_entry([java_entry], "KMARLUDABEST"))

    def test_add_reports_success_only_after_file_contains_player(self):
        with patch.object(app, "read_whitelist", side_effect=[[], [self.entry]]):
            with patch.object(app, "run_fwhitelist", return_value=""):
                status, message = app.change_whitelist("add", "KMARLUDABEST", timeout=0)
        self.assertEqual(status, "success")
        self.assertIn(".KMARLUDABEST", message)

    def test_add_can_use_floodgate_uuid(self):
        player = {
            "name": ".NewPlayer",
            "uuid": "00000000-0000-0000-0009-0123456789ab",
        }
        with patch.object(app, "read_whitelist", side_effect=[[], [player]]):
            with patch.object(app, "run_fwhitelist", return_value="") as command:
                status, message = app.change_whitelist("add", player["uuid"], timeout=0)
        command.assert_called_once_with("add", player["uuid"])
        self.assertEqual(status, "success")
        self.assertIn(".NewPlayer", message)

    def test_add_reports_error_if_file_does_not_change(self):
        with patch.object(app, "read_whitelist", return_value=[]):
            with patch.object(app, "run_fwhitelist", return_value=""):
                status, message = app.change_whitelist("add", "KMARLUDABEST", timeout=0)
        self.assertEqual(status, "error")
        self.assertIn("did not add", message)

    def test_remove_uses_uuid_and_verifies_file_change(self):
        with patch.object(app, "read_whitelist", side_effect=[[self.entry], []]):
            with patch.object(app, "run_fwhitelist", return_value="") as command:
                status, message = app.change_whitelist("remove", self.entry["uuid"], timeout=0)
        command.assert_called_once_with("remove", self.entry["uuid"])
        self.assertEqual(status, "success")
        self.assertIn("Removed .KMARLUDABEST", message)

    def test_already_whitelisted_is_reported_without_running_command(self):
        with patch.object(app, "read_whitelist", return_value=[self.entry]):
            with patch.object(app, "run_fwhitelist") as command:
                status, message = app.change_whitelist("add", "KMARLUDABEST")
        command.assert_not_called()
        self.assertEqual(status, "info")
        self.assertIn("already on the whitelist", message)

    def test_explicit_floodgate_lookup_error_is_shown(self):
        error = "We were unable to find any existing account with the given username."
        with patch.object(app, "read_whitelist", return_value=[]):
            with patch.object(app, "run_fwhitelist", return_value=error):
                status, message = app.change_whitelist("add", "KMARLUDABEST")
        self.assertEqual(status, "error")
        self.assertEqual(message, error)

    def test_add_rejects_a_java_uuid_before_running_rcon(self):
        java_uuid = "12345678-1234-1234-1234-123456789abc"
        with patch.object(app, "read_whitelist", return_value=[]):
            with patch.object(app, "run_fwhitelist") as command:
                with self.assertRaises(ValueError):
                    app.change_whitelist("add", java_uuid)
        command.assert_not_called()


class LockTimeoutTests(unittest.TestCase):
    def test_reports_busy_instead_of_waiting_forever(self):
        app.RCON_LOCK.acquire()
        try:
            with patch.object(app, "RCON_LOCK_TIMEOUT_SECONDS", 0.01):
                status, message = app.change_whitelist("add", "Player", timeout=0)
        finally:
            app.RCON_LOCK.release()
        self.assertEqual(status, "error")
        self.assertIn("try again", message.casefold())


class ReadRetryTests(unittest.TestCase):
    def test_retries_transient_parse_errors(self):
        with patch.object(app, "read_whitelist", side_effect=[ValueError("busy"), []]):
            with patch.object(app.time, "sleep"):
                self.assertEqual(app.read_whitelist_with_retry(), [])

    def test_raises_after_all_attempts(self):
        with patch.object(app, "read_whitelist", side_effect=ValueError("busy")):
            with patch.object(app.time, "sleep"):
                with self.assertRaises(ValueError):
                    app.read_whitelist_with_retry(attempts=2)


class ValidationTests(unittest.TestCase):
    def test_gamertag_validation(self):
        for valid in ("KMARLUDABEST", "NEONcat090", "Player Name", "Player_2", "name-1."):
            self.assertTrue(app.NAME_RE.fullmatch(valid), valid)
        for invalid in ('bad"name', "one;op", "two\nlines", "name\\x", ""):
            self.assertFalse(app.NAME_RE.fullmatch(invalid), invalid)

    def test_floodgate_uuid_format_is_accepted(self):
        self.assertTrue(app.UUID_RE.fullmatch("00000000-0000-0000-0009-01f64635cf05"))
        self.assertFalse(app.UUID_RE.fullmatch("00000000-0000-0000-0009-not-a-uuid"))

    def test_rcon_packet_framing(self):
        left, right = socket.socketpair()
        try:
            app.rcon_packet(left, 7, 2, "fwhitelist add Player")
            length = int.from_bytes(right.recv(4), "little", signed=True)
            payload = right.recv(length)
            self.assertEqual(length, len(payload))
            self.assertEqual(int.from_bytes(payload[:4], "little", signed=True), 7)
            self.assertEqual(int.from_bytes(payload[4:8], "little", signed=True), 2)
            self.assertEqual(payload[8:], b"fwhitelist add Player\x00\x00")
        finally:
            left.close()
            right.close()

    def test_rcon_command_response_collects_split_packets(self):
        left, right = socket.socketpair()
        try:
            app.rcon_packet(right, 2, 0, "part1")
            app.rcon_packet(right, 2, 0, "part2")
            left.settimeout(1)
            self.assertEqual(app.rcon_command_response(left, 2), "part1part2")
        finally:
            left.close()
            right.close()

    def test_java_uuid_is_not_a_manageable_identifier(self):
        with self.assertRaises(ValueError):
            app.validate_identifier("12345678-1234-1234-1234-123456789abc")
        app.validate_identifier("00000000-0000-0000-0009-01f64635cf05")


if __name__ == "__main__":
    unittest.main()
