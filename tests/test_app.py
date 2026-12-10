import json
import os
import socket
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

import app


# Every test writes to a throwaway pending file so the repository is never touched.
_TEMP_DIR = tempfile.TemporaryDirectory()
_PENDING_PATH = os.path.join(_TEMP_DIR.name, "pending.json")
_PENDING_PATCHER = patch.object(app, "PENDING_FILE", _PENDING_PATH)


def setUpModule():
    _PENDING_PATCHER.start()


def tearDownModule():
    _PENDING_PATCHER.stop()
    _TEMP_DIR.cleanup()


def reset_pending():
    app._PENDING_CACHE = None
    app._PENDING_CACHE_PATH = None
    app._PENDING_LOAD_ERROR = None
    app._PENDING_SKIPPED.clear()
    try:
        os.unlink(_PENDING_PATH)
    except OSError:
        pass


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
                with patch.object(app, "add_pending", return_value=True):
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

    def test_both_kinds_get_a_remove_button(self):
        bedrock = app.player_row(
            {"name": ".Bedrock", "uuid": "00000000-0000-0000-0009-0123456789ab"},
            "session",
        )
        java = app.player_row(
            {"name": "Java", "uuid": "12345678-1234-1234-1234-123456789abc"},
            "session",
        )
        self.assertIn('action="/remove"', bedrock)
        self.assertIn('name="kind" value="bedrock"', bedrock)
        self.assertIn('action="/remove"', java)
        self.assertIn('name="kind" value="java"', java)
        # Java entries are removed by name, Bedrock entries by their UUID.
        self.assertIn('value="Java"', java)
        self.assertIn('value="00000000-0000-0000-0009-0123456789ab"', bedrock)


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

    def test_add_is_saved_when_floodgate_cannot_resolve_the_account(self):
        reset_pending()
        with patch.object(app, "read_whitelist", return_value=[]):
            with patch.object(app, "run_fwhitelist", return_value=""):
                status, message = app.change_whitelist("add", "KMARLUDABEST", timeout=0)
        self.assertEqual(status, "info")
        self.assertIn("pending", message.casefold())
        self.assertEqual(
            app.read_pending(),
            [{"kind": "bedrock", "identifier": "KMARLUDABEST"}],
        )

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

    def test_unresolvable_account_is_saved_instead_of_lost(self):
        reset_pending()
        error = "We were unable to find any existing account with the given username."
        with patch.object(app, "read_whitelist", return_value=[]):
            with patch.object(app, "run_fwhitelist", return_value=error):
                status, message = app.change_whitelist("add", "KMARLUDABEST")
        self.assertEqual(status, "info")
        self.assertIn("pending", message.casefold())
        self.assertEqual(
            app.read_pending(),
            [{"kind": "bedrock", "identifier": "KMARLUDABEST"}],
        )

    def test_permission_error_is_reported_and_not_queued(self):
        reset_pending()
        error = "You do not have permission to use this command."
        with patch.object(app, "read_whitelist", return_value=[]):
            with patch.object(app, "run_fwhitelist", return_value=error):
                status, message = app.change_whitelist("add", "KMARLUDABEST")
        self.assertEqual(status, "error")
        self.assertEqual(message, error)
        self.assertEqual(app.read_pending(), [])

    def test_add_rejects_a_java_uuid_before_running_rcon(self):
        java_uuid = "12345678-1234-1234-1234-123456789abc"
        with patch.object(app, "read_whitelist", return_value=[]):
            with patch.object(app, "run_fwhitelist") as command:
                with self.assertRaises(ValueError):
                    app.change_whitelist("add", java_uuid)
        command.assert_not_called()


class JavaWhitelistTests(unittest.TestCase):
    entry = {"name": "Steve", "uuid": "12345678-1234-1234-1234-123456789abc"}

    def test_java_add_uses_the_vanilla_whitelist_command(self):
        with patch.object(app, "read_whitelist", side_effect=[[], [self.entry]]):
            with patch.object(app, "run_vanilla_whitelist", return_value="Added Steve") as command:
                status, message = app.change_whitelist("add", "Steve", timeout=0, kind="java")
        command.assert_called_once_with("add", "Steve")
        self.assertEqual(status, "success")
        self.assertIn("Steve", message)

    def test_java_remove_verifies_the_file_change(self):
        with patch.object(app, "read_whitelist", side_effect=[[self.entry], []]):
            with patch.object(app, "run_vanilla_whitelist", return_value="Removed Steve") as command:
                status, message = app.change_whitelist("remove", "Steve", timeout=0, kind="java")
        command.assert_called_once_with("remove", "Steve")
        self.assertEqual(status, "success")
        self.assertIn("Removed Steve", message)

    def test_java_entry_is_found_by_name(self):
        self.assertEqual(app.find_java_entry([self.entry], "steve"), self.entry)
        self.assertIsNone(app.find_java_entry([self.entry], "Alex"))

    def test_bedrock_entry_is_not_matched_as_java(self):
        bedrock = {"name": ".Bedrock", "uuid": "00000000-0000-0000-0009-0123456789ab"}
        self.assertIsNone(app.find_java_entry([bedrock], ".Bedrock"))

    def test_java_username_validation(self):
        app.validate_java_name("Steve_1")
        for invalid in ("ab", "bad name", "one;op", "12345678-1234-1234-1234-123456789abc", ""):
            with self.assertRaises(ValueError):
                app.validate_java_name(invalid)

    def test_java_kind_rejects_a_uuid(self):
        with patch.object(app, "read_whitelist", return_value=[]):
            with patch.object(app, "run_vanilla_whitelist") as command:
                with self.assertRaises(ValueError):
                    app.change_whitelist("add", "12345678-1234-1234-1234-123456789abc", kind="java")
        command.assert_not_called()

    def test_java_add_is_not_queued_when_the_server_rejects_it(self):
        reset_pending()
        with patch.object(app, "read_whitelist", return_value=[]):
            with patch.object(app, "run_vanilla_whitelist", return_value="That player does not exist"):
                status, message = app.change_whitelist("add", "Nobody", timeout=0, kind="java")
        self.assertEqual(status, "error")
        self.assertIn("does not exist", message)
        self.assertEqual(app.read_pending(), [])


class PendingQueueTests(unittest.TestCase):
    def setUp(self):
        reset_pending()

    def tearDown(self):
        reset_pending()

    def test_pending_entry_is_persisted_to_disk(self):
        self.assertTrue(app.add_pending("bedrock", "NewPlayer"))
        with open(_PENDING_PATH, encoding="utf-8") as handle:
            stored = json.load(handle)
        self.assertEqual(stored, [{"kind": "bedrock", "identifier": "NewPlayer"}])

    def test_pending_entries_survive_a_restart(self):
        app.add_pending("bedrock", "NewPlayer")
        app._PENDING_CACHE = None
        app._PENDING_CACHE_PATH = None
        self.assertEqual(app.read_pending(), [{"kind": "bedrock", "identifier": "NewPlayer"}])

    def test_pending_entry_can_be_cancelled(self):
        app.add_pending("bedrock", "NewPlayer")
        self.assertTrue(app.discard_pending("bedrock", "NewPlayer"))
        self.assertEqual(app.read_pending(), [])
        self.assertFalse(app.discard_pending("bedrock", "NewPlayer"))

    def test_cancelling_reports_a_failed_write(self):
        app.add_pending("bedrock", "NewPlayer")
        with patch.object(app, "_save_pending_locked", return_value=False):
            self.assertEqual(app.discard_pending_result("bedrock", "NewPlayer"), app.PENDING_FAILED)
            self.assertFalse(app.discard_pending("bedrock", "NewPlayer"))
        self.assertEqual(app.read_pending(), [{"kind": "bedrock", "identifier": "NewPlayer"}])

    def test_a_corrupt_pending_file_is_never_overwritten(self):
        with open(_PENDING_PATH, "w", encoding="utf-8") as handle:
            handle.write("{ this is not json")
        self.assertFalse(app.add_pending("bedrock", "NewPlayer"))
        with open(_PENDING_PATH, encoding="utf-8") as handle:
            self.assertEqual(handle.read(), "{ this is not json")
        self.assertIsNotNone(app.pending_file_problem())

    def test_pending_writes_start_again_after_the_file_is_repaired(self):
        with open(_PENDING_PATH, "w", encoding="utf-8") as handle:
            handle.write("{ this is not json")
        self.assertFalse(app.add_pending("bedrock", "NewPlayer"))
        with open(_PENDING_PATH, "w", encoding="utf-8") as handle:
            json.dump([], handle)
        self.assertTrue(app.add_pending("bedrock", "NewPlayer"))
        self.assertIsNone(app.pending_file_problem())
        self.assertEqual(app.read_pending(), [{"kind": "bedrock", "identifier": "NewPlayer"}])

    def test_a_failed_write_leaves_the_saved_list_untouched(self):
        app.add_pending("bedrock", "NewPlayer")
        with patch.object(app.os, "replace", side_effect=OSError("disk full")):
            self.assertFalse(app.add_pending("bedrock", "SecondPlayer"))
        self.assertEqual(app.read_pending(), [{"kind": "bedrock", "identifier": "NewPlayer"}])
        with open(_PENDING_PATH, encoding="utf-8") as handle:
            stored = json.load(handle)
        self.assertEqual(stored, [{"kind": "bedrock", "identifier": "NewPlayer"}])

    def test_preflight_reports_an_unreadable_pending_file(self):
        with open(_PENDING_PATH, "w", encoding="utf-8") as handle:
            handle.write("{ this is not json")
        problems = app.preflight_problems()
        self.assertTrue(any("pending file" in problem for problem in problems))

    def test_an_invalid_pending_entry_is_not_retried_forever(self):
        app.add_pending("bedrock", "bad name")
        with patch.object(app, "change_whitelist", side_effect=ValueError("not a valid name")) as change:
            app.process_pending_entries()
            app.process_pending_entries()
        self.assertEqual(change.call_count, 1)
        self.assertEqual(app.read_pending(), [{"kind": "bedrock", "identifier": "bad name"}])

    def test_pending_player_is_added_once_it_can_be_resolved(self):
        app.add_pending("bedrock", "NewPlayer")
        added = {"name": ".NewPlayer", "uuid": "00000000-0000-0000-0009-0123456789ab"}
        with patch.object(app, "read_whitelist", side_effect=[[], [added]]):
            with patch.object(app, "run_fwhitelist", return_value="") as command:
                app.process_pending_entries()
        command.assert_called_once_with("add", "NewPlayer")
        self.assertEqual(app.read_pending(), [])

    def test_pending_player_stays_queued_while_unresolvable(self):
        app.add_pending("bedrock", "NewPlayer")
        error = "Unable to find any existing account with the given username."
        with patch.object(app, "read_whitelist", return_value=[]):
            with patch.object(app, "run_fwhitelist", return_value=error):
                app.process_pending_entries()
        self.assertEqual(len(app.read_pending()), 1)

    def test_duplicate_pending_entries_are_stored_once(self):
        app.add_pending("bedrock", "NewPlayer")
        app.add_pending("bedrock", "newplayer")
        self.assertEqual(len(app.read_pending()), 1)

    def test_successful_manual_add_clears_the_pending_entry(self):
        app.add_pending("bedrock", "NewPlayer")
        added = {"name": ".NewPlayer", "uuid": "00000000-0000-0000-0009-0123456789ab"}
        with patch.object(app, "read_whitelist", side_effect=[[], [added]]):
            with patch.object(app, "run_fwhitelist", return_value=""):
                status, _ = app.change_whitelist("add", "NewPlayer", timeout=0)
        self.assertEqual(status, "success")
        self.assertEqual(app.read_pending(), [])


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
