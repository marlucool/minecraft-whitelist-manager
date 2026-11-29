import base64
import hashlib
import os
import socket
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

    def test_session_tampering_is_rejected(self):
        with patch.object(app, "SESSION_SECRET", self.secret):
            token = app.session_cookie_value()
            self.assertFalse(app.valid_session(token + "x"))

    def test_password_hash_verification(self):
        password = "correct horse battery staple"
        salt = os.urandom(16)
        rounds = 1000
        digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, rounds)
        enc = lambda value: base64.urlsafe_b64encode(value).decode()
        encoded = f"pbkdf2_sha256\${rounds}\${enc(salt)}\${enc(digest)}"
        with patch.object(app, "ADMIN_PASSWORD_HASH", encoded):
            self.assertTrue(app.password_matches(password))
            self.assertFalse(app.password_matches("incorrect"))


class ValidationTests(unittest.TestCase):
    def test_gamertag_validation(self):
        for valid in ("KMARLUDABEST", "NEONcat090", "Player Name", "Player_2", "name-1."):
            self.assertTrue(app.NAME_RE.fullmatch(valid), valid)
        for invalid in ('bad"name', "one;op", "two\nlines", "name\\x", ""):
            self.assertFalse(app.NAME_RE.fullmatch(invalid), invalid)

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


if __name__ == "__main__":
    unittest.main()
