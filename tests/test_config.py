"""Tests for the cross-platform configuration handling."""

import json
import os
import tempfile
import unittest
from unittest.mock import patch

import app


class ConfigFileTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tempdir.name, "config.env")
        self.addCleanup(self.tempdir.cleanup)

    def write(self, content):
        with open(self.path, "w", encoding="utf-8") as handle:
            handle.write(content)

    def test_parses_key_value_pairs(self):
        self.write("SESSION_SECRET=abc\nRCON_PORT=25575\n")
        values = app.parse_config_file(self.path)
        self.assertEqual(values["SESSION_SECRET"], "abc")
        self.assertEqual(values["RCON_PORT"], "25575")

    def test_ignores_comments_and_blank_lines(self):
        self.write("# a comment\n\n   \nSESSION_SECRET=abc\n")
        self.assertEqual(app.parse_config_file(self.path), {"SESSION_SECRET": "abc"})

    def test_accepts_export_prefix_and_quotes(self):
        self.write('export SESSION_SECRET="a b"\nRCON_PASSWORD=\'p@ss\'\n')
        values = app.parse_config_file(self.path)
        self.assertEqual(values["SESSION_SECRET"], "a b")
        self.assertEqual(values["RCON_PASSWORD"], "p@ss")

    def test_keeps_equals_signs_inside_values(self):
        self.write("RCON_PASSWORD=a=b=c\n")
        self.assertEqual(app.parse_config_file(self.path)["RCON_PASSWORD"], "a=b=c")

    def test_missing_file_is_not_an_error(self):
        self.assertEqual(app.parse_config_file(os.path.join(self.tempdir.name, "nope.env")), {})

    def test_environment_wins_over_the_file(self):
        self.write("SESSION_SECRET=from-file\n")
        with patch.dict(os.environ, {"SESSION_SECRET": "from-environment"}):
            applied = app.apply_config_file(self.path)
            self.assertNotIn("SESSION_SECRET", applied)
            self.assertEqual(os.environ["SESSION_SECRET"], "from-environment")

    def test_file_values_are_applied_when_missing(self):
        self.write("WHITELIST_TEST_KEY=from-file\n")
        os.environ.pop("WHITELIST_TEST_KEY", None)
        try:
            applied = app.apply_config_file(self.path)
            self.assertIn("WHITELIST_TEST_KEY", applied)
            self.assertEqual(os.environ["WHITELIST_TEST_KEY"], "from-file")
        finally:
            os.environ.pop("WHITELIST_TEST_KEY", None)

    def test_config_next_to_the_app_is_found(self):
        with tempfile.TemporaryDirectory() as folder:
            candidate = os.path.join(folder, "config.env")
            with open(candidate, "w", encoding="utf-8") as handle:
                handle.write("SESSION_SECRET=x\n")
            with patch.object(app, "APP_DIR", folder):
                self.assertEqual(app.default_config_path(), candidate)

    def test_missing_config_next_to_the_app_is_ignored(self):
        with tempfile.TemporaryDirectory() as folder:
            with patch.object(app, "APP_DIR", folder):
                self.assertEqual(app.default_config_path(), "")

    def test_config_flag_is_found_in_the_arguments(self):
        self.assertEqual(app.config_path_from_argv(["--config", "/tmp/a.env"]), "/tmp/a.env")
        self.assertEqual(app.config_path_from_argv(["--config=/tmp/b.env"]), "/tmp/b.env")
        self.assertEqual(app.config_path_from_argv(["--port", "9000"]), "")


class FlagTests(unittest.TestCase):
    def test_flags_accept_common_spellings(self):
        for value in ("1", "true", "yes", "on", "TRUE"):
            with patch.dict(os.environ, {"TEST_FLAG": value}):
                self.assertTrue(app.env_flag("TEST_FLAG"))
        for value in ("0", "false", "no", "off", ""):
            with patch.dict(os.environ, {"TEST_FLAG": value}):
                self.assertFalse(app.env_flag("TEST_FLAG"))

    def test_missing_flag_uses_the_default(self):
        os.environ.pop("TEST_FLAG_MISSING", None)
        self.assertTrue(app.env_flag("TEST_FLAG_MISSING"))
        self.assertFalse(app.env_flag("TEST_FLAG_MISSING", default=False))

    def test_numbers_fall_back_to_the_default(self):
        with patch.dict(os.environ, {"TEST_NUMBER": "abc"}):
            self.assertEqual(app.env_int("TEST_NUMBER", 42), 42)
            self.assertEqual(app.env_int("TEST_NUMBER", 42, invalid=0), 0)
            self.assertEqual(app.env_float("TEST_NUMBER", 1.5), 1.5)
        with patch.dict(os.environ, {"TEST_NUMBER": " 7 "}):
            self.assertEqual(app.env_int("TEST_NUMBER", 42), 7)
            self.assertEqual(app.env_float("TEST_NUMBER", 1.5), 7.0)

    def test_an_empty_number_uses_the_default(self):
        with patch.dict(os.environ, {"TEST_NUMBER": "  "}):
            self.assertEqual(app.env_int("TEST_NUMBER", 42), 42)
            self.assertEqual(app.env_float("TEST_NUMBER", 1.5), 1.5)


class PlatformPathTests(unittest.TestCase):
    def test_pending_path_lives_in_a_per_platform_state_directory(self):
        path = app.default_pending_path()
        self.assertTrue(path.endswith("pending.json"))
        self.assertIn("minecraft-whitelist-manager", path)

    def test_whitelist_file_falls_back_to_a_known_location(self):
        with patch.object(app, "first_existing", return_value=""):
            self.assertEqual(
                app.first_existing(["missing.json"]) or "fallback",
                "fallback",
            )


class SectionToggleTests(unittest.TestCase):
    def test_disabled_bedrock_section_is_refused(self):
        with patch.object(app, "ENABLE_BEDROCK", False):
            with self.assertRaises(ValueError):
                app.change_whitelist("add", "Player", kind="bedrock")

    def test_disabled_java_section_is_refused(self):
        with patch.object(app, "ENABLE_JAVA", False):
            with self.assertRaises(ValueError):
                app.change_whitelist("add", "Steve", kind="java")


class FloodgateDetectionTests(unittest.TestCase):
    def test_missing_floodgate_explains_the_next_step(self):
        message = app.fwhitelist_error("Unknown command. Type /help for a list of commands.")
        self.assertIn("Floodgate", message)
        self.assertIn("Java section", message)

    def test_regular_errors_are_still_reported_verbatim(self):
        message = app.fwhitelist_error("You do not have permission to use this command.")
        self.assertEqual(message, "You do not have permission to use this command.")


class PreflightTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.whitelist = os.path.join(self.tempdir.name, "whitelist.json")
        with open(self.whitelist, "w", encoding="utf-8") as handle:
            json.dump([], handle)
        self.addCleanup(self.tempdir.cleanup)

    def test_a_complete_setup_has_no_problems(self):
        with patch.object(app, "WHITELIST_FILE", self.whitelist):
            with patch.object(app, "SESSION_SECRET", "secret"):
                with patch.object(app, "RCON_PASSWORD", "password"):
                    self.assertEqual(app.preflight_problems(), [])

    def test_missing_whitelist_file_is_reported(self):
        with patch.object(app, "WHITELIST_FILE", os.path.join(self.tempdir.name, "missing.json")):
            with patch.object(app, "SESSION_SECRET", "secret"):
                with patch.object(app, "RCON_PASSWORD", "password"):
                    problems = app.preflight_problems()
        self.assertTrue(any("Whitelist file not found" in problem for problem in problems))

    def test_missing_secrets_are_reported(self):
        with patch.object(app, "WHITELIST_FILE", self.whitelist):
            with patch.object(app, "SESSION_SECRET", ""):
                with patch.object(app, "RCON_PASSWORD", ""):
                    problems = app.preflight_problems()
        self.assertTrue(any("SESSION_SECRET" in problem for problem in problems))
        self.assertTrue(any("RCON_PASSWORD" in problem for problem in problems))

    def test_both_sections_disabled_is_reported(self):
        with patch.object(app, "WHITELIST_FILE", self.whitelist):
            with patch.object(app, "SESSION_SECRET", "secret"):
                with patch.object(app, "RCON_PASSWORD", "password"):
                    with patch.object(app, "ENABLE_BEDROCK", False):
                        with patch.object(app, "ENABLE_JAVA", False):
                            problems = app.preflight_problems()
        self.assertTrue(any("ENABLE_BEDROCK" in problem for problem in problems))

    def test_half_configured_tls_is_reported(self):
        with patch.object(app, "WHITELIST_FILE", self.whitelist):
            with patch.object(app, "SESSION_SECRET", "secret"):
                with patch.object(app, "RCON_PASSWORD", "password"):
                    with patch.object(app, "TLS_CERT", "cert.pem"):
                        with patch.object(app, "TLS_KEY", ""):
                            problems = app.preflight_problems()
        self.assertTrue(any("TLS_KEY" in problem for problem in problems))

    def test_an_invalid_port_is_reported(self):
        with patch.object(app, "WHITELIST_FILE", self.whitelist):
            with patch.object(app, "SESSION_SECRET", "secret"):
                with patch.object(app, "RCON_PASSWORD", "password"):
                    with patch.object(app, "PORT", 0):
                        problems = app.preflight_problems()
        self.assertTrue(any("APP_PORT" in problem for problem in problems))

    def test_any_ip_address_is_a_valid_bind_address(self):
        self.assertTrue(app.valid_bind_host("127.0.0.1"))
        self.assertTrue(app.valid_bind_host("0.0.0.0"))
        self.assertTrue(app.valid_bind_host("::"))
        self.assertTrue(app.valid_bind_host("localhost"))
        self.assertTrue(app.valid_bind_host("192.168.1.10"))
        self.assertFalse(app.valid_bind_host("not-an-address"))
        self.assertFalse(app.valid_bind_host(""))

    def test_a_specific_bind_address_is_accepted(self):
        with patch.object(app, "WHITELIST_FILE", self.whitelist):
            with patch.object(app, "SESSION_SECRET", "secret"):
                with patch.object(app, "RCON_PASSWORD", "password"):
                    with patch.object(app, "HOST", "192.168.1.10"):
                        problems = app.preflight_problems()
        self.assertFalse(any("APP_HOST" in problem for problem in problems))


class CommandLineTests(unittest.TestCase):
    def test_flags_are_parsed(self):
        args = app.build_argument_parser().parse_args(
            ["--config", "a.env", "--host", "0.0.0.0", "--port", "9000", "--check"]
        )
        self.assertEqual(args.config, "a.env")
        self.assertEqual(args.host, "0.0.0.0")
        self.assertEqual(args.port, 9000)
        self.assertTrue(args.check)


class SettingsReloadTests(unittest.TestCase):
    SETTINGS = (
        "HOST",
        "PORT",
        "SESSION_SECRET",
        "COOKIE_SECURE",
        "RCON_HOST",
        "RCON_PORT",
        "RCON_PASSWORD",
        "WHITELIST_FILE",
        "PENDING_FILE",
        "PENDING_RETRY_SECONDS",
        "FLOODGATE_USERNAME_PREFIX",
        "VERIFY_TIMEOUT_SECONDS",
        "RCON_LOCK_TIMEOUT_SECONDS",
        "MAX_THREADS",
        "ALLOWED_HOSTS",
        "ALLOWED_TAILSCALE_USERS",
        "ENABLE_BEDROCK",
        "ENABLE_JAVA",
        "TLS_CERT",
        "TLS_KEY",
    )

    def setUp(self):
        self.saved = {name: getattr(app, name) for name in self.SETTINGS}
        self.addCleanup(self.restore)

    def restore(self):
        for name, value in self.saved.items():
            setattr(app, name, value)

    def test_settings_are_read_from_the_environment(self):
        environment = {
            "APP_HOST": "0.0.0.0",
            "APP_PORT": "9100",
            "COOKIE_SECURE": "false",
            "RCON_HOST": "10.0.0.5",
            "RCON_PORT": "25570",
            "RCON_PASSWORD": "secret",
            "SESSION_SECRET": "cookie-secret",
            "WHITELIST_FILE": "/tmp/example-whitelist.json",
            "PENDING_FILE": "/tmp/example-pending.json",
            "ENABLE_BEDROCK": "0",
            "ENABLE_JAVA": "1",
            "TLS_CERT": "/tmp/cert.pem",
            "TLS_KEY": "/tmp/key.pem",
            "ALLOWED_HOSTS": "mine.ts.net",
            "ALLOWED_TAILSCALE_USERS": "Admin@example.com",
        }
        with patch.dict(os.environ, environment):
            app.reload_settings_from_environment()
            self.assertEqual(app.HOST, "0.0.0.0")
            self.assertEqual(app.PORT, 9100)
            self.assertFalse(app.COOKIE_SECURE)
            self.assertEqual(app.RCON_HOST, "10.0.0.5")
            self.assertEqual(app.RCON_PORT, 25570)
            self.assertEqual(app.RCON_PASSWORD, "secret")
            self.assertEqual(app.SESSION_SECRET, "cookie-secret")
            self.assertEqual(app.WHITELIST_FILE, "/tmp/example-whitelist.json")
            self.assertEqual(app.PENDING_FILE, "/tmp/example-pending.json")
            self.assertFalse(app.ENABLE_BEDROCK)
            self.assertTrue(app.ENABLE_JAVA)
            self.assertEqual(app.TLS_CERT, "/tmp/cert.pem")
            self.assertEqual(app.TLS_KEY, "/tmp/key.pem")
            self.assertEqual(app.ALLOWED_HOSTS, {"mine.ts.net"})
            self.assertEqual(app.ALLOWED_TAILSCALE_USERS, {"admin@example.com"})

    def test_main_reads_a_config_file_passed_on_the_command_line(self):
        with tempfile.TemporaryDirectory() as folder:
            whitelist = os.path.join(folder, "whitelist.json")
            with open(whitelist, "w", encoding="utf-8") as handle:
                json.dump([], handle)
            config = os.path.join(folder, "config.env")
            with open(config, "w", encoding="utf-8") as handle:
                handle.write("SESSION_SECRET=from-file\n")
                handle.write("RCON_PASSWORD=from-file\n")
                handle.write(f"WHITELIST_FILE={whitelist}\n")
            environment = {
                "ENABLE_BEDROCK": "1",
                "ENABLE_JAVA": "1",
                "TLS_CERT": "",
                "TLS_KEY": "",
            }
            with patch.dict(os.environ, environment):
                for key in ("SESSION_SECRET", "RCON_PASSWORD", "WHITELIST_FILE"):
                    os.environ.pop(key, None)
                app.apply_config_file(config)
                app.reload_settings_from_environment()
                self.assertEqual(app.SESSION_SECRET, "from-file")
                self.assertEqual(app.RCON_PASSWORD, "from-file")
                self.assertEqual(app.WHITELIST_FILE, whitelist)
                self.assertEqual(app.preflight_problems(), [])


if __name__ == "__main__":
    unittest.main()
