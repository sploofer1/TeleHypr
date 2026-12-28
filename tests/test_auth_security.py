import contextlib
import io
import asyncio
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import bot


SALT_B64 = "MDEyMzQ1Njc4OWFiY2RlZg=="
LEGACY_HASH = "scrypt$16384$8$1$MDEyMzQ1Njc4OWFiY2RlZg==$ebnHHTApWa0oNoXTYCCHxLXDaejcvcTRQhZaD1OJNCE="
SHORT_HASH = "scrypt$16384$8$1$MDEyMzQ1Njc4OWFiY2RlZg==$OGFgaHqoogopoTF5TiArgdOwXOn5aiKu3ernVYpb7ss="
SEVEN_HASH = "scrypt$16384$8$1$MDEyMzQ1Njc4OWFiY2RlZg==$oUCRgmOQAD5x69BRo9MWoZEsfYVdOpeN4+wV4U9FPCI="
EIGHT_HASH = "scrypt$16384$8$1$MDEyMzQ1Njc4OWFiY2RlZg==$waAczlqmIERsY+pWuVAAfREzhKii3uEe7i3/nbOLzH8="


class IsolatedConfigTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self._orig = (
            bot.CONFIG_DIR,
            bot.CONFIG_PATH,
            bot.SETTINGS_PATH,
            bot.TRACKED_PATH,
        )
        bot.CONFIG_DIR = self.tmp / "config"
        bot.CONFIG_PATH = bot.CONFIG_DIR / "config.json"
        bot.SETTINGS_PATH = self.tmp / "settings.json"
        bot.TRACKED_PATH = bot.CONFIG_DIR / "tracked_messages.json"

    def tearDown(self):
        (
            bot.CONFIG_DIR,
            bot.CONFIG_PATH,
            bot.SETTINGS_PATH,
            bot.TRACKED_PATH,
        ) = self._orig
        self._tmp.cleanup()

    def make_auth(self, **overrides):
        cfg = dict(bot.DEFAULTS)
        cfg.update(
            {
                "password_hash": LEGACY_HASH,
                "session_ttl_minutes": 60,
            }
        )
        cfg.update(overrides)
        return cfg, bot.AuthManager(cfg)


class PasswordPolicyTests(IsolatedConfigTestCase):
    def test_short_password_rejected_even_with_matching_hash(self):
        self.assertFalse(bot.verify_password("short", SHORT_HASH))
        self.assertFalse(bot.verify_password("1234567", SEVEN_HASH))

    def test_minimum_length_password_accepted(self):
        self.assertTrue(bot.verify_password("12345678", EIGHT_HASH))

    def test_long_password_rejected(self):
        self.assertFalse(bot.verify_password("a" * 257, LEGACY_HASH))

    def test_legacy_scrypt_hash_verifies(self):
        self.assertTrue(bot.verify_password("correct horse battery", LEGACY_HASH))
        self.assertFalse(bot.verify_password("wrong password", LEGACY_HASH))

    def test_new_hash_uses_strengthened_parameters(self):
        hashed = bot.hash_password("correct horse battery")
        self.assertTrue(hashed.startswith("scrypt$131072$8$1$"))
        self.assertNotIn("correct horse battery", hashed)
        self.assertTrue(bot.verify_password("correct horse battery", hashed))

    def test_cli_rejects_short_password(self):
        with mock.patch.object(bot, "read_secret", return_value="1234567"):
            with self.assertRaises(SystemExit):
                bot.cli_set_password()
        self.assertFalse(bot.CONFIG_PATH.exists())

    def test_cli_rejects_too_long_password(self):
        with mock.patch.object(bot, "read_secret", return_value="a" * 257):
            with self.assertRaises(SystemExit):
                bot.cli_set_password()
        self.assertFalse(bot.CONFIG_PATH.exists())

    def test_cli_accepts_valid_password_and_stores_hash_only(self):
        with mock.patch.object(bot, "read_secret", return_value="StrongPass123"):
            with contextlib.redirect_stdout(io.StringIO()):
                bot.cli_set_password()
        raw = bot.CONFIG_PATH.read_text(encoding="utf-8")
        self.assertNotIn("StrongPass123", raw)
        self.assertEqual(stat.S_IMODE(os.stat(bot.CONFIG_PATH).st_mode), 0o600)
        self.assertTrue(bot.verify_password("StrongPass123", bot.load_config()["password_hash"]))

    def test_save_config_is_600_and_drops_plaintext_password_key(self):
        cfg = {"bot_token": "1:abcdefghijklmnopqrstuvwxyz", "password": "plaintext-secret", "allowed_user_ids": [1]}
        bot.save_config(cfg)
        raw = bot.CONFIG_PATH.read_text(encoding="utf-8")
        self.assertNotIn("plaintext-secret", raw)
        self.assertEqual(stat.S_IMODE(os.stat(bot.CONFIG_PATH).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(bot.CONFIG_DIR).st_mode), 0o700)


class AuthManagerSecurityTests(IsolatedConfigTestCase):
    def test_successful_login_upgrades_legacy_hash(self):
        cfg, auth = self.make_auth()
        status, _ = auth.attempt(1001, "correct horse battery", now=1000.0)
        self.assertEqual(status, "ok")
        new_hash = cfg["password_hash"]
        self.assertNotEqual(new_hash, LEGACY_HASH)
        self.assertTrue(new_hash.startswith("scrypt$131072$8$1$"))
        self.assertTrue(bot.verify_password("correct horse battery", new_hash))
        saved = bot.load_config()
        self.assertEqual(saved["password_hash"], new_hash)
        raw = bot.CONFIG_PATH.read_text(encoding="utf-8")
        self.assertNotIn("correct horse battery", raw)
        self.assertEqual(stat.S_IMODE(os.stat(bot.CONFIG_PATH).st_mode), 0o600)

    def test_global_failures_not_reset_by_successful_login(self):
        cfg, auth = self.make_auth(global_fails_max=4, max_fails=99, global_window_seconds=60)
        for i in range(3):
            status, _ = auth.attempt(2001, "wrongpass", now=1000.0 + i)
            self.assertEqual(status, "bad")
        status, _ = auth.attempt(1001, "correct horse battery", now=1010.0)
        self.assertEqual(status, "ok")
        status, value = auth.attempt(2002, "wrongpass", now=1011.0)
        self.assertEqual(status, "global_locked")
        self.assertEqual(value, cfg["global_lock_seconds"])

    def test_global_failures_expire_after_window(self):
        cfg, auth = self.make_auth(global_fails_max=3, max_fails=99, global_window_seconds=60)
        self.assertEqual(auth.attempt(2001, "wrongpass", now=1000.0)[0], "bad")
        self.assertEqual(auth.attempt(2001, "wrongpass", now=1001.0)[0], "bad")
        self.assertEqual(auth.attempt(2001, "wrongpass", now=1100.0)[0], "bad")

    def test_user_rate_limit_blocks_then_uses_exponential_lockout(self):
        cfg, auth = self.make_auth(max_fails=2, lockout_base_seconds=10, lockout_max_seconds=1000)
        self.assertEqual(auth.attempt(3001, "wrongpass", now=1000.0), ("bad", 1))
        self.assertEqual(auth.attempt(3001, "wrongpass", now=1001.0), ("locked", 10))
        self.assertEqual(auth.attempt(3001, "wrongpass", now=1005.0)[0], "locked")
        self.assertEqual(auth.attempt(3001, "wrongpass", now=1020.0), ("bad", 1))
        self.assertEqual(auth.attempt(3001, "wrongpass", now=1021.0), ("locked", 20))

    def test_short_password_cannot_login_or_clear_failures(self):
        self.assertTrue(bot.verify_password("correct horse battery", LEGACY_HASH))
        cfg, auth = self.make_auth(password_hash=SHORT_HASH, max_fails=2)
        self.assertEqual(auth.attempt(4001, "short", now=1000.0), ("bad", 1))
        self.assertNotIn(4001, auth.sessions)

    def test_success_still_resets_per_user_failures(self):
        cfg, auth = self.make_auth(max_fails=3)
        self.assertEqual(auth.attempt(5001, "wrongpass", now=1000.0), ("bad", 2))
        self.assertEqual(auth.attempt(5001, "correct horse battery", now=1001.0)[0], "ok")
        self.assertNotIn(5001, auth.fails)


class PanicAndHardeningTests(IsolatedConfigTestCase):
    def test_panic_password_latches_and_clears_sessions(self):
        panic_hash = bot.hash_password("PanicPass123")
        cfg, auth = self.make_auth(panic_password_hash=panic_hash, max_fails=3)
        auth.sessions[777] = 999999.0
        self.assertEqual(auth.attempt(1001, "PanicPass123", now=1000.0), ("panic", 0))
        self.assertTrue(auth.panic_latched)
        self.assertEqual(auth.sessions, {})
        self.assertEqual(auth.attempt(1001, "correct horse battery", now=1001.0), ("panic_locked", 0))
        self.assertEqual(auth.attempt(1001, "PanicPass123", now=1002.0), ("panic_locked", 0))
        self.assertNotIn(777, auth.sessions)

    def test_panic_password_works_during_global_lock(self):
        panic_hash = bot.hash_password("PanicPass123")
        cfg, auth = self.make_auth(panic_password_hash=panic_hash)
        auth.global_lock_until = 5000.0
        self.assertEqual(auth.attempt(1001, "PanicPass123", now=1000.0), ("panic", 0))
        self.assertTrue(auth.panic_latched)

    def test_panic_password_does_not_count_as_normal_failure(self):
        panic_hash = bot.hash_password("PanicPass123")
        cfg, auth = self.make_auth(panic_password_hash=panic_hash, global_fails_max=5)
        auth.attempt(1001, "wrongpass", now=1000.0)
        before = len(auth.global_fails)
        self.assertEqual(auth.attempt(1002, "PanicPass123", now=1001.0), ("panic", 0))
        self.assertEqual(len(auth.global_fails), before)

    def test_cli_panic_password_hashed_and_must_differ_from_access_password(self):
        with mock.patch.object(bot, "read_secret", return_value="StrongPass123"):
            with contextlib.redirect_stdout(io.StringIO()):
                bot.cli_set_password()
        with mock.patch.object(bot, "read_secret", return_value="PanicPass456"):
            with contextlib.redirect_stdout(io.StringIO()):
                bot.cli_set_panic_password()
        raw = bot.CONFIG_PATH.read_text(encoding="utf-8")
        self.assertNotIn("PanicPass456", raw)
        cfg = bot.load_config()
        self.assertTrue(bot.verify_password("PanicPass456", cfg["panic_password_hash"]))
        self.assertFalse(bot.verify_password("PanicPass456", cfg["password_hash"]))
        self.assertEqual(stat.S_IMODE(os.stat(bot.CONFIG_PATH).st_mode), 0o600)
        with mock.patch.object(bot, "read_secret", return_value="StrongPass123"):
            with self.assertRaises(SystemExit):
                bot.cli_set_panic_password()

    def test_cli_panic_password_rejects_bad_length_and_can_clear(self):
        with mock.patch.object(bot, "read_secret", return_value="1234567"):
            with self.assertRaises(SystemExit):
                bot.cli_set_panic_password()
        with mock.patch.object(bot, "read_secret", return_value="a" * 257):
            with self.assertRaises(SystemExit):
                bot.cli_set_panic_password()
        with mock.patch.object(bot, "read_secret", return_value="PanicPass456"):
            with contextlib.redirect_stdout(io.StringIO()):
                bot.cli_set_panic_password()
        with contextlib.redirect_stdout(io.StringIO()):
            bot.cli_set_panic_password("off")
        self.assertEqual(bot.load_config()["panic_password_hash"], "")

    def test_build_env_filters_secret_variables(self):
        env_in = {
            "PATH": "/usr/bin:/bin",
            "HOME": "/home/test",
            "TELEGRAM_BOT_TOKEN": "secret-token",
            "BOT_TOKEN": "another-secret",
            "MY_PRIVATE_API_KEY": "secret-key",
            "WAYLAND_DISPLAY": "wayland-1",
        }
        with mock.patch.dict(os.environ, env_in, clear=True):
            env = bot.build_env()
        self.assertNotIn("TELEGRAM_BOT_TOKEN", env)
        self.assertNotIn("BOT_TOKEN", env)
        self.assertNotIn("MY_PRIVATE_API_KEY", env)
        self.assertIn("PATH", env)
        self.assertEqual(env.get("WAYLAND_DISPLAY"), "wayland-1")

    def test_allowed_user_is_fail_closed(self):
        self.assertFalse(bot.allowed_user({"allowed_user_ids": []}, 123))
        self.assertFalse(bot.allowed_user({}, 123))
        self.assertFalse(bot.allowed_user({"allowed_user_ids": [456]}, 123))
        self.assertTrue(bot.allowed_user({"allowed_user_ids": [123]}, 123))

    def test_launch_fallback_without_shell(self):
        with mock.patch.object(bot.subprocess, "Popen") as popen:
            self.assertTrue(asyncio.run(bot.launch_app_fallback("kitty --single-instance")))
        args, kwargs = popen.call_args
        self.assertEqual(args[0], ["kitty", "--single-instance"])
        self.assertFalse(kwargs.get("shell", False))

    def test_panic_shutdown_disables_service_then_powers_off_without_shell(self):
        cmd = bot.build_panic_shutdown_command("telehypr.service")
        self.assertEqual(cmd[0], "systemd-run")
        joined = " ".join(cmd)
        self.assertIn("telehypr.service", joined)
        self.assertIn("disable", joined)
        self.assertIn("poweroff", joined)
        with mock.patch.object(bot.subprocess, "Popen") as popen:
            self.assertTrue(bot.schedule_panic_shutdown())
        args, kwargs = popen.call_args
        self.assertIsInstance(args[0], list)
        self.assertFalse(kwargs.get("shell", False))

    def test_trigger_panic_cleans_up_and_schedules_shutdown(self):
        async def scenario():
            auth = bot.AuthManager(dict(bot.DEFAULTS))
            auth.sessions[1] = 999.0
            with (
                mock.patch.object(bot, "AUTH", auth),
                mock.patch.object(bot, "stop_chat_shells", new=mock.AsyncMock()),
                mock.patch.object(bot, "close_bash", new=mock.AsyncMock()),
                mock.patch.object(bot, "schedule_panic_shutdown", return_value=True) as sched,
            ):
                app = mock.Mock()
                app.bot = mock.Mock()
                app.bot.send_message = mock.AsyncMock()
                await bot.trigger_panic(app)
                self.assertTrue(auth.sessions == {})
                app.bot.send_message.assert_not_awaited()
                sched.assert_called_once()
        asyncio.run(scenario())


if __name__ == "__main__":
    unittest.main()
