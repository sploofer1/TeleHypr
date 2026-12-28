import contextlib
import io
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


if __name__ == "__main__":
    unittest.main()
