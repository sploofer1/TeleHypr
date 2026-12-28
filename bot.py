#!/usr/bin/env python3
import asyncio
import base64
import contextlib
import fcntl
import getpass
import hashlib
import hmac
import html
import io
import json
import logging
import math
import os
import pty
import re
import secrets
import shlex
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import termios
import textwrap
import time
from collections import deque
from datetime import datetime
from pathlib import Path

from telegram import (
    BotCommand,
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    InputFile,
    KeyboardButton,
    ReplyKeyboardMarkup,
    ReplyKeyboardRemove,
    Update,
)
from telegram.constants import ChatAction, ChatType, ParseMode
from telegram.error import BadRequest, RetryAfter, TelegramError
from telegram.ext import (
    Application,
    ApplicationBuilder,
    CallbackQueryHandler,
    ContextTypes,
    ExtBot,
    MessageHandler,
    filters,
)
from telegram.request import HTTPXRequest

HOME = Path.home()
APP_DIR = Path(__file__).resolve().parent
CONFIG_DIR = Path(
    os.environ.get("TELEHYPR_CONFIG_DIR")
    or os.environ.get("TG_PC_BOT_CONFIG_DIR")
    or HOME / ".config" / "telehypr"
)
CONFIG_PATH = CONFIG_DIR / "config.json"
SETTINGS_PATH = Path(
    os.environ.get("TELEHYPR_SETTINGS")
    or os.environ.get("TG_PC_BOT_SETTINGS")
    or APP_DIR / "settings.json"
)
TRACKED_PATH = CONFIG_DIR / "tracked_messages.json"
TMP_DIR = Path(tempfile.gettempdir()) / "telehypr"
SECRET_KEYS = {"bot_token", "password_hash", "panic_password_hash", "allowed_user_ids"}

DEFAULTS = {
    "bot_token": "",
    "password_hash": "",
    "panic_password_hash": "",
    "session_ttl_minutes": 60,
    "default_upload_dir": "~/Downloads",
    "allowed_user_ids": [],
    "terminal_command": "kitty",
    "workspace_count": 10,
    "chat_auto_clear_minutes": 60,
    "bash_output_mode": "both",
    "bash_command_timeout_seconds": 20,
    "bash_screenshot_max_lines": 40,
    "max_fails": 5,
    "lockout_base_seconds": 900,
    "lockout_max_seconds": 86400,
    "global_fails_max": 15,
    "global_window_seconds": 60,
    "global_lock_seconds": 300,
    "command_timeout_seconds": 120,
    "command_foreground_seconds": 5,
    "max_download_mb": 20,
    "max_upload_mb": 50,
}

MENU_BUTTONS = {
    "📸 Скриншот": "shot:menu",
    "🖥 Окна": "win:list",
    "🗂 Воркспейсы": "ws:menu",
    "⌨️ Терминал": "term",
    "💻 Bash-терминал": "bash:start",
    "📂 Файлы с ПК": "fs:home",
    "📥 Папка загрузки": "upload:menu",
    "📊 Статус": "status",
    "❓ Помощь": "help",
    "🚪 Выйти": "logout",
}

FILE_FILTER = (
    filters.Document.ALL
    | filters.PHOTO
    | filters.VIDEO
    | filters.AUDIO
    | filters.VOICE
    | filters.VIDEO_NOTE
    | filters.ANIMATION
)

ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
BROWSER_PER_PAGE = 20
BROWSER_MAX_TOKENS = 80
SHELL_MAX_RUNNING = 8
HYPR_LUA = None
LOGGER = logging.getLogger("telehypr")
BROWSERS: dict[int, dict[str, dict]] = {}
UPLOAD_DIRS: dict[int, Path] = {}
SHELL_TASKS: set[asyncio.Task] = set()
RUNNING_SHELLS: dict[int, dict] = {}
DENIED_LAST: dict[int, float] = {}
BASH_SESSIONS: dict[int, "BashSession"] = {}
TRACKED: dict[int, dict[int, float]] = {}
TRACK_DIRTY = False
CLEANER_TASK: asyncio.Task | None = None
FONT_PATH_CACHE: str | None = None


def load_config() -> dict:
    cfg = dict(DEFAULTS)
    if CONFIG_PATH.exists():
        try:
            data = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                cfg.update(data)
        except Exception as exc:
            raise SystemExit(f"Не удалось прочитать конфиг {CONFIG_PATH}: {exc}")
    if SETTINGS_PATH.exists():
        try:
            data = json.loads(SETTINGS_PATH.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                for key, value in data.items():
                    if key in DEFAULTS and key not in SECRET_KEYS:
                        cfg[key] = value
        except Exception as exc:
            raise SystemExit(f"Не удалось прочитать настройки {SETTINGS_PATH}: {exc}")
    try:
        cfg["chat_auto_clear_minutes"] = max(0, min(2880, int(cfg.get("chat_auto_clear_minutes") or 0)))
    except (TypeError, ValueError):
        cfg["chat_auto_clear_minutes"] = 0
    return cfg


def save_settings(updates: dict) -> None:
    data = {}
    if SETTINGS_PATH.exists():
        with contextlib.suppress(Exception):
            loaded = json.loads(SETTINGS_PATH.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                data.update(loaded)
    data.update(updates)
    tmp = SETTINGS_PATH.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.chmod(tmp, 0o644)
    os.replace(tmp, SETTINGS_PATH)


def save_config(cfg: dict) -> None:
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(OSError):
        os.chmod(CONFIG_DIR, 0o700)
    data = {key: value for key, value in cfg.items() if key != "password"}
    tmp = CONFIG_PATH.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(data, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, CONFIG_PATH)
    except Exception:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise
    with contextlib.suppress(OSError):
        os.chmod(CONFIG_PATH, 0o600)


PASSWORD_MIN_LENGTH = 8
PASSWORD_MAX_LENGTH = 256
SCRYPT_N = 2**17
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_MAXMEM = 512 * 1024 * 1024


def _parse_scrypt_hash(stored: str):
    if not isinstance(stored, str) or not stored:
        return None
    try:
        scheme, n_s, r_s, p_s, salt_b64, hash_b64 = stored.split("$")
        if scheme != "scrypt":
            return None
        n, r, p = int(n_s), int(r_s), int(p_s)
        if n < 2**10 or n > 2**20 or (n & (n - 1)) != 0:
            return None
        if not (1 <= r <= 32) or not (1 <= p <= 16):
            return None
        if 128 * n * r > SCRYPT_MAXMEM:
            return None
        salt = base64.b64decode(salt_b64, validate=True)
        expected = base64.b64decode(hash_b64, validate=True)
        if len(salt) < 8 or len(expected) < 16 or len(expected) > 64:
            return None
        return n, r, p, salt, expected
    except Exception:
        return None


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    dk = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=32,
        maxmem=SCRYPT_MAXMEM,
    )
    return "scrypt${}${}${}${}${}".format(
        SCRYPT_N,
        SCRYPT_R,
        SCRYPT_P,
        base64.b64encode(salt).decode("ascii"),
        base64.b64encode(dk).decode("ascii"),
    )


def needs_rehash(stored: str) -> bool:
    parsed = _parse_scrypt_hash(stored)
    if parsed is None:
        return True
    n, r, p, _, _ = parsed
    return (n, r, p) != (SCRYPT_N, SCRYPT_R, SCRYPT_P)


def verify_password(password: str, stored: str) -> bool:
    if not isinstance(password, str):
        return False
    if len(password) < PASSWORD_MIN_LENGTH or len(password) > PASSWORD_MAX_LENGTH:
        return False
    parsed = _parse_scrypt_hash(stored)
    if parsed is None:
        return False
    n, r, p, salt, expected = parsed
    try:
        dk = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=n,
            r=r,
            p=p,
            dklen=len(expected),
            maxmem=SCRYPT_MAXMEM,
        )
        return hmac.compare_digest(dk, expected)
    except Exception:
        return False


def read_secret(prompt: str, confirm: bool = False) -> str:
    if not sys.stdin.isatty():
        return sys.stdin.readline().rstrip("\r\n")
    while True:
        first = getpass.getpass(prompt)
        if not first:
            print("Пустое значение не подходит.")
            continue
        if confirm:
            second = getpass.getpass("Повтори: ")
            if first != second:
                print("Не совпало, попробуй ещё раз.")
                continue
        return first


def cli_set_token() -> None:
    cfg = load_config()
    token = read_secret("Токен бота от @BotFather: ")
    if not re.match(r"^\d+:[A-Za-z0-9_-]{20,}$", token):
        raise SystemExit("Токен выглядит неправильно.")
    cfg["bot_token"] = token
    save_config(cfg)
    print(f"Токен сохранён в {CONFIG_PATH}")


def cli_set_password() -> None:
    cfg = load_config()
    password = read_secret("Пароль для доступа к ПК: ", confirm=True)
    if len(password) < PASSWORD_MIN_LENGTH:
        raise SystemExit(f"Пароль слишком короткий, минимум {PASSWORD_MIN_LENGTH} символов.")
    if len(password) > PASSWORD_MAX_LENGTH:
        raise SystemExit(f"Пароль слишком длинный, максимум {PASSWORD_MAX_LENGTH} символов.")
    cfg["password_hash"] = hash_password(password)
    save_config(cfg)
    print(f"Пароль сохранён (scrypt-хеш) в {CONFIG_PATH}")


def cli_set_panic_password(value: str = "") -> None:
    cfg = load_config()
    if value.strip().lower() in ("off", "clear", "none", "выкл"):
        cfg["panic_password_hash"] = ""
        save_config(cfg)
        print("Panic-пароль удалён.")
        return
    if value:
        raise SystemExit("Panic-пароль вводится скрыто: telehypr panic-password")
    password = read_secret("Panic-пароль для мгновенной блокировки: ", confirm=True)
    if len(password) < PASSWORD_MIN_LENGTH:
        raise SystemExit(f"Пароль слишком короткий, минимум {PASSWORD_MIN_LENGTH} символов.")
    if len(password) > PASSWORD_MAX_LENGTH:
        raise SystemExit(f"Пароль слишком длинный, максимум {PASSWORD_MAX_LENGTH} символов.")
    stored = cfg.get("password_hash") or ""
    if stored and verify_password(password, stored):
        raise SystemExit("Panic-пароль не должен совпадать с обычным паролем.")
    cfg["panic_password_hash"] = hash_password(password)
    save_config(cfg)
    print(f"Panic-пароль сохранён (scrypt-хеш) в {CONFIG_PATH}")


def cli_set_ttl(value: str) -> None:
    try:
        minutes = int(value)
    except ValueError:
        raise SystemExit("TTL должен быть целым числом минут.")
    if minutes < 1 or minutes > 60 * 24 * 30:
        raise SystemExit("TTL должен быть от 1 минуты до 30 дней.")
    save_settings({"session_ttl_minutes": minutes})
    print(f"TTL сессии: {minutes} мин. (сохранено в {SETTINGS_PATH})")


def cli_set_clear(value: str) -> None:
    try:
        minutes = int(value)
    except ValueError:
        raise SystemExit("Интервал автоочистки должен быть целым числом минут.")
    if minutes < 0 or minutes > 2880:
        raise SystemExit("Автоочистка: от 0 до 2880 минут (0 — выключить, максимум 48 часов).")
    save_settings({"chat_auto_clear_minutes": minutes})
    state = "выключена" if minutes == 0 else f"{minutes} мин."
    print(f"Автоочистка чата: {state} (сохранено в {SETTINGS_PATH})")


def cli_set_bash_mode(value: str) -> None:
    mode = value.strip().lower()
    if mode not in ("both", "text", "screenshot"):
        raise SystemExit("Режим bash: both, text или screenshot.")
    save_settings({"bash_output_mode": mode})
    print(f"Режим вывода bash: {mode} (сохранено в {SETTINGS_PATH})")


def parse_admin_ids(value: str) -> list[int]:
    value = value.strip()
    if value.lower() in ("", "off", "all", "0", "-", "none", "выкл"):
        return []
    ids: list[int] = []
    for chunk in re.split(r"[\s,;]+", value):
        if not chunk:
            continue
        if not chunk.isdigit():
            raise ValueError(f"не похоже на Telegram ID: {chunk}")
        number = int(chunk)
        if number <= 0:
            raise ValueError(f"неверный Telegram ID: {chunk}")
        if number not in ids:
            ids.append(number)
    return ids


def cli_set_admin(value: str) -> None:
    try:
        ids = parse_admin_ids(value)
    except ValueError as exc:
        raise SystemExit(f"Ошибка: {exc}")
    cfg = load_config()
    cfg["allowed_user_ids"] = ids
    save_config(cfg)
    if ids:
        print("Проверка по ID включена. Администраторы: " + ", ".join(str(i) for i in ids))
    else:
        print("Список Telegram ID пуст: доступ запрещён для всех (fail-closed).")


def cli_check_config() -> None:
    cfg = load_config()
    print(f"config: {CONFIG_PATH}")
    print(f"settings: {SETTINGS_PATH}")
    print(f"token: {'set' if cfg.get('bot_token') else 'missing'}")
    print(f"password: {'set' if cfg.get('password_hash') else 'missing'}")
    print(f"panic_password: {'set' if cfg.get('panic_password_hash') else 'missing'}")
    print(f"session_ttl_minutes: {cfg.get('session_ttl_minutes')}")
    print(f"chat_auto_clear_minutes: {cfg.get('chat_auto_clear_minutes')}")
    print(f"bash_output_mode: {cfg.get('bash_output_mode')}")
    ids = cfg.get("allowed_user_ids") or []
    if ids:
        print("admin_ids: " + ", ".join(str(i) for i in ids))
    else:
        print("admin_ids: disabled (все с паролем)")


class AuthManager:
    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.sessions: dict[int, float] = {}
        self.fails: dict[int, dict] = {}
        self.global_fails: deque[float] = deque()
        self.global_lock_until = 0.0
        self.expiry_tasks: dict[int, asyncio.Task] = {}
        self.panic_latched = False

    @property
    def ttl_seconds(self) -> int:
        return max(60, int(self.cfg["session_ttl_minutes"]) * 60)

    def is_authenticated(self, uid: int, now: float | None = None) -> bool:
        now = time.time() if now is None else now
        exp = self.sessions.get(uid)
        if exp is None:
            return False
        if exp <= now:
            self.sessions.pop(uid, None)
            return False
        return True

    def remaining(self, uid: int) -> int:
        return max(0, int(self.sessions.get(uid, 0) - time.time()))

    def global_lock_remaining(self, now: float) -> int:
        return max(0, math.ceil(self.global_lock_until - now))

    def user_lock_remaining(self, uid: int, now: float) -> int:
        item = self.fails.get(uid)
        if not item:
            return 0
        return max(0, math.ceil(item["lock_until"] - now))

    def attempt(self, uid: int, password: str, now: float | None = None):
        now = time.time() if now is None else now
        if self.panic_latched:
            return "panic_locked", 0
        stored = self.cfg.get("password_hash") or ""
        if not stored:
            return "no_password", 0
        panic_stored = self.cfg.get("panic_password_hash") or ""
        if panic_stored and verify_password(password, panic_stored):
            self.panic_latched = True
            for task in list(self.expiry_tasks.values()):
                if not task.done():
                    task.cancel()
            self.expiry_tasks.clear()
            self.sessions.clear()
            self.fails.clear()
            LOGGER.warning("panic password used uid=%s access_latched=true", uid)
            return "panic", 0
        window = float(self.cfg["global_window_seconds"])
        while self.global_fails and now - self.global_fails[0] > window:
            self.global_fails.popleft()
        g_rem = self.global_lock_remaining(now)
        if g_rem > 0:
            return "global_locked", g_rem
        self.global_lock_until = 0.0
        item = self.fails.get(uid)
        if item:
            if item["lock_until"] > now:
                return "locked", self.user_lock_remaining(uid, now)
            if now - item["last_fail"] > 86400:
                self.fails.pop(uid, None)
                item = None
        if verify_password(password, stored):
            if needs_rehash(stored):
                try:
                    new_hash = hash_password(password)
                    new_cfg = dict(self.cfg)
                    new_cfg["password_hash"] = new_hash
                    save_config(new_cfg)
                    self.cfg["password_hash"] = new_hash
                    LOGGER.info("password hash upgraded for uid=%s", uid)
                except Exception:
                    LOGGER.exception("password hash upgrade failed for uid=%s", uid)
            self.fails.pop(uid, None)
            self.sessions[uid] = now + self.ttl_seconds
            return "ok", self.ttl_seconds
        self.global_fails.append(now)
        if len(self.global_fails) >= int(self.cfg["global_fails_max"]):
            lock = float(self.cfg["global_lock_seconds"])
            self.global_lock_until = now + lock
            return "global_locked", int(lock)
        if not item:
            item = {"count": 0, "level": 0, "last_fail": now, "lock_until": 0.0}
            self.fails[uid] = item
        item["count"] += 1
        item["last_fail"] = now
        max_fails = int(self.cfg["max_fails"])
        if item["count"] >= max_fails:
            base = float(self.cfg["lockout_base_seconds"])
            cap = float(self.cfg["lockout_max_seconds"])
            lock = min(base * (2 ** item["level"]), cap)
            item["level"] = min(item["level"] + 1, 12)
            item["count"] = 0
            item["lock_until"] = now + lock
            return "locked", int(lock)
        return "bad", max_fails - item["count"]

    def schedule_expiry(self, application: Application, uid: int) -> None:
        old = self.expiry_tasks.pop(uid, None)
        if old and not old.done():
            old.cancel()
        expiry = self.sessions.get(uid)
        if expiry is None:
            return
        bot = application.bot

        async def watcher() -> None:
            try:
                delay = max(0.0, expiry - time.time())
                await asyncio.sleep(delay)
                if self.sessions.get(uid) != expiry:
                    return
                self.sessions.pop(uid, None)
                with contextlib.suppress(Exception):
                    await stop_chat_shells(uid)
                with contextlib.suppress(Exception):
                    await close_bash(uid)
                try:
                    await bot.send_message(
                        chat_id=uid,
                        text=(
                            f"🔒 <b>Сессия истекла</b>\n\n"
                            f"Доступ к ПК закрыт. Введи пароль заново, чтобы продолжить."
                        ),
                        parse_mode=ParseMode.HTML,
                        reply_markup=ReplyKeyboardRemove(),
                    )
                except TelegramError:
                    pass
            except asyncio.CancelledError:
                raise
            except Exception:
                LOGGER.exception("expiry watcher failed")

        self.expiry_tasks[uid] = asyncio.create_task(watcher())

    def logout(self, uid: int) -> None:
        self.sessions.pop(uid, None)
        task = self.expiry_tasks.pop(uid, None)
        if task and not task.done():
            task.cancel()

    def shutdown(self) -> None:
        for task in list(self.expiry_tasks.values()):
            if not task.done():
                task.cancel()
        self.expiry_tasks.clear()
        self.sessions.clear()
        for task in list(SHELL_TASKS):
            if not task.done():
                task.cancel()
        SHELL_TASKS.clear()


SAFE_ENV_KEYS = {
    "WAYLAND_DISPLAY",
    "HYPRLAND_INSTANCE_SIGNATURE",
    "DISPLAY",
    "XAUTHORITY",
    "DBUS_SESSION_BUS_ADDRESS",
    "XDG_RUNTIME_DIR",
    "XDG_SESSION_TYPE",
    "XDG_CURRENT_DESKTOP",
    "XDG_SESSION_DESKTOP",
    "XDG_DATA_HOME",
    "XDG_CONFIG_HOME",
    "XDG_CACHE_HOME",
    "XDG_STATE_HOME",
    "XDG_DATA_DIRS",
    "XDG_CONFIG_DIRS",
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TZ",
    "TERM",
    "SSH_AUTH_SOCK",
}


def build_env() -> dict:
    env = {key: value for key, value in os.environ.items() if key in SAFE_ENV_KEYS}
    runtime = env.get("XDG_RUNTIME_DIR") or f"/run/user/{os.getuid()}"
    env["XDG_RUNTIME_DIR"] = runtime
    runtime_path = Path(runtime)
    wd = env.get("WAYLAND_DISPLAY")
    if not (wd and (runtime_path / wd).exists()):
        candidates = sorted(runtime_path.glob("wayland-[0-9]*"))
        if candidates:
            env["WAYLAND_DISPLAY"] = candidates[0].name
    sig = env.get("HYPRLAND_INSTANCE_SIGNATURE")
    hypr_dir = runtime_path / "hypr"
    if not (sig and (hypr_dir / sig).is_dir()) and hypr_dir.is_dir():
        dirs = [d for d in hypr_dir.iterdir() if d.is_dir()]
        if dirs:
            latest = max(dirs, key=lambda p: p.stat().st_mtime)
            env["HYPRLAND_INSTANCE_SIGNATURE"] = latest.name
    if not env.get("DISPLAY"):
        for n in ("0", "1"):
            if Path(f"/tmp/.X11-unix/X{n}").exists():
                env["DISPLAY"] = f":{n}"
                break
        else:
            env["DISPLAY"] = ":0"
    env.setdefault("DBUS_SESSION_BUS_ADDRESS", f"unix:path={runtime}/bus")
    env.setdefault("HOME", str(HOME))
    env.setdefault("USER", getpass.getuser())
    env.setdefault("LANG", "ru_RU.UTF-8")
    preferred = [
        HOME / ".local" / "bin",
        HOME / ".cargo" / "bin",
        HOME / ".bun" / "bin",
        HOME / "go" / "bin",
        HOME / ".local" / "share" / "flatpak" / "exports" / "bin",
        Path("/usr/local/sbin"),
        Path("/usr/local/bin"),
        Path("/usr/sbin"),
        Path("/usr/bin"),
        Path("/sbin"),
        Path("/bin"),
    ]
    parts = []
    for p in preferred + [Path(x) for x in env.get("PATH", "").split(":") if x]:
        s = str(p)
        if s not in parts:
            parts.append(s)
    env["PATH"] = ":".join(parts)
    return env


async def run_cmd(args: list[str], timeout: float = 15.0, env: dict | None = None, input_bytes: bytes | None = None):
    try:
        proc = await asyncio.create_subprocess_exec(
            *args,
            stdin=asyncio.subprocess.PIPE if input_bytes is not None else asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            cwd=str(HOME),
            env=env or build_env(),
            start_new_session=True,
        )
    except Exception as exc:
        return 127, "", str(exc)
    try:
        out, err = await asyncio.wait_for(proc.communicate(input_bytes), timeout=timeout)
        return proc.returncode or 0, out.decode("utf-8", "replace"), err.decode("utf-8", "replace")
    except asyncio.TimeoutError:
        with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        with contextlib.suppress(Exception):
            await proc.wait()
        return 124, "", "timeout"


async def detect_hypr_lua() -> bool:
    rc, out, err = await run_cmd(["hyprctl", "dispatch", 'hl.dsp.exec_cmd("true")'], timeout=5)
    return rc == 0 and out.strip() == "ok" and not err.strip()


async def hypr_dispatch(lua_expr: str, legacy_args: list[str]):
    global HYPR_LUA
    if HYPR_LUA is None:
        HYPR_LUA = await detect_hypr_lua()
    args = ["hyprctl", "dispatch", lua_expr] if HYPR_LUA else ["hyprctl", "dispatch", *legacy_args]
    rc, out, err = await run_cmd(args, timeout=8)
    combined = (out + "\n" + err).strip()
    bad = rc != 0 or "error:" in combined.lower() or combined.lower().startswith("error")
    return (not bad), combined


async def hypr_json(command: str):
    rc, out, err = await run_cmd(["hyprctl", command, "-j"], timeout=8)
    if rc != 0 or not out.strip():
        return None
    try:
        return json.loads(out)
    except json.JSONDecodeError:
        return None


async def focus_workspace(ws: int | str):
    if isinstance(ws, int):
        return await hypr_dispatch(f"hl.dsp.focus({{ workspace = {ws} }})", ["workspace", str(ws)])
    return await hypr_dispatch(f"hl.dsp.focus({{ workspace = {json.dumps(str(ws))} }})", ["workspace", str(ws)])


async def focus_window(address: str):
    return await hypr_dispatch(
        f"hl.dsp.focus({{ window = {json.dumps('address:' + address)} }})",
        ["focuswindow", f"address:{address}"],
    )


async def hypr_exec(command: str):
    return await hypr_dispatch(
        f"hl.dsp.exec_cmd({json.dumps(command)})",
        ["exec", command],
    )


async def launch_app_fallback(command: str) -> bool:
    try:
        args = shlex.split(command)
        if not args:
            return False
        subprocess.Popen(
            args,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            cwd=str(HOME),
            env=build_env(),
            start_new_session=True,
        )
        return True
    except Exception:
        return False


PANIC_SERVICE_NAME = "telehypr.service"


def build_panic_shutdown_code(service: str = PANIC_SERVICE_NAME) -> str:
    return (
        "import subprocess, time\n"
        "time.sleep(0.5)\n"
        f"subprocess.run(['systemctl', '--user', 'disable', '--now', {service!r}], check=False)\n"
        "time.sleep(1.0)\n"
        "subprocess.run(['systemctl', 'poweroff', '--no-ask-password'], check=False)\n"
    )


def build_panic_shutdown_command(service: str = PANIC_SERVICE_NAME) -> list[str]:
    unit = f"telehypr-panic-{secrets.token_hex(4)}"
    return [
        "systemd-run",
        "--user",
        "--collect",
        f"--unit={unit}",
        sys.executable,
        "-c",
        build_panic_shutdown_code(service),
    ]


def schedule_panic_shutdown() -> bool:
    args = build_panic_shutdown_command()
    if not shutil.which(args[0], path=build_env()["PATH"]):
        args = [sys.executable, "-c", build_panic_shutdown_code()]
    try:
        subprocess.Popen(
            args,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
            env=build_env(),
        )
        return True
    except Exception:
        LOGGER.exception("failed to schedule panic shutdown")
        return False


def human_size(num: float | int) -> str:
    num = float(num or 0)
    for unit in ("Б", "КБ", "МБ", "ГБ", "ТБ"):
        if abs(num) < 1024 or unit == "ТБ":
            if unit == "Б":
                return f"{int(num)} {unit}"
            return f"{num:.1f} {unit}"
        num /= 1024
    return f"{num:.1f} ТБ"


def fmt_duration(seconds: float | int) -> str:
    seconds = max(0, int(seconds))
    if seconds < 60:
        return f"{seconds} сек"
    minutes, sec = divmod(seconds, 60)
    if minutes < 60:
        return f"{minutes} мин" + (f" {sec} сек" if sec and minutes < 5 else "")
    hours, minutes = divmod(minutes, 60)
    if hours < 24:
        return f"{hours} ч {minutes} мин"
    days, hours = divmod(hours, 24)
    return f"{days} д {hours} ч"


def strip_ansi(text: str) -> str:
    return ANSI_RE.sub("", text)


CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def sanitize_output(text: str) -> str:
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = strip_ansi(text)
    text = CONTROL_RE.sub("", text)
    return text


def tracking_enabled() -> bool:
    try:
        return int(CFG.get("chat_auto_clear_minutes") or 0) > 0
    except Exception:
        return False


def load_tracked() -> None:
    if not TRACKED_PATH.exists():
        return
    try:
        data = json.loads(TRACKED_PATH.read_text(encoding="utf-8"))
    except Exception:
        return
    now = time.time()
    if not isinstance(data, dict):
        return
    for chat_key, items in data.items():
        try:
            chat_id = int(chat_key)
        except Exception:
            continue
        if not isinstance(items, list):
            continue
        for pair in items:
            try:
                msg_id, ts = int(pair[0]), float(pair[1])
            except Exception:
                continue
            if now - ts < 48 * 3600:
                TRACKED.setdefault(chat_id, {})[msg_id] = ts


def save_tracked_sync() -> None:
    data = {
        str(chat_id): [[msg_id, ts] for msg_id, ts in items.items()]
        for chat_id, items in TRACKED.items()
        if items
    }
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    tmp = TRACKED_PATH.with_suffix(".tmp")
    tmp.write_text(json.dumps(data), encoding="utf-8")
    os.chmod(tmp, 0o600)
    os.replace(tmp, TRACKED_PATH)


def track_message(chat_id, message_id) -> None:
    global TRACK_DIRTY
    if not tracking_enabled():
        return
    try:
        chat_id = int(chat_id)
        message_id = int(message_id)
    except Exception:
        return
    if chat_id <= 0 or message_id <= 0:
        return
    TRACKED.setdefault(chat_id, {})[message_id] = time.time()
    TRACK_DIRTY = True


class TrackingBot(ExtBot):
    pass


def install_tracking_wrappers(target=TrackingBot) -> None:
    names = (
        "send_message",
        "send_photo",
        "send_document",
        "send_video",
        "send_animation",
        "send_audio",
        "send_voice",
        "send_video_note",
        "send_media_group",
        "send_location",
        "send_contact",
        "send_sticker",
        "send_poll",
        "copy_message",
        "forward_message",
    )
    for name in names:
        original = getattr(target, name, None)
        if original is None or getattr(original, "_tgpc_tracked", False):
            continue

        async def wrapper(self, *args, __orig=original, **kwargs):
            result = await __orig(self, *args, **kwargs)
            if isinstance(result, list):
                for item in result:
                    chat = getattr(item, "chat", None)
                    track_message(getattr(chat, "id", None), getattr(item, "message_id", None))
            else:
                chat = getattr(result, "chat", None)
                track_message(getattr(chat, "id", None), getattr(result, "message_id", None))
            return result

        wrapper._tgpc_tracked = True
        setattr(target, name, wrapper)


async def track_incoming_message(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    message = update.message
    if not message or not message.chat:
        return
    if message.chat.type != ChatType.PRIVATE:
        return
    if not tracking_enabled() or not allowed_user(CFG, message.from_user.id if message.from_user else 0):
        return
    track_message(message.chat_id, message.message_id)


async def cleaner_loop(bot) -> None:
    global TRACK_DIRTY
    while True:
        try:
            await asyncio.sleep(10)
            minutes = int(CFG.get("chat_auto_clear_minutes") or 0)
            if minutes <= 0:
                if TRACK_DIRTY:
                    await asyncio.to_thread(save_tracked_sync)
                    TRACK_DIRTY = False
                continue
            ttl = max(60, minutes * 60)
            now = time.time()
            changed = False
            for chat_id, items in list(TRACKED.items()):
                expired = sorted(
                    ((mid, ts) for mid, ts in items.items() if now - ts >= ttl),
                    key=lambda pair: pair[1],
                )
                for mid, ts in expired:
                    if now - ts > 48 * 3600:
                        items.pop(mid, None)
                        changed = True
                        TRACK_DIRTY = True
                        continue
                    try:
                        await bot.delete_message(chat_id=chat_id, message_id=mid)
                    except RetryAfter as exc:
                        await asyncio.sleep(float(exc.retry_after) + 0.5)
                        try:
                            await bot.delete_message(chat_id=chat_id, message_id=mid)
                        except TelegramError:
                            pass
                    except TelegramError:
                        pass
                    except Exception:
                        LOGGER.exception("delete message failed")
                    items.pop(mid, None)
                    changed = True
                    TRACK_DIRTY = True
                    await asyncio.sleep(0.05)
                if not items:
                    TRACKED.pop(chat_id, None)
            if TRACK_DIRTY:
                await asyncio.to_thread(save_tracked_sync)
                TRACK_DIRTY = False
        except asyncio.CancelledError:
            if TRACK_DIRTY:
                with contextlib.suppress(Exception):
                    await asyncio.to_thread(save_tracked_sync)
                    TRACK_DIRTY = False
            raise
        except Exception:
            LOGGER.exception("chat cleaner failed")


def truncate(text: str, limit: int) -> str:
    text = " ".join(text.split())
    if len(text) <= limit:
        return text
    return text[: max(1, limit - 1)] + "…"


def esc(value) -> str:
    return html.escape(str(value), quote=False)


def main_reply_keyboard() -> ReplyKeyboardMarkup:
    rows = [
        ["📸 Скриншот", "🖥 Окна"],
        ["🗂 Воркспейсы", "⌨️ Терминал"],
        ["💻 Bash-терминал", "📂 Файлы с ПК"],
        ["📥 Папка загрузки", "📊 Статус"],
        ["❓ Помощь", "🚪 Выйти"],
    ]
    return ReplyKeyboardMarkup(
        [[KeyboardButton(text=label) for label in row] for row in rows],
        resize_keyboard=True,
        is_persistent=True,
        input_field_placeholder="Команда для ПК или пароль",
    )


def allowed_user(cfg: dict, uid: int) -> bool:
    ids = cfg.get("allowed_user_ids") or []
    if not ids:
        return False
    return uid in ids


async def deny_foreign_user(bot, uid: int, chat_id: int) -> None:
    now = time.time()
    if now - DENIED_LAST.get(uid, 0.0) < 30.0:
        return
    DENIED_LAST[uid] = now
    try:
        await bot.send_message(
            chat_id,
            "⛔ <b>Доступ запрещён.</b>\n"
            "Этот бот только для администратора.\n"
            f"Твой Telegram ID: <code>{uid}</code>",
            parse_mode=ParseMode.HTML,
        )
    except TelegramError:
        pass


def parse_expand_path(raw: str) -> Path:
    raw = raw.strip().strip('"').strip("'")
    if raw.startswith("~"):
        return Path(raw).expanduser()
    p = Path(raw)
    if not p.is_absolute():
        p = HOME / p
    return p


def unique_path(path: Path) -> Path:
    if not path.exists():
        return path
    stem, suffix = path.stem, path.suffix
    for i in range(1, 10000):
        candidate = path.with_name(f"{stem} ({i}){suffix}")
        if not candidate.exists():
            return candidate
    return path.with_name(f"{stem} ({secrets.token_hex(3)}){suffix}")


def sanitize_filename(name: str | None, fallback: str) -> str:
    if not name:
        return fallback
    name = name.replace("\x00", "").replace("\\", "/")
    name = name.rstrip("/").split("/")[-1].strip()
    if name in ("", ".", ".."):
        return fallback
    return name


def default_upload_dir(cfg: dict, chat_id: int) -> Path:
    chosen = UPLOAD_DIRS.get(chat_id)
    if chosen:
        return chosen
    path = parse_expand_path(str(cfg.get("default_upload_dir") or "~/Downloads"))
    with contextlib.suppress(OSError):
        path.mkdir(parents=True, exist_ok=True)
    return path


def caption_looks_like_path(caption: str) -> bool:
    caption = caption.strip()
    return caption.startswith(("/", "~", "./", "../")) or "/" in caption


def resolve_upload_target(caption: str, filename: str, cfg: dict, chat_id: int) -> Path:
    if caption and caption_looks_like_path(caption):
        raw = caption.strip()
        trailing_slash = raw.endswith("/")
        target = parse_expand_path(raw)
        if trailing_slash or target.is_dir():
            target.mkdir(parents=True, exist_ok=True)
            return unique_path(target / filename)
        target.parent.mkdir(parents=True, exist_ok=True)
        return unique_path(target)
    base = default_upload_dir(cfg, chat_id)
    base.mkdir(parents=True, exist_ok=True)
    return unique_path(base / filename)


def extract_incoming_file(message) -> dict | None:
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    if message.document:
        d = message.document
        return {
            "file_id": d.file_id,
            "filename": sanitize_filename(d.file_name, f"document-{stamp}"),
            "size": d.file_size or 0,
        }
    if message.photo:
        p = message.photo[-1]
        return {"file_id": p.file_id, "filename": f"photo-{stamp}.jpg", "size": p.file_size or 0}
    if message.video:
        v = message.video
        return {
            "file_id": v.file_id,
            "filename": sanitize_filename(v.file_name, f"video-{stamp}.mp4"),
            "size": v.file_size or 0,
        }
    if message.audio:
        a = message.audio
        ext = ".mp3" if (a.mime_type or "").endswith("mpeg") else ".audio"
        return {
            "file_id": a.file_id,
            "filename": sanitize_filename(a.file_name, f"audio-{stamp}{ext}"),
            "size": a.file_size or 0,
        }
    if message.voice:
        return {"file_id": message.voice.file_id, "filename": f"voice-{stamp}.ogg", "size": message.voice.file_size or 0}
    if message.video_note:
        vn = message.video_note
        return {"file_id": vn.file_id, "filename": f"video-note-{stamp}.mp4", "size": vn.file_size or 0}
    if message.animation:
        an = message.animation
        return {
            "file_id": an.file_id,
            "filename": sanitize_filename(an.file_name, f"animation-{stamp}.mp4"),
            "size": an.file_size or 0,
        }
    return None


def list_entries(path: Path, show_hidden: bool, dirs_only: bool):
    dirs = []
    files = []
    try:
        with os.scandir(path) as it:
            for entry in it:
                if not show_hidden and entry.name.startswith("."):
                    continue
                try:
                    if entry.is_dir(follow_symlinks=True):
                        dirs.append((entry.name, True, 0))
                    elif not dirs_only and entry.is_file(follow_symlinks=True):
                        try:
                            size = entry.stat(follow_symlinks=True).st_size
                        except OSError:
                            size = 0
                        files.append((entry.name, False, size))
                except OSError:
                    continue
    except OSError as exc:
        return None, str(exc)
    dirs.sort(key=lambda item: item[0].lower())
    files.sort(key=lambda item: item[0].lower())
    return dirs + files, ""


def new_browser_token(chat_id: int) -> str:
    store = BROWSERS.setdefault(chat_id, {})
    while True:
        token = secrets.token_hex(4)
        if token not in store:
            break
    while len(store) >= BROWSER_MAX_TOKENS:
        store.pop(next(iter(store)))
    return token


def get_browser_state(chat_id: int, token: str) -> dict | None:
    return BROWSERS.get(chat_id, {}).get(token)


async def render_browser(chat_id: int, token: str, state: dict):
    path: Path = state["path"]
    mode = state["mode"]
    show_hidden = state["show_hidden"]
    entries, err = await asyncio.to_thread(list_entries, path, show_hidden, mode == "upload")
    if entries is None:
        state["page"] = 0
        entries = []
    per_page = BROWSER_PER_PAGE
    total = len(entries)
    total_pages = max(1, math.ceil(total / per_page))
    page = min(max(0, state.get("page", 0)), total_pages - 1)
    state["page"] = page
    chunk_start = page * per_page
    chunk = entries[chunk_start : chunk_start + per_page]
    rows: list[list[InlineKeyboardButton]] = []
    if mode == "upload":
        rows.append([InlineKeyboardButton("✅ Загружать сюда", callback_data=f"fs:sel:{token}")])
    item_buttons = []
    for offset, (name, is_dir, size) in enumerate(chunk):
        idx = chunk_start + offset
        if is_dir:
            label = f"📁 {truncate(name, 30)}"
        else:
            label = f"📄 {truncate(name, 22)} ({human_size(size)})"
        callback = f"fs:d:{token}:{idx}" if is_dir else f"fs:f:{token}:{idx}"
        item_buttons.append(InlineKeyboardButton(label, callback_data=callback))
    for i in range(0, len(item_buttons), 2):
        rows.append(item_buttons[i : i + 2])
    if total_pages > 1:
        nav = []
        if page > 0:
            nav.append(InlineKeyboardButton("◀️", callback_data=f"fs:pg:{token}:{page - 1}"))
        nav.append(InlineKeyboardButton(f"{page + 1}/{total_pages}", callback_data="noop"))
        if page < total_pages - 1:
            nav.append(InlineKeyboardButton("▶️", callback_data=f"fs:pg:{token}:{page + 1}"))
        rows.append(nav)
    nav2 = []
    if path != HOME:
        nav2.append(InlineKeyboardButton("🏠 Домой", callback_data=f"fs:home:{token}"))
        parent = path.parent if path.parent != path else path
        nav2.append(InlineKeyboardButton("⬆️ Вверх", callback_data=f"fs:up:{token}"))
    nav2.append(InlineKeyboardButton("🔄", callback_data=f"fs:r:{token}"))
    nav2.append(
        InlineKeyboardButton(
            "🙈 Скрыть скрытые" if show_hidden else "👁 Скрытые",
            callback_data=f"fs:t:{token}",
        )
    )
    rows.append(nav2)
    rows.append([InlineKeyboardButton("❌ Закрыть", callback_data="close")])
    if mode == "upload":
        header = (
            f"📥 <b>Куда сохранять файлы</b>\n"
            f"<code>{esc(path)}</code>\n\n"
            f"Выбери папку и нажми «Загружать сюда».\n"
            f"Сейчас: <code>{esc(default_upload_dir(CFG, chat_id))}</code>"
        )
    else:
        dirs_count = sum(1 for e in entries if e[1])
        files_count = total - dirs_count
        header = (
            f"📂 <b>{esc(path)}</b>\n"
            f"📁 папок: {dirs_count} · 📄 файлов: {files_count}\n"
            f"Нажми на файл, чтобы получить его в Telegram."
        )
        if err:
            header += f"\n⚠️ Ошибка чтения: {esc(err)}"
        elif total == 0:
            header += "\n\nПапка пуста."
    return header, InlineKeyboardMarkup(rows)


async def send_browser(bot, chat_id: int, path: Path, mode: str = "get"):
    if not path.exists():
        await bot.send_message(chat_id, f"❌ Путь не найден: <code>{esc(path)}</code>", parse_mode=ParseMode.HTML)
        return
    if not path.is_dir():
        path = path.parent
    token = new_browser_token(chat_id)
    state = {"path": path, "mode": mode, "show_hidden": False, "page": 0}
    BROWSERS[chat_id][token] = state
    text, markup = await render_browser(chat_id, token, state)
    await bot.send_message(chat_id, text, parse_mode=ParseMode.HTML, reply_markup=markup)


async def edit_browser(query, chat_id: int, token: str, state: dict):
    text, markup = await render_browser(chat_id, token, state)
    with contextlib.suppress(BadRequest):
        await query.edit_message_text(text, parse_mode=ParseMode.HTML, reply_markup=markup)


async def send_local_file(bot, chat_id: int, path: Path, reply_to: int | None = None):
    try:
        if not path.exists():
            raise FileNotFoundError(str(path))
        if not path.is_file():
            raise IsADirectoryError(str(path))
        size = path.stat().st_size
    except Exception as exc:
        await bot.send_message(
            chat_id,
            f"❌ Не удалось открыть файл: <code>{esc(exc)}</code>",
            parse_mode=ParseMode.HTML,
            reply_to_message_id=reply_to,
        )
        return
    limit = int(CFG["max_upload_mb"]) * 1024 * 1024
    if size > limit:
        await bot.send_message(
            chat_id,
            f"❌ Файл слишком большой: {human_size(size)}. Лимит Telegram для ботов: {CFG['max_upload_mb']} МБ.",
            reply_to_message_id=reply_to,
        )
        return
    try:
        await bot.send_document(
            chat_id=chat_id,
            document=InputFile(str(path), filename=path.name),
            caption=f"📄 <code>{esc(path)}</code>\n{human_size(size)}",
            parse_mode=ParseMode.HTML,
            reply_to_message_id=reply_to,
            read_timeout=120,
            write_timeout=120,
        )
    except TelegramError as exc:
        await bot.send_message(
            chat_id,
            f"❌ Telegram не принял файл: {esc(exc)}",
            parse_mode=ParseMode.HTML,
            reply_to_message_id=reply_to,
        )


async def build_status_text(uid: int) -> str:
    lines = []
    try:
        uptime = float(Path("/proc/uptime").read_text().split()[0])
        lines.append(f"⏱ Аптайм: <b>{fmt_duration(uptime)}</b>")
    except Exception:
        pass
    try:
        la1, la5, la15 = os.getloadavg()
        lines.append(f"📈 Load avg: <code>{la1:.2f} {la5:.2f} {la15:.2f}</code>")
    except Exception:
        pass
    try:
        mem = {}
        for line in Path("/proc/meminfo").read_text().splitlines():
            key, _, rest = line.partition(":")
            if key in ("MemTotal", "MemAvailable"):
                mem[key] = int(rest.strip().split()[0]) * 1024
        total = mem.get("MemTotal", 0)
        avail = mem.get("MemAvailable", 0)
        used = max(0, total - avail)
        pct = (used / total * 100) if total else 0
        lines.append(f"🧠 RAM: <b>{human_size(used)}</b> / {human_size(total)} ({pct:.0f}%)")
    except Exception:
        pass
    try:
        du = shutil.disk_usage(str(HOME))
        lines.append(f"💾 Диск: {human_size(du.used)} / {human_size(du.total)} ({du.used / du.total * 100:.0f}%)")
    except Exception:
        pass
    try:
        ws = await hypr_json("activeworkspace")
        aw = await hypr_json("activewindow")
        ws_id = ws.get("id") if isinstance(ws, dict) else None
        if ws_id is not None:
            lines.append(f"🗂 Воркспейс: <b>{ws_id}</b>")
        if isinstance(aw, dict) and aw.get("address"):
            title = truncate(aw.get("title") or "", 60)
            cls = aw.get("class") or "?"
            lines.append(f"🪟 Окно: <code>{esc(cls)}</code> — {esc(title)}")
    except Exception:
        pass
    lines.append(f"🔐 Сессия: осталось <b>{fmt_duration(AUTH.remaining(uid))}</b>")
    return "\n".join(lines)


async def render_shot_menu():
    monitors = await hypr_json("monitors")
    rows = [[InlineKeyboardButton("🖥 Все экраны", callback_data="shot:all")]]
    names = []
    if isinstance(monitors, list):
        for mon in monitors:
            name = str(mon.get("name") or "?")
            names.append(name)
            mark = "★ " if mon.get("focused") else ""
            label = f"{mark}{name} {mon.get('width', '?')}×{mon.get('height', '?')}"
            rows.append([InlineKeyboardButton(label, callback_data=f"shot:m:{name}")])
    if not names:
        rows.append([InlineKeyboardButton("🔄 Обновить", callback_data="shot:menu")])
    rows.append([InlineKeyboardButton("❌ Закрыть", callback_data="close")])
    text = "📸 <b>Скриншот</b>\nВыбери экран:"
    return text, InlineKeyboardMarkup(rows)


async def take_screenshot(monitor: str | None):
    TMP_DIR.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(OSError):
        os.chmod(TMP_DIR, 0o700)
    fd, raw = tempfile.mkstemp(prefix="shot-", suffix=".png", dir=str(TMP_DIR))
    os.close(fd)
    path = Path(raw)
    args = ["grim", "-t", "png"]
    if monitor:
        args += ["-o", monitor]
    args.append(str(path))
    rc, out, err = await run_cmd(args, timeout=25)
    if rc != 0 or not path.exists() or path.stat().st_size == 0:
        with contextlib.suppress(OSError):
            path.unlink()
        return None, (err or out or "grim завершился с ошибкой").strip()
    data = path.read_bytes()
    with contextlib.suppress(OSError):
        path.unlink()
    return data, ""


async def send_screenshot(bot, chat_id: int, monitor: str | None):
    data, err = await take_screenshot(monitor)
    if data is None:
        await bot.send_message(
            chat_id,
            f"❌ Не удалось сделать скриншот: <code>{esc(err)}</code>",
            parse_mode=ParseMode.HTML,
        )
        return
    label = monitor or "все экраны"
    caption = f"📸 <b>{esc(label)}</b> · {datetime.now().strftime('%H:%M:%S')}"
    filename = f"screenshot-{datetime.now().strftime('%Y%m%d-%H%M%S')}.png"
    try:
        await bot.send_photo(
            chat_id=chat_id,
            photo=InputFile(io.BytesIO(data), filename=filename),
            caption=caption,
            parse_mode=ParseMode.HTML,
            read_timeout=60,
            write_timeout=60,
        )
    except TelegramError:
        await bot.send_document(
            chat_id=chat_id,
            document=InputFile(io.BytesIO(data), filename=filename),
            caption=caption,
            parse_mode=ParseMode.HTML,
            read_timeout=60,
            write_timeout=60,
        )


async def render_windows():
    clients = await hypr_json("clients")
    if not isinstance(clients, list):
        return "🖥 <b>Окна</b>\n\nНе удалось получить список окон Hyprland.", InlineKeyboardMarkup(
            [[InlineKeyboardButton("🔄 Обновить", callback_data="win:list"), InlineKeyboardButton("❌ Закрыть", callback_data="close")]]
        )
    items = []
    for c in clients:
        if not isinstance(c, dict) or not c.get("address"):
            continue
        ws = c.get("workspace") or {}
        ws_id = ws.get("id")
        title = truncate(c.get("title") or "", 48)
        cls = c.get("class") or "?"
        hidden = bool(c.get("hidden"))
        if hidden:
            continue
        items.append((ws_id if isinstance(ws_id, int) else 999, cls, title, c["address"]))
    items.sort(key=lambda x: (x[0], x[1].lower()))
    rows = []
    for ws_id, cls, title, addr in items[:30]:
        label = truncate(f"[{ws_id if ws_id != 999 else '?'}] {cls} — {title}", 60)
        rows.append([InlineKeyboardButton(label, callback_data=f"win:{addr}")])
    rows.append(
        [
            InlineKeyboardButton("🔄 Обновить", callback_data="win:list"),
            InlineKeyboardButton("❌ Закрыть", callback_data="close"),
        ]
    )
    if items:
        text = f"🖥 <b>Окна</b> ({len(items)})\nНажми, чтобы переключиться:"
    else:
        text = "🖥 <b>Окна</b>\n\nОткрытых окон нет."
    return text, InlineKeyboardMarkup(rows)


async def render_workspaces():
    ws = await hypr_json("activeworkspace")
    active = ws.get("id") if isinstance(ws, dict) else None
    all_ws = await hypr_json("workspaces") or []
    counts = {}
    if isinstance(all_ws, list):
        for item in all_ws:
            if isinstance(item, dict) and isinstance(item.get("id"), int):
                counts[item["id"]] = int(item.get("windows") or 0)
    count = max(1, int(CFG["workspace_count"]))
    buttons = []
    for i in range(1, count + 1):
        label = str(i)
        if counts.get(i):
            label += f" · {counts[i]}"
        if i == active:
            label = f"• {label} •"
        buttons.append(InlineKeyboardButton(label, callback_data=f"ws:{i}"))
    rows = [buttons[i : i + 5] for i in range(0, len(buttons), 5)]
    rows.append([InlineKeyboardButton("🔄 Обновить", callback_data="ws:menu"), InlineKeyboardButton("❌ Закрыть", callback_data="close")])
    text = f"🗂 <b>Воркспейсы</b>\nАктивный: <b>{active if active is not None else '?'}</b>"
    return text, InlineKeyboardMarkup(rows)


async def render_help() -> str:
    ttl = CFG["session_ttl_minutes"]
    clear_min = int(CFG.get("chat_auto_clear_minutes") or 0)
    clear_text = (
        f"История чата автоочищается через {clear_min} мин. после отправки."
        if clear_min > 0
        else "Автоочистка чата выключена."
    )
    return (
        "❓ <b>Помощь</b>\n\n"
        "🔐 <b>Доступ</b>\n"
        f"Пароль нужно вводить заново каждые {ttl} мин. Пока пароль не введён — бот ничего не выполняет.\n"
        f"{clear_text}\n\n"
        "🧭 <b>Кнопки</b>\n"
        "📸 Скриншот — снять экран или отдельный монитор\n"
        "🖥 Окна — список окон и переключение фокуса\n"
        "🗂 Воркспейсы — переключение воркспейсов\n"
        "⌨️ Терминал — открыть окно терминала на ПК\n"
        "💻 Bash-терминал — интерактивный bash прямо в чате (вывод текстом и скриншотом)\n"
        "📂 Файлы с ПК — получить файлы с ПК через Telegram\n"
        "📥 Папка загрузки — выбрать, куда сохранять файлы из Telegram\n"
        "📊 Статус — аптайм, RAM, диск, окно, остаток сессии\n\n"
        "💬 <b>Команды</b>\n"
        "Любой обычный текст отправляется как shell-команда (или в bash, если он открыт).\n"
        "/cmd <code>команда</code> — выполнить разово в фоне\n"
        "/bash — открыть интерактивный bash-терминал\n"
        "/ctrlc — прервать команду в bash\n"
        "/exit — закрыть bash-терминал\n"
        "/shot — скриншот всех экранов\n"
        "/shot <code>DP-1</code> — скриншот монитора\n"
        "/ws <code>номер</code> — переключить воркспейс\n"
        "/win — список окон\n"
        "/get <code>путь</code> — получить файл или папку с ПК\n"
        "/put — выбрать папку для загрузки\n"
        "/status — статус ПК\n"
        "/logout — завершить сессию сейчас\n"
        "/id — твой Telegram ID\n\n"
        "⚙️ <b>Настройки</b>\n"
        f"Файл <code>{esc(SETTINGS_PATH)}</code> — TTL, автоочистка чата, таймауты команд, режим вывода bash и другое. "
        "После правки: <code>systemctl --user restart telehypr</code> или <code>telehypr restart</code>.\n\n"
        "📤 <b>Файлы с телефона на ПК</b>\n"
        "Отправь файл/фото/видео как документ (или обычным фото/видео).\n"
        "Без подписи — сохранится в выбранную папку загрузки.\n"
        "С подписью-путём — сохранится туда: <code>~/Desktop</code> или <code>~/Downloads/file.zip</code>.\n"
        "Лимит скачивания через Bot API — "
        f"{CFG['max_download_mb']} МБ, отправки — {CFG['max_upload_mb']} МБ."
    )


async def upload_incoming_file(bot, message, file_info: dict, caption: str):
    cfg = CFG
    size = int(file_info.get("size") or 0)
    limit = int(cfg["max_download_mb"]) * 1024 * 1024
    if size > limit:
        await message.reply_text(
            f"❌ Файл слишком большой для скачивания через Bot API: {human_size(size)}. Лимит {cfg['max_download_mb']} МБ."
        )
        return
    try:
        target = resolve_upload_target(caption, file_info["filename"], cfg, message.chat_id)
    except Exception as exc:
        await message.reply_text(f"❌ Не смог создать путь: {exc}")
        return
    status = await message.reply_text(f"⏳ Скачиваю <code>{esc(target.name)}</code>…", parse_mode=ParseMode.HTML)
    try:
        tg_file = await bot.get_file(file_info["file_id"])
        actual_size = int(tg_file.file_size or size or 0)
        if actual_size > limit:
            await status.edit_text(
                f"❌ Файл слишком большой для скачивания через Bot API: {human_size(actual_size)}. Лимит {cfg['max_download_mb']} МБ."
            )
            return
        await tg_file.download_to_drive(custom_path=str(target))
        await status.edit_text(
            f"✅ Сохранено на ПК:\n<code>{esc(target)}</code>\n{human_size(actual_size)}",
            parse_mode=ParseMode.HTML,
        )
    except Exception as exc:
        with contextlib.suppress(OSError):
            if target.exists() and target.stat().st_size == 0:
                target.unlink()
        await status.edit_text(
            f"❌ Ошибка загрузки: <code>{esc(exc)}</code>",
            parse_mode=ParseMode.HTML,
        )


async def stop_chat_shells(chat_id: int) -> None:
    for pid, entry in list(RUNNING_SHELLS.items()):
        if entry.get("chat_id") != chat_id:
            continue
        task = entry.get("task")
        if task and not task.done():
            task.cancel()
        await kill_process_tree(entry["proc"])
        RUNNING_SHELLS.pop(pid, None)


async def kill_process_tree(proc) -> None:
    with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    with contextlib.suppress(Exception):
        await proc.wait()


async def read_stream_to_buffer(stream, buffer: bytearray) -> None:
    try:
        while True:
            chunk = await stream.read(8192)
            if not chunk:
                break
            buffer.extend(chunk)
    except asyncio.CancelledError:
        raise
    except Exception:
        pass


async def send_command_output(bot, chat_id: int, command: str, output: bytes, returncode: int | None, note: str = ""):
    text = sanitize_output(output.decode("utf-8", "replace")).strip()
    if not text:
        text = "(нет вывода)"
    header = f"<b>⇒ {esc(truncate(command, 180))}</b>\n"
    tail_parts = []
    if returncode not in (0, None):
        tail_parts.append(f"код возврата: {returncode}")
    if note:
        tail_parts.append(note)
    tail = ("\n\n<i>" + esc(" · ".join(tail_parts)) + "</i>") if tail_parts else ""
    plain_header_len = len(command) + 100
    budget = 3800 - plain_header_len - len(tail_parts) * 40
    if len(text) <= max(500, budget):
        body = header + f"<pre>{esc(text)}</pre>" + tail
        try:
            await bot.send_message(chat_id, body, parse_mode=ParseMode.HTML)
        except TelegramError:
            await bot.send_message(chat_id, f"⇒ {command}\n\n{text[:4000]}")
        return
    preview = text[: max(500, budget - 200)]
    try:
        await bot.send_message(
            chat_id,
            header + f"<pre>{esc(preview)}</pre>\n…полный вывод в файле ниже" + tail,
            parse_mode=ParseMode.HTML,
        )
    except TelegramError:
        await bot.send_message(chat_id, f"⇒ {command}\n\n{preview}")
    await bot.send_document(
        chat_id=chat_id,
        document=InputFile(io.BytesIO(text.encode("utf-8")), filename="output.txt"),
        caption=f"📄 Полный вывод ({human_size(len(text.encode('utf-8')))})",
    )


async def execute_shell(bot, message, command: str):
    command = command.strip()
    if not command:
        return
    if len(RUNNING_SHELLS) >= SHELL_MAX_RUNNING:
        await message.reply_text("⏳ Слишком много команд уже выполняется, подожди немного.")
        return
    try:
        proc = await asyncio.create_subprocess_exec(
            "/bin/bash",
            "-c",
            command,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            cwd=str(HOME),
            env=build_env(),
            start_new_session=True,
        )
    except Exception as exc:
        await message.reply_text(f"❌ Не удалось запустить команду: {exc}")
        return
    chat_id = message.chat_id
    pid = proc.pid
    buf = bytearray()
    read_task = asyncio.create_task(read_stream_to_buffer(proc.stdout, buf))
    core = asyncio.gather(read_task, proc.wait())
    fg_timeout = max(1, int(CFG["command_foreground_seconds"]))
    try:
        await asyncio.wait_for(asyncio.shield(core), timeout=fg_timeout)
        await send_command_output(bot, chat_id, command, bytes(buf), proc.returncode)
        return
    except asyncio.TimeoutError:
        pass
    except Exception as exc:
        core.cancel()
        read_task.cancel()
        await kill_process_tree(proc)
        await message.reply_text(f"❌ Ошибка выполнения: {exc}")
        return
    partial = bytes(buf).decode("utf-8", "replace")
    partial_clean = sanitize_output(partial).strip()
    if partial_clean:
        body = (
            f"⏳ <b>Команда ещё выполняется</b> (PID {pid})\n"
            f"<pre>{esc(partial_clean[:1500])}</pre>"
        )
        if len(partial_clean) > 1500:
            body += "\n<i>…вывод продолжается</i>"
    else:
        body = f"⏳ <b>Команда ещё выполняется</b> (PID {pid}), вывода пока нет.\nПришлю результат, когда закончится."
    stop_markup = InlineKeyboardMarkup([[InlineKeyboardButton("⏹ Остановить", callback_data=f"kill:{pid}")]])
    try:
        await bot.send_message(chat_id, body, parse_mode=ParseMode.HTML, reply_markup=stop_markup)
    except TelegramError:
        await bot.send_message(chat_id, f"⏳ Команда ещё выполняется (PID {pid}).")
    total_timeout = max(fg_timeout + 1, int(CFG["command_timeout_seconds"]))
    entry = {"task": None, "proc": proc, "chat_id": chat_id}
    RUNNING_SHELLS[pid] = entry

    async def waiter():
        note = ""
        try:
            remaining = max(1, total_timeout - fg_timeout)
            try:
                await asyncio.wait_for(asyncio.shield(core), timeout=remaining)
            except asyncio.TimeoutError:
                note = f"таймаут {total_timeout} с, процесс убит"
                await kill_process_tree(proc)
                with contextlib.suppress(Exception):
                    await asyncio.wait_for(core, timeout=3)
            output = bytes(buf)
            await send_command_output(bot, chat_id, command, output, proc.returncode, note=note)
        except asyncio.CancelledError:
            await kill_process_tree(proc)
            raise
        except Exception:
            LOGGER.exception("shell waiter failed")
        finally:
            RUNNING_SHELLS.pop(pid, None)

    task = asyncio.create_task(waiter())
    entry["task"] = task
    SHELL_TASKS.add(task)
    task.add_done_callback(lambda t: SHELL_TASKS.discard(t))


def bash_keyboard() -> ReplyKeyboardMarkup:
    rows = [
        ["🛑 Ctrl+C", "📸 Скриншот"],
        ["🚪 Выйти из bash"],
    ]
    return ReplyKeyboardMarkup(
        [[KeyboardButton(text=label) for label in row] for row in rows],
        resize_keyboard=True,
        is_persistent=True,
        input_field_placeholder="Команда для bash…",
    )


class BashSession:
    def __init__(self, chat_id: int):
        self.chat_id = chat_id
        self.proc: subprocess.Popen | None = None
        self.master: int | None = None
        self.loop = asyncio.get_running_loop()
        self.marker = f"__TGPC_{secrets.token_hex(8)}__".encode("ascii")
        self.buffer = bytearray()
        self.event = asyncio.Event()
        self.lock = asyncio.Lock()
        self.eof = False
        self.pending = False
        self.rcfile = CONFIG_DIR / f"bashrc_tg_{chat_id}.sh"

    async def start(self) -> None:
        if not shutil.which("bash"):
            raise RuntimeError("bash не найден")
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        with contextlib.suppress(OSError):
            os.chmod(CONFIG_DIR, 0o700)
        rc = (
            '[ -f "$HOME/.bashrc" ] && source "$HOME/.bashrc"\n'
            f"PS1='{self.marker.decode()}'\n"
            "PROMPT_COMMAND=''\n"
            "set +o history\n"
            "stty -echo 2>/dev/null\n"
        )
        self.rcfile.write_text(rc, encoding="utf-8")
        with contextlib.suppress(OSError):
            os.chmod(self.rcfile, 0o600)
        env = build_env()
        env["TERM"] = "xterm-256color"
        env["HISTFILE"] = "/dev/null"
        env["PS1"] = self.marker.decode()
        master, slave = pty.openpty()
        with contextlib.suppress(OSError):
            fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 120, 0, 0))

        def preexec():
            os.setsid()
            fcntl.ioctl(0, termios.TIOCSCTTY, 0)

        self.proc = subprocess.Popen(
            ["/bin/bash", "--rcfile", str(self.rcfile), "-i"],
            stdin=slave,
            stdout=slave,
            stderr=slave,
            cwd=str(HOME),
            env=env,
            close_fds=True,
            preexec_fn=preexec,
        )
        os.close(slave)
        self.master = master
        os.set_blocking(master, False)
        self.loop.add_reader(master, self._on_readable)
        ready = await self._wait_marker(8.0)
        if not ready:
            await self.close()
            raise RuntimeError("bash не запустился")
        self.buffer.clear()
        self.event.clear()

    def _on_readable(self) -> None:
        if self.master is None:
            return
        try:
            while True:
                chunk = os.read(self.master, 65536)
                if not chunk:
                    self._mark_eof()
                    return
                self.buffer.extend(chunk)
        except BlockingIOError:
            pass
        except OSError:
            self._mark_eof()
            return
        if self.marker in self.buffer or self.eof:
            self.event.set()

    def _mark_eof(self) -> None:
        self.eof = True
        self.event.set()
        if self.master is not None:
            with contextlib.suppress(Exception):
                self.loop.remove_reader(self.master)

    async def _wait_marker(self, timeout: float) -> bool:
        deadline = self.loop.time() + timeout
        while True:
            if self.marker in self.buffer:
                return True
            if self.eof:
                return False
            remaining = deadline - self.loop.time()
            if remaining <= 0:
                return False
            self.event.clear()
            if self.marker in self.buffer or self.eof:
                continue
            try:
                await asyncio.wait_for(self.event.wait(), remaining)
            except asyncio.TimeoutError:
                return False

    def _extract(self, raw: bytes, has_marker: bool) -> str:
        if has_marker:
            idx = raw.rfind(self.marker)
            if idx != -1:
                raw = raw[:idx]
        return sanitize_output(raw.decode("utf-8", "replace")).strip("\n")

    async def _interrupt_locked(self):
        self.pending = False
        if self.eof or self.master is None:
            return "", True
        self.buffer.clear()
        self.event.clear()
        try:
            os.write(self.master, b"\x03")
        except OSError:
            self.eof = True
            return "", True
        done = await self._wait_marker(3.0)
        raw = bytes(self.buffer)
        closed = self.eof
        self.buffer.clear()
        self.event.clear()
        return self._extract(raw, done), closed

    async def run(self, command: str):
        async with self.lock:
            if self.eof or self.master is None:
                return "", True
            timeout = max(1, int(CFG.get("bash_command_timeout_seconds") or 20))
            if self.pending:
                await self._interrupt_locked()
            self.buffer.clear()
            self.event.clear()
            try:
                os.write(self.master, command.encode("utf-8") + b"\n")
            except OSError:
                self.eof = True
                return "", True
            done = await self._wait_marker(timeout)
            raw = bytes(self.buffer)
            closed = self.eof
            self.buffer.clear()
            self.event.clear()
            if done or closed:
                self.pending = False
                return self._extract(raw, done), closed
            self.pending = True
            text = self._extract(raw, False)
            note = "⏳ Команда ещё выполняется… Отправь 🛑 Ctrl+C, чтобы прервать."
            return (text + "\n\n" + note if text else note), False

    async def interrupt(self):
        async with self.lock:
            return await self._interrupt_locked()

    async def close(self) -> None:
        self.eof = True
        if self.master is not None:
            with contextlib.suppress(Exception):
                self.loop.remove_reader(self.master)
            with contextlib.suppress(OSError):
                os.close(self.master)
            self.master = None
        proc = self.proc
        if proc and proc.poll() is None:
            with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
                os.killpg(os.getpgid(proc.pid), signal.SIGHUP)
            try:
                await asyncio.to_thread(proc.wait, 1.0)
            except Exception:
                pass
            if proc.poll() is None:
                with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
                    os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                with contextlib.suppress(Exception):
                    await asyncio.to_thread(proc.wait, 1.0)


async def close_bash(chat_id: int) -> None:
    session = BASH_SESSIONS.pop(chat_id, None)
    if session:
        await session.close()


async def close_all_bash() -> None:
    for chat_id in list(BASH_SESSIONS):
        await close_bash(chat_id)


def get_mono_font_path() -> str:
    global FONT_PATH_CACHE
    if FONT_PATH_CACHE is not None:
        return FONT_PATH_CACHE
    candidates = [
        "/usr/share/fonts/TTF/DejaVuSansMono.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
        "/usr/share/fonts/noto/NotoSansMono-Regular.ttf",
    ]
    for path in candidates:
        if Path(path).exists():
            FONT_PATH_CACHE = path
            return path
    if shutil.which("fc-match"):
        try:
            res = subprocess.run(
                ["fc-match", "-f", "%{file}", "monospace"],
                capture_output=True,
                text=True,
                timeout=3,
            )
            path = res.stdout.strip()
            if path and Path(path).exists():
                FONT_PATH_CACHE = path
                return path
        except Exception:
            pass
    FONT_PATH_CACHE = ""
    return ""


def render_terminal_image(command: str, text: str) -> bytes:
    from PIL import Image, ImageDraw, ImageFont

    font_path = get_mono_font_path()
    font = ImageFont.truetype(font_path, 18) if font_path else ImageFont.load_default()
    max_lines = max(5, int(CFG.get("bash_screenshot_max_lines") or 40))
    cols = 96
    full = f"$ {command}"
    if text.strip():
        full += "\n" + text.strip()
    lines = []
    for raw_line in full.splitlines():
        wrapped = textwrap.wrap(
            raw_line,
            width=cols,
            replace_whitespace=False,
            drop_whitespace=False,
        ) or [""]
        lines.extend(wrapped)
    if len(lines) > max_lines:
        extra = len(lines) - max_lines
        lines = lines[:max_lines] + [f"… ещё {extra} строк (полный вывод в тексте)"]
    pad = 22
    line_h = 26
    max_w = max((font.getlength(line) for line in lines), default=400)
    width = int(min(1600, max(760, max_w + pad * 2)))
    height = int(pad * 2 + line_h * len(lines) + 8)
    image = Image.new("RGB", (width, height), (13, 17, 23))
    draw = ImageDraw.Draw(image)
    y = pad
    for i, line in enumerate(lines):
        if i == 0:
            color = (126, 231, 135)
        elif line.startswith("…"):
            color = (139, 148, 158)
        else:
            color = (230, 237, 243)
        draw.text((pad, y), line, font=font, fill=color)
        y += line_h
    buf = io.BytesIO()
    image.save(buf, format="PNG")
    return buf.getvalue()


async def send_bash_result(bot, chat_id: int, command: str, text: str, image: bytes | None):
    mode = str(CFG.get("bash_output_mode") or "both").lower()
    clean = (text or "").strip()
    if image and mode in ("both", "screenshot", "photo", "image"):
        caption = f"💻 <code>$ {esc(truncate(command, 120))}</code>"
        try:
            await bot.send_photo(
                chat_id=chat_id,
                photo=InputFile(io.BytesIO(image), filename="bash.png"),
                caption=caption,
                parse_mode=ParseMode.HTML,
            )
        except TelegramError:
            await bot.send_document(
                chat_id=chat_id,
                document=InputFile(io.BytesIO(image), filename="bash.png"),
                caption=caption,
                parse_mode=ParseMode.HTML,
            )
    if mode in ("text", "both") or not image:
        if clean:
            await send_command_output(bot, chat_id, "$ " + command, clean.encode("utf-8"), None)
        elif mode == "text":
            await bot.send_message(
                chat_id,
                f"✅ <code>$ {esc(truncate(command, 120))}</code> — нет вывода",
                parse_mode=ParseMode.HTML,
            )


async def start_bash(bot, chat_id: int) -> None:
    if chat_id in BASH_SESSIONS:
        await close_bash(chat_id)
    session = BashSession(chat_id)
    try:
        await session.start()
    except Exception as exc:
        await bot.send_message(chat_id, f"❌ Не удалось запустить bash: <code>{esc(exc)}</code>", parse_mode=ParseMode.HTML)
        return
    BASH_SESSIONS[chat_id] = session
    await bot.send_message(
        chat_id,
        "💻 <b>Bash-терминал запущен</b>\n\n"
        "Пиши команды как в обычном bash — <code>cd</code>, переменные, пайпы сохраняются между командами.\n"
        "Вывод приходит текстом и скриншотом. 🛑 Ctrl+C прерывает команду, 🚪 Выйти из bash закрывает сессию.\n"
        f"Таймаут одной команды: {CFG.get('bash_command_timeout_seconds')} сек.",
        parse_mode=ParseMode.HTML,
        reply_markup=bash_keyboard(),
    )


async def run_bash_command(bot, chat_id: int, command: str) -> None:
    command = command.strip()
    if not command:
        return
    session = BASH_SESSIONS.get(chat_id)
    if session is None or session.eof:
        await close_bash(chat_id)
        session = BashSession(chat_id)
        try:
            await session.start()
        except Exception as exc:
            await bot.send_message(chat_id, f"❌ Не удалось запустить bash: <code>{esc(exc)}</code>", parse_mode=ParseMode.HTML)
            return
        BASH_SESSIONS[chat_id] = session
    with contextlib.suppress(TelegramError):
        await bot.send_chat_action(chat_id, ChatAction.TYPING)
    text, closed = await session.run(command)
    image = None
    if text and not closed:
        try:
            image = await asyncio.to_thread(render_terminal_image, command, text)
        except Exception:
            LOGGER.exception("render terminal image failed")
    await send_bash_result(bot, chat_id, command, text, image)
    if closed:
        BASH_SESSIONS.pop(chat_id, None)
        await bot.send_message(chat_id, "🚪 Bash-сессия закрыта.", reply_markup=main_reply_keyboard())


async def interrupt_bash(bot, chat_id: int) -> None:
    session = BASH_SESSIONS.get(chat_id)
    if not session:
        await bot.send_message(chat_id, "Bash-сессия не запущена.")
        return
    text, closed = await session.interrupt()
    if text.strip():
        await send_command_output(bot, chat_id, "^C", text.encode("utf-8"), None)
    else:
        await bot.send_message(chat_id, "🛑 Отправлен Ctrl+C")
    if closed:
        BASH_SESSIONS.pop(chat_id, None)
        await bot.send_message(chat_id, "🚪 Bash-сессия закрыта.", reply_markup=main_reply_keyboard())


async def show_auth_prompt(bot, chat_id: int, text: str | None = None, remove_keyboard: bool = False):
    prompt = text or (
        f"🔒 <b>Доступ к ПК заблокирован</b>\n\n"
        f"Введи пароль в чат. Доступ откроется на {CFG['session_ttl_minutes']} мин."
    )
    await bot.send_message(
        chat_id,
        prompt,
        parse_mode=ParseMode.HTML,
        reply_markup=ReplyKeyboardRemove() if remove_keyboard else None,
    )


async def send_main_menu(bot, chat_id: int, text: str | None = None):
    ttl = int(CFG["session_ttl_minutes"])
    await bot.send_message(
        chat_id,
        text or f"✅ <b>Доступ открыт на {ttl} мин.</b>\n\nВыбери кнопку или просто напиши shell-команду.",
        parse_mode=ParseMode.HTML,
        reply_markup=main_reply_keyboard(),
    )


async def trigger_panic(application: Application) -> None:
    LOGGER.critical("panic mode triggered")
    schedule_panic_shutdown()
    for chat_id in list(BASH_SESSIONS):
        with contextlib.suppress(Exception):
            await close_bash(chat_id)
    for entry in list(RUNNING_SHELLS.values()):
        with contextlib.suppress(Exception):
            await kill_process_tree(entry["proc"])
    RUNNING_SHELLS.clear()
    if AUTH is not None:
        AUTH.shutdown()
    if CLEANER_TASK and not CLEANER_TASK.done():
        CLEANER_TASK.cancel()


async def handle_text(update: Update, context: ContextTypes.DEFAULT_TYPE):
    message = update.message
    if not message or not message.from_user:
        return
    if message.chat.type != ChatType.PRIVATE:
        return
    uid = message.from_user.id
    if not allowed_user(CFG, uid):
        await deny_foreign_user(context.bot, uid, message.chat_id)
        return
    bot = context.bot
    chat_id = message.chat_id
    text = (message.text or "").strip()
    if not text:
        return
    if not AUTH.is_authenticated(uid):
        if text in MENU_BUTTONS or text in ("🛑 Ctrl+C", "🚪 Выйти из bash"):
            await show_auth_prompt(bot, chat_id, remove_keyboard=True)
            return
        now = time.time()
        status, value = AUTH.attempt(uid, text, now)
        with contextlib.suppress(TelegramError):
            await message.delete()
        if status == "ok":
            AUTH.schedule_expiry(context.application, uid)
            LOGGER.info("auth success uid=%s", uid)
            await send_main_menu(
                bot,
                chat_id,
                f"✅ <b>Доступ открыт на {fmt_duration(value)}.</b>\n\nВыбери кнопку или напиши shell-команду.",
            )
        elif status == "bad":
            LOGGER.info("auth failed uid=%s reason=invalid_credentials remaining=%s", uid, value)
            await bot.send_message(chat_id, f"❌ Неверный пароль. Осталось попыток: <b>{value}</b>.", parse_mode=ParseMode.HTML)
        elif status == "locked":
            LOGGER.warning("auth blocked uid=%s reason=user_locked seconds=%s", uid, value)
            await bot.send_message(
                chat_id,
                f"⛔ Слишком много неудачных попыток. Вход заблокирован на <b>{fmt_duration(value)}</b>.",
                parse_mode=ParseMode.HTML,
            )
        elif status == "global_locked":
            LOGGER.warning("auth blocked uid=%s reason=global_locked seconds=%s", uid, value)
            await bot.send_message(
                chat_id,
                f"⛔ Слишком много попыток входа. Временная блокировка на <b>{fmt_duration(value)}</b>.",
                parse_mode=ParseMode.HTML,
            )
        elif status == "no_password":
            await bot.send_message(chat_id, "⚠️ Пароль ещё не настроен. Запусти установщик.")
        elif status == "panic":
            LOGGER.warning("panic mode triggered from chat uid=%s", uid)
            await trigger_panic(context.application)
        elif status == "panic_locked":
            LOGGER.warning("ignored auth attempt while panic latched uid=%s", uid)
        return
    if text == "🛑 Ctrl+C":
        await interrupt_bash(bot, chat_id)
        return
    if text == "🚪 Выйти из bash":
        await close_bash(chat_id)
        await send_main_menu(bot, chat_id, "🚪 <b>Bash-сессия закрыта.</b>")
        return
    action = MENU_BUTTONS.get(text)
    if action:
        await run_menu_action(bot, context, chat_id, action)
        return
    if chat_id in BASH_SESSIONS:
        await run_bash_command(bot, chat_id, text)
        return
    await execute_shell(bot, message, text)


async def run_menu_action(bot, context, chat_id: int, action: str):
    if action == "shot:menu":
        text, markup = await render_shot_menu()
        await bot.send_message(chat_id, text, parse_mode=ParseMode.HTML, reply_markup=markup)
    elif action == "win:list":
        text, markup = await render_windows()
        await bot.send_message(chat_id, text, parse_mode=ParseMode.HTML, reply_markup=markup)
    elif action == "ws:menu":
        text, markup = await render_workspaces()
        await bot.send_message(chat_id, text, parse_mode=ParseMode.HTML, reply_markup=markup)
    elif action == "term":
        await launch_terminal(bot, chat_id)
    elif action == "bash:start":
        await start_bash(bot, chat_id)
    elif action == "fs:home":
        await send_browser(bot, chat_id, HOME, "get")
    elif action == "upload:menu":
        current = default_upload_dir(CFG, chat_id)
        await bot.send_message(
            chat_id,
            f"📥 Текущая папка загрузки: <code>{esc(current)}</code>\nВыбери новую папку:",
            parse_mode=ParseMode.HTML,
        )
        await send_browser(bot, chat_id, current if current.is_dir() else HOME, "upload")
    elif action == "status":
        await bot.send_message(chat_id, await build_status_text(chat_id), parse_mode=ParseMode.HTML)
    elif action == "help":
        await bot.send_message(chat_id, await render_help(), parse_mode=ParseMode.HTML)
    elif action == "logout":
        await do_logout(bot, chat_id, chat_id)


async def do_logout(bot, chat_id: int, uid: int):
    AUTH.logout(uid)
    await stop_chat_shells(chat_id)
    await close_bash(chat_id)
    await bot.send_message(
        chat_id,
        "🚪 <b>Сессия завершена.</b>\n\nЧтобы снова получить доступ, введи пароль.",
        parse_mode=ParseMode.HTML,
        reply_markup=ReplyKeyboardRemove(),
    )


async def launch_terminal(bot, chat_id: int):
    command = str(CFG.get("terminal_command") or "kitty")
    binary = command.split()[0]
    if not shutil.which(binary, path=build_env()["PATH"]):
        await bot.send_message(chat_id, f"❌ Терминал <code>{esc(binary)}</code> не найден.", parse_mode=ParseMode.HTML)
        return
    ok, info = await hypr_exec(command)
    if not ok:
        ok = await launch_app_fallback(command)
        info = "" if ok else info
    if ok:
        await bot.send_message(chat_id, f"⌨️ Терминал запущен: <code>{esc(command)}</code>", parse_mode=ParseMode.HTML)
    else:
        await bot.send_message(chat_id, f"❌ Не удалось запустить терминал: <code>{esc(info)}</code>", parse_mode=ParseMode.HTML)


async def handle_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    message = update.message
    if not message or not message.from_user:
        return
    if message.chat.type != ChatType.PRIVATE:
        return
    uid = message.from_user.id
    if not allowed_user(CFG, uid):
        await deny_foreign_user(context.bot, uid, message.chat_id)
        return
    bot = context.bot
    chat_id = message.chat_id
    raw = (message.text or "").strip()
    parts = raw.split(maxsplit=1)
    cmd = parts[0].split("@")[0].lower() if parts else ""
    args = parts[1].strip() if len(parts) > 1 else ""
    if not AUTH.is_authenticated(uid):
        if cmd in ("/start", "/menu", "/auth", "/login"):
            await show_auth_prompt(bot, chat_id, remove_keyboard=True)
        elif cmd == "/id":
            await message.reply_text(f"Твой Telegram ID: <code>{uid}</code>", parse_mode=ParseMode.HTML)
        else:
            await show_auth_prompt(bot, chat_id, "🔒 Доступ к ПК заблокирован. Введи пароль в чат.")
        return
    if cmd in ("/start", "/menu"):
        await send_main_menu(bot, chat_id)
    elif cmd == "/help":
        await bot.send_message(chat_id, await render_help(), parse_mode=ParseMode.HTML)
    elif cmd == "/id":
        await message.reply_text(f"Твой Telegram ID: <code>{uid}</code>", parse_mode=ParseMode.HTML)
    elif cmd == "/logout":
        await do_logout(bot, chat_id, uid)
    elif cmd == "/status":
        await bot.send_message(chat_id, await build_status_text(uid), parse_mode=ParseMode.HTML)
    elif cmd == "/shot":
        monitor = args or None
        await send_screenshot(bot, chat_id, monitor)
    elif cmd == "/win":
        text, markup = await render_windows()
        await bot.send_message(chat_id, text, parse_mode=ParseMode.HTML, reply_markup=markup)
    elif cmd == "/ws":
        if not args or not args.split()[0].lstrip("+-").isdigit():
            text, markup = await render_workspaces()
            await bot.send_message(chat_id, text, parse_mode=ParseMode.HTML, reply_markup=markup)
        else:
            number = int(args.split()[0])
            ok, info = await focus_workspace(number)
            if ok:
                await message.reply_text(f"🗂 Воркспейс: {number}")
            else:
                await message.reply_text(f"❌ Не удалось переключить воркспейс: {info}")
    elif cmd == "/term":
        await launch_terminal(bot, chat_id)
    elif cmd == "/bash":
        await start_bash(bot, chat_id)
    elif cmd == "/ctrlc":
        await interrupt_bash(bot, chat_id)
    elif cmd == "/exit":
        if chat_id in BASH_SESSIONS:
            await close_bash(chat_id)
            await send_main_menu(bot, chat_id, "🚪 <b>Bash-сессия закрыта.</b>")
        else:
            await message.reply_text("Bash-сессия не запущена.")
    elif cmd in ("/cmd", "/sh"):
        if not args:
            await message.reply_text("Напиши: /cmd <команда>")
        else:
            await execute_shell(bot, message, args)
    elif cmd == "/get":
        if not args:
            await send_browser(bot, chat_id, HOME, "get")
        else:
            path = parse_expand_path(args)
            if path.is_dir():
                await send_browser(bot, chat_id, path, "get")
            else:
                await send_local_file(bot, chat_id, path, reply_to=message.message_id)
    elif cmd == "/put":
        await run_menu_action(bot, context, chat_id, "upload:menu")
    else:
        shell_command = raw.lstrip("/")
        if not shell_command.strip():
            await message.reply_text("Непонятная команда. Напиши /help.")
        elif chat_id in BASH_SESSIONS:
            await run_bash_command(bot, chat_id, shell_command)
        else:
            await execute_shell(bot, message, shell_command)


async def handle_file(update: Update, context: ContextTypes.DEFAULT_TYPE):
    message = update.message
    if not message or not message.from_user:
        return
    if message.chat.type != ChatType.PRIVATE:
        return
    uid = message.from_user.id
    if not allowed_user(CFG, uid):
        await deny_foreign_user(context.bot, uid, message.chat_id)
        return
    if not AUTH.is_authenticated(uid):
        await show_auth_prompt(context.bot, message.chat_id, "🔒 Доступ к ПК заблокирован. Сначала введи пароль в чат.")
        return
    info = extract_incoming_file(message)
    if not info:
        await message.reply_text("❌ Не понял, что это за файл.")
        return
    caption = (message.caption or "").strip()
    await upload_incoming_file(context.bot, message, info, caption)


async def handle_callback(update: Update, context: ContextTypes.DEFAULT_TYPE):
    query = update.callback_query
    if not query or not query.from_user or not query.message:
        return
    if query.message.chat.type != ChatType.PRIVATE:
        await query.answer()
        return
    uid = query.from_user.id
    chat_id = query.message.chat_id
    if not allowed_user(CFG, uid):
        await query.answer("⛔ Доступ запрещён.", show_alert=True)
        return
    bot = context.bot
    data = query.data or ""
    if not AUTH.is_authenticated(uid):
        await query.answer("🔒 Сессия истекла. Введи пароль в чат.", show_alert=True)
        with contextlib.suppress(BadRequest):
            await query.edit_message_reply_markup(reply_markup=None)
        await show_auth_prompt(bot, chat_id)
        return
    try:
        await route_callback(query, context, bot, uid, chat_id, data)
    except TelegramError as exc:
        LOGGER.warning("telegram error in callback %s: %s", data, exc)
        with contextlib.suppress(TelegramError):
            await query.answer(f"Ошибка: {exc}", show_alert=True)
    except Exception:
        LOGGER.exception("callback failed: %s", data)
        with contextlib.suppress(TelegramError):
            await query.answer("Внутренняя ошибка, смотри логи.", show_alert=True)


async def route_callback(query, context, bot, uid: int, chat_id: int, data: str):
    if data == "noop":
        await query.answer()
        return
    if data == "close":
        await query.answer()
        with contextlib.suppress(TelegramError):
            await query.message.delete()
        return
    if data == "shot:menu":
        await query.answer()
        text, markup = await render_shot_menu()
        with contextlib.suppress(BadRequest):
            await query.edit_message_text(text, parse_mode=ParseMode.HTML, reply_markup=markup)
        return
    if data == "win:list":
        await query.answer()
        text, markup = await render_windows()
        with contextlib.suppress(BadRequest):
            await query.edit_message_text(text, parse_mode=ParseMode.HTML, reply_markup=markup)
        return
    if data == "ws:menu":
        await query.answer()
        text, markup = await render_workspaces()
        with contextlib.suppress(BadRequest):
            await query.edit_message_text(text, parse_mode=ParseMode.HTML, reply_markup=markup)
        return
    if data == "term":
        await query.answer("Запускаю терминал…")
        await launch_terminal(bot, chat_id)
        return
    if data == "status":
        await query.answer()
        await bot.send_message(chat_id, await build_status_text(uid), parse_mode=ParseMode.HTML)
        return
    if data == "help":
        await query.answer()
        await bot.send_message(chat_id, await render_help(), parse_mode=ParseMode.HTML)
        return
    if data == "logout":
        await query.answer("Выхожу…")
        AUTH.logout(uid)
        await stop_chat_shells(chat_id)
        await close_bash(chat_id)
        with contextlib.suppress(BadRequest):
            await query.edit_message_reply_markup(reply_markup=None)
        await bot.send_message(
            chat_id,
            "🚪 <b>Сессия завершена.</b>\n\nЧтобы снова получить доступ, введи пароль.",
            parse_mode=ParseMode.HTML,
            reply_markup=ReplyKeyboardRemove(),
        )
        return
    if data.startswith("kill:"):
        try:
            pid = int(data.split(":", 1)[1])
        except ValueError:
            await query.answer("Неверный PID", show_alert=True)
            return
        entry = RUNNING_SHELLS.get(pid)
        if not entry:
            await query.answer("Команда уже завершилась.")
            with contextlib.suppress(BadRequest):
                await query.edit_message_reply_markup(reply_markup=None)
            return
        if entry["chat_id"] != chat_id:
            await query.answer("Нет доступа к этому процессу.", show_alert=True)
            return
        await query.answer("⏹ Останавливаю…")
        await kill_process_tree(entry["proc"])
        with contextlib.suppress(BadRequest):
            await query.edit_message_reply_markup(reply_markup=None)
        return
    if data == "shot:all":
        await query.answer("📸 Снимаю все экраны…")
        await send_screenshot(bot, chat_id, None)
        return
    if data.startswith("shot:m:"):
        monitor = data[len("shot:m:"):]
        await query.answer(f"📸 Снимаю {monitor}…")
        await send_screenshot(bot, chat_id, monitor)
        return
    if data.startswith("win:"):
        address = data[len("win:"):]
        clients = await hypr_json("clients") or []
        target = None
        if isinstance(clients, list):
            for c in clients:
                if isinstance(c, dict) and c.get("address") == address:
                    target = c
                    break
        if not target:
            await query.answer("Окно уже закрыто. Обнови список.", show_alert=True)
            return
        ws = target.get("workspace") or {}
        ws_id = ws.get("id")
        active_ws = await hypr_json("activeworkspace")
        active_id = active_ws.get("id") if isinstance(active_ws, dict) else None
        if isinstance(ws_id, int) and ws_id > 0 and ws_id != active_id:
            await focus_workspace(ws_id)
        ok, info = await focus_window(address)
        title = truncate(target.get("title") or target.get("class") or "окно", 40)
        if ok:
            await query.answer(f"🪟 Фокус: {title}")
        else:
            await query.answer(f"Не удалось переключиться: {info[:150]}", show_alert=True)
        return
    if data.startswith("ws:"):
        ws_raw = data[len("ws:"):]
        if ws_raw == "menu":
            text, markup = await render_workspaces()
            with contextlib.suppress(BadRequest):
                await query.edit_message_text(text, parse_mode=ParseMode.HTML, reply_markup=markup)
            await query.answer()
            return
        try:
            ws_num = int(ws_raw)
        except ValueError:
            await query.answer("Неверный воркспейс", show_alert=True)
            return
        ok, info = await focus_workspace(ws_num)
        if ok:
            text, markup = await render_workspaces()
            await query.answer(f"🗂 Воркспейс {ws_num}")
            with contextlib.suppress(BadRequest):
                await query.edit_message_text(text, parse_mode=ParseMode.HTML, reply_markup=markup)
        else:
            await query.answer(f"Ошибка: {info[:150]}", show_alert=True)
        return
    if data == "fs:home":
        await query.answer()
        await send_browser(bot, chat_id, HOME, "get")
        return
    if data.startswith("fs:"):
        await route_fs_callback(query, bot, uid, chat_id, data)
        return
    await query.answer()


async def route_fs_callback(query, bot, uid: int, chat_id: int, data: str):
    parts = data.split(":")
    sub = parts[1] if len(parts) > 1 else ""
    token = parts[2] if len(parts) > 2 else ""
    state = get_browser_state(chat_id, token) if token else None
    if state is None:
        await query.answer("Меню устарело, открой файлы заново.", show_alert=True)
        return
    if sub == "pg":
        try:
            state["page"] = int(parts[3])
        except (ValueError, IndexError):
            state["page"] = 0
        await query.answer()
        await edit_browser(query, chat_id, token, state)
        return
    if sub == "r":
        await query.answer("Обновлено")
        await edit_browser(query, chat_id, token, state)
        return
    if sub == "t":
        state["show_hidden"] = not state["show_hidden"]
        state["page"] = 0
        await query.answer("Скрытые файлы показаны" if state["show_hidden"] else "Скрытые файлы скрыты")
        await edit_browser(query, chat_id, token, state)
        return
    if sub == "up":
        path: Path = state["path"]
        if path.parent != path:
            state["path"] = path.parent
        state["page"] = 0
        await query.answer()
        await edit_browser(query, chat_id, token, state)
        return
    if sub == "home":
        state["path"] = HOME
        state["page"] = 0
        await query.answer()
        await edit_browser(query, chat_id, token, state)
        return
    if sub == "sel":
        path = state["path"]
        UPLOAD_DIRS[chat_id] = path
        await query.answer("Папка загрузки выбрана")
        text = (
            f"✅ <b>Файлы из Telegram будут сохраняться сюда:</b>\n"
            f"<code>{esc(path)}</code>\n\n"
            f"Отправь файл с подписью-путём, чтобы сохранить в другое место."
        )
        with contextlib.suppress(BadRequest):
            await query.edit_message_text(text, parse_mode=ParseMode.HTML)
        return
    entries, err = await asyncio.to_thread(list_entries, state["path"], state["show_hidden"], state["mode"] == "upload")
    if entries is None:
        await query.answer(f"Ошибка чтения: {err}", show_alert=True)
        return
    try:
        idx = int(parts[3])
        name, is_dir, _ = entries[idx]
    except (ValueError, IndexError):
        await query.answer("Элемент не найден, обнови список.", show_alert=True)
        return
    target = state["path"] / name
    if sub == "d":
        if is_dir:
            state["path"] = target
            state["page"] = 0
            await query.answer()
            await edit_browser(query, chat_id, token, state)
        else:
            await query.answer("Это не папка", show_alert=True)
        return
    if sub == "f":
        if is_dir:
            await query.answer()
            return
        await query.answer("📤 Отправляю файл…")
        await send_local_file(bot, chat_id, target, reply_to=query.message.message_id)
        return
    await query.answer()


async def post_init(application: Application):
    global CLEANER_TASK
    commands = [
        BotCommand("start", "Открыть меню"),
        BotCommand("help", "Справка"),
        BotCommand("status", "Статус ПК"),
        BotCommand("shot", "Скриншот"),
        BotCommand("win", "Окна"),
        BotCommand("ws", "Воркспейс"),
        BotCommand("term", "Терминал"),
        BotCommand("bash", "Bash-терминал"),
        BotCommand("ctrlc", "Ctrl+C в bash"),
        BotCommand("exit", "Закрыть bash"),
        BotCommand("get", "Получить файл с ПК"),
        BotCommand("put", "Папка загрузки"),
        BotCommand("cmd", "Выполнить команду"),
        BotCommand("logout", "Завершить сессию"),
        BotCommand("id", "Мой Telegram ID"),
    ]
    with contextlib.suppress(TelegramError):
        await application.bot.set_my_commands(commands)
    if tracking_enabled():
        load_tracked()
        CLEANER_TASK = asyncio.create_task(cleaner_loop(application.bot))
    LOGGER.info(
        "bot started, ttl=%s min, chat_auto_clear=%s min, bash_mode=%s",
        CFG["session_ttl_minutes"],
        CFG.get("chat_auto_clear_minutes"),
        CFG.get("bash_output_mode"),
    )


async def post_shutdown(application: Application):
    global CLEANER_TASK, TRACK_DIRTY
    if CLEANER_TASK and not CLEANER_TASK.done():
        CLEANER_TASK.cancel()
        with contextlib.suppress(asyncio.CancelledError, Exception):
            await CLEANER_TASK
    CLEANER_TASK = None
    await close_all_bash()
    for entry in list(RUNNING_SHELLS.values()):
        with contextlib.suppress(Exception):
            await kill_process_tree(entry["proc"])
    AUTH.shutdown()
    if TRACK_DIRTY:
        with contextlib.suppress(Exception):
            await asyncio.to_thread(save_tracked_sync)
            TRACK_DIRTY = False


def main() -> None:
    global CFG, AUTH
    args = sys.argv[1:]
    if args:
        cmd = args[0]
        if cmd == "set-token":
            cli_set_token()
            return
        if cmd == "set-password":
            cli_set_password()
            return
        if cmd == "set-panic-password":
            cli_set_panic_password(args[1] if len(args) > 1 else "")
            return
        if cmd == "set-ttl":
            if len(args) < 2:
                raise SystemExit("Использование: bot.py set-ttl <минуты>")
            cli_set_ttl(args[1])
            return
        if cmd == "set-clear":
            if len(args) < 2:
                raise SystemExit("Использование: bot.py set-clear <минуты>")
            cli_set_clear(args[1])
            return
        if cmd == "set-bash-mode":
            if len(args) < 2:
                raise SystemExit("Использование: bot.py set-bash-mode <both|text|screenshot>")
            cli_set_bash_mode(args[1])
            return
        if cmd == "set-admin":
            cli_set_admin(args[1] if len(args) > 1 else "")
            return
        if cmd == "check-config":
            cli_check_config()
            return
        raise SystemExit(f"Неизвестная команда: {cmd}")
    logging.basicConfig(
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        level=logging.INFO,
    )
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)
    logging.getLogger("telegram").setLevel(logging.WARNING)
    CFG = load_config()
    token = str(CFG.get("bot_token") or os.environ.get("BOT_TOKEN") or "").strip()
    if not token:
        raise SystemExit(f"Не задан токен бота в {CONFIG_PATH}. Запусти telehypr setup.")
    if not CFG.get("password_hash"):
        raise SystemExit(f"Не задан пароль в {CONFIG_PATH}. Запусти telehypr setup.")
    if not CFG.get("allowed_user_ids"):
        raise SystemExit(f"Не задан allowed_user_ids в {CONFIG_PATH}. Запусти telehypr admin <ID>.")
    AUTH = AuthManager(CFG)
    request = HTTPXRequest(
        connection_pool_size=4,
        read_timeout=30,
        write_timeout=120,
        connect_timeout=15,
        pool_timeout=5,
        media_write_timeout=120,
    )
    install_tracking_wrappers()
    bot = TrackingBot(
        token=token,
        request=request,
        get_updates_request=HTTPXRequest(
            connection_pool_size=1,
            read_timeout=70,
            write_timeout=10,
            connect_timeout=15,
            pool_timeout=5,
        ),
    )
    app = (
        ApplicationBuilder()
        .bot(bot)
        .concurrent_updates(False)
        .post_init(post_init)
        .post_shutdown(post_shutdown)
        .build()
    )
    app.add_handler(MessageHandler(filters.ALL & filters.ChatType.PRIVATE, track_incoming_message), group=-1)
    app.add_handler(MessageHandler(filters.COMMAND & filters.ChatType.PRIVATE, handle_command))
    app.add_handler(MessageHandler(FILE_FILTER & filters.ChatType.PRIVATE, handle_file))
    app.add_handler(MessageHandler(filters.TEXT & filters.ChatType.PRIVATE, handle_text))
    app.add_handler(CallbackQueryHandler(handle_callback))
    app.run_polling(
        poll_interval=0.0,
        timeout=50,
        allowed_updates=Update.ALL_TYPES,
        drop_pending_updates=False,
    )


CFG: dict = {}
AUTH: AuthManager | None = None

if __name__ == "__main__":
    main()
