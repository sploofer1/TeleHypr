#!/usr/bin/env bash
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONFIG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/telehypr"
LEGACY_CONFIG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/tg-pc-bot"
CONFIG_FILE="$CONFIG_DIR/config.json"
LEGACY_CONFIG_FILE="$LEGACY_CONFIG_DIR/config.json"
VENV="$DIR/.venv"
PY="$VENV/bin/python"
SERVICE_NAME="telehypr.service"
LEGACY_SERVICE_NAME="tg-pc-bot.service"
UNIT_DIR="$HOME/.config/systemd/user"
UNIT_FILE="$UNIT_DIR/$SERVICE_NAME"
LEGACY_UNIT_FILE="$UNIT_DIR/$LEGACY_SERVICE_NAME"
BIN_DIR="$HOME/.local/bin"

say() {
    printf '%s\n' "$*"
}

fail() {
    printf 'Ошибка: %s\n' "$*" >&2
    exit 1
}

need_cmd() {
    command -v "$1" >/dev/null 2>&1 || fail "не найдено: $1"
}

need_cmd python3
need_cmd systemctl

say "=== Установка TeleHypr — Telegram-бота управления ПК ==="
say "Проект: $DIR"
say ""

if [[ ! -f "$CONFIG_FILE" && -f "$LEGACY_CONFIG_FILE" ]]; then
    mkdir -p "$CONFIG_DIR"
    chmod 700 "$CONFIG_DIR"
    cp -p "$LEGACY_CONFIG_FILE" "$CONFIG_FILE"
    if [[ -f "$LEGACY_CONFIG_DIR/tracked_messages.json" ]]; then
        cp -p "$LEGACY_CONFIG_DIR/tracked_messages.json" "$CONFIG_DIR/tracked_messages.json"
    fi
    say "Перенёс старый конфиг в $CONFIG_FILE"
fi

if [[ -x "$PY" ]]; then
    say "Виртуальное окружение уже есть."
else
    say "Создаю виртуальное окружение…"
    if command -v uv >/dev/null 2>&1; then
        uv venv "$VENV" --python "$(command -v python3)"
    else
        python3 -m venv "$VENV"
    fi
fi

say "Устанавливаю зависимости…"
if command -v uv >/dev/null 2>&1; then
    uv pip install --python "$PY" -q -r "$DIR/requirements.txt"
else
    "$PY" -m pip install -q --upgrade pip
    "$PY" -m pip install -q -r "$DIR/requirements.txt"
fi

existing_token=0
existing_pass=0
existing_ttl=60
existing_admin=""
if [[ -f "$CONFIG_FILE" ]]; then
    existing_data="$("$PY" - "$CONFIG_FILE" <<'PY'
import json, sys
try:
    cfg = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception:
    cfg = {}
ids = cfg.get("allowed_user_ids") or []
token_flag = 1 if cfg.get("bot_token") else 0
pass_flag = 1 if cfg.get("password_hash") else 0
ttl = int(cfg.get("session_ttl_minutes") or 60)
admin = ",".join(str(int(i)) for i in ids)
print(f"{token_flag} {pass_flag} {ttl} {admin}")
PY
)"
    read -r existing_token existing_pass existing_ttl existing_admin <<<"$existing_data"
    existing_token="${existing_token:-0}"
    existing_pass="${existing_pass:-0}"
    existing_ttl="${existing_ttl:-60}"
    existing_admin="${existing_admin:-}"
fi

BOT_TOKEN="${BOT_TOKEN:-}"
BOT_PASSWORD="${BOT_PASSWORD:-}"
SESSION_TTL_MINUTES="${SESSION_TTL_MINUTES:-}"
ADMIN_IDS_SET="${ADMIN_IDS+x}"
ADMIN_IDS="${ADMIN_IDS:-}"

if [[ -z "$BOT_TOKEN" ]]; then
    if [[ ! -t 0 ]]; then
        (( existing_token )) || fail "токен не задан (BOT_TOKEN)"
    elif (( existing_token )); then
        read -rsp "Токен бота от @BotFather (Enter — оставить текущий): " BOT_TOKEN
        printf '\n'
    else
        read -rsp "Токен бота от @BotFather: " BOT_TOKEN
        printf '\n'
    fi
fi
if [[ -n "$BOT_TOKEN" ]]; then
    printf '%s' "$BOT_TOKEN" | "$PY" "$DIR/bot.py" set-token
elif (( ! existing_token )); then
    fail "без токена бот не запустится"
fi

if [[ -z "$BOT_PASSWORD" ]]; then
    if [[ ! -t 0 ]]; then
        (( existing_pass )) || fail "пароль не задан (BOT_PASSWORD)"
    elif (( existing_pass )); then
        read -rsp "Новый пароль доступа к ПК (Enter — оставить текущий): " BOT_PASSWORD
        printf '\n'
        if [[ -n "$BOT_PASSWORD" ]]; then
            read -rsp "Повтори пароль: " BOT_PASSWORD2
            printf '\n'
            [[ "$BOT_PASSWORD" == "$BOT_PASSWORD2" ]] || fail "пароли не совпали"
        fi
    else
        while true; do
            read -rsp "Пароль доступа к ПК: " BOT_PASSWORD
            printf '\n'
            read -rsp "Повтори пароль: " BOT_PASSWORD2
            printf '\n'
            if [[ -z "$BOT_PASSWORD" ]]; then
                say "Пароль не может быть пустым."
                continue
            fi
            if [[ "$BOT_PASSWORD" != "$BOT_PASSWORD2" ]]; then
                say "Пароли не совпали, попробуй ещё раз."
                continue
            fi
            break
        done
    fi
fi
if [[ -n "$BOT_PASSWORD" ]]; then
    printf '%s' "$BOT_PASSWORD" | "$PY" "$DIR/bot.py" set-password
elif (( ! existing_pass )); then
    fail "без пароля бот не пустит в управление"
fi

if [[ -z "$SESSION_TTL_MINUTES" ]]; then
    if [[ -t 0 ]]; then
        read -rp "Сбрасывать доступ каждые N минут? [$existing_ttl]: " SESSION_TTL_MINUTES
    fi
fi
SESSION_TTL_MINUTES="${SESSION_TTL_MINUTES:-$existing_ttl}"
"$PY" "$DIR/bot.py" set-ttl "$SESSION_TTL_MINUTES"

if [[ -z "$ADMIN_IDS_SET" ]]; then
    if [[ -t 0 ]]; then
        if [[ -n "$existing_admin" ]]; then
            read -rp "Telegram ID админа (через запятую; Enter — оставить $existing_admin): " ADMIN_IDS
            [[ -z "$ADMIN_IDS" ]] && ADMIN_IDS="$existing_admin"
        else
            read -rp "Telegram ID админа (узнать можно у @userinfobot): " ADMIN_IDS
        fi
    else
        ADMIN_IDS="$existing_admin"
    fi
fi
while true; do
    if [[ -n "$ADMIN_IDS" ]] && [[ ! "$ADMIN_IDS" =~ ^(off|all|0|-|none|выкл)$ ]] && "$PY" "$DIR/bot.py" set-admin "$ADMIN_IDS"; then
        break
    fi
    if [[ ! -t 0 ]]; then
        fail "нужен хотя бы один ADMIN_IDS (fail-closed)"
    fi
    read -rp "Введи Telegram ID админа (обязательно, через запятую): " ADMIN_IDS
done

say ""
"$PY" "$DIR/bot.py" check-config
say ""

say "Ставлю systemd-службу: $UNIT_FILE"
mkdir -p "$UNIT_DIR"
cat > "$UNIT_FILE" <<EOF
[Unit]
Description=TeleHypr Telegram PC remote control bot
After=network-online.target graphical-session.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=$DIR
ExecStart=$PY $DIR/bot.py
Environment=PYTHONUNBUFFERED=1
Environment=XDG_RUNTIME_DIR=/run/user/$(id -u)
Restart=on-failure
RestartSec=10
TimeoutStopSec=10
Nice=10
CPUWeight=20
IOWeight=20
MemoryHigh=512M
MemoryMax=1G

[Install]
WantedBy=default.target
EOF

if [[ -f "$LEGACY_UNIT_FILE" ]]; then
    systemctl --user disable --now "$LEGACY_SERVICE_NAME" >/dev/null 2>&1 || true
    rm -f "$LEGACY_UNIT_FILE"
    say "Убрал старую службу $LEGACY_SERVICE_NAME"
fi

mkdir -p "$BIN_DIR"
ln -sf "$DIR/bin/telehypr" "$BIN_DIR/telehypr"
chmod +x "$DIR/bin/telehypr"
say "Команда установлена: $BIN_DIR/telehypr"

if command -v loginctl >/dev/null 2>&1; then
    loginctl enable-linger "$USER" >/dev/null 2>&1 || true
fi

systemctl --user daemon-reload
systemctl --user enable "$SERVICE_NAME" >/dev/null
systemctl --user restart "$SERVICE_NAME"

sleep 3
if systemctl --user is-active --quiet "$SERVICE_NAME"; then
    say "✅ Служба $SERVICE_NAME запущена и добавлена в автозапуск."
else
    say "⚠️ Служба не активна. Последние строки журнала:"
    journalctl --user -u "$SERVICE_NAME" -n 30 --no-pager || true
    fail "не удалось запустить службу"
fi

say ""
say "Готово."
say "Конфиг: $CONFIG_FILE"
say "Настройки: $DIR/settings.json"
say "Статус: systemctl --user status $SERVICE_NAME"
say "Логи:   journalctl --user -u $SERVICE_NAME -f"
say "Управление: telehypr help"
say "Открывай бота в Telegram, вводи пароль и пользуйся."
