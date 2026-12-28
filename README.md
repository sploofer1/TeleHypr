<div align="center">
  <img src="icon.png" width="160" alt="TeleHypr icon">
  <h1>TeleHypr</h1>
  <p>Telegram remote control for your Linux PC on <a href="https://hyprland.org">Hyprland</a> / Wayland</p>
</div>

## Features

- Screenshots of all monitors or a single output via `grim`
- Window list, focus switching and workspace control in Hyprland
- Run shell commands from chat with background mode, timeouts and a stop button
- Built-in interactive bash terminal with persistent `cd`, variables and pipes
- Bash output as text and a generated PNG screenshot, plus Ctrl+C and exit
- Browse PC files and receive them in Telegram with `/get`
- Send files from Telegram to PC, with a chosen folder or an explicit path
- Live PC status: uptime, load average, RAM, disk, active window and workspace
- Password-protected access with scrypt hashes, expiry and brute-force protection
- Telegram ID allowlist (fail-closed), so only listed accounts can even try to log in
- Panic password: latches the bot, disables and stops the service, then powers off the PC
- Optional chat auto-clean: the bot deletes its own and your messages on a timer
- Project-local `settings.json` and a `telehypr` terminal command

## Quick install (Arch Linux)

```bash
sudo pacman -S --needed git python uv hyprland grim kitty
git clone https://github.com/sploofer1/TeleHypr.git
cd TeleHypr
./bin/telehypr setup
```

The installer creates a virtual environment, installs Python dependencies, asks for your **bot token**, **access password**, **session TTL** and a required **Telegram admin ID**, then enables the user service `telehypr.service`. The bot refuses to start without at least one allowed ID.

Then open the bot in Telegram, enter your password and use the menu or commands.

## Terminal command

After installation, `telehypr` is linked into `~/.local/bin/telehypr`.

```bash
telehypr setup              # install dependencies, configure access and service
telehypr token              # set @BotFather token (hidden input)
telehypr password           # set PC access password (hidden input)
telehypr panic-password     # set panic password (hidden input)
telehypr panic-password off # remove panic password
telehypr ttl 60             # session lifetime in minutes
telehypr admin 123456789    # allowed Telegram IDs (required, fail-closed)
telehypr clear 60           # chat auto-clean in minutes, 0 = off, max 2880
telehypr bash-mode both     # both, text or screenshot
telehypr config             # show effective config without secrets
telehypr settings           # print settings.json
telehypr start|stop|restart # control the service
telehypr status             # service status
telehypr logs               # follow service logs
telehypr update             # git pull and reinstall
```

## Settings

Edit `settings.json` in the project root, then run `telehypr restart`.

| Setting | Default | Description |
| --- | --- | --- |
| `session_ttl_minutes` | `60` | How long a login session lasts |
| `chat_auto_clear_minutes` | `60` | Delete chat messages after N minutes; `0` disables; max `2880` (Telegram's 48 h limit) |
| `bash_output_mode` | `both` | Bash output: `both`, `text` or `screenshot` |
| `bash_command_timeout_seconds` | `20` | Timeout before suggesting Ctrl+C in bash |
| `bash_screenshot_max_lines` | `40` | Lines rendered on the PNG screenshot |
| `command_foreground_seconds` | `5` | Wait before `/cmd` moves to the background |
| `command_timeout_seconds` | `120` | Total timeout for background `/cmd` |
| `terminal_command` | `kitty` | App launched by the Terminal button |
| `workspace_count` | `10` | Number of workspace buttons |
| `default_upload_dir` | `~/Downloads` | Default folder for files from Telegram |
| `max_download_mb` | `20` | Bot API download limit |
| `max_upload_mb` | `50` | Telegram upload limit |
| `max_fails` | `5` | Failed password attempts before a lockout |
| `lockout_base_seconds` | `900` | Base lockout duration |
| `lockout_max_seconds` | `86400` | Maximum lockout duration |
| `global_fails_max` | `15` | Global failed attempts per window |
| `global_window_seconds` | `60` | Global attempts window |
| `global_lock_seconds` | `300` | Global lockout duration |

Secrets (**bot token**, **password hash**, **admin IDs**) live separately in `~/.config/telehypr/config.json` with mode `600`. Never commit that file.

## Bot commands

```text
/start       open menu / ask for password
/help        help
/status      PC status
/shot        screenshot all screens, /shot DP-1 for one monitor
/win         window list
/ws 3        switch workspace
/term        launch the terminal on PC
/bash        start interactive bash in chat
/ctrlc       send Ctrl+C to bash
/exit        close bash
/cmd <cmd>   run a command
/get <path>  get a file or folder from PC
/put         choose upload folder
/logout      end session now
/id          show your Telegram ID
```

Plain text without `/` is executed as a shell command, or sent to the interactive bash if it is open.

## Good to know

- The bot gives **full shell access to your Linux user**. Enable Telegram two-factor authentication and a passcode.
- `allowed_user_ids` is **fail-closed**: an empty list blocks everyone and the service will not start. Add your ID with `telehypr admin <your_id>`.
- Passwords must be **8–256 characters**. Existing scrypt hashes are verified with their stored parameters and transparently rehashed with the current parameters on the next successful login.
- The optional **panic password** must differ from the access password. Entering it instead of the password immediately clears all sessions, kills bash and `/cmd` processes, latches the bot until the service is started again, disables and stops `telehypr.service`, then runs `systemctl poweroff`. Poweroff needs a normal active local session or a polkit rule allowing the user to power off.
- Use a strong password and keep `allowed_user_ids` filled (`telehypr admin <your_id>`).
- Your password is sent in a normal Telegram chat and deleted by the bot after login. Auto-clean removes messages from the chat, not from forwarded copies, screenshots or notification previews.
- Commands and bash receive a filtered environment: only display, Wayland/Hyprland, D-Bus, XDG, locale, `HOME`, `USER` and `PATH` variables are kept; bot tokens and other secrets from the service environment are not passed through. The terminal fallback launches the configured command without `shell=True`.
- Sessions and lockouts are stored in memory: after a service restart you must enter the password again.
- Screenshots, windows and workspaces require Hyprland; files, commands, bash and Telegram work on other Linux setups.
- Telegram Bot API limits downloads to 20 MB and uploads to 50 MB.
- Auto-clean cannot delete messages older than 48 hours; new messages continue to be cleaned.
- Hyprland 0.57+ uses the Lua API (`hl.dsp.*`); older versions fall back to the legacy `hyprctl dispatch`.
- This project is not affiliated with Telegram or Hyprland.
- The code was written with AI assistance.

## Uninstall

```bash
systemctl --user disable --now telehypr
rm -f ~/.config/systemd/user/telehypr.service ~/.local/bin/telehypr
rm -r ~/.config/telehypr
```

The project folder itself is safe to delete after that.

## Publishing to GitHub

```bash
git init
git add .
git commit -m "Initial TeleHypr release"
git branch -M main
git remote add origin https://github.com/sploofer1/TeleHypr.git
git push -u origin main
```

For later updates:

```bash
git add -A
git commit -m "Update TeleHypr"
git push
```

Or with GitHub CLI:

```bash
gh repo create sploofer1/TeleHypr --public --source=. --remote=origin --push
```

## Development

```bash
.venv/bin/python -m unittest discover -s tests -v
```

## License

[MIT](LICENSE)
