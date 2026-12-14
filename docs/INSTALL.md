# Installing Cortextrace

## Windows 10 / 11

1. Run `Cortextrace-x.y.z-win-x64.exe`. It installs per user into `%LOCALAPPDATA%\Programs\cortextrace` and needs no administrator rights. The `.msi` suits managed deployment (`msiexec /i Cortextrace-x.y.z-win-x64.msi /qn`).
2. Builds are not code-signed yet, so SmartScreen shows a prompt; choose *More info → Run anyway*.
3. Silent install/uninstall: `Cortextrace-x.y.z-win-x64.exe /S`, `"%LOCALAPPDATA%\Programs\cortextrace\Uninstall Cortextrace.exe" /S`.

## macOS 12+

1. Open the `.dmg` and drag Cortextrace to Applications, or run the `.pkg`.
2. Builds are not notarized yet: on first open, go to System Settings → Privacy & Security and choose *Open Anyway*.
3. Notifications: allow when prompted (System Settings → Notifications → Cortextrace).
4. The process and connection list use `ps` and `lsof` and need no extra permissions. Cortextrace never asks for Full Disk Access. If you want file-change events for workspaces under protected folders (Desktop, Documents), macOS may prompt for access to those folders.

## Linux

| Package | Install |
|---|---|
| AppImage | `chmod +x Cortextrace-*.AppImage && ./Cortextrace-*.AppImage` |
| Debian/Ubuntu | `sudo apt install ./Cortextrace-*-linux-amd64.deb` |
| Fedora/RHEL | `sudo dnf install ./Cortextrace-*-linux-x86_64.rpm` |

- **2.0.0-beta.2 on Ubuntu 24.04 or newer, or Debian 13:** if the app does not start on a minimal system, run `sudo apt install libasound2t64` (on Ubuntu 22.04: `libasound2`). Later versions install it for you.
- **2.0.0-beta.3 and earlier on Fedora or RHEL:** if the app does not start, run `sudo dnf install alsa-lib mesa-libgbm`. Removing the package leaves three empty folders in `/opt/Cortextrace`, which you can delete. Later versions fix both.
- The system tray needs a StatusNotifier host (GNOME: the *AppIndicator* extension).
- **Start at login:** copy the desktop file to `~/.config/autostart/` and add `--hidden` to `Exec`:
  ```bash
  mkdir -p ~/.config/autostart
  sed 's|^Exec=\(.*\)$|Exec=\1 --hidden|' /usr/share/applications/cortextrace.desktop > ~/.config/autostart/cortextrace.desktop
  ```
- Large repositories may hit the inotify watch limit: `echo fs.inotify.max_user_watches=524288 | sudo tee /etc/sysctl.d/60-cortextrace.conf && sudo sysctl --system`.

## First run

The onboarding screen:

1. discloses every data source;
2. lists the agents detected on the machine, where you can connect their hooks or telemetry (each change backs up the agent's config file first);
3. offers start-at-login.

Restart an agent after connecting an integration.

## The `cortextrace` command

The installers contain the app, not a terminal command. The command runs from the source of the same release and needs Node.js 24 or later:

```bash
git clone --branch v2.0.0-beta.3 https://github.com/manjunatha552355-rgb/cortextrace.git && cd cortextrace
npm ci --ignore-scripts && npm install --global .
cortextrace --help
```

Keep the folder: the command points to it. Do not install `cortextrace` from the npm registry; this project publishes no package.

## Headless / server mode

```bash
git clone … && cd cortextrace && npm ci
npm run engine -- --data-dir /var/lib/cortextrace          # collectors + API + OTLP
npm run engine -- --data-dir ./data --no-collectors        # ingest-only (CI, containers)

node src/cli.ts audit verify [--json]                       # check the audit chain (exit 2 on failure)
node src/cli.ts audit export --out audit.jsonl              # export the chain
node src/cli.ts alerts ack <alert-id> --reason "triaged"    # acknowledge an alert through a running headless engine
```

`alerts ack` talks to the engine over the user-only socket (named pipe on Windows) with the per-run `control.token`. It works only while a headless engine runs; with the desktop app, acknowledge alerts in the app. Agents in containers can reach the engine by mounting the socket (`<data dir>/run/api.sock`) and reading `ingest.header`, or via the loopback TCP port with the ingest token.

## Ports

| Port | Purpose | Change in |
|---|---|---|
| 127.0.0.1:47631 | local API + hooks (`/api/v2`, `/v1` aliases) | `config.json` → `api.port`; `api.tcp_enabled=false` to use the socket only |
| 127.0.0.1:4318 | OTLP/HTTP JSON receiver | `monitoring.otlp.port` (disable if another collector owns 4318) |

## Connecting agents manually

| Agent | What the integration writes |
|---|---|
| Claude Code | `~/.claude/settings.json`: `hooks` entries calling `curl -H @<data dir>/ingest.header … /api/v2/hooks/claude-code/<Event>` (curl 7.55 or newer; no token is written into the file); optionally `env` with `CLAUDE_CODE_ENABLE_TELEMETRY=1`, `OTEL_EXPORTER_OTLP_PROTOCOL=http/json`, `OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:4318` |
| Cursor | `~/.cursor/hooks.json`: `version: 1` hooks for prompt, shell, MCP, file read/edit and stop events |
| Codex | `~/.codex/hooks.json` hooks, and/or an `[otel]` block in `~/.codex/config.toml` with an `otlp-http` JSON exporter |
| Gemini CLI | `~/.gemini/settings.json`: `telemetry.enabled`, `target: local`, `otlpEndpoint`, `otlpProtocol: http`, `logPrompts: false` |
| Anything with OTLP | point an OTLP/HTTP **JSON** exporter at `http://127.0.0.1:4318` |
| Anything else | `POST /api/v2/events` (see [ADAPTERS.md](ADAPTERS.md)) |

## Uninstall and data removal

Uninstalling keeps your data. To remove it, first disconnect integrations (Settings → Integrations → Remove), then delete the data directory listed in [PRIVACY.md](PRIVACY.md).
