# Windows Tray Companion

`scripts/windows_tray.py` is a local Windows notification-area companion for a MemoryCore AI process. It does not read or write memory payloads. It supervises or attaches to a process, refreshes status snapshots on a background worker (caching unchanged metrics files by size and `mtime_ns`), and exposes payload-free diagnostics, profile health checks, and interactive options.

## Standard Local Launcher

For a local profile created by `scripts/setup_local_rollout.py`, use the wrapper:

```powershell
python -B scripts\start_windows_tray.py
```

The wrapper uses `C:\Users\<you>\.codex\memorycore-ai-local` by default. It prefers the SQLCipher broker build (`rust-broker\target-sqlcipher\release\memorycore-ai-broker.exe`) when present and falls back to `target\release\memorycore-ai-broker.exe`. It parses `host.json` with duplicate-key rejection, passes `--config` and `--docs-dir`, and uses the bundled icon automatically.

To inspect the generated command without starting the tray:

```powershell
python -B scripts\start_windows_tray.py --print-command
```

To inspect status or export a payload-free diagnostic bundle without launching a child process:

```powershell
python -B scripts\start_windows_tray.py --no-launch --status-json --export-diagnostics diagnostics.json
```

To launch an alternate profile with custom live options:

```powershell
python -B scripts\start_windows_tray.py --home D:\MemoryCoreProfiles\work --profile-name work --refresh-seconds 10 --notifications on
```

## Launching or Attaching Directly

```powershell
python -B scripts\windows_tray.py `
  --cwd . `
  --profile-name local `
  --config C:\Users\<you>\.codex\memorycore-ai-local\host.json `
  --docs-dir docs `
  --metrics outputs\memorycore-ai-metrics.jsonl `
  --database C:\Users\<you>\.codex\memorycore-ai-local\vault\memorycore-ai.sqlite3 `
  --preferences C:\Users\<you>\.codex\memorycore-ai-local\tray-preferences.json `
  --usage-report outputs\memorycore-ai-usage.json `
  --status-file outputs\memorycore-ai-tray-status.json `
  -- python -B -m scripts.monitored_native_mcp serve --binary rust-broker\target\release\memorycore-ai-broker.exe --config C:\Users\<you>\.codex\memorycore-ai-local\host.json --cache C:\Users\<you>\.codex\memorycore-ai-local\model-cache --session memorycore-ai-local --metrics outputs\memorycore-ai-metrics.jsonl
```

To attach to an existing PID without launching:

```powershell
python -B scripts\windows_tray.py --pid 12345 --cwd . --metrics outputs\memorycore-ai-metrics.jsonl
```

The companion exits when the launched process exits unless `--keep-after-exit` is supplied. Attached processes can be watched and reported on, but only launched processes can be restarted from the tray menu.

## Preferences & Enforcement Scope

The tray keeps UI-editable preferences in a separate JSON file so it never adds unsupported fields to strict `host.json`. Every status snapshot includes an `enforcement_scope` block separating **live tray controls** from **advisory preferences**:

- **Live in tray (enforced immediately):**
  - `--set-refresh-seconds <1..300>` (default `3`): background timer interval.
  - `--set-notifications on|off` (default `off`): optional balloon notifications on child exit, restart, profile check, or tray command error.
  - `--set-pause-refresh on|off` (default `off`): pauses periodic background status/metrics refreshes.
- **Advisory preferences (mirrored for operator/broker reference — not enforced by the tray):**
  - `--set-min-idle-hours <H>` (default `24`): mirrors the chat-generation idle gate in `scripts/chat_memory.py` / `rust-broker/src/native/generation.rs`.
  - `--set-auto-archive-hours <H>` (default `null`): timing preference until automatic ingestion is wired.
  - `--set-auto-delete-days <D>` (default `365`): mirrors the native archive-retention default; live enforcement remains the broker `archive-retention` command.
  - `--set-read-only` / `--clear-read-only` (default `false`): advisory maintenance flag.

Passing any `--set-*`, `--clear-read-only`, or `--reset-preferences` flag requires `--preferences`. All preference, status snapshot, and diagnostic writes are atomic.

```powershell
python -B scripts\windows_tray.py `
  --pid 12345 `
  --preferences C:\Users\<you>\.codex\memorycore-ai-local\tray-preferences.json `
  --set-refresh-seconds 10 `
  --set-notifications on `
  --set-min-idle-hours 24 `
  --set-auto-delete-days 365 `
  --status-json
```

Reset preferences to defaults:

```powershell
python -B scripts\windows_tray.py --no-launch --status-json --preferences C:\Users\<you>\.codex\memorycore-ai-local\tray-preferences.json --reset-preferences
```

## Interactive Tray Menu

- Status header (read-only): `MemoryCore AI [<profile>] running|stopped [(RO,paused)]; PID ...; uptime ...`
- `Write status snapshot` — writes and opens the status JSON snapshot.
- `Export payload-free diagnostics` — writes and opens a single diagnostic JSON bundle containing status, metrics summary, database size, preferences, cache breakdown, and last profile check (zero prompts, payloads, env vars, or keys).
- `Check profile health` — runs read-only `setup_local_rollout.diagnose_profile()` when `--config` is supplied.
- `Open metrics summary`, `Open usage report`, `Open tray preferences`, `Open host config` (only directories and safe text/JSON/doc extensions are opened via `os.startfile()`).
- **`Options` submenu:**
  - Toggle `Read-only mode (advisory)` (checked indicator)
  - Toggle `Pause background refresh` (checked indicator)
  - Toggle `Transition notifications` (checked indicator)
  - `Idle generation delay (advisory)` (`12 hours`, `24 hours`, `48 hours`, `7 days`)
  - `Archive retention (advisory)` (`90 days`, `180 days`, `365 days`, `730 days`)
  - `Refresh interval` (`3 seconds`, `10 seconds`, `30 seconds`, `60 seconds`)
  - `Reset preferences to defaults`
- `Open project folder`, `Open vault folder`, `Open docs folder`.
- `Restart MemoryCore AI` (launched mode only) and `Exit`.

Menu dismissal posts `WM_NULL` after `TrackPopupMenu`, timer refreshes run off the UI thread, and command errors are captured as payload-free `{context, type}` metadata inside `last_error` instead of failing silently inside `WNDPROC`.

## Cache & Usage Reporting

When supplied via `--metrics` and/or `--usage-report`, the snapshot keeps three cache views separate (`provider_prompt_cache`, `memorycore_packet_cache`, `context_reduction`) and prefers `model_profile`-matched rows when reporting `best_projected_cost_saving`. Missing or `null` blocks are handled cleanly without crashing.

Controls that modify durable memory content, deletion, source ingestion, private chat capture, or live host configuration deliberately remain outside one-click tray menu actions.
