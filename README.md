# Thread Bell

Real-time backend thread metadata tracker and stuck-turn alert system for **Codex**, **Claude Code**, and **Antigravity**, modeled directly on **Reset Bell**. Works on **Windows 11**, **macOS**, **iOS**, and **Android**.

## What it does

- **Always-on passive local telemetry (read-only)**
  - **Codex**: reads `~/.codex/state_5.sqlite`, `~/.codex/logs_2.sqlite` (HTTP/WS spans, `receive_wait_ms`, code-mode host timings, token/context usage, rate limits), and tails active `rollout-*.jsonl` files.
  - **Claude Code**: reads `~/.claude/sessions/*.json` and tails `~/.claude/projects/**/*.jsonl` (`claude-*` model IDs, `stop_reason`, `cache_read_input_tokens`, `thinking_tokens`, `service_tier`, `inference_geo`, `effort`, `toolInputStreamMs`).
  - **Antigravity**: reads `~/.gemini/antigravity/conversation_summaries.db` and tails active `brain/<id>/.system_generated/logs/transcript.jsonl` files (`PLANNER_RESPONSE`, token/cache hit %, thinking size, step status).
- **Thinking vs. Stuck alerts (Reset-Bell-style)**
  - Native Windows 11 Toast notifications and macOS `UNUserNotificationCenter` banners, silent by default, deduplicated per turn, max 1 toast per tick.
  - Detects: **Stuck** (no event while thinking/running a tool past configurable threshold), **Rate limited / 429**, **Error**, and **Long turn completed**.
  - Optional webhook / `ntfy` URL forwarding for instant remote push.
- **Timed Wire Observer (optional)**
  - Start/Stop Observer for 5/15/30/60 minutes or continuously from the tray or dashboard.
  - Built-in local reverse proxy (`http://127.0.0.1:17842`) supporting HTTP/SSE and WebSocket passthrough (`/codex/*`, `/openai/*`, `/anthropic/*`, `/gemini/*`).
  - Optional user-run mitmproxy bridge (`scripts/mitm_wire_bridge.py`) to forward sanitized `x-codex-*`, `Server-Timing`, and `safety_buffering` frame counts from Codex Desktop into `POST /api/v1/ingest/wire`. Thread Bell never installs root CAs or restarts your desktop apps.
- **Strict privacy & sanitization**
  - Strips `Authorization`, `Cookie`, `Set-Cookie`, `x-api-key`, `x-antigravity-csrf-token`, and similar headers; redacts bearer tokens, `sk-*`, `AIza*`, and JWT patterns.
  - Never saves prompt or response body text.

## Run on Windows 11

```powershell
cd thread-bell
cargo build --release
.\target\release\thread-bell.exe           # System tray + http://127.0.0.1:17840
.\target\release\thread-bell.exe --check   # One-shot scan across all 3 providers
.\target\release\thread-bell.exe --serve   # Headless server + observer proxy
```

## Build on macOS

```sh
./packaging/macos.sh
cp -R "dist/Thread Bell.app" /Applications/
open "/Applications/Thread Bell.app"
```

## iOS & Android

Both mobile apps share `thread-bell-core` through `thread-bell-bridge` (C FFI on iOS, JNI on Android), mirroring `reset-bell`:

- **Mobile Pairing**: run desktop with `thread-bell --bind-lan`, click **Mobile pairing** in the dashboard, and enter the LAN URL + bearer token in the mobile app (or open the LAN URL directly in Safari/Chrome as a PWA).
- **iOS 17+**: run `ios/build.sh` on macOS with Xcode and `xcodegen`.
- **Android 8+**: run `android/build-core.sh` (requires `cargo-ndk`), then open `android/` in Android Studio.

## Optional Codex Desktop Wire Bridge

```sh
mitmdump -s scripts/mitm_wire_bridge.py --set thread_bell_url=http://127.0.0.1:17840/api/v1/ingest/wire
```

## Development

```powershell
cargo test --workspace
```
