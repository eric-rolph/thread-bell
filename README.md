# Thread Bell

Real-time backend thread metadata tracker, root-cause stuck-turn diagnostician, and Reset-Bell-style alert system for **Codex**, **Claude Code**, and **Antigravity**. Runs on **Windows 11**, **macOS**, **iOS**, and **Android**.

**[Download Latest Release (Windows & macOS)](https://github.com/eric-rolph/thread-bell/releases/latest)**

## Architecture

```mermaid
flowchart LR
  subgraph Sources["Local Telemetry (Read-Only)"]
    CX["~/.codex (SQLite + JSONL)"]
    CL["~/.claude (sessions + JSONL)"]
    AG["~/.gemini/antigravity (SQLite + transcript)"]
    WP["Wire Observer :17842 / mitmproxy"]
  end
  subgraph Desktop["thread-bell Desktop (Win11 / macOS)"]
    CORE["thread-bell-core (sanitize, diff, pricing, diagnose)"]
    SRV["HTTP/SSE Server :17840 (bearer auth for LAN)"]
    TRAY["System Tray / Menu Bar + Native Toasts"]
  end
  subgraph Clients["Clients"]
    WEB["Embedded Dashboard PWA (Light/Dark + QR)"]
    IOS["iOS 17+ SwiftUI (C FFI bridge)"]
    AND["Android 8+ Compose (JNI bridge)"]
  end
  CX & CL & AG & WP --> CORE
  CORE --> SRV & TRAY
  SRV --> WEB & IOS & AND
```

## Highlights (v2.2.0)

- **4-Layer Hidden Context, ASAR Archive & Silent Interference X-Ray**: new `Hidden Context` tab (`x` shortcut) and `thread-bell --xray` CLI inspect (1) baked-in desktop archives (`app.asar` & `ion-dist.asar` marker counts + policy filenames across Claude, Codex, and Antigravity), (2) runtime XML & attachment injections (`system-reminder`, `SYSTEM_MESSAGE`, `INSTRUCTIONS`, `critical_system_reminder`, `thinking_drop`, `deferred_tools_record`), (3) server-side steering (`ip_reminder`, `safety_buffering`, `refusal`), and (4) token-burn loops — with gold `◆ ip_reminder` callouts, magenta reminder chips, and optional `voidfreud-plugins` companion install tips.
- **Global Pulse (NerfCheck Integration)**: new `Global Pulse` tab (`g` shortcut) and `thread-bell --pulse` CLI pull live zero-key, read-only model/harness regression telemetry and 9 API edge latency probes from [nerfcheck.com](https://www.nerfcheck.com) (`1.3×` calm band, `2.2×` spike band, smooth pure-SVG area chart, zero user data sent).
- **"Is It Just Me?" Stall Correlation**: every thread's verdict card and stuck diagnosis automatically checks whether its active model or provider API edge probe is experiencing a global spike/latency issue, with one-click jump to Global Pulse.
- **Local Forensic Privacy Audit & Live Beacon Shield**: new `Privacy Audit` tab (and `thread-bell --audit` CLI) scans Codex, Claude Code, and Antigravity strictly read-only for telemetry opt-outs (`~/.claude/settings.json`), persistent device IDs (`[REDACTED]` presence only), `Umber Finch` / `Glistening Summit` / `Sentry` artifacts, and Codex `analytics-events` / `codex_otel` rows.
- **Cloaked First-Party Tracker Detection**: flags `s-cdn.anthropic.com` / `images/*.gif` (Sift + FingerprintJS), `statsigapi.net`, `datadoghq.com`, `sentry.io`, and `analytics-events` live across Codex logs, Wire Observer, and the mitmproxy bridge — with query strings stripped before storage, optional tracker alerts, copyable opt-out JSON, and one-click Brave Shields / uBlock rules (`||s-cdn.anthropic.com^`).
- **Thinking vs. Stuck Root-Cause Diagnosis**: distinguishes healthy thinking/tool calls from `tool_hang`, `subagent_blocked` (parent waiting on a stuck child thread), `rate_limit_backoff`, `context_pressure`, and `model_inference_stall` with a live silence progress bar.
- **Turn Waterfall, Latency Sparkline & Cost Analytics**: pure-SVG waterfall spans, rolling median sparkline with spike markers, token/context breakdown, estimated USD spend, prompt-cache savings, and `tok/s` throughput.
- **Response-to-Response `Δ` Diffing**: inline latency, token, cache-hit, model-switch, and header diffs vs the previous call.
- **Watch, Mute, Snooze & Stall Reports**: pin critical threads for instant completion alerts, mute noisy threads, snooze alerts (15m/1h), and copy a zero-secret Markdown diagnostic report in one click.
- **Timed Wire Observer & One-Click Self-Test**: capture live HTTP/SSE/WS metadata without modifying OS CA stores, view proxied request/WS counts, or inject a synthetic test record to verify secret stripping.
- **QR Code Mobile Pairing**: offline pure-JS SVG QR code for both Mobile PWA and `threadbell://pair?...` native app deep links.
- **Strict Privacy**: strips `Authorization`, `Cookie`, `x-api-key`, `x-antigravity-csrf-token`, and redacts bearer tokens, `sk-*`, `AIza*`, and JWTs. Never stores prompt or completion bodies.

## Quick Start

### Windows 11

```powershell
.\thread-bell.exe           # System tray + http://127.0.0.1:17840
.\thread-bell.exe --check   # One-shot live scan across all 3 providers
.\thread-bell.exe --audit   # Read-only forensic privacy & beacon audit report
.\thread-bell.exe --pulse   # Live global model status & API edge probes (NerfCheck)
.\thread-bell.exe --xray    # 4-layer hidden context, ASAR archive & interference X-Ray
.\thread-bell.exe --serve --bind-lan  # Headless + LAN pairing for iOS/Android
```

### macOS

```sh
./packaging/macos.sh
cp -R "dist/Thread Bell.app" /Applications/
open "/Applications/Thread Bell.app"
```

### iOS & Android

- **iOS 17+**: `ios/build.sh` (macOS + Xcode + `xcodegen`). Supports `threadbell://pair?...` one-tap deep-link pairing and swipe-to-Watch/Mute.
- **Android 8+**: `android/build-core.sh` (`cargo-ndk`), then open `android/` in Android Studio. Supports `threadbell://pair?...` deep links, provider filters, and `WorkManager` background sync.

### Optional Codex Desktop Wire Bridge

```sh
mitmdump -s scripts/mitm_wire_bridge.py --set thread_bell_url=http://127.0.0.1:17840/api/v1/ingest/wire
```

## Development

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release
```

MIT License · See [PRIVACY.md](PRIVACY.md).
