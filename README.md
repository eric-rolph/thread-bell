<img src="assets/icon-256.png" width="72" alt="">

# Thread Bell

Catch stuck agent turns, hidden prompt injections, tracker beacons, and global API stalls across **Claude Code**, **Codex**, and **Antigravity**. Runs in the Windows 11 system tray, in the Mac menu bar, and on iOS and Android, with zero accounts and strict secret redaction.

**[Download Latest Release (v2.4.0)](https://github.com/eric-rolph/thread-bell/releases/latest)** · [Install](#install) · [Privacy](PRIVACY.md)

[![Thread Bell dashboard overview showing a synthetic test session, status bar, and Global Pulse check](assets/dashboard-overview.png)](https://github.com/eric-rolph/thread-bell/releases/latest)

| Global Pulse (NerfCheck) | Hidden Context & Interference X-Ray |
| --- | --- |
| ![Global Pulse tab showing model status sparklines and API edge health](assets/dashboard-pulse.png) | ![Hidden Context tab summarizing desktop archive markers and runtime interference events](assets/dashboard-xray.png) |

## Install

| Platform | How to get it |
| --- | --- |
| **macOS (Apple Silicon)** | `brew install --cask eric-rolph/tap/thread-bell` or [download the zip](#macos) |
| **Windows 11 (x64)** | `scoop install thread-bell` (after adding the bucket) or [download the exe](#windows-11) |
| **iOS 17+** | [Build with Xcode](#ios-and-android) |
| **Android 8+** | [Build with Android Studio](#ios-and-android) |

### Homebrew (macOS Apple Silicon)

```sh
brew install --cask eric-rolph/tap/thread-bell
```

The app is currently unsigned. If macOS blocks the first launch, allow it under **System Settings → Privacy & Security → Open Anyway**, or pass `--no-quarantine`.

### Scoop (Windows)

```powershell
scoop bucket add eric-rolph https://github.com/eric-rolph/scoop-bucket
scoop install thread-bell
```

### Windows 11

1. Download `thread-bell-windows-x64.exe` from [Releases](https://github.com/eric-rolph/thread-bell/releases/latest).
2. Open it. Because it is not signed by a registered developer, Windows SmartScreen warns on first launch; choose **More info**, then **Run anyway**.

### macOS

1. Download `thread-bell-macos-arm64.zip` from [Releases](https://github.com/eric-rolph/thread-bell/releases/latest), extract it, and drag **Thread Bell.app** to `/Applications`.
2. Open it once, then allow it in **System Settings → Privacy & Security → Open Anyway**.

## Quick Start (CLI)

```powershell
.\thread-bell.exe                     # System tray + http://127.0.0.1:17840
.\thread-bell.exe --check             # One-shot live scan across all 3 providers
.\thread-bell.exe --audit             # Read-only forensic privacy & beacon audit report
.\thread-bell.exe --pulse             # Live global model status & API edge probes (NerfCheck)
.\thread-bell.exe --xray              # 4-layer hidden context, ASAR archive & interference X-Ray
.\thread-bell.exe --logs              # Rotating alert log status (5 MiB max) & recent evidence
.\thread-bell.exe --doctor            # Check local sources, ASAR archives, privacy & health score
.\thread-bell.exe --data-dir <PATH>   # Override state/settings/logs directory
.\thread-bell.exe --serve --bind-lan  # Headless + LAN pairing for iOS/Android
```

## What it does

- **Fleet Health Score (`0–100`), p50/p95 Latency & Model Leaderboard**: instant health bar summarizing stuck/error threads, upstream spikes, real interference, and privacy gaps, plus clickable per-model latency (`avg`/`p95`), cache-hit, throughput, spend/savings, and anomaly leaderboard in `Live stream`.
- **Command Palette (`Ctrl+K` / `⌘K`), Zero-Flicker Ticker & Diagnostics Bundle**: keyboard-first jump/action palette, smooth live timer updates without DOM redraw flicker, structured `Compare vs prev` diff grid on response cards, and one-click redacted `GET /api/v1/diagnostics/bundle` export.
- **Verifiable Alert Evidence & Click-Through Inspector**: every alert records structured `AlertEvidence` (`rule`, `measured`, `threshold`, `source`, redacted `snippet`, optional `reference_url`, `recommended_action`). Filter by `Real only` / `Unacked` / `Urgent` / `Interference` / `Global Pulse` / `Privacy`, copy Markdown evidence, `Ack all` (persisted across restarts), or `Clear tests`. Synthetic self-test buttons stay in RAM with a `SYNTHETIC TEST` badge and never pollute `alerts.jsonl`.
- **Hard-Capped 5 MiB Rotating Alert Log**: append-only SSD-safe JSONL log (`<data_dir>/logs/alerts.jsonl`, **5 files × 1 MiB = 5 MiB max**) persists real alerts across restarts, with a disk-budget meter in the Alert History bar, `GET /api/v1/logs/alerts`, and `thread-bell --logs`.
- **4-Layer Hidden Context, ASAR Archive & Silent Interference X-Ray**: `Hidden Context` tab (`x`) and `--xray` CLI inspect (1) baked-in desktop archives (`app.asar` & `ion-dist.asar` marker counts + policy filenames across Claude, Codex, and Antigravity), (2) runtime XML & attachment injections (`system-reminder`, `SYSTEM_MESSAGE`, `INSTRUCTIONS`, `critical_system_reminder`, `thinking_drop`, `deferred_tools_record`), (3) server-side steering (`ip_reminder`, `safety_buffering`, `refusal`), and (4) token-burn loops.
- **Global Pulse (NerfCheck Integration)**: `Global Pulse` tab (`g`) and `--pulse` CLI pull read-only, zero-key model/harness regression telemetry and 9 API edge latency probes from [nerfcheck.com](https://www.nerfcheck.com) (`1.3×` calm band, `2.2×` spike band, pure-SVG area chart, zero user data sent).
- **"Is It Just Me?" Stall Correlation**: every thread's verdict card checks whether its active model or provider API edge probe is seeing a global spike or latency issue, with one-click jump to Global Pulse.
- **Local Forensic Privacy Audit & Live Beacon Shield**: `Privacy Audit` tab and `--audit` CLI scan Codex, Claude Code, and Antigravity strictly read-only for telemetry opt-outs (`~/.claude/settings.json`), persistent device IDs (`[REDACTED]` presence only), `Umber Finch` / `Glistening Summit` / `Sentry` artifacts, and Codex `analytics-events` / `codex_otel` rows.
- **First-Party Tracker Detection**: flags `s-cdn.anthropic.com` / `images/*.gif` (Sift + FingerprintJS), `statsigapi.net`, `datadoghq.com`, `sentry.io`, and `analytics-events` live across Codex logs, Wire Observer, and the mitmproxy bridge, with query strings stripped before storage, optional tracker alerts, copyable opt-out JSON, and Brave Shields / uBlock rules (`||s-cdn.anthropic.com^`).
- **Thinking vs. Stuck Root-Cause Diagnosis**: separates healthy thinking and tool calls from `tool_hang`, `subagent_blocked` (parent waiting on a stuck child thread), `rate_limit_backoff`, `context_pressure`, and `model_inference_stall` with a live silence progress bar.
- **Turn Waterfall, Latency Sparkline & Cost Analytics**: pure-SVG waterfall spans, rolling median sparkline with spike markers, token/context breakdown, estimated USD spend, prompt-cache savings, and `tok/s` throughput.
- **Response-to-Response `Δ` Diffing**: inline latency, token, cache-hit, model-switch, and header diffs vs the previous call.
- **Watch, Mute, Snooze & Stall Reports**: pin critical threads for instant completion alerts, mute noisy threads, snooze alerts (15m/1h), and copy a redacted Markdown diagnostic report in one click.
- **Timed Wire Observer & One-Click Self-Test**: capture live HTTP/SSE/WS metadata without modifying OS CA stores, view proxied request/WS counts, or inject a synthetic test record to verify secret stripping.
- **QR Code Mobile Pairing**: offline pure-JS SVG QR code for both the Mobile PWA and `threadbell://pair?...` native app deep links.
- **Strict Privacy**: strips `Authorization`, `Cookie`, `x-api-key`, `x-antigravity-csrf-token`, and redacts bearer tokens, `sk-*`, `AIza*`, and JWTs. Never stores prompt or completion bodies.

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

## iOS and Android

- **iOS 17+**: `ios/build.sh` (macOS + Xcode + `xcodegen`). Supports `threadbell://pair?...` one-tap deep-link pairing and swipe-to-Watch/Mute.
- **Android 8+**: `android/build-core.sh` (`cargo-ndk`), then open `android/` in Android Studio. Supports `threadbell://pair?...` deep links, provider filters, and `WorkManager` background sync.

## Optional Codex Desktop Wire Bridge

```sh
mitmdump -s scripts/mitm_wire_bridge.py --set thread_bell_url=http://127.0.0.1:17840/api/v1/ingest/wire
```

## Build from source

Requires [Rust](https://rustup.rs) 1.89 or later:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release
```

MIT License · See [PRIVACY.md](PRIVACY.md).
