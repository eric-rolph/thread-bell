# Privacy Policy

Thread Bell collects no personal data and sends nothing to its developer. It has no accounts,
analytics, advertising, or tracking. This applies to the Windows, macOS, iOS, and Android apps.

**Local telemetry (read-only).** Thread Bell reads local session databases and transcripts created
by Codex, Claude Code, and Antigravity on your machine strictly in read-only mode to display timing,
model, token/context metadata, and stuck-turn status.

**Sanitization.** Sensitive headers (`Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`,
`x-api-key`, `x-antigravity-csrf-token`, and similar fields) are stripped, and inline bearer tokens,
API key prefixes (`sk-*`, `AIza*`, `ghp_*`), and JWTs are redacted. Prompt and completion text are
not stored or displayed.

**Optional Wire Observer & mobile pairing.** The local Wire Observer proxy (`127.0.0.1:17842`) and
LAN sync (`--bind-lan`, requiring a bearer pairing token for non-loopback requests) are opt-in.
Thread Bell never installs root CA certificates or modifies system trust stores. Optional webhook or
`ntfy` alerts are sent only to the URL you explicitly configure.

**Local Forensic Privacy Audit (strictly read-only, PII redacted).** The `Privacy Audit` tab and
`--audit` CLI check key/file presence only (such as opt-out flags in `~/.claude/settings.json`,
directory names for `umber-finch*` or `sentry`, and `COUNT(*)` telemetry queries on
`~/.codex/logs_2.sqlite`). Persistent device IDs (`userID`, `machineID`, `installation_id`) are
never read or displayed (always `[REDACTED]`), browser cookie/credential databases are never opened,
query-string values on detected beacon URLs are stripped before storage, and Thread Bell never
modifies your config files automatically.

**Global Pulse (optional, anonymous read-only GET).** When enabled (default on, toggleable in
Settings or the `Global Pulse` tab), Thread Bell performs anonymous `GET` requests every 3 minutes
to `https://www.nerfcheck.com/api/status` and `/api/v1/probes` to correlate local stalls against
global model/API outages. No local user IDs, thread titles, prompts, or credentials are ever sent.

**Hidden Context & ASAR X-Ray (read-only).** Thread Bell scans local Electron archives (`app.asar`,
`ion-dist.asar`) solely to count marker strings and list policy/prompt filenames—never dumping full
proprietary prompt bodies. Runtime inspection extracts only hidden harness/server tags and attachment
metadata (excluding `<USER_REQUEST>` raw user prompts), and redacts all previews locally.

**What it stores.** Only your alert settings, local pairing token, acknowledged alert IDs, and a hard-capped rotating alert
evidence log (`logs/alerts.jsonl`, **5 files × 1 MiB = 5 MiB max**, secrets redacted, append-only; synthetic self-tests stay in RAM only)
are written to your OS app data directory (`%LOCALAPPDATA%\Thread Bell` on Windows,
`~/Library/Application Support/Thread Bell` on macOS). Run `thread-bell --uninstall` to remove them.

Questions: open an issue at <https://github.com/eric-rolph/thread-bell/issues>.

Last changed: January 2, 2027
