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

**What it stores.** Only your alert settings and local pairing token are written to your OS app data
directory (`%LOCALAPPDATA%\Thread Bell` on Windows, `~/Library/Application Support/Thread Bell` on
macOS). Run `thread-bell --uninstall` to remove them.

Questions: open an issue at <https://github.com/eric-rolph/thread-bell/issues>.

Last changed: December 31, 2026
