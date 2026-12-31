//! Strictly read-only local forensic privacy & telemetry scanner.
//!
//! Never modifies user files, never reads browser cookie/login databases, and never
//! stores or outputs actual UUIDs, `userID`, `machineID`, `installation_id`, or secret env values.

use crate::collectors::open_sqlite_readonly;
use crate::platform;
use chrono::{DateTime, Utc};
use serde_json::Value;
use std::fs;
use std::path::PathBuf;
use thread_bell_core::forensics::{
    ForensicAudit, ForensicFinding, ForensicSeverity, OptOutCheck, claude_opt_out_snippet,
    default_blocklist_rules,
};
use thread_bell_core::model::Provider;

const CLAUDE_OPTOUT_KEYS: [(&str, &str); 5] = [
    (
        "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC",
        "Master switch disabling telemetry, error reporting, bug command, and auto-updater",
    ),
    (
        "DISABLE_TELEMETRY",
        "Disable Statsig/usage telemetry reporting from Claude Code",
    ),
    (
        "DISABLE_ERROR_REPORTING",
        "Disable Sentry error/crash reporting from Claude Code",
    ),
    (
        "DISABLE_BUG_COMMAND",
        "Disable the /bug diagnostic upload command",
    ),
    (
        "DISABLE_AUTOUPDATER",
        "Disable background auto-updater pings",
    ),
];

fn os_label() -> String {
    #[cfg(windows)]
    {
        "WINDOWS DESKTOP · PII REDACTED".into()
    }
    #[cfg(target_os = "macos")]
    {
        "MACOS DESKTOP · PII REDACTED".into()
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        "LINUX DESKTOP · PII REDACTED".into()
    }
}

fn claude_desktop_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .map(|p| p.join("Claude"))
    }
    #[cfg(target_os = "macos")]
    {
        platform::home_dir().map(|h| h.join("Library/Application Support/Claude"))
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| platform::home_dir().map(|h| h.join(".config")))
            .map(|p| p.join("Claude"))
    }
}

fn read_json_object(path: &std::path::Path) -> Option<serde_json::Map<String, Value>> {
    let text = fs::read_to_string(path).ok()?;
    let val: Value = serde_json::from_str(&text).ok()?;
    val.as_object().cloned()
}

pub fn scan_local_machine(now: DateTime<Utc>) -> ForensicAudit {
    let home = platform::home_dir();
    let claude_dir = platform::claude_dir();
    let codex_dir = platform::codex_dir();
    let ag_dir = platform::antigravity_dir();

    let mut findings: Vec<ForensicFinding> = Vec::new();
    let mut opt_out_checks: Vec<OptOutCheck> = Vec::new();
    let mut opt_outs_set: usize = 0;
    let mut persistent_ids_found: usize = 0;
    let mut codex_analytics_count: u64 = 0;
    let mut codex_otel_count: u64 = 0;

    // 1. Claude Code telemetry opt-outs (~/.claude/settings.json) — check keys only, never print values.
    let settings_path = claude_dir.as_ref().map(|d| d.join("settings.json"));
    let settings_env = settings_path
        .as_ref()
        .and_then(|p| read_json_object(p))
        .and_then(|obj| obj.get("env").and_then(Value::as_object).cloned());
    let mut unset_keys: Vec<String> = Vec::new();
    for (key, desc) in CLAUDE_OPTOUT_KEYS {
        let is_set = settings_env
            .as_ref()
            .and_then(|env| env.get(key))
            .map(|v| match v {
                Value::String(s) => matches!(s.trim().to_ascii_lowercase().as_str(), "1" | "true"),
                Value::Bool(b) => *b,
                Value::Number(n) => n.as_i64() == Some(1),
                _ => false,
            })
            .unwrap_or(false);
        if is_set {
            opt_outs_set += 1;
        } else {
            unset_keys.push(key.to_string());
        }
        opt_out_checks.push(OptOutCheck {
            provider: Provider::Claude,
            config_path: "~/.claude/settings.json".into(),
            key: key.into(),
            is_set,
            recommended_value: "1".into(),
            description: desc.into(),
        });
    }
    let opt_outs_total = CLAUDE_OPTOUT_KEYS.len();
    findings.push(if opt_outs_set == opt_outs_total {
        ForensicFinding {
            id: "claude-opt-outs".into(),
            category: "opt_out".into(),
            provider: Some(Provider::Claude),
            title: "Claude Code Telemetry Opt-Outs".into(),
            status_badge: "HARDENED".into(),
            severity: ForensicSeverity::Clean,
            summary: format!(
                "All {opt_outs_total} official privacy & telemetry opt-out flags are enabled in ~/.claude/settings.json."
            ),
            evidence: vec!["env: 5/5 opt-out flags set to \"1\"".into()],
            remediation: None,
        }
    } else {
        ForensicFinding {
            id: "claude-opt-outs".into(),
            category: "opt_out".into(),
            provider: Some(Provider::Claude),
            title: "Claude Code Telemetry Opt-Outs".into(),
            status_badge: "UNSET".into(),
            severity: ForensicSeverity::Warning,
            summary: format!(
                "{opt_outs_set} of {opt_outs_total} official telemetry opt-outs are set in ~/.claude/settings.json."
            ),
            evidence: unset_keys
                .iter()
                .map(|k| format!("{k} is unset"))
                .collect(),
            remediation: Some(
                "Copy the opt-out JSON snippet on the right into ~/.claude/settings.json (Thread Bell never edits your config)."
                    .into(),
            ),
        }
    });

    // 2. Umber Finch & Claude Desktop Sentry / Glistening Summit directory check (filenames only).
    let mut uf_hits: Vec<String> = Vec::new();
    let mut gs_hits: Vec<String> = Vec::new();
    let mut sentry_hits: Vec<String> = Vec::new();
    let mut telemetry_files: usize = 0;

    if let Some(desk_dir) = claude_desktop_dir()
        && let Ok(entries) = fs::read_dir(&desk_dir)
    {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            let lower = name.to_ascii_lowercase();
            if lower.contains("umber-finch") || lower.contains("umber_finch") {
                uf_hits.push(name);
            } else if lower.contains("glistening_summit") || lower.contains("glistening-summit") {
                gs_hits.push(name);
            } else if lower.contains("sentry") {
                sentry_hits.push(name);
            }
        }
    }
    if let Some(cdir) = &claude_dir {
        let tdir = cdir.join("telemetry");
        if let Ok(entries) = fs::read_dir(&tdir) {
            telemetry_files = entries.flatten().count();
        }
    }

    let umber_finch_clean = uf_hits.is_empty();
    findings.push(if umber_finch_clean {
        ForensicFinding {
            id: "umber-finch".into(),
            category: "fingerprinting".into(),
            provider: Some(Provider::Claude),
            title: "Umber Finch".into(),
            status_badge: "CLEAN".into(),
            severity: ForensicSeverity::Clean,
            summary:
                "Zero umber-finch* files or directories detected in Claude Desktop data folder."
                    .into(),
            evidence: vec!["Desktop directory scan: 0 umber-finch* hits".into()],
            remediation: None,
        }
    } else {
        ForensicFinding {
            id: "umber-finch".into(),
            category: "fingerprinting".into(),
            provider: Some(Provider::Claude),
            title: "Umber Finch".into(),
            status_badge: "FOUND".into(),
            severity: ForensicSeverity::ActiveTracker,
            summary: format!(
                "Detected {} umber-finch artifact(s) in Claude Desktop directory.",
                uf_hits.len()
            ),
            evidence: uf_hits,
            remediation: Some(
                "Update Claude Desktop and remove leftover telemetry artifacts if no longer needed."
                    .into(),
            ),
        }
    });

    if !gs_hits.is_empty() {
        findings.push(ForensicFinding {
            id: "glistening-summit".into(),
            category: "telemetry".into(),
            provider: Some(Provider::Claude),
            title: "Glistening Summit".into(),
            status_badge: "PRESENT".into(),
            severity: ForensicSeverity::Warning,
            summary: format!(
                "Found {} Glistening Summit artifact(s) in local Claude Desktop directory.",
                gs_hits.len()
            ),
            evidence: gs_hits,
            remediation: Some(
                "Inspect browser site data and clear claude.ai local storage if unwanted.".into(),
            ),
        });
    }

    findings.push(if sentry_hits.is_empty() && telemetry_files == 0 {
        ForensicFinding {
            id: "claude-telemetry-sdk".into(),
            category: "telemetry".into(),
            provider: Some(Provider::Claude),
            title: "Sentry · Statsig · Telemetry Dir".into(),
            status_badge: "CLEAN".into(),
            severity: ForensicSeverity::Clean,
            summary: "No Sentry directory or queued files in ~/.claude/telemetry/.".into(),
            evidence: vec!["~/.claude/telemetry/: 0 queued files".into()],
            remediation: None,
        }
    } else {
        let mut ev = Vec::new();
        for s in &sentry_hits {
            ev.push(format!("Claude Desktop directory contains `{s}`"));
        }
        ev.push(format!("~/.claude/telemetry/: {telemetry_files} file(s)"));
        ForensicFinding {
            id: "claude-telemetry-sdk".into(),
            category: "telemetry".into(),
            provider: Some(Provider::Claude),
            title: "Sentry · Statsig · Telemetry Dir".into(),
            status_badge: "PRESENT".into(),
            severity: ForensicSeverity::Present,
            summary:
                "Local crash/telemetry SDK directories exist; enable opt-outs and DNS/uBlock rules to silence background uploads."
                    .into(),
            evidence: ev,
            remediation: Some(
                "Set DISABLE_ERROR_REPORTING=1 and block statsig/datadog/sentry hosts if undesired."
                    .into(),
            ),
        }
    });

    // 3. Persistent Device & Account IDs — presence check ONLY, always masked as [REDACTED].
    let mut id_evidence: Vec<String> = Vec::new();
    if let Some(h) = &home {
        let claude_json = h.join(".claude.json");
        if let Some(obj) = read_json_object(&claude_json) {
            let watched_keys = [
                "userID",
                "machineID",
                "remoteControlMachineId",
                "cachedStatsigGates",
            ];
            let mut present_keys = Vec::new();
            for k in watched_keys {
                if obj.contains_key(k) {
                    present_keys.push(format!("{k} [REDACTED]"));
                    persistent_ids_found += 1;
                }
            }
            if !present_keys.is_empty() {
                id_evidence.push(format!("~/.claude.json: {}", present_keys.join(", ")));
            }
        }
    }
    if let Some(cdir) = &codex_dir
        && cdir.join("installation_id").exists()
    {
        persistent_ids_found += 1;
        id_evidence.push("~/.codex/installation_id [REDACTED]".into());
    }
    if let Some(adir) = &ag_dir
        && adir.join("installation_id").exists()
    {
        persistent_ids_found += 1;
        id_evidence.push("~/.gemini/antigravity/installation_id [REDACTED]".into());
    }

    findings.push(ForensicFinding {
        id: "persistent-device-ids".into(),
        category: "identity".into(),
        provider: None,
        title: "Persistent Device IDs".into(),
        status_badge: if persistent_ids_found > 0 {
            "PRESENT".into()
        } else {
            "CLEAN".into()
        },
        severity: if persistent_ids_found > 0 {
            ForensicSeverity::Present
        } else {
            ForensicSeverity::Clean
        },
        summary: format!(
            "{persistent_ids_found} persistent device/account identifier key(s) or file(s) exist locally. Values are never read or displayed."
        ),
        evidence: id_evidence,
        remediation: Some(
            "Thread Bell reports presence only — delete cachedStatsigGates or rotate IDs only manually if desired."
                .into(),
        ),
    });

    // 4. Codex local telemetry counts (~/.codex/logs_2.sqlite) — strictly read-only COUNT(*).
    let mut statsig_count: u64 = 0;
    if let Some(cdir) = &codex_dir
        && let Some(con) = open_sqlite_readonly(&cdir.join("logs_2.sqlite"))
    {
        codex_analytics_count = con
            .query_row(
                "SELECT COUNT(*) FROM logs WHERE feedback_log_body LIKE '%analytics-events%'",
                [],
                |r| r.get::<_, i64>(0),
            )
            .unwrap_or(0)
            .max(0) as u64;
        codex_otel_count = con
            .query_row(
                "SELECT COUNT(*) FROM logs WHERE target LIKE 'codex_otel%'",
                [],
                |r| r.get::<_, i64>(0),
            )
            .unwrap_or(0)
            .max(0) as u64;
        statsig_count = con
            .query_row(
                "SELECT COUNT(*) FROM logs WHERE feedback_log_body LIKE '%statsig%'",
                [],
                |r| r.get::<_, i64>(0),
            )
            .unwrap_or(0)
            .max(0) as u64;
    }

    let codex_total = codex_analytics_count + codex_otel_count + statsig_count;
    findings.push(if codex_total > 0 {
        ForensicFinding {
            id: "codex-telemetry".into(),
            category: "telemetry".into(),
            provider: Some(Provider::Codex),
            title: "Codex Analytics & OTEL".into(),
            status_badge: "ACTIVE".into(),
            severity: ForensicSeverity::Present,
            summary: format!(
                "Detected {codex_analytics_count} analytics-events, {codex_otel_count} codex_otel, and {statsig_count} statsig row(s) in ~/.codex/logs_2.sqlite."
            ),
            evidence: vec![
                format!("analytics-events rows: {codex_analytics_count}"),
                format!("codex_otel rows: {codex_otel_count}"),
                format!("statsig rows: {statsig_count}"),
            ],
            remediation: Some(
                "Live 2xx analytics-events calls are now logged in the Live Beacon Log instead of dropped silently."
                    .into(),
            ),
        }
    } else {
        ForensicFinding {
            id: "codex-telemetry".into(),
            category: "telemetry".into(),
            provider: Some(Provider::Codex),
            title: "Codex Analytics & OTEL".into(),
            status_badge: "CLEAN".into(),
            severity: ForensicSeverity::Clean,
            summary: "No analytics-events, codex_otel, or statsig rows found in local Codex logs."
                .into(),
            evidence: Vec::new(),
            remediation: None,
        }
    });

    // 5. Antigravity local presence/telemetry files.
    let mut ag_presence = 0usize;
    let mut ag_id_present = false;
    if let Some(adir) = &ag_dir {
        ag_id_present = adir.join("installation_id").exists();
        if let Ok(entries) = fs::read_dir(adir.join("presence")) {
            ag_presence = entries.flatten().count();
        }
    }
    findings.push(ForensicFinding {
        id: "antigravity-local".into(),
        category: "identity".into(),
        provider: Some(Provider::Antigravity),
        title: "Antigravity Local State".into(),
        status_badge: if ag_id_present { "INFO" } else { "CLEAN" }.into(),
        severity: ForensicSeverity::Info,
        summary: format!(
            "installation_id: {}, active presence lock files: {ag_presence}.",
            if ag_id_present {
                "present [REDACTED]"
            } else {
                "not found"
            }
        ),
        evidence: vec![format!(
            "~/.gemini/antigravity/presence/: {ag_presence} file(s)"
        )],
        remediation: None,
    });

    ForensicAudit {
        scanned_at: Some(now),
        os_label: os_label(),
        active_trackers_count: usize::from(!umber_finch_clean),
        beacons_today: 0,
        total_beacons: codex_analytics_count,
        opt_outs_set,
        opt_outs_total,
        persistent_ids_found,
        umber_finch_clean,
        codex_analytics_count,
        codex_otel_count,
        findings,
        opt_out_checks,
        recent_beacons: Vec::new(),
        blocklist_rules: default_blocklist_rules(),
        claude_opt_out_snippet: claude_opt_out_snippet(),
    }
}
