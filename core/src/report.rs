//! Generates a clean, zero-secret Markdown diagnostic / stall incident report for any thread.

use crate::forensics::{ForensicAudit, ForensicSeverity};
use crate::messages::format_duration;
use crate::model::ThreadSummary;
use crate::sanitize::redact_secrets;
use chrono::{DateTime, Utc};

pub fn render_thread_report(thread: &ThreadSummary, now: DateTime<Utc>) -> String {
    let mut out = String::new();
    let silence = (now - thread.last_event_at).num_seconds().max(0);

    out.push_str(&format!(
        "# Thread Bell Diagnostic Report — {}\n\n",
        thread.provider.name()
    ));
    out.push_str(&format!("- **Generated**: {}\n", now.to_rfc3339()));
    out.push_str(&format!("- **Thread ID**: `{}`\n", thread.thread_id));
    out.push_str(&format!("- **Title**: {}\n", redact_secrets(&thread.title)));
    out.push_str(&format!(
        "- **Model**: {}\n",
        thread.model.as_deref().unwrap_or("unknown")
    ));
    out.push_str(&format!(
        "- **Verdict**: **{}** (phase: `{}`)\n",
        thread.verdict,
        thread.phase.label()
    ));
    out.push_str(&format!(
        "- **Silence**: {} (warn {}s / stuck {}s)\n",
        format_duration(silence),
        thread.warn_threshold_secs,
        thread.stuck_threshold_secs
    ));
    if let Some(tr) = &thread.transport {
        out.push_str(&format!("- **Transport**: `{}`\n", tr));
    }
    if let Some(cwd) = &thread.cwd {
        out.push_str(&format!("- **Workspace**: `{}`\n", redact_secrets(cwd)));
    }
    if let Some(diag) = &thread.stuck_diagnosis {
        out.push_str(&format!(
            "\n## Root-Cause Diagnosis\n- **Category**: `{}`\n- **Summary**: {}\n- **Detail**: {}\n",
            diag.category,
            diag.summary,
            redact_secrets(&diag.detail)
        ));
        if let Some(bid) = &diag.blocker_thread_id {
            out.push_str(&format!("- **Blocker Thread**: `{bid}`\n"));
        }
    }

    // Latency summary
    out.push_str("\n## Performance & Cost\n");
    if !thread.latency_history_ms.is_empty() {
        let mut s = thread.latency_history_ms.clone();
        s.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let min = s.first().copied().unwrap_or(0.0);
        let max = s.last().copied().unwrap_or(0.0);
        let med = s[s.len() / 2];
        out.push_str(&format!(
            "- **Latency (ms)**: min `{min:.0}` · median `{med:.0}` · max `{max:.0}` ({} samples)\n",
            s.len()
        ));
    }
    if let Some(tps) = thread.avg_tok_per_sec {
        out.push_str(&format!("- **Avg throughput**: `{tps:.1} tok/s`\n"));
    }
    if let Some(pct) = thread.cache_hit_pct {
        out.push_str(&format!("- **Cache hit rate**: `{pct:.1}%`\n"));
    }
    if thread.total_cost_usd > 0.0 || thread.total_cache_savings_usd > 0.0 {
        out.push_str(&format!(
            "- **Estimated spend**: `${:.4}` · **Cache savings**: `${:.4}`\n",
            thread.total_cost_usd, thread.total_cache_savings_usd
        ));
    }

    // Subagents
    if thread.parent_thread_id.is_some() || !thread.child_thread_ids.is_empty() {
        out.push_str("\n## Subagent Hierarchy\n");
        if let Some(pid) = &thread.parent_thread_id {
            out.push_str(&format!("- Parent: `{pid}`\n"));
        }
        for cid in &thread.child_thread_ids {
            out.push_str(&format!("- Child: `{cid}`\n"));
        }
    }

    // Global Pulse correlation
    if let Some(gc) = &thread.global_context {
        out.push_str("\n## Global Pulse (NerfCheck)\n");
        out.push_str(&format!(
            "- **Status**: `{}` ({:.1}× calm baseline)\n- **Upstream likely**: {}\n- **Summary**: {}\n",
            gc.status,
            gc.calm_multiplier,
            if gc.likely_upstream { "yes" } else { "no" },
            redact_secrets(&gc.summary)
        ));
    }

    // Hidden Context & Token-Burn
    if thread.token_burn.is_some() || !thread.hidden_injections.is_empty() {
        out.push_str("\n## Hidden Context & Interference\n");
        if let Some(burn) = &thread.token_burn {
            out.push_str(&format!(
                "- **Token-Burn Warning ({})**: {} (~{} tok)\n",
                burn.severity,
                redact_secrets(&burn.reason),
                burn.est_wasted_tokens
            ));
        }
        for g in thread.hidden_injections.iter().take(8) {
            out.push_str(&format!(
                "- `{}` ({}, {}) ×{} · ~{} est. tokens\n",
                g.kind, g.source, g.severity, g.count, g.est_tokens
            ));
        }
    }

    // Recent sanitized responses
    out.push_str("\n## Latest Sanitized Responses (up to 5)\n");
    for rec in thread.recent_responses.iter().take(5) {
        let model = rec
            .response_model
            .as_deref()
            .or(rec.request_model.as_deref())
            .unwrap_or("—");
        out.push_str(&format!(
            "\n### {} · `{}` · {}\n",
            rec.timestamp.to_rfc3339(),
            model,
            rec.status_badge
        ));
        if let Some(rid) = &rec.request_id {
            out.push_str(&format!("- Request ID: `{rid}`\n"));
        }
        if let Some(ms) = rec.timing.primary_ms() {
            out.push_str(&format!("- Latency: `{ms:.1} ms`\n"));
        }
        if !rec.anomalies.is_empty() {
            out.push_str(&format!("- Anomalies: {}\n", rec.anomalies.join("; ")));
        }
        if !rec.headers.is_empty() {
            out.push_str("- Sanitized Headers:\n");
            for (k, v) in &rec.headers {
                if k.starts_with("x-codex-")
                    || k.starts_with("x-oai-")
                    || k.starts_with("anthropic-")
                    || k == "server-timing"
                    || k == "cf-cache-status"
                    || k == "retry-after"
                {
                    out.push_str(&format!("  - `{k}`: `{}`\n", redact_secrets(v)));
                }
            }
        }
    }

    out.push_str(
        "\n---\n*Generated locally by Thread Bell — sensitive headers, tokens, and prompt bodies stripped.*\n",
    );
    out
}

pub fn render_forensic_report(audit: &ForensicAudit, host: &str, now: DateTime<Utc>) -> String {
    let mut out = String::new();
    let scanned = audit
        .scanned_at
        .map(|d| d.to_rfc3339())
        .unwrap_or_else(|| "not yet scanned".into());

    out.push_str("# Thread Bell Local Forensic Privacy Audit\n\n");
    out.push_str(&format!("- **Host**: `{}`\n", redact_secrets(host)));
    out.push_str(&format!("- **Environment**: {}\n", audit.os_label));
    out.push_str(&format!("- **Generated**: {}\n", now.to_rfc3339()));
    out.push_str(&format!("- **Last scan**: {scanned}\n"));
    out.push_str(&format!(
        "- **Active trackers**: {}\n",
        audit.active_trackers_count
    ));
    out.push_str(&format!(
        "- **Telemetry beacons**: {} today / {} tracked\n",
        audit.beacons_today, audit.total_beacons
    ));
    out.push_str(&format!(
        "- **Codex telemetry rows**: analytics-events={} · codex_otel={}\n",
        audit.codex_analytics_count, audit.codex_otel_count
    ));
    out.push_str(&format!(
        "- **Claude Code opt-outs**: {} / {} set\n",
        audit.opt_outs_set, audit.opt_outs_total
    ));
    out.push_str(&format!(
        "- **Persistent device IDs present**: {} ([REDACTED])\n",
        audit.persistent_ids_found
    ));
    out.push_str(&format!(
        "- **Umber Finch**: {}\n",
        if audit.umber_finch_clean {
            "CLEAN (0 hits)"
        } else {
            "FOUND"
        }
    ));

    out.push_str("\n## Local Machine Scan Results\n");
    if audit.findings.is_empty() {
        out.push_str("\n_No findings recorded yet._\n");
    } else {
        for f in &audit.findings {
            let sev = match f.severity {
                ForensicSeverity::Clean => "CLEAN",
                ForensicSeverity::Info => "INFO",
                ForensicSeverity::Present => "PRESENT",
                ForensicSeverity::Warning => "WARNING",
                ForensicSeverity::ActiveTracker => "ACTIVE TRACKER",
            };
            out.push_str(&format!(
                "\n### {} — [{} / {}]\n{}\n",
                f.title,
                f.status_badge,
                sev,
                redact_secrets(&f.summary)
            ));
            for ev in &f.evidence {
                out.push_str(&format!("- `{}`\n", redact_secrets(ev)));
            }
            if let Some(rem) = &f.remediation {
                out.push_str(&format!("- Remediation: {}\n", redact_secrets(rem)));
            }
        }
    }

    out.push_str("\n## Claude Code Opt-Out Checklist (`~/.claude/settings.json`)\n");
    for c in &audit.opt_out_checks {
        let mark = if c.is_set { "x" } else { " " };
        out.push_str(&format!(
            "- [{}] `{}` = `\"{}\"` — {}\n",
            mark, c.key, c.recommended_value, c.description
        ));
    }

    out.push_str("\n### Recommended `~/.claude/settings.json` snippet\n```json\n");
    out.push_str(&audit.claude_opt_out_snippet);
    out.push_str("\n```\n");

    out.push_str("\n## Recent Captured Beacons (query strings stripped)\n");
    if audit.recent_beacons.is_empty() {
        out.push_str("\n_No live or historical beacons captured yet._\n");
    } else {
        for b in audit.recent_beacons.iter().take(25) {
            let status = b
                .status_code
                .map(|c| format!("HTTP {c}"))
                .unwrap_or_else(|| "—".into());
            let cloak = if b.cloaked_first_party {
                " [CLOAKED]"
            } else {
                ""
            };
            out.push_str(&format!(
                "- {} · **{}**{} · `{}{}` · {} params · {} · source=`{}`\n",
                b.timestamp.to_rfc3339(),
                b.tracker_name,
                cloak,
                b.host,
                b.path,
                b.param_count,
                status,
                b.source
            ));
        }
    }

    out.push_str("\n## Brave Shields / uBlock / DNS Blocklist\n```text\n");
    for rule in &audit.blocklist_rules {
        out.push_str(rule);
        out.push('\n');
    }
    out.push_str("```\n");

    out.push_str(
        "\n---\n*Generated locally in read-only mode by Thread Bell — no cookies, IDs, or query values are read or stored.*\n",
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Provider, ResponseRecord, TimingBreakdown, UsageStats};
    use std::collections::BTreeMap;

    #[test]
    fn report_includes_diagnosis_and_strips_secrets() {
        let now: DateTime<Utc> = "2026-12-31T08:00:00Z".parse().unwrap();
        let mut t = ThreadSummary::new(Provider::Codex, "tid-report-1".into(), now);
        t.title = "Investigate Bearer super-secret-tok".into();
        t.verdict = "LIKELY STUCK".into();
        t.latency_history_ms = vec![400.0, 900.0, 1200.0];
        t.recent_responses.push(ResponseRecord {
            id: "r1".into(),
            provider: Provider::Codex,
            thread_id: "tid-report-1".into(),
            turn_id: None,
            response_id: None,
            request_id: Some("req_123".into()),
            timestamp: now,
            request_model: Some("gpt-6.3-astra".into()),
            response_model: Some("gpt-6.3-astra".into()),
            status_badge: "Final answer".into(),
            matched_by: "websocket_timing".into(),
            connection_reused: Some(true),
            request_start_ms: None,
            timing: TimingBreakdown::default(),
            usage: UsageStats::default(),
            headers: BTreeMap::from([("x-codex-safety-buffering-enabled".into(), "true".into())]),
            rows: Vec::new(),
            anomalies: vec!["Latency spike".into()],
            diff: None,
            cost: None,
            sanitized_json: serde_json::json!({}),
        });
        let md = render_thread_report(&t, now);
        assert!(md.contains("tid-report-1"));
        assert!(md.contains("x-codex-safety-buffering-enabled"));
        assert!(md.contains("[REDACTED]"));
        assert!(!md.contains("super-secret-tok"));
    }

    #[test]
    fn forensic_report_renders_all_sections_without_pii() {
        use crate::forensics::{BeaconEvent, ForensicFinding, OptOutCheck};
        let now: DateTime<Utc> = "2026-12-31T08:00:00Z".parse().unwrap();
        let mut audit = ForensicAudit {
            scanned_at: Some(now),
            os_label: "WINDOWS DESKTOP · PII REDACTED".into(),
            active_trackers_count: 1,
            beacons_today: 1,
            total_beacons: 1,
            opt_outs_set: 0,
            opt_outs_total: 5,
            persistent_ids_found: 2,
            umber_finch_clean: true,
            codex_analytics_count: 50,
            codex_otel_count: 140,
            ..Default::default()
        };
        audit.findings.push(ForensicFinding {
            id: "uf".into(),
            category: "fingerprinting".into(),
            provider: Some(Provider::Claude),
            title: "Umber Finch".into(),
            status_badge: "CLEAN".into(),
            severity: ForensicSeverity::Clean,
            summary: "Zero umber-finch files found.".into(),
            evidence: vec!["userID [REDACTED]".into()],
            remediation: None,
        });
        audit.opt_out_checks.push(OptOutCheck {
            provider: Provider::Claude,
            config_path: "~/.claude/settings.json".into(),
            key: "DISABLE_TELEMETRY".into(),
            is_set: false,
            recommended_value: "1".into(),
            description: "Disable telemetry events".into(),
        });
        audit.recent_beacons.push(BeaconEvent {
            id: "b1".into(),
            timestamp: now,
            provider: Some(Provider::Claude),
            host: "s-cdn.anthropic.com".into(),
            path: "/images/b.gif".into(),
            tracker_name: "Sift + FingerprintJS (cloaked)".into(),
            category: "fingerprinting".into(),
            status_code: Some(200),
            param_count: 78,
            cloaked_first_party: true,
            source: "self_test".into(),
        });
        let md = render_forensic_report(&audit, "ERIC-PC", now);
        assert!(md.contains("Thread Bell Local Forensic Privacy Audit"));
        assert!(md.contains("Umber Finch"));
        assert!(md.contains("DISABLE_TELEMETRY"));
        assert!(md.contains("s-cdn.anthropic.com/images/b.gif"));
        assert!(md.contains("78 params"));
        assert!(md.contains("||s-cdn.anthropic.com^"));
        assert!(md.contains("[REDACTED]"));
    }
}
