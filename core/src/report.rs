//! Generates a clean, zero-secret Markdown diagnostic / stall incident report for any thread.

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
}
