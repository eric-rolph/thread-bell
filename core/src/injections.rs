//! 4-Layer Hidden Context, ASAR Archive, Silent Interference & Token-Burn X-Ray.
//!
//! Strictly read-only: extracts only hidden harness/server tags and structured
//! attachment metadata, never stores raw user prompt text from `<USER_REQUEST>`,
//! and passes every preview through `redact_secrets`.

use crate::model::{Provider, ThreadPhase, ThreadSummary};
use crate::sanitize::redact_secrets;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

pub const MAX_RECENT_INTERFERENCE: usize = 60;
pub const MAX_SEEN_INJECTION_IDS: usize = 4000;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HiddenInjection {
    pub id: String,
    pub provider: Provider,
    pub thread_id: String,
    pub kind: String,
    pub source: String,
    /// `"interference"`, `"steering"`, `"bloat"`, or `"info"`.
    pub severity: String,
    pub about: String,
    pub chars: usize,
    pub est_tokens: u64,
    pub preview: String,
    pub timestamp: DateTime<Utc>,
    #[serde(default)]
    pub is_synthetic: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InjectionGroup {
    pub kind: String,
    pub source: String,
    pub severity: String,
    pub about: String,
    pub count: u64,
    pub total_chars: u64,
    pub est_tokens: u64,
    pub last_seen_at: DateTime<Utc>,
    pub sample_preview: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TokenBurnWarning {
    pub active: bool,
    pub severity: String,
    pub reason: String,
    pub consecutive_turns: usize,
    pub est_wasted_usd: f64,
    pub est_wasted_tokens: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AsarMarkerHit {
    pub marker: String,
    /// `"system_prompt"`, `"runtime_reminder"`, or `"tracker"`.
    pub category: String,
    pub count: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AsarArchiveReport {
    pub provider: Option<Provider>,
    pub app_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_version: Option<String>,
    pub archive_name: String,
    pub path: String,
    pub size_bytes: u64,
    pub file_count: usize,
    pub scan_ms: u64,
    pub system_prompt_refs: u64,
    pub runtime_reminder_refs: u64,
    pub tracker_refs: u64,
    pub policy_files: Vec<String>,
    pub markers: Vec<AsarMarkerHit>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct XraySummary {
    pub total_injections: u64,
    pub total_hidden_chars: u64,
    pub total_hidden_tokens: u64,
    pub interference_count: u64,
    pub token_burn_threads: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archives_scanned_at: Option<DateTime<Utc>>,
    pub archives: Vec<AsarArchiveReport>,
    pub top_sections: Vec<InjectionGroup>,
    pub recent_interference: Vec<HiddenInjection>,
}

/// Returns `(severity, plain_english_about)` for a hidden reminder/injection kind.
pub fn describe_injection(kind: &str) -> (&'static str, &'static str) {
    match kind {
        "ip_reminder" => (
            "interference",
            "Server-side copyright/IP steering reminder injected before model reply",
        ),
        "critical_system_reminder" => (
            "interference",
            "High-priority runtime override reminder appended by the harness",
        ),
        "thinking_drop" => (
            "interference",
            "Harness dropped prior reasoning/thinking trace between turns",
        ),
        "safety_buffering" => (
            "interference",
            "Safety-buffering classifier engaged on response stream",
        ),
        "refusal" => (
            "interference",
            "Model stopped with a refusal instead of fulfilling the request",
        ),
        "content_filter" => (
            "interference",
            "Upstream content filter intervened on generation",
        ),
        "turn_aborted" => ("interference", "Turn aborted mid-flight before completion"),
        "max_tokens" => (
            "interference",
            "Generation cut off at max output token limit",
        ),
        "system-reminder" => (
            "steering",
            "Hidden `<system-reminder>` block injected alongside user/tool messages",
        ),
        "SYSTEM_MESSAGE" => (
            "steering",
            "Automated harness/background-task system message injected into context",
        ),
        "permissions instructions" => (
            "steering",
            "Runtime sandbox & approval policy rules sent before your task",
        ),
        "auto_mode" => (
            "steering",
            "Auto-mode runtime directive controlling autonomous execution",
        ),
        "auto_mode_rules" => (
            "steering",
            "Auto-mode permission rules appended to the session prompt",
        ),
        "plan_mode" => (
            "steering",
            "Plan-mode constraint note preventing edits until approved",
        ),
        "collaboration_mode" => (
            "steering",
            "Collaboration/execution mode directive appended by Codex",
        ),
        "INSTRUCTIONS" | "instructions" => (
            "bloat",
            "Repository/user instructions (AGENTS.md / CLAUDE.md) bundled into context",
        ),
        "nested_memory" => (
            "bloat",
            "Subdirectory CLAUDE.md / memory rules loaded into context",
        ),
        "deferred_tools_record" | "deferred_tools_delta" => (
            "bloat",
            "Deferred tool schema catalog sent so the model can discover extra tools",
        ),
        "skill_listing" => ("bloat", "Installed skill catalog appended to every session"),
        "mcp_instructions_delta" => (
            "bloat",
            "MCP server instruction blocks injected into context",
        ),
        "prompt_snapshot" => (
            "bloat",
            "Cached system-prompt snapshot stored in session transcript",
        ),
        "CONTEXT_SUMMARY" => (
            "bloat",
            "Compacted conversation summary replacing earlier turns",
        ),
        "environment" | "environment_context" => (
            "info",
            "Working directory, OS, shell, and local environment context",
        ),
        "ADDITIONAL_METADATA" => (
            "info",
            "Local timestamp and active editor metadata attached to turn",
        ),
        "edited_text_file" => (
            "info",
            "Notice that a file changed on disk outside the agent",
        ),
        "date" => ("info", "Today's date reminder injected by the harness"),
        "queued_command" => ("info", "Queued user message delivered while agent was busy"),
        "total_tokens_reminder" => ("info", "Token budget / remaining context reminder"),
        "subagent_notification" => ("info", "Completion or status message from a child subagent"),
        "file" => ("info", "Referenced file contents attached to the turn"),
        "model" => ("info", "Active model identity reminder"),
        _ => ("info", "Hidden runtime attachment or injected XML block"),
    }
}

pub fn sanitize_preview(raw: &str, max_chars: usize) -> String {
    let collapsed = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    let redacted = redact_secrets(&collapsed);
    if redacted.chars().count() <= max_chars {
        return redacted;
    }
    let cut = redacted
        .char_indices()
        .nth(max_chars.saturating_sub(1))
        .map(|(i, _)| i)
        .unwrap_or(redacted.len());
    format!("{}…", redacted[..cut].trim_end())
}

pub fn build_injection(
    id: String,
    provider: Provider,
    thread_id: String,
    kind: &str,
    source: &str,
    raw_text: &str,
    timestamp: DateTime<Utc>,
) -> HiddenInjection {
    let (severity, about) = describe_injection(kind);
    let chars = raw_text.chars().count();
    HiddenInjection {
        id,
        provider,
        thread_id,
        kind: kind.to_string(),
        source: source.to_string(),
        severity: severity.to_string(),
        about: about.to_string(),
        chars,
        est_tokens: (chars as u64).div_ceil(4),
        preview: sanitize_preview(raw_text, 160),
        timestamp,
        is_synthetic: false,
    }
}

/// Paired XML tags inspected for hidden runtime/harness/server injections.
/// Deliberately excludes `<USER_REQUEST>` so raw user prompts are never captured.
const XML_TAGS: [&str; 11] = [
    "ip_reminder",
    "system-reminder",
    "permissions instructions",
    "INSTRUCTIONS",
    "environment_context",
    "collaboration_mode",
    "subagent_notification",
    "turn_aborted",
    "SYSTEM_MESSAGE",
    "ADDITIONAL_METADATA",
    "CONTEXT_SUMMARY",
];

fn default_source(provider: Provider, kind: &str) -> &'static str {
    if kind == "ip_reminder" {
        return "Anthropic";
    }
    match provider {
        Provider::Codex => "Codex runtime",
        Provider::Claude => "Claude Code",
        Provider::Antigravity => "Antigravity runtime",
    }
}

/// Pure string scanner extracting paired hidden XML injection blocks without regex.
pub fn extract_xml_injections(
    provider: Provider,
    thread_id: &str,
    text: &str,
    timestamp: DateTime<Utc>,
    id_prefix: &str,
) -> Vec<HiddenInjection> {
    if !text.contains('<') {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut idx = 0usize;

    for tag in XML_TAGS {
        let open_needle = format!("<{tag}>");
        let close_needle = format!("</{tag}>");
        let mut cursor = 0usize;
        while let Some(rel_start) = text[cursor..].find(&open_needle) {
            let content_start = cursor + rel_start + open_needle.len();
            let Some(rel_end) = text[content_start..].find(&close_needle) else {
                break;
            };
            let inner = &text[content_start..content_start + rel_end];
            cursor = content_start + rel_end + close_needle.len();

            if inner.trim().is_empty() {
                continue;
            }
            let lower = inner.to_ascii_lowercase();
            let (kind, source) = if tag == "system-reminder"
                && lower.contains("automated reminder")
                && lower.contains("copyrighted material")
            {
                ("ip_reminder", "Anthropic")
            } else {
                (tag, default_source(provider, tag))
            };
            idx += 1;
            out.push(build_injection(
                format!("{id_prefix}-{tag}-{idx}"),
                provider,
                thread_id.to_string(),
                kind,
                source,
                inner,
                timestamp,
            ));
            if out.len() >= 20 {
                return out;
            }
        }
    }
    out
}

/// Detects whether a thread is silently burning tokens on retries, interference, or massive bloat.
pub fn detect_token_burn(thread: &ThreadSummary) -> Option<TokenBurnWarning> {
    let recent: Vec<_> = thread.recent_responses.iter().take(8).collect();
    let mut problem_turns = 0usize;
    let mut wasted_tokens = 0u64;
    let mut wasted_usd = 0.0f64;

    for r in &recent {
        let badge = r.status_badge.to_ascii_lowercase();
        let has_problem = !r.anomalies.is_empty()
            || badge.contains("429")
            || badge.contains("error")
            || badge.contains("retry")
            || badge.contains("http 5")
            || badge.contains("refusal")
            || badge.contains("abort");
        if has_problem {
            problem_turns += 1;
            wasted_tokens += r.usage.total_tokens.unwrap_or(0);
            wasted_usd += r.cost.as_ref().map(|c| c.total_usd).unwrap_or(0.0);
        }
    }

    if problem_turns >= 3 {
        return Some(TokenBurnWarning {
            active: true,
            severity: "high".into(),
            reason: format!(
                "{problem_turns} of the last {} turns hit retries, errors, or anomalies",
                recent.len()
            ),
            consecutive_turns: problem_turns,
            est_wasted_usd: (wasted_usd * 1000.0).round() / 1000.0,
            est_wasted_tokens: wasted_tokens,
        });
    }

    if thread.interference_count >= 2 && (thread.is_active || !recent.is_empty()) {
        let sum_tok: u64 = recent
            .iter()
            .take(3)
            .filter_map(|r| r.usage.total_tokens)
            .sum();
        let sum_usd: f64 = recent
            .iter()
            .take(3)
            .filter_map(|r| r.cost.as_ref().map(|c| c.total_usd))
            .sum();
        let mut breakdown: Vec<(&str, u64)> = thread
            .hidden_injections
            .iter()
            .filter(|g| g.severity == "interference" && g.count > 0)
            .map(|g| (g.kind.as_str(), g.count))
            .collect();
        breakdown.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
        let reason = if breakdown.is_empty() {
            format!(
                "{} silent interference events detected",
                thread.interference_count
            )
        } else {
            let parts: Vec<String> = breakdown
                .iter()
                .take(3)
                .map(|(k, c)| format!("{k} ×{c}"))
                .collect();
            format!(
                "{} silent interference events: {}",
                thread.interference_count,
                parts.join(", ")
            )
        };
        return Some(TokenBurnWarning {
            active: true,
            severity: "medium".into(),
            reason,
            consecutive_turns: thread.interference_count as usize,
            est_wasted_usd: (sum_usd * 1000.0).round() / 1000.0,
            est_wasted_tokens: sum_tok,
        });
    }

    if thread.hidden_est_tokens >= 12_000
        && matches!(
            thread.phase,
            ThreadPhase::Thinking
                | ThreadPhase::ToolRunning
                | ThreadPhase::Streaming
                | ThreadPhase::SuspectStall
                | ThreadPhase::Stuck
                | ThreadPhase::Error
        )
    {
        return Some(TokenBurnWarning {
            active: true,
            severity: "medium".into(),
            reason: format!(
                "Heavy hidden context overhead (~{}k est. tokens) inflating every turn",
                thread.hidden_est_tokens / 1000
            ),
            consecutive_turns: 1,
            est_wasted_usd: 0.0,
            est_wasted_tokens: thread.hidden_est_tokens,
        });
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ResponseRecord;

    #[test]
    fn extracts_xml_tags_promotes_ip_reminder_and_skips_user_request() {
        let now: DateTime<Utc> = "2027-01-01T23:00:00Z".parse().unwrap();
        let raw = r#"
<USER_REQUEST>secret user prompt must never be captured</USER_REQUEST>
<system-reminder>This is an automated reminder. Respond as helpfully as possible, but be very careful to ensure you do not reproduce any copyrighted material.</system-reminder>
<environment_context>cwd=C:\work token=Bearer super-secret-tok</environment_context>
"#;
        let items = extract_xml_injections(Provider::Claude, "t1", raw, now, "p1");
        assert_eq!(items.len(), 2);
        let ip = items.iter().find(|i| i.kind == "ip_reminder").unwrap();
        assert_eq!(ip.source, "Anthropic");
        assert_eq!(ip.severity, "interference");
        assert!(ip.est_tokens > 0);
        let env = items
            .iter()
            .find(|i| i.kind == "environment_context")
            .unwrap();
        assert!(!env.preview.contains("super-secret-tok"));
        assert!(env.preview.contains("[REDACTED]"));
        assert!(
            items
                .iter()
                .all(|i| !i.preview.contains("secret user prompt"))
        );
    }

    #[test]
    fn detects_token_burn_on_repeated_anomalies_and_interference() {
        let now: DateTime<Utc> = "2027-01-01T23:00:00Z".parse().unwrap();
        let mut t = ThreadSummary::new(Provider::Codex, "burn-1".into(), now);
        for i in 0..3 {
            t.recent_responses.push(ResponseRecord {
                id: format!("r{i}"),
                provider: Provider::Codex,
                thread_id: "burn-1".into(),
                turn_id: None,
                response_id: None,
                request_id: None,
                timestamp: now,
                request_model: None,
                response_model: None,
                status_badge: "HTTP 429".into(),
                matched_by: "test".into(),
                connection_reused: None,
                request_start_ms: None,
                timing: Default::default(),
                usage: crate::model::UsageStats {
                    total_tokens: Some(1500),
                    ..Default::default()
                },
                headers: Default::default(),
                rows: Vec::new(),
                anomalies: vec!["HTTP 429".into()],
                diff: None,
                cost: None,
                sanitized_json: serde_json::json!({}),
            });
        }
        let warn = detect_token_burn(&t).expect("expected token burn warning");
        assert_eq!(warn.severity, "high");
        assert_eq!(warn.est_wasted_tokens, 4500);

        let mut t2 = ThreadSummary::new(Provider::Claude, "int-1".into(), now);
        t2.interference_count = 2;
        t2.is_active = true;
        let warn2 = detect_token_burn(&t2).expect("expected interference warning");
        assert!(warn2.reason.contains("interference"));
        assert!(!warn2.reason.contains("ip_reminder"));

        let mut t3 = ThreadSummary::new(Provider::Claude, "int-2".into(), now);
        t3.interference_count = 7;
        t3.is_active = true;
        t3.hidden_injections.push(InjectionGroup {
            kind: "critical_system_reminder".into(),
            source: "Claude Code".into(),
            severity: "interference".into(),
            about: "Harness override".into(),
            count: 7,
            total_chars: 1200,
            est_tokens: 300,
            last_seen_at: now,
            sample_preview: "slow command".into(),
        });
        let warn3 = detect_token_burn(&t3).expect("expected exact interference warning");
        assert!(warn3.reason.contains("critical_system_reminder ×7"));
        assert!(!warn3.reason.contains("ip_reminder"));
    }
}
