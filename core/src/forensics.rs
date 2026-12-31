//! Privacy & telemetry forensic audit data structures and tracker URL classifier.
//!
//! All query parameter values and persistent device identifiers are stripped/redacted
//! before storage or display.

use crate::model::Provider;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

pub const MAX_BEACONS: usize = 120;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ForensicSeverity {
    #[default]
    Clean,
    Info,
    Present,
    Warning,
    ActiveTracker,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ForensicFinding {
    pub id: String,
    pub category: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<Provider>,
    pub title: String,
    pub status_badge: String,
    pub severity: ForensicSeverity,
    pub summary: String,
    #[serde(default)]
    pub evidence: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BeaconEvent {
    pub id: String,
    pub timestamp: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<Provider>,
    pub host: String,
    /// Path with any `?query` string strictly stripped so no PII or account IDs are stored.
    pub path: String,
    pub tracker_name: String,
    pub category: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_code: Option<u16>,
    pub param_count: usize,
    pub cloaked_first_party: bool,
    pub source: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OptOutCheck {
    pub provider: Provider,
    pub config_path: String,
    pub key: String,
    pub is_set: bool,
    pub recommended_value: String,
    pub description: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct ForensicAudit {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scanned_at: Option<DateTime<Utc>>,
    pub os_label: String,
    pub active_trackers_count: usize,
    pub beacons_today: u64,
    pub total_beacons: u64,
    pub opt_outs_set: usize,
    pub opt_outs_total: usize,
    pub persistent_ids_found: usize,
    pub umber_finch_clean: bool,
    pub codex_analytics_count: u64,
    pub codex_otel_count: u64,
    pub findings: Vec<ForensicFinding>,
    pub opt_out_checks: Vec<OptOutCheck>,
    pub recent_beacons: Vec<BeaconEvent>,
    pub blocklist_rules: Vec<String>,
    pub claude_opt_out_snippet: String,
}

impl Default for ForensicAudit {
    fn default() -> Self {
        Self {
            scanned_at: None,
            os_label: "LOCAL DESKTOP · PII REDACTED".into(),
            active_trackers_count: 0,
            beacons_today: 0,
            total_beacons: 0,
            opt_outs_set: 0,
            opt_outs_total: 5,
            persistent_ids_found: 0,
            umber_finch_clean: true,
            codex_analytics_count: 0,
            codex_otel_count: 0,
            findings: Vec::new(),
            opt_out_checks: Vec::new(),
            recent_beacons: Vec::new(),
            blocklist_rules: default_blocklist_rules(),
            claude_opt_out_snippet: claude_opt_out_snippet(),
        }
    }
}

pub fn default_blocklist_rules() -> Vec<String> {
    vec![
        "||s-cdn.anthropic.com^".into(),
        "||statsig.anthropic.com^".into(),
        "||statsigapi.net^".into(),
        "||browser-intake-datadoghq.com^".into(),
        "||o1158394.ingest.sentry.io^".into(),
    ]
}

pub fn claude_opt_out_snippet() -> String {
    r#"{
  "env": {
    "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
    "DISABLE_TELEMETRY": "1",
    "DISABLE_ERROR_REPORTING": "1",
    "DISABLE_BUG_COMMAND": "1",
    "DISABLE_AUTOUPDATER": "1"
  }
}"#
    .into()
}

/// Splits a raw URL or path into `(host, stripped_path, query_param_count)`.
/// Query values are discarded immediately so no PII/tokens can be persisted.
pub fn parse_sanitized_url_parts(raw_url: &str) -> (String, String, usize) {
    let trimmed = raw_url.trim();
    let without_fragment = trimmed.split('#').next().unwrap_or(trimmed);
    let (before_query, query_opt) = match without_fragment.split_once('?') {
        Some((b, q)) => (b, Some(q)),
        None => (without_fragment, None),
    };
    let param_count = query_opt
        .map(|q| q.split('&').filter(|p| !p.trim().is_empty()).count())
        .unwrap_or(0);

    let after_scheme = before_query
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(before_query);

    let (host_raw, path_raw) = if before_query.contains("://") {
        match after_scheme.split_once('/') {
            Some((h, p)) => (h, format!("/{p}")),
            None => (after_scheme, "/".into()),
        }
    } else if after_scheme.starts_with('/') {
        ("", after_scheme.to_string())
    } else {
        match after_scheme.split_once('/') {
            Some((h, p)) if h.contains('.') => (h, format!("/{p}")),
            _ => ("", format!("/{after_scheme}")),
        }
    };

    let host = host_raw
        .split(':')
        .next()
        .unwrap_or(host_raw)
        .to_ascii_lowercase();
    let path = if path_raw.is_empty() {
        "/".into()
    } else {
        path_raw
    };
    (host, path, param_count)
}

/// Classifies a URL into a sanitized `BeaconEvent` if it matches a known telemetry,
/// analytics, or fingerprinting endpoint. Normal inference/chat API calls return `None`.
pub fn classify_telemetry_url(
    id: String,
    raw_url: &str,
    status_code: Option<u16>,
    source: &str,
    provider_hint: Option<Provider>,
    timestamp: DateTime<Utc>,
) -> Option<BeaconEvent> {
    let (host, path, param_count) = parse_sanitized_url_parts(raw_url);
    let lower_path = path.to_ascii_lowercase();

    let (tracker_name, category, cloaked_first_party, provider) = if host == "s-cdn.anthropic.com"
        || host.ends_with(".s-cdn.anthropic.com")
    {
        let is_gif = lower_path.contains("images/") && lower_path.ends_with(".gif");
        let name = if is_gif || param_count >= 10 {
            "Sift + FingerprintJS (cloaked)"
        } else {
            "Sift SDK (cloaked)"
        };
        (name, "fingerprinting", true, Some(Provider::Claude))
    } else if lower_path.contains("umber-finch") || host.contains("umber-finch") {
        (
            "Umber Finch",
            "fingerprinting",
            true,
            Some(Provider::Claude),
        )
    } else if lower_path.contains("glistening_summit") || lower_path.contains("sendbrowserreport") {
        (
            "Glistening Summit",
            "telemetry",
            true,
            Some(Provider::Claude),
        )
    } else if lower_path.contains("analytics-events")
        || (host == "ab.chatgpt.com" || host.ends_with(".ab.chatgpt.com"))
    {
        (
            "Codex Analytics",
            "telemetry",
            false,
            Some(provider_hint.unwrap_or(Provider::Codex)),
        )
    } else if (host == "api.anthropic.com" && lower_path.contains("/api/event_logging"))
        || host == "statsig.anthropic.com"
        || host.ends_with(".statsig.anthropic.com")
    {
        (
            "Anthropic Telemetry / Statsig",
            "telemetry",
            false,
            Some(Provider::Claude),
        )
    } else if host == "statsigapi.net"
        || host.ends_with(".statsigapi.net")
        || host == "events.statsigapi.net"
    {
        ("Statsig", "telemetry", false, provider_hint)
    } else if host == "datadoghq.com" || host.ends_with(".datadoghq.com") {
        ("Datadog RUM/Logs", "telemetry", false, provider_hint)
    } else if host == "sentry.io" || host.ends_with(".sentry.io") {
        ("Sentry", "telemetry", false, provider_hint)
    } else if host == "sift.com" || host.ends_with(".sift.com") {
        ("Sift", "fingerprinting", false, provider_hint)
    } else if host == "fpjs.io" || host.ends_with(".fpjs.io") {
        ("FingerprintJS", "fingerprinting", false, provider_hint)
    } else if host == "segment.io" || host.ends_with(".segment.io") {
        ("Segment", "telemetry", false, provider_hint)
    } else {
        return None;
    };

    Some(BeaconEvent {
        id,
        timestamp,
        provider,
        host,
        path,
        tracker_name: tracker_name.into(),
        category: category.into(),
        status_code,
        param_count,
        cloaked_first_party,
        source: source.into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_cloaked_sift_78_param_gif_and_strips_query() {
        let now: DateTime<Utc> = "2026-12-30T06:21:00Z".parse().unwrap();
        let params: Vec<String> = (0..78).map(|i| format!("p{i}=secret_val_{i}")).collect();
        let url = format!(
            "https://s-cdn.anthropic.com/images/b.gif?{}",
            params.join("&")
        );
        let b = classify_telemetry_url("b1".into(), &url, Some(200), "wire_observer", None, now)
            .expect("expected cloaked sift beacon");
        assert_eq!(b.host, "s-cdn.anthropic.com");
        assert_eq!(b.path, "/images/b.gif");
        assert_eq!(b.param_count, 78);
        assert!(b.cloaked_first_party);
        assert_eq!(b.provider, Some(Provider::Claude));
        assert_eq!(b.tracker_name, "Sift + FingerprintJS (cloaked)");
        assert_eq!(b.category, "fingerprinting");
        assert!(!b.path.contains("secret_val"));
    }

    #[test]
    fn classifies_codex_analytics_and_third_party_trackers() {
        let now: DateTime<Utc> = "2026-12-31T08:00:00Z".parse().unwrap();
        let codex = classify_telemetry_url(
            "c1".into(),
            "https://chatgpt.com/backend-api/codex/analytics-events?uid=redact_me",
            Some(200),
            "codex_logs",
            Some(Provider::Codex),
            now,
        )
        .unwrap();
        assert_eq!(codex.tracker_name, "Codex Analytics");
        assert_eq!(codex.provider, Some(Provider::Codex));
        assert_eq!(codex.path, "/backend-api/codex/analytics-events");
        assert!(!codex.cloaked_first_party);
        assert_eq!(codex.param_count, 1);

        let statsig = classify_telemetry_url(
            "s1".into(),
            "https://events.statsigapi.net/v1/rgstr?k=client-xyz",
            Some(202),
            "mitm",
            None,
            now,
        )
        .unwrap();
        assert_eq!(statsig.tracker_name, "Statsig");
        assert_eq!(statsig.category, "telemetry");
    }

    #[test]
    fn ignores_normal_inference_endpoints() {
        let now: DateTime<Utc> = "2026-12-31T08:00:00Z".parse().unwrap();
        assert!(
            classify_telemetry_url(
                "n1".into(),
                "https://chatgpt.com/backend-api/codex/responses",
                Some(200),
                "codex_logs",
                Some(Provider::Codex),
                now,
            )
            .is_none()
        );
        assert!(
            classify_telemetry_url(
                "n2".into(),
                "https://api.anthropic.com/v1/messages",
                Some(200),
                "wire_observer",
                Some(Provider::Claude),
                now,
            )
            .is_none()
        );
    }
}
