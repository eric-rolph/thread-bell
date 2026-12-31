//! Global Pulse — read-only NerfCheck integration for "is it just me?" stall correlation.
//!
//! Fetches zero-key anonymous JSON from `https://www.nerfcheck.com/api/status` and
//! `https://www.nerfcheck.com/api/v1/probes`. Never sends any local user data, thread
//! metadata, or credentials upstream.

use crate::model::Provider;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const NERFCHECK_STATUS_URL: &str = "https://www.nerfcheck.com/api/status";
pub const NERFCHECK_PROBES_URL: &str = "https://www.nerfcheck.com/api/v1/probes";

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PulseBucket {
    pub ts: i64,
    pub label: String,
    pub count: f64,
    pub calm_baseline: f64,
    pub ratio: f64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PulseEntry {
    pub id: String,
    pub kind: String,
    pub name: String,
    pub short_name: String,
    pub provider_slug: String,
    pub status: String,
    pub phase: String,
    pub status_reason: String,
    pub calm_multiplier: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub drift_24h_pct: Option<i64>,
    pub hours_above_calm: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peak_hours_ago: Option<u32>,
    pub reports_1h: u64,
    pub reports_24h: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub top_symptom: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub top_symptom_pct: Option<u32>,
    pub calm_band_ceiling: f64,
    pub spike_band_ceiling: f64,
    pub url: String,
    pub hourly: Vec<PulseBucket>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct EdgeProbe {
    pub id: String,
    pub label: String,
    pub provider_slug: String,
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_http_status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_latency_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub median_24h_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub p95_latency_24h_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latency_multiplier: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uptime_24h_pct: Option<f64>,
    pub component_summary: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct GlobalPulse {
    pub enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fetched_at: Option<DateTime<Utc>>,
    pub source: String,
    pub attribution: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    pub elevated_count: usize,
    pub spike_count: usize,
    pub models: Vec<PulseEntry>,
    pub tools: Vec<PulseEntry>,
    pub probes: Vec<EdgeProbe>,
}

impl Default for GlobalPulse {
    fn default() -> Self {
        Self {
            enabled: true,
            fetched_at: None,
            source: "https://www.nerfcheck.com".into(),
            attribution: "Data by NerfCheck (nerfcheck.com)".into(),
            last_error: None,
            elevated_count: 0,
            spike_count: 0,
            models: Vec::new(),
            tools: Vec::new(),
            probes: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ThreadGlobalContext {
    pub entry_id: String,
    pub name: String,
    pub status: String,
    pub calm_multiplier: f64,
    pub summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub edge_probe_label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub edge_state: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub edge_p95_ms: Option<f64>,
    pub likely_upstream: bool,
}

pub fn is_elevated_status(status: &str) -> bool {
    matches!(
        status.trim().to_ascii_uppercase().as_str(),
        "NERF_SPIKE" | "ELEVATED" | "DEGRADED" | "OUTAGE" | "RECOVERING"
    )
}

pub fn is_spike_status(status: &str) -> bool {
    matches!(
        status.trim().to_ascii_uppercase().as_str(),
        "NERF_SPIKE" | "OUTAGE"
    )
}

/// Parses `GET https://www.nerfcheck.com/api/status`, splitting `tools` into `(models, harnesses)`
/// and compressing 96 fifteen-minute buckets into 24 smooth hourly points.
pub fn parse_nerfcheck_status_json(
    raw: &str,
) -> Result<(Vec<PulseEntry>, Vec<PulseEntry>), String> {
    let root: Value = serde_json::from_str(raw).map_err(|e| format!("status JSON parse: {e}"))?;
    let arr = root
        .get("tools")
        .and_then(Value::as_array)
        .ok_or_else(|| "missing `tools` array".to_string())?;

    let mut models = Vec::new();
    let mut tools = Vec::new();

    for item in arr {
        let id = item
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if id.is_empty() {
            continue;
        }
        let kind = item
            .get("kind")
            .and_then(Value::as_str)
            .unwrap_or("tool")
            .to_string();
        let name = item
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or(&id)
            .to_string();
        let short_name = item
            .get("shortName")
            .and_then(Value::as_str)
            .unwrap_or(&name)
            .to_string();
        let provider_slug = item
            .get("provider")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        let status = item
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("NORMAL")
            .to_ascii_uppercase();
        let phase = item
            .get("phase")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let status_reason = item
            .get("statusReason")
            .and_then(Value::as_str)
            .or_else(|| item.get("phaseSummary").and_then(Value::as_str))
            .unwrap_or("")
            .to_string();
        let calm_multiplier = item
            .get("calmMultiplier")
            .and_then(Value::as_f64)
            .unwrap_or(0.0);
        let drift_24h_pct = item.get("drift24hPct").and_then(Value::as_i64);
        let hours_above_calm = item
            .get("hoursAboveCalm")
            .and_then(Value::as_u64)
            .unwrap_or(0) as u32;
        let peak_hours_ago = item
            .get("peakHoursAgo")
            .and_then(Value::as_u64)
            .map(|v| v as u32);
        let reports_1h = item.get("reports1h").and_then(Value::as_u64).unwrap_or(0);
        let reports_24h = item.get("reports24h").and_then(Value::as_u64).unwrap_or(0);
        let top_sym_obj = item.get("topSymptom").and_then(Value::as_object);
        let top_symptom = top_sym_obj
            .and_then(|m| m.get("label"))
            .and_then(Value::as_str)
            .map(str::to_string);
        let top_symptom_pct = top_sym_obj
            .and_then(|m| m.get("sharePct"))
            .and_then(Value::as_u64)
            .map(|v| v as u32);
        let calm_band_ceiling = item
            .get("calmBandCeiling")
            .and_then(Value::as_f64)
            .filter(|v| v.is_finite() && *v > 0.0)
            .unwrap_or(1.3);
        let spike_band_ceiling = item
            .get("spikeBandCeiling")
            .and_then(Value::as_f64)
            .filter(|v| v.is_finite() && *v > 0.0)
            .unwrap_or(2.2);
        let share_path = item.get("sharePath").and_then(Value::as_str).unwrap_or("");
        let url = if share_path.starts_with('/') {
            format!("https://www.nerfcheck.com{share_path}")
        } else {
            "https://www.nerfcheck.com".into()
        };

        let hourly = aggregate_buckets(item.get("buckets24h").and_then(Value::as_array));

        let entry = PulseEntry {
            id,
            kind: kind.clone(),
            name,
            short_name,
            provider_slug,
            status,
            phase,
            status_reason,
            calm_multiplier: (calm_multiplier * 100.0).round() / 100.0,
            drift_24h_pct,
            hours_above_calm,
            peak_hours_ago,
            reports_1h,
            reports_24h,
            top_symptom,
            top_symptom_pct,
            calm_band_ceiling,
            spike_band_ceiling,
            url,
            hourly,
        };
        if kind == "model" {
            models.push(entry);
        } else {
            tools.push(entry);
        }
    }

    Ok((models, tools))
}

fn aggregate_buckets(raw: Option<&Vec<Value>>) -> Vec<PulseBucket> {
    let Some(buckets) = raw else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(buckets.len().div_ceil(4));
    for chunk in buckets.chunks(4) {
        let Some(last) = chunk.last() else {
            continue;
        };
        let count_sum: f64 = chunk
            .iter()
            .filter_map(|b| b.get("count").and_then(Value::as_f64))
            .sum();
        let baseline_sum: f64 = chunk
            .iter()
            .filter_map(|b| b.get("calmBaseline").and_then(Value::as_f64))
            .sum();
        let ratio = if baseline_sum > 0.05 {
            count_sum / baseline_sum
        } else if count_sum > 0.0 {
            count_sum
        } else {
            0.0
        };
        out.push(PulseBucket {
            ts: last.get("ts").and_then(Value::as_i64).unwrap_or(0),
            label: last
                .get("label")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            count: (count_sum * 10.0).round() / 10.0,
            calm_baseline: (baseline_sum * 100.0).round() / 100.0,
            ratio: (ratio * 100.0).round() / 100.0,
        });
    }
    out
}

/// Parses `GET https://www.nerfcheck.com/api/v1/probes`.
pub fn parse_nerfcheck_probes_json(raw: &str) -> Result<Vec<EdgeProbe>, String> {
    let root: Value = serde_json::from_str(raw).map_err(|e| format!("probes JSON parse: {e}"))?;
    let arr = root
        .get("probes")
        .and_then(Value::as_array)
        .ok_or_else(|| "missing `probes` array".to_string())?;

    let mut out = Vec::with_capacity(arr.len());
    for p in arr {
        let id = p
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if id.is_empty() {
            continue;
        }
        out.push(EdgeProbe {
            id: id.clone(),
            label: p
                .get("label")
                .and_then(Value::as_str)
                .unwrap_or(&id)
                .to_string(),
            provider_slug: p
                .get("provider")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase(),
            state: p
                .get("state")
                .and_then(Value::as_str)
                .unwrap_or("UNKNOWN")
                .to_ascii_uppercase(),
            latest_http_status: p
                .get("latestHttpStatus")
                .and_then(Value::as_u64)
                .map(|v| v as u16),
            latest_latency_ms: p.get("latestLatencyMs").and_then(Value::as_f64),
            median_24h_ms: p.get("median24hMs").and_then(Value::as_f64),
            p95_latency_24h_ms: p.get("p95Latency24hMs").and_then(Value::as_f64),
            latency_multiplier: p.get("latencyMultiplier").and_then(Value::as_f64),
            uptime_24h_pct: p.get("uptime24hPct").and_then(Value::as_f64),
            component_summary: p
                .get("componentSummary")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
        });
    }
    Ok(out)
}

/// Maps a local thread's `(provider, model)` to the best matching NerfCheck entry and API edge probe.
pub fn match_thread_to_pulse(
    provider: Provider,
    model: Option<&str>,
    pulse: &GlobalPulse,
) -> Option<ThreadGlobalContext> {
    if !pulse.enabled || (pulse.models.is_empty() && pulse.tools.is_empty()) {
        return None;
    }

    let m_lower = model.unwrap_or("").to_ascii_lowercase();
    let target_model_id: Option<&str> = if m_lower.contains("opus")
        && (m_lower.contains("5.6") || m_lower.contains("5-6"))
    {
        Some("opus-5-6")
    } else if m_lower.contains("sonnet") && (m_lower.contains("5.6") || m_lower.contains("5-6")) {
        Some("sonnet-5-6")
    } else if m_lower.contains("opus") && (m_lower.contains("5.5") || m_lower.contains("5-5")) {
        Some("opus-5-5")
    } else if m_lower.contains("fable") {
        Some("fable-5-2")
    } else if m_lower.contains("gpt-6")
        || m_lower.contains("astra")
        || m_lower.contains("sol")
        || m_lower.contains("gpt-5")
        || m_lower.contains("codex")
    {
        Some("gpt-6-3")
    } else if m_lower.contains("neon") {
        Some("gemini-4-neon")
    } else if m_lower.contains("carbon")
        || m_lower.contains("helium")
        || m_lower.contains("hydrogen")
    {
        Some("gemini-4-carbon")
    } else {
        None
    };

    let fallback_tool_id = match provider {
        Provider::Codex => "chatgpt-codex",
        Provider::Claude => "claude-code",
        Provider::Antigravity => "antigravity",
    };

    let entry = target_model_id
        .and_then(|id| pulse.models.iter().find(|e| e.id == id))
        .or_else(|| pulse.tools.iter().find(|e| e.id == fallback_tool_id))?;

    let probe = match provider {
        Provider::Claude => pulse
            .probes
            .iter()
            .find(|p| p.provider_slug == "anthropic" && p.id.contains("api"))
            .or_else(|| pulse.probes.iter().find(|p| p.provider_slug == "anthropic")),
        Provider::Codex => pulse
            .probes
            .iter()
            .find(|p| p.provider_slug == "openai" && p.id.contains("api"))
            .or_else(|| pulse.probes.iter().find(|p| p.provider_slug == "openai")),
        Provider::Antigravity => pulse
            .probes
            .iter()
            .find(|p| p.provider_slug == "google" && p.id.contains("api"))
            .or_else(|| pulse.probes.iter().find(|p| p.provider_slug == "google")),
    };

    let probe_unhealthy = probe.is_some_and(|p| p.state != "HEALTHY");
    let likely_upstream = is_elevated_status(&entry.status) || probe_unhealthy;

    let status_lbl = entry.status.replace('_', " ");
    let mut summary = format!(
        "{} · {} ({:.1}× calm)",
        entry.short_name, status_lbl, entry.calm_multiplier
    );
    if let Some(p) = probe {
        if let Some(p95) = p.p95_latency_24h_ms {
            summary.push_str(&format!(" · {} {} (p95 {:.0}ms)", p.label, p.state, p95));
        } else {
            summary.push_str(&format!(" · {} {}", p.label, p.state));
        }
    }

    Some(ThreadGlobalContext {
        entry_id: entry.id.clone(),
        name: entry.name.clone(),
        status: entry.status.clone(),
        calm_multiplier: entry.calm_multiplier,
        summary,
        edge_probe_label: probe.map(|p| p.label.clone()),
        edge_state: probe.map(|p| p.state.clone()),
        edge_p95_ms: probe.and_then(|p| p.p95_latency_24h_ms),
        likely_upstream,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_status_json() -> &'static str {
        r#"{
            "tools": [
                {
                    "id": "opus-5-6",
                    "kind": "model",
                    "name": "Claude Opus 5.6",
                    "shortName": "Opus 5.6",
                    "provider": "anthropic",
                    "status": "NERF_SPIKE",
                    "phase": "sustained_nerf",
                    "statusReason": "Sustained surge over 24h",
                    "calmMultiplier": 8.89,
                    "drift24hPct": -9,
                    "hoursAboveCalm": 4,
                    "peakHoursAgo": 7,
                    "reports1h": 1,
                    "reports24h": 41,
                    "calmBandCeiling": 1.3,
                    "spikeBandCeiling": 2.2,
                    "sharePath": "/is-opus-5-6-nerfed",
                    "topSymptom": { "label": "Dumbed Down", "sharePct": 40 },
                    "buckets24h": [
                        { "ts": 1, "label": "00:00", "count": 1, "calmBaseline": 0.5 },
                        { "ts": 2, "label": "00:15", "count": 2, "calmBaseline": 0.5 },
                        { "ts": 3, "label": "00:30", "count": 1, "calmBaseline": 0.5 },
                        { "ts": 4, "label": "00:45", "count": 0, "calmBaseline": 0.5 },
                        { "ts": 5, "label": "01:00", "count": 3, "calmBaseline": 0.5 },
                        { "ts": 6, "label": "01:15", "count": 1, "calmBaseline": 0.5 },
                        { "ts": 7, "label": "01:30", "count": 0, "calmBaseline": 0.5 },
                        { "ts": 8, "label": "01:45", "count": 2, "calmBaseline": 0.5 }
                    ]
                },
                {
                    "id": "gpt-6-3",
                    "kind": "model",
                    "name": "GPT-6.3 Astra",
                    "shortName": "GPT-6.3",
                    "provider": "openai",
                    "status": "NORMAL",
                    "calmMultiplier": 0.12,
                    "reports1h": 0,
                    "reports24h": 10,
                    "sharePath": "/is-gpt-6-3-nerfed",
                    "buckets24h": []
                },
                {
                    "id": "gemini-4-neon",
                    "kind": "model",
                    "name": "Gemini 4 Neon",
                    "shortName": "Gemini 4 Neon",
                    "provider": "google",
                    "status": "ELEVATED",
                    "calmMultiplier": 1.8,
                    "reports1h": 1,
                    "reports24h": 16,
                    "sharePath": "/is-gemini-4-neon-nerfed",
                    "buckets24h": []
                },
                {
                    "id": "chatgpt-codex",
                    "kind": "tool",
                    "name": "ChatGPT Codex",
                    "shortName": "Codex",
                    "provider": "openai",
                    "status": "NORMAL",
                    "calmMultiplier": 0.21,
                    "reports1h": 0,
                    "reports24h": 21,
                    "buckets24h": []
                }
            ]
        }"#
    }

    fn sample_probes_json() -> &'static str {
        r#"{
            "probes": [
                {
                    "id": "anthropic_api",
                    "label": "Anthropic API Edge",
                    "provider": "anthropic",
                    "state": "HEALTHY",
                    "latestHttpStatus": 401,
                    "latestLatencyMs": 165,
                    "median24hMs": 113,
                    "p95Latency24hMs": 180,
                    "latencyMultiplier": 1.46,
                    "uptime24hPct": 100,
                    "componentSummary": "Gateway reachable (HTTP 401)"
                },
                {
                    "id": "openai_api",
                    "label": "OpenAI API Edge",
                    "provider": "openai",
                    "state": "LATENCY_SPIKE",
                    "latestHttpStatus": 401,
                    "latestLatencyMs": 540,
                    "median24hMs": 120,
                    "p95Latency24hMs": 520,
                    "latencyMultiplier": 4.5,
                    "uptime24hPct": 99.1,
                    "componentSummary": "Elevated latency"
                }
            ]
        }"#
    }

    #[test]
    fn parses_status_and_aggregates_buckets_4_to_1() {
        let (models, tools) = parse_nerfcheck_status_json(sample_status_json()).unwrap();
        assert_eq!(models.len(), 3);
        assert_eq!(tools.len(), 1);
        let opus = &models[0];
        assert_eq!(opus.id, "opus-5-6");
        assert_eq!(opus.hourly.len(), 2);
        assert_eq!(opus.hourly[0].label, "00:45");
        assert_eq!(opus.hourly[0].count, 4.0);
        assert_eq!(opus.hourly[0].calm_baseline, 2.0);
        assert_eq!(opus.hourly[0].ratio, 2.0);
        assert_eq!(opus.hourly[1].ratio, 3.0);
        assert_eq!(opus.top_symptom.as_deref(), Some("Dumbed Down"));
        assert_eq!(opus.url, "https://www.nerfcheck.com/is-opus-5-6-nerfed");
    }

    #[test]
    fn parses_probes_and_matches_threads() {
        let (models, tools) = parse_nerfcheck_status_json(sample_status_json()).unwrap();
        let probes = parse_nerfcheck_probes_json(sample_probes_json()).unwrap();
        let pulse = GlobalPulse {
            enabled: true,
            models,
            tools,
            probes,
            ..Default::default()
        };

        let claude_ctx =
            match_thread_to_pulse(Provider::Claude, Some("claude-opus-5-6"), &pulse).unwrap();
        assert_eq!(claude_ctx.entry_id, "opus-5-6");
        assert!(claude_ctx.likely_upstream);
        assert!(claude_ctx.summary.contains("NERF SPIKE"));

        let codex_ctx =
            match_thread_to_pulse(Provider::Codex, Some("gpt-6.3-astra"), &pulse).unwrap();
        assert_eq!(codex_ctx.entry_id, "gpt-6-3");
        // Probe is LATENCY_SPIKE so likely_upstream should be true even though model is NORMAL.
        assert!(codex_ctx.likely_upstream);
        assert_eq!(codex_ctx.edge_state.as_deref(), Some("LATENCY_SPIKE"));

        let ag_ctx =
            match_thread_to_pulse(Provider::Antigravity, Some("gemini-4-neon-high"), &pulse)
                .unwrap();
        assert_eq!(ag_ctx.entry_id, "gemini-4-neon");
        assert!(ag_ctx.likely_upstream);
    }
}
