//! Wire-level metadata ingestion parser (for the built-in Observer proxy and optional mitmproxy bridge).

use crate::model::{MetadataRow, Provider, ResponseRecord, TimingBreakdown, UsageStats};
use crate::parsers::from_unix_millis;
use crate::sanitize::{parse_server_timing, redact_secrets, sanitize_headers};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;

/// A single aggregated safety_buffering or SSE/WS event count row.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct EventFlagCount {
    pub event: String,
    #[serde(default)]
    pub flag: String,
    pub value: Value,
    pub count: u64,
}

/// Sanitized wire payload posted by the local Wire Observer or `scripts/mitm_wire_bridge.py`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct WireIngestPayload {
    pub provider: String,
    #[serde(default)]
    pub thread_id: Option<String>,
    #[serde(default)]
    pub turn_id: Option<String>,
    #[serde(default)]
    pub response_id: Option<String>,
    #[serde(default)]
    pub request_id: Option<String>,
    #[serde(default)]
    pub request_model: Option<String>,
    #[serde(default)]
    pub response_model: Option<String>,
    #[serde(default)]
    pub matched_by: Option<String>,
    #[serde(default)]
    pub status_badge: Option<String>,
    #[serde(default)]
    pub status_code: Option<u16>,
    #[serde(default)]
    pub connection_reused: Option<bool>,
    #[serde(default)]
    pub request_start_ms: Option<i64>,
    #[serde(default)]
    pub timing: Option<TimingBreakdown>,
    #[serde(default)]
    pub usage: Option<UsageStats>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub event_counts: Vec<EventFlagCount>,
    #[serde(default)]
    pub header_association: Option<String>,
    #[serde(default)]
    pub extra: BTreeMap<String, Value>,
}

/// Converts a `WireIngestPayload` into a sanitized `ResponseRecord` matching the screenshot layout.
pub fn parse_wire_payload(payload: WireIngestPayload, seq: u64) -> ResponseRecord {
    let provider = Provider::parse(&payload.provider).unwrap_or(Provider::Codex);
    let headers = sanitize_headers(payload.headers.iter());
    let now = payload
        .request_start_ms
        .and_then(from_unix_millis)
        .unwrap_or_else(Utc::now);

    let mut timing = payload.timing.clone().unwrap_or_default();
    let mut rows = Vec::new();

    // 1. Highlighted provider response headers first (matches screenshot order).
    for (k, v) in &headers {
        let val_type = if v == "true" || v == "false" {
            "boolean"
        } else {
            "string"
        };
        let display_val = if val_type == "string" {
            format!("\"{v}\"")
        } else {
            v.clone()
        };
        if k.starts_with("x-codex-")
            || k.starts_with("x-oai-")
            || k.starts_with("x-ratelimit-")
            || k.starts_with("anthropic-")
            || k.starts_with("x-goog-")
            || k == "request-id"
            || k == "cf-cache-status"
            || k == "retry-after"
        {
            rows.push(MetadataRow::new(
                k.clone(),
                display_val,
                val_type,
                None,
                "header",
            ));
        }
    }

    if let Some(st) = headers.get("server-timing") {
        let (parsed, mut t_rows) = parse_server_timing(st);
        if timing.server_timing_total_ms.is_none() {
            timing.server_timing_total_ms = parsed.server_timing_total_ms;
        }
        if timing.pre_inference_ms.is_none() {
            timing.pre_inference_ms = parsed.pre_inference_ms;
        }
        rows.append(&mut t_rows);
    }

    if let Some(assoc) = &payload.header_association {
        rows.push(MetadataRow::new(
            "Header association",
            redact_secrets(assoc),
            "note",
            None,
            "meta",
        ));
    } else if !headers.is_empty() && !payload.event_counts.is_empty() {
        rows.push(MetadataRow::new(
            "Header association",
            "Adjacent metadata and creation events",
            "note",
            None,
            "meta",
        ));
    }

    // 2. Aggregated WebSocket / SSE event counts (`safety_buffering · response.output_text.delta | false boolean × 223`).
    for ec in &payload.event_counts {
        let key = if ec.flag.is_empty() {
            ec.event.clone()
        } else {
            format!("{} · {}", ec.flag, ec.event)
        };
        let (val_str, val_type) = match &ec.value {
            Value::Bool(b) => (b.to_string(), "boolean"),
            Value::Number(n) => (n.to_string(), "number"),
            Value::String(s) => (redact_secrets(s), "string"),
            Value::Null => ("null".into(), "null"),
            other => (redact_secrets(&other.to_string()), "json"),
        };
        rows.push(MetadataRow::new(
            key,
            val_str,
            val_type,
            Some(ec.count),
            "stream",
        ));
    }

    // 3. Timing rows
    if let Some(ms) = timing.server_timing_total_ms {
        rows.push(MetadataRow::new(
            "timing.server_timing_total_ms",
            format!("{ms:.3} ms"),
            "duration",
            None,
            "timing",
        ));
    }
    if let Some(ms) = timing.pre_inference_ms {
        rows.push(MetadataRow::new(
            "timing.pre_inference_ms",
            format!("{ms:.3} ms"),
            "duration",
            None,
            "timing",
        ));
    }
    if let Some(ms) = timing.ttft_ms {
        rows.push(MetadataRow::new(
            "timing.ttft_ms",
            format!("{ms:.1} ms"),
            "duration",
            None,
            "timing",
        ));
    }
    if let Some(ms) = timing.total_ms {
        rows.push(MetadataRow::new(
            "timing.total_ms",
            format!("{ms:.1} ms"),
            "duration",
            None,
            "timing",
        ));
    }

    // 4. IDs
    let request_id = payload.request_id.clone().or_else(|| {
        headers
            .get("x-oai-request-id")
            .or_else(|| headers.get("request-id"))
            .cloned()
    });
    if let Some(rid) = &payload.response_id {
        rows.push(MetadataRow::new("Response ID", rid, "id", None, "id"));
    }
    if let Some(tid) = &payload.thread_id {
        rows.push(MetadataRow::new("Thread ID", tid, "id", None, "id"));
    }
    if let Some(turn_id) = &payload.turn_id {
        rows.push(MetadataRow::new("Turn ID", turn_id, "id", None, "id"));
    }
    if let Some(req_id) = &request_id {
        rows.push(MetadataRow::new("Request ID", req_id, "id", None, "id"));
    }

    // 5. Usage
    let usage = payload.usage.clone().unwrap_or_default();
    if let Some(pct) = usage.cache_hit_pct() {
        rows.push(MetadataRow::new(
            "cache_hit_pct",
            format!("{pct:.1}%"),
            "percent",
            None,
            "cache",
        ));
    }

    let badge = payload
        .status_badge
        .clone()
        .unwrap_or_else(|| match payload.status_code {
            Some(429) => "Rate limited".into(),
            Some(c) if c >= 400 => format!("HTTP {c}"),
            _ => "Final answer".into(),
        });
    let matched_by = payload
        .matched_by
        .clone()
        .unwrap_or_else(|| "websocket_timing".into());
    let thread_id = payload
        .thread_id
        .clone()
        .unwrap_or_else(|| "unmatched".into());

    let sanitized_json = json!({
        "thread_id": payload.thread_id,
        "turn_id": payload.turn_id,
        "response_id": payload.response_id,
        "request_id": request_id,
        "matched_by": matched_by,
        "request_model": payload.request_model,
        "response_model": payload.response_model,
        "connection_reused": payload.connection_reused,
        "request_start_ms": payload.request_start_ms.unwrap_or_else(|| now.timestamp_millis()),
        "status_code": payload.status_code,
        "timing": timing,
        "usage": usage,
        "headers": headers,
        "event_counts": payload.event_counts,
        "extra": payload.extra,
    });

    ResponseRecord {
        id: format!("wire-{}-{seq}", now.timestamp_millis()),
        provider,
        thread_id,
        turn_id: payload.turn_id,
        response_id: payload.response_id,
        request_id,
        timestamp: now,
        request_model: payload.request_model,
        response_model: payload.response_model,
        status_badge: badge,
        matched_by,
        connection_reused: payload.connection_reused,
        request_start_ms: Some(
            payload
                .request_start_ms
                .unwrap_or_else(|| now.timestamp_millis()),
        ),
        timing,
        usage,
        headers,
        rows,
        anomalies: Vec::new(),
        diff: None,
        cost: None,
        sanitized_json,
    }
}

/// Accumulates streaming SSE / WebSocket JSON frame metadata without retaining response text.
#[derive(Default)]
pub struct StreamFrameAccumulator {
    pub response_id: Option<String>,
    pub request_model: Option<String>,
    pub response_model: Option<String>,
    pub thread_id: Option<String>,
    pub turn_id: Option<String>,
    pub usage: UsageStats,
    pub event_counts: BTreeMap<(String, String, String), (Value, u64)>,
    pub last_event_type: Option<String>,
}

impl StreamFrameAccumulator {
    pub fn observe_json_frame(&mut self, v: &Value) {
        let ev_type = v
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("event")
            .to_string();
        self.last_event_type = Some(ev_type.clone());

        if let Some(resp) = v.get("response") {
            if let Some(id) = resp.get("id").and_then(Value::as_str) {
                self.response_id = Some(id.to_string());
            }
            if let Some(m) = resp.get("model").and_then(Value::as_str) {
                self.response_model = Some(m.to_string());
            }
            if let Some(sb) = resp.get("safety_buffering") {
                self.bump("safety_buffering", &ev_type, sb.clone());
            }
            if let Some(u) = resp.get("usage") {
                self.capture_usage(u);
            }
        }
        if let Some(sb) = v.get("safety_buffering") {
            self.bump("safety_buffering", &ev_type, sb.clone());
        } else if ev_type.starts_with("response.") {
            // Mirror OpenAI Responses event tracking.
            self.bump("", &ev_type, Value::Bool(true));
        }
        if let Some(m) = v.get("model").and_then(Value::as_str) {
            self.response_model.get_or_insert_with(|| m.to_string());
        }
        if let Some(msg) = v.get("message") {
            if let Some(id) = msg.get("id").and_then(Value::as_str) {
                self.response_id.get_or_insert_with(|| id.to_string());
            }
            if let Some(m) = msg.get("model").and_then(Value::as_str) {
                self.response_model.get_or_insert_with(|| m.to_string());
            }
            if let Some(u) = msg.get("usage") {
                self.capture_usage(u);
            }
        }
        if let Some(u) = v.get("usage") {
            self.capture_usage(u);
        }
        if let Some(u) = v.get("usageMetadata") {
            self.usage.input_tokens = u.get("promptTokenCount").and_then(Value::as_u64);
            self.usage.output_tokens = u.get("candidatesTokenCount").and_then(Value::as_u64);
            self.usage.cached_input_tokens =
                u.get("cachedContentTokenCount").and_then(Value::as_u64);
            self.usage.total_tokens = u.get("totalTokenCount").and_then(Value::as_u64);
        }
    }

    fn bump(&mut self, flag: &str, event: &str, val: Value) {
        let key = (flag.to_string(), event.to_string(), val.to_string());
        let entry = self.event_counts.entry(key).or_insert((val, 0));
        entry.1 = entry.1.saturating_add(1);
    }

    fn capture_usage(&mut self, u: &Value) {
        if let Some(n) = u.get("input_tokens").and_then(Value::as_u64) {
            self.usage.input_tokens = Some(n);
        }
        if let Some(n) = u.get("output_tokens").and_then(Value::as_u64) {
            self.usage.output_tokens = Some(n);
        }
        if let Some(n) = u.get("total_tokens").and_then(Value::as_u64) {
            self.usage.total_tokens = Some(n);
        }
        if let Some(n) = u
            .get("cache_read_input_tokens")
            .or_else(|| {
                u.get("input_tokens_details")
                    .and_then(|d| d.get("cached_tokens"))
            })
            .and_then(Value::as_u64)
        {
            self.usage.cached_input_tokens = Some(n);
        }
        if let Some(n) = u.get("cache_creation_input_tokens").and_then(Value::as_u64) {
            self.usage.cache_write_tokens = Some(n);
        }
        if let Some(n) = u
            .get("output_tokens_details")
            .and_then(|d| {
                d.get("reasoning_tokens")
                    .or_else(|| d.get("thinking_tokens"))
            })
            .and_then(Value::as_u64)
        {
            self.usage.reasoning_tokens = Some(n);
        }
    }

    pub fn into_counts(&self) -> Vec<EventFlagCount> {
        self.event_counts
            .iter()
            .map(|((flag, event, _), (value, count))| EventFlagCount {
                event: event.clone(),
                flag: flag.clone(),
                value: value.clone(),
                count: *count,
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aggregates_safety_buffering_and_sanitizes_headers() {
        let mut acc = StreamFrameAccumulator::default();
        acc.observe_json_frame(&json!({"type": "response.created", "response": {"id": "resp_1", "model": "gpt-6.2-sol", "safety_buffering": false}}));
        for _ in 0..5 {
            acc.observe_json_frame(
                &json!({"type": "response.output_text.delta", "safety_buffering": false}),
            );
        }
        let mut headers = BTreeMap::new();
        headers.insert("x-codex-safety-buffering-enabled".into(), "true".into());
        headers.insert("Authorization".into(), "Bearer supersecret".into());
        headers.insert(
            "Server-Timing".into(),
            "total;dur=3648.712, pre_inference;dur=48.808".into(),
        );
        let payload = WireIngestPayload {
            provider: "codex".into(),
            thread_id: Some("01a2ca3d-eda7-76e2-b427-19c700e3f563".into()),
            turn_id: Some("turn_1".into()),
            response_id: acc.response_id.clone(),
            response_model: acc.response_model.clone(),
            connection_reused: Some(true),
            headers,
            event_counts: acc.into_counts(),
            ..Default::default()
        };
        let rec = parse_wire_payload(payload, 1);
        assert!(!rec.headers.contains_key("authorization"));
        assert_eq!(rec.timing.server_timing_total_ms, Some(3648.712));
        assert!(rec.rows.iter().any(
            |r| r.key == "safety_buffering · response.output_text.delta" && r.count == Some(5)
        ));
    }
}
