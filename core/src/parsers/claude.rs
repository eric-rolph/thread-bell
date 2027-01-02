//! Parsers for Claude Code session files (`~/.claude/sessions/*.json`) and JSONL transcripts.

use crate::injections::{HiddenInjection, build_injection, extract_xml_injections};
use crate::model::{AlertKind, MetadataRow, Provider, ResponseRecord, TimingBreakdown, UsageStats};
use crate::parsers::{from_unix_millis, parse_timestamp};
use crate::sanitize::redact_secrets;
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use std::collections::BTreeMap;

#[derive(Debug)]
pub struct ClaudeSessionInfo {
    pub pid: Option<u64>,
    pub session_id: String,
    pub cwd: Option<String>,
    pub name: Option<String>,
    pub status: String,
    pub version: Option<String>,
    pub entrypoint: Option<String>,
    pub started_at: Option<DateTime<Utc>>,
    pub updated_at: Option<DateTime<Utc>>,
    pub prompted_at: Option<DateTime<Utc>>,
}

#[derive(Debug)]
pub enum ClaudeEvent {
    Title {
        session_id: String,
        title: String,
    },
    ApiRoute {
        session_id: String,
        provider: String,
        credential: Option<String>,
        timestamp: DateTime<Utc>,
    },
    ApiRequest {
        session_id: String,
        request_id: String,
        model: Option<String>,
        betas: Vec<String>,
        query_source: Option<String>,
        timestamp: DateTime<Utc>,
    },
    ToolStarted {
        session_id: String,
        tool_use_id: Option<String>,
        tool_name: String,
        timestamp: DateTime<Utc>,
    },
    AssistantResponse(Box<ResponseRecord>),
    Injections {
        session_id: String,
        items: Vec<HiddenInjection>,
    },
    Signal {
        session_id: String,
        kind: AlertKind,
        detail: String,
        timestamp: DateTime<Utc>,
    },
}

pub fn parse_claude_session_file(raw: &str) -> Option<ClaudeSessionInfo> {
    let v: Value = serde_json::from_str(raw.trim()).ok()?;
    let session_id = v.get("sessionId").and_then(Value::as_str)?.to_string();
    Some(ClaudeSessionInfo {
        pid: v.get("pid").and_then(Value::as_u64),
        session_id,
        cwd: v.get("cwd").and_then(Value::as_str).map(str::to_string),
        name: v.get("name").and_then(Value::as_str).map(str::to_string),
        status: v
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("idle")
            .to_string(),
        version: v.get("version").and_then(Value::as_str).map(str::to_string),
        entrypoint: v
            .get("entrypoint")
            .and_then(Value::as_str)
            .map(str::to_string),
        started_at: v
            .get("startedAt")
            .and_then(Value::as_i64)
            .and_then(from_unix_millis),
        updated_at: v
            .get("statusUpdatedAt")
            .or_else(|| v.get("updatedAt"))
            .and_then(Value::as_i64)
            .and_then(from_unix_millis),
        prompted_at: v
            .get("promptedAt")
            .and_then(Value::as_i64)
            .and_then(from_unix_millis),
    })
}

pub fn parse_claude_jsonl_line(fallback_session_id: &str, line: &str) -> Option<ClaudeEvent> {
    let v: Value = serde_json::from_str(line.trim()).ok()?;
    let typ = v.get("type").and_then(Value::as_str)?;
    let session_id = v
        .get("sessionId")
        .and_then(Value::as_str)
        .unwrap_or(fallback_session_id)
        .to_string();
    let timestamp = v
        .get("timestamp")
        .and_then(Value::as_str)
        .and_then(parse_timestamp)
        .unwrap_or_else(Utc::now);

    match typ {
        "agent-name" | "custom-title" => {
            let title = v
                .get("agentName")
                .or_else(|| v.get("customTitle"))
                .and_then(Value::as_str)?
                .trim()
                .to_string();
            if title.is_empty() {
                return None;
            }
            Some(ClaudeEvent::Title { session_id, title })
        }
        "api-request-route" => Some(ClaudeEvent::ApiRoute {
            session_id,
            provider: v
                .get("provider")
                .and_then(Value::as_str)
                .unwrap_or("anthropic")
                .to_string(),
            credential: v
                .get("credential")
                .and_then(Value::as_str)
                .map(str::to_string),
            timestamp,
        }),
        "api-request" => {
            let id = v
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or("req")
                .to_string();
            let params = v.get("params");
            let model = params
                .and_then(|p| p.get("model"))
                .and_then(Value::as_str)
                .map(str::to_string);
            let betas = params
                .and_then(|p| p.get("betas"))
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            let query_source = v
                .get("querySource")
                .and_then(Value::as_str)
                .map(str::to_string);
            Some(ClaudeEvent::ApiRequest {
                session_id,
                request_id: id,
                model,
                betas,
                query_source,
                timestamp,
            })
        }
        "call-started" => Some(ClaudeEvent::ToolStarted {
            session_id,
            tool_use_id: v
                .get("toolUseId")
                .and_then(Value::as_str)
                .map(str::to_string),
            tool_name: v
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("tool")
                .to_string(),
            timestamp,
        }),
        "assistant" => {
            let msg = v.get("message")?;
            let resp_model = msg.get("model").and_then(Value::as_str).map(str::to_string);
            let req_model = v
                .get("requestedModel")
                .and_then(Value::as_str)
                .map(str::to_string)
                .or_else(|| resp_model.clone());
            let req_id = v
                .get("requestId")
                .and_then(Value::as_str)
                .map(str::to_string);
            let resp_id = msg.get("id").and_then(Value::as_str).map(str::to_string);
            let stop_reason = msg.get("stop_reason").and_then(Value::as_str);
            let usage_obj = msg.get("usage");

            let input_tokens = usage_obj
                .and_then(|u| u.get("input_tokens"))
                .and_then(Value::as_u64);
            let cache_read = usage_obj
                .and_then(|u| u.get("cache_read_input_tokens"))
                .and_then(Value::as_u64);
            let cache_write = usage_obj
                .and_then(|u| u.get("cache_creation_input_tokens"))
                .and_then(Value::as_u64);
            let output_tokens = usage_obj
                .and_then(|u| u.get("output_tokens"))
                .and_then(Value::as_u64);
            let thinking_tokens = usage_obj
                .and_then(|u| u.get("output_tokens_details"))
                .and_then(|d| d.get("thinking_tokens"))
                .and_then(Value::as_u64);
            let total_tokens = Some(
                input_tokens.unwrap_or(0)
                    + cache_read.unwrap_or(0)
                    + cache_write.unwrap_or(0)
                    + output_tokens.unwrap_or(0),
            );
            let usage = UsageStats {
                input_tokens,
                cached_input_tokens: cache_read,
                cache_write_tokens: cache_write,
                output_tokens,
                reasoning_tokens: thinking_tokens,
                total_tokens,
                context_limit: None,
                auto_compact_limit: None,
            };

            let tool_stream_ms = v.get("toolInputStreamMs").and_then(Value::as_f64);
            let timing = TimingBreakdown {
                tool_stream_ms,
                ..Default::default()
            };

            let service_tier = usage_obj
                .and_then(|u| u.get("service_tier"))
                .and_then(Value::as_str);
            let inference_geo = usage_obj
                .and_then(|u| u.get("inference_geo"))
                .and_then(Value::as_str);
            let speed = usage_obj
                .and_then(|u| u.get("speed"))
                .and_then(Value::as_str);
            let effort = v
                .get("perTurnEffort")
                .or_else(|| v.get("effort"))
                .and_then(Value::as_str);
            let advisor = v.get("advisorModel").and_then(Value::as_str);
            let server_classifier = v.get("serverClassifierRequest").and_then(Value::as_str);
            let stop_details = msg.get("stop_details").filter(|x| !x.is_null());
            let diagnostics = msg.get("diagnostics").filter(|x| !x.is_null());
            let ctx_mgmt = msg.get("context_management").filter(|x| !x.is_null());
            let fallback_credit = usage_obj
                .and_then(|u| u.get("fallback_credit"))
                .filter(|x| !x.is_null());
            let eph_5m = usage_obj
                .and_then(|u| u.get("cache_creation"))
                .and_then(|c| c.get("ephemeral_5m_input_tokens"))
                .and_then(Value::as_u64);
            let eph_1h = usage_obj
                .and_then(|u| u.get("cache_creation"))
                .and_then(|c| c.get("ephemeral_1h_input_tokens"))
                .and_then(Value::as_u64);

            let mut rows = Vec::new();
            let mut anomalies = Vec::new();
            if stop_reason == Some("max_tokens") {
                anomalies.push("Hit max_tokens stop reason".into());
            } else if stop_reason == Some("refusal") {
                anomalies.push("Stop reason: refusal".into());
            } else if stop_reason == Some("model_context_window_exceeded") {
                anomalies.push("Stop reason: context window exceeded".into());
            }
            if fallback_credit.is_some() {
                anomalies.push("Fallback credit active".into());
            }
            if let Some(sr) = stop_reason {
                rows.push(MetadataRow::new("stop_reason", sr, "string", None, "state"));
            }
            if let Some(st) = service_tier {
                rows.push(MetadataRow::new(
                    "service_tier",
                    st,
                    "string",
                    None,
                    "routing",
                ));
            }
            if let Some(geo) = inference_geo {
                rows.push(MetadataRow::new(
                    "inference_geo",
                    geo,
                    "string",
                    None,
                    "routing",
                ));
            }
            if let Some(sp) = speed {
                rows.push(MetadataRow::new("speed", sp, "string", None, "routing"));
            }
            if let Some(ef) = effort {
                rows.push(MetadataRow::new("effort", ef, "string", None, "model"));
            }
            if let Some(ad) = advisor {
                rows.push(MetadataRow::new(
                    "advisorModel",
                    ad,
                    "string",
                    None,
                    "model",
                ));
            }
            if let Some(sc) = server_classifier {
                rows.push(MetadataRow::new(
                    "serverClassifierRequest",
                    sc,
                    "id",
                    None,
                    "routing",
                ));
            }
            if let Some(fc) = fallback_credit {
                rows.push(MetadataRow::new(
                    "usage.fallback_credit",
                    fc.to_string(),
                    "string",
                    None,
                    "routing",
                ));
            }
            if let Some(sd) = stop_details {
                rows.push(MetadataRow::new(
                    "stop_details",
                    redact_secrets(&sd.to_string()),
                    "json",
                    None,
                    "state",
                ));
            }
            if let Some(dg) = diagnostics {
                rows.push(MetadataRow::new(
                    "diagnostics",
                    redact_secrets(&dg.to_string()),
                    "json",
                    None,
                    "meta",
                ));
            }
            if let Some(cm) = ctx_mgmt {
                rows.push(MetadataRow::new(
                    "context_management",
                    redact_secrets(&cm.to_string()),
                    "json",
                    None,
                    "cache",
                ));
            }
            if let Some(v5) = eph_5m.filter(|n| *n > 0) {
                rows.push(MetadataRow::new(
                    "cache_creation.ephemeral_5m",
                    v5.to_string(),
                    "number",
                    None,
                    "cache",
                ));
            }
            if let Some(v1) = eph_1h.filter(|n| *n > 0) {
                rows.push(MetadataRow::new(
                    "cache_creation.ephemeral_1h",
                    v1.to_string(),
                    "number",
                    None,
                    "cache",
                ));
            }
            if let Some(ms) = tool_stream_ms {
                rows.push(MetadataRow::new(
                    "toolInputStreamMs",
                    format!("{ms:.1} ms"),
                    "duration",
                    None,
                    "timing",
                ));
            }
            if let Some(i) = input_tokens {
                rows.push(MetadataRow::new(
                    "usage.input_tokens",
                    i.to_string(),
                    "number",
                    None,
                    "usage",
                ));
            }
            if let Some(c) = cache_read {
                rows.push(MetadataRow::new(
                    "usage.cache_read_input_tokens",
                    c.to_string(),
                    "number",
                    None,
                    "cache",
                ));
            }
            if let Some(cw) = cache_write {
                rows.push(MetadataRow::new(
                    "usage.cache_creation_input_tokens",
                    cw.to_string(),
                    "number",
                    None,
                    "cache",
                ));
            }
            if let Some(o) = output_tokens {
                rows.push(MetadataRow::new(
                    "usage.output_tokens",
                    o.to_string(),
                    "number",
                    None,
                    "usage",
                ));
            }
            if let Some(th) = thinking_tokens {
                rows.push(MetadataRow::new(
                    "usage.thinking_tokens",
                    th.to_string(),
                    "number",
                    None,
                    "usage",
                ));
            }
            if let Some(pct) = usage.cache_hit_pct() {
                rows.push(MetadataRow::new(
                    "cache_hit_pct",
                    format!("{pct:.1}%"),
                    "percent",
                    None,
                    "cache",
                ));
            }
            if let Some(rid) = &req_id {
                rows.push(MetadataRow::new("requestId", rid, "id", None, "id"));
            }
            if let Some(mid) = &resp_id {
                rows.push(MetadataRow::new("message.id", mid, "id", None, "id"));
            }

            let badge = match stop_reason {
                Some("end_turn") => "Final answer",
                Some("tool_use") => "Tool call",
                Some("max_tokens") => "Max tokens",
                Some("refusal") => "Refusal",
                Some(other) => other,
                None => "Streaming",
            }
            .to_string();

            let uuid = v
                .get("uuid")
                .and_then(Value::as_str)
                .map(str::to_string)
                .or_else(|| req_id.clone())
                .unwrap_or_else(|| format!("{}", timestamp.timestamp_millis()));

            let sanitized_json = json!({
                "source": "claude_jsonl",
                "session_id": session_id,
                "request_id": req_id,
                "response_id": resp_id,
                "request_model": req_model,
                "response_model": resp_model,
                "stop_reason": stop_reason,
                "service_tier": service_tier,
                "inference_geo": inference_geo,
                "speed": speed,
                "effort": effort,
                "advisor_model": advisor,
                "server_classifier_request": server_classifier,
                "fallback_credit": fallback_credit,
                "ephemeral_5m_input_tokens": eph_5m,
                "ephemeral_1h_input_tokens": eph_1h,
                "timing": timing,
                "usage": usage,
            });

            Some(ClaudeEvent::AssistantResponse(Box::new(ResponseRecord {
                id: format!("claude-{uuid}"),
                provider: Provider::Claude,
                thread_id: session_id,
                turn_id: req_id.clone(),
                response_id: resp_id,
                request_id: req_id,
                timestamp,
                request_model: req_model,
                response_model: resp_model,
                status_badge: badge,
                matched_by: "claude_jsonl".into(),
                connection_reused: None,
                request_start_ms: Some(timestamp.timestamp_millis()),
                timing,
                usage,
                headers: BTreeMap::new(),
                rows,
                anomalies,
                diff: None,
                cost: None,
                sanitized_json,
            })))
        }
        "attachment" => {
            let att = v.get("attachment")?;
            let att_type = att
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("attachment");
            let raw_str = att
                .get("content")
                .or_else(|| att.get("text"))
                .or_else(|| att.get("reminder"))
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| att.to_string());
            let uuid = v
                .get("uuid")
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| format!("{}", timestamp.timestamp_millis()));
            let item = build_injection(
                format!("claude-att-{uuid}"),
                Provider::Claude,
                session_id.clone(),
                att_type,
                "Claude Code",
                &raw_str,
                timestamp,
            );
            Some(ClaudeEvent::Injections {
                session_id,
                items: vec![item],
            })
        }
        "user" => {
            let msg = v.get("message")?;
            let text = extract_claude_content_text(msg.get("content"));
            if text.is_empty() {
                return None;
            }
            let uuid = v
                .get("uuid")
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| format!("{}", timestamp.timestamp_millis()));
            let items = extract_xml_injections(
                Provider::Claude,
                &session_id,
                &text,
                timestamp,
                &format!("claude-usr-{uuid}"),
            );
            if items.is_empty() {
                None
            } else {
                Some(ClaudeEvent::Injections { session_id, items })
            }
        }
        "system" => {
            let subtype = v.get("subtype").and_then(Value::as_str).unwrap_or("");
            let level = v.get("level").and_then(Value::as_str).unwrap_or("");
            let stop_reason = v.get("stopReason").and_then(Value::as_str).unwrap_or("");
            let combined = format!("{subtype} {stop_reason}").to_ascii_lowercase();
            if combined.contains("rate_limit") || combined.contains("429") {
                Some(ClaudeEvent::Signal {
                    session_id,
                    kind: AlertKind::RateLimited,
                    detail: redact_secrets(&format!(
                        "Claude system event: {subtype} {stop_reason}"
                    )),
                    timestamp,
                })
            } else if level == "error" || combined.contains("api_error") {
                Some(ClaudeEvent::Signal {
                    session_id,
                    kind: AlertKind::Error,
                    detail: redact_secrets(&format!("Claude error: {subtype} {stop_reason}")),
                    timestamp,
                })
            } else {
                let text = v
                    .get("content")
                    .or_else(|| v.get("message").and_then(|m| m.get("content")))
                    .map(|c| extract_claude_content_text(Some(c)))
                    .unwrap_or_default();
                let uuid = v
                    .get("uuid")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("{}", timestamp.timestamp_millis()));
                let items = extract_xml_injections(
                    Provider::Claude,
                    &session_id,
                    &text,
                    timestamp,
                    &format!("claude-sys-{uuid}"),
                );
                if items.is_empty() {
                    None
                } else {
                    Some(ClaudeEvent::Injections { session_id, items })
                }
            }
        }
        _ => None,
    }
}

fn extract_claude_content_text(content: Option<&Value>) -> String {
    match content {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(|blk| blk.get("text").and_then(Value::as_str))
            .collect::<Vec<_>>()
            .join("\n"),
        _ => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_claude_assistant_metadata() {
        let line = r#"{"type":"assistant","sessionId":"s1","uuid":"u1","timestamp":"2026-12-31T06:58:49.601Z","requestId":"req_01","requestedModel":"claude-opus-5-6","effort":"high","toolInputStreamMs":120.5,"message":{"id":"msg_1","model":"claude-opus-5-6","stop_reason":"tool_use","usage":{"input_tokens":4,"cache_creation_input_tokens":377,"cache_read_input_tokens":629769,"output_tokens":438,"output_tokens_details":{"thinking_tokens":120},"service_tier":"standard","inference_geo":"global","speed":"standard"}}}"#;
        let ev = parse_claude_jsonl_line("s1", line).unwrap();
        match ev {
            ClaudeEvent::AssistantResponse(r) => {
                assert_eq!(r.response_model.as_deref(), Some("claude-opus-5-6"));
                assert_eq!(r.status_badge, "Tool call");
                assert_eq!(r.usage.cached_input_tokens, Some(629769));
                assert_eq!(r.usage.reasoning_tokens, Some(120));
                assert!(r.usage.cache_hit_pct().unwrap() > 99.0);
                assert_eq!(r.timing.tool_stream_ms, Some(120.5));
            }
            _ => panic!("expected AssistantResponse"),
        }
    }
}
