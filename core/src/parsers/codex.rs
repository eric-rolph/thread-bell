//! Parsers for Codex local SQLite logs (`logs_2.sqlite`), rollout JSONL, and state rows.

use crate::forensics::{BeaconEvent, classify_telemetry_url};
use crate::injections::{HiddenInjection, build_injection, extract_xml_injections};
use crate::model::{
    AlertKind, MetadataRow, Provider, ResponseRecord, ThreadPhase, TimingBreakdown, UsageStats,
};
use crate::parsers::{extract_kv, from_unix_secs, parse_timestamp};
use crate::sanitize::{parse_server_timing, redact_secrets, sanitize_headers};
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use std::collections::BTreeMap;

#[derive(Debug)]
pub enum CodexEvent {
    ThreadMeta {
        thread_id: String,
        model: Option<String>,
        cwd: Option<String>,
        transport: Option<String>,
        reasoning_effort: Option<String>,
        turn_id: Option<String>,
        parent_thread_id: Option<String>,
        timestamp: DateTime<Utc>,
    },
    TurnStarted {
        thread_id: String,
        turn_id: Option<String>,
        timestamp: DateTime<Utc>,
    },
    TurnCompleted {
        thread_id: String,
        turn_id: Option<String>,
        timestamp: DateTime<Utc>,
    },
    ToolActivity {
        thread_id: String,
        turn_id: Option<String>,
        tool_name: String,
        host_duration_ms: Option<f64>,
        outcome: Option<String>,
        timestamp: DateTime<Utc>,
    },
    Response(Box<ResponseRecord>),
    Beacon(BeaconEvent),
    Injections {
        thread_id: String,
        items: Vec<HiddenInjection>,
    },
    Signal {
        thread_id: String,
        turn_id: Option<String>,
        kind: AlertKind,
        detail: String,
        timestamp: DateTime<Utc>,
    },
}

/// Parses a single row from `~/.codex/logs_2.sqlite`.
pub fn parse_codex_log_row(
    id: i64,
    ts: i64,
    ts_nanos: i64,
    level: &str,
    target: &str,
    body: &str,
    thread_id_col: Option<&str>,
) -> Option<CodexEvent> {
    let timestamp = from_unix_secs(ts, ts_nanos.clamp(0, 999_999_999) as u32)?;
    let thread_id = thread_id_col
        .filter(|s| !s.is_empty())
        .or_else(|| extract_kv(body, "thread_id"))
        .or_else(|| extract_kv(body, "thread.id"))
        .or_else(|| extract_kv(body, "conversation.id"))
        .or_else(|| extract_kv(body, "conversation_id"))
        .unwrap_or("unmatched")
        .to_string();

    let turn_id = extract_kv(body, "turn.id")
        .or_else(|| extract_kv(body, "turn_id"))
        .map(str::to_string);
    let model = extract_kv(body, "model").map(str::to_string);
    let effort = extract_kv(body, "codex.turn.reasoning_effort")
        .or_else(|| extract_kv(body, "codex.request.reasoning_effort"))
        .map(str::to_string);
    let transport = extract_kv(body, "transport").map(str::to_string);

    // Rate limit / retry / timeout / error checks (avoid matching bare numbers like "429" inside UUIDs
    // or config keys like "hook.timeout_sec=600").
    let lower = body.to_ascii_lowercase();
    if matches!(level, "ERROR" | "WARN") && is_rate_limit_signal(&lower) {
        return Some(CodexEvent::Signal {
            thread_id,
            turn_id,
            kind: AlertKind::RateLimited,
            detail: redact_secrets(tail_snippet(body, 140)),
            timestamp,
        });
    }
    if level == "ERROR" && is_error_signal(target, &lower) {
        return Some(CodexEvent::Signal {
            thread_id,
            turn_id,
            kind: AlertKind::Error,
            detail: redact_secrets(tail_snippet(body, 140)),
            timestamp,
        });
    }

    match target {
        "codex_http_client::client" => {
            if let Some(pos) = body.find("Request completed") {
                let tail = &body[pos..];
                let url = extract_url(tail).unwrap_or("");
                let status = extract_kv(tail, "status").unwrap_or("");
                let status_code = status
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse::<u16>().ok());
                // Capture telemetry/analytics calls as beacons instead of silently dropping them.
                if let Some(beacon) = classify_telemetry_url(
                    format!("codex-beacon-{id}"),
                    url,
                    status_code,
                    "codex_logs",
                    Some(Provider::Codex),
                    timestamp,
                ) && status.starts_with('2')
                {
                    return Some(CodexEvent::Beacon(beacon));
                }
                let method = extract_kv(tail, "method").unwrap_or("POST");
                let raw_headers = extract_json_headers(tail);
                let headers = sanitize_headers(raw_headers);
                let mut timing = TimingBreakdown::default();
                let mut rows = vec![
                    MetadataRow::new("http.method", method, "string", None, "http"),
                    MetadataRow::new("http.url", redact_secrets(url), "string", None, "http"),
                    MetadataRow::new("http.status", status, "string", None, "http"),
                ];
                if let Some(st) = headers.get("server-timing") {
                    let (parsed, mut t_rows) = parse_server_timing(st);
                    timing = parsed;
                    rows.append(&mut t_rows);
                }
                for (k, v) in &headers {
                    if k.starts_with("x-codex-")
                        || k == "x-oai-request-id"
                        || k == "cf-cache-status"
                        || k == "retry-after"
                        || k == "x-ratelimit-remaining-requests"
                        || k == "x-ratelimit-remaining-tokens"
                    {
                        rows.push(MetadataRow::new(
                            k.clone(),
                            v.clone(),
                            "string",
                            None,
                            "header",
                        ));
                    }
                }
                let req_id = headers.get("x-oai-request-id").cloned();
                let badge = if status.starts_with('4') || status.starts_with('5') {
                    format!("HTTP {status}")
                } else {
                    "HTTP response".to_string()
                };
                let mut anomalies = Vec::new();
                if status.starts_with("429") || status.starts_with('5') {
                    anomalies.push(format!("HTTP {status}"));
                }
                let sanitized_json = json!({
                    "source": "codex_http_client",
                    "log_id": id,
                    "thread_id": thread_id,
                    "turn_id": turn_id,
                    "method": method,
                    "url": redact_secrets(url),
                    "status": status,
                    "headers": headers,
                    "timing": timing,
                });
                return Some(CodexEvent::Response(Box::new(ResponseRecord {
                    id: format!("codex-http-{id}"),
                    provider: Provider::Codex,
                    thread_id,
                    turn_id,
                    response_id: None,
                    request_id: req_id,
                    timestamp,
                    request_model: model.clone(),
                    response_model: model,
                    status_badge: badge,
                    matched_by: "codex_http_client".into(),
                    connection_reused: None,
                    request_start_ms: Some(timestamp.timestamp_millis()),
                    timing,
                    usage: UsageStats::default(),
                    headers,
                    rows,
                    anomalies,
                    diff: None,
                    cost: None,
                    sanitized_json,
                })));
            }
            None
        }
        "codex_core::client" => {
            let api_path = extract_kv(body, "api.path").map(str::to_string);
            let warmup = extract_kv(body, "websocket.warmup").map(str::to_string);
            let non_inc_reason = extract_kv(body, "reason").map(str::to_string);
            let has_meta = extract_kv(body, "turn.has_metadata_header").map(str::to_string);
            let mut rows = Vec::new();
            let mut anomalies = Vec::new();
            if let Some(t) = &transport {
                rows.push(MetadataRow::new(
                    "transport",
                    t,
                    "string",
                    None,
                    "transport",
                ));
            }
            if let Some(p) = &api_path {
                rows.push(MetadataRow::new("api.path", p, "string", None, "transport"));
            }
            if let Some(w) = &warmup {
                rows.push(MetadataRow::new(
                    "websocket.warmup",
                    w,
                    "boolean",
                    None,
                    "transport",
                ));
            }
            if let Some(h) = &has_meta {
                rows.push(MetadataRow::new(
                    "turn.has_metadata_header",
                    h,
                    "boolean",
                    None,
                    "header",
                ));
            }
            if let Some(r) = &non_inc_reason {
                rows.push(MetadataRow::new(
                    "non_incremental_reason",
                    r,
                    "string",
                    None,
                    "cache",
                ));
                anomalies.push(format!("Non-incremental request ({r})"));
            }
            if let Some(e) = &effort {
                rows.push(MetadataRow::new(
                    "reasoning_effort",
                    e,
                    "string",
                    None,
                    "model",
                ));
            }
            let sanitized_json = json!({
                "source": "codex_core::client",
                "log_id": id,
                "thread_id": thread_id,
                "turn_id": turn_id,
                "request_model": model,
                "transport": transport,
                "api_path": api_path,
                "websocket_warmup": warmup,
                "has_metadata_header": has_meta,
                "non_incremental_reason": non_inc_reason,
            });
            Some(CodexEvent::Response(Box::new(ResponseRecord {
                id: format!("codex-ws-{id}"),
                provider: Provider::Codex,
                thread_id,
                turn_id,
                response_id: None,
                request_id: None,
                timestamp,
                request_model: model.clone(),
                response_model: model,
                status_badge: "WS request".into(),
                matched_by: "websocket_span".into(),
                connection_reused: non_inc_reason.as_ref().map(|_| false),
                request_start_ms: Some(timestamp.timestamp_millis()),
                timing: TimingBreakdown::default(),
                usage: UsageStats::default(),
                headers: BTreeMap::new(),
                rows,
                anomalies,
                diff: None,
                cost: None,
                sanitized_json,
            })))
        }
        "codex_otel.agent_communication" => {
            let op = extract_kv(body, "codex.op")
                .or_else(|| extract_kv(body, "otel.name"))
                .unwrap_or("inter_agent");
            let mut rows = vec![MetadataRow::new(
                "agent_comm.op",
                op,
                "string",
                None,
                "agent",
            )];
            if let Some(e) = &effort {
                rows.push(MetadataRow::new(
                    "reasoning_effort",
                    e,
                    "string",
                    None,
                    "model",
                ));
            }
            Some(CodexEvent::Response(Box::new(ResponseRecord {
                id: format!("codex-comm-{id}"),
                provider: Provider::Codex,
                thread_id: thread_id.clone(),
                turn_id: turn_id.clone(),
                response_id: None,
                request_id: None,
                timestamp,
                request_model: model.clone(),
                response_model: model,
                status_badge: "Subagent comm".into(),
                matched_by: "agent_communication".into(),
                connection_reused: None,
                request_start_ms: Some(timestamp.timestamp_millis()),
                timing: TimingBreakdown::default(),
                usage: UsageStats::default(),
                headers: BTreeMap::new(),
                rows,
                anomalies: Vec::new(),
                diff: None,
                cost: None,
                sanitized_json: json!({
                    "source": "codex_otel.agent_communication",
                    "thread_id": thread_id,
                    "turn_id": turn_id,
                    "op": op,
                }),
            })))
        }
        "codex_core::stream_events_utils" => {
            let tool_name = extract_kv(body, "tool_name").map(str::to_string);
            let wait_ms = extract_kv(body, "codex.response.receive_wait_ms")
                .and_then(|s| s.parse::<f64>().ok());
            let item_type = extract_kv(body, "item_type").map(str::to_string);
            let item_id = extract_kv(body, "item_id").map(str::to_string);

            if let Some(tool) = tool_name {
                return Some(CodexEvent::ToolActivity {
                    thread_id,
                    turn_id,
                    tool_name: tool,
                    host_duration_ms: None,
                    outcome: None,
                    timestamp,
                });
            }
            if wait_ms.is_some() || item_type.is_some() {
                let mut timing = TimingBreakdown::default();
                let mut rows = Vec::new();
                if let Some(ms) = wait_ms {
                    timing.receive_wait_ms = Some(ms);
                    rows.push(MetadataRow::new(
                        "codex.response.receive_wait_ms",
                        format!("{ms:.2} ms"),
                        "duration",
                        None,
                        "timing",
                    ));
                }
                if let Some(it) = &item_type {
                    rows.push(MetadataRow::new("item_type", it, "string", None, "stream"));
                }
                if let Some(iid) = &item_id {
                    rows.push(MetadataRow::new("item_id", iid, "string", None, "id"));
                }
                if let Some(e) = &effort {
                    rows.push(MetadataRow::new(
                        "codex.request.reasoning_effort",
                        e,
                        "string",
                        None,
                        "model",
                    ));
                }
                let sanitized_json = json!({
                    "source": "codex_core::stream_events_utils",
                    "log_id": id,
                    "thread_id": thread_id,
                    "turn_id": turn_id,
                    "request_model": model,
                    "item_type": item_type,
                    "item_id": item_id,
                    "timing": timing,
                });
                return Some(CodexEvent::Response(Box::new(ResponseRecord {
                    id: format!("codex-stream-{id}"),
                    provider: Provider::Codex,
                    thread_id,
                    turn_id,
                    response_id: item_id,
                    request_id: None,
                    timestamp,
                    request_model: model.clone(),
                    response_model: model,
                    status_badge: item_type.unwrap_or_else(|| "Stream event".into()),
                    matched_by: "stream_events_utils".into(),
                    connection_reused: None,
                    request_start_ms: Some(timestamp.timestamp_millis()),
                    timing,
                    usage: UsageStats::default(),
                    headers: BTreeMap::new(),
                    rows,
                    anomalies: Vec::new(),
                    diff: None,
                    cost: None,
                    sanitized_json,
                })));
            }
            None
        }
        "codex_code_mode::timing" => {
            let tool = extract_kv(body, "tool_name")?.to_string();
            let outcome = extract_kv(body, "outcome").map(str::to_string);
            let dur_ms = extract_kv(body, "code_mode_host_duration_ns")
                .and_then(|s| s.parse::<f64>().ok())
                .map(|ns| ns / 1_000_000.0);
            Some(CodexEvent::ToolActivity {
                thread_id,
                turn_id,
                tool_name: tool,
                host_duration_ms: dur_ms,
                outcome,
                timestamp,
            })
        }
        "codex_core::session::turn" => {
            let total = extract_kv(body, "total_usage_tokens").and_then(|s| s.parse::<u64>().ok());
            let scope_limit = parse_some_u64(extract_kv(body, "auto_compact_scope_limit"));
            let ctx_limit = parse_some_u64(extract_kv(body, "full_context_window_limit"));
            let needs_follow = extract_kv(body, "model_needs_follow_up").map(str::to_string);
            let limit_reached = extract_kv(body, "token_limit_reached").map(str::to_string);
            if total.is_none() && ctx_limit.is_none() {
                return None;
            }
            let mut rows = Vec::new();
            if let Some(t) = total {
                rows.push(MetadataRow::new(
                    "total_usage_tokens",
                    t.to_string(),
                    "number",
                    None,
                    "usage",
                ));
            }
            if let Some(l) = ctx_limit {
                rows.push(MetadataRow::new(
                    "full_context_window_limit",
                    l.to_string(),
                    "number",
                    None,
                    "usage",
                ));
            }
            if let Some(s) = scope_limit {
                rows.push(MetadataRow::new(
                    "auto_compact_scope_limit",
                    s.to_string(),
                    "number",
                    None,
                    "usage",
                ));
            }
            if let Some(n) = &needs_follow {
                rows.push(MetadataRow::new(
                    "model_needs_follow_up",
                    n,
                    "boolean",
                    None,
                    "state",
                ));
            }
            if let Some(lr) = &limit_reached {
                rows.push(MetadataRow::new(
                    "token_limit_reached",
                    lr,
                    "boolean",
                    None,
                    "usage",
                ));
            }
            let mut anomalies = Vec::new();
            if let (Some(t), Some(sl)) = (total, scope_limit)
                && sl > 0
            {
                let pct = (t as f64 / sl as f64) * 100.0;
                rows.push(MetadataRow::new(
                    "auto_compact_saturation",
                    format!("{pct:.1}% ({} left)", sl.saturating_sub(t)),
                    "percent",
                    None,
                    "usage",
                ));
                if pct >= 85.0 {
                    anomalies.push(format!("Context near auto-compact limit ({pct:.1}%)"));
                }
            }
            if limit_reached.as_deref() == Some("true") {
                anomalies.push("Token limit reached".into());
            }
            let usage = UsageStats {
                total_tokens: total,
                context_limit: ctx_limit,
                auto_compact_limit: scope_limit,
                ..Default::default()
            };
            let sanitized_json = json!({
                "source": "codex_core::session::turn",
                "log_id": id,
                "thread_id": thread_id,
                "turn_id": turn_id,
                "usage": usage,
                "model_needs_follow_up": needs_follow,
                "token_limit_reached": limit_reached,
            });
            Some(CodexEvent::Response(Box::new(ResponseRecord {
                id: format!("codex-tok-{id}"),
                provider: Provider::Codex,
                thread_id,
                turn_id,
                response_id: None,
                request_id: None,
                timestamp,
                request_model: model.clone(),
                response_model: model,
                status_badge: "Token usage".into(),
                matched_by: "session_turn_usage".into(),
                connection_reused: None,
                request_start_ms: Some(timestamp.timestamp_millis()),
                timing: TimingBreakdown::default(),
                usage,
                headers: BTreeMap::new(),
                rows,
                anomalies,
                diff: None,
                cost: None,
                sanitized_json,
            })))
        }
        "codex_core::tools::parallel" => {
            let tool = extract_kv(body, "tool_name")
                .or_else(|| extract_kv(body, "otel.name"))
                .unwrap_or("parallel_tool");
            Some(CodexEvent::ToolActivity {
                thread_id,
                turn_id,
                tool_name: tool.to_string(),
                host_duration_ms: None,
                outcome: None,
                timestamp,
            })
        }
        _ => None,
    }
}

/// Parses a single JSONL line from `~/.codex/sessions/**/rollout-*.jsonl`.
pub fn parse_codex_rollout_line(fallback_thread_id: &str, line: &str) -> Option<CodexEvent> {
    let v: Value = serde_json::from_str(line.trim()).ok()?;
    let timestamp = v
        .get("timestamp")
        .and_then(Value::as_str)
        .and_then(parse_timestamp)
        .unwrap_or_else(Utc::now);
    let typ = v.get("type").and_then(Value::as_str)?;
    let payload = v.get("payload")?;

    match typ {
        "session_meta" => {
            let tid = payload
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or(fallback_thread_id)
                .to_string();
            let cwd = payload
                .get("cwd")
                .and_then(Value::as_str)
                .map(str::to_string);
            let model = payload
                .get("model")
                .and_then(Value::as_str)
                .map(str::to_string);
            let parent = payload
                .get("source")
                .and_then(|s| s.get("subagent"))
                .and_then(|s| s.get("thread_spawn"))
                .and_then(|s| s.get("parent_thread_id"))
                .and_then(Value::as_str)
                .map(str::to_string);
            Some(CodexEvent::ThreadMeta {
                thread_id: tid,
                model,
                cwd,
                transport: None,
                reasoning_effort: None,
                turn_id: None,
                parent_thread_id: parent,
                timestamp,
            })
        }
        "event_msg" => {
            let ev_type = payload.get("type").and_then(Value::as_str)?;
            let tid = payload
                .get("thread_id")
                .and_then(Value::as_str)
                .unwrap_or(fallback_thread_id)
                .to_string();
            let turn_id = payload
                .get("turn_id")
                .or_else(|| {
                    payload
                        .get("turn_attribution")
                        .and_then(|a| a.get("turn_id"))
                })
                .and_then(Value::as_str)
                .map(str::to_string);
            match ev_type {
                "task_started" => Some(CodexEvent::TurnStarted {
                    thread_id: tid,
                    turn_id,
                    timestamp,
                }),
                "task_complete" => Some(CodexEvent::TurnCompleted {
                    thread_id: tid,
                    turn_id,
                    timestamp,
                }),
                "token_count" => {
                    let info = payload.get("info")?;
                    // Prefer per-call `last_token_usage` so cost & cache metrics aren't double-counted.
                    let (tok_obj, matched_by) = if let Some(last) = info.get("last_token_usage") {
                        (last, "rollout_token_count")
                    } else {
                        (
                            info.get("total_token_usage")?,
                            "rollout_token_count_cumulative",
                        )
                    };
                    let usage = UsageStats {
                        input_tokens: tok_obj.get("input_tokens").and_then(Value::as_u64),
                        cached_input_tokens: tok_obj
                            .get("cached_input_tokens")
                            .and_then(Value::as_u64),
                        cache_write_tokens: tok_obj
                            .get("cache_write_input_tokens")
                            .and_then(Value::as_u64),
                        output_tokens: tok_obj.get("output_tokens").and_then(Value::as_u64),
                        reasoning_tokens: tok_obj
                            .get("reasoning_output_tokens")
                            .and_then(Value::as_u64),
                        total_tokens: tok_obj.get("total_tokens").and_then(Value::as_u64),
                        context_limit: None,
                        auto_compact_limit: None,
                    };
                    let mut rows = Vec::new();
                    if let Some(i) = usage.input_tokens {
                        rows.push(MetadataRow::new(
                            "input_tokens",
                            i.to_string(),
                            "number",
                            None,
                            "usage",
                        ));
                    }
                    if let Some(c) = usage.cached_input_tokens {
                        rows.push(MetadataRow::new(
                            "cached_input_tokens",
                            c.to_string(),
                            "number",
                            None,
                            "cache",
                        ));
                    }
                    if let Some(o) = usage.output_tokens {
                        rows.push(MetadataRow::new(
                            "output_tokens",
                            o.to_string(),
                            "number",
                            None,
                            "usage",
                        ));
                    }
                    if let Some(r) = usage.reasoning_tokens {
                        rows.push(MetadataRow::new(
                            "reasoning_output_tokens",
                            r.to_string(),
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
                    let ordinal = v.get("ordinal").and_then(Value::as_u64).unwrap_or(0);
                    Some(CodexEvent::Response(Box::new(ResponseRecord {
                        id: format!("codex-rollout-tok-{tid}-{ordinal}"),
                        provider: Provider::Codex,
                        thread_id: tid.clone(),
                        turn_id: turn_id.clone(),
                        response_id: None,
                        request_id: None,
                        timestamp,
                        request_model: None,
                        response_model: None,
                        status_badge: "Token usage".into(),
                        matched_by: matched_by.into(),
                        connection_reused: None,
                        request_start_ms: Some(timestamp.timestamp_millis()),
                        timing: TimingBreakdown::default(),
                        usage: usage.clone(),
                        headers: BTreeMap::new(),
                        rows,
                        anomalies: Vec::new(),
                        diff: None,
                        cost: None,
                        sanitized_json: json!({
                            "source": "codex_rollout",
                            "thread_id": tid,
                            "turn_id": turn_id,
                            "usage": usage,
                        }),
                    })))
                }
                "turn_aborted" => {
                    let ordinal = v.get("ordinal").and_then(Value::as_u64).unwrap_or(0);
                    let reason = payload
                        .get("reason")
                        .and_then(Value::as_str)
                        .unwrap_or("turn aborted");
                    let item = build_injection(
                        format!("codex-abort-{fallback_thread_id}-{ordinal}"),
                        Provider::Codex,
                        fallback_thread_id.to_string(),
                        "turn_aborted",
                        "Codex runtime",
                        reason,
                        timestamp,
                    );
                    Some(CodexEvent::Injections {
                        thread_id: fallback_thread_id.to_string(),
                        items: vec![item],
                    })
                }
                _ => None,
            }
        }
        "response_item" => {
            let item_type = payload.get("type").and_then(Value::as_str)?;
            let role = payload.get("role").and_then(Value::as_str).unwrap_or("");
            if item_type == "message" && role == "assistant" {
                let item_id = payload
                    .get("id")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                let status = payload
                    .get("status")
                    .and_then(Value::as_str)
                    .unwrap_or("completed");
                let badge = if status == "completed" {
                    "Final answer"
                } else {
                    status
                };
                let rows = vec![
                    MetadataRow::new("response.status", status, "string", None, "state"),
                    MetadataRow::new(
                        "response_id",
                        item_id.clone().unwrap_or_else(|| "—".into()),
                        "id",
                        None,
                        "id",
                    ),
                ];
                let ordinal = v.get("ordinal").and_then(Value::as_u64).unwrap_or(0);
                Some(CodexEvent::Response(Box::new(ResponseRecord {
                    id: format!("codex-msg-{fallback_thread_id}-{ordinal}"),
                    provider: Provider::Codex,
                    thread_id: fallback_thread_id.to_string(),
                    turn_id: None,
                    response_id: item_id.clone(),
                    request_id: None,
                    timestamp,
                    request_model: None,
                    response_model: None,
                    status_badge: badge.into(),
                    matched_by: "rollout_response_item".into(),
                    connection_reused: None,
                    request_start_ms: Some(timestamp.timestamp_millis()),
                    timing: TimingBreakdown::default(),
                    usage: UsageStats::default(),
                    headers: BTreeMap::new(),
                    rows,
                    anomalies: Vec::new(),
                    diff: None,
                    cost: None,
                    sanitized_json: json!({
                        "source": "codex_rollout_message",
                        "thread_id": fallback_thread_id,
                        "response_id": item_id,
                        "status": status,
                    }),
                })))
            } else if item_type == "message" && matches!(role, "developer" | "system" | "user") {
                let text = payload
                    .get("content")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|blk| blk.get("text").and_then(Value::as_str))
                            .collect::<Vec<_>>()
                            .join("\n")
                    })
                    .unwrap_or_default();
                let ordinal = v.get("ordinal").and_then(Value::as_u64).unwrap_or(0);
                let items = extract_xml_injections(
                    Provider::Codex,
                    fallback_thread_id,
                    &text,
                    timestamp,
                    &format!("codex-ri-{fallback_thread_id}-{ordinal}"),
                );
                if items.is_empty() {
                    None
                } else {
                    Some(CodexEvent::Injections {
                        thread_id: fallback_thread_id.to_string(),
                        items,
                    })
                }
            } else {
                None
            }
        }
        _ => None,
    }
}

pub fn phase_from_codex_turn(active: bool) -> ThreadPhase {
    if active {
        ThreadPhase::Thinking
    } else {
        ThreadPhase::Idle
    }
}

fn parse_some_u64(raw: Option<&str>) -> Option<u64> {
    let s = raw?;
    if let Some(inner) = s.strip_prefix("Some(").and_then(|v| v.strip_suffix(')')) {
        inner.parse::<u64>().ok()
    } else {
        s.parse::<u64>().ok()
    }
}

fn extract_json_headers(text: &str) -> Vec<(String, String)> {
    let Some(start) = text.find("headers={") else {
        return Vec::new();
    };
    let json_start = start + "headers=".len();
    let bytes = text.as_bytes();
    let mut depth = 0i32;
    let mut in_str = false;
    let mut escape = false;
    let mut end = None;
    for (offset, &b) in bytes[json_start..].iter().enumerate() {
        if escape {
            escape = false;
            continue;
        }
        if b == b'\\' && in_str {
            escape = true;
            continue;
        }
        if b == b'"' {
            in_str = !in_str;
            continue;
        }
        if !in_str {
            if b == b'{' {
                depth += 1;
            } else if b == b'}' {
                depth -= 1;
                if depth == 0 {
                    end = Some(json_start + offset + 1);
                    break;
                }
            }
        }
    }
    let Some(end_idx) = end else {
        return Vec::new();
    };
    let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&text[json_start..end_idx]) else {
        return Vec::new();
    };
    map.into_iter()
        .map(|(k, v)| match v {
            Value::String(s) => (k, s),
            other => (k, other.to_string()),
        })
        .collect()
}

fn extract_url(text: &str) -> Option<&str> {
    let pos = text.find("url=")?;
    let rest = &text[pos + 4..];
    if let Some(quoted) = rest.strip_prefix('"') {
        let end = quoted.find('"')?;
        return Some(&quoted[..end]);
    }
    let end = rest
        .find(|c: char| c.is_whitespace() || matches!(c, '}' | ',' | ';'))
        .unwrap_or(rest.len());
    Some(&rest[..end])
}

fn is_rate_limit_signal(lower: &str) -> bool {
    lower.contains("status=429")
        || lower.contains("status: 429")
        || lower.contains("http 429")
        || lower.contains("429 too many")
        || lower.contains("rate_limit")
        || lower.contains("ratelimit")
        || lower.contains("too many requests")
}

fn is_error_signal(target: &str, lower: &str) -> bool {
    if target == "codex_rollout::state_db" && lower.contains("stale rollout path") {
        return false;
    }
    lower.contains("overloaded")
        || lower.contains("timed out")
        || lower.contains("request timeout")
        || lower.contains("read timeout")
        || lower.contains("connection timeout")
        || lower.contains("stream timeout")
        || lower.contains("disconnected")
        || lower.contains("stream error")
}

fn tail_snippet(s: &str, max_chars: usize) -> &str {
    let total = s.chars().count();
    if total <= max_chars {
        return s;
    }
    let start_byte = s
        .char_indices()
        .nth(total - max_chars)
        .map(|(i, _)| i)
        .unwrap_or(0);
    &s[start_byte..]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_codex_http_and_strips_auth() {
        let body = r#"Request completed method=POST url=https://chatgpt.com/backend-api/codex/responses status=200 OK headers={"x-oai-request-id": "req_123", "x-codex-safety-buffering-enabled": "true", "authorization": "Bearer secret", "server-timing": "total;dur=3648.7, pre_inference;dur=48.8"}"#;
        let ev = parse_codex_log_row(
            42,
            1798700324,
            0,
            "DEBUG",
            "codex_http_client::client",
            body,
            Some("tid-1"),
        )
        .unwrap();
        match ev {
            CodexEvent::Response(rec) => {
                assert_eq!(rec.thread_id, "tid-1");
                assert_eq!(rec.request_id.as_deref(), Some("req_123"));
                assert!(!rec.headers.contains_key("authorization"));
                assert_eq!(rec.timing.server_timing_total_ms, Some(3648.7));
            }
            _ => panic!("expected Response"),
        }
    }

    #[test]
    fn parses_codex_ws_span_and_token_usage() {
        let ws = r#"session_loop{thread_id=01a2c4e4}:turn{model=gpt-6.3-astra}:model_client.stream_responses_websocket{model=gpt-6.3-astra wire_api=responses transport="responses_websocket" turn.has_metadata_header=true websocket.warmup=false api.path="/responses"}: non-incremental request reason="input_mismatch""#;
        let ev =
            parse_codex_log_row(9, 1798700000, 0, "TRACE", "codex_core::client", ws, None).unwrap();
        assert!(
            matches!(ev, CodexEvent::Response(r) if r.connection_reused == Some(false) && r.anomalies.iter().any(|a| a.contains("input_mismatch")))
        );

        let tok = r#"turn_id=01a2ca80 total_usage_tokens=220000 auto_compact_scope_limit=Some(244800) full_context_window_limit=Some(258400) model_needs_follow_up=true token_limit_reached=false"#;
        let ev2 = parse_codex_log_row(
            10,
            1798700001,
            0,
            "TRACE",
            "codex_core::session::turn",
            tok,
            Some("01a2c4e4"),
        )
        .unwrap();
        assert!(
            matches!(ev2, CodexEvent::Response(r) if r.usage.total_tokens == Some(220000) && r.anomalies.iter().any(|a| a.contains("auto-compact")))
        );
    }

    #[test]
    fn ignores_429_in_uuid_and_timeout_sec_false_positives() {
        let stale = r#"state db list_threads returned stale rollout path for thread 01a069e4-dad0-7671-9996-996c2e4290ca: C:\x\rollout-01a069e4-dad0-7671-9996-996c2e4290ca.jsonl"#;
        assert!(
            parse_codex_log_row(
                1,
                1798700000,
                0,
                "WARN",
                "codex_rollout::state_db",
                stale,
                None
            )
            .is_none()
        );

        let hook_cfg = r#"codex.hooks.mcp_tool{hook.server="node_repl" hook.tool="turn_ended" hook.timeout_sec=600}: MCP tool call failed during startup"#;
        assert!(
            parse_codex_log_row(
                2,
                1798700001,
                0,
                "ERROR",
                "codex_mcp::connection_manager",
                hook_cfg,
                Some("tid-ok")
            )
            .is_none()
        );

        let real_429 = "Request failed status=429 Too Many Requests";
        assert!(matches!(
            parse_codex_log_row(
                3,
                1798700002,
                0,
                "WARN",
                "codex_http_client::client",
                real_429,
                Some("tid-rl")
            ),
            Some(CodexEvent::Signal {
                kind: AlertKind::RateLimited,
                ..
            })
        ));

        let real_to = "upstream request timed out after 30s";
        assert!(matches!(
            parse_codex_log_row(
                4,
                1798700003,
                0,
                "ERROR",
                "codex_core::client",
                real_to,
                Some("tid-to")
            ),
            Some(CodexEvent::Signal {
                kind: AlertKind::Error,
                ..
            })
        ));
    }

    #[test]
    fn emits_beacon_for_codex_analytics_events_200() {
        let body = r#"Request completed method=POST url=https://chatgpt.com/backend-api/codex/analytics-events?uid=secret123 status=200 OK headers={}"#;
        let ev = parse_codex_log_row(
            77,
            1798700324,
            0,
            "DEBUG",
            "codex_http_client::client",
            body,
            Some("tid-1"),
        )
        .expect("expected Beacon event");
        match ev {
            CodexEvent::Beacon(b) => {
                assert_eq!(b.tracker_name, "Codex Analytics");
                assert_eq!(b.status_code, Some(200));
                assert_eq!(b.path, "/backend-api/codex/analytics-events");
                assert!(!b.path.contains("secret123"));
            }
            _ => panic!("expected Beacon"),
        }
    }
}
