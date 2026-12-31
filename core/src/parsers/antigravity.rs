//! Parsers for Antigravity `conversation_summaries.db` rows and `transcript.jsonl` files.

use crate::model::{AlertKind, MetadataRow, Provider, ResponseRecord, ThreadPhase, TimingBreakdown, UsageStats};
use crate::parsers::parse_timestamp;
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use std::collections::BTreeMap;

#[derive(Debug)]
pub struct AntigravitySummaryRow {
    pub conversation_id: String,
    pub title: String,
    pub step_count: i64,
    pub status: String,
    pub last_modified_time: DateTime<Utc>,
    pub workspace_uris: Option<String>,
    pub parent_conversation_id: Option<String>,
    pub not_fully_idle: bool,
    pub killed: bool,
}

impl AntigravitySummaryRow {
    pub fn is_active(&self) -> bool {
        !self.killed && (self.status == "CASCADE_RUN_STATUS_RUNNING" || self.not_fully_idle)
    }

    pub fn base_phase(&self) -> ThreadPhase {
        if self.is_active() {
            ThreadPhase::Thinking
        } else {
            ThreadPhase::Idle
        }
    }

    pub fn workspace_display(&self) -> Option<String> {
        let raw = self.workspace_uris.as_deref()?;
        let arr: Vec<String> = serde_json::from_str(raw).ok()?;
        let first = arr.first()?;
        let stripped = first
            .strip_prefix("file:///")
            .unwrap_or(first)
            .replace("%3A", ":")
            .replace("%20", " ");
        Some(stripped)
    }
}

#[derive(Debug)]
pub enum AntigravityEvent {
    StepResponse(Box<ResponseRecord>),
    ToolStep {
        conversation_id: String,
        step_index: u64,
        exit_code: Option<i64>,
        status: String,
        timestamp: DateTime<Utc>,
    },
    Signal {
        conversation_id: String,
        kind: AlertKind,
        detail: String,
        timestamp: DateTime<Utc>,
    },
}

pub fn parse_antigravity_transcript_line(conv_id: &str, line: &str) -> Option<AntigravityEvent> {
    let v: Value = serde_json::from_str(line.trim()).ok()?;
    let step_index = v.get("step_index").and_then(Value::as_u64).unwrap_or(0);
    let typ = v.get("type").and_then(Value::as_str).unwrap_or("");
    let status = v.get("status").and_then(Value::as_str).unwrap_or("DONE");
    let timestamp = v
        .get("created_at")
        .and_then(Value::as_str)
        .and_then(parse_timestamp)
        .unwrap_or_else(Utc::now);

    if status == "ERROR" {
        return Some(AntigravityEvent::Signal {
            conversation_id: conv_id.to_string(),
            kind: AlertKind::Error,
            detail: format!("Step {step_index} ({typ}) reported ERROR"),
            timestamp,
        });
    }

    if typ == "PLANNER_RESPONSE" {
        let model = v.get("model").and_then(Value::as_str).map(str::to_string);
        let input_tokens = v.get("input_tokens").and_then(Value::as_u64);
        let cache_read = v.get("cache_read_tokens").and_then(Value::as_u64);
        let output_tokens = v.get("output_tokens").and_then(Value::as_u64);
        let thinking_chars = v.get("thinking").and_then(Value::as_str).map(str::len);
        let total = Some(
            input_tokens.unwrap_or(0) + cache_read.unwrap_or(0) + output_tokens.unwrap_or(0),
        );
        let usage = UsageStats {
            input_tokens,
            cached_input_tokens: cache_read,
            cache_write_tokens: None,
            output_tokens,
            reasoning_tokens: None,
            total_tokens: total,
            context_limit: None,
            auto_compact_limit: None,
        };
        let mut rows = vec![
            MetadataRow::new("step_index", step_index.to_string(), "number", None, "state"),
            MetadataRow::new("step.status", status, "string", None, "state"),
        ];
        if let Some(i) = input_tokens {
            rows.push(MetadataRow::new("input_tokens", i.to_string(), "number", None, "usage"));
        }
        if let Some(c) = cache_read {
            rows.push(MetadataRow::new("cache_read_tokens", c.to_string(), "number", None, "cache"));
        }
        if let Some(o) = output_tokens {
            rows.push(MetadataRow::new("output_tokens", o.to_string(), "number", None, "usage"));
        }
        if let Some(pct) = usage.cache_hit_pct() {
            rows.push(MetadataRow::new("cache_hit_pct", format!("{pct:.1}%"), "percent", None, "cache"));
        }
        if let Some(tc) = thinking_chars {
            rows.push(MetadataRow::new(
                "thinking_chars",
                tc.to_string(),
                "number",
                None,
                "reasoning",
            ));
        }

        let badge = if status == "DONE" {
            "Planner response"
        } else {
            status
        }
        .to_string();

        let sanitized_json = json!({
            "source": "antigravity_transcript",
            "conversation_id": conv_id,
            "step_index": step_index,
            "model": model,
            "status": status,
            "thinking_chars": thinking_chars,
            "usage": usage,
        });

        return Some(AntigravityEvent::StepResponse(Box::new(ResponseRecord {
            id: format!("agy-{conv_id}-{step_index}"),
            provider: Provider::Antigravity,
            thread_id: conv_id.to_string(),
            turn_id: Some(format!("step-{step_index}")),
            response_id: Some(format!("step-{step_index}")),
            request_id: None,
            timestamp,
            request_model: model.clone(),
            response_model: model,
            status_badge: badge,
            matched_by: "antigravity_transcript".into(),
            connection_reused: None,
            request_start_ms: Some(timestamp.timestamp_millis()),
            timing: TimingBreakdown::default(),
            usage,
            headers: BTreeMap::new(),
            rows,
            sanitized_json,
        })));
    }

    if typ == "GENERIC" {
        return Some(AntigravityEvent::ToolStep {
            conversation_id: conv_id.to_string(),
            step_index,
            exit_code: v.get("exit_code").and_then(Value::as_i64),
            status: status.to_string(),
            timestamp,
        });
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_space_separated_timestamp_and_planner_step() {
        let dt = parse_timestamp("2026-12-31 06:58:21.2228744+00:00").unwrap();
        assert_eq!(dt.timestamp(), 1798700301);

        let line = r#"{"step_index":26,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","created_at":"2026-12-31T06:58:04Z","model":"gemini-4-neon-high","input_tokens":16849,"cache_read_tokens":68011,"output_tokens":2145,"thinking":"Analyzing schemas"}"#;
        let ev = parse_antigravity_transcript_line("conv-1", line).unwrap();
        match ev {
            AntigravityEvent::StepResponse(r) => {
                assert_eq!(r.response_model.as_deref(), Some("gemini-4-neon-high"));
                assert_eq!(r.usage.cached_input_tokens, Some(68011));
                assert!(r.usage.cache_hit_pct().unwrap() > 80.0);
            }
            _ => panic!("expected StepResponse"),
        }
    }
}
