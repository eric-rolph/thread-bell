use crate::collectors::{FileOffsets, open_sqlite_readonly};
use crate::platform;
use chrono::{DateTime, Utc};
use thread_bell_core::model::{Provider, ThreadPhase, TrackerState};
use thread_bell_core::parsers::antigravity::{
    AntigravityEvent, AntigravitySummaryRow, parse_antigravity_transcript_line,
};
use thread_bell_core::parsers::parse_timestamp;

const BOOTSTRAP_TAIL_BYTES: u64 = 256 * 1024;

#[derive(Default)]
pub struct AntigravityCollector {
    offsets: FileOffsets,
}

impl AntigravityCollector {
    pub fn poll(&mut self, state: &mut TrackerState) {
        let Some(dir) = platform::antigravity_dir() else {
            return;
        };
        if !dir.exists() {
            return;
        }
        let now = Utc::now();
        let Some(con) = open_sqlite_readonly(&dir.join("conversation_summaries.db")) else {
            return;
        };
        let mut stmt = match con.prepare(
            "SELECT conversation_id, title, step_count, status, last_modified_time,
                    workspace_uris, parent_conversation_id, not_fully_idle, killed
             FROM conversation_summaries
             ORDER BY last_modified_time DESC
             LIMIT 30",
        ) {
            Ok(s) => s,
            Err(_) => return,
        };
        let mut active_or_recent = Vec::new();
        {
            let Ok(rows) = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1).unwrap_or_default(),
                    row.get::<_, i64>(2).unwrap_or(0),
                    row.get::<_, String>(3).unwrap_or_default(),
                    row.get::<_, String>(4).unwrap_or_default(),
                    row.get::<_, Option<String>>(5).unwrap_or(None),
                    row.get::<_, Option<String>>(6).unwrap_or(None),
                    row.get::<_, i64>(7).unwrap_or(0),
                    row.get::<_, i64>(8).unwrap_or(0),
                ))
            }) else {
                return;
            };
            for row in rows.flatten() {
                let (
                    cid,
                    title,
                    step_count,
                    status,
                    lmt_raw,
                    workspace_uris,
                    parent_cid,
                    nfi,
                    killed,
                ) = row;
                let lmt = parse_timestamp(&lmt_raw).unwrap_or(now);
                let summary = AntigravitySummaryRow {
                    conversation_id: cid.clone(),
                    title,
                    step_count,
                    status,
                    last_modified_time: lmt,
                    workspace_uris,
                    parent_conversation_id: parent_cid.filter(|s| !s.is_empty()),
                    not_fully_idle: nfi != 0,
                    killed: killed != 0,
                };
                let t = state.ensure_thread(Provider::Antigravity, &cid, lmt);
                if !summary.title.trim().is_empty() {
                    t.title = summary.title.trim().to_string();
                }
                if let Some(ws) = summary.workspace_display() {
                    t.cwd = Some(ws);
                }
                if let Some(p) = summary.parent_conversation_id.clone() {
                    t.parent_thread_id = Some(p);
                }
                let active = summary.is_active();
                t.is_active = active;
                if active {
                    t.base_phase = Some(summary.base_phase());
                }
                if lmt > t.last_event_at {
                    t.last_event_at = lmt;
                }
                if active || (now - lmt).num_seconds() <= 24 * 3600 {
                    active_or_recent.push(cid);
                }
            }
        }
        drop(stmt);
        drop(con);

        let brain_dir = dir.join("brain");
        for cid in active_or_recent.into_iter().take(15) {
            let tx_path = brain_dir
                .join(&cid)
                .join(".system_generated")
                .join("logs")
                .join("transcript.jsonl");
            if !tx_path.exists() {
                continue;
            }
            for line in self.offsets.read_new_lines(&tx_path, BOOTSTRAP_TAIL_BYTES) {
                if let Some(ev) = parse_antigravity_transcript_line(&cid, &line) {
                    apply_agy_event(state, ev, now);
                }
            }
        }
    }
}

fn apply_agy_event(state: &mut TrackerState, ev: AntigravityEvent, _now: DateTime<Utc>) {
    match ev {
        AntigravityEvent::StepResponse(rec) => {
            let rec = *rec;
            let ts = rec.timestamp;
            let cid = state.push_response(rec);
            let t = state.ensure_thread(Provider::Antigravity, &cid, ts);
            if t.is_active {
                t.base_phase = Some(ThreadPhase::Thinking);
            }
        }
        AntigravityEvent::ToolStep {
            conversation_id,
            step_index,
            exit_code,
            duration_ms,
            status,
            timestamp,
        } => {
            let t = state.ensure_thread(Provider::Antigravity, &conversation_id, timestamp);
            if timestamp > t.last_event_at {
                t.last_event_at = timestamp;
            }
            if status == "DONE"
                && let Some(err_at) = t.last_error_at
                && timestamp > err_at
            {
                t.last_error = None;
                t.last_error_at = None;
            }
            if let Some(ms) = duration_ms
                && ms > 0.0
                && ms < 600_000.0
            {
                t.latency_history_ms.push((ms * 10.0).round() / 10.0);
                if t.latency_history_ms.len() > thread_bell_core::model::MAX_LATENCY_HISTORY {
                    let overflow =
                        t.latency_history_ms.len() - thread_bell_core::model::MAX_LATENCY_HISTORY;
                    t.latency_history_ms.drain(0..overflow);
                }
            }
            if t.is_active && status == "RUNNING" {
                t.active_tool = Some(format!("step-{step_index}"));
                t.base_phase = Some(ThreadPhase::ToolRunning);
            } else if let Some(code) = exit_code
                && code != 0
            {
                t.phase_detail = format!("step-{step_index} exit {code}");
            }
        }
        AntigravityEvent::Injections { items, .. } => {
            let _ = state.record_injections(items, _now);
        }
        AntigravityEvent::Signal {
            conversation_id,
            kind,
            detail,
            timestamp,
        } => {
            state.record_signal(
                Provider::Antigravity,
                &conversation_id,
                None,
                kind,
                detail,
                timestamp,
            );
        }
    }
}
