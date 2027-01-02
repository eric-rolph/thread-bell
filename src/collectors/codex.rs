use crate::collectors::{FileOffsets, open_sqlite_readonly};
use crate::platform;
use chrono::{DateTime, Utc};
use std::path::{Path, PathBuf};
use thread_bell_core::model::{Provider, ThreadPhase, TrackerState};
use thread_bell_core::parsers::codex::{CodexEvent, parse_codex_log_row, parse_codex_rollout_line};

const BOOTSTRAP_LOG_WINDOW: i64 = 1500;
const BOOTSTRAP_TAIL_BYTES: u64 = 512 * 1024;
const ACTIVE_WINDOW_SECS: i64 = 10 * 60;

#[derive(Default)]
pub struct CodexCollector {
    last_log_id: Option<i64>,
    offsets: FileOffsets,
}

impl CodexCollector {
    pub fn poll(&mut self, state: &mut TrackerState) {
        let Some(dir) = platform::codex_dir() else {
            return;
        };
        if !dir.exists() {
            return;
        }
        let now = Utc::now();
        self.poll_state_db(&dir, state, now);
        self.poll_logs_db(&dir, state);
    }

    fn poll_state_db(&mut self, dir: &Path, state: &mut TrackerState, now: DateTime<Utc>) {
        let Some(con) = open_sqlite_readonly(&dir.join("state_5.sqlite")) else {
            return;
        };
        let mut stmt = match con.prepare(
            "SELECT id, rollout_path, updated_at, cwd, title, tokens_used, archived
             FROM threads
             ORDER BY updated_at DESC
             LIMIT 35",
        ) {
            Ok(s) => s,
            Err(_) => return,
        };
        let mut rollout_paths = Vec::new();
        {
            let Ok(rows) = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, i64>(5).unwrap_or(0),
                    row.get::<_, i64>(6).unwrap_or(0),
                ))
            }) else {
                return;
            };
            for row in rows.flatten() {
                let (tid, rollout_path, updated_at, cwd, title, tokens_used, archived) = row;
                if archived != 0 {
                    continue;
                }
                let updated_dt = DateTime::from_timestamp(updated_at, 0).unwrap_or(now);
                let t = state.ensure_thread(Provider::Codex, &tid, updated_dt);
                if !title.trim().is_empty() {
                    t.title = title.trim().to_string();
                }
                if !cwd.trim().is_empty() {
                    t.cwd = Some(cwd);
                }
                if tokens_used > 0 && t.tokens_used.is_none() {
                    t.tokens_used = Some(tokens_used as u64);
                }
                if updated_dt > t.last_event_at {
                    t.last_event_at = updated_dt;
                }
                // Tail only recently updated rollout files to keep I/O bounded.
                if (now - updated_dt).num_seconds() <= 24 * 3600 && !rollout_path.is_empty() {
                    rollout_paths.push((tid, PathBuf::from(rollout_path)));
                }
            }
        }
        drop(stmt);

        // Link parent <-> child subagent edges if present.
        if let Ok(mut edge_stmt) = con.prepare(
            "SELECT parent_thread_id, child_thread_id FROM thread_spawn_edges ORDER BY rowid DESC LIMIT 200",
        ) {
            let edges: Vec<(String, String)> = edge_stmt
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
                .map(|rows| rows.flatten().collect())
                .unwrap_or_default();
            drop(edge_stmt);
            for (parent_id, child_id) in edges {
                let ckey = thread_bell_core::model::ThreadSummary::key(Provider::Codex, &child_id);
                if let Some(child) = state.threads.get_mut(&ckey)
                    && child.parent_thread_id.is_none()
                {
                    child.parent_thread_id = Some(parent_id);
                }
            }
        }
        drop(con);

        for (tid, path) in rollout_paths.into_iter().take(18) {
            if !path.exists() {
                continue;
            }
            for line in self.offsets.read_new_lines(&path, BOOTSTRAP_TAIL_BYTES) {
                if let Some(ev) = parse_codex_rollout_line(&tid, &line) {
                    apply_codex_event(state, ev, now);
                }
            }
        }
    }

    fn poll_logs_db(&mut self, dir: &Path, state: &mut TrackerState) {
        let Some(con) = open_sqlite_readonly(&dir.join("logs_2.sqlite")) else {
            return;
        };
        if self.last_log_id.is_none() {
            let max_id: i64 = con
                .query_row("SELECT COALESCE(MAX(id), 0) FROM logs", [], |r| r.get(0))
                .unwrap_or(0);
            self.last_log_id = Some(max_id.saturating_sub(BOOTSTRAP_LOG_WINDOW));
        }
        let after_id = self.last_log_id.unwrap_or(0);
        let mut stmt = match con.prepare(
            "SELECT id, ts, ts_nanos, level, target, COALESCE(feedback_log_body, ''), thread_id
             FROM logs
             WHERE id > ?1
             ORDER BY id ASC
             LIMIT 2000",
        ) {
            Ok(s) => s,
            Err(_) => return,
        };
        let rows = stmt.query_map([after_id], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2).unwrap_or(0),
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, Option<String>>(6)?,
            ))
        });
        let Ok(rows) = rows else { return };
        let now = Utc::now();
        let mut highest = after_id;
        for row in rows.flatten() {
            let (id, ts, nanos, level, target, body, tid_col) = row;
            if id > highest {
                highest = id;
            }
            if let Some(ev) =
                parse_codex_log_row(id, ts, nanos, &level, &target, &body, tid_col.as_deref())
            {
                apply_codex_event(state, ev, now);
            }
        }
        self.last_log_id = Some(highest);
    }
}

fn apply_codex_event(state: &mut TrackerState, ev: CodexEvent, now: DateTime<Utc>) {
    match ev {
        CodexEvent::ThreadMeta {
            thread_id,
            model,
            cwd,
            transport,
            reasoning_effort,
            turn_id,
            parent_thread_id,
            timestamp,
        } => {
            let t = state.ensure_thread(Provider::Codex, &thread_id, timestamp);
            if let Some(m) = model {
                t.model = Some(m);
            }
            if let Some(c) = cwd {
                t.cwd = Some(c);
            }
            if let Some(tr) = transport {
                t.transport = Some(tr);
            }
            if let Some(e) = reasoning_effort {
                t.reasoning_effort = Some(e);
            }
            if let Some(ti) = turn_id {
                t.active_turn_id = Some(ti);
            }
            if let Some(p) = parent_thread_id {
                t.parent_thread_id = Some(p);
            }
            if timestamp > t.last_event_at {
                t.last_event_at = timestamp;
            }
        }
        CodexEvent::TurnStarted {
            thread_id,
            turn_id,
            timestamp,
        } => {
            let t = state.ensure_thread(Provider::Codex, &thread_id, timestamp);
            if (now - timestamp).num_seconds() <= ACTIVE_WINDOW_SECS {
                t.is_active = true;
                t.base_phase = Some(ThreadPhase::Thinking);
                t.turn_started_at = Some(timestamp);
            }
            if let Some(ti) = turn_id {
                t.active_turn_id = Some(ti);
            }
            if timestamp > t.last_event_at {
                t.last_event_at = timestamp;
            }
        }
        CodexEvent::TurnCompleted {
            thread_id,
            turn_id,
            timestamp,
        } => {
            let t = state.ensure_thread(Provider::Codex, &thread_id, timestamp);
            // Ignore completion of an older turn if a newer one is active.
            if turn_id.is_none() || t.active_turn_id == turn_id || !t.is_active {
                t.is_active = false;
                t.active_tool = None;
            }
            if timestamp > t.last_event_at {
                t.last_event_at = timestamp;
            }
        }
        CodexEvent::ToolActivity {
            thread_id,
            turn_id,
            tool_name,
            host_duration_ms,
            outcome,
            timestamp,
        } => {
            let t = state.ensure_thread(Provider::Codex, &thread_id, timestamp);
            if timestamp > t.last_event_at {
                t.last_event_at = timestamp;
            }
            if outcome.is_none() && (now - timestamp).num_seconds() <= ACTIVE_WINDOW_SECS {
                t.is_active = true;
                t.active_tool = Some(tool_name);
                t.base_phase = Some(ThreadPhase::ToolRunning);
            } else if let Some(ms) = host_duration_ms {
                t.phase_detail = format!("{tool_name} ({ms:.0} ms)");
                t.active_tool = None;
                if t.is_active {
                    t.base_phase = Some(ThreadPhase::Thinking);
                }
            }
            if let Some(ti) = turn_id {
                t.active_turn_id = Some(ti);
            }
        }
        CodexEvent::Response(rec) => {
            let rec = *rec;
            if let Some(m) = rec.sanitized_json.get("transport").and_then(|v| v.as_str()) {
                let t = state.ensure_thread(Provider::Codex, &rec.thread_id, rec.timestamp);
                t.transport = Some(m.to_string());
            }
            let ts = rec.timestamp;
            let status_badge = rec.status_badge.clone();
            let tid = state.push_response(rec);
            let t = state.ensure_thread(Provider::Codex, &tid, ts);
            if (now - ts).num_seconds() <= 60 && status_badge == "WS request" {
                t.is_active = true;
                t.base_phase = Some(ThreadPhase::Thinking);
            }
        }
        CodexEvent::Beacon(beacon) => {
            state.record_beacon(beacon, now);
        }
        CodexEvent::Injections { items, .. } => {
            let _ = state.record_injections(items, now);
        }
        CodexEvent::Signal {
            thread_id,
            turn_id,
            kind,
            detail,
            timestamp,
        } => {
            state.record_signal(
                Provider::Codex,
                &thread_id,
                turn_id,
                kind,
                detail,
                timestamp,
            );
        }
    }
}
