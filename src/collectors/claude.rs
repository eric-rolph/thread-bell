use crate::collectors::FileOffsets;
use crate::platform;
use chrono::{DateTime, Utc};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use thread_bell_core::model::{Provider, ThreadPhase, TrackerState};
use thread_bell_core::parsers::claude::{
    ClaudeEvent, parse_claude_jsonl_line, parse_claude_session_file,
};

const BOOTSTRAP_TAIL_BYTES: u64 = 512 * 1024;
const STALE_BUSY_SECS: i64 = 15 * 60;

#[derive(Default)]
pub struct ClaudeCollector {
    offsets: FileOffsets,
    known_sessions: HashMap<String, DateTime<Utc>>,
    last_api_request_at: HashMap<String, DateTime<Utc>>,
}

impl ClaudeCollector {
    pub fn poll(&mut self, state: &mut TrackerState) {
        let Some(dir) = platform::claude_dir() else {
            return;
        };
        if !dir.exists() {
            return;
        }
        let now = Utc::now();
        let mut active_from_session_file: HashMap<String, bool> = HashMap::new();

        // 1. Read ~/.claude/sessions/*.json
        let sessions_dir = dir.join("sessions");
        if let Ok(entries) = std::fs::read_dir(&sessions_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|s| s.to_str()) != Some("json") {
                    continue;
                }
                let Ok(raw) = std::fs::read_to_string(&path) else {
                    continue;
                };
                let Some(info) = parse_claude_session_file(&raw) else {
                    continue;
                };
                let updated = info
                    .prompted_at
                    .max(info.updated_at)
                    .or(info.started_at)
                    .unwrap_or(now);
                let is_busy_raw = info.status.eq_ignore_ascii_case("busy");
                let fresh = (now - updated).num_seconds() <= STALE_BUSY_SECS;
                let is_busy = is_busy_raw && fresh;

                let t = state.ensure_thread(Provider::Claude, &info.session_id, updated);
                if let Some(name) = info.name.filter(|n| !n.trim().is_empty()) {
                    t.title = name;
                }
                if let Some(cwd) = info.cwd {
                    t.cwd = Some(cwd);
                }
                if let Some(started) = info.started_at {
                    t.started_at = Some(started);
                }
                if updated > t.last_event_at {
                    t.last_event_at = updated;
                }
                t.is_active = is_busy;
                if is_busy && t.base_phase.is_none() {
                    t.base_phase = Some(ThreadPhase::Thinking);
                }
                active_from_session_file.insert(info.session_id.clone(), is_busy);
                self.known_sessions.insert(info.session_id, updated);
            }
        }

        // 2. Tail top-20 most recently modified JSONL files in ~/.claude/projects/**/*.jsonl
        let projects_dir = dir.join("projects");
        let mut jsonls: Vec<(std::time::SystemTime, PathBuf)> = Vec::new();
        collect_jsonls(&projects_dir, 0, &mut jsonls);
        jsonls.sort_by_key(|b| std::cmp::Reverse(b.0));

        for (_, path) in jsonls.into_iter().take(20) {
            let fallback_sid = path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("claude-session")
                .to_string();
            for line in self.offsets.read_new_lines(&path, BOOTSTRAP_TAIL_BYTES) {
                if let Some(ev) = parse_claude_jsonl_line(&fallback_sid, &line) {
                    apply_claude_event(
                        state,
                        ev,
                        &active_from_session_file,
                        &mut self.last_api_request_at,
                        now,
                    );
                }
            }
        }
    }
}

fn collect_jsonls(dir: &Path, depth: u8, out: &mut Vec<(std::time::SystemTime, PathBuf)>) {
    if depth > 4 || !dir.exists() {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_jsonls(&path, depth + 1, out);
        } else if path.extension().and_then(|s| s.to_str()) == Some("jsonl")
            && let Ok(meta) = entry.metadata()
            && let Ok(mtime) = meta.modified()
        {
            out.push((mtime, path));
        }
    }
}

fn apply_claude_event(
    state: &mut TrackerState,
    ev: ClaudeEvent,
    session_busy: &HashMap<String, bool>,
    last_req_at: &mut HashMap<String, DateTime<Utc>>,
    now: DateTime<Utc>,
) {
    match ev {
        ClaudeEvent::Title { session_id, title } => {
            let t = state.ensure_thread(Provider::Claude, &session_id, now);
            t.title = title;
        }
        ClaudeEvent::ApiRoute {
            session_id,
            provider,
            timestamp,
            ..
        } => {
            let t = state.ensure_thread(Provider::Claude, &session_id, timestamp);
            t.transport = Some(format!("anthropic:{provider}"));
            if timestamp > t.last_event_at {
                t.last_event_at = timestamp;
            }
        }
        ClaudeEvent::ApiRequest {
            session_id,
            request_id,
            model,
            timestamp,
            ..
        } => {
            last_req_at.insert(session_id.clone(), timestamp);
            let t = state.ensure_thread(Provider::Claude, &session_id, timestamp);
            if let Some(m) = model {
                t.model = Some(m);
            }
            t.active_turn_id = Some(request_id);
            if timestamp > t.last_event_at {
                t.last_event_at = timestamp;
            }
            if session_busy.get(&session_id).copied().unwrap_or(false)
                || (now - timestamp).num_seconds() <= 120
            {
                t.is_active = true;
                t.base_phase = Some(ThreadPhase::Thinking);
            }
        }
        ClaudeEvent::ToolStarted {
            session_id,
            tool_name,
            timestamp,
            ..
        } => {
            let t = state.ensure_thread(Provider::Claude, &session_id, timestamp);
            if timestamp > t.last_event_at {
                t.last_event_at = timestamp;
            }
            if session_busy.get(&session_id).copied().unwrap_or(false)
                || (now - timestamp).num_seconds() <= 120
            {
                t.is_active = true;
                t.active_tool = Some(tool_name);
                t.base_phase = Some(ThreadPhase::ToolRunning);
            }
        }
        ClaudeEvent::AssistantResponse(rec) => {
            let mut rec = *rec;
            // Pair with the preceding api-request timestamp to compute end-to-end latency.
            if rec.timing.total_ms.is_none()
                && let Some(req_ts) = last_req_at.remove(&rec.thread_id)
            {
                let ms = (rec.timestamp - req_ts).num_milliseconds();
                if (0..=600_000).contains(&ms) {
                    rec.timing.total_ms = Some(ms as f64);
                    rec.rows.insert(
                        0,
                        thread_bell_core::model::MetadataRow::new(
                            "timing.total_ms",
                            format!("{ms} ms"),
                            "duration",
                            None,
                            "timing",
                        ),
                    );
                }
            }
            let badge = rec.status_badge.clone();
            let ts = rec.timestamp;
            let sid = state.push_response(rec);
            let t = state.ensure_thread(Provider::Claude, &sid, ts);
            if badge == "Final answer" && !session_busy.get(&sid).copied().unwrap_or(false) {
                t.is_active = false;
                t.active_tool = None;
            }
        }
        ClaudeEvent::Injections { items, .. } => {
            let _ = state.record_injections(items, now);
        }
        ClaudeEvent::Signal {
            session_id,
            kind,
            detail,
            timestamp,
        } => {
            state.record_signal(Provider::Claude, &session_id, None, kind, detail, timestamp);
        }
    }
}
