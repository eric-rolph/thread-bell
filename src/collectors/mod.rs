//! Strictly read-only local telemetry collectors for Codex, Claude Code, and Antigravity.

pub mod antigravity;
pub mod asar;
pub mod claude;
pub mod codex;
pub mod forensics;
pub mod pulse;

use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::Duration;
use thread_bell_core::model::TrackerState;

/// Tracks byte offsets so JSONL tailing is O(delta) and never re-reads multi-GB files.
#[derive(Default)]
pub struct FileOffsets {
    offsets: HashMap<PathBuf, u64>,
}

impl FileOffsets {
    /// Reads newly appended complete lines from `path`.
    /// On first sight of a file, skips to `max(0, len - bootstrap_tail_bytes)` and discards the partial first line.
    pub fn read_new_lines(&mut self, path: &Path, bootstrap_tail_bytes: u64) -> Vec<String> {
        let Ok(meta) = std::fs::metadata(path) else {
            return Vec::new();
        };
        let len = meta.len();
        let is_new = !self.offsets.contains_key(path);
        let mut pos = if is_new {
            len.saturating_sub(bootstrap_tail_bytes)
        } else {
            *self.offsets.get(path).unwrap_or(&0)
        };
        if len < pos {
            pos = 0; // File truncated/rotated
        }
        if len == pos {
            return Vec::new();
        }
        let Ok(mut file) = File::open(path) else {
            return Vec::new();
        };
        if file.seek(SeekFrom::Start(pos)).is_err() {
            return Vec::new();
        }
        let mut reader = BufReader::new(file);
        let mut lines = Vec::new();
        let mut skipped_partial = !is_new || pos == 0;
        let mut buf = String::new();
        loop {
            buf.clear();
            match reader.read_line(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    // Only commit complete newline-terminated lines so partial writes are retried next tick.
                    if !buf.ends_with('\n') {
                        break;
                    }
                    pos += n as u64;
                    if !skipped_partial {
                        skipped_partial = true;
                        continue;
                    }
                    let trimmed = buf.trim_end_matches(['\r', '\n']);
                    if !trimmed.is_empty() {
                        lines.push(trimmed.to_string());
                    }
                }
                Err(_) => break,
            }
        }
        self.offsets.insert(path.to_path_buf(), pos);
        lines
    }
}

pub fn open_sqlite_readonly(path: &Path) -> Option<rusqlite::Connection> {
    if !path.exists() {
        return None;
    }
    let flags =
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let con = rusqlite::Connection::open_with_flags(path, flags).ok()?;
    let _ = con.busy_timeout(Duration::from_millis(250));
    let _ = con.execute_batch("PRAGMA query_only = ON;");
    Some(con)
}

pub struct Collectors {
    codex: codex::CodexCollector,
    claude: claude::ClaudeCollector,
    antigravity: antigravity::AntigravityCollector,
    last_forensic_scan: Option<std::time::Instant>,
}

impl Default for Collectors {
    fn default() -> Self {
        Self::new()
    }
}

impl Collectors {
    pub fn new() -> Self {
        Self {
            codex: codex::CodexCollector::default(),
            claude: claude::ClaudeCollector::default(),
            antigravity: antigravity::AntigravityCollector::default(),
            last_forensic_scan: None,
        }
    }

    pub fn poll_all(&mut self, state: &mut TrackerState) {
        self.codex.poll(state);
        self.claude.poll(state);
        self.antigravity.poll(state);
        let due = self
            .last_forensic_scan
            .is_none_or(|t| t.elapsed() >= Duration::from_secs(60));
        if due {
            let now = chrono::Utc::now();
            let audit = forensics::scan_local_machine(now);
            state.update_forensic_scan(audit, now);
            self.last_forensic_scan = Some(std::time::Instant::now());
        }
    }
}
