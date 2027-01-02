//! SSD-safe append-only rotating JSONL alert log (`<data_dir>/logs/alerts.jsonl`).
//!
//! Hard-capped at 5 files × 1 MiB = **5 MiB total maximum** on disk.
//! Never rewrites a growing file in place and never calls `fsync` per event.

use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use thread_bell_core::model::{AlertEvent, AlertLogStats};
use thread_bell_core::sanitize::redact_secrets;

pub const MAX_FILE_BYTES: u64 = 1024 * 1024; // 1 MiB per file
pub const MAX_FILES: usize = 5; // 5 × 1 MiB = 5 MiB hard cap

pub struct RotatingAlertLog {
    dir: PathBuf,
    max_file_bytes: u64,
    max_files: usize,
    lock: Mutex<()>,
}

impl RotatingAlertLog {
    pub fn new(data_dir: &Path) -> Self {
        Self::with_limits(data_dir.join("logs"), MAX_FILE_BYTES, MAX_FILES)
    }

    pub fn with_limits(dir: PathBuf, max_file_bytes: u64, max_files: usize) -> Self {
        Self {
            dir,
            max_file_bytes: max_file_bytes.max(256),
            max_files: max_files.max(2),
            lock: Mutex::new(()),
        }
    }

    pub fn active_path(&self) -> PathBuf {
        self.dir.join("alerts.jsonl")
    }

    fn rotated_path(&self, idx: usize) -> PathBuf {
        self.dir.join(format!("alerts.{idx}.jsonl"))
    }

    fn rotate_locked(&self) {
        let last = self.max_files - 1;
        let _ = fs::remove_file(self.rotated_path(last));
        for i in (1..last).rev() {
            let src = self.rotated_path(i);
            if src.exists() {
                let _ = fs::rename(&src, self.rotated_path(i + 1));
            }
        }
        let active = self.active_path();
        if active.exists() {
            let _ = fs::rename(&active, self.rotated_path(1));
        }
    }

    pub fn append_alerts(&self, alerts: &[AlertEvent]) -> Result<AlertLogStats, String> {
        if alerts.is_empty() {
            return Ok(self.stats(0));
        }
        let _guard = self.lock.lock().map_err(|e| e.to_string())?;
        fs::create_dir_all(&self.dir).map_err(|e| e.to_string())?;

        let mut buf = String::new();
        for a in alerts {
            let mut safe = a.clone();
            safe.detail = redact_secrets(&safe.detail);
            if let Some(ev) = &mut safe.evidence {
                ev.snippet = redact_secrets(&ev.snippet);
            }
            if let Ok(line) = serde_json::to_string(&safe) {
                buf.push_str(&line);
                buf.push('\n');
            }
        }
        if buf.is_empty() {
            return Ok(self.stats_locked(0));
        }

        let active = self.active_path();
        let curr_size = fs::metadata(&active).map(|m| m.len()).unwrap_or(0);
        if curr_size > 0 && curr_size.saturating_add(buf.len() as u64) > self.max_file_bytes {
            self.rotate_locked();
        }

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&active)
            .map_err(|e| e.to_string())?;
        file.write_all(buf.as_bytes()).map_err(|e| e.to_string())?;
        Ok(self.stats_locked(0))
    }

    pub fn load_recent(&self, limit: usize) -> (Vec<AlertEvent>, AlertLogStats) {
        let Ok(_guard) = self.lock.lock() else {
            return (Vec::new(), AlertLogStats::default());
        };
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        let mut files = vec![self.active_path()];
        for i in 1..self.max_files {
            files.push(self.rotated_path(i));
        }
        for path in files {
            if out.len() >= limit {
                break;
            }
            let Ok(text) = fs::read_to_string(&path) else {
                continue;
            };
            for line in text.lines().rev() {
                if out.len() >= limit {
                    break;
                }
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Ok(alert) = serde_json::from_str::<AlertEvent>(trimmed)
                    && seen.insert(alert.id.clone())
                {
                    out.push(alert);
                }
            }
        }
        let stats = self.stats_locked(out.len());
        (out, stats)
    }

    pub fn read_tail_jsonl(&self, max_bytes: usize) -> String {
        let Ok(_guard) = self.lock.lock() else {
            return String::new();
        };
        let path = self.active_path();
        let Ok(mut f) = File::open(&path) else {
            return String::new();
        };
        let len = f.metadata().map(|m| m.len()).unwrap_or(0);
        let skip = len.saturating_sub(max_bytes as u64);
        if skip > 0 && f.seek(SeekFrom::Start(skip)).is_err() {
            return String::new();
        }
        let mut buf = String::new();
        let _ = f.read_to_string(&mut buf);
        if skip > 0
            && let Some(pos) = buf.find('\n')
        {
            buf.drain(..=pos);
        }
        buf
    }

    pub fn prune_synthetic(&self) -> Result<(usize, AlertLogStats), String> {
        let _guard = self.lock.lock().map_err(|e| e.to_string())?;
        let mut removed = 0usize;
        let mut files = vec![self.active_path()];
        for i in 1..self.max_files {
            files.push(self.rotated_path(i));
        }
        for path in files {
            let Ok(text) = fs::read_to_string(&path) else {
                continue;
            };
            let mut kept: Vec<&str> = Vec::new();
            let mut changed = false;
            for line in text.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let is_synth = serde_json::from_str::<AlertEvent>(trimmed)
                    .map(|a| {
                        a.is_synthetic
                            || a.thread_id == "xray-self-test"
                            || a.thread_id == "wire-self-test"
                            || a.evidence
                                .as_ref()
                                .is_some_and(|e| e.source.contains("self_test"))
                    })
                    .unwrap_or(false);
                if is_synth {
                    removed += 1;
                    changed = true;
                } else {
                    kept.push(trimmed);
                }
            }
            if changed {
                if kept.is_empty() {
                    let _ = fs::remove_file(&path);
                } else {
                    let tmp = path.with_extension("jsonl.tmp");
                    let mut out = kept.join("\n");
                    out.push('\n');
                    fs::write(&tmp, out).map_err(|e| e.to_string())?;
                    fs::rename(&tmp, &path).map_err(|e| e.to_string())?;
                }
            }
        }
        Ok((removed, self.stats_locked(0)))
    }

    pub fn stats(&self, persisted_count: usize) -> AlertLogStats {
        let Ok(_guard) = self.lock.lock() else {
            return AlertLogStats::default();
        };
        self.stats_locked(persisted_count)
    }

    fn stats_locked(&self, persisted_count: usize) -> AlertLogStats {
        let active_bytes = fs::metadata(self.active_path())
            .map(|m| m.len())
            .unwrap_or(0);
        let mut total_bytes = active_bytes;
        let mut rotated_files = 0usize;
        for i in 1..self.max_files {
            if let Ok(meta) = fs::metadata(self.rotated_path(i)) {
                total_bytes = total_bytes.saturating_add(meta.len());
                rotated_files += 1;
            }
        }
        AlertLogStats {
            path: self.active_path().to_string_lossy().to_string(),
            active_bytes,
            total_bytes,
            rotated_files,
            max_file_bytes: self.max_file_bytes,
            max_files: self.max_files,
            max_total_bytes: self.max_file_bytes.saturating_mul(self.max_files as u64),
            persisted_count,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use thread_bell_core::model::{AlertEvidence, AlertKind, Provider};

    fn sample_alert(id: usize) -> AlertEvent {
        AlertEvent {
            id: format!("a-{id}"),
            provider: Provider::Codex,
            kind: AlertKind::Stuck,
            thread_id: format!("t-{id}"),
            turn_id: None,
            title: "Test thread".into(),
            model: Some("gpt-6.3-astra".into()),
            elapsed_secs: 200,
            detail: "Bearer super-secret-tok silent 200s".into(),
            timestamp: Utc::now(),
            acknowledged: false,
            evidence: Some(AlertEvidence {
                rule: "stall_timeout:model_inference_stall".into(),
                measured: "silent 200s".into(),
                threshold: Some(">= 180s".into()),
                source: "Codex local session monitor".into(),
                snippet: "No streaming delta for 200s".into(),
                reference_url: None,
                recommended_action: "Cancel & retry".into(),
            }),
            is_synthetic: false,
        }
    }

    #[test]
    fn prunes_synthetic_alerts_preserving_real_ones() {
        let dir = std::env::temp_dir().join(format!("tb-log-prune-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let log = RotatingAlertLog::with_limits(dir.clone(), 4096, 5);
        let real = sample_alert(1);
        let mut synth = sample_alert(2);
        synth.is_synthetic = true;
        synth.thread_id = "xray-self-test".into();
        log.append_alerts(&[real, synth]).unwrap();

        let (removed, _stats) = log.prune_synthetic().unwrap();
        assert_eq!(removed, 1);
        let (remaining, _) = log.load_recent(10);
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].id, "a-1");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rotates_and_caps_total_size_and_redacts_secrets() {
        let dir = std::env::temp_dir().join(format!("tb-log-rot-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let log = RotatingAlertLog::with_limits(dir.clone(), 512, 5);
        for i in 0..30 {
            log.append_alerts(&[sample_alert(i)]).unwrap();
        }
        let (recent, stats) = log.load_recent(50);
        assert!(stats.rotated_files > 0 && stats.rotated_files < 5);
        assert!(stats.total_bytes <= 5 * 1024); // strictly bounded
        assert!(!recent.is_empty());
        assert_eq!(recent[0].id, "a-29");
        assert!(!recent[0].detail.contains("super-secret-tok"));
        assert!(recent[0].detail.contains("[REDACTED]"));
        let _ = fs::remove_dir_all(&dir);
    }
}
