//! SSD-safe settings and pairing token storage (writes only on user change, never on timers).

use serde::{Deserialize, Serialize};
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use thread_bell_core::model::AlertSettings;

const FILE_NAME: &str = "settings.json";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct PersistedConfig {
    pub settings: AlertSettings,
    pub pairing_token: String,
    pub watched_threads: Vec<String>,
    pub muted_threads: Vec<String>,
    pub acked_alert_ids: Vec<String>,
}

impl Default for PersistedConfig {
    fn default() -> Self {
        Self {
            settings: AlertSettings::default(),
            pairing_token: generate_token(),
            watched_threads: Vec::new(),
            muted_threads: Vec::new(),
            acked_alert_ids: Vec::new(),
        }
    }
}

pub fn generate_token() -> String {
    let mut out = String::with_capacity(32);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    for i in 0..2u64 {
        let mut h = RandomState::new().build_hasher();
        h.write_u128(nanos);
        h.write_u64(i);
        h.write_u32(std::process::id());
        out.push_str(&format!("{:016x}", h.finish()));
    }
    out
}

pub fn load(dir: &Path) -> PersistedConfig {
    let path = dir.join(FILE_NAME);
    let mut cfg: PersistedConfig = std::fs::read_to_string(&path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    if cfg.pairing_token.len() < 16 {
        cfg.pairing_token = generate_token();
        let _ = save(dir, &cfg);
    }
    cfg
}

pub fn save(dir: &Path, cfg: &PersistedConfig) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = dir.join(FILE_NAME);
    let tmp = dir.join(format!("{FILE_NAME}.tmp"));
    let json = serde_json::to_string_pretty(cfg).map_err(|e| e.to_string())?;
    std::fs::write(&tmp, json).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, &path).map_err(|e| e.to_string())
}
