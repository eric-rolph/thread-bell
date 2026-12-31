pub mod antigravity;
pub mod claude;
pub mod codex;
pub mod wire;

use chrono::{DateTime, Utc};

/// Parses RFC 3339 timestamps as well as SQLite/Go space-separated variants like
/// `2026-12-31 06:58:21.2228744+00:00`.
pub fn parse_timestamp(raw: &str) -> Option<DateTime<Utc>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return Some(dt.with_timezone(&Utc));
    }
    let normalized = if trimmed.len() > 11 && trimmed.as_bytes()[10] == b' ' {
        let mut s = trimmed.to_string();
        s.replace_range(10..11, "T");
        s
    } else {
        trimmed.to_string()
    };
    DateTime::parse_from_rfc3339(&normalized)
        .ok()
        .map(|dt| dt.with_timezone(&Utc))
}

pub fn from_unix_millis(ms: i64) -> Option<DateTime<Utc>> {
    DateTime::from_timestamp_millis(ms)
}

pub fn from_unix_secs(secs: i64, nanos: u32) -> Option<DateTime<Utc>> {
    DateTime::from_timestamp(secs, nanos)
}

/// Extracts `key=value` or `key="value"` from structured Rust tracing span strings.
pub fn extract_kv<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    let mut search = text;
    while let Some(pos) = search.find(key) {
        let before_ok = pos == 0
            || !matches!(
                search.as_bytes()[pos - 1],
                b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' | b'.'
            );
        let after = &search[pos + key.len()..];
        if before_ok && let Some(rest) = after.strip_prefix('=') {
            if let Some(quoted) = rest.strip_prefix('"') {
                let end = quoted.find('"')?;
                return Some(&quoted[..end]);
            }
            let end = rest
                .find(|c: char| c.is_whitespace() || matches!(c, '}' | ',' | ':' | ';'))
                .unwrap_or(rest.len());
            return Some(&rest[..end]);
        }
        search = after;
    }
    None
}
