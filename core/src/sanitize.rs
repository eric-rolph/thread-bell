//! Header/secret sanitization and Server-Timing parser.

use crate::model::{MetadataRow, TimingBreakdown};
use std::collections::BTreeMap;

const SENSITIVE_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "api-key",
    "x-goog-api-key",
    "x-antigravity-csrf-token",
    "x-auth-token",
    "x-session-token",
    "cf-access-jwt-assertion",
    "x-openai-api-key",
    "openai-api-key",
    "anthropic-api-key",
];

pub fn is_sensitive_header(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    SENSITIVE_HEADERS.iter().any(|s| *s == lower)
        || lower.contains("authorization")
        || lower.contains("cookie")
        || lower.contains("csrf")
        || lower.ends_with("-secret")
        || lower.ends_with("-token") && !lower.contains("tokens")
}

/// Drops sensitive headers and redacts secret values in the remaining headers.
pub fn sanitize_headers<I, K, V>(headers: I) -> BTreeMap<String, String>
where
    I: IntoIterator<Item = (K, V)>,
    K: AsRef<str>,
    V: AsRef<str>,
{
    let mut out = BTreeMap::new();
    for (k, v) in headers {
        let key = k.as_ref().trim().to_ascii_lowercase();
        if key.is_empty() || is_sensitive_header(&key) {
            continue;
        }
        out.insert(key, redact_secrets(v.as_ref()));
    }
    out
}

/// Redacts common bearer tokens, API key prefixes, and JWTs without pulling in regex.
pub fn redact_secrets(input: &str) -> String {
    if input.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;

    // Fast path: Bearer <token>
    let mut s = input.to_string();
    for prefix in ["Bearer ", "bearer "] {
        while let Some(pos) = s.find(prefix) {
            let start = pos + prefix.len();
            let rest = &s[start..];
            if rest.starts_with("[REDACTED]") {
                break;
            }
            let end = rest
                .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | '}'))
                .unwrap_or(rest.len());
            if end == 0 {
                break;
            }
            s.replace_range(start..start + end, "[REDACTED]");
        }
    }

    // Token prefix scrubber
    const KEY_PREFIXES: &[&str] = &[
        "sk-ant-", "sk-proj-", "sk-", "AIza", "ghp_", "gho_", "ghu_", "xoxb-", "xoxp-",
    ];
    let chars = s.as_bytes();
    while i < chars.len() {
        let slice = &s[i..];
        let mut matched_prefix = None;
        for p in KEY_PREFIXES {
            if let Some(rest) = slice.strip_prefix(p) {
                let tok_len = rest
                    .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-')))
                    .unwrap_or(rest.len());
                if tok_len >= 12 {
                    matched_prefix = Some(p.len() + tok_len);
                    break;
                }
            }
        }
        if let Some(len) = matched_prefix {
            out.push_str("[REDACTED]");
            i += len;
            continue;
        }
        // JWT shape: eyJ... . eyJ... . ...
        if slice.starts_with("eyJ") {
            let tok_len = slice
                .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')))
                .unwrap_or(slice.len());
            let candidate = &slice[..tok_len];
            let dots = candidate.bytes().filter(|b| *b == b'.').count();
            if dots == 2 && tok_len >= 30 {
                out.push_str("[REDACTED]");
                i += tok_len;
                continue;
            }
        }
        let ch = slice.chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Parses an HTTP `Server-Timing` header into a structured `TimingBreakdown` and optional rows.
pub fn parse_server_timing(header: &str) -> (TimingBreakdown, Vec<MetadataRow>) {
    let mut timing = TimingBreakdown::default();
    let mut rows = Vec::new();
    for entry in header.split(',') {
        let mut parts = entry.split(';').map(str::trim);
        let Some(name) = parts.next().filter(|s| !s.is_empty()) else {
            continue;
        };
        let mut dur_ms: Option<f64> = None;
        let mut desc: Option<String> = None;
        for param in parts {
            if let Some(val) = param.strip_prefix("dur=") {
                dur_ms = val.trim_matches('"').parse::<f64>().ok();
            } else if let Some(val) = param.strip_prefix("desc=") {
                desc = Some(val.trim_matches('"').to_string());
            }
        }
        if let Some(ms) = dur_ms {
            let lower = name.to_ascii_lowercase();
            if lower.contains("total") && timing.server_timing_total_ms.is_none() {
                timing.server_timing_total_ms = Some(ms);
            } else if lower.contains("pre_inference") || lower.contains("prefill") {
                timing.pre_inference_ms = Some(ms);
            } else if lower == "ttft" || lower.contains("first_token") {
                timing.ttft_ms = Some(ms);
            }
            let val = match desc {
                Some(d) => format!("{ms:.3} ms ({d})"),
                None => format!("{ms:.3} ms"),
            };
            rows.push(MetadataRow::new(
                format!("server-timing · {name}"),
                val,
                "duration",
                None,
                "timing",
            ));
        }
    }
    (timing, rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_sensitive_headers_and_redacts_values() {
        let raw = vec![
            ("Authorization", "Bearer secret-jwt-token"),
            ("Cookie", "session=abc"),
            ("x-api-key", "sk-12345678901234567890"),
            ("x-codex-safety-buffering-enabled", "true"),
            ("x-codex-safety-buffering-faster-model", "gpt-6-luna"),
            ("x-oai-request-id", "req_abc123"),
            ("x-antigravity-csrf-token", "csrf-xyz"),
        ];
        let clean = sanitize_headers(raw);
        assert!(!clean.contains_key("authorization"));
        assert!(!clean.contains_key("cookie"));
        assert!(!clean.contains_key("x-api-key"));
        assert!(!clean.contains_key("x-antigravity-csrf-token"));
        assert_eq!(
            clean
                .get("x-codex-safety-buffering-enabled")
                .map(String::as_str),
            Some("true")
        );
        assert_eq!(
            clean
                .get("x-codex-safety-buffering-faster-model")
                .map(String::as_str),
            Some("gpt-6-luna")
        );
    }

    #[test]
    fn redacts_inline_secrets() {
        let text = "Authorization: Bearer abc123def456 key=sk-proj-1234567890abcdef1234 ai=AIzaSyAbCdEfGhIjKlMnOpQrSt";
        let clean = redact_secrets(text);
        assert!(!clean.contains("abc123def456"));
        assert!(!clean.contains("sk-proj-1234567890"));
        assert!(!clean.contains("AIzaSyAbCdEfGhIjKl"));
        assert!(clean.contains("[REDACTED]"));
    }

    #[test]
    fn parses_server_timing_header() {
        let (t, rows) = parse_server_timing(
            "total;dur=3648.712, pre_inference;dur=48.808483, route;desc=\"edge\";dur=2.5",
        );
        assert_eq!(t.server_timing_total_ms, Some(3648.712));
        assert_eq!(t.pre_inference_ms, Some(48.808483));
        assert_eq!(rows.len(), 3);
    }
}
