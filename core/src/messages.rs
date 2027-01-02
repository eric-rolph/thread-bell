//! Reset-Bell-style notification formatting.

use crate::model::{AlertEvent, AlertKind};

#[cfg(target_vendor = "apple")]
const MAX_BODY_CHARS: usize = 110;
#[cfg(not(target_vendor = "apple"))]
const MAX_BODY_CHARS: usize = 150;

/// A desktop or mobile notification. Clicking it opens `url`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Toast {
    pub title: String,
    pub body: String,
    pub footer: String,
    pub url: Option<String>,
    /// A notification replaces an earlier one with the same tag.
    pub tag: &'static str,
    pub silent: bool,
}

pub fn shorten(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let truncated: String = text.chars().take(max_chars.saturating_sub(1)).collect();
    if let Some(pos) = truncated.rfind(' ')
        && pos > max_chars / 2
    {
        format!("{}…", truncated[..pos].trim_end())
    } else {
        format!("{}…", truncated.trim_end())
    }
}

pub fn format_duration(secs: i64) -> String {
    let secs = secs.max(0);
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        let m = secs / 60;
        let s = secs % 60;
        if s == 0 {
            format!("{m}m")
        } else {
            format!("{m}m {s}s")
        }
    } else {
        format!("{}h {}m", secs / 3600, (secs % 3600) / 60)
    }
}

/// Formats at most one toast per evaluation tick so bursts never flood the OS notification center.
pub fn from_alerts(alerts: &[AlertEvent], dashboard_url: &str) -> Option<Toast> {
    match alerts {
        [] => None,
        [alert] => Some(one(alert, dashboard_url)),
        many => {
            let urgent = many.iter().filter(|a| a.kind.is_urgent()).count();
            let title = if urgent > 0 {
                format!("{urgent} urgent alerts ({} total)", many.len())
            } else {
                format!("{} thread updates", many.len())
            };
            let lines: Vec<String> = many
                .iter()
                .take(3)
                .map(|a| format!("{}: {}", a.provider.name(), headline_suffix(a)))
                .collect();
            Some(Toast {
                title,
                body: shorten(&lines.join("\n"), MAX_BODY_CHARS),
                footer: "Thread Bell · Open dashboard for details".into(),
                url: Some(format!("{dashboard_url}?open=alerts")),
                tag: "thread-bell-batch",
                silent: true,
            })
        }
    }
}

fn headline_suffix(a: &AlertEvent) -> String {
    match a.kind {
        AlertKind::Stuck => format!("stuck ({})", format_duration(a.elapsed_secs)),
        AlertKind::SuspectStall => format!("quiet ({})", format_duration(a.elapsed_secs)),
        AlertKind::RateLimited => "rate limited".into(),
        AlertKind::Error => "error".into(),
        AlertKind::NeedsInput => "waiting for input".into(),
        AlertKind::Completed => format!("done ({})", format_duration(a.elapsed_secs)),
        AlertKind::TrackingBeacon => "tracking beacon".into(),
        AlertKind::GlobalDegradation => "global nerf/degradation".into(),
        AlertKind::SilentInterference => "silent interference".into(),
    }
}

pub fn one(alert: &AlertEvent, dashboard_url: &str) -> Toast {
    let provider = alert.provider.name();
    let title = match alert.kind {
        AlertKind::Stuck => format!("{provider} may be stuck"),
        AlertKind::SuspectStall => format!("{provider} gone quiet"),
        AlertKind::RateLimited => format!("{provider} rate limited"),
        AlertKind::Error => format!("{provider} turn error"),
        AlertKind::NeedsInput => format!("{provider} needs input"),
        AlertKind::Completed => format!("{provider} finished"),
        AlertKind::TrackingBeacon => format!("{provider} tracking beacon"),
        AlertKind::GlobalDegradation => format!("{provider} global degradation"),
        AlertKind::SilentInterference => format!("{provider} hidden interference"),
    };
    let model_part = alert
        .model
        .as_deref()
        .map(|m| format!("{m} · "))
        .unwrap_or_default();
    let body = shorten(&format!("{model_part}{}", alert.detail), MAX_BODY_CHARS);
    let url = match alert.kind {
        AlertKind::TrackingBeacon => format!("{dashboard_url}?tab=audit&alert={}", alert.id),
        AlertKind::GlobalDegradation => {
            let entry_id = alert
                .thread_id
                .strip_prefix("pulse:")
                .unwrap_or(&alert.thread_id);
            format!(
                "{dashboard_url}?tab=pulse&pulse={entry_id}&alert={}",
                alert.id
            )
        }
        AlertKind::SilentInterference => {
            format!(
                "{dashboard_url}?tab=xray&thread={}&alert={}",
                alert.thread_id, alert.id
            )
        }
        _ => format!(
            "{dashboard_url}?tab=inspector&thread={}&alert={}",
            alert.thread_id, alert.id
        ),
    };
    let tag = match alert.kind {
        AlertKind::TrackingBeacon => "tracking-beacon",
        AlertKind::GlobalDegradation => "global-pulse",
        AlertKind::SilentInterference => "silent-interference",
        _ => match (alert.provider, alert.kind) {
            (crate::model::Provider::Codex, AlertKind::Stuck) => "codex-stuck",
            (crate::model::Provider::Codex, _) => "codex-update",
            (crate::model::Provider::Claude, AlertKind::Stuck) => "claude-stuck",
            (crate::model::Provider::Claude, _) => "claude-update",
            (crate::model::Provider::Antigravity, AlertKind::Stuck) => "antigravity-stuck",
            (crate::model::Provider::Antigravity, _) => "antigravity-update",
        },
    };
    Toast {
        title,
        body,
        footer: format!("{} · Thread Bell", alert.title),
        url: Some(url),
        tag,
        silent: true,
    }
}

pub fn welcome(dashboard_url: &str) -> Toast {
    Toast {
        title: "Thread Bell is watching".into(),
        body: "Monitoring Codex, Claude Code, and Antigravity for stalls, rate limits, and long turn completions.".into(),
        footer: "Thread Bell".into(),
        url: Some(dashboard_url.to_string()),
        tag: "thread-bell-app",
        silent: true,
    }
}

pub fn sample(dashboard_url: &str) -> Toast {
    Toast {
        title: "Test: Codex may be stuck".into(),
        body: "gpt-6.3-astra · No backend event for 3m 12s while thinking.".into(),
        footer: "Thread Bell · Click to open dashboard".into(),
        url: Some(dashboard_url.to_string()),
        tag: "thread-bell-app",
        silent: true,
    }
}

pub fn problem(title: &str, body: String) -> Toast {
    Toast {
        title: title.into(),
        body,
        footer: "Thread Bell".into(),
        url: None,
        tag: "thread-bell-app",
        silent: true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Provider;
    use chrono::Utc;

    #[test]
    fn formats_single_and_batch_alerts() {
        let a = AlertEvent {
            id: "1".into(),
            provider: Provider::Codex,
            kind: AlertKind::Stuck,
            thread_id: "t1".into(),
            turn_id: None,
            title: "Build test".into(),
            model: Some("gpt-6.3-astra".into()),
            elapsed_secs: 195,
            detail: "No backend event for 195s".into(),
            timestamp: Utc::now(),
            acknowledged: false,
            evidence: None,
            is_synthetic: false,
        };
        let t = from_alerts(std::slice::from_ref(&a), "http://127.0.0.1:17840").unwrap();
        assert_eq!(t.title, "Codex may be stuck");
        assert!(t.body.contains("gpt-6.3-astra"));
        assert_eq!(t.tag, "codex-stuck");
        assert_eq!(
            t.url.as_deref(),
            Some("http://127.0.0.1:17840?tab=inspector&thread=t1&alert=1")
        );

        let gp = AlertEvent {
            id: "gp1".into(),
            kind: AlertKind::GlobalDegradation,
            thread_id: "pulse:gemini-4-neon".into(),
            ..a.clone()
        };
        assert_eq!(
            one(&gp, "http://127.0.0.1:17840").url.as_deref(),
            Some("http://127.0.0.1:17840?tab=pulse&pulse=gemini-4-neon&alert=gp1")
        );

        let tb = AlertEvent {
            id: "tb1".into(),
            kind: AlertKind::TrackingBeacon,
            thread_id: "beacon:s-cdn.anthropic.com".into(),
            ..a.clone()
        };
        assert_eq!(
            one(&tb, "http://127.0.0.1:17840").url.as_deref(),
            Some("http://127.0.0.1:17840?tab=audit&alert=tb1")
        );

        let si = AlertEvent {
            id: "si1".into(),
            kind: AlertKind::SilentInterference,
            thread_id: "sess-1".into(),
            ..a.clone()
        };
        assert_eq!(
            one(&si, "http://127.0.0.1:17840").url.as_deref(),
            Some("http://127.0.0.1:17840?tab=xray&thread=sess-1&alert=si1")
        );

        let b = AlertEvent {
            provider: Provider::Claude,
            ..a.clone()
        };
        let batch = from_alerts(&[a, b], "http://127.0.0.1:17840").unwrap();
        assert_eq!(batch.title, "2 urgent alerts (2 total)");
        assert_eq!(batch.tag, "thread-bell-batch");
        assert_eq!(
            batch.url.as_deref(),
            Some("http://127.0.0.1:17840?open=alerts")
        );
    }
}
