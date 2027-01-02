//! C FFI and JNI bridge allowing the iOS and Android apps to share `thread-bell-core`.

#[cfg(target_os = "android")]
mod android;

use chrono::DateTime;
use serde::{Deserialize, Serialize};
use std::ffi::{CStr, CString, c_char};
use thread_bell_core::forensics::ForensicAudit;
use thread_bell_core::injections::XraySummary;
use thread_bell_core::messages;
use thread_bell_core::model::{
    AlertEvent, AlertLogStats, AlertSettings, HealthSummary, ObserverState, ThreadSummary,
    TrackerSnapshot, TrackerState,
};
use thread_bell_core::pulse::GlobalPulse;

#[derive(Deserialize)]
struct Input {
    /// Serialized `TrackerState` from the previous call, or null on first run.
    state: Option<String>,
    settings: AlertSettings,
    /// Snapshot returned by the desktop Thread Bell server's `/api/v1/snapshot`.
    snapshot: TrackerSnapshot,
    /// Seconds since 1970.
    now: i64,
}

#[derive(Serialize)]
struct Notification {
    title: String,
    body: String,
    footer: String,
    url: Option<String>,
    tag: &'static str,
}

#[derive(Serialize)]
struct Output {
    state: String,
    notification: Option<Notification>,
    observer: ObserverState,
    threads: Vec<ThreadSummary>,
    alerts: Vec<AlertEvent>,
    forensics: ForensicAudit,
    pulse: GlobalPulse,
    xray: XraySummary,
    alert_log: AlertLogStats,
    health: HealthSummary,
}

fn process(input_json: &str) -> Result<String, String> {
    let input: Input = serde_json::from_str(input_json).map_err(|e| e.to_string())?;
    let now = DateTime::from_timestamp(input.now, 0).ok_or("bad timestamp")?;
    let mut state: TrackerState = input
        .state
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| TrackerState::new(input.snapshot.host.clone()));
    state.host = input.snapshot.host.clone();
    state.settings = input.settings;
    state.observer = input.snapshot.observer;
    state.forensics = input.snapshot.forensics;
    state.pulse = input.snapshot.pulse;
    state.asar_archives = input.snapshot.xray.archives;
    state.archives_scanned_at = input.snapshot.xray.archives_scanned_at;
    state.recent_interference = input.snapshot.xray.recent_interference;

    // Merge server-supplied threads into local state for mobile deduplication & alert evaluation.
    for thread in input.snapshot.threads {
        let key = ThreadSummary::key(thread.provider, &thread.thread_id);
        state.threads.insert(key, thread);
    }
    let fresh_alerts = state.evaluate(now);
    // Keep desktop alert history synced too.
    for alert in input.snapshot.alerts {
        if !state.alerts.iter().any(|existing| existing.id == alert.id) {
            state.alerts.push(alert);
        }
    }
    state.alerts.sort_by_key(|a| std::cmp::Reverse(a.timestamp));
    state.alerts.truncate(200);

    let snap = state.snapshot(now);
    let output = Output {
        state: serde_json::to_string(&state).map_err(|e| e.to_string())?,
        notification: messages::from_alerts(&fresh_alerts, "threadbell://live").map(|t| {
            Notification {
                title: t.title,
                body: t.body,
                footer: t.footer,
                url: t.url,
                tag: t.tag,
            }
        }),
        observer: snap.observer,
        threads: snap.threads,
        alerts: snap.alerts,
        forensics: snap.forensics,
        pulse: snap.pulse,
        xray: snap.xray,
        alert_log: snap.alert_log,
        health: snap.health,
    };
    serde_json::to_string(&output).map_err(|e| e.to_string())
}

fn to_c(text: String) -> *mut c_char {
    CString::new(text).unwrap_or_default().into_raw()
}

/// Processes a desktop snapshot through `thread-bell-core`. Free result with `thread_bell_free`.
///
/// # Safety
/// `input` must be null or a valid null-terminated UTF-8 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn thread_bell_process(input: *const c_char) -> *mut c_char {
    if input.is_null() {
        return std::ptr::null_mut();
    }
    let input = unsafe { CStr::from_ptr(input) }.to_string_lossy();
    match std::panic::catch_unwind(|| process(&input)) {
        Ok(Ok(out)) => to_c(out),
        _ => std::ptr::null_mut(),
    }
}

/// Frees a string returned by `thread_bell_process`.
///
/// # Safety
/// `text` must be null or have been returned by `thread_bell_process`, and not used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn thread_bell_free(text: *mut c_char) {
    if !text.is_null() {
        drop(unsafe { CString::from_raw(text) });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use thread_bell_core::model::{Provider, ThreadPhase};

    fn call(val: &serde_json::Value) -> Option<serde_json::Value> {
        let c_in = CString::new(val.to_string()).unwrap();
        unsafe {
            let ptr = thread_bell_process(c_in.as_ptr());
            if ptr.is_null() {
                return None;
            }
            let out = serde_json::from_slice(CStr::from_ptr(ptr).to_bytes()).unwrap();
            thread_bell_free(ptr);
            Some(out)
        }
    }

    #[test]
    fn ffi_first_run_silent_then_stuck_alert_once() {
        let now = 1_798_700_000i64;
        let mut t = ThreadSummary::new(
            Provider::Codex,
            "tid-1".into(),
            DateTime::from_timestamp(now - 250, 0).unwrap(),
        );
        t.is_active = true;
        t.active_turn_id = Some("turn-1".into());
        t.base_phase = Some(ThreadPhase::Thinking);

        let snap = json!({
            "host": "eric-pc",
            "observer": {},
            "settings": {},
            "threads": [t],
            "alerts": [],
            "forensics": { "opt_outs_set": 2, "opt_outs_total": 5, "umber_finch_clean": true },
            "pulse": { "enabled": true, "elevated_count": 1, "spike_count": 0 }
        });
        let first =
            call(&json!({ "state": null, "settings": {}, "snapshot": snap, "now": now })).unwrap();
        assert!(first["notification"].is_null());
        assert_eq!(first["forensics"]["opt_outs_set"], 2);
        assert_eq!(first["forensics"]["umber_finch_clean"], true);
        assert_eq!(first["pulse"]["elevated_count"], 1);
        assert!(first["xray"].is_object());
        assert!(first["health"]["score"].as_u64().unwrap_or(101) <= 100);
        assert!(first["alert_log"].is_object());

        let mut t2 = t.clone();
        t2.active_turn_id = Some("turn-2".into());
        let snap2 = json!({
            "host": "eric-pc",
            "observer": {},
            "settings": {},
            "threads": [t2],
            "alerts": []
        });
        let second = call(
            &json!({ "state": first["state"], "settings": {}, "snapshot": snap2, "now": now + 10 }),
        )
        .unwrap();
        assert_eq!(second["notification"]["title"], "Codex may be stuck");

        let third = call(&json!({ "state": second["state"], "settings": {}, "snapshot": snap2, "now": now + 20 })).unwrap();
        assert!(third["notification"].is_null());
    }

    #[test]
    fn null_and_garbage_are_safe() {
        unsafe {
            assert!(thread_bell_process(std::ptr::null()).is_null());
            thread_bell_free(std::ptr::null_mut());
        }
        assert!(call(&json!("bad")).is_none());
    }
}
