//! Embedded HTTP + SSE dashboard and mobile sync server.

use crate::platform;
use crate::store::{self, PersistedConfig};
use axum::Router;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Json};
use axum::routing::{get, post};
use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use thread_bell_core::forensics::{BeaconEvent, classify_telemetry_url, parse_sanitized_url_parts};
use thread_bell_core::messages;
use thread_bell_core::model::{
    AlertEvent, AlertSettings, ObserverMode, Provider, ResponseRecord, ThreadSummary,
    TrackerSnapshot, TrackerState,
};
use thread_bell_core::parsers::wire::{EventFlagCount, WireIngestPayload, parse_wire_payload};
use thread_bell_core::pulse::GlobalPulse;
use thread_bell_core::report;
use tokio::sync::{RwLock, broadcast};
use tokio_stream::StreamExt;
use tokio_stream::wrappers::BroadcastStream;

const DASHBOARD_HTML: &str = include_str!("../web/index.html");

#[derive(Clone)]
pub struct AppShared {
    pub state: Arc<RwLock<TrackerState>>,
    pub updates_tx: broadcast::Sender<String>,
    pub data_dir: PathBuf,
    pub config: Arc<RwLock<PersistedConfig>>,
    pub port: u16,
    pub observer_port: u16,
    pub wire_seq: Arc<AtomicU64>,
    pub http_client: reqwest::Client,
    pub suppress_os_notifications: bool,
    pub alert_log: Arc<crate::log_rotate::RotatingAlertLog>,
}

impl AppShared {
    pub fn new(
        state: TrackerState,
        data_dir: PathBuf,
        config: PersistedConfig,
        port: u16,
        observer_port: u16,
    ) -> Self {
        let (updates_tx, _) = broadcast::channel(64);
        let alert_log = Arc::new(crate::log_rotate::RotatingAlertLog::new(&data_dir));
        Self {
            state: Arc::new(RwLock::new(state)),
            updates_tx,
            data_dir,
            config: Arc::new(RwLock::new(config)),
            port,
            observer_port,
            wire_seq: Arc::new(AtomicU64::new(1)),
            http_client: reqwest::Client::new(),
            suppress_os_notifications: false,
            alert_log,
        }
    }

    pub fn dashboard_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    pub fn observer_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.observer_port)
    }

    pub async fn broadcast_snapshot(&self) {
        let snap = self.state.read().await.snapshot(Utc::now());
        if let Ok(json) = serde_json::to_string(&snap) {
            let _ = self.updates_tx.send(json);
        }
    }

    pub async fn ingest_record(&self, rec: ResponseRecord) -> String {
        let tid = {
            let mut s = self.state.write().await;
            s.push_response(rec)
        };
        self.broadcast_snapshot().await;
        tid
    }

    pub async fn record_beacon(&self, beacon: BeaconEvent) -> Option<AlertEvent> {
        let alert = {
            let mut s = self.state.write().await;
            s.record_beacon(beacon, Utc::now())
        };
        self.broadcast_snapshot().await;
        if let Some(a) = &alert {
            self.dispatch_alerts(std::slice::from_ref(a)).await;
        }
        alert
    }

    pub async fn update_pulse(&self, pulse: GlobalPulse) {
        let alerts = {
            let mut s = self.state.write().await;
            s.update_pulse(pulse, Utc::now())
        };
        self.broadcast_snapshot().await;
        if !alerts.is_empty() {
            self.dispatch_alerts(&alerts).await;
        }
    }

    pub async fn bump_filter_error(&self) {
        let mut s = self.state.write().await;
        s.observer.filter_errors = s.observer.filter_errors.saturating_add(1);
    }

    pub async fn record_proxy_hit(&self, target_url: &str) {
        let host = target_url
            .split("://")
            .nth(1)
            .unwrap_or(target_url)
            .split('/')
            .next()
            .unwrap_or(target_url)
            .to_string();
        let mut s = self.state.write().await;
        s.observer.requests_proxied = s.observer.requests_proxied.saturating_add(1);
        s.observer.last_intercepted_at = Some(Utc::now());
        s.observer.last_intercepted_host = Some(host);
    }

    pub async fn change_active_ws(&self, delta: i64) {
        let mut s = self.state.write().await;
        if delta > 0 {
            s.observer.active_ws_connections = s
                .observer
                .active_ws_connections
                .saturating_add(delta as u64);
        } else {
            s.observer.active_ws_connections = s
                .observer
                .active_ws_connections
                .saturating_sub((-delta) as u64);
        }
    }

    pub async fn persist_alerts(&self, alerts: &[AlertEvent]) {
        if alerts.is_empty() || cfg!(test) {
            return;
        }
        if let Ok(mut stats) = self.alert_log.append_alerts(alerts) {
            let mut s = self.state.write().await;
            stats.persisted_count = s.alerts.len();
            s.alert_log = stats;
        }
    }

    pub async fn dispatch_alerts(&self, alerts: &[AlertEvent]) {
        if alerts.is_empty() || cfg!(test) {
            return;
        }
        self.persist_alerts(alerts).await;
        if self.suppress_os_notifications {
            return;
        }
        let (sound, webhook_url) = {
            let s = self.state.read().await;
            (s.settings.sound, s.settings.alert_webhook_url.clone())
        };
        if let Some(mut toast) = messages::from_alerts(alerts, &self.dashboard_url()) {
            toast.silent = !sound;
            let _ = platform::show(toast);
        }
        if let Some(url) = webhook_url.filter(|u| !u.trim().is_empty()) {
            let client = self.http_client.clone();
            let alerts_owned = alerts.to_vec();
            let dash = self.dashboard_url();
            tokio::spawn(async move {
                if let Some(toast) = messages::from_alerts(&alerts_owned, &dash) {
                    if url.contains("ntfy.") || url.ends_with("/thread-bell") {
                        let _ = client
                            .post(&url)
                            .header("Title", toast.title)
                            .header(
                                "Priority",
                                if alerts_owned.iter().any(|a| a.kind.is_urgent()) {
                                    "high"
                                } else {
                                    "default"
                                },
                            )
                            .body(toast.body)
                            .send()
                            .await;
                    } else {
                        let _ = client
                            .post(&url)
                            .json(&serde_json::json!({
                                "title": toast.title,
                                "body": toast.body,
                                "footer": toast.footer,
                                "alerts": alerts_owned,
                            }))
                            .send()
                            .await;
                    }
                }
            });
        }
    }
}

pub fn build_router(shared: AppShared) -> Router {
    Router::new()
        .route("/", get(index_handler))
        .route("/manifest.webmanifest", get(manifest_handler))
        .route("/api/v1/health", get(health_handler))
        .route("/api/v1/snapshot", get(snapshot_handler))
        .route("/api/v1/events", get(events_sse_handler))
        .route("/api/v1/observer/start", post(observer_start_handler))
        .route("/api/v1/observer/stop", post(observer_stop_handler))
        .route("/api/v1/observer/env", get(observer_env_handler))
        .route(
            "/api/v1/observer/test-wire",
            post(observer_test_wire_handler),
        )
        .route("/api/v1/settings", post(settings_handler))
        .route("/api/v1/alerts/test", post(alert_test_handler))
        .route("/api/v1/alerts/snooze", post(alert_snooze_handler))
        .route("/api/v1/alerts/ack-all", post(alert_ack_all_handler))
        .route(
            "/api/v1/alerts/clear-synthetic",
            post(alert_clear_synthetic_handler),
        )
        .route("/api/v1/alerts/{id}/ack", post(alert_ack_handler))
        .route("/api/v1/alerts/{id}/evidence", get(alert_evidence_handler))
        .route("/api/v1/logs/alerts", get(logs_alerts_handler))
        .route(
            "/api/v1/diagnostics/bundle",
            get(diagnostics_bundle_handler),
        )
        .route(
            "/api/v1/threads/{provider}/{thread_id}/watch",
            post(thread_watch_handler),
        )
        .route(
            "/api/v1/threads/{provider}/{thread_id}/mute",
            post(thread_mute_handler),
        )
        .route(
            "/api/v1/threads/{provider}/{thread_id}/report",
            get(thread_report_handler),
        )
        .route("/api/v1/ingest/wire", post(ingest_wire_handler))
        .route("/api/v1/ingest/beacon", post(ingest_beacon_handler))
        .route("/api/v1/forensics/rescan", post(forensics_rescan_handler))
        .route("/api/v1/forensics/report", get(forensics_report_handler))
        .route(
            "/api/v1/forensics/test-beacon",
            post(forensics_test_beacon_handler),
        )
        .route("/api/v1/pulse/refresh", post(pulse_refresh_handler))
        .route("/api/v1/pulse/toggle", post(pulse_toggle_handler))
        .route(
            "/api/v1/injections/test-ip-reminder",
            post(xray_test_ip_reminder_handler),
        )
        .route(
            "/api/v1/xray/rescan-archives",
            post(xray_rescan_archives_handler),
        )
        .route("/api/v1/pairing", get(pairing_handler))
        .with_state(shared)
}

pub async fn run_server(shared: AppShared, bind_lan: bool) -> Result<(), String> {
    let ip = if bind_lan {
        [0, 0, 0, 0]
    } else {
        [127, 0, 0, 1]
    };
    let addr = SocketAddr::from((ip, shared.port));
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| format!("server bind {addr}: {e}"))?;
    let app = build_router(shared).into_make_service_with_connect_info::<SocketAddr>();
    axum::serve(listener, app)
        .await
        .map_err(|e| format!("server error: {e}"))
}

#[derive(Deserialize, Default)]
struct TokenQuery {
    token: Option<String>,
}

async fn is_authorized(
    shared: &AppShared,
    addr: SocketAddr,
    headers: &HeaderMap,
    query_token: Option<&str>,
) -> bool {
    if addr.ip().is_loopback() {
        return true;
    }
    let expected = shared.config.read().await.pairing_token.clone();
    if let Some(auth) = headers.get("authorization").and_then(|v| v.to_str().ok())
        && let Some(tok) = auth
            .strip_prefix("Bearer ")
            .or_else(|| auth.strip_prefix("bearer "))
        && tok.trim() == expected
    {
        return true;
    }
    if let Some(tok) = query_token
        && tok.trim() == expected
    {
        return true;
    }
    false
}

async fn index_handler() -> Html<&'static str> {
    Html(DASHBOARD_HTML)
}

async fn manifest_handler() -> impl IntoResponse {
    (
        [("content-type", "application/manifest+json")],
        serde_json::json!({
            "name": "Thread Bell",
            "short_name": "Thread Bell",
            "start_url": "/",
            "display": "standalone",
            "background_color": "#f6f8f7",
            "theme_color": "#0e6f56"
        })
        .to_string(),
    )
}

async fn health_handler() -> impl IntoResponse {
    Json(serde_json::json!({ "ok": true, "app": "thread-bell" }))
}

async fn snapshot_handler(
    State(shared): State<AppShared>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
) -> Result<Json<TrackerSnapshot>, StatusCode> {
    if !is_authorized(&shared, addr, &headers, q.token.as_deref()).await {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let snap = shared.state.read().await.snapshot(Utc::now());
    Ok(Json(snap))
}

async fn events_sse_handler(
    State(shared): State<AppShared>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
) -> Result<Sse<impl futures_util::Stream<Item = Result<Event, Infallible>>>, StatusCode> {
    if !is_authorized(&shared, addr, &headers, q.token.as_deref()).await {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let initial_snap = shared.state.read().await.snapshot(Utc::now());
    let initial_json = serde_json::to_string(&initial_snap).unwrap_or_else(|_| "{}".into());
    let initial = futures_util::stream::once(async move {
        Ok::<_, Infallible>(Event::default().event("snapshot").data(initial_json))
    });
    let rx = shared.updates_tx.subscribe();
    let updates = BroadcastStream::new(rx).filter_map(|res| match res {
        Ok(json) => Some(Ok::<_, Infallible>(
            Event::default().event("snapshot").data(json),
        )),
        Err(_) => None,
    });
    let stream = initial.chain(updates);
    Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
}

#[derive(Deserialize, Default)]
struct ObserverStartBody {
    duration_minutes: Option<u32>,
}

async fn observer_start_handler(
    State(shared): State<AppShared>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Option<Json<ObserverStartBody>>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    if !is_authorized(&shared, addr, &headers, None).await {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let dur = body.and_then(|b| b.0.duration_minutes);
    let now = Utc::now();
    let obs = {
        let mut s = shared.state.write().await;
        s.observer.active = true;
        s.observer.mode = ObserverMode::WireAndLocal;
        s.observer.duration_minutes = dur;
        s.observer.started_at = Some(now);
        s.observer.expires_at = dur.map(|m| now + Duration::minutes(m as i64));
        s.observer.proxy_url = Some(shared.observer_url());
        s.observer.clone()
    };
    shared.broadcast_snapshot().await;
    Ok(Json(serde_json::json!({ "ok": true, "observer": obs })))
}

async fn observer_stop_handler(
    State(shared): State<AppShared>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    if !is_authorized(&shared, addr, &headers, None).await {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let obs = {
        let mut s = shared.state.write().await;
        s.observer.active = false;
        s.observer.mode = ObserverMode::PassiveLocal;
        s.observer.expires_at = None;
        s.observer.clone()
    };
    shared.broadcast_snapshot().await;
    Ok(Json(serde_json::json!({ "ok": true, "observer": obs })))
}

async fn observer_env_handler(State(shared): State<AppShared>) -> Json<serde_json::Value> {
    let base = shared.observer_url();
    let ingest = format!("{}/api/v1/ingest/wire", shared.dashboard_url());
    Json(serde_json::json!({
        "observer_base": base,
        "ingest_url": ingest,
        "powershell": format!(
            "$env:OPENAI_BASE_URL=\"{base}/openai/v1\"\n$env:ANTHROPIC_BASE_URL=\"{base}/anthropic\"\n$env:GEMINI_API_BASE_URL=\"{base}/gemini\""
        ),
        "bash": format!(
            "export OPENAI_BASE_URL=\"{base}/openai/v1\"\nexport ANTHROPIC_BASE_URL=\"{base}/anthropic\"\nexport GEMINI_API_BASE_URL=\"{base}/gemini\""
        ),
        "mitmproxy": format!(
            "mitmdump -s scripts/mitm_wire_bridge.py --set thread_bell_url=\"{ingest}\""
        )
    }))
}

async fn settings_handler(
    State(shared): State<AppShared>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(new_settings): Json<AlertSettings>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    if !is_authorized(&shared, addr, &headers, None).await {
        return Err(StatusCode::UNAUTHORIZED);
    }
    {
        let mut s = shared.state.write().await;
        s.settings = new_settings.clone();
    }
    {
        let mut cfg = shared.config.write().await;
        cfg.settings = new_settings.clone();
        let _ = store::save(&shared.data_dir, &cfg);
    }
    shared.broadcast_snapshot().await;
    Ok(Json(
        serde_json::json!({ "ok": true, "settings": new_settings }),
    ))
}

async fn alert_test_handler(
    State(shared): State<AppShared>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    if !is_authorized(&shared, addr, &headers, None).await {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let mut toast = messages::sample(&shared.dashboard_url());
    toast.silent = !shared.state.read().await.settings.sound;
    let res = platform::show(toast);
    Ok(Json(serde_json::json!({
        "ok": res.is_ok(),
        "error": res.err(),
    })))
}

async fn alert_ack_handler(
    State(shared): State<AppShared>,
    Path(id): Path<String>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    if !is_authorized(&shared, addr, &headers, None).await {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let ok = shared.state.write().await.acknowledge_alert(&id);
    if ok {
        {
            let mut cfg = shared.config.write().await;
            if !cfg.acked_alert_ids.iter().any(|x| x == &id) {
                cfg.acked_alert_ids.insert(0, id);
                cfg.acked_alert_ids.truncate(200);
                let _ = store::save(&shared.data_dir, &cfg);
            }
        }
        shared.broadcast_snapshot().await;
    }
    Ok(Json(serde_json::json!({ "ok": ok })))
}

async fn alert_ack_all_handler(
    State(shared): State<AppShared>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    if !is_authorized(&shared, addr, &headers, None).await {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let ids = shared.state.write().await.acknowledge_all_alerts();
    let count = ids.len();
    if count > 0 {
        {
            let mut cfg = shared.config.write().await;
            for id in ids {
                if !cfg.acked_alert_ids.iter().any(|x| x == &id) {
                    cfg.acked_alert_ids.insert(0, id);
                }
            }
            cfg.acked_alert_ids.truncate(200);
            let _ = store::save(&shared.data_dir, &cfg);
        }
        shared.broadcast_snapshot().await;
    }
    Ok(Json(serde_json::json!({ "ok": true, "count": count })))
}

async fn alert_clear_synthetic_handler(
    State(shared): State<AppShared>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    if !is_authorized(&shared, addr, &headers, None).await {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let removed_memory = shared.state.write().await.clear_synthetic_alerts();
    let removed_disk = if cfg!(test) {
        0
    } else {
        match shared.alert_log.prune_synthetic() {
            Ok((n, mut stats)) => {
                let mut s = shared.state.write().await;
                stats.persisted_count = s.alerts.len();
                s.alert_log = stats;
                n
            }
            Err(_) => 0,
        }
    };
    shared.broadcast_snapshot().await;
    Ok(Json(serde_json::json!({
        "ok": true,
        "removed_memory": removed_memory,
        "removed_disk": removed_disk,
    })))
}

async fn diagnostics_bundle_handler(
    State(shared): State<AppShared>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
) -> Result<impl IntoResponse, StatusCode> {
    if !is_authorized(&shared, addr, &headers, q.token.as_deref()).await {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let now = Utc::now();
    let snap = shared.state.read().await.snapshot(now);
    let bundle = serde_json::json!({
        "version": env!("CARGO_PKG_VERSION"),
        "generated_at": now,
        "host": snap.host,
        "health": snap.health,
        "global_stats": snap.global_stats,
        "alert_log": snap.alert_log,
        "forensics": snap.forensics,
        "pulse": snap.pulse,
        "xray": snap.xray,
        "alerts": snap.alerts,
    });
    Ok((
        [
            ("content-type", "application/json; charset=utf-8"),
            (
                "content-disposition",
                "inline; filename=\"thread-bell-diagnostics.json\"",
            ),
        ],
        serde_json::to_string_pretty(&bundle).unwrap_or_else(|_| "{}".into()),
    ))
}

async fn alert_evidence_handler(
    State(shared): State<AppShared>,
    Path(id): Path<String>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    if !is_authorized(&shared, addr, &headers, q.token.as_deref()).await {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let (found, log_stats) = {
        let s = shared.state.read().await;
        (
            s.alerts.iter().find(|a| a.id == id).cloned(),
            s.alert_log.clone(),
        )
    };
    let alert = found.or_else(|| {
        shared
            .alert_log
            .load_recent(500)
            .0
            .into_iter()
            .find(|a| a.id == id)
    });
    let Some(alert) = alert else {
        return Err(StatusCode::NOT_FOUND);
    };
    Ok(Json(serde_json::json!({
        "ok": true,
        "alert": alert,
        "log": log_stats,
    })))
}

async fn logs_alerts_handler(
    State(shared): State<AppShared>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
) -> Result<impl IntoResponse, StatusCode> {
    if !is_authorized(&shared, addr, &headers, q.token.as_deref()).await {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let body = shared.alert_log.read_tail_jsonl(512 * 1024);
    Ok((
        [
            ("content-type", "application/x-ndjson; charset=utf-8"),
            ("content-disposition", "inline; filename=\"alerts.jsonl\""),
        ],
        body,
    ))
}

#[derive(Deserialize)]
struct SnoozeBody {
    minutes: u32,
}

async fn alert_snooze_handler(
    State(shared): State<AppShared>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<SnoozeBody>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    if !is_authorized(&shared, addr, &headers, None).await {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let until = (body.minutes > 0).then(|| Utc::now() + Duration::minutes(body.minutes as i64));
    shared.state.write().await.snoozed_until = until;
    shared.broadcast_snapshot().await;
    Ok(Json(
        serde_json::json!({ "ok": true, "snoozed_until": until }),
    ))
}

#[derive(Deserialize)]
struct WatchBody {
    watched: bool,
}

async fn thread_watch_handler(
    State(shared): State<AppShared>,
    Path((prov_str, thread_id)): Path<(String, String)>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<WatchBody>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    if !is_authorized(&shared, addr, &headers, None).await {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let provider = Provider::parse(&prov_str).ok_or(StatusCode::BAD_REQUEST)?;
    let watched_list: Vec<String> = {
        let mut s = shared.state.write().await;
        s.set_watched(provider, &thread_id, body.watched);
        s.watched_threads.iter().cloned().collect()
    };
    {
        let mut cfg = shared.config.write().await;
        cfg.watched_threads = watched_list;
        let _ = store::save(&shared.data_dir, &cfg);
    }
    shared.broadcast_snapshot().await;
    Ok(Json(
        serde_json::json!({ "ok": true, "watched": body.watched }),
    ))
}

#[derive(Deserialize)]
struct MuteBody {
    muted: bool,
}

async fn thread_mute_handler(
    State(shared): State<AppShared>,
    Path((prov_str, thread_id)): Path<(String, String)>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<MuteBody>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    if !is_authorized(&shared, addr, &headers, None).await {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let provider = Provider::parse(&prov_str).ok_or(StatusCode::BAD_REQUEST)?;
    let muted_list: Vec<String> = {
        let mut s = shared.state.write().await;
        s.set_muted(provider, &thread_id, body.muted);
        s.muted_threads.iter().cloned().collect()
    };
    {
        let mut cfg = shared.config.write().await;
        cfg.muted_threads = muted_list;
        let _ = store::save(&shared.data_dir, &cfg);
    }
    shared.broadcast_snapshot().await;
    Ok(Json(serde_json::json!({ "ok": true, "muted": body.muted })))
}

async fn thread_report_handler(
    State(shared): State<AppShared>,
    Path((prov_str, thread_id)): Path<(String, String)>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
) -> Result<impl IntoResponse, StatusCode> {
    if !is_authorized(&shared, addr, &headers, q.token.as_deref()).await {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let provider = Provider::parse(&prov_str).ok_or(StatusCode::BAD_REQUEST)?;
    let key = ThreadSummary::key(provider, &thread_id);
    let now = Utc::now();
    let md = {
        let s = shared.state.read().await;
        let t = s.threads.get(&key).ok_or(StatusCode::NOT_FOUND)?;
        report::render_thread_report(t, now)
    };
    Ok(([("content-type", "text/markdown; charset=utf-8")], md))
}

async fn observer_test_wire_handler(
    State(shared): State<AppShared>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    if !is_authorized(&shared, addr, &headers, None).await {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let now_ms = Utc::now().timestamp_millis();
    let mut hdrs = std::collections::BTreeMap::new();
    hdrs.insert("x-codex-safety-buffering-enabled".into(), "true".into());
    hdrs.insert(
        "x-codex-safety-buffering-faster-model".into(),
        "gpt-6-luna".into(),
    );
    hdrs.insert(
        "server-timing".into(),
        "total;dur=1842.5, pre_inference;dur=44.2".into(),
    );
    hdrs.insert(
        "authorization".into(),
        "Bearer synthetic-dummy-stripped".into(),
    );
    let payload = WireIngestPayload {
        provider: "codex".into(),
        thread_id: Some("wire-self-test".into()),
        turn_id: Some(format!("test-{now_ms}")),
        response_id: Some(format!("resp_test_{now_ms}")),
        request_model: Some("gpt-6.3-astra".into()),
        response_model: Some("gpt-6.3-astra".into()),
        matched_by: Some("synthetic_wire_test".into()),
        status_badge: Some("Synthetic test".into()),
        status_code: Some(200),
        connection_reused: Some(true),
        request_start_ms: Some(now_ms),
        headers: hdrs,
        event_counts: vec![
            EventFlagCount {
                event: "response.created".into(),
                flag: "safety_buffering".into(),
                value: serde_json::json!(false),
                count: 1,
            },
            EventFlagCount {
                event: "response.in_progress".into(),
                flag: "safety_buffering".into(),
                value: serde_json::json!(false),
                count: 1,
            },
            EventFlagCount {
                event: "response.output_text.delta".into(),
                flag: "safety_buffering".into(),
                value: serde_json::json!(false),
                count: 42,
            },
            EventFlagCount {
                event: "response.completed".into(),
                flag: "safety_buffering".into(),
                value: serde_json::json!(false),
                count: 1,
            },
        ],
        ..Default::default()
    };
    let seq = shared.wire_seq.fetch_add(1, Ordering::Relaxed);
    let rec = parse_wire_payload(payload, seq);
    let rec_id = rec.id.clone();
    let tid = shared.ingest_record(rec).await;
    Ok(Json(
        serde_json::json!({ "ok": true, "id": rec_id, "thread_id": tid }),
    ))
}

async fn pulse_refresh_handler(
    State(shared): State<AppShared>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    if !is_authorized(&shared, addr, &headers, None).await {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let enabled = shared.state.read().await.settings.enable_global_pulse;
    if !enabled {
        let pulse = shared.state.read().await.pulse.clone();
        return Ok(Json(
            serde_json::json!({ "ok": true, "enabled": false, "pulse": pulse }),
        ));
    }
    let pulse = crate::collectors::pulse::fetch_nerfcheck(&shared.http_client).await;
    shared.update_pulse(pulse.clone()).await;
    Ok(Json(
        serde_json::json!({ "ok": true, "enabled": true, "pulse": pulse }),
    ))
}

#[derive(Deserialize)]
struct PulseToggleBody {
    enabled: bool,
}

async fn pulse_toggle_handler(
    State(shared): State<AppShared>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<PulseToggleBody>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    if !is_authorized(&shared, addr, &headers, None).await {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let updated_settings = {
        let mut s = shared.state.write().await;
        s.settings.enable_global_pulse = body.enabled;
        s.pulse.enabled = body.enabled;
        s.settings.clone()
    };
    {
        let mut cfg = shared.config.write().await;
        cfg.settings = updated_settings;
        let _ = store::save(&shared.data_dir, &cfg);
    }
    if body.enabled {
        let pulse = crate::collectors::pulse::fetch_nerfcheck(&shared.http_client).await;
        shared.update_pulse(pulse).await;
    } else {
        shared.broadcast_snapshot().await;
    }
    Ok(Json(
        serde_json::json!({ "ok": true, "enabled": body.enabled }),
    ))
}

async fn xray_test_ip_reminder_handler(
    State(shared): State<AppShared>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    if !is_authorized(&shared, addr, &headers, None).await {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let seq = shared.wire_seq.fetch_add(1, Ordering::Relaxed);
    let mut item = thread_bell_core::injections::build_injection(
        format!("self-test-ip-{seq}"),
        Provider::Claude,
        "xray-self-test".into(),
        "ip_reminder",
        "Anthropic",
        "This is an automated reminder. Respond as helpfully as possible, but be very careful to ensure you do not reproduce any copyrighted material, including song lyrics, sections of books, or well-known characters.",
        Utc::now(),
    );
    item.is_synthetic = true;
    let alerts = {
        let mut s = shared.state.write().await;
        s.record_injections(vec![item.clone()], Utc::now())
    };
    shared.broadcast_snapshot().await;
    Ok(Json(serde_json::json!({
        "ok": true,
        "injection": item,
        "alert_id": alerts.first().map(|a| a.id.clone()),
        "alert_recorded": !alerts.is_empty(),
        "synthetic": true,
    })))
}

async fn xray_rescan_archives_handler(
    State(shared): State<AppShared>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    if !is_authorized(&shared, addr, &headers, None).await {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let archives = tokio::task::spawn_blocking(crate::collectors::asar::scan_local_archives)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    {
        let mut s = shared.state.write().await;
        s.update_asar_archives(archives.clone(), Utc::now());
    }
    shared.broadcast_snapshot().await;
    Ok(Json(serde_json::json!({
        "ok": true,
        "archives": archives,
    })))
}

async fn forensics_rescan_handler(
    State(shared): State<AppShared>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    if !is_authorized(&shared, addr, &headers, None).await {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let now = Utc::now();
    let scan =
        tokio::task::spawn_blocking(move || crate::collectors::forensics::scan_local_machine(now))
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let forensics = {
        let mut s = shared.state.write().await;
        s.update_forensic_scan(scan, Utc::now());
        s.forensics.clone()
    };
    shared.broadcast_snapshot().await;
    Ok(Json(
        serde_json::json!({ "ok": true, "forensics": forensics }),
    ))
}

async fn forensics_report_handler(
    State(shared): State<AppShared>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
) -> Result<impl IntoResponse, StatusCode> {
    if !is_authorized(&shared, addr, &headers, q.token.as_deref()).await {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let now = Utc::now();
    let md = {
        let s = shared.state.read().await;
        report::render_forensic_report(&s.forensics, &s.host, now)
    };
    Ok(([("content-type", "text/markdown; charset=utf-8")], md))
}

async fn forensics_test_beacon_handler(
    State(shared): State<AppShared>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    if !is_authorized(&shared, addr, &headers, None).await {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let seq = shared.wire_seq.fetch_add(1, Ordering::Relaxed);
    let beacon = BeaconEvent {
        id: format!("self-test-beacon-{seq}"),
        timestamp: Utc::now(),
        provider: Some(Provider::Claude),
        host: "s-cdn.anthropic.com".into(),
        path: "/images/b.gif".into(),
        tracker_name: "Sift + FingerprintJS (synthetic test)".into(),
        category: "fingerprinting".into(),
        status_code: Some(200),
        param_count: 78,
        cloaked_first_party: true,
        source: "self_test".into(),
    };
    let alert = {
        let mut s = shared.state.write().await;
        s.record_beacon(beacon.clone(), Utc::now())
    };
    shared.broadcast_snapshot().await;
    Ok(Json(serde_json::json!({
        "ok": true,
        "beacon": beacon,
        "alert_emitted": alert.is_some(),
        "synthetic": true,
    })))
}

#[derive(Deserialize, Default)]
struct IngestBeaconBody {
    url: Option<String>,
    host: Option<String>,
    path: Option<String>,
    status_code: Option<u16>,
    param_count: Option<usize>,
    provider: Option<String>,
    tracker_name: Option<String>,
    category: Option<String>,
    cloaked_first_party: Option<bool>,
    source: Option<String>,
}

async fn ingest_beacon_handler(
    State(shared): State<AppShared>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<IngestBeaconBody>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    if !is_authorized(&shared, addr, &headers, None).await {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let seq = shared.wire_seq.fetch_add(1, Ordering::Relaxed);
    let now = Utc::now();
    let provider_hint = body.provider.as_deref().and_then(Provider::parse);
    let source = body.source.unwrap_or_else(|| "mitmproxy".into());

    let raw_target = body
        .url
        .clone()
        .or_else(|| match (&body.host, &body.path) {
            (Some(h), Some(p)) => Some(format!("https://{h}{p}")),
            (Some(h), None) => Some(format!("https://{h}/")),
            _ => None,
        })
        .unwrap_or_default();

    let beacon = if let Some(mut classified) = classify_telemetry_url(
        format!("ingested-beacon-{seq}"),
        &raw_target,
        body.status_code,
        &source,
        provider_hint,
        now,
    ) {
        if let Some(cnt) = body.param_count {
            classified.param_count = cnt;
        }
        if let Some(name) = body.tracker_name {
            classified.tracker_name = name;
        }
        if let Some(cat) = body.category {
            classified.category = cat;
        }
        if let Some(c) = body.cloaked_first_party {
            classified.cloaked_first_party = c;
        }
        classified
    } else {
        let (host, stripped_path, parsed_cnt) = parse_sanitized_url_parts(&raw_target);
        let final_host = body.host.unwrap_or(host);
        if final_host.is_empty() {
            return Err(StatusCode::BAD_REQUEST);
        }
        BeaconEvent {
            id: format!("ingested-beacon-{seq}"),
            timestamp: now,
            provider: provider_hint,
            host: final_host.to_ascii_lowercase(),
            path: stripped_path,
            tracker_name: body
                .tracker_name
                .unwrap_or_else(|| "Telemetry beacon".into()),
            category: body.category.unwrap_or_else(|| "telemetry".into()),
            status_code: body.status_code,
            param_count: body.param_count.unwrap_or(parsed_cnt),
            cloaked_first_party: body.cloaked_first_party.unwrap_or(false),
            source,
        }
    };
    let bid = beacon.id.clone();
    let _ = shared.record_beacon(beacon).await;
    Ok(Json(serde_json::json!({ "ok": true, "id": bid })))
}

async fn ingest_wire_handler(
    State(shared): State<AppShared>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(payload): Json<WireIngestPayload>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    if !is_authorized(&shared, addr, &headers, None).await {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let seq = shared.wire_seq.fetch_add(1, Ordering::Relaxed);
    let rec = parse_wire_payload(payload, seq);
    let rec_id = rec.id.clone();
    let tid = shared.ingest_record(rec).await;
    Ok(Json(
        serde_json::json!({ "ok": true, "id": rec_id, "thread_id": tid }),
    ))
}

#[derive(Serialize)]
struct PairingInfo {
    host: String,
    port: u16,
    local_url: String,
    lan_ip: Option<String>,
    lan_url: Option<String>,
    token: String,
    lan_sync_enabled: bool,
}

async fn pairing_handler(
    State(shared): State<AppShared>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Json<PairingInfo>, StatusCode> {
    if !is_authorized(&shared, addr, &headers, None).await {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let cfg = shared.config.read().await.clone();
    let lan_ip = detect_lan_ip();
    let lan_url = lan_ip
        .as_ref()
        .map(|ip| format!("http://{ip}:{}/?token={}", shared.port, cfg.pairing_token));
    Ok(Json(PairingInfo {
        host: platform::hostname(),
        port: shared.port,
        local_url: shared.dashboard_url(),
        lan_ip,
        lan_url,
        token: cfg.pairing_token,
        lan_sync_enabled: cfg.settings.lan_sync_enabled,
    }))
}

fn detect_lan_ip() -> Option<String> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("8.8.8.8:80").ok()?;
    Some(sock.local_addr().ok()?.ip().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{Body, to_bytes};
    use axum::http::Request;
    use tower::ServiceExt;

    fn test_shared(token: &str) -> AppShared {
        let dir = std::env::temp_dir().join(format!(
            "thread-bell-srv-test-{}-{}",
            std::process::id(),
            token.len()
        ));
        let cfg = PersistedConfig {
            pairing_token: token.to_string(),
            ..Default::default()
        };
        let mut state = TrackerState::new("test-host".into());
        state.settings = cfg.settings.clone();
        AppShared::new(state, dir, cfg, 17840, 17842)
    }

    fn req_with_addr(
        method: &str,
        uri: &str,
        addr: SocketAddr,
        bearer: Option<&str>,
        json_body: Option<serde_json::Value>,
    ) -> Request<Body> {
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some(tok) = bearer {
            builder = builder.header("authorization", format!("Bearer {tok}"));
        }
        let body = if let Some(val) = json_body {
            builder = builder.header("content-type", "application/json");
            Body::from(val.to_string())
        } else {
            Body::empty()
        };
        let mut req = builder.body(body).unwrap();
        req.extensions_mut().insert(ConnectInfo(addr));
        req
    }

    #[tokio::test]
    async fn loopback_health_snapshot_and_observer_lifecycle() {
        let shared = test_shared("secret-token-1234567890");
        let app = build_router(shared);
        let lo: SocketAddr = "127.0.0.1:50001".parse().unwrap();

        let resp = app
            .clone()
            .oneshot(req_with_addr("GET", "/api/v1/health", lo, None, None))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let resp = app
            .clone()
            .oneshot(req_with_addr(
                "POST",
                "/api/v1/observer/start",
                lo,
                None,
                Some(serde_json::json!({ "duration_minutes": 5 })),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
        let val: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(val["observer"]["active"], true);

        let resp = app
            .clone()
            .oneshot(req_with_addr(
                "POST",
                "/api/v1/observer/stop",
                lo,
                None,
                None,
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
        let val: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(val["observer"]["active"], false);
    }

    #[tokio::test]
    async fn ingest_wire_strips_secrets_and_parses_timing_counts() {
        let shared = test_shared("secret-token-1234567890");
        let app = build_router(shared);
        let lo: SocketAddr = "127.0.0.1:50002".parse().unwrap();

        let payload = serde_json::json!({
            "provider": "codex",
            "thread_id": "01a2ca3d-eda7-76e2-b427-19c700e3f563",
            "turn_id": "turn-1",
            "response_id": "resp-1",
            "response_model": "gpt-6.2-sol",
            "headers": {
                "Authorization": "Bearer super-secret-xyz",
                "Cookie": "sid=do-not-leak",
                "x-codex-safety-buffering-enabled": "true",
                "Server-Timing": "total;dur=3648.712, pre_inference;dur=48.808"
            },
            "event_counts": [
                { "flag": "safety_buffering", "event": "response.output_text.delta", "value": false, "count": 223 }
            ]
        });

        let resp = app
            .clone()
            .oneshot(req_with_addr(
                "POST",
                "/api/v1/ingest/wire",
                lo,
                None,
                Some(payload),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let snap_resp = app
            .oneshot(req_with_addr("GET", "/api/v1/snapshot", lo, None, None))
            .await
            .unwrap();
        assert_eq!(snap_resp.status(), StatusCode::OK);
        let raw = to_bytes(snap_resp.into_body(), 1024 * 1024).await.unwrap();
        let text = String::from_utf8(raw.to_vec()).unwrap();
        assert!(!text.contains("super-secret-xyz"));
        assert!(!text.contains("do-not-leak"));
        assert!(text.contains("3648.712"));
        assert!(text.contains("223"));
    }

    #[tokio::test]
    async fn non_loopback_requires_pairing_token() {
        let shared = test_shared("lan-pair-token-abcdef123456");
        let app = build_router(shared);
        let lan: SocketAddr = "192.168.1.42:50003".parse().unwrap();

        let unauth = app
            .clone()
            .oneshot(req_with_addr("GET", "/api/v1/snapshot", lan, None, None))
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        let with_bearer = app
            .clone()
            .oneshot(req_with_addr(
                "GET",
                "/api/v1/snapshot",
                lan,
                Some("lan-pair-token-abcdef123456"),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(with_bearer.status(), StatusCode::OK);

        let with_query = app
            .oneshot(req_with_addr(
                "GET",
                "/api/v1/snapshot?token=lan-pair-token-abcdef123456",
                lan,
                None,
                None,
            ))
            .await
            .unwrap();
        assert_eq!(with_query.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn sse_events_endpoint_returns_event_stream_snapshot() {
        let shared = test_shared("sse-token-1234567890");
        let app = build_router(shared);
        let lo: SocketAddr = "127.0.0.1:50004".parse().unwrap();

        let resp = app
            .oneshot(req_with_addr("GET", "/api/v1/events", lo, None, None))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let ct = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(ct.contains("text/event-stream"), "got content-type: {ct}");

        let body = resp.into_body();
        let first = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            futures_util::StreamExt::next(&mut body.into_data_stream()),
        )
        .await
        .expect("timed out waiting for initial SSE chunk")
        .expect("stream ended early")
        .expect("chunk error");
        let chunk_str = String::from_utf8_lossy(&first);
        assert!(
            chunk_str.contains("event: snapshot"),
            "unexpected SSE frame: {chunk_str}"
        );
    }

    #[tokio::test]
    async fn watch_mute_snooze_test_wire_and_report_endpoints() {
        let shared = test_shared("v1-token-1234567890");
        let app = build_router(shared);
        let lo: SocketAddr = "127.0.0.1:50005".parse().unwrap();

        let test_w = app
            .clone()
            .oneshot(req_with_addr(
                "POST",
                "/api/v1/observer/test-wire",
                lo,
                None,
                None,
            ))
            .await
            .unwrap();
        assert_eq!(test_w.status(), StatusCode::OK);

        let watch = app
            .clone()
            .oneshot(req_with_addr(
                "POST",
                "/api/v1/threads/codex/wire-self-test/watch",
                lo,
                None,
                Some(serde_json::json!({ "watched": true })),
            ))
            .await
            .unwrap();
        assert_eq!(watch.status(), StatusCode::OK);

        let mute = app
            .clone()
            .oneshot(req_with_addr(
                "POST",
                "/api/v1/threads/codex/wire-self-test/mute",
                lo,
                None,
                Some(serde_json::json!({ "muted": true })),
            ))
            .await
            .unwrap();
        assert_eq!(mute.status(), StatusCode::OK);

        let snooze = app
            .clone()
            .oneshot(req_with_addr(
                "POST",
                "/api/v1/alerts/snooze",
                lo,
                None,
                Some(serde_json::json!({ "minutes": 15 })),
            ))
            .await
            .unwrap();
        assert_eq!(snooze.status(), StatusCode::OK);

        let rep = app
            .oneshot(req_with_addr(
                "GET",
                "/api/v1/threads/codex/wire-self-test/report",
                lo,
                None,
                None,
            ))
            .await
            .unwrap();
        assert_eq!(rep.status(), StatusCode::OK);
        let md = String::from_utf8(
            to_bytes(rep.into_body(), 1024 * 1024)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(md.contains("Thread Bell Diagnostic Report"));
        assert!(!md.contains("synthetic-dummy-stripped"));
    }

    #[tokio::test]
    async fn forensics_endpoints_rescan_test_ingest_and_report_cleanly() {
        let shared = test_shared("v2-forensics-token-123");
        let app = build_router(shared);
        let lo: SocketAddr = "127.0.0.1:50006".parse().unwrap();

        let rescan = app
            .clone()
            .oneshot(req_with_addr(
                "POST",
                "/api/v1/forensics/rescan",
                lo,
                None,
                None,
            ))
            .await
            .unwrap();
        assert_eq!(rescan.status(), StatusCode::OK);

        let test_b = app
            .clone()
            .oneshot(req_with_addr(
                "POST",
                "/api/v1/forensics/test-beacon",
                lo,
                None,
                None,
            ))
            .await
            .unwrap();
        assert_eq!(test_b.status(), StatusCode::OK);
        let tb_json: serde_json::Value =
            serde_json::from_slice(&to_bytes(test_b.into_body(), 1024 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(tb_json["beacon"]["host"], "s-cdn.anthropic.com");
        assert_eq!(tb_json["beacon"]["param_count"], 78);

        let ingest = app
            .clone()
            .oneshot(req_with_addr(
                "POST",
                "/api/v1/ingest/beacon",
                lo,
                None,
                Some(serde_json::json!({
                    "url": "https://events.statsigapi.net/v1/rgstr?secret=must_strip_me",
                    "status_code": 202,
                    "source": "mitmproxy"
                })),
            ))
            .await
            .unwrap();
        assert_eq!(ingest.status(), StatusCode::OK);

        let rep = app
            .oneshot(req_with_addr(
                "GET",
                "/api/v1/forensics/report",
                lo,
                None,
                None,
            ))
            .await
            .unwrap();
        assert_eq!(rep.status(), StatusCode::OK);
        let md = String::from_utf8(
            to_bytes(rep.into_body(), 1024 * 1024)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(md.contains("Thread Bell Local Forensic Privacy Audit"));
        assert!(md.contains("s-cdn.anthropic.com/images/b.gif"));
        assert!(md.contains("events.statsigapi.net/v1/rgstr"));
        assert!(!md.contains("must_strip_me"));
    }

    #[tokio::test]
    async fn pulse_toggle_disables_and_updates_snapshot_offline() {
        let shared = test_shared("v21-pulse-token-123");
        let app = build_router(shared);
        let lo: SocketAddr = "127.0.0.1:50007".parse().unwrap();

        let toggle = app
            .clone()
            .oneshot(req_with_addr(
                "POST",
                "/api/v1/pulse/toggle",
                lo,
                None,
                Some(serde_json::json!({ "enabled": false })),
            ))
            .await
            .unwrap();
        assert_eq!(toggle.status(), StatusCode::OK);

        let snap = app
            .oneshot(req_with_addr("GET", "/api/v1/snapshot", lo, None, None))
            .await
            .unwrap();
        assert_eq!(snap.status(), StatusCode::OK);
        let val: serde_json::Value =
            serde_json::from_slice(&to_bytes(snap.into_body(), 1024 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(val["pulse"]["enabled"], false);
        assert_eq!(val["settings"]["enable_global_pulse"], false);
    }

    #[tokio::test]
    async fn xray_test_ip_reminder_populates_interference_feed() {
        let shared = test_shared("v22-xray-token-123");
        let app = build_router(shared);
        let lo: SocketAddr = "127.0.0.1:50008".parse().unwrap();

        let post = app
            .clone()
            .oneshot(req_with_addr(
                "POST",
                "/api/v1/injections/test-ip-reminder",
                lo,
                None,
                None,
            ))
            .await
            .unwrap();
        assert_eq!(post.status(), StatusCode::OK);

        let snap = app
            .oneshot(req_with_addr("GET", "/api/v1/snapshot", lo, None, None))
            .await
            .unwrap();
        assert_eq!(snap.status(), StatusCode::OK);
        let val: serde_json::Value =
            serde_json::from_slice(&to_bytes(snap.into_body(), 1024 * 1024).await.unwrap())
                .unwrap();
        assert!(val["xray"]["interference_count"].as_u64().unwrap_or(0) >= 1);
        assert_eq!(val["xray"]["recent_interference"][0]["kind"], "ip_reminder");
    }

    #[tokio::test]
    async fn alert_evidence_and_logs_endpoints_return_structured_evidence() {
        let shared = test_shared("v23-evidence-token-1");
        let app = build_router(shared);
        let lo: SocketAddr = "127.0.0.1:50009".parse().unwrap();

        let post = app
            .clone()
            .oneshot(req_with_addr(
                "POST",
                "/api/v1/injections/test-ip-reminder",
                lo,
                None,
                None,
            ))
            .await
            .unwrap();
        assert_eq!(post.status(), StatusCode::OK);
        let pval: serde_json::Value =
            serde_json::from_slice(&to_bytes(post.into_body(), 1024 * 1024).await.unwrap())
                .unwrap();
        let aid = pval["alert_id"].as_str().expect("alert_id");

        let ev = app
            .clone()
            .oneshot(req_with_addr(
                "GET",
                &format!("/api/v1/alerts/{aid}/evidence"),
                lo,
                None,
                None,
            ))
            .await
            .unwrap();
        assert_eq!(ev.status(), StatusCode::OK);
        let eval: serde_json::Value =
            serde_json::from_slice(&to_bytes(ev.into_body(), 1024 * 1024).await.unwrap()).unwrap();
        assert_eq!(
            eval["alert"]["evidence"]["rule"],
            "silent_interference:ip_reminder"
        );
        assert!(
            eval["alert"]["evidence"]["snippet"]
                .as_str()
                .unwrap_or("")
                .contains("copyrighted material")
        );

        let logs = app
            .oneshot(req_with_addr("GET", "/api/v1/logs/alerts", lo, None, None))
            .await
            .unwrap();
        assert_eq!(logs.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn ack_all_clear_synthetic_and_diagnostics_bundle_work_without_leaking_token() {
        let secret_tok = "ultra-secret-pair-token-999";
        let shared = test_shared(secret_tok);
        let app = build_router(shared);
        let lo: SocketAddr = "127.0.0.1:50010".parse().unwrap();

        let _ = app
            .clone()
            .oneshot(req_with_addr(
                "POST",
                "/api/v1/injections/test-ip-reminder",
                lo,
                None,
                None,
            ))
            .await
            .unwrap();

        let ack_all = app
            .clone()
            .oneshot(req_with_addr(
                "POST",
                "/api/v1/alerts/ack-all",
                lo,
                None,
                None,
            ))
            .await
            .unwrap();
        assert_eq!(ack_all.status(), StatusCode::OK);
        let ack_val: serde_json::Value =
            serde_json::from_slice(&to_bytes(ack_all.into_body(), 1024 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(ack_val["count"], 1);

        let bundle = app
            .clone()
            .oneshot(req_with_addr(
                "GET",
                "/api/v1/diagnostics/bundle",
                lo,
                None,
                None,
            ))
            .await
            .unwrap();
        assert_eq!(bundle.status(), StatusCode::OK);
        let btext = String::from_utf8(
            to_bytes(bundle.into_body(), 1024 * 1024)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(!btext.contains(secret_tok));
        assert!(btext.contains("\"health\""));

        let clr = app
            .oneshot(req_with_addr(
                "POST",
                "/api/v1/alerts/clear-synthetic",
                lo,
                None,
                None,
            ))
            .await
            .unwrap();
        assert_eq!(clr.status(), StatusCode::OK);
        let cval: serde_json::Value =
            serde_json::from_slice(&to_bytes(clr.into_body(), 1024 * 1024).await.unwrap()).unwrap();
        assert_eq!(cval["removed_memory"], 1);
    }
}
