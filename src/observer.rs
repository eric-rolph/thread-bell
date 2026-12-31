//! Opt-in timed Wire Observer reverse proxy (HTTP/SSE + WebSocket passthrough).
//!
//! Routes (when Observer is started):
//!   /codex/*     -> https://chatgpt.com/backend-api/codex/*
//!   /openai/*    -> https://api.openai.com/*
//!   /anthropic/* -> https://api.anthropic.com/*
//!   /gemini/*    -> https://generativelanguage.googleapis.com/*
//!
//! Never modifies system CA stores and never persists authorization headers, cookies, or message bodies.

use crate::server::AppShared;
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::ws::{Message as AxumWsMsg, WebSocket, WebSocketUpgrade};
use axum::extract::{FromRequestParts, Path, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::time::Instant;
use thread_bell_core::model::Provider;
use thread_bell_core::parsers::wire::{
    StreamFrameAccumulator, WireIngestPayload, parse_wire_payload,
};
use thread_bell_core::sanitize::sanitize_headers;
use tokio_tungstenite::tungstenite::Message as TungWsMsg;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

pub async fn run_observer_proxy(port: u16, shared: AppShared) -> Result<(), String> {
    let client = reqwest::Client::builder()
        .tcp_keepalive(std::time::Duration::from_secs(30))
        .build()
        .map_err(|e| e.to_string())?;
    let ctx = ObserverCtx { shared, client };

    let app = Router::new()
        .route("/codex/{*rest}", any(proxy_codex))
        .route("/openai/{*rest}", any(proxy_openai))
        .route("/anthropic/{*rest}", any(proxy_anthropic))
        .route("/gemini/{*rest}", any(proxy_gemini))
        .route("/sift/{*rest}", any(proxy_sift))
        .route("/health", any(|| async { "ok" }))
        .with_state(ctx);

    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| format!("observer bind {addr}: {e}"))?;
    axum::serve(listener, app)
        .await
        .map_err(|e| format!("observer serve: {e}"))
}

#[derive(Clone)]
struct ObserverCtx {
    shared: AppShared,
    client: reqwest::Client,
}

async fn proxy_codex(
    State(ctx): State<ObserverCtx>,
    Path(rest): Path<String>,
    req: Request,
) -> Response {
    proxy_maybe_ws(
        ctx,
        Provider::Codex,
        "wss://chatgpt.com/backend-api/codex",
        "https://chatgpt.com/backend-api/codex",
        rest,
        req,
    )
    .await
}

async fn proxy_openai(
    State(ctx): State<ObserverCtx>,
    Path(rest): Path<String>,
    req: Request,
) -> Response {
    proxy_maybe_ws(
        ctx,
        Provider::Codex,
        "wss://api.openai.com",
        "https://api.openai.com",
        rest,
        req,
    )
    .await
}

async fn proxy_maybe_ws(
    ctx: ObserverCtx,
    provider: Provider,
    ws_base: &str,
    http_base: &str,
    rest: String,
    req: Request,
) -> Response {
    let (mut parts, body) = req.into_parts();
    let query = parts
        .uri
        .query()
        .map(|q| format!("?{q}"))
        .unwrap_or_default();
    let is_ws = parts
        .headers
        .get(axum::http::header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    if is_ws {
        let target = format!("{ws_base}/{rest}{query}");
        let headers = parts.headers.clone();
        match WebSocketUpgrade::from_request_parts(&mut parts, &()).await {
            Ok(upgrade) => {
                return upgrade.on_upgrade(move |socket| {
                    ws_passthrough(ctx, provider, target, headers, socket)
                });
            }
            Err(err) => return err.into_response(),
        }
    }
    let target = format!("{http_base}/{rest}{query}");
    let bytes = to_bytes(body, 64 * 1024 * 1024).await.unwrap_or_default();
    http_passthrough(ctx, provider, parts.method, target, parts.headers, bytes).await
}

async fn proxy_anthropic(
    State(ctx): State<ObserverCtx>,
    Path(rest): Path<String>,
    req: Request,
) -> Response {
    let (parts, body) = req.into_parts();
    let query = parts
        .uri
        .query()
        .map(|q| format!("?{q}"))
        .unwrap_or_default();
    let target = format!("https://api.anthropic.com/{rest}{query}");
    let bytes = to_bytes(body, 64 * 1024 * 1024).await.unwrap_or_default();
    http_passthrough(
        ctx,
        Provider::Claude,
        parts.method,
        target,
        parts.headers,
        bytes,
    )
    .await
}

async fn proxy_gemini(
    State(ctx): State<ObserverCtx>,
    Path(rest): Path<String>,
    req: Request,
) -> Response {
    let (parts, body) = req.into_parts();
    let query = parts
        .uri
        .query()
        .map(|q| format!("?{q}"))
        .unwrap_or_default();
    let target = format!("https://generativelanguage.googleapis.com/{rest}{query}");
    let bytes = to_bytes(body, 64 * 1024 * 1024).await.unwrap_or_default();
    http_passthrough(
        ctx,
        Provider::Antigravity,
        parts.method,
        target,
        parts.headers,
        bytes,
    )
    .await
}

async fn proxy_sift(
    State(ctx): State<ObserverCtx>,
    Path(rest): Path<String>,
    req: Request,
) -> Response {
    let (parts, body) = req.into_parts();
    let query = parts
        .uri
        .query()
        .map(|q| format!("?{q}"))
        .unwrap_or_default();
    let target = format!("https://s-cdn.anthropic.com/{rest}{query}");
    let bytes = to_bytes(body, 64 * 1024 * 1024).await.unwrap_or_default();
    http_passthrough(
        ctx,
        Provider::Claude,
        parts.method,
        target,
        parts.headers,
        bytes,
    )
    .await
}

async fn http_passthrough(
    ctx: ObserverCtx,
    provider: Provider,
    method: axum::http::Method,
    target_url: String,
    req_headers: HeaderMap,
    req_body: axum::body::Bytes,
) -> Response {
    let started = Instant::now();
    let start_ms = Utc::now().timestamp_millis();
    ctx.shared.record_proxy_hit(&target_url).await;

    // Extract only non-secret model/thread hints from outgoing JSON body.
    let (req_model, req_thread_id, req_turn_id) = extract_request_hints(&req_body);

    let req_method =
        reqwest::Method::from_bytes(method.as_str().as_bytes()).unwrap_or(reqwest::Method::POST);
    let mut builder = ctx.client.request(req_method, &target_url);
    for (k, v) in &req_headers {
        let name = k.as_str().to_ascii_lowercase();
        if matches!(
            name.as_str(),
            "host" | "content-length" | "connection" | "accept-encoding"
        ) {
            continue;
        }
        builder = builder.header(k.as_str(), v.as_bytes());
    }
    let upstream = match builder.body(req_body).send().await {
        Ok(resp) => resp,
        Err(err) => {
            ctx.shared.bump_filter_error().await;
            return (StatusCode::BAD_GATEWAY, format!("upstream error: {err}")).into_response();
        }
    };

    let status = upstream.status();
    let seq_beacon = ctx.shared.wire_seq.fetch_add(1, Ordering::Relaxed);
    if let Some(beacon) = thread_bell_core::forensics::classify_telemetry_url(
        format!("wire-beacon-{seq_beacon}"),
        &target_url,
        Some(status.as_u16()),
        "wire_observer",
        Some(provider),
        Utc::now(),
    ) {
        let s_clone = ctx.shared.clone();
        tokio::spawn(async move {
            s_clone.record_beacon(beacon).await;
        });
    }
    let mut resp_headers_map = HeaderMap::new();
    let mut raw_header_pairs: Vec<(String, String)> = Vec::new();
    for (k, v) in upstream.headers() {
        let name = k.as_str().to_ascii_lowercase();
        if let Ok(s) = v.to_str() {
            raw_header_pairs.push((name.clone(), s.to_string()));
        }
        if matches!(
            name.as_str(),
            "transfer-encoding" | "content-length" | "connection"
        ) {
            continue;
        }
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(k.as_str().as_bytes()),
            HeaderValue::from_bytes(v.as_bytes()),
        ) {
            resp_headers_map.insert(hn, hv);
        }
    }
    let sanitized = sanitize_headers(raw_header_pairs);
    let shared = ctx.shared.clone();

    let is_sse = sanitized
        .get("content-type")
        .is_some_and(|ct| ct.contains("text/event-stream"));

    // Stream chunks straight through to the client while tallying sanitized metadata in memory.
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<axum::body::Bytes, std::io::Error>>(32);
    let mut upstream_stream = upstream.bytes_stream();
    tokio::spawn(async move {
        let mut acc = StreamFrameAccumulator {
            request_model: req_model,
            thread_id: req_thread_id,
            turn_id: req_turn_id,
            ..Default::default()
        };
        let mut ttft_ms: Option<f64> = None;
        let mut line_buf = String::new();
        let mut small_json_buf = Vec::<u8>::new();

        while let Some(item) = upstream_stream.next().await {
            match item {
                Ok(chunk) => {
                    if ttft_ms.is_none() && !chunk.is_empty() {
                        ttft_ms = Some(started.elapsed().as_secs_f64() * 1000.0);
                    }
                    if is_sse {
                        line_buf.push_str(&String::from_utf8_lossy(&chunk));
                        while let Some(nl) = line_buf.find('\n') {
                            let line = line_buf[..nl].trim().to_string();
                            line_buf.drain(..=nl);
                            if let Some(data) = line.strip_prefix("data:").map(str::trim)
                                && data != "[DONE]"
                                && let Ok(v) = serde_json::from_str::<serde_json::Value>(data)
                            {
                                acc.observe_json_frame(&v);
                            }
                        }
                    } else if small_json_buf.len() < 256 * 1024 {
                        small_json_buf.extend_from_slice(&chunk);
                    }
                    if tx.send(Ok(chunk)).await.is_err() {
                        break;
                    }
                }
                Err(e) => {
                    let _ = tx.send(Err(std::io::Error::other(e.to_string()))).await;
                    break;
                }
            }
        }
        drop(tx);

        if !is_sse
            && !small_json_buf.is_empty()
            && let Ok(v) = serde_json::from_slice::<serde_json::Value>(&small_json_buf)
        {
            acc.observe_json_frame(&v);
        }

        let total_ms = started.elapsed().as_secs_f64() * 1000.0;
        let timing = thread_bell_core::model::TimingBreakdown {
            ttft_ms,
            total_ms: Some(total_ms),
            ..Default::default()
        };
        let payload = WireIngestPayload {
            provider: provider.slug().into(),
            thread_id: acc.thread_id.clone(),
            turn_id: acc.turn_id.clone(),
            response_id: acc.response_id.clone(),
            request_id: sanitized
                .get("x-oai-request-id")
                .or_else(|| sanitized.get("request-id"))
                .cloned(),
            request_model: acc.request_model.clone(),
            response_model: acc.response_model.clone(),
            matched_by: Some("wire_proxy_http".into()),
            status_code: Some(status.as_u16()),
            request_start_ms: Some(start_ms),
            timing: Some(timing),
            usage: Some(acc.usage.clone()),
            headers: sanitized,
            event_counts: acc.into_counts(),
            ..Default::default()
        };
        let seq = shared.wire_seq.fetch_add(1, Ordering::Relaxed);
        let rec = parse_wire_payload(payload, seq);
        shared.ingest_record(rec).await;
    });

    let stream = futures_util::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    });
    let mut response = Response::new(Body::from_stream(stream));
    *response.status_mut() = StatusCode::from_u16(status.as_u16()).unwrap_or(StatusCode::OK);
    *response.headers_mut() = resp_headers_map;
    response
}

async fn ws_passthrough(
    ctx: ObserverCtx,
    provider: Provider,
    target_url: String,
    req_headers: HeaderMap,
    client_ws: WebSocket,
) {
    let mut req = match target_url.clone().into_client_request() {
        Ok(r) => r,
        Err(_) => return,
    };
    for (k, v) in &req_headers {
        let name = k.as_str().to_ascii_lowercase();
        if matches!(
            name.as_str(),
            "host"
                | "upgrade"
                | "connection"
                | "sec-websocket-key"
                | "sec-websocket-version"
                | "sec-websocket-extensions"
        ) {
            continue;
        }
        if let (Ok(hn), Ok(hv)) = (
            tokio_tungstenite::tungstenite::http::HeaderName::from_bytes(k.as_str().as_bytes()),
            tokio_tungstenite::tungstenite::http::HeaderValue::from_bytes(v.as_bytes()),
        ) {
            req.headers_mut().insert(hn, hv);
        }
    }

    let (upstream_ws, upgrade_resp) = match tokio_tungstenite::connect_async(req).await {
        Ok(pair) => pair,
        Err(_) => {
            ctx.shared.bump_filter_error().await;
            return;
        }
    };
    let upgrade_headers: BTreeMap<String, String> =
        sanitize_headers(upgrade_resp.headers().iter().filter_map(|(k, v)| {
            v.to_str()
                .ok()
                .map(|s| (k.as_str().to_string(), s.to_string()))
        }));

    let (mut client_tx, mut client_rx) = client_ws.split();
    let (mut up_tx, mut up_rx) = upstream_ws.split();
    let shared = ctx.shared.clone();
    shared.record_proxy_hit(&target_url).await;
    shared.change_active_ws(1).await;

    let c2u = tokio::spawn(async move {
        while let Some(Ok(msg)) = client_rx.next().await {
            let out = match msg {
                AxumWsMsg::Text(t) => TungWsMsg::Text(t.as_str().into()),
                AxumWsMsg::Binary(b) => TungWsMsg::Binary(b),
                AxumWsMsg::Ping(p) => TungWsMsg::Ping(p),
                AxumWsMsg::Pong(p) => TungWsMsg::Pong(p),
                AxumWsMsg::Close(_) => {
                    let _ = up_tx.close().await;
                    break;
                }
            };
            if up_tx.send(out).await.is_err() {
                break;
            }
        }
    });

    let u2c = tokio::spawn(async move {
        let mut acc = StreamFrameAccumulator::default();
        let mut start_ms = Utc::now().timestamp_millis();
        let mut turn_started = Instant::now();
        let mut had_events = false;

        while let Some(Ok(msg)) = up_rx.next().await {
            let fwd = match msg {
                TungWsMsg::Text(t) => {
                    if let Ok(v) = serde_json::from_str::<serde_json::Value>(t.as_str()) {
                        if !had_events {
                            start_ms = Utc::now().timestamp_millis();
                            turn_started = Instant::now();
                            had_events = true;
                        }
                        acc.observe_json_frame(&v);
                        let ev_type = v.get("type").and_then(|x| x.as_str()).unwrap_or("");
                        if matches!(
                            ev_type,
                            "response.completed" | "response.failed" | "response.incomplete"
                        ) {
                            let total_ms = turn_started.elapsed().as_secs_f64() * 1000.0;
                            let payload = WireIngestPayload {
                                provider: provider.slug().into(),
                                thread_id: acc.thread_id.clone(),
                                turn_id: acc.turn_id.clone(),
                                response_id: acc.response_id.clone(),
                                request_model: acc.request_model.clone(),
                                response_model: acc.response_model.clone(),
                                matched_by: Some("websocket_timing".into()),
                                connection_reused: Some(true),
                                request_start_ms: Some(start_ms),
                                timing: Some(thread_bell_core::model::TimingBreakdown {
                                    total_ms: Some(total_ms),
                                    ..Default::default()
                                }),
                                usage: Some(acc.usage.clone()),
                                headers: upgrade_headers.clone(),
                                event_counts: acc.into_counts(),
                                status_badge: Some(if ev_type == "response.completed" {
                                    "Final answer".into()
                                } else {
                                    ev_type.into()
                                }),
                                ..Default::default()
                            };
                            let seq = shared.wire_seq.fetch_add(1, Ordering::Relaxed);
                            shared.ingest_record(parse_wire_payload(payload, seq)).await;
                            acc = StreamFrameAccumulator::default();
                            had_events = false;
                        }
                    }
                    AxumWsMsg::Text(t.as_str().into())
                }
                TungWsMsg::Binary(b) => AxumWsMsg::Binary(b),
                TungWsMsg::Ping(p) => AxumWsMsg::Ping(p),
                TungWsMsg::Pong(p) => AxumWsMsg::Pong(p),
                TungWsMsg::Close(_) => {
                    let _ = client_tx.close().await;
                    break;
                }
                TungWsMsg::Frame(_) => continue,
            };
            if client_tx.send(fwd).await.is_err() {
                break;
            }
        }
    });

    let _ = tokio::join!(c2u, u2c);
    ctx.shared.change_active_ws(-1).await;
}

fn extract_request_hints(body: &[u8]) -> (Option<String>, Option<String>, Option<String>) {
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(body) else {
        return (None, None, None);
    };
    let model = v.get("model").and_then(|x| x.as_str()).map(str::to_string);
    let thread_id = v
        .get("thread_id")
        .or_else(|| v.get("metadata").and_then(|m| m.get("thread_id")))
        .and_then(|x| x.as_str())
        .map(str::to_string);
    let turn_id = v
        .get("turn_id")
        .or_else(|| v.get("metadata").and_then(|m| m.get("turn_id")))
        .and_then(|x| x.as_str())
        .map(str::to_string);
    (model, thread_id, turn_id)
}
