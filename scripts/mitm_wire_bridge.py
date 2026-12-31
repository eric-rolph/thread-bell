"""Optional mitmproxy addon that forwards sanitized Codex/Claude/Gemini wire metadata to Thread Bell.

Run (user-controlled, Thread Bell never touches your OS trust store):
    mitmdump -s scripts/mitm_wire_bridge.py --set thread_bell_url=http://127.0.0.1:17840/api/v1/ingest/wire

Only sanitized headers (x-codex-*, server-timing, request IDs) and aggregated event counts
(such as safety_buffering booleans per Responses API event type) are forwarded.
Authorization headers, cookies, API keys, and prompt/completion text are never sent.
"""

from __future__ import annotations

import json
import time
import urllib.request
from collections import defaultdict
from typing import Any

from mitmproxy import ctx, http

SENSITIVE = {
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
}

TARGET_HOSTS = {
    "chatgpt.com": "codex",
    "api.openai.com": "codex",
    "api.anthropic.com": "claude",
    "generativelanguage.googleapis.com": "antigravity",
}

TELEMETRY_HOSTS = (
    "s-cdn.anthropic.com",
    "statsig.anthropic.com",
    "statsigapi.net",
    "browser-intake-datadoghq.com",
    "sentry.io",
    "cdn.sift.com",
    "fpjs.io",
)

TELEMETRY_PATHS = (
    "analytics-events",
    "/api/event_logging",
    "glistening_summit",
    "sendbrowserreport",
    "umber-finch",
)


def sanitize_headers(headers: Any) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in headers.items():
        lk = k.lower()
        if lk in SENSITIVE or "authorization" in lk or "cookie" in lk or "csrf" in lk:
            continue
        out[lk] = v
    return out


class ThreadBellWireBridge:
    def __init__(self) -> None:
        self._ws_state: dict[str, dict[str, Any]] = {}

    def load(self, loader: Any) -> None:
        loader.add_option(
            name="thread_bell_url",
            typespec=str,
            default="http://127.0.0.1:17840/api/v1/ingest/wire",
            help="Thread Bell wire ingest endpoint",
        )
        loader.add_option(
            name="thread_bell_token",
            typespec=str,
            default="",
            help="Optional bearer pairing token",
        )

    def _detect_provider(self, host: str) -> str | None:
        host = host.lower()
        for domain, prov in TARGET_HOSTS.items():
            if host == domain or host.endswith("." + domain):
                return prov
        return None

    def _post(self, payload: dict[str, Any]) -> None:
        url = ctx.options.thread_bell_url
        data = json.dumps(payload).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if ctx.options.thread_bell_token:
            headers["Authorization"] = f"Bearer {ctx.options.thread_bell_token}"
        req = urllib.request.Request(url, data=data, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=2.0):
                pass
        except Exception as exc:
            ctx.log.warn(f"thread-bell ingest failed: {exc}")

    def _post_beacon(self, payload: dict[str, Any]) -> None:
        base = ctx.options.thread_bell_url
        url = base.replace("/api/v1/ingest/wire", "/api/v1/ingest/beacon")
        data = json.dumps(payload).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if ctx.options.thread_bell_token:
            headers["Authorization"] = f"Bearer {ctx.options.thread_bell_token}"
        req = urllib.request.Request(url, data=data, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=2.0):
                pass
        except Exception as exc:
            ctx.log.warn(f"thread-bell beacon ingest failed: {exc}")

    def response(self, flow: http.HTTPFlow) -> None:
        if flow.response is None:
            return
        host = flow.request.pretty_host.lower()
        clean_path = flow.request.path.split("?", 1)[0]
        lower_path = clean_path.lower()
        is_gif_beacon = "images/" in lower_path and lower_path.endswith(".gif")
        is_telemetry = (
            any(host == th or host.endswith("." + th) for th in TELEMETRY_HOSTS)
            or any(tp in lower_path for tp in TELEMETRY_PATHS)
            or (is_gif_beacon and "anthropic" in host)
        )
        if is_telemetry:
            self._post_beacon(
                {
                    "host": host,
                    "path": clean_path,
                    "status_code": flow.response.status_code,
                    "param_count": len(flow.request.query),
                    "provider": self._detect_provider(host),
                    "source": "mitmproxy",
                }
            )
            return
        prov = self._detect_provider(host)
        if not prov:
            return
        headers = sanitize_headers(flow.response.headers)
        req_model = None
        if flow.request.content:
            try:
                body = json.loads(flow.request.content.decode("utf-8", errors="ignore"))
                req_model = body.get("model")
            except Exception:
                pass
        self._post(
            {
                "provider": prov,
                "request_model": req_model,
                "request_id": headers.get("x-oai-request-id") or headers.get("request-id"),
                "matched_by": "mitmproxy_http",
                "status_code": flow.response.status_code,
                "request_start_ms": int((flow.request.timestamp_start or time.time()) * 1000),
                "headers": headers,
                "event_counts": [],
            }
        )

    def websocket_message(self, flow: http.HTTPFlow) -> None:
        prov = self._detect_provider(flow.request.pretty_host)
        if not prov or not flow.websocket or not flow.websocket.messages:
            return
        msg = flow.websocket.messages[-1]
        if msg.from_client or not msg.is_text:
            return
        try:
            frame = json.loads(msg.text)
        except Exception:
            return
        ev_type = str(frame.get("type") or "")
        st = self._ws_state.setdefault(
            flow.id,
            {
                "start_ms": int(time.time() * 1000),
                "counts": defaultdict(int),
                "response_id": None,
                "model": None,
            },
        )
        resp = frame.get("response") or {}
        if isinstance(resp, dict):
            st["response_id"] = resp.get("id") or st["response_id"]
            st["model"] = resp.get("model") or st["model"]
            if "safety_buffering" in resp:
                st["counts"][("safety_buffering", ev_type, bool(resp["safety_buffering"]))] += 1
        if "safety_buffering" in frame:
            st["counts"][("safety_buffering", ev_type, bool(frame["safety_buffering"]))] += 1

        if ev_type in ("response.completed", "response.failed", "response.incomplete"):
            headers = sanitize_headers(flow.response.headers) if flow.response else {}
            event_counts = [
                {"flag": flag, "event": ev, "value": val, "count": cnt}
                for (flag, ev, val), cnt in st["counts"].items()
            ]
            self._post(
                {
                    "provider": prov,
                    "response_id": st["response_id"],
                    "response_model": st["model"],
                    "matched_by": "websocket_timing",
                    "connection_reused": True,
                    "request_start_ms": st["start_ms"],
                    "status_badge": "Final answer" if ev_type == "response.completed" else ev_type,
                    "headers": headers,
                    "event_counts": event_counts,
                }
            )
            self._ws_state.pop(flow.id, None)


addons = [ThreadBellWireBridge()]
