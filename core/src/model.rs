//! Core data models, state machine, stuck-turn detector, anomaly engine, and alert deduplication.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

pub const MAX_RESPONSES_PER_THREAD: usize = 50;
pub const MAX_LATENCY_HISTORY: usize = 30;
pub const MAX_ALERTS: usize = 200;
pub const MAX_THREADS_TRACKED: usize = 120;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Provider {
    Codex,
    Claude,
    Antigravity,
}

impl Provider {
    pub const ALL: [Provider; 3] = [Provider::Codex, Provider::Claude, Provider::Antigravity];

    pub fn name(self) -> &'static str {
        match self {
            Provider::Codex => "Codex",
            Provider::Claude => "Claude Code",
            Provider::Antigravity => "Antigravity",
        }
    }

    pub fn slug(self) -> &'static str {
        match self {
            Provider::Codex => "codex",
            Provider::Claude => "claude",
            Provider::Antigravity => "antigravity",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "codex" | "openai" | "openai_codex" => Some(Provider::Codex),
            "claude" | "claude_code" | "claude code" | "anthropic" => Some(Provider::Claude),
            "antigravity" | "gemini" | "google" => Some(Provider::Antigravity),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThreadPhase {
    Idle,
    Thinking,
    ToolRunning,
    Streaming,
    Retrying,
    SuspectStall,
    Stuck,
    NeedsInput,
    Error,
}

impl ThreadPhase {
    pub fn label(self) -> &'static str {
        match self {
            ThreadPhase::Idle => "Idle",
            ThreadPhase::Thinking => "Thinking",
            ThreadPhase::ToolRunning => "Tool running",
            ThreadPhase::Streaming => "Streaming",
            ThreadPhase::Retrying => "Retrying",
            ThreadPhase::SuspectStall => "Suspect stall",
            ThreadPhase::Stuck => "Stuck",
            ThreadPhase::NeedsInput => "Needs input",
            ThreadPhase::Error => "Error",
        }
    }

    pub fn is_working(self) -> bool {
        !matches!(self, ThreadPhase::Idle | ThreadPhase::NeedsInput | ThreadPhase::Error)
    }

    pub fn is_alert_state(self) -> bool {
        matches!(self, ThreadPhase::SuspectStall | ThreadPhase::Stuck | ThreadPhase::Error)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObserverMode {
    #[default]
    PassiveLocal,
    WireAndLocal,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ObserverState {
    pub active: bool,
    pub mode: ObserverMode,
    pub duration_minutes: Option<u32>,
    pub started_at: Option<DateTime<Utc>>,
    pub expires_at: Option<DateTime<Utc>>,
    pub captured_count: u64,
    pub filter_errors: u64,
    pub proxy_url: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MetadataRow {
    pub key: String,
    pub value: String,
    pub value_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub count: Option<u64>,
    #[serde(default = "default_category")]
    pub category: String,
}

fn default_category() -> String {
    "meta".into()
}

impl MetadataRow {
    pub fn new(
        key: impl Into<String>,
        value: impl Into<String>,
        value_type: impl Into<String>,
        count: Option<u64>,
        category: impl Into<String>,
    ) -> Self {
        Self {
            key: key.into(),
            value: value.into(),
            value_type: value_type.into(),
            count,
            category: category.into(),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct TimingBreakdown {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_timing_total_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pre_inference_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receive_wait_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_stream_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_duration_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttft_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_ms: Option<f64>,
}

impl TimingBreakdown {
    /// Returns the most representative latency metric in milliseconds for sparklines & averages.
    pub fn primary_ms(&self) -> Option<f64> {
        self.server_timing_total_ms
            .or(self.total_ms)
            .or(self.host_duration_ms)
            .or(self.tool_stream_ms)
            .or(self.receive_wait_ms)
            .filter(|v| v.is_finite() && *v > 0.0)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct UsageStats {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub input_tokens: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cached_input_tokens: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_write_tokens: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_tokens: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reasoning_tokens: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_tokens: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context_limit: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_compact_limit: Option<u64>,
}

impl UsageStats {
    pub fn cache_hit_pct(&self) -> Option<f64> {
        let cached = self.cached_input_tokens? as f64;
        let fresh = self.input_tokens.unwrap_or(0) as f64;
        let write = self.cache_write_tokens.unwrap_or(0) as f64;
        let denom = cached + fresh + write;
        if denom > 0.0 {
            Some(((cached / denom) * 1000.0).round() / 10.0)
        } else {
            None
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ResponseRecord {
    pub id: String,
    pub provider: Provider,
    pub thread_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    pub timestamp: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_model: Option<String>,
    pub status_badge: String,
    pub matched_by: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection_reused: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_start_ms: Option<i64>,
    #[serde(default)]
    pub timing: TimingBreakdown,
    #[serde(default)]
    pub usage: UsageStats,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub rows: Vec<MetadataRow>,
    #[serde(default)]
    pub anomalies: Vec<String>,
    #[serde(default)]
    pub sanitized_json: serde_json::Value,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ThreadSummary {
    pub provider: Provider,
    pub thread_id: String,
    pub short_id: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    pub phase: ThreadPhase,
    #[serde(default)]
    pub phase_detail: String,
    #[serde(default)]
    pub verdict: String,
    #[serde(default = "default_verdict_level")]
    pub verdict_level: String,
    #[serde(default)]
    pub silence_secs: i64,
    #[serde(default)]
    pub warn_threshold_secs: u64,
    #[serde(default)]
    pub stuck_threshold_secs: u64,
    pub is_active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<DateTime<Utc>>,
    pub last_event_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_turn_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_tool: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_effort: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tokens_used: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_limit: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_compact_limit: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_hit_pct: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_thread_id: Option<String>,
    #[serde(default)]
    pub child_thread_ids: Vec<String>,
    #[serde(default)]
    pub latency_history_ms: Vec<f64>,
    pub captured_count: u64,
    #[serde(default)]
    pub recent_responses: Vec<ResponseRecord>,
    /// Internal tracking for completion duration and phase transitions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_started_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub base_phase: Option<ThreadPhase>,
    #[serde(default)]
    pub last_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error_at: Option<DateTime<Utc>>,
}

fn default_verdict_level() -> String {
    "idle".into()
}

impl ThreadSummary {
    pub fn key(provider: Provider, thread_id: &str) -> String {
        format!("{}:{}", provider.slug(), thread_id)
    }

    pub fn make_short_id(thread_id: &str) -> String {
        let len = thread_id.len();
        if len <= 10 {
            thread_id.to_string()
        } else {
            format!("…{}", &thread_id[len - 8..])
        }
    }

    pub fn new(provider: Provider, thread_id: String, now: DateTime<Utc>) -> Self {
        let short_id = Self::make_short_id(&thread_id);
        Self {
            provider,
            thread_id,
            short_id: short_id.clone(),
            title: format!("{} {}", provider.name(), short_id),
            cwd: None,
            model: None,
            phase: ThreadPhase::Idle,
            phase_detail: String::new(),
            verdict: "IDLE".into(),
            verdict_level: "idle".into(),
            silence_secs: 0,
            warn_threshold_secs: 90,
            stuck_threshold_secs: 180,
            is_active: false,
            started_at: Some(now),
            last_event_at: now,
            active_turn_id: None,
            active_tool: None,
            transport: None,
            reasoning_effort: None,
            tokens_used: None,
            context_limit: None,
            auto_compact_limit: None,
            cache_hit_pct: None,
            parent_thread_id: None,
            child_thread_ids: Vec::new(),
            latency_history_ms: Vec::new(),
            captured_count: 0,
            recent_responses: Vec::new(),
            turn_started_at: None,
            base_phase: None,
            last_error: None,
            last_error_at: None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertKind {
    Stuck,
    SuspectStall,
    RateLimited,
    Error,
    NeedsInput,
    Completed,
}

impl AlertKind {
    pub fn is_urgent(self) -> bool {
        matches!(self, AlertKind::Stuck | AlertKind::RateLimited | AlertKind::Error)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AlertEvent {
    pub id: String,
    pub provider: Provider,
    pub kind: AlertKind,
    pub thread_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_id: Option<String>,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    pub elapsed_secs: i64,
    pub detail: String,
    pub timestamp: DateTime<Utc>,
    #[serde(default)]
    pub acknowledged: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct AlertSettings {
    pub claude: bool,
    pub codex: bool,
    pub antigravity: bool,
    pub sound: bool,
    pub alert_on_stuck: bool,
    pub alert_on_suspect_stall: bool,
    pub alert_on_rate_limit: bool,
    pub alert_on_error: bool,
    pub alert_on_complete: bool,
    pub thinking_warn_secs: u64,
    pub thinking_stuck_secs: u64,
    pub tool_warn_secs: u64,
    pub tool_stuck_secs: u64,
    pub min_complete_alert_secs: u64,
    pub auto_select_new_chats: bool,
    pub lan_sync_enabled: bool,
    pub alert_webhook_url: Option<String>,
}

impl Default for AlertSettings {
    fn default() -> Self {
        Self {
            claude: true,
            codex: true,
            antigravity: true,
            sound: false,
            alert_on_stuck: true,
            alert_on_suspect_stall: false,
            alert_on_rate_limit: true,
            alert_on_error: true,
            alert_on_complete: true,
            thinking_warn_secs: 90,
            thinking_stuck_secs: 180,
            tool_warn_secs: 180,
            tool_stuck_secs: 360,
            min_complete_alert_secs: 60,
            auto_select_new_chats: true,
            lan_sync_enabled: false,
            alert_webhook_url: None,
        }
    }
}

impl AlertSettings {
    pub fn provider_enabled(&self, provider: Provider) -> bool {
        match provider {
            Provider::Codex => self.codex,
            Provider::Claude => self.claude,
            Provider::Antigravity => self.antigravity,
        }
    }

    pub fn provider_mut(&mut self, provider: Provider) -> &mut bool {
        match provider {
            Provider::Codex => &mut self.codex,
            Provider::Claude => &mut self.claude,
            Provider::Antigravity => &mut self.antigravity,
        }
    }

    pub fn wants_alert(&self, provider: Provider, kind: AlertKind) -> bool {
        if !self.provider_enabled(provider) {
            return false;
        }
        match kind {
            AlertKind::Stuck => self.alert_on_stuck,
            AlertKind::SuspectStall => self.alert_on_suspect_stall,
            AlertKind::RateLimited => self.alert_on_rate_limit,
            AlertKind::Error => self.alert_on_error,
            AlertKind::NeedsInput => true,
            AlertKind::Completed => self.alert_on_complete,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ProviderStats {
    pub total: usize,
    pub active: usize,
    pub stuck: usize,
    pub errors: usize,
    pub captured: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct GlobalStats {
    pub total_threads: usize,
    pub active_threads: usize,
    pub stuck_threads: usize,
    pub error_threads: usize,
    pub anomaly_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub avg_latency_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub avg_cache_hit_pct: Option<f64>,
    pub total_responses_captured: u64,
    pub per_provider: BTreeMap<String, ProviderStats>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TrackerSnapshot {
    pub host: String,
    pub updated_at: Option<DateTime<Utc>>,
    pub observer: ObserverState,
    pub settings: AlertSettings,
    pub global_stats: GlobalStats,
    pub threads: Vec<ThreadSummary>,
    pub alerts: Vec<AlertEvent>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TrackerState {
    pub host: String,
    pub settings: AlertSettings,
    pub initialized: bool,
    pub observer: ObserverState,
    pub threads: BTreeMap<String, ThreadSummary>,
    pub alerts: Vec<AlertEvent>,
    #[serde(default)]
    pub alerted_keys: HashSet<String>,
    /// Tracks previous active flag per thread key to detect active -> idle transitions.
    #[serde(default)]
    pub prev_active: BTreeMap<String, bool>,
    /// Monotonic counter for deterministic alert IDs without extra crates.
    #[serde(default)]
    pub alert_seq: u64,
    #[serde(skip)]
    pub pending_alerts: Vec<AlertEvent>,
}

fn push_unique_anomaly(list: &mut Vec<String>, msg: impl Into<String>) {
    let m = msg.into();
    if !list.iter().any(|x| x == &m) {
        list.push(m);
    }
}

fn median(values: &[f64]) -> Option<f64> {
    if values.is_empty() {
        return None;
    }
    let mut sorted = values.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let mid = sorted.len() / 2;
    if sorted.len().is_multiple_of(2) {
        Some((sorted[mid - 1] + sorted[mid]) / 2.0)
    } else {
        Some(sorted[mid])
    }
}

impl TrackerState {
    pub fn new(host: String) -> Self {
        Self { host, ..Default::default() }
    }

    pub fn ensure_thread(
        &mut self,
        provider: Provider,
        thread_id: &str,
        now: DateTime<Utc>,
    ) -> &mut ThreadSummary {
        let key = ThreadSummary::key(provider, thread_id);
        self.threads
            .entry(key)
            .or_insert_with(|| ThreadSummary::new(provider, thread_id.to_string(), now))
    }

    /// Push a response record into the matching thread (or most recently active thread of that provider).
    pub fn push_response(&mut self, mut record: ResponseRecord) -> String {
        let target_tid = if !record.thread_id.is_empty() && record.thread_id != "unmatched" {
            record.thread_id.clone()
        } else {
            self.most_recent_thread_id(record.provider, true)
                .or_else(|| self.most_recent_thread_id(record.provider, false))
                .unwrap_or_else(|| format!("{}-wire-session", record.provider.slug()))
        };
        record.thread_id = target_tid.clone();

        // Cross-field automatic anomaly checks.
        if let (Some(req_m), Some(resp_m)) = (&record.request_model, &record.response_model)
            && !req_m.is_empty()
            && !resp_m.is_empty()
            && req_m != resp_m
        {
            push_unique_anomaly(&mut record.anomalies, format!("Model switched: {req_m} → {resp_m}"));
        }
        if record.connection_reused == Some(false) {
            push_unique_anomaly(&mut record.anomalies, "Connection not reused");
        }
        let badge_lower = record.status_badge.to_ascii_lowercase();
        let is_error_badge = badge_lower.contains("429")
            || badge_lower.contains("rate limit")
            || badge_lower.contains("http 5")
            || badge_lower.contains("fail");
        if is_error_badge {
            push_unique_anomaly(&mut record.anomalies, record.status_badge.clone());
        }

        let now = record.timestamp;
        let thread = self.ensure_thread(record.provider, &target_tid, now);

        // Clear stale error state when a newer healthy response arrives.
        if !is_error_badge
            && let Some(err_at) = thread.last_error_at
            && now > err_at
        {
            thread.last_error = None;
            thread.last_error_at = None;
            if thread.phase == ThreadPhase::Error {
                thread.phase = if thread.is_active {
                    ThreadPhase::Thinking
                } else {
                    ThreadPhase::Idle
                };
                thread.phase_detail.clear();
            }
        }

        if let Some(m) = record.response_model.as_ref().or(record.request_model.as_ref())
            && !m.is_empty()
        {
            thread.model = Some(m.clone());
        }
        if let Some(total) = record.usage.total_tokens {
            thread.tokens_used = Some(total);
        }
        if let Some(limit) = record.usage.context_limit {
            thread.context_limit = Some(limit);
        }
        if let Some(ac) = record.usage.auto_compact_limit {
            thread.auto_compact_limit = Some(ac);
        }
        if let Some(pct) = record.usage.cache_hit_pct() {
            thread.cache_hit_pct = Some(pct);
        }
        if now >= thread.last_event_at {
            thread.last_event_at = now;
        }
        if let Some(turn_id) = &record.turn_id
            && !turn_id.is_empty()
            && thread.active_turn_id.is_none()
        {
            thread.active_turn_id = Some(turn_id.clone());
        }

        // Update latency history and detect spikes (> 2x median across prior >= 3 samples).
        let is_new_record = !thread.recent_responses.iter().any(|r| r.id == record.id);
        if is_new_record
            && let Some(ms) = record.timing.primary_ms()
        {
            if thread.latency_history_ms.len() >= 3
                && let Some(med) = median(&thread.latency_history_ms)
                && med > 10.0
                && ms > med * 2.5
                && ms > 1000.0
            {
                push_unique_anomaly(
                    &mut record.anomalies,
                    format!("Latency spike: {:.0} ms (median {:.0} ms)", ms, med),
                );
            }
            thread.latency_history_ms.push((ms * 10.0).round() / 10.0);
            if thread.latency_history_ms.len() > MAX_LATENCY_HISTORY {
                let overflow = thread.latency_history_ms.len() - MAX_LATENCY_HISTORY;
                thread.latency_history_ms.drain(0..overflow);
            }
        }

        // Deduplicate by record.id; update in place if newer/richer.
        if let Some(existing) = thread.recent_responses.iter_mut().find(|r| r.id == record.id) {
            *existing = record;
        } else {
            thread.recent_responses.insert(0, record);
            thread.captured_count = thread.captured_count.saturating_add(1);
            if thread.recent_responses.len() > MAX_RESPONSES_PER_THREAD {
                thread.recent_responses.truncate(MAX_RESPONSES_PER_THREAD);
            }
        }
        thread.recent_responses.sort_by_key(|r| std::cmp::Reverse(r.timestamp));
        if self.observer.active && is_new_record {
            self.observer.captured_count = self.observer.captured_count.saturating_add(1);
        }
        target_tid
    }

    pub fn most_recent_thread_id(&self, provider: Provider, active_only: bool) -> Option<String> {
        self.threads
            .values()
            .filter(|t| t.provider == provider && (!active_only || t.is_active))
            .max_by_key(|t| t.last_event_at)
            .map(|t| t.thread_id.clone())
    }

    /// Record an explicit rate-limit, retry, or error signal from a parser/wire event.
    pub fn record_signal(
        &mut self,
        provider: Provider,
        thread_id: &str,
        turn_id: Option<String>,
        kind: AlertKind,
        detail: String,
        now: DateTime<Utc>,
    ) {
        let model = {
            let t = self.ensure_thread(provider, thread_id, now);
            if kind == AlertKind::Error {
                t.last_error = Some(detail.clone());
                t.last_error_at = Some(now);
                t.phase = ThreadPhase::Error;
                t.phase_detail = detail.clone();
            } else if kind == AlertKind::RateLimited {
                t.phase = ThreadPhase::Retrying;
                t.base_phase = Some(ThreadPhase::Retrying);
                t.phase_detail = detail.clone();
            }
            if now > t.last_event_at {
                t.last_event_at = now;
            }
            (t.title.clone(), t.model.clone())
        };
        let dedup_key = format!(
            "{}:{}:{:?}:{}",
            provider.slug(),
            thread_id,
            kind,
            turn_id.as_deref().unwrap_or("global")
        );
        if self.initialized && !self.alerted_keys.contains(&dedup_key) {
            self.alerted_keys.insert(dedup_key);
            if self.settings.wants_alert(provider, kind) {
                self.alert_seq = self.alert_seq.saturating_add(1);
                let alert = AlertEvent {
                    id: format!("alert-{}-{}", now.timestamp_millis(), self.alert_seq),
                    provider,
                    kind,
                    thread_id: thread_id.to_string(),
                    turn_id,
                    title: model.0,
                    model: model.1,
                    elapsed_secs: 0,
                    detail,
                    timestamp: now,
                    acknowledged: false,
                };
                self.pending_alerts.push(alert);
            }
        }
    }

    /// Evaluate observer expiry, thread health (`Thinking`/`ToolRunning` -> `SuspectStall` -> `Stuck`),
    /// verdicts, long-turn completions, and emit deduplicated new alerts.
    pub fn evaluate(&mut self, now: DateTime<Utc>) -> Vec<AlertEvent> {
        if self.observer.active
            && let Some(expires_at) = self.observer.expires_at
            && now >= expires_at
        {
            self.observer.active = false;
            self.observer.mode = ObserverMode::PassiveLocal;
            self.observer.expires_at = None;
        }

        let first_run = !self.initialized;
        self.initialized = true;

        let mut new_alerts: Vec<AlertEvent> = std::mem::take(&mut self.pending_alerts);

        if self.threads.len() > MAX_THREADS_TRACKED {
            let mut keys_by_age: Vec<(String, bool, DateTime<Utc>)> = self
                .threads
                .iter()
                .map(|(k, v)| (k.clone(), v.is_active, v.last_event_at))
                .collect();
            keys_by_age.sort_by_key(|(_, active, ts)| (*active, *ts));
            let to_drop = self.threads.len() - MAX_THREADS_TRACKED;
            for (k, active, _) in keys_by_age.into_iter().take(to_drop) {
                if !active {
                    self.threads.remove(&k);
                    self.prev_active.remove(&k);
                }
            }
        }

        let settings = self.settings.clone();
        let keys: Vec<String> = self.threads.keys().cloned().collect();

        for key in keys {
            let Some(thread) = self.threads.get_mut(&key) else { continue };
            let was_active = self.prev_active.get(&key).copied().unwrap_or(false);
            let now_active = thread.is_active;
            let age_secs = (now - thread.last_event_at).num_seconds().max(0);
            thread.silence_secs = age_secs;

            let turn_key = thread
                .active_turn_id
                .clone()
                .unwrap_or_else(|| format!("t{}", thread.last_event_at.timestamp() / 300));

            if now_active {
                if thread.turn_started_at.is_none() {
                    thread.turn_started_at = Some(thread.last_event_at);
                }
                let base = thread.base_phase.unwrap_or(if thread.active_tool.is_some() {
                    ThreadPhase::ToolRunning
                } else {
                    ThreadPhase::Thinking
                });
                let (warn_s, stuck_s) = match base {
                    ThreadPhase::ToolRunning => (settings.tool_warn_secs, settings.tool_stuck_secs),
                    _ => (settings.thinking_warn_secs, settings.thinking_stuck_secs),
                };
                thread.warn_threshold_secs = warn_s;
                thread.stuck_threshold_secs = stuck_s;

                if (age_secs as u64) >= stuck_s {
                    thread.phase = ThreadPhase::Stuck;
                    thread.verdict = format!("LIKELY STUCK · silent {}s (limit {}s)", age_secs, stuck_s);
                    thread.verdict_level = "stuck".into();
                    thread.phase_detail = format!(
                        "No event for {}s while {}",
                        age_secs,
                        base.label().to_ascii_lowercase()
                    );
                    let dk = format!("{}:{}:stuck:{}", thread.provider.slug(), thread.thread_id, turn_key);
                    if !first_run && !self.alerted_keys.contains(&dk) {
                        self.alerted_keys.insert(dk);
                        if settings.wants_alert(thread.provider, AlertKind::Stuck) {
                            self.alert_seq = self.alert_seq.saturating_add(1);
                            new_alerts.push(AlertEvent {
                                id: format!("alert-{}-{}", now.timestamp_millis(), self.alert_seq),
                                provider: thread.provider,
                                kind: AlertKind::Stuck,
                                thread_id: thread.thread_id.clone(),
                                turn_id: thread.active_turn_id.clone(),
                                title: thread.title.clone(),
                                model: thread.model.clone(),
                                elapsed_secs: age_secs,
                                detail: match &thread.active_tool {
                                    Some(tool) => format!("No backend event for {age_secs}s (tool: {tool})"),
                                    None => format!(
                                        "No backend event for {age_secs}s while {}",
                                        base.label().to_ascii_lowercase()
                                    ),
                                },
                                timestamp: now,
                                acknowledged: false,
                            });
                        }
                    }
                } else if (age_secs as u64) >= warn_s {
                    thread.phase = ThreadPhase::SuspectStall;
                    thread.verdict = format!("QUIET · watching ({}s / {}s)", age_secs, stuck_s);
                    thread.verdict_level = "warn".into();
                    thread.phase_detail = format!(
                        "Quiet for {}s while {}",
                        age_secs,
                        base.label().to_ascii_lowercase()
                    );
                    let dk = format!("{}:{}:warn:{}", thread.provider.slug(), thread.thread_id, turn_key);
                    if !first_run && !self.alerted_keys.contains(&dk) {
                        self.alerted_keys.insert(dk);
                        if settings.wants_alert(thread.provider, AlertKind::SuspectStall) {
                            self.alert_seq = self.alert_seq.saturating_add(1);
                            new_alerts.push(AlertEvent {
                                id: format!("alert-{}-{}", now.timestamp_millis(), self.alert_seq),
                                provider: thread.provider,
                                kind: AlertKind::SuspectStall,
                                thread_id: thread.thread_id.clone(),
                                turn_id: thread.active_turn_id.clone(),
                                title: thread.title.clone(),
                                model: thread.model.clone(),
                                elapsed_secs: age_secs,
                                detail: format!("Quiet for {age_secs}s — still monitoring"),
                                timestamp: now,
                                acknowledged: false,
                            });
                        }
                    }
                } else {
                    thread.phase = base;
                    if base == ThreadPhase::Retrying {
                        thread.verdict = "RATE LIMITED · retrying".into();
                        thread.verdict_level = "warn".into();
                    } else if let Some(tool) = &thread.active_tool {
                        thread.verdict = format!("HEALTHY · running {tool}");
                        thread.verdict_level = "tool".into();
                        thread.phase_detail = format!("Tool: {tool} ({age_secs}s)");
                    } else {
                        thread.verdict = format!("HEALTHY · {}", base.label().to_ascii_lowercase());
                        thread.verdict_level = "healthy".into();
                        if thread.phase_detail.is_empty()
                            || thread.phase_detail.starts_with("No event")
                            || thread.phase_detail.starts_with("Quiet for")
                        {
                            thread.phase_detail = format!("{} ({age_secs}s)", base.label());
                        }
                    }
                }
            } else {
                thread.warn_threshold_secs = settings.thinking_warn_secs;
                thread.stuck_threshold_secs = settings.thinking_stuck_secs;
                if was_active && !first_run {
                    let duration_secs = thread
                        .turn_started_at
                        .map(|s| (now - s).num_seconds().max(0))
                        .unwrap_or(0);
                    if (duration_secs as u64) >= settings.min_complete_alert_secs {
                        let dk = format!(
                            "{}:{}:done:{}",
                            thread.provider.slug(),
                            thread.thread_id,
                            thread.active_turn_id.as_deref().unwrap_or(&turn_key)
                        );
                        if !self.alerted_keys.contains(&dk) {
                            self.alerted_keys.insert(dk);
                            if settings.wants_alert(thread.provider, AlertKind::Completed) {
                                self.alert_seq = self.alert_seq.saturating_add(1);
                                new_alerts.push(AlertEvent {
                                    id: format!("alert-{}-{}", now.timestamp_millis(), self.alert_seq),
                                    provider: thread.provider,
                                    kind: AlertKind::Completed,
                                    thread_id: thread.thread_id.clone(),
                                    turn_id: thread.active_turn_id.clone(),
                                    title: thread.title.clone(),
                                    model: thread.model.clone(),
                                    elapsed_secs: duration_secs,
                                    detail: format!("Turn completed after {duration_secs}s"),
                                    timestamp: now,
                                    acknowledged: false,
                                });
                            }
                        }
                    }
                }
                if thread.last_error.is_some()
                    && thread
                        .last_error_at
                        .is_some_and(|ea| ea >= thread.last_event_at)
                {
                    thread.phase = ThreadPhase::Error;
                    thread.verdict = format!(
                        "ERROR · {}",
                        thread.last_error.as_deref().unwrap_or("turn failed")
                    );
                    thread.verdict_level = "error".into();
                } else {
                    thread.last_error = None;
                    thread.last_error_at = None;
                    if thread.phase != ThreadPhase::NeedsInput {
                        thread.phase = ThreadPhase::Idle;
                        thread.phase_detail = String::new();
                        thread.verdict = "IDLE · ready".into();
                        thread.verdict_level = "idle".into();
                    }
                }
                thread.active_tool = None;
                thread.turn_started_at = None;
                thread.base_phase = None;
            }

            self.prev_active.insert(key, now_active);
        }

        if self.alerted_keys.len() > 2000 {
            self.alerted_keys.clear();
        }

        if !first_run && !new_alerts.is_empty() {
            for alert in new_alerts.iter().rev() {
                self.alerts.insert(0, alert.clone());
            }
            self.alerts.truncate(MAX_ALERTS);
            new_alerts
        } else {
            Vec::new()
        }
    }

    pub fn acknowledge_alert(&mut self, alert_id: &str) -> bool {
        if let Some(a) = self.alerts.iter_mut().find(|a| a.id == alert_id) {
            a.acknowledged = true;
            true
        } else {
            false
        }
    }

    pub fn snapshot(&self, now: DateTime<Utc>) -> TrackerSnapshot {
        let mut threads: Vec<ThreadSummary> = self.threads.values().cloned().collect();

        // Populate child_thread_ids from parent_thread_id links.
        let mut children_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for t in &threads {
            if let Some(pid) = &t.parent_thread_id {
                let pkey = ThreadSummary::key(t.provider, pid);
                children_map.entry(pkey).or_default().push(t.thread_id.clone());
            }
        }
        for t in &mut threads {
            let key = ThreadSummary::key(t.provider, &t.thread_id);
            if let Some(kids) = children_map.remove(&key) {
                t.child_thread_ids = kids;
                t.child_thread_ids.sort();
            } else {
                t.child_thread_ids.clear();
            }
        }

        threads.sort_by(|a, b| {
            let rank = |t: &ThreadSummary| match t.phase {
                ThreadPhase::Stuck => 0u8,
                ThreadPhase::Error => 1,
                ThreadPhase::Retrying => 2,
                ThreadPhase::SuspectStall => 3,
                ThreadPhase::ToolRunning | ThreadPhase::Streaming | ThreadPhase::Thinking => 4,
                ThreadPhase::NeedsInput => 5,
                ThreadPhase::Idle => 6,
            };
            rank(a)
                .cmp(&rank(b))
                .then_with(|| b.last_event_at.cmp(&a.last_event_at))
        });

        let mut per_provider: BTreeMap<String, ProviderStats> = BTreeMap::new();
        for p in Provider::ALL {
            per_provider.insert(p.slug().to_string(), ProviderStats::default());
        }
        let mut lat_sum = 0.0;
        let mut lat_cnt = 0usize;
        let mut cache_sum = 0.0;
        let mut cache_cnt = 0usize;
        let mut total_captured = 0u64;
        let mut anomaly_count = 0usize;

        for t in &threads {
            let ps = per_provider.entry(t.provider.slug().to_string()).or_default();
            ps.total += 1;
            if t.is_active {
                ps.active += 1;
            }
            if t.phase == ThreadPhase::Stuck {
                ps.stuck += 1;
            }
            if t.phase == ThreadPhase::Error {
                ps.errors += 1;
            }
            ps.captured += t.captured_count;
            total_captured += t.captured_count;

            for &ms in &t.latency_history_ms {
                lat_sum += ms;
                lat_cnt += 1;
            }
            if let Some(ch) = t.cache_hit_pct {
                cache_sum += ch;
                cache_cnt += 1;
            }
            for r in &t.recent_responses {
                anomaly_count += r.anomalies.len();
            }
        }

        let global_stats = GlobalStats {
            total_threads: threads.len(),
            active_threads: threads.iter().filter(|t| t.is_active).count(),
            stuck_threads: threads.iter().filter(|t| t.phase == ThreadPhase::Stuck).count(),
            error_threads: threads.iter().filter(|t| t.phase == ThreadPhase::Error).count(),
            anomaly_count,
            avg_latency_ms: (lat_cnt > 0).then(|| ((lat_sum / lat_cnt as f64) * 10.0).round() / 10.0),
            avg_cache_hit_pct: (cache_cnt > 0)
                .then(|| ((cache_sum / cache_cnt as f64) * 10.0).round() / 10.0),
            total_responses_captured: total_captured,
            per_provider,
        };

        TrackerSnapshot {
            host: self.host.clone(),
            updated_at: Some(now),
            observer: self.observer.clone(),
            settings: self.settings.clone(),
            global_stats,
            threads,
            alerts: self.alerts.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    fn at(s: &str) -> DateTime<Utc> {
        s.parse().unwrap()
    }

    #[test]
    fn first_run_is_silent_then_stuck_fires_once() {
        let mut state = TrackerState::new("test-host".into());
        let start = at("2026-12-31T06:00:00Z");
        let t = state.ensure_thread(Provider::Codex, "thread-abc-12345678", start);
        t.is_active = true;
        t.active_turn_id = Some("turn-1".into());
        t.last_event_at = start;
        t.turn_started_at = Some(start);
        t.base_phase = Some(ThreadPhase::Thinking);

        assert!(state.evaluate(start + Duration::seconds(400)).is_empty());
        assert_eq!(
            state.threads.values().next().unwrap().phase,
            ThreadPhase::Stuck
        );
        assert_eq!(state.threads.values().next().unwrap().verdict_level, "stuck");

        let t2 = state.ensure_thread(Provider::Codex, "thread-abc-12345678", start);
        t2.active_turn_id = Some("turn-2".into());
        t2.last_event_at = start + Duration::seconds(410);
        t2.turn_started_at = Some(start + Duration::seconds(410));
        t2.base_phase = Some(ThreadPhase::Thinking);

        let a1 = state.evaluate(start + Duration::seconds(700));
        assert_eq!(a1.len(), 1);
        assert_eq!(a1[0].kind, AlertKind::Stuck);
        assert_eq!(state.evaluate(start + Duration::seconds(720)).len(), 0);
    }

    #[test]
    fn stale_error_clears_on_newer_healthy_response() {
        let mut state = TrackerState::new("host".into());
        let t0 = at("2026-12-31T06:00:00Z");
        state.evaluate(t0);
        state.record_signal(
            Provider::Antigravity,
            "conv-1",
            None,
            AlertKind::Error,
            "Step 3 failed".into(),
            t0 + Duration::seconds(10),
        );
        state.evaluate(t0 + Duration::seconds(12));
        assert_eq!(state.threads.values().next().unwrap().phase, ThreadPhase::Error);

        let rec = ResponseRecord {
            id: "agy-conv-1-4".into(),
            provider: Provider::Antigravity,
            thread_id: "conv-1".into(),
            turn_id: None,
            response_id: None,
            request_id: None,
            timestamp: t0 + Duration::seconds(20),
            request_model: Some("gemini-4-neon-high".into()),
            response_model: Some("gemini-4-neon-high".into()),
            status_badge: "Planner response".into(),
            matched_by: "test".into(),
            connection_reused: None,
            request_start_ms: None,
            timing: TimingBreakdown::default(),
            usage: UsageStats::default(),
            headers: BTreeMap::new(),
            rows: Vec::new(),
            anomalies: Vec::new(),
            sanitized_json: serde_json::json!({}),
        };
        state.push_response(rec);
        state.evaluate(t0 + Duration::seconds(25));
        assert_eq!(state.threads.values().next().unwrap().phase, ThreadPhase::Idle);
    }

    #[test]
    fn links_parent_child_threads_and_computes_global_stats() {
        let mut state = TrackerState::new("host".into());
        let now = at("2026-12-31T06:00:00Z");
        state.ensure_thread(Provider::Codex, "parent-1", now);
        let child = state.ensure_thread(Provider::Codex, "child-1", now);
        child.parent_thread_id = Some("parent-1".into());
        child.cache_hit_pct = Some(92.5);
        child.latency_history_ms = vec![400.0, 600.0];

        let snap = state.snapshot(now);
        assert_eq!(snap.global_stats.total_threads, 2);
        assert_eq!(snap.global_stats.avg_latency_ms, Some(500.0));
        assert_eq!(snap.global_stats.avg_cache_hit_pct, Some(92.5));
        let p = snap.threads.iter().find(|t| t.thread_id == "parent-1").unwrap();
        assert_eq!(p.child_thread_ids, vec!["child-1"]);
    }

    #[test]
    fn long_turn_completion_fires_once() {
        let mut state = TrackerState::new("host".into());
        let start = at("2026-12-31T06:00:00Z");
        assert!(state.evaluate(start).is_empty());

        let t = state.ensure_thread(Provider::Claude, "sess-1", start);
        t.is_active = true;
        t.active_turn_id = Some("turn-99".into());
        t.last_event_at = start;
        t.turn_started_at = Some(start);
        t.base_phase = Some(ThreadPhase::ToolRunning);
        assert!(state.evaluate(start + Duration::seconds(30)).is_empty());

        let t = state.ensure_thread(Provider::Claude, "sess-1", start);
        t.is_active = false;
        let alerts = state.evaluate(start + Duration::seconds(120));
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].kind, AlertKind::Completed);
        assert_eq!(state.evaluate(start + Duration::seconds(130)).len(), 0);
    }

    #[test]
    fn observer_auto_expires() {
        let mut state = TrackerState::new("host".into());
        let start = at("2026-12-31T06:00:00Z");
        state.observer.active = true;
        state.observer.mode = ObserverMode::WireAndLocal;
        state.observer.expires_at = Some(start + Duration::minutes(5));
        state.evaluate(start + Duration::minutes(4));
        assert!(state.observer.active);
        state.evaluate(start + Duration::minutes(6));
        assert!(!state.observer.active);
    }
}
