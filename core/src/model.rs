//! Core data models, state machine, stuck-turn detector, root-cause diagnosis,
//! response diffing, cost/cache-savings analytics, and alert deduplication.

use crate::pricing::{self, CostEstimate};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

pub const MAX_RESPONSES_PER_THREAD: usize = 50;
pub const MAX_LATENCY_HISTORY: usize = 30;
pub const MAX_TIMELINE_SEGMENTS: usize = 40;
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
        !matches!(
            self,
            ThreadPhase::Idle | ThreadPhase::NeedsInput | ThreadPhase::Error
        )
    }

    pub fn is_alert_state(self) -> bool {
        matches!(
            self,
            ThreadPhase::SuspectStall | ThreadPhase::Stuck | ThreadPhase::Error
        )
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
    pub requests_proxied: u64,
    pub active_ws_connections: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_intercepted_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_intercepted_host: Option<String>,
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

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ResponseDiff {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delta_latency_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delta_tokens: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delta_cache_hit_pct: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model_changed: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub added_headers: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub changed_headers: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TimelineSegment {
    pub kind: String,
    pub label: String,
    pub start_ms: i64,
    pub duration_ms: f64,
    pub status: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StuckDiagnosis {
    pub category: String,
    pub summary: String,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocker_thread_id: Option<String>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff: Option<ResponseDiff>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost: Option<CostEstimate>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stuck_diagnosis: Option<StuckDiagnosis>,
    #[serde(default)]
    pub silence_secs: i64,
    #[serde(default)]
    pub warn_threshold_secs: u64,
    #[serde(default)]
    pub stuck_threshold_secs: u64,
    pub is_active: bool,
    #[serde(default)]
    pub watched: bool,
    #[serde(default)]
    pub muted: bool,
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
    #[serde(default)]
    pub total_cost_usd: f64,
    #[serde(default)]
    pub total_cache_savings_usd: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avg_tok_per_sec: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_thread_id: Option<String>,
    #[serde(default)]
    pub child_thread_ids: Vec<String>,
    #[serde(default)]
    pub latency_history_ms: Vec<f64>,
    #[serde(default)]
    pub timeline: Vec<TimelineSegment>,
    pub captured_count: u64,
    #[serde(default)]
    pub recent_responses: Vec<ResponseRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_started_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub base_phase: Option<ThreadPhase>,
    #[serde(default)]
    pub last_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub global_context: Option<crate::pulse::ThreadGlobalContext>,
    #[serde(default)]
    pub hidden_injections: Vec<crate::injections::InjectionGroup>,
    #[serde(default)]
    pub hidden_est_tokens: u64,
    #[serde(default)]
    pub interference_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_burn: Option<crate::injections::TokenBurnWarning>,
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
            stuck_diagnosis: None,
            silence_secs: 0,
            warn_threshold_secs: 90,
            stuck_threshold_secs: 180,
            is_active: false,
            watched: false,
            muted: false,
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
            total_cost_usd: 0.0,
            total_cache_savings_usd: 0.0,
            avg_tok_per_sec: None,
            parent_thread_id: None,
            child_thread_ids: Vec::new(),
            latency_history_ms: Vec::new(),
            timeline: Vec::new(),
            captured_count: 0,
            recent_responses: Vec::new(),
            turn_started_at: None,
            base_phase: None,
            last_error: None,
            last_error_at: None,
            global_context: None,
            hidden_injections: Vec::new(),
            hidden_est_tokens: 0,
            interference_count: 0,
            token_burn: None,
        }
    }

    pub fn push_timeline_segment(&mut self, seg: TimelineSegment) {
        self.timeline.push(seg);
        if self.timeline.len() > MAX_TIMELINE_SEGMENTS {
            let drop_n = self.timeline.len() - MAX_TIMELINE_SEGMENTS;
            self.timeline.drain(0..drop_n);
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
    TrackingBeacon,
    GlobalDegradation,
    SilentInterference,
}

impl AlertKind {
    pub fn is_urgent(self) -> bool {
        matches!(
            self,
            AlertKind::Stuck
                | AlertKind::RateLimited
                | AlertKind::Error
                | AlertKind::TrackingBeacon
                | AlertKind::SilentInterference
        )
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AlertEvidence {
    /// Exact rule name / condition that triggered this alert.
    pub rule: String,
    /// Measured observation (e.g. "silent 195s", "25.3x calm baseline", "HTTP 429").
    pub measured: String,
    /// Configured or canonical threshold (e.g. ">= 180s thinking_stuck_secs", "> 2.2x spike band").
    #[serde(skip_serializing_if = "Option::is_none")]
    pub threshold: Option<String>,
    /// Local file, SQLite table, wire proxy, or external API that produced the observation.
    pub source: String,
    /// Redacted raw snippet / diagnosis / preview proving why the alert fired.
    pub snippet: String,
    /// Optional external reference URL (e.g. NerfCheck model status page).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reference_url: Option<String>,
    /// Concise plain-English action the user can take.
    pub recommended_action: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AlertLogStats {
    pub path: String,
    pub active_bytes: u64,
    pub total_bytes: u64,
    pub rotated_files: usize,
    pub max_file_bytes: u64,
    pub max_files: usize,
    pub max_total_bytes: u64,
    pub persisted_count: usize,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<AlertEvidence>,
    #[serde(default)]
    pub is_synthetic: bool,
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
    pub alert_on_tracker: bool,
    pub enable_global_pulse: bool,
    pub alert_on_global_degradation: bool,
    pub alert_on_interference: bool,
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
            alert_on_tracker: true,
            enable_global_pulse: true,
            alert_on_global_degradation: true,
            alert_on_interference: true,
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
            AlertKind::TrackingBeacon => self.alert_on_tracker,
            AlertKind::GlobalDegradation => self.alert_on_global_degradation,
            AlertKind::SilentInterference => self.alert_on_interference,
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

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ModelStats {
    pub model: String,
    pub provider: Provider,
    pub calls: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub avg_latency_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub p95_latency_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_hit_pct: Option<f64>,
    pub total_cost_usd: f64,
    pub cache_savings_usd: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub avg_tok_per_sec: Option<f64>,
    pub anomalies: usize,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct HealthSummary {
    pub score: u8,
    pub status: String,
    pub headline: String,
    pub reasons: Vec<String>,
    pub local_issues: usize,
    pub upstream_issues: usize,
    pub interference_events: u64,
    pub privacy_gaps: usize,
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
    pub p50_latency_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub p95_latency_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub avg_cache_hit_pct: Option<f64>,
    pub total_cost_usd: f64,
    pub total_cache_savings_usd: f64,
    pub total_responses_captured: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snoozed_until: Option<DateTime<Utc>>,
    pub per_provider: BTreeMap<String, ProviderStats>,
    #[serde(default)]
    pub model_breakdown: Vec<ModelStats>,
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
    #[serde(default)]
    pub forensics: crate::forensics::ForensicAudit,
    #[serde(default)]
    pub pulse: crate::pulse::GlobalPulse,
    #[serde(default)]
    pub xray: crate::injections::XraySummary,
    #[serde(default)]
    pub alert_log: AlertLogStats,
    #[serde(default)]
    pub health: HealthSummary,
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
    pub alert_log: AlertLogStats,
    #[serde(default)]
    pub forensics: crate::forensics::ForensicAudit,
    #[serde(default)]
    pub pulse: crate::pulse::GlobalPulse,
    #[serde(default)]
    pub recent_interference: Vec<crate::injections::HiddenInjection>,
    #[serde(default)]
    pub seen_injection_ids: HashSet<String>,
    #[serde(default)]
    pub asar_archives: Vec<crate::injections::AsarArchiveReport>,
    #[serde(default)]
    pub archives_scanned_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub alerted_keys: HashSet<String>,
    #[serde(default)]
    pub watched_threads: HashSet<String>,
    #[serde(default)]
    pub muted_threads: HashSet<String>,
    #[serde(default)]
    pub snoozed_until: Option<DateTime<Utc>>,
    #[serde(default)]
    pub prev_active: BTreeMap<String, bool>,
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
    percentile(values, 0.50)
}

fn percentile(values: &[f64], p: f64) -> Option<f64> {
    if values.is_empty() {
        return None;
    }
    let mut sorted = values.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let idx = ((sorted.len() - 1) as f64 * p.clamp(0.0, 1.0)).round() as usize;
    Some((sorted[idx] * 10.0).round() / 10.0)
}

fn compute_diff(prev: &ResponseRecord, curr: &ResponseRecord) -> Option<ResponseDiff> {
    let delta_latency_ms = match (curr.timing.primary_ms(), prev.timing.primary_ms()) {
        (Some(c), Some(p)) => Some(((c - p) * 10.0).round() / 10.0),
        _ => None,
    };
    let delta_tokens = match (curr.usage.total_tokens, prev.usage.total_tokens) {
        (Some(c), Some(p)) => Some(c as i64 - p as i64),
        _ => None,
    };
    let delta_cache_hit_pct = match (curr.usage.cache_hit_pct(), prev.usage.cache_hit_pct()) {
        (Some(c), Some(p)) => Some(((c - p) * 10.0).round() / 10.0),
        _ => None,
    };
    let model_changed = match (
        curr.response_model
            .as_deref()
            .or(curr.request_model.as_deref()),
        prev.response_model
            .as_deref()
            .or(prev.request_model.as_deref()),
    ) {
        (Some(cm), Some(pm)) if cm != pm => Some(format!("{pm} → {cm}")),
        _ => None,
    };
    let mut added_headers = Vec::new();
    let mut changed_headers = Vec::new();
    for (k, v) in &curr.headers {
        match prev.headers.get(k) {
            None => added_headers.push(k.clone()),
            Some(pv) if pv != v => changed_headers.push(format!("{k}: {pv} → {v}")),
            _ => {}
        }
    }
    if delta_latency_ms.is_none()
        && delta_tokens.is_none()
        && delta_cache_hit_pct.is_none()
        && model_changed.is_none()
        && added_headers.is_empty()
        && changed_headers.is_empty()
    {
        None
    } else {
        Some(ResponseDiff {
            delta_latency_ms,
            delta_tokens,
            delta_cache_hit_pct,
            model_changed,
            added_headers,
            changed_headers,
        })
    }
}

impl TrackerState {
    pub fn new(host: String) -> Self {
        Self {
            host,
            ..Default::default()
        }
    }

    pub fn is_snoozed(&self, now: DateTime<Utc>) -> bool {
        self.snoozed_until.is_some_and(|until| until > now)
    }

    pub fn update_asar_archives(
        &mut self,
        archives: Vec<crate::injections::AsarArchiveReport>,
        now: DateTime<Utc>,
    ) {
        self.asar_archives = archives;
        self.archives_scanned_at = Some(now);
    }

    pub fn record_injections(
        &mut self,
        items: Vec<crate::injections::HiddenInjection>,
        now: DateTime<Utc>,
    ) -> Vec<AlertEvent> {
        let mut emitted = Vec::new();
        for item in items {
            if !self.seen_injection_ids.insert(item.id.clone()) {
                continue;
            }
            if self.seen_injection_ids.len() > crate::injections::MAX_SEEN_INJECTION_IDS {
                self.seen_injection_ids.clear();
                self.seen_injection_ids.insert(item.id.clone());
            }

            let is_interference = item.severity == "interference";
            let is_fresh = (now - item.timestamp).num_seconds().abs() <= 300;
            let t = self.ensure_thread(item.provider, &item.thread_id, item.timestamp);
            t.hidden_est_tokens = t.hidden_est_tokens.saturating_add(item.est_tokens);
            if is_interference {
                t.interference_count = t.interference_count.saturating_add(1);
            }
            if let Some(grp) = t
                .hidden_injections
                .iter_mut()
                .find(|g| g.kind == item.kind && g.source == item.source)
            {
                grp.count = grp.count.saturating_add(1);
                grp.total_chars = grp.total_chars.saturating_add(item.chars as u64);
                grp.est_tokens = grp.est_tokens.saturating_add(item.est_tokens);
                if item.timestamp >= grp.last_seen_at {
                    grp.last_seen_at = item.timestamp;
                    grp.sample_preview = item.preview.clone();
                }
            } else {
                t.hidden_injections.push(crate::injections::InjectionGroup {
                    kind: item.kind.clone(),
                    source: item.source.clone(),
                    severity: item.severity.clone(),
                    about: item.about.clone(),
                    count: 1,
                    total_chars: item.chars as u64,
                    est_tokens: item.est_tokens,
                    last_seen_at: item.timestamp,
                    sample_preview: item.preview.clone(),
                });
                t.hidden_injections
                    .sort_by_key(|g| std::cmp::Reverse(g.est_tokens));
                t.hidden_injections.truncate(24);
            }

            if is_interference || item.kind == "system-reminder" {
                if is_interference {
                    self.recent_interference.insert(0, item.clone());
                    self.recent_interference
                        .truncate(crate::injections::MAX_RECENT_INTERFERENCE);
                }
                if is_interference
                    && is_fresh
                    && self.settings.alert_on_interference
                    && !self.is_snoozed(now)
                {
                    let akey = format!("inj:{}", item.id);
                    if !self.alerted_keys.contains(&akey) {
                        self.alerted_keys.insert(akey);
                        self.alert_seq = self.alert_seq.saturating_add(1);
                        let alert = AlertEvent {
                            id: format!("alert-{}-{}", now.timestamp_millis(), self.alert_seq),
                            provider: item.provider,
                            kind: AlertKind::SilentInterference,
                            thread_id: item.thread_id.clone(),
                            turn_id: None,
                            title: format!("{} ({})", item.kind, item.source),
                            model: None,
                            elapsed_secs: 0,
                            detail: item.preview.clone(),
                            timestamp: now,
                            acknowledged: false,
                            evidence: Some(AlertEvidence {
                                rule: format!("silent_interference:{}", item.kind),
                                measured: format!(
                                    "~{} est. tokens ({} chars)",
                                    item.est_tokens, item.chars
                                ),
                                threshold: Some("alert_on_interference=true".into()),
                                source: format!(
                                    "{} transcript ({})",
                                    item.provider.name(),
                                    item.source
                                ),
                                snippet: item.preview.clone(),
                                reference_url: None,
                                recommended_action: item.about.clone(),
                            }),
                            is_synthetic: item.is_synthetic || item.thread_id == "xray-self-test",
                        };
                        self.alerts.insert(0, alert.clone());
                        self.alerts.truncate(MAX_ALERTS);
                        emitted.push(alert);
                    }
                }
            }
        }
        emitted
    }

    pub fn update_pulse(
        &mut self,
        pulse: crate::pulse::GlobalPulse,
        now: DateTime<Utc>,
    ) -> Vec<AlertEvent> {
        self.pulse = pulse;
        if !self.pulse.enabled || !self.settings.alert_on_global_degradation || self.is_snoozed(now)
        {
            return Vec::new();
        }
        let day = now.format("%Y-%m-%d").to_string();
        let mut emitted = Vec::new();
        let mut seen_ids = HashSet::new();
        let recent_threads: Vec<(Provider, Option<String>)> = self
            .threads
            .values()
            .filter(|t| t.is_active || (now - t.last_event_at).num_seconds() <= 6 * 3600)
            .map(|t| (t.provider, t.model.clone()))
            .collect();

        for (provider, model) in recent_threads {
            let Some(gc) =
                crate::pulse::match_thread_to_pulse(provider, model.as_deref(), &self.pulse)
            else {
                continue;
            };
            if !crate::pulse::is_spike_status(&gc.status) || !seen_ids.insert(gc.entry_id.clone()) {
                continue;
            }
            let key = format!("pulse:{}:{day}", gc.entry_id);
            if self.alerted_keys.contains(&key) {
                continue;
            }
            self.alerted_keys.insert(key);
            self.alert_seq = self.alert_seq.saturating_add(1);
            let ref_url = self
                .pulse
                .models
                .iter()
                .chain(self.pulse.tools.iter())
                .find(|e| e.id == gc.entry_id)
                .map(|e| e.url.clone())
                .filter(|u| u.starts_with("https://"));
            let alert = AlertEvent {
                id: format!("alert-{}-{}", now.timestamp_millis(), self.alert_seq),
                provider,
                kind: AlertKind::GlobalDegradation,
                thread_id: format!("pulse:{}", gc.entry_id),
                turn_id: None,
                title: format!("{} ({})", gc.name, gc.status.replace('_', " ")),
                model,
                elapsed_secs: 0,
                detail: gc.summary.clone(),
                timestamp: now,
                acknowledged: false,
                evidence: Some(AlertEvidence {
                    rule: "global_pulse:nerf_spike".into(),
                    measured: format!("{:.1}x calm baseline ({})", gc.calm_multiplier, gc.status),
                    threshold: Some("> 2.2x spike band".into()),
                    source: "NerfCheck GET /api/status + /api/v1/probes".into(),
                    snippet: gc.summary,
                    reference_url: ref_url,
                    recommended_action:
                        "Consider switching models or waiting for upstream recovery before retrying."
                            .into(),
                }),
                is_synthetic: false,
            };
            self.alerts.insert(0, alert.clone());
            emitted.push(alert);
        }
        self.alerts.truncate(MAX_ALERTS);
        emitted
    }

    pub fn record_beacon(
        &mut self,
        beacon: crate::forensics::BeaconEvent,
        now: DateTime<Utc>,
    ) -> Option<AlertEvent> {
        if self
            .forensics
            .recent_beacons
            .iter()
            .any(|b| b.id == beacon.id)
        {
            return None;
        }
        let is_cloaked = beacon.cloaked_first_party;
        let beacon_id = beacon.id.clone();
        let beacon_host = beacon.host.clone();
        let beacon_path = beacon.path.clone();
        let beacon_source = beacon.source.clone();
        let beacon_tracker = beacon.tracker_name.clone();
        let beacon_params = beacon.param_count;
        let beacon_status = beacon.status_code;
        let beacon_provider = beacon.provider.unwrap_or(Provider::Claude);
        let beacon_ts = beacon.timestamp;

        self.forensics.recent_beacons.insert(0, beacon);
        self.forensics
            .recent_beacons
            .truncate(crate::forensics::MAX_BEACONS);
        self.recompute_forensic_counters(now);

        if is_cloaked && self.settings.alert_on_tracker && !self.is_snoozed(now) {
            let alert_key = format!("beacon:{beacon_id}");
            if !self.alerted_keys.contains(&alert_key) {
                self.alerted_keys.insert(alert_key);
                self.alert_seq = self.alert_seq.saturating_add(1);
                let status_str = beacon_status
                    .map(|c| format!("HTTP {c}"))
                    .unwrap_or_else(|| "observed".into());
                let alert = AlertEvent {
                    id: format!("alert-{}-{}", now.timestamp_millis(), self.alert_seq),
                    provider: beacon_provider,
                    kind: AlertKind::TrackingBeacon,
                    thread_id: format!("beacon:{beacon_host}"),
                    turn_id: None,
                    title: beacon_tracker.clone(),
                    model: None,
                    elapsed_secs: (now - beacon_ts).num_seconds().max(0),
                    detail: format!(
                        "Cloaked beacon to {beacon_host} ({beacon_params} params, {status_str})"
                    ),
                    timestamp: now,
                    acknowledged: false,
                    evidence: Some(AlertEvidence {
                        rule: "cloaked_first_party_beacon".into(),
                        measured: format!("{beacon_params} query params ({status_str})"),
                        threshold: Some("cloaked_first_party=true".into()),
                        source: format!("{beacon_source} ({beacon_host}{beacon_path})"),
                        snippet: format!(
                            "{beacon_tracker} -> {beacon_host}{beacon_path} ({beacon_params} params, query stripped)"
                        ),
                        reference_url: None,
                        recommended_action: format!(
                            "Add ||{beacon_host}^ to Brave Shields / uBlock custom filters."
                        ),
                    }),
                    is_synthetic: beacon_source == "self_test",
                };
                self.alerts.insert(0, alert.clone());
                self.alerts.truncate(MAX_ALERTS);
                return Some(alert);
            }
        }
        None
    }

    pub fn update_forensic_scan(
        &mut self,
        mut scan: crate::forensics::ForensicAudit,
        now: DateTime<Utc>,
    ) {
        let existing_beacons = std::mem::take(&mut self.forensics.recent_beacons);
        scan.recent_beacons = existing_beacons;
        self.forensics = scan;
        self.recompute_forensic_counters(now);
    }

    fn recompute_forensic_counters(&mut self, now: DateTime<Utc>) {
        let today = now.date_naive();
        let today_live = self
            .forensics
            .recent_beacons
            .iter()
            .filter(|b| b.timestamp.date_naive() == today)
            .count() as u64;
        self.forensics.beacons_today = today_live;
        self.forensics.total_beacons =
            (self.forensics.recent_beacons.len() as u64).max(self.forensics.codex_analytics_count);

        let mut active_set: HashSet<String> = HashSet::new();
        for f in &self.forensics.findings {
            if f.severity == crate::forensics::ForensicSeverity::ActiveTracker {
                active_set.insert(f.id.clone());
            }
        }
        for b in &self.forensics.recent_beacons {
            if b.cloaked_first_party {
                active_set.insert(b.host.clone());
            }
        }
        self.forensics.active_trackers_count = active_set.len();
    }

    pub fn set_watched(&mut self, provider: Provider, thread_id: &str, watched: bool) {
        let key = ThreadSummary::key(provider, thread_id);
        if watched {
            self.watched_threads.insert(key.clone());
        } else {
            self.watched_threads.remove(&key);
        }
        if let Some(t) = self.threads.get_mut(&key) {
            t.watched = watched;
        }
    }

    pub fn set_muted(&mut self, provider: Provider, thread_id: &str, muted: bool) {
        let key = ThreadSummary::key(provider, thread_id);
        if muted {
            self.muted_threads.insert(key.clone());
        } else {
            self.muted_threads.remove(&key);
        }
        if let Some(t) = self.threads.get_mut(&key) {
            t.muted = muted;
        }
    }

    pub fn ensure_thread(
        &mut self,
        provider: Provider,
        thread_id: &str,
        now: DateTime<Utc>,
    ) -> &mut ThreadSummary {
        let key = ThreadSummary::key(provider, thread_id);
        let watched = self.watched_threads.contains(&key);
        let muted = self.muted_threads.contains(&key);
        let t = self
            .threads
            .entry(key)
            .or_insert_with(|| ThreadSummary::new(provider, thread_id.to_string(), now));
        t.watched = watched;
        t.muted = muted;
        t
    }

    pub fn push_response(&mut self, mut record: ResponseRecord) -> String {
        let target_tid = if !record.thread_id.is_empty() && record.thread_id != "unmatched" {
            record.thread_id.clone()
        } else {
            self.most_recent_thread_id(record.provider, true)
                .or_else(|| self.most_recent_thread_id(record.provider, false))
                .unwrap_or_else(|| format!("{}-wire-session", record.provider.slug()))
        };
        record.thread_id = target_tid.clone();

        if let (Some(req_m), Some(resp_m)) = (&record.request_model, &record.response_model)
            && !req_m.is_empty()
            && !resp_m.is_empty()
            && req_m != resp_m
        {
            push_unique_anomaly(
                &mut record.anomalies,
                format!("Model switched: {req_m} → {resp_m}"),
            );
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
        let provider_copy = record.provider;
        let rec_id_copy = record.id.clone();
        let thread = self.ensure_thread(record.provider, &target_tid, now);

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

        if let Some(m) = record
            .response_model
            .as_ref()
            .or(record.request_model.as_ref())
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

        // Compute estimated cost & throughput only for per-call (non-cumulative) records.
        let is_cumulative = record.matched_by == "rollout_token_count_cumulative"
            || record.matched_by == "session_turn_usage";
        let model_for_cost = record
            .response_model
            .as_deref()
            .or(record.request_model.as_deref())
            .or(thread.model.as_deref());
        record.cost = if is_cumulative {
            None
        } else {
            pricing::estimate_cost(model_for_cost, &record.usage, record.timing.primary_ms())
        };

        let is_new_record = !thread.recent_responses.iter().any(|r| r.id == record.id);
        if is_new_record {
            // Compute diff against the previous newest response on this thread.
            if let Some(prev) = thread.recent_responses.first() {
                record.diff = compute_diff(prev, &record);
            }
            if let Some(ms) = record.timing.primary_ms() {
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
                let seg_kind = if is_error_badge {
                    "error"
                } else if badge_lower.contains("tool") {
                    "tool"
                } else if badge_lower.contains("ws") || badge_lower.contains("stream") {
                    "stream"
                } else {
                    "model"
                };
                thread.push_timeline_segment(TimelineSegment {
                    kind: seg_kind.into(),
                    label: record
                        .response_model
                        .clone()
                        .unwrap_or_else(|| record.status_badge.clone()),
                    start_ms: record
                        .request_start_ms
                        .unwrap_or_else(|| record.timestamp.timestamp_millis()),
                    duration_ms: (ms * 10.0).round() / 10.0,
                    status: record.status_badge.clone(),
                });
            }
            if let Some(cost) = &record.cost {
                thread.total_cost_usd =
                    ((thread.total_cost_usd + cost.total_usd) * 1_000_000.0).round() / 1_000_000.0;
                thread.total_cache_savings_usd =
                    ((thread.total_cache_savings_usd + cost.cache_savings_usd) * 1_000_000.0)
                        .round()
                        / 1_000_000.0;
            }
        }

        if let Some(existing) = thread
            .recent_responses
            .iter_mut()
            .find(|r| r.id == record.id)
        {
            *existing = record;
        } else {
            thread.recent_responses.insert(0, record);
            thread.captured_count = thread.captured_count.saturating_add(1);
            if thread.recent_responses.len() > MAX_RESPONSES_PER_THREAD {
                thread.recent_responses.truncate(MAX_RESPONSES_PER_THREAD);
            }
        }
        thread
            .recent_responses
            .sort_by_key(|r| std::cmp::Reverse(r.timestamp));

        // Update average tok/s across recent responses with throughput metrics.
        let mut tps_sum = 0.0;
        let mut tps_cnt = 0usize;
        for r in &thread.recent_responses {
            if let Some(tps) = r.cost.as_ref().and_then(|c| c.output_tok_per_sec) {
                tps_sum += tps;
                tps_cnt += 1;
            }
        }
        thread.avg_tok_per_sec =
            (tps_cnt > 0).then(|| ((tps_sum / tps_cnt as f64) * 10.0).round() / 10.0);

        if self.observer.active && is_new_record {
            self.observer.captured_count = self.observer.captured_count.saturating_add(1);
        }

        // Synthesize interference records from wire safety_buffering headers/rows and refusal anomalies.
        if is_new_record
            && let Some(rec) = self
                .threads
                .get(&ThreadSummary::key(provider_copy, &target_tid))
                .and_then(|t| t.recent_responses.iter().find(|r| r.id == rec_id_copy))
        {
            let mut synth = Vec::new();
            let sb_hdr = rec
                .headers
                .get("x-codex-safety-buffering-enabled")
                .is_some_and(|v| v.eq_ignore_ascii_case("true"));
            let sb_row = rec.rows.iter().any(|r| {
                r.key.contains("safety_buffering") && r.value.eq_ignore_ascii_case("true")
            });
            if sb_hdr || sb_row {
                synth.push(crate::injections::build_injection(
                    format!("sb-{}", rec.id),
                    rec.provider,
                    rec.thread_id.clone(),
                    "safety_buffering",
                    "Upstream classifier",
                    "x-codex-safety-buffering-enabled=true on response stream",
                    rec.timestamp,
                ));
            }
            if rec
                .anomalies
                .iter()
                .any(|a| a.to_ascii_lowercase().contains("refusal"))
            {
                synth.push(crate::injections::build_injection(
                    format!("ref-{}", rec.id),
                    rec.provider,
                    rec.thread_id.clone(),
                    "refusal",
                    "Model stop_reason",
                    "Assistant response stopped with stop_reason=refusal",
                    rec.timestamp,
                ));
            }
            if !synth.is_empty() {
                let _ = self.record_injections(synth, rec.timestamp);
            }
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

    pub fn record_signal(
        &mut self,
        provider: Provider,
        thread_id: &str,
        turn_id: Option<String>,
        kind: AlertKind,
        detail: String,
        now: DateTime<Utc>,
    ) {
        let resolved_tid = if thread_id.is_empty() || thread_id == "unmatched" {
            match self
                .most_recent_thread_id(provider, true)
                .or_else(|| self.most_recent_thread_id(provider, false))
            {
                Some(tid) => tid,
                None => return,
            }
        } else {
            thread_id.to_string()
        };
        let thread_id = resolved_tid.as_str();
        let key = ThreadSummary::key(provider, thread_id);
        let is_muted = self.muted_threads.contains(&key);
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
            if !is_muted && self.settings.wants_alert(provider, kind) {
                self.alert_seq = self.alert_seq.saturating_add(1);
                let src = match provider {
                    Provider::Codex => "~/.codex/logs_2.sqlite",
                    Provider::Claude => "~/.claude/projects/*.jsonl",
                    Provider::Antigravity => "~/.gemini/antigravity/brain/*/transcript.jsonl",
                };
                let action = if kind == AlertKind::RateLimited {
                    "Wait for backoff or switch model/account."
                } else {
                    "Inspect the thread's latest response and local tool logs."
                };
                let alert = AlertEvent {
                    id: format!("alert-{}-{}", now.timestamp_millis(), self.alert_seq),
                    provider,
                    kind,
                    thread_id: thread_id.to_string(),
                    turn_id,
                    title: model.0,
                    model: model.1,
                    elapsed_secs: 0,
                    detail: detail.clone(),
                    timestamp: now,
                    acknowledged: false,
                    evidence: Some(AlertEvidence {
                        rule: format!("provider_signal:{kind:?}"),
                        measured: format!("{kind:?}"),
                        threshold: Some("matched error/rate-limit pattern".into()),
                        source: src.into(),
                        snippet: detail,
                        reference_url: None,
                        recommended_action: action.into(),
                    }),
                    is_synthetic: false,
                };
                self.pending_alerts.push(alert);
            }
        }
    }

    pub fn evaluate(&mut self, now: DateTime<Utc>) -> Vec<AlertEvent> {
        if self.observer.active
            && let Some(expires_at) = self.observer.expires_at
            && now >= expires_at
        {
            self.observer.active = false;
            self.observer.mode = ObserverMode::PassiveLocal;
            self.observer.expires_at = None;
        }
        if let Some(until) = self.snoozed_until
            && now >= until
        {
            self.snoozed_until = None;
        }

        let first_run = !self.initialized;
        self.initialized = true;
        let snoozed = self.is_snoozed(now);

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

        // Precompute stuck/active children per parent key for subagent-blocked diagnosis.
        let mut child_blockers: BTreeMap<String, (String, String, ThreadPhase)> = BTreeMap::new();
        for t in self.threads.values() {
            if let Some(pid) = &t.parent_thread_id
                && (t.phase == ThreadPhase::Stuck || t.phase == ThreadPhase::Error || t.is_active)
            {
                let pkey = ThreadSummary::key(t.provider, pid);
                let replace = child_blockers.get(&pkey).is_none_or(|(_, _, prev_p)| {
                    prev_p != &ThreadPhase::Stuck && t.phase == ThreadPhase::Stuck
                });
                if replace {
                    child_blockers.insert(pkey, (t.thread_id.clone(), t.title.clone(), t.phase));
                }
            }
        }

        let settings = self.settings.clone();
        let keys: Vec<String> = self.threads.keys().cloned().collect();

        for key in keys {
            let blocker = child_blockers.get(&key).cloned();
            let Some(thread) = self.threads.get_mut(&key) else {
                continue;
            };
            let was_active = self.prev_active.get(&key).copied().unwrap_or(false);
            let now_active = thread.is_active;
            let age_secs = (now - thread.last_event_at).num_seconds().max(0);
            thread.silence_secs = age_secs;
            let is_muted = self.muted_threads.contains(&key);
            let is_watched = self.watched_threads.contains(&key);
            thread.muted = is_muted;
            thread.watched = is_watched;

            let turn_key = thread
                .active_turn_id
                .clone()
                .unwrap_or_else(|| format!("t{}", thread.last_event_at.timestamp() / 300));

            if now_active {
                if thread.turn_started_at.is_none() {
                    thread.turn_started_at = Some(thread.last_event_at);
                }
                let base = thread
                    .base_phase
                    .unwrap_or(if thread.active_tool.is_some() {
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
                    thread.verdict =
                        format!("LIKELY STUCK · silent {}s (limit {}s)", age_secs, stuck_s);
                    thread.verdict_level = "stuck".into();
                    thread.phase_detail = format!(
                        "No event for {}s while {}",
                        age_secs,
                        base.label().to_ascii_lowercase()
                    );
                    thread.stuck_diagnosis = Some(diagnose_stall(thread, base, age_secs, blocker));
                    let dk = format!(
                        "{}:{}:stuck:{}",
                        thread.provider.slug(),
                        thread.thread_id,
                        turn_key
                    );
                    if !first_run && !self.alerted_keys.contains(&dk) {
                        self.alerted_keys.insert(dk);
                        if !is_muted && settings.wants_alert(thread.provider, AlertKind::Stuck) {
                            self.alert_seq = self.alert_seq.saturating_add(1);
                            let diag_ref = thread.stuck_diagnosis.as_ref();
                            let diag_cat = diag_ref
                                .map(|d| d.category.as_str())
                                .unwrap_or("silence_timeout");
                            let diag_sum = diag_ref
                                .map(|d| d.summary.clone())
                                .unwrap_or_else(|| format!("No backend event for {age_secs}s"));
                            let diag_det = diag_ref
                                .map(|d| d.detail.clone())
                                .unwrap_or_else(|| diag_sum.clone());
                            new_alerts.push(AlertEvent {
                                id: format!("alert-{}-{}", now.timestamp_millis(), self.alert_seq),
                                provider: thread.provider,
                                kind: AlertKind::Stuck,
                                thread_id: thread.thread_id.clone(),
                                turn_id: thread.active_turn_id.clone(),
                                title: thread.title.clone(),
                                model: thread.model.clone(),
                                elapsed_secs: age_secs,
                                detail: diag_sum.clone(),
                                timestamp: now,
                                acknowledged: false,
                                evidence: Some(AlertEvidence {
                                    rule: format!("stall_timeout:{diag_cat}"),
                                    measured: format!(
                                        "silent {age_secs}s (phase: {})",
                                        base.label()
                                    ),
                                    threshold: Some(format!(">= {stuck_s}s stuck threshold")),
                                    source: format!("{} local session monitor", thread.provider.name()),
                                    snippet: format!("{diag_sum}: {diag_det}"),
                                    reference_url: None,
                                    recommended_action: "Check whether a local tool/subagent is hung or cancel & retry the turn.".into(),
                                }),
                                is_synthetic: false,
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
                    thread.stuck_diagnosis = Some(diagnose_stall(thread, base, age_secs, blocker));
                    let dk = format!(
                        "{}:{}:warn:{}",
                        thread.provider.slug(),
                        thread.thread_id,
                        turn_key
                    );
                    if !first_run && !self.alerted_keys.contains(&dk) {
                        self.alerted_keys.insert(dk);
                        if !is_muted
                            && settings.wants_alert(thread.provider, AlertKind::SuspectStall)
                        {
                            self.alert_seq = self.alert_seq.saturating_add(1);
                            let diag_ref = thread.stuck_diagnosis.as_ref();
                            let diag_cat = diag_ref
                                .map(|d| d.category.as_str())
                                .unwrap_or("silence_warn");
                            let diag_det = diag_ref
                                .map(|d| format!("{}: {}", d.summary, d.detail))
                                .unwrap_or_else(|| {
                                    format!("Quiet for {age_secs}s while {}", base.label())
                                });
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
                                evidence: Some(AlertEvidence {
                                    rule: format!("suspect_stall:{diag_cat}"),
                                    measured: format!("silent {age_secs}s (phase: {})", base.label()),
                                    threshold: Some(format!(">= {warn_s}s warn threshold")),
                                    source: format!("{} local session monitor", thread.provider.name()),
                                    snippet: diag_det,
                                    reference_url: None,
                                    recommended_action: "Watch the silence bar; Thread Bell will escalate if no event arrives.".into(),
                                }),
                                is_synthetic: false,
                            });
                        }
                    }
                } else {
                    thread.phase = base;
                    thread.stuck_diagnosis = None;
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
                    let threshold_met =
                        is_watched || (duration_secs as u64) >= settings.min_complete_alert_secs;
                    if threshold_met {
                        let dk = format!(
                            "{}:{}:done:{}",
                            thread.provider.slug(),
                            thread.thread_id,
                            thread.active_turn_id.as_deref().unwrap_or(&turn_key)
                        );
                        if !self.alerted_keys.contains(&dk) {
                            self.alerted_keys.insert(dk);
                            if !is_muted
                                && (is_watched
                                    || settings.wants_alert(thread.provider, AlertKind::Completed))
                            {
                                self.alert_seq = self.alert_seq.saturating_add(1);
                                let done_rule = if is_watched {
                                    "watched_turn_completed"
                                } else {
                                    "long_turn_completed"
                                };
                                let done_thresh = if is_watched {
                                    "thread watched".to_string()
                                } else {
                                    format!(
                                        ">= {}s min_complete_alert_secs",
                                        settings.min_complete_alert_secs
                                    )
                                };
                                new_alerts.push(AlertEvent {
                                    id: format!(
                                        "alert-{}-{}",
                                        now.timestamp_millis(),
                                        self.alert_seq
                                    ),
                                    provider: thread.provider,
                                    kind: AlertKind::Completed,
                                    thread_id: thread.thread_id.clone(),
                                    turn_id: thread.active_turn_id.clone(),
                                    title: thread.title.clone(),
                                    model: thread.model.clone(),
                                    elapsed_secs: duration_secs,
                                    detail: if is_watched {
                                        format!("Watched turn completed after {duration_secs}s")
                                    } else {
                                        format!("Turn completed after {duration_secs}s")
                                    },
                                    timestamp: now,
                                    acknowledged: false,
                                    evidence: Some(AlertEvidence {
                                        rule: done_rule.into(),
                                        measured: format!("duration {duration_secs}s"),
                                        threshold: Some(done_thresh),
                                        source: format!(
                                            "{} local session monitor",
                                            thread.provider.name()
                                        ),
                                        snippet: format!(
                                            "Turn completed on {} after {duration_secs}s",
                                            thread
                                                .model
                                                .as_deref()
                                                .unwrap_or(thread.provider.name())
                                        ),
                                        reference_url: None,
                                        recommended_action:
                                            "Review the completed reply in the thread.".into(),
                                    }),
                                    is_synthetic: false,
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
                    thread.stuck_diagnosis = Some(StuckDiagnosis {
                        category: "error".into(),
                        summary: "Turn reported an error".into(),
                        detail: thread.last_error.clone().unwrap_or_default(),
                        blocker_thread_id: None,
                    });
                } else {
                    thread.last_error = None;
                    thread.last_error_at = None;
                    thread.stuck_diagnosis = None;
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
            if snoozed { Vec::new() } else { new_alerts }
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

    pub fn acknowledge_all_alerts(&mut self) -> Vec<String> {
        let mut ids = Vec::new();
        for a in &mut self.alerts {
            if !a.acknowledged {
                a.acknowledged = true;
                ids.push(a.id.clone());
            }
        }
        ids
    }

    pub fn clear_synthetic_alerts(&mut self) -> usize {
        let before = self.alerts.len();
        self.alerts.retain(|a| {
            !a.is_synthetic && a.thread_id != "xray-self-test" && a.thread_id != "wire-self-test"
        });
        self.recent_interference
            .retain(|i| !i.is_synthetic && i.thread_id != "xray-self-test");
        self.forensics
            .recent_beacons
            .retain(|b| b.source != "self_test");
        self.threads
            .retain(|_, t| t.thread_id != "xray-self-test" && t.thread_id != "wire-self-test");
        self.prev_active
            .retain(|k, _| !k.ends_with(":xray-self-test") && !k.ends_with(":wire-self-test"));
        self.recompute_forensic_counters(Utc::now());
        before - self.alerts.len()
    }

    pub fn snapshot(&self, now: DateTime<Utc>) -> TrackerSnapshot {
        let mut threads: Vec<ThreadSummary> = self.threads.values().cloned().collect();

        let mut children_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for t in &threads {
            if let Some(pid) = &t.parent_thread_id {
                let pkey = ThreadSummary::key(t.provider, pid);
                children_map
                    .entry(pkey)
                    .or_default()
                    .push(t.thread_id.clone());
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
            t.global_context =
                crate::pulse::match_thread_to_pulse(t.provider, t.model.as_deref(), &self.pulse);
            if let (Some(diag), Some(gc)) = (&mut t.stuck_diagnosis, &t.global_context)
                && gc.likely_upstream
                && !diag.detail.contains("Upstream signal:")
            {
                diag.detail
                    .push_str(&format!(" · Upstream signal: {}", gc.summary));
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
            b.watched
                .cmp(&a.watched)
                .then_with(|| rank(a).cmp(&rank(b)))
                .then_with(|| b.last_event_at.cmp(&a.last_event_at))
        });

        let mut per_provider: BTreeMap<String, ProviderStats> = BTreeMap::new();
        for p in Provider::ALL {
            per_provider.insert(p.slug().to_string(), ProviderStats::default());
        }
        let mut all_latencies: Vec<f64> = Vec::new();
        let mut lat_sum = 0.0;
        let mut lat_cnt = 0usize;
        let mut cache_sum = 0.0;
        let mut cache_cnt = 0usize;
        let mut total_captured = 0u64;
        let mut anomaly_count = 0usize;
        let mut total_cost = 0.0;
        let mut total_saved = 0.0;
        let mut upstream_spike_models: HashSet<String> = HashSet::new();
        let mut upstream_elev_models: HashSet<String> = HashSet::new();

        #[derive(Default)]
        struct ModelAcc {
            provider: Option<Provider>,
            calls: u64,
            lats: Vec<f64>,
            cache_sum: f64,
            cache_cnt: usize,
            cost_usd: f64,
            saved_usd: f64,
            tps_sum: f64,
            tps_cnt: usize,
            anomalies: usize,
        }
        let mut model_accs: BTreeMap<(String, String), ModelAcc> = BTreeMap::new();

        for t in &threads {
            let ps = per_provider
                .entry(t.provider.slug().to_string())
                .or_default();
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
            total_cost += t.total_cost_usd;
            total_saved += t.total_cache_savings_usd;

            if let Some(gc) = &t.global_context
                && (t.is_active || (now - t.last_event_at).num_seconds() <= 6 * 3600)
            {
                if crate::pulse::is_spike_status(&gc.status) {
                    upstream_spike_models.insert(gc.name.clone());
                } else if gc.status != "NORMAL" && gc.status != "CALM" {
                    upstream_elev_models.insert(gc.name.clone());
                }
            }

            for &ms in &t.latency_history_ms {
                lat_sum += ms;
                lat_cnt += 1;
                all_latencies.push(ms);
            }
            if let Some(ch) = t.cache_hit_pct {
                cache_sum += ch;
                cache_cnt += 1;
            }
            for r in &t.recent_responses {
                anomaly_count += r.anomalies.len();
                let mname = r
                    .response_model
                    .as_deref()
                    .or(r.request_model.as_deref())
                    .or(t.model.as_deref())
                    .unwrap_or("unknown")
                    .to_string();
                let acc = model_accs
                    .entry((t.provider.slug().to_string(), mname))
                    .or_default();
                acc.provider = Some(t.provider);
                acc.calls = acc.calls.saturating_add(1);
                if let Some(ms) = r.timing.primary_ms() {
                    acc.lats.push(ms);
                }
                if let Some(ch) = r.usage.cache_hit_pct() {
                    acc.cache_sum += ch;
                    acc.cache_cnt += 1;
                }
                if let Some(c) = &r.cost {
                    acc.cost_usd += c.total_usd;
                    acc.saved_usd += c.cache_savings_usd;
                    if let Some(tps) = c.output_tok_per_sec {
                        acc.tps_sum += tps;
                        acc.tps_cnt += 1;
                    }
                }
                acc.anomalies += r.anomalies.len();
            }
        }

        let p50_latency_ms = percentile(&all_latencies, 0.50);
        let p95_latency_ms = percentile(&all_latencies, 0.95);
        let mut model_breakdown: Vec<ModelStats> = model_accs
            .into_iter()
            .filter_map(|((_, model), acc)| {
                let provider = acc.provider?;
                let avg_lat = (!acc.lats.is_empty()).then(|| {
                    ((acc.lats.iter().sum::<f64>() / acc.lats.len() as f64) * 10.0).round() / 10.0
                });
                Some(ModelStats {
                    model,
                    provider,
                    calls: acc.calls,
                    avg_latency_ms: avg_lat,
                    p95_latency_ms: percentile(&acc.lats, 0.95),
                    cache_hit_pct: (acc.cache_cnt > 0)
                        .then(|| ((acc.cache_sum / acc.cache_cnt as f64) * 10.0).round() / 10.0),
                    total_cost_usd: (acc.cost_usd * 10_000.0).round() / 10_000.0,
                    cache_savings_usd: (acc.saved_usd * 10_000.0).round() / 10_000.0,
                    avg_tok_per_sec: (acc.tps_cnt > 0)
                        .then(|| ((acc.tps_sum / acc.tps_cnt as f64) * 10.0).round() / 10.0),
                    anomalies: acc.anomalies,
                })
            })
            .collect();
        model_breakdown.sort_by(|a, b| {
            b.calls.cmp(&a.calls).then_with(|| {
                b.total_cost_usd
                    .partial_cmp(&a.total_cost_usd)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
        });
        model_breakdown.truncate(16);

        let stuck_threads = threads
            .iter()
            .filter(|t| t.phase == ThreadPhase::Stuck)
            .count();
        let error_threads = threads
            .iter()
            .filter(|t| t.phase == ThreadPhase::Error)
            .count();

        let global_stats = GlobalStats {
            total_threads: threads.len(),
            active_threads: threads.iter().filter(|t| t.is_active).count(),
            stuck_threads,
            error_threads,
            anomaly_count,
            avg_latency_ms: (lat_cnt > 0)
                .then(|| ((lat_sum / lat_cnt as f64) * 10.0).round() / 10.0),
            p50_latency_ms,
            p95_latency_ms,
            avg_cache_hit_pct: (cache_cnt > 0)
                .then(|| ((cache_sum / cache_cnt as f64) * 10.0).round() / 10.0),
            total_cost_usd: (total_cost * 10_000.0).round() / 10_000.0,
            total_cache_savings_usd: (total_saved * 10_000.0).round() / 10_000.0,
            total_responses_captured: total_captured,
            snoozed_until: self.snoozed_until.filter(|u| *u > now),
            per_provider,
            model_breakdown,
        };

        let mut xray_groups: BTreeMap<(String, String), crate::injections::InjectionGroup> =
            BTreeMap::new();
        let mut total_inj = 0u64;
        let mut total_hid_chars = 0u64;
        let mut total_hid_toks = 0u64;
        let mut total_int = 0u64;
        let mut burn_threads = 0usize;

        for t in &mut threads {
            t.token_burn = crate::injections::detect_token_burn(t);
            if t.token_burn.is_some() {
                burn_threads += 1;
            }
            total_hid_toks += t.hidden_est_tokens;
            total_int += t.interference_count;
            for g in &t.hidden_injections {
                total_inj += g.count;
                total_hid_chars += g.total_chars;
                let key = (g.kind.clone(), g.source.clone());
                xray_groups
                    .entry(key)
                    .and_modify(|acc| {
                        acc.count += g.count;
                        acc.total_chars += g.total_chars;
                        acc.est_tokens += g.est_tokens;
                        if g.last_seen_at > acc.last_seen_at {
                            acc.last_seen_at = g.last_seen_at;
                            acc.sample_preview = g.sample_preview.clone();
                        }
                    })
                    .or_insert_with(|| g.clone());
            }
        }
        let mut top_sections: Vec<_> = xray_groups.into_values().collect();
        top_sections.sort_by_key(|g| std::cmp::Reverse(g.est_tokens));
        top_sections.truncate(20);

        let xray = crate::injections::XraySummary {
            total_injections: total_inj,
            total_hidden_chars: total_hid_chars,
            total_hidden_tokens: total_hid_toks,
            interference_count: total_int,
            token_burn_threads: burn_threads,
            archives_scanned_at: self.archives_scanned_at,
            archives: self.asar_archives.clone(),
            top_sections,
            recent_interference: self.recent_interference.clone(),
        };

        let mut score: i32 = 100;
        let mut reasons: Vec<String> = Vec::new();
        if stuck_threads > 0 {
            score -= (stuck_threads as i32 * 30).min(60);
            reasons.push(format!("{stuck_threads} stuck thread(s)"));
        }
        if error_threads > 0 {
            score -= (error_threads as i32 * 20).min(40);
            reasons.push(format!("{error_threads} error thread(s)"));
        }
        let upstream_issues = upstream_spike_models.len() + upstream_elev_models.len();
        if !upstream_spike_models.is_empty() {
            score -= 15;
            let mut names: Vec<_> = upstream_spike_models.into_iter().collect();
            names.sort();
            reasons.push(format!("Upstream spike: {}", names.join(", ")));
        } else if !upstream_elev_models.is_empty() {
            score -= 6;
            let mut names: Vec<_> = upstream_elev_models.into_iter().collect();
            names.sort();
            reasons.push(format!("Upstream elevated: {}", names.join(", ")));
        }
        let real_interference: Vec<_> = self
            .recent_interference
            .iter()
            .filter(|i| !i.is_synthetic && i.thread_id != "xray-self-test")
            .collect();
        let has_high_interf = real_interference.iter().any(|i| {
            matches!(
                i.kind.as_str(),
                "ip_reminder" | "refusal" | "safety_buffering" | "content_filter"
            )
        });
        if has_high_interf {
            score -= 10;
            reasons.push("Active server-side interference".into());
        } else if !real_interference.is_empty() {
            score -= 5;
            reasons.push(format!(
                "{} harness override reminder(s)",
                real_interference.len()
            ));
        }
        let mut privacy_gaps = 0usize;
        if self.forensics.active_trackers_count > 0 {
            score -= 10;
            privacy_gaps += self.forensics.active_trackers_count;
            reasons.push(format!(
                "{} active cloaked tracker(s)",
                self.forensics.active_trackers_count
            ));
        }
        if self.forensics.opt_outs_total > 0
            && self.forensics.opt_outs_set < self.forensics.opt_outs_total
        {
            score -= 5;
            let missing = self.forensics.opt_outs_total - self.forensics.opt_outs_set;
            privacy_gaps += missing;
            reasons.push(format!("{missing} Claude opt-out(s) unset"));
        }
        reasons.truncate(5);
        let final_score = score.clamp(0, 100) as u8;
        let health_status = if final_score >= 80 {
            "healthy"
        } else if final_score >= 50 {
            "degraded"
        } else {
            "critical"
        };
        let headline = if reasons.is_empty() {
            "All monitored threads, models, and privacy checks look healthy.".into()
        } else {
            reasons[0].clone()
        };
        let health = HealthSummary {
            score: final_score,
            status: health_status.into(),
            headline,
            reasons,
            local_issues: stuck_threads + error_threads,
            upstream_issues,
            interference_events: total_int,
            privacy_gaps,
        };

        TrackerSnapshot {
            host: self.host.clone(),
            updated_at: Some(now),
            observer: self.observer.clone(),
            settings: self.settings.clone(),
            global_stats,
            threads,
            alerts: self.alerts.clone(),
            forensics: self.forensics.clone(),
            pulse: self.pulse.clone(),
            xray,
            alert_log: self.alert_log.clone(),
            health,
        }
    }
}

fn diagnose_stall(
    thread: &ThreadSummary,
    base: ThreadPhase,
    age_secs: i64,
    blocker: Option<(String, String, ThreadPhase)>,
) -> StuckDiagnosis {
    if base == ThreadPhase::Retrying {
        return StuckDiagnosis {
            category: "rate_limit_backoff".into(),
            summary: format!("Rate-limit backoff for {age_secs}s"),
            detail: "Upstream returned HTTP 429 or retryable error; waiting for backoff window."
                .into(),
            blocker_thread_id: None,
        };
    }
    if let Some((bid, btitle, bphase)) = blocker {
        return StuckDiagnosis {
            category: "subagent_blocked".into(),
            summary: format!("Blocked on subagent ({})", bphase.label()),
            detail: format!(
                "Waiting on child thread \"{btitle}\" which is currently {}.",
                bphase.label()
            ),
            blocker_thread_id: Some(bid),
        };
    }
    if let Some(tool) = &thread.active_tool {
        return StuckDiagnosis {
            category: "tool_hang".into(),
            summary: format!("Tool `{tool}` silent for {age_secs}s"),
            detail: format!(
                "Local tool or shell command `{tool}` has not returned or emitted progress."
            ),
            blocker_thread_id: None,
        };
    }
    if let (Some(used), Some(limit)) = (
        thread.tokens_used,
        thread.auto_compact_limit.or(thread.context_limit),
    ) && limit > 0
        && used <= limit * 2
        && (used as f64 / limit as f64) >= 0.85
    {
        return StuckDiagnosis {
            category: "context_pressure".into(),
            summary: "High context pressure / compaction risk".into(),
            detail: format!(
                "Context usage ({used}/{limit}) is near compaction limit; prefill or auto-compaction may be delaying the reply."
            ),
            blocker_thread_id: None,
        };
    }
    StuckDiagnosis {
        category: "model_inference_stall".into(),
        summary: format!("Model stream silent for {age_secs}s"),
        detail: "Request was dispatched, but no streaming delta or completion event arrived."
            .into(),
        blocker_thread_id: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    fn at(s: &str) -> DateTime<Utc> {
        s.parse().unwrap()
    }

    fn make_resp(id: &str, ts: DateTime<Utc>, ms: f64, model: &str, tokens: u64) -> ResponseRecord {
        ResponseRecord {
            id: id.into(),
            provider: Provider::Codex,
            thread_id: "t1".into(),
            turn_id: None,
            response_id: None,
            request_id: None,
            timestamp: ts,
            request_model: Some(model.into()),
            response_model: Some(model.into()),
            status_badge: "Final answer".into(),
            matched_by: "test".into(),
            connection_reused: Some(true),
            request_start_ms: None,
            timing: TimingBreakdown {
                total_ms: Some(ms),
                ..Default::default()
            },
            usage: UsageStats {
                input_tokens: Some(100),
                cached_input_tokens: Some(tokens.saturating_sub(200)),
                output_tokens: Some(100),
                total_tokens: Some(tokens),
                ..Default::default()
            },
            headers: BTreeMap::new(),
            rows: Vec::new(),
            anomalies: Vec::new(),
            diff: None,
            cost: None,
            sanitized_json: serde_json::json!({}),
        }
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
        assert_eq!(
            state.threads.values().next().unwrap().verdict_level,
            "stuck"
        );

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
    fn computes_response_diff_and_cost_and_timeline() {
        let mut state = TrackerState::new("host".into());
        let t0 = at("2026-12-31T06:00:00Z");
        state.push_response(make_resp("r1", t0, 1000.0, "gpt-6.3-astra", 10_000));
        state.push_response(make_resp(
            "r2",
            t0 + Duration::seconds(5),
            1450.0,
            "gpt-6.2-sol",
            12_500,
        ));
        let t = state.threads.values().next().unwrap();
        let latest = &t.recent_responses[0];
        let diff = latest.diff.as_ref().unwrap();
        assert_eq!(diff.delta_latency_ms, Some(450.0));
        assert_eq!(diff.delta_tokens, Some(2_500));
        assert_eq!(
            diff.model_changed.as_deref(),
            Some("gpt-6.3-astra → gpt-6.2-sol")
        );
        assert!(t.total_cache_savings_usd > 0.0);
        assert_eq!(t.timeline.len(), 2);
    }

    #[test]
    fn diagnoses_subagent_blocked_parent_and_respects_mute_and_snooze() {
        let mut state = TrackerState::new("host".into());
        let t0 = at("2026-12-31T06:00:00Z");
        assert!(state.evaluate(t0).is_empty());

        let parent = state.ensure_thread(Provider::Codex, "parent", t0);
        parent.is_active = true;
        parent.active_turn_id = Some("pt1".into());
        parent.base_phase = Some(ThreadPhase::Thinking);

        let child = state.ensure_thread(Provider::Codex, "child", t0);
        child.parent_thread_id = Some("parent".into());
        child.is_active = true;
        child.phase = ThreadPhase::Stuck;

        state.set_muted(Provider::Codex, "child", true);
        let alerts = state.evaluate(t0 + Duration::seconds(220));
        // Only parent fires; child is muted.
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].thread_id, "parent");
        let p = state
            .threads
            .get(&ThreadSummary::key(Provider::Codex, "parent"))
            .unwrap();
        assert_eq!(
            p.stuck_diagnosis.as_ref().map(|d| d.category.as_str()),
            Some("subagent_blocked")
        );

        // Snooze suppresses returned notification vector even when new stuck turn triggers.
        state.snoozed_until = Some(t0 + Duration::minutes(30));
        let p2 = state.ensure_thread(Provider::Codex, "parent", t0);
        p2.active_turn_id = Some("pt2".into());
        p2.last_event_at = t0 + Duration::seconds(230);
        assert!(state.evaluate(t0 + Duration::seconds(500)).is_empty());
    }

    #[test]
    fn watched_thread_alerts_even_on_short_completion() {
        let mut state = TrackerState::new("host".into());
        let t0 = at("2026-12-31T06:00:00Z");
        state.evaluate(t0);
        state.set_watched(Provider::Claude, "w1", true);

        let t = state.ensure_thread(Provider::Claude, "w1", t0);
        t.is_active = true;
        t.active_turn_id = Some("turn-short".into());
        t.turn_started_at = Some(t0);
        state.evaluate(t0 + Duration::seconds(5));

        let t = state.ensure_thread(Provider::Claude, "w1", t0);
        t.is_active = false;
        let alerts = state.evaluate(t0 + Duration::seconds(12));
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].kind, AlertKind::Completed);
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
        assert_eq!(
            state.threads.values().next().unwrap().phase,
            ThreadPhase::Error
        );

        let mut rec = make_resp(
            "agy-4",
            t0 + Duration::seconds(20),
            500.0,
            "gemini-4-neon-high",
            5000,
        );
        rec.provider = Provider::Antigravity;
        rec.thread_id = "conv-1".into();
        state.push_response(rec);
        state.evaluate(t0 + Duration::seconds(25));
        assert_eq!(
            state.threads.values().next().unwrap().phase,
            ThreadPhase::Idle
        );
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

    #[test]
    fn emitted_alerts_include_structured_evidence() {
        let mut state = TrackerState::new("host".into());
        let t0 = at("2027-01-02T00:00:00Z");
        state.ensure_thread(Provider::Codex, "c1", t0);
        let _ = state.evaluate(t0);

        let beacon = crate::forensics::BeaconEvent {
            id: "b-ev-1".into(),
            timestamp: t0 + Duration::seconds(5),
            provider: Some(Provider::Claude),
            host: "s-cdn.anthropic.com".into(),
            path: "/images/b.gif".into(),
            tracker_name: "Sift + FingerprintJS (cloaked)".into(),
            category: "fingerprinting".into(),
            status_code: Some(200),
            param_count: 78,
            cloaked_first_party: true,
            source: "wire_observer".into(),
        };
        let b_alert = state
            .record_beacon(beacon, t0 + Duration::seconds(5))
            .unwrap();
        let ev = b_alert.evidence.expect("beacon evidence");
        assert_eq!(ev.rule, "cloaked_first_party_beacon");
        assert!(ev.source.contains("s-cdn.anthropic.com/images/b.gif"));
        assert!(ev.snippet.contains("78 params"));

        let inj = crate::injections::build_injection(
            "i-ev-1".into(),
            Provider::Claude,
            "s1".into(),
            "ip_reminder",
            "Anthropic",
            "automated reminder about copyrighted material",
            t0 + Duration::seconds(10),
        );
        let i_alerts = state.record_injections(vec![inj], t0 + Duration::seconds(10));
        let iev = i_alerts[0]
            .evidence
            .as_ref()
            .expect("interference evidence");
        assert_eq!(iev.rule, "silent_interference:ip_reminder");
        assert!(iev.snippet.contains("copyrighted material"));

        state.record_signal(
            Provider::Codex,
            "c1",
            None,
            AlertKind::RateLimited,
            "status=429 Too Many Requests".into(),
            t0 + Duration::seconds(12),
        );
        let sig_ev = state.pending_alerts[0]
            .evidence
            .as_ref()
            .expect("signal evidence");
        assert_eq!(sig_ev.source, "~/.codex/logs_2.sqlite");
        assert!(sig_ev.snippet.contains("429"));
    }

    #[test]
    fn health_summary_percentiles_model_breakdown_and_synthetic_cleanup() {
        let mut state = TrackerState::new("host".into());
        let t0 = at("2027-01-02T01:00:00Z");
        state.evaluate(t0);

        state.push_response(make_resp("m1", t0, 200.0, "gpt-6.3-astra", 1000));
        state.push_response(make_resp(
            "m2",
            t0 + Duration::seconds(2),
            1000.0,
            "gpt-6.3-astra",
            1200,
        ));
        state.push_response(make_resp(
            "m3",
            t0 + Duration::seconds(4),
            500.0,
            "gpt-6.2-sol",
            800,
        ));

        let mut synth = crate::injections::build_injection(
            "synth-1".into(),
            Provider::Claude,
            "xray-self-test".into(),
            "ip_reminder",
            "Anthropic",
            "synthetic copyrighted material test",
            t0 + Duration::seconds(5),
        );
        synth.is_synthetic = true;
        let alerts = state.record_injections(vec![synth], t0 + Duration::seconds(5));
        assert!(alerts[0].is_synthetic);

        let snap = state.snapshot(t0 + Duration::seconds(6));
        assert!(snap.health.score >= 80);
        assert_eq!(snap.health.status, "healthy");
        assert!(snap.global_stats.p50_latency_ms.is_some());
        assert!(snap.global_stats.p95_latency_ms.is_some());
        assert_eq!(snap.global_stats.model_breakdown.len(), 2);
        assert_eq!(snap.global_stats.model_breakdown[0].model, "gpt-6.3-astra");
        assert_eq!(snap.global_stats.model_breakdown[0].calls, 2);

        let acked = state.acknowledge_all_alerts();
        assert_eq!(acked.len(), 1);
        assert!(state.alerts[0].acknowledged);

        let removed = state.clear_synthetic_alerts();
        assert_eq!(removed, 1);
        assert!(state.alerts.is_empty());
        assert!(state.recent_interference.is_empty());
    }
}
