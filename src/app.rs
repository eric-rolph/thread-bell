//! Desktop runtime: collectors loop, HTTP/SSE server, Wire Observer proxy, and tray/menu bar app.

use crate::collectors::Collectors;
use crate::observer;
use crate::platform;
use crate::server::{self, AppShared};
use crate::store;
use chrono::{Duration as ChronoDuration, Utc};
use std::fs::{File, TryLockError};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tao::event::{Event, StartCause};
use tao::event_loop::{ControlFlow, EventLoopBuilder};
use thread_bell_core::messages;
use thread_bell_core::model::{ObserverMode, Provider, ThreadPhase, TrackerState};
use tray_icon::menu::{
    CheckMenuItem, IsMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem, Submenu,
};
use tray_icon::{Icon, TrayIcon, TrayIconBuilder};

enum UiMsg {
    Menu(String),
    Refresh,
}

#[derive(Clone)]
struct TrayStatusSnapshot {
    lines: Vec<(Provider, String)>,
    observer_active: bool,
    notifications_off: bool,
}

pub fn run_check_cli() -> Result<(), String> {
    let mut state = TrackerState::new(platform::hostname());
    let mut collectors = Collectors::new();
    collectors.poll_all(&mut state);
    let now = Utc::now();
    let _ = state.evaluate(now);
    let snap = state.snapshot(now);

    println!("Thread Bell check — host: {}", snap.host);
    println!("Tracked threads: {}", snap.threads.len());
    for provider in Provider::ALL {
        let count = snap
            .threads
            .iter()
            .filter(|t| t.provider == provider)
            .count();
        let active = snap
            .threads
            .iter()
            .filter(|t| t.provider == provider && t.is_active)
            .count();
        println!(
            "  {:12} total={:<3} active={}",
            provider.name(),
            count,
            active
        );
    }
    println!("\nMost recent threads:");
    for t in snap.threads.iter().take(12) {
        let model = t.model.as_deref().unwrap_or("—");
        let age = (now - t.last_event_at).num_seconds().max(0);
        println!(
            "  [{:11}] {:13} {:16} {}s ago  resp={}  {}",
            t.provider.name(),
            t.phase.label(),
            model,
            age,
            t.recent_responses.len(),
            t.title
        );
    }
    let f = &snap.forensics;
    println!(
        "\nPrivacy audit: opt-outs {}/{} · Umber Finch {} · Codex telemetry {} (analytics={}, otel={})",
        f.opt_outs_set,
        f.opt_outs_total,
        if f.umber_finch_clean {
            "CLEAN"
        } else {
            "FOUND"
        },
        f.codex_analytics_count + f.codex_otel_count,
        f.codex_analytics_count,
        f.codex_otel_count
    );
    Ok(())
}

pub fn run_audit_cli() -> Result<(), String> {
    let now = Utc::now();
    let audit = crate::collectors::forensics::scan_local_machine(now);
    let md = thread_bell_core::report::render_forensic_report(&audit, &platform::hostname(), now);
    println!("{md}");
    Ok(())
}

pub fn run_xray_cli() -> Result<(), String> {
    let mut state = TrackerState::new(platform::hostname());
    let mut collectors = Collectors::new();
    collectors.poll_all(&mut state);
    let now = Utc::now();
    let archives = crate::collectors::asar::scan_local_archives();
    state.update_asar_archives(archives, now);
    let _ = state.evaluate(now);
    let snap = state.snapshot(now);
    let x = &snap.xray;

    println!(
        "Thread Bell 4-Layer Hidden Context & Interference X-Ray — {}",
        snap.host
    );
    println!("\n[Layer 1] Local Desktop Archives (app.asar / ion-dist.asar):");
    if x.archives.is_empty() {
        println!("  (no local Electron .asar archives found)");
    } else {
        for a in &x.archives {
            let ver = a.app_version.as_deref().unwrap_or("—");
            println!(
                "  {} ({}) {} [{:.1} MB, {} files, {}ms]  systemPrompt={} reminders={} trackers={}",
                a.app_name,
                ver,
                a.archive_name,
                a.size_bytes as f64 / 1_048_576.0,
                a.file_count,
                a.scan_ms,
                a.system_prompt_refs,
                a.runtime_reminder_refs,
                a.tracker_refs
            );
            let top: Vec<String> = a
                .markers
                .iter()
                .take(6)
                .map(|m| format!("{}={}", m.marker, m.count))
                .collect();
            if !top.is_empty() {
                println!("    markers: {}", top.join(", "));
            }
            if !a.policy_files.is_empty() {
                println!(
                    "    policy/prompt files: {}",
                    a.policy_files
                        .iter()
                        .take(4)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
        }
    }

    println!(
        "\n[Layer 2] Runtime Hidden Context ({} injections, ~{} est. tokens):",
        x.total_injections, x.total_hidden_tokens
    );
    for g in x.top_sections.iter().take(12) {
        println!(
            "  [{:12}] {:24} x{:<4} ~{:<7} tok  {}",
            g.severity, g.kind, g.count, g.est_tokens, g.about
        );
    }

    println!(
        "\n[Layer 3] Silent Interference Events ({}):",
        x.interference_count
    );
    if x.recent_interference.is_empty() {
        println!("  (none captured in current tail window)");
    } else {
        for i in x.recent_interference.iter().take(8) {
            println!(
                "  [{}] {} ({}): {}",
                i.provider.name(),
                i.kind,
                i.source,
                i.preview
            );
        }
    }

    println!(
        "\n[Layer 4] Token-Burn Warnings ({}):",
        x.token_burn_threads
    );
    for t in snap.threads.iter().filter(|t| t.token_burn.is_some()) {
        if let Some(b) = &t.token_burn {
            println!(
                "  [{}] {} — {} (~{} tok)",
                t.provider.name(),
                t.title,
                b.reason,
                b.est_wasted_tokens
            );
        }
    }
    Ok(())
}

pub fn run_logs_cli(dir: &Path) -> Result<(), String> {
    let log = crate::log_rotate::RotatingAlertLog::new(dir);
    let (recent, stats) = log.load_recent(20);
    println!("Thread Bell Rotating Alert Log");
    println!("  Path:    {}", stats.path);
    println!(
        "  Size:    {:.1} KB / {:.1} MB max ({} file(s) × {:.0} MB rotation)",
        stats.total_bytes as f64 / 1024.0,
        stats.max_total_bytes as f64 / 1_048_576.0,
        stats.max_files,
        stats.max_file_bytes as f64 / 1_048_576.0
    );
    println!("  Rotated: {} archived file(s)", stats.rotated_files);
    println!("\nMost recent persisted alerts ({}):", recent.len());
    for a in recent.iter().take(15) {
        let ev = a.evidence.as_ref();
        let rule = ev.map(|e| e.rule.as_str()).unwrap_or("legacy");
        let src = ev.map(|e| e.source.as_str()).unwrap_or("—");
        let meas = ev.map(|e| e.measured.as_str()).unwrap_or("—");
        println!(
            "\n  [{}] {} · {:?} · {}\n    rule:     {}\n    measured: {}\n    source:   {}\n    detail:   {}",
            a.timestamp.to_rfc3339(),
            a.provider.name(),
            a.kind,
            a.title,
            rule,
            meas,
            src,
            a.detail
        );
    }
    Ok(())
}

pub fn run_doctor_cli(dir: &Path, port: u16, observer_port: u16) -> Result<(), String> {
    let cfg = store::load(dir);
    let log = crate::log_rotate::RotatingAlertLog::new(dir);
    let (loaded_alerts, log_stats) = log.load_recent(200);
    let mut state = TrackerState::new(platform::hostname());
    state.settings = cfg.settings.clone();
    state.alerts = loaded_alerts;
    state.alert_log = log_stats.clone();
    let mut collectors = Collectors::new();
    collectors.poll_all(&mut state);
    let archives = crate::collectors::asar::scan_local_archives();
    let now = Utc::now();
    state.update_asar_archives(archives, now);
    let _ = state.evaluate(now);
    let snap = state.snapshot(now);

    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from);
    let src_status = |rel: &str| -> &'static str {
        if let Some(h) = &home
            && h.join(rel).exists()
        {
            "found"
        } else {
            "missing"
        }
    };
    let settings_exists = dir.join("settings.json").exists();

    println!(
        "Thread Bell Doctor — v{} ({})",
        env!("CARGO_PKG_VERSION"),
        snap.host
    );
    println!("  Data dir:        {}", dir.display());
    println!(
        "  settings.json:   {}",
        if settings_exists {
            "present"
        } else {
            "defaults (not yet saved)"
        }
    );
    println!(
        "  Ports:           dashboard=http://127.0.0.1:{port}  proxy=http://127.0.0.1:{observer_port}"
    );
    println!(
        "  Alert log:       {:.1} KB / {:.1} MB max ({} rotated file(s))",
        log_stats.total_bytes as f64 / 1024.0,
        log_stats.max_total_bytes as f64 / 1_048_576.0,
        log_stats.rotated_files
    );
    println!("  Local sources:");
    println!(
        "    Codex (~/.codex):                    {}",
        src_status(".codex")
    );
    println!(
        "    Claude Code (~/.claude):             {}",
        src_status(".claude")
    );
    println!(
        "    Antigravity (~/.gemini/antigravity): {}",
        src_status(".gemini/antigravity")
    );
    println!("  ASAR archives:   {} indexed", snap.xray.archives.len());
    println!(
        "  Privacy Audit:   opt-outs {}/{} · Umber Finch {}",
        snap.forensics.opt_outs_set,
        snap.forensics.opt_outs_total,
        if snap.forensics.umber_finch_clean {
            "CLEAN"
        } else {
            "FOUND"
        }
    );
    println!(
        "  Fleet Health:    {}/100 ({}) — {}",
        snap.health.score, snap.health.status, snap.health.headline
    );
    for r in &snap.health.reasons {
        println!("    - {r}");
    }
    Ok(())
}

pub fn run_pulse_cli() -> Result<(), String> {
    let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
    let client = reqwest::Client::new();
    let pulse = rt.block_on(crate::collectors::pulse::fetch_nerfcheck(&client));
    println!(
        "Thread Bell Global Pulse — {} ({})",
        pulse.attribution,
        pulse.fetched_at.map(|d| d.to_rfc3339()).unwrap_or_default()
    );
    if let Some(err) = &pulse.last_error {
        return Err(format!("NerfCheck fetch failed: {err}"));
    }
    println!(
        "Summary: {} elevated · {} spike(s)\n",
        pulse.elevated_count, pulse.spike_count
    );
    println!("Models:");
    for m in &pulse.models {
        println!(
            "  {:18} {:11} {:5.2}x calm  1h={:<2} 24h={:<3} {}",
            m.name,
            m.status,
            m.calm_multiplier,
            m.reports_1h,
            m.reports_24h,
            m.top_symptom.as_deref().unwrap_or("")
        );
    }
    println!("\nTools / Harnesses:");
    for t in &pulse.tools {
        println!(
            "  {:18} {:11} {:5.2}x calm  1h={:<2} 24h={:<3}",
            t.name, t.status, t.calm_multiplier, t.reports_1h, t.reports_24h
        );
    }
    println!("\nAPI Edge Probes:");
    for p in &pulse.probes {
        let lat = p
            .latest_latency_ms
            .map(|v| format!("{v:.0}ms"))
            .unwrap_or_else(|| "—".into());
        let p95 = p
            .p95_latency_24h_ms
            .map(|v| format!("{v:.0}ms"))
            .unwrap_or_else(|| "—".into());
        let up = p
            .uptime_24h_pct
            .map(|v| format!("{v:.1}%"))
            .unwrap_or_else(|| "—".into());
        println!(
            "  {:24} {:14} rtt={:<7} p95={:<7} uptime={}",
            p.label, p.state, lat, p95, up
        );
    }
    Ok(())
}

pub fn run_headless(
    dir: PathBuf,
    port: u16,
    observer_port: u16,
    bind_lan: bool,
    no_notifications: bool,
) -> Result<(), String> {
    let cfg = store::load(&dir);
    let mut state = TrackerState::new(platform::hostname());
    state.settings = cfg.settings.clone();
    state.watched_threads = cfg.watched_threads.iter().cloned().collect();
    state.muted_threads = cfg.muted_threads.iter().cloned().collect();
    let bind_lan = bind_lan || cfg.settings.lan_sync_enabled;
    let init_log = crate::log_rotate::RotatingAlertLog::new(&dir);
    let (mut loaded_alerts, log_stats) = init_log.load_recent(200);
    for a in &mut loaded_alerts {
        if cfg.acked_alert_ids.iter().any(|id| id == &a.id) {
            a.acknowledged = true;
        }
    }
    state.alerts = loaded_alerts;
    state.alert_log = log_stats;
    let mut shared = AppShared::new(state, dir, cfg, port, observer_port);
    shared.suppress_os_notifications = no_notifications;

    let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
    rt.block_on(async move {
        let s1 = shared.clone();
        tokio::spawn(async move { poll_loop(s1, None).await });
        let s_pulse = shared.clone();
        tokio::spawn(async move { crate::collectors::pulse::pulse_poll_loop(s_pulse).await });
        let s_asar = shared.clone();
        tokio::spawn(async move {
            if let Ok(archives) =
                tokio::task::spawn_blocking(crate::collectors::asar::scan_local_archives).await
            {
                s_asar
                    .state
                    .write()
                    .await
                    .update_asar_archives(archives, Utc::now());
                s_asar.broadcast_snapshot().await;
            }
        });
        let s2 = shared.clone();
        tokio::spawn(async move {
            if let Err(e) = observer::run_observer_proxy(observer_port, s2).await {
                eprintln!("observer proxy warning: {e}");
            }
        });
        println!("Thread Bell dashboard: http://127.0.0.1:{port}");
        println!("Thread Bell wire proxy: http://127.0.0.1:{observer_port}");
        if bind_lan {
            println!("LAN sync enabled on 0.0.0.0:{port} (bearer token required for non-loopback)");
        }
        server::run_server(shared, bind_lan).await
    })
}

pub fn run_tray(
    dir: PathBuf,
    port: u16,
    observer_port: u16,
    bind_lan: bool,
    no_notifications: bool,
) -> Result<(), String> {
    if !no_notifications && let Err(error) = platform::register_app(&dir) {
        eprintln!("notifications may lack app name/icon: {error}");
    }
    let _lock = match lock(&dir)? {
        Some(file) => file,
        None => {
            platform::open_url(&format!("http://127.0.0.1:{port}"));
            return Ok(());
        }
    };

    let cfg = store::load(&dir);
    let mut initial_state = TrackerState::new(platform::hostname());
    initial_state.settings = cfg.settings.clone();
    initial_state.watched_threads = cfg.watched_threads.iter().cloned().collect();
    initial_state.muted_threads = cfg.muted_threads.iter().cloned().collect();
    let bind_lan = bind_lan || cfg.settings.lan_sync_enabled;
    let init_log = crate::log_rotate::RotatingAlertLog::new(&dir);
    let (mut loaded_alerts, log_stats) = init_log.load_recent(200);
    for a in &mut loaded_alerts {
        if cfg.acked_alert_ids.iter().any(|id| id == &a.id) {
            a.acknowledged = true;
        }
    }
    initial_state.alerts = loaded_alerts;
    initial_state.alert_log = log_stats;
    let mut shared = AppShared::new(initial_state, dir.clone(), cfg.clone(), port, observer_port);
    shared.suppress_os_notifications = no_notifications;

    #[allow(unused_mut)]
    let mut event_loop = EventLoopBuilder::<UiMsg>::with_user_event().build();
    #[cfg(target_os = "macos")]
    {
        use tao::platform::macos::{ActivationPolicy, EventLoopExtMacOS};
        event_loop.set_activation_policy(ActivationPolicy::Accessory);
    }

    let menu_proxy = event_loop.create_proxy();
    MenuEvent::set_event_handler(Some(Arc::new(move |event: MenuEvent| {
        let _ = menu_proxy.send_event(UiMsg::Menu(event.id.0));
    })));

    let rt = Arc::new(tokio::runtime::Runtime::new().map_err(|e| e.to_string())?);
    let status_holder = Arc::new(std::sync::Mutex::new(TrayStatusSnapshot {
        lines: Provider::ALL
            .into_iter()
            .map(|p| (p, format!("{}: scanning…", p.name())))
            .collect(),
        observer_active: false,
        notifications_off: false,
    }));

    // Spawn async server, observer proxy, and telemetry poller on the background Tokio runtime.
    let s_poll = shared.clone();
    let s_srv = shared.clone();
    let s_obs = shared.clone();
    let s_pulse = shared.clone();
    let rt_proxy = event_loop.create_proxy();
    let holder_poll = status_holder.clone();
    let rt_bg = rt.clone();
    std::thread::spawn(move || {
        rt_bg.block_on(async move {
            tokio::spawn(async move {
                if let Err(e) = server::run_server(s_srv, bind_lan).await {
                    eprintln!("server error: {e}");
                }
            });
            tokio::spawn(async move {
                if let Err(e) = observer::run_observer_proxy(observer_port, s_obs).await {
                    eprintln!("observer proxy warning: {e}");
                }
            });
            tokio::spawn(async move { crate::collectors::pulse::pulse_poll_loop(s_pulse).await });
            let s_asar = s_poll.clone();
            tokio::spawn(async move {
                if let Ok(archives) =
                    tokio::task::spawn_blocking(crate::collectors::asar::scan_local_archives).await
                {
                    s_asar
                        .state
                        .write()
                        .await
                        .update_asar_archives(archives, Utc::now());
                    s_asar.broadcast_snapshot().await;
                }
            });
            poll_loop(s_poll, Some((rt_proxy, holder_poll))).await;
        });
    });

    platform::repair_start_at_login();
    let mut tray: Option<Tray> = None;
    let dash_url = shared.dashboard_url();

    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;
        let _held = &_lock;
        match event {
            Event::NewEvents(StartCause::Init) => match Tray::new(&cfg.settings) {
                Ok(new_tray) => {
                    if let Ok(snap) = status_holder.lock() {
                        new_tray.refresh(&snap);
                    }
                    tray = Some(new_tray);
                }
                Err(error) => {
                    eprintln!("cannot create tray icon: {error}");
                    *control_flow = ControlFlow::ExitWithCode(1);
                }
            },
            Event::UserEvent(UiMsg::Refresh) => {
                if let (Some(t), Ok(snap)) = (&tray, status_holder.lock()) {
                    t.refresh(&snap);
                }
            }
            Event::UserEvent(UiMsg::Menu(id)) => {
                let Some(t) = &tray else { return };
                match id.as_str() {
                    "open" => platform::open_url(&dash_url),
                    "obs5" | "obs15" => {
                        let mins = if id == "obs5" { 5 } else { 15 };
                        let s = shared.clone();
                        rt.spawn(async move {
                            let now = Utc::now();
                            {
                                let mut st = s.state.write().await;
                                st.observer.active = true;
                                st.observer.mode = ObserverMode::WireAndLocal;
                                st.observer.duration_minutes = Some(mins);
                                st.observer.started_at = Some(now);
                                st.observer.expires_at =
                                    Some(now + ChronoDuration::minutes(mins as i64));
                                st.observer.proxy_url = Some(s.observer_url());
                            }
                            s.broadcast_snapshot().await;
                        });
                    }
                    "obs_stop" => {
                        let s = shared.clone();
                        rt.spawn(async move {
                            {
                                let mut st = s.state.write().await;
                                st.observer.active = false;
                                st.observer.mode = ObserverMode::PassiveLocal;
                                st.observer.expires_at = None;
                            }
                            s.broadcast_snapshot().await;
                        });
                    }
                    "test" => {
                        if platform::notifications_off() {
                            platform::open_notification_settings();
                        } else {
                            let mut toast = messages::sample(&dash_url);
                            toast.silent = !t.sound.is_checked();
                            let _ = platform::show(toast);
                        }
                    }
                    "login" => {
                        let wanted = t.login.is_checked();
                        if let Err(err) = platform::set_start_at_login(wanted) {
                            t.login.set_checked(!wanted);
                            let _ = platform::show(messages::problem(
                                "Could not change start at login",
                                err,
                            ));
                        }
                    }
                    "sound" | "alert_stuck" | "alert_rl" | "alert_done" | "prov_codex"
                    | "prov_claude" | "prov_antigravity" => {
                        let s = shared.clone();
                        let dir_c = dir.clone();
                        let sound = t.sound.is_checked();
                        let stuck = t.alert_stuck.is_checked();
                        let rl = t.alert_rl.is_checked();
                        let done = t.alert_done.is_checked();
                        let codex = t.prov_codex.is_checked();
                        let claude = t.prov_claude.is_checked();
                        let agy = t.prov_antigravity.is_checked();
                        rt.spawn(async move {
                            let mut st = s.state.write().await;
                            st.settings.sound = sound;
                            st.settings.alert_on_stuck = stuck;
                            st.settings.alert_on_rate_limit = rl;
                            st.settings.alert_on_complete = done;
                            st.settings.codex = codex;
                            st.settings.claude = claude;
                            st.settings.antigravity = agy;
                            let updated = st.settings.clone();
                            drop(st);
                            let mut cfg = s.config.write().await;
                            cfg.settings = updated;
                            let _ = store::save(&dir_c, &cfg);
                            drop(cfg);
                            s.broadcast_snapshot().await;
                        });
                    }
                    "quit" => *control_flow = ControlFlow::Exit,
                    _ => {}
                }
            }
            _ => {}
        }
    })
}

async fn poll_loop(
    shared: AppShared,
    tray_cb: Option<(
        tao::event_loop::EventLoopProxy<UiMsg>,
        Arc<std::sync::Mutex<TrayStatusSnapshot>>,
    )>,
) {
    let mut collectors = Collectors::new();
    let mut first_tick = true;
    loop {
        let (alerts, any_active, obs_active, lines) = {
            let mut s = shared.state.write().await;
            collectors.poll_all(&mut s);
            let now = Utc::now();
            let alerts = s.evaluate(now);
            let any_active = s.threads.values().any(|t| t.is_active);
            let obs_active = s.observer.active;
            let lines: Vec<(Provider, String)> = Provider::ALL
                .into_iter()
                .map(|p| {
                    let stuck = s
                        .threads
                        .values()
                        .filter(|t| t.provider == p && t.phase == ThreadPhase::Stuck)
                        .count();
                    let active = s
                        .threads
                        .values()
                        .filter(|t| t.provider == p && t.is_active)
                        .count();
                    let text = if stuck > 0 {
                        format!("{}: {} STUCK", p.name(), stuck)
                    } else if active > 0 {
                        format!("{}: {} active", p.name(), active)
                    } else {
                        format!("{}: idle", p.name())
                    };
                    (p, text)
                })
                .collect();
            (alerts, any_active, obs_active, lines)
        };

        if first_tick {
            first_tick = false;
            if tray_cb.is_some() {
                let mut toast = messages::welcome(&shared.dashboard_url());
                toast.silent = !shared.state.read().await.settings.sound;
                let _ = platform::show(toast);
            }
        } else if !alerts.is_empty() {
            shared.dispatch_alerts(&alerts).await;
        }

        shared.broadcast_snapshot().await;

        if let Some((proxy, holder)) = &tray_cb {
            if let Ok(mut guard) = holder.lock() {
                guard.lines = lines;
                guard.observer_active = obs_active;
                guard.notifications_off = platform::notifications_off();
            }
            let _ = proxy.send_event(UiMsg::Refresh);
        }

        let sleep_ms = if obs_active || any_active { 1500 } else { 5000 };
        tokio::time::sleep(Duration::from_millis(sleep_ms)).await;
    }
}

pub fn lock(dir: &Path) -> Result<Option<File>, String> {
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let file = File::create(dir.join("lock")).map_err(|e| e.to_string())?;
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(TryLockError::WouldBlock) => Ok(None),
        Err(TryLockError::Error(error)) => Err(error.to_string()),
    }
}

struct Tray {
    icon: TrayIcon,
    provider_rows: Vec<(Provider, MenuItem)>,
    obs_status: MenuItem,
    login: CheckMenuItem,
    sound: CheckMenuItem,
    alert_stuck: CheckMenuItem,
    alert_rl: CheckMenuItem,
    alert_done: CheckMenuItem,
    prov_codex: CheckMenuItem,
    prov_claude: CheckMenuItem,
    prov_antigravity: CheckMenuItem,
}

impl Tray {
    fn new(
        settings: &thread_bell_core::model::AlertSettings,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let provider_rows: Vec<(Provider, MenuItem)> = Provider::ALL
            .into_iter()
            .map(|p| {
                (
                    p,
                    MenuItem::with_id(format!("row_{}", p.slug()), p.name(), false, None),
                )
            })
            .collect();
        let obs_status = MenuItem::with_id("obs_status", "Observer off", false, None);
        let prov_codex = CheckMenuItem::with_id("prov_codex", "Codex", true, settings.codex, None);
        let prov_claude =
            CheckMenuItem::with_id("prov_claude", "Claude Code", true, settings.claude, None);
        let prov_antigravity = CheckMenuItem::with_id(
            "prov_antigravity",
            "Antigravity",
            true,
            settings.antigravity,
            None,
        );
        let alert_stuck = CheckMenuItem::with_id(
            "alert_stuck",
            "Stuck alerts",
            true,
            settings.alert_on_stuck,
            None,
        );
        let alert_rl = CheckMenuItem::with_id(
            "alert_rl",
            "Rate limits & errors",
            true,
            settings.alert_on_rate_limit,
            None,
        );
        let alert_done = CheckMenuItem::with_id(
            "alert_done",
            "Long turn completions",
            true,
            settings.alert_on_complete,
            None,
        );
        let sound = CheckMenuItem::with_id("sound", "Play a sound", true, settings.sound, None);
        let login = CheckMenuItem::with_id(
            "login",
            "Start at login",
            true,
            platform::starts_at_login(),
            None,
        );

        let notify_menu = Submenu::new("Notify me about", true);
        notify_menu.append_items(&[
            &prov_codex,
            &prov_claude,
            &prov_antigravity,
            &PredefinedMenuItem::separator(),
            &alert_stuck,
            &alert_rl,
            &alert_done,
        ])?;

        let obs_menu = Submenu::new("Wire observer", true);
        obs_menu.append_items(&[
            &MenuItem::with_id("obs5", "Start for 5 minutes", true, None),
            &MenuItem::with_id("obs15", "Start for 15 minutes", true, None),
            &MenuItem::with_id("obs_stop", "Stop observer", true, None),
        ])?;

        let menu = Menu::new();
        for (_, row) in &provider_rows {
            menu.append(row)?;
        }
        let items: [&dyn IsMenuItem; 10] = [
            &PredefinedMenuItem::separator(),
            &obs_status,
            &MenuItem::with_id("open", "Open dashboard", true, None),
            &obs_menu,
            &PredefinedMenuItem::separator(),
            &notify_menu,
            &sound,
            &login,
            &MenuItem::with_id("test", "Send a test alert", true, None),
            &MenuItem::with_id("quit", "Quit Thread Bell", true, None),
        ];
        menu.append_items(&items)?;

        let builder = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_tooltip("Thread Bell");
        #[cfg(target_os = "macos")]
        let builder = builder.with_icon_templated(tray_image()?);
        #[cfg(not(target_os = "macos"))]
        let builder = builder.with_icon(tray_image()?);
        let icon = builder.build()?;

        Ok(Self {
            icon,
            provider_rows,
            obs_status,
            login,
            sound,
            alert_stuck,
            alert_rl,
            alert_done,
            prov_codex,
            prov_claude,
            prov_antigravity,
        })
    }

    fn refresh(&self, snap: &TrayStatusSnapshot) {
        let mut tooltip = String::from("Thread Bell");
        for (p, item) in &self.provider_rows {
            if let Some((_, text)) = snap.lines.iter().find(|(lp, _)| lp == p) {
                item.set_text(text);
                tooltip.push('\n');
                tooltip.push_str(text);
            }
        }
        self.obs_status.set_text(if snap.notifications_off {
            "Notifications are off"
        } else if snap.observer_active {
            "Observer on"
        } else {
            "Observer off"
        });
        let _ = self.icon.set_tooltip(Some(tooltip));
    }
}

fn tray_image() -> Result<Icon, Box<dyn std::error::Error>> {
    let bytes: &[u8] = if cfg!(target_os = "macos") {
        include_bytes!("../assets/menubar.png")
    } else {
        include_bytes!("../assets/tray.png")
    };
    let mut reader = png::Decoder::new(std::io::Cursor::new(bytes)).read_info()?;
    let mut rgba = vec![0; reader.output_buffer_size().ok_or("icon too large")?];
    let info = reader.next_frame(&mut rgba)?;
    rgba.truncate(info.buffer_size());
    Ok(Icon::from_rgba(rgba, info.width, info.height)?)
}
