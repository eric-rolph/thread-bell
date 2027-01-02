#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod collectors;
mod log_rotate;
mod observer;
mod platform;
mod server;
mod store;

use thread_bell_core::messages;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if !args.is_empty() {
        platform::attach_console();
    }

    let mut serve = false;
    let mut check = false;
    let mut audit = false;
    let mut pulse = false;
    let mut xray = false;
    let mut logs = false;
    let mut doctor = false;
    let mut test_notif = false;
    let mut uninstall = false;
    let mut version = false;
    let mut bind_lan = false;
    let mut no_notifications = false;
    let mut port: u16 = 17840;
    let mut observer_port: u16 = 17842;
    let mut data_dir_override: Option<std::path::PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--serve" => serve = true,
            "--check" => check = true,
            "--audit" => audit = true,
            "--pulse" => pulse = true,
            "--xray" => xray = true,
            "--logs" => logs = true,
            "--doctor" => doctor = true,
            "--test-notification" => test_notif = true,
            "--uninstall" => uninstall = true,
            "--version" => version = true,
            "--bind-lan" => bind_lan = true,
            "--no-notifications" => no_notifications = true,
            "--data-dir" => {
                i += 1;
                if let Some(p) = args.get(i) {
                    data_dir_override = Some(std::path::PathBuf::from(p));
                }
            }
            "--port" => {
                i += 1;
                if let Some(p) = args.get(i).and_then(|s| s.parse().ok()) {
                    port = p;
                }
            }
            "--observer-port" => {
                i += 1;
                if let Some(p) = args.get(i).and_then(|s| s.parse().ok()) {
                    observer_port = p;
                }
            }
            "--help" | "-h" => {
                println!(
                    "Thread Bell {}\n\
                     Real-time backend thread metadata tracker & stuck-turn alerts\n\n\
                     Options:\n\
                       --serve              Run headless server + observer proxy (no tray)\n\
                       --check              Scan local Codex/Claude/Antigravity threads once\n\
                       --audit              Run read-only local forensic privacy & beacon audit\n\
                       --pulse              Fetch live global model status & API edge probes (NerfCheck)\n\
                       --xray               4-layer hidden context, ASAR archive & interference X-Ray\n\
                       --logs               Show rotating alert log status & recent alert evidence\n\
                       --doctor             Check local sources, archives, privacy & health score\n\
                       --data-dir <PATH>    Override state/settings/logs directory\n\
                       --port <N>           Dashboard/API port (default 17840)\n\
                       --observer-port <N>  Wire Observer proxy port (default 17842)\n\
                       --bind-lan           Bind 0.0.0.0 for iOS/Android pairing\n\
                       --no-notifications   Suppress OS toast notifications (useful for QA/headless)\n\
                       --test-notification  Show a sample OS notification\n\
                       --uninstall          Remove settings and OS registration\n\
                       --version            Print version",
                    env!("CARGO_PKG_VERSION")
                );
                return;
            }
            other => {
                eprintln!("unknown option: {other}");
                std::process::exit(2);
            }
        }
        i += 1;
    }

    if version {
        println!("thread-bell {}", env!("CARGO_PKG_VERSION"));
        return;
    }

    let Some(dir) = data_dir_override.or_else(platform::data_dir) else {
        eprintln!("cannot determine data directory");
        std::process::exit(1);
    };

    let result = if doctor {
        app::run_doctor_cli(&dir, port, observer_port)
    } else if audit {
        app::run_audit_cli()
    } else if pulse {
        app::run_pulse_cli()
    } else if xray {
        app::run_xray_cli()
    } else if logs {
        app::run_logs_cli(&dir)
    } else if check {
        app::run_check_cli()
    } else if test_notif {
        let _ = platform::register_app(&dir);
        platform::show(messages::sample(&format!("http://127.0.0.1:{port}")))
            .and_then(|()| platform::finish())
    } else if uninstall {
        let _ = platform::set_start_at_login(false);
        platform::unregister_app();
        let _ = std::fs::remove_dir_all(&dir);
        println!("Thread Bell settings and registration removed.");
        Ok(())
    } else if serve {
        app::run_headless(dir, port, observer_port, bind_lan, no_notifications)
    } else {
        app::run_tray(dir, port, observer_port, bind_lan, no_notifications)
    };

    if let Err(err) = result {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}
