use std::path::PathBuf;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::*;

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
pub use macos::*;

#[cfg(not(any(windows, target_os = "macos")))]
mod unix_stub {
    use std::path::{Path, PathBuf};
    use thread_bell_core::messages::Toast;

    pub fn data_dir() -> Option<PathBuf> {
        std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))
            .map(|d| d.join("thread-bell"))
    }
    pub fn attach_console() {}
    pub fn register_app(_data_dir: &Path) -> Result<(), String> {
        Ok(())
    }
    pub fn unregister_app() {}
    pub fn show(toast: Toast) -> Result<(), String> {
        eprintln!("[ALERT] {} — {}", toast.title, toast.body);
        Ok(())
    }
    pub fn notifications_off() -> bool {
        false
    }
    pub fn open_notification_settings() {}
    pub fn alert(message: &str) {
        eprintln!("{message}");
    }
    pub fn finish() -> Result<(), String> {
        Ok(())
    }
    pub fn open_url(url: &str) {
        eprintln!("Open: {url}");
    }
    pub fn starts_at_login() -> bool {
        false
    }
    pub fn repair_start_at_login() {}
    pub fn set_start_at_login(_enabled: bool) -> Result<(), String> {
        Ok(())
    }
}
#[cfg(not(any(windows, target_os = "macos")))]
pub use unix_stub::*;

pub fn home_dir() -> Option<PathBuf> {
    std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
}

pub fn codex_dir() -> Option<PathBuf> {
    std::env::var_os("CODEX_HOME")
        .map(PathBuf::from)
        .or_else(|| home_dir().map(|h| h.join(".codex")))
}

pub fn claude_dir() -> Option<PathBuf> {
    std::env::var_os("CLAUDE_CONFIG_DIR")
        .map(PathBuf::from)
        .or_else(|| home_dir().map(|h| h.join(".claude")))
}

pub fn antigravity_dir() -> Option<PathBuf> {
    home_dir().map(|h| h.join(".gemini").join("antigravity"))
}

pub fn hostname() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "localhost".into())
}
