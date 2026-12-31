use std::path::{Path, PathBuf};
use thread_bell_core::messages::Toast;
use windows::{
    ApplicationModel::{Package, StartupTask, StartupTaskState},
    Data::Xml::Dom::XmlDocument,
    UI::Notifications::{
        NotificationSetting, ToastNotification, ToastNotificationManager, ToastNotifier,
    },
    Win32::{
        System::Console::{ATTACH_PARENT_PROCESS, AttachConsole},
        UI::{
            Shell::ShellExecuteW,
            WindowsAndMessaging::{MB_ICONINFORMATION, MessageBoxW, SW_SHOWNORMAL},
        },
    },
    core::{HSTRING, w},
};
use windows_registry::CURRENT_USER;

const APP_ID: &str = "ThreadBell.App";
const APP_KEY: &str = r"Software\Classes\AppUserModelId\ThreadBell.App";
const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const RUN_VALUE: &str = "Thread Bell";
const STARTUP_SWITCHES: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";
const STARTUP_TASK: &str = "ThreadBell";
const STARTUP_HINT: &str = "Turn on Thread Bell in Settings > Apps > Startup.";

type Result<T> = std::result::Result<T, String>;

fn text(error: impl std::fmt::Display) -> String {
    error.to_string()
}

fn packaged() -> bool {
    Package::Current().is_ok()
}

pub fn data_dir() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA").map(|dir| PathBuf::from(dir).join("Thread Bell"))
}

pub fn attach_console() {
    let _ = unsafe { AttachConsole(ATTACH_PARENT_PROCESS) };
}

pub fn register_app(data_dir: &Path) -> Result<()> {
    if packaged() {
        return Ok(());
    }
    let icon = write_icon(data_dir);
    let key = CURRENT_USER.create(APP_KEY).map_err(text)?;
    key.set_string("DisplayName", "Thread Bell").map_err(text)?;
    key.set_string("IconUri", icon.to_string_lossy().as_ref())
        .map_err(text)
}

fn write_icon(data_dir: &Path) -> PathBuf {
    let icon = data_dir.join("icon.png");
    let image = include_bytes!("../../assets/icon-256.png");
    if std::fs::read(&icon).ok().as_deref() != Some(image)
        && let Err(error) = std::fs::write(&icon, image)
    {
        eprintln!("cannot write {}: {error}", icon.display());
    }
    icon
}

pub fn unregister_app() {
    let _ = CURRENT_USER.remove_tree(APP_KEY);
}

pub fn show(toast: Toast) -> Result<()> {
    let document = XmlDocument::new().map_err(text)?;
    document
        .LoadXml(&HSTRING::from(toast_xml(&toast)))
        .map_err(text)?;
    let notification = ToastNotification::CreateToastNotification(&document).map_err(text)?;
    notification
        .SetTag(&HSTRING::from(toast.tag))
        .map_err(text)?;
    notifier()?.Show(&notification).map_err(text)?;
    if notifications_off() {
        return Err("notifications are turned off in Windows Settings".into());
    }
    Ok(())
}

fn notifier() -> Result<ToastNotifier> {
    if packaged() {
        ToastNotificationManager::CreateToastNotifier()
    } else {
        ToastNotificationManager::CreateToastNotifierWithId(&HSTRING::from(APP_ID))
    }
    .map_err(text)
}

pub fn notifications_off() -> bool {
    matches!(
        notifier().map(|notifier| notifier.Setting()),
        Ok(Ok(NotificationSetting::DisabledForApplication
            | NotificationSetting::DisabledForUser
            | NotificationSetting::DisabledByGroupPolicy))
    )
}

pub fn open_notification_settings() {
    open_url("ms-settings:notifications");
}

#[allow(dead_code)]
pub fn alert(message: &str) {
    let message = HSTRING::from(message);
    unsafe { MessageBoxW(None, &message, w!("Thread Bell"), MB_ICONINFORMATION) };
}

pub fn finish() -> Result<()> {
    std::thread::sleep(std::time::Duration::from_secs(1));
    Ok(())
}

fn toast_xml(toast: &Toast) -> String {
    let (launch, action) = match &toast.url {
        Some(url) => {
            let url = escape(url);
            (
                format!(r#" activationType="protocol" launch="{url}""#),
                format!(
                    r#"<actions><action content="Open dashboard" activationType="protocol" arguments="{url}"/></actions>"#
                ),
            )
        }
        None => (String::new(), String::new()),
    };
    let audio = if toast.silent {
        r#"<audio silent="true"/>"#
    } else {
        ""
    };
    format!(
        r#"<toast{launch}><visual><binding template="ToastGeneric"><text>{}</text><text>{}</text><text placement="attribution">{}</text></binding></visual>{action}{audio}</toast>"#,
        escape(&toast.title),
        escape(&toast.body),
        escape(&toast.footer),
    )
}

fn escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\n' => out.push('\n'),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

pub fn open_url(url: &str) {
    unsafe {
        ShellExecuteW(
            None,
            w!("open"),
            &HSTRING::from(url),
            None,
            None,
            SW_SHOWNORMAL,
        )
    };
}

fn run_command() -> Result<String> {
    Ok(format!(
        "\"{}\"",
        std::env::current_exe().map_err(text)?.display()
    ))
}

fn startup_task(change: Option<bool>) -> Result<StartupTaskState> {
    std::thread::spawn(move || {
        let task = StartupTask::GetAsync(&HSTRING::from(STARTUP_TASK))?.join()?;
        match change {
            Some(true) => task.RequestEnableAsync()?.join(),
            Some(false) => task.Disable().and_then(|()| task.State()),
            None => task.State(),
        }
    })
    .join()
    .map_err(|_| "the startup task could not be read".to_owned())?
    .map_err(|e: windows::core::Error| e.to_string())
}

pub fn starts_at_login() -> bool {
    if packaged() {
        let state = startup_task(None);
        return matches!(
            state,
            Ok(StartupTaskState::Enabled | StartupTaskState::EnabledByPolicy)
        );
    }
    matches!((startup_entry(), run_command()), (Some(entry), Ok(ours)) if entry == ours)
        && !turned_off_in_windows()
}

fn startup_entry() -> Option<String> {
    CURRENT_USER
        .open(RUN_KEY)
        .and_then(|key| key.get_string(RUN_VALUE))
        .ok()
}

fn turned_off_in_windows() -> bool {
    CURRENT_USER
        .open(STARTUP_SWITCHES)
        .and_then(|key| key.get_value(RUN_VALUE))
        .is_ok_and(|value| value.first().is_some_and(|first| first % 2 == 1))
}

pub fn repair_start_at_login() {
    let gone = |entry: String| !Path::new(entry.trim_matches('"')).exists();
    if !packaged()
        && startup_entry().is_some_and(gone)
        && let Err(error) = write_startup_entry()
    {
        eprintln!("cannot repair start at login: {error}");
    }
}

fn write_startup_entry() -> Result<()> {
    let key = CURRENT_USER.create(RUN_KEY).map_err(text)?;
    key.set_string(RUN_VALUE, run_command()?).map_err(text)
}

pub fn set_start_at_login(enabled: bool) -> Result<()> {
    if packaged() {
        return match (enabled, startup_task(Some(enabled))?) {
            (true, StartupTaskState::Enabled | StartupTaskState::EnabledByPolicy) => Ok(()),
            (true, _) => Err(STARTUP_HINT.into()),
            (false, _) => Ok(()),
        };
    }
    if enabled {
        write_startup_entry()?;
        return if turned_off_in_windows() {
            Err(STARTUP_HINT.into())
        } else {
            Ok(())
        };
    }
    let key = CURRENT_USER.create(RUN_KEY).map_err(text)?;
    if key.get_string(RUN_VALUE).is_ok() {
        key.remove_value(RUN_VALUE).map_err(text)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toast_xml_escapes_control_and_markup() {
        let toast = Toast {
            title: "Codex <may> be & \"stuck\"".into(),
            body: "</text><action/>\u{0}\nline 2".into(),
            footer: "Thread Bell".into(),
            url: Some("http://127.0.0.1:17840?thread=abc&x=1".into()),
            tag: "codex-stuck",
            silent: true,
        };
        let xml = toast_xml(&toast);
        let doc = roxmltree::Document::parse(&xml).unwrap();
        let texts: Vec<_> = doc
            .descendants()
            .filter(|n| n.has_tag_name("text"))
            .map(|n| n.text().unwrap())
            .collect();
        assert_eq!(texts.len(), 3);
        XmlDocument::new()
            .unwrap()
            .LoadXml(&HSTRING::from(xml))
            .unwrap();
    }
}
