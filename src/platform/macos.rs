use block2::{DynBlock, RcBlock};
use objc2::rc::{Retained, autoreleasepool};
use objc2::runtime::{Bool, NSObject, NSObjectProtocol, ProtocolObject};
use objc2::{AnyThread, define_class, msg_send};
use objc2_app_kit::NSWorkspace;
use objc2_foundation::{NSBundle, NSDictionary, NSError, NSString, NSURL};
use objc2_service_management::{SMAppService, SMAppServiceStatus};
use objc2_user_notifications::{
    UNAuthorizationOptions, UNAuthorizationStatus, UNMutableNotificationContent, UNNotification,
    UNNotificationPresentationOptions, UNNotificationRequest, UNNotificationResponse,
    UNNotificationSettings, UNNotificationSound, UNUserNotificationCenter,
    UNUserNotificationCenterDelegate,
};
use std::path::{Path, PathBuf};
use std::ptr::NonNull;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, mpsc};
use std::time::{Duration, Instant};
use thread_bell_core::messages::Toast;

type Result<T> = std::result::Result<T, String>;

static WAITING: Mutex<Option<Vec<Toast>>> = Mutex::new(None);
static UNFINISHED: AtomicUsize = AtomicUsize::new(0);
const URL_KEY: &str = "url";

pub fn data_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .map(|h| h.join("Library/Application Support/Thread Bell"))
}

pub fn attach_console() {}

fn bundled() -> bool {
    NSBundle::mainBundle().bundleIdentifier().is_some()
}

define_class!(
    #[unsafe(super(NSObject))]
    #[name = "ThreadBellNotificationDelegate"]
    struct Delegate;

    unsafe impl NSObjectProtocol for Delegate {}

    unsafe impl UNUserNotificationCenterDelegate for Delegate {
        #[unsafe(method(userNotificationCenter:willPresentNotification:withCompletionHandler:))]
        fn will_present(
            &self,
            _center: &UNUserNotificationCenter,
            _notification: &UNNotification,
            done: &DynBlock<dyn Fn(UNNotificationPresentationOptions)>,
        ) {
            done.call((UNNotificationPresentationOptions::Banner
                | UNNotificationPresentationOptions::List
                | UNNotificationPresentationOptions::Sound,));
        }

        #[unsafe(method(userNotificationCenter:didReceiveNotificationResponse:withCompletionHandler:))]
        fn did_receive(
            &self,
            _center: &UNUserNotificationCenter,
            response: &UNNotificationResponse,
            done: &DynBlock<dyn Fn()>,
        ) {
            let info = response.notification().request().content().userInfo();
            let url = info.objectForKey(&NSString::from_str(URL_KEY));
            let url = url
                .and_then(|url| url.downcast::<NSString>().ok())
                .map(|url| url.to_string());
            if let Some(url) = url.filter(|u| u.starts_with("http://") || u.starts_with("https://"))
            {
                open_url(&url);
            }
            done.call(());
        }
    }
);

pub fn register_app(_data_dir: &Path) -> Result<()> {
    if !bundled() {
        return Ok(());
    }
    let center = UNUserNotificationCenter::currentNotificationCenter();
    let delegate: Retained<Delegate> = unsafe { msg_send![Delegate::alloc(), init] };
    center.setDelegate(Some(ProtocolObject::from_ref(&*delegate)));
    std::mem::forget(delegate);

    *WAITING.lock().unwrap() = Some(Vec::new());
    let answered = RcBlock::new(|_granted: Bool, _error: *mut NSError| {
        send_held();
    });
    center.requestAuthorizationWithOptions_completionHandler(
        UNAuthorizationOptions::Alert | UNAuthorizationOptions::Sound,
        &answered,
    );
    Ok(())
}

pub fn unregister_app() {}

fn send_held() {
    let held = WAITING.lock().unwrap().take();
    held.into_iter().flatten().for_each(send);
}

pub fn show(toast: Toast) -> Result<()> {
    if !bundled() {
        return Err("macOS shows notifications only for the packaged Thread Bell.app".into());
    }
    UNFINISHED.fetch_add(1, Ordering::SeqCst);
    if let Some(waiting) = WAITING.lock().unwrap().as_mut() {
        waiting.push(toast);
        return Ok(());
    }
    send(toast);
    Ok(())
}

pub fn finish() -> Result<()> {
    let start = Instant::now();
    while UNFINISHED.load(Ordering::SeqCst) > 0 {
        if start.elapsed() > Duration::from_secs(60) {
            return Err("macOS is still waiting for notification permission".into());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Ok(())
}

pub fn notifications_off() -> bool {
    if !bundled() {
        return false;
    }
    let (answer, status) = mpsc::channel();
    let with_settings = RcBlock::new(move |settings: NonNull<UNNotificationSettings>| {
        let _ = answer.send(unsafe { settings.as_ref() }.authorizationStatus());
    });
    autoreleasepool(|_| {
        UNUserNotificationCenter::currentNotificationCenter()
            .getNotificationSettingsWithCompletionHandler(&with_settings);
    });
    let status = status.recv_timeout(Duration::from_secs(2));
    if status == Ok(UNAuthorizationStatus::Authorized) {
        send_held();
    }
    matches!(
        status,
        Ok(UNAuthorizationStatus::Denied | UNAuthorizationStatus::NotDetermined)
    )
}

pub fn open_notification_settings() {
    open_url("x-apple.systempreferences:com.apple.Notifications-Settings.extension");
}

#[allow(dead_code)]
pub fn alert(_message: &str) {}

fn send(toast: Toast) {
    let with_settings = RcBlock::new(move |settings: NonNull<UNNotificationSettings>| {
        let status = unsafe { settings.as_ref() }.authorizationStatus();
        if status == UNAuthorizationStatus::Denied {
            UNFINISHED.fetch_sub(1, Ordering::SeqCst);
            return;
        }
        deliver(&toast);
    });
    UNUserNotificationCenter::currentNotificationCenter()
        .getNotificationSettingsWithCompletionHandler(&with_settings);
}

fn deliver(toast: &Toast) {
    let content = UNMutableNotificationContent::new();
    content.setTitle(&NSString::from_str(&toast.title));
    content.setBody(&NSString::from_str(&format!(
        "{}\n{}",
        toast.body, toast.footer
    )));
    if !toast.silent {
        content.setSound(Some(&UNNotificationSound::defaultSound()));
    }
    if let Some(url) = &toast.url {
        let info = NSDictionary::from_slices(
            &[&*NSString::from_str(URL_KEY)],
            &[&*NSString::from_str(url)],
        );
        unsafe { content.setUserInfo(info.cast_unchecked()) };
    }
    let request = UNNotificationRequest::requestWithIdentifier_content_trigger(
        &NSString::from_str(toast.tag),
        &content,
        None,
    );
    let added = RcBlock::new(move |_error: *mut NSError| {
        UNFINISHED.fetch_sub(1, Ordering::SeqCst);
    });
    UNUserNotificationCenter::currentNotificationCenter()
        .addNotificationRequest_withCompletionHandler(&request, Some(&added));
}

pub fn open_url(url: &str) {
    if let Some(url) = NSURL::URLWithString(&NSString::from_str(url)) {
        NSWorkspace::sharedWorkspace().openURL(&url);
    }
}

fn login_item() -> Result<Retained<SMAppService>> {
    if !bundled() {
        return Err("only the packaged Thread Bell.app can start at login".into());
    }
    Ok(unsafe { SMAppService::mainAppService() })
}

pub fn repair_start_at_login() {}

pub fn starts_at_login() -> bool {
    login_item().is_ok_and(|item| unsafe { item.status() } == SMAppServiceStatus::Enabled)
}

pub fn set_start_at_login(enabled: bool) -> Result<()> {
    if !enabled && !starts_at_login() {
        return Ok(());
    }
    let item = login_item()?;
    let result = unsafe {
        if enabled {
            item.registerAndReturnError()
        } else {
            item.unregisterAndReturnError()
        }
    };
    result.map_err(|e| e.localizedDescription().to_string())?;
    if enabled && !starts_at_login() {
        return Err("Allow Thread Bell in System Settings > General > Login Items.".into());
    }
    Ok(())
}
