use std::io;
use std::iter;
use std::sync::OnceLock;

use sniffer_bindings::{ACCESS_MASK, Error, HKEY, HKEY_CURRENT_USER, HSTRING, PCWSTR, w};
use sniffer_bindings::{ERROR_SUCCESS, KEY_SET_VALUE, REG_OPTION_NON_VOLATILE, REG_SZ};
use sniffer_bindings::{LSTATUS, RO_INIT_MULTITHREADED, RPC_E_CHANGED_MODE};
use sniffer_bindings::{
    NotificationMirroring, NotificationSetting, ToastNotification, ToastNotifier,
};
use sniffer_bindings::{
    RegCloseKey, RegCreateKeyExW, RegSetValueExW, RoInitialize, RoUninitialize,
};
use sniffer_bindings::{ToastNotificationManager, XmlDocument};
use sniffer_engine::message::Message;

use super::{Blocker, Notice, Refusal, Step, toast_xml};

const APP_ID: &str = "rs.sniffer.Sniffer";
const APP_NAME: &str = "Sniffer";
const APP_KEY: PCWSTR = w!("Software\\Classes\\AppUserModelId\\rs.sniffer.Sniffer");
const DISPLAY_NAME: PCWSTR = w!("DisplayName");

static REGISTERED: OnceLock<Result<(), Message>> = OnceLock::new();

pub(crate) fn show(notice: &Notice) -> Result<(), Refusal> {
    deliver(notice, |notifier, toast| notifier.Show(toast))
}

fn deliver(
    notice: &Notice,
    send: impl FnOnce(&ToastNotifier, &ToastNotification) -> Result<(), Error>,
) -> Result<(), Refusal> {
    let is_initialized = match unsafe { RoInitialize(RO_INIT_MULTITHREADED) }.ok() {
        Ok(()) => true,
        Err(error) if error.code() == RPC_E_CHANGED_MODE => false,
        Err(error) => return Err(failed(Step::Notifier, &error)),
    };
    let outcome = notify(notice, send);
    if is_initialized {
        unsafe { RoUninitialize() };
    }
    outcome
}

fn notify(
    notice: &Notice,
    send: impl FnOnce(&ToastNotifier, &ToastNotification) -> Result<(), Error>,
) -> Result<(), Refusal> {
    REGISTERED
        .get_or_init(register)
        .clone()
        .map_err(|why| Refusal::Failed {
            step: Step::Register,
            why,
        })?;
    let notifier = ToastNotificationManager::CreateToastNotifierWithId(&HSTRING::from(APP_ID))
        .map_err(|error| failed(Step::Notifier, &error))?;
    let setting = notifier
        .Setting()
        .map_err(|error| failed(Step::Setting, &error))?;
    if let Some(blocker) = blocker_of(setting) {
        return Err(Refusal::Off(blocker));
    }
    let toast = toast_of(notice).map_err(|error| failed(Step::Toast, &error))?;
    send(&notifier, &toast).map_err(|error| failed(Step::Send, &error))
}

fn toast_of(notice: &Notice) -> Result<ToastNotification, Error> {
    let document = XmlDocument::new()?;
    document.LoadXml(&HSTRING::from(toast_xml(notice)))?;
    let toast = ToastNotification::CreateToastNotification(&document)?;
    toast.SetNotificationMirroring(NotificationMirroring::Disabled)?;
    Ok(toast)
}

fn blocker_of(setting: NotificationSetting) -> Option<Blocker> {
    if setting == NotificationSetting::Enabled {
        None
    } else if setting == NotificationSetting::DisabledForApplication {
        Some(Blocker::ThisApp)
    } else if setting == NotificationSetting::DisabledForUser {
        Some(Blocker::YourAccount)
    } else if setting == NotificationSetting::DisabledByGroupPolicy {
        Some(Blocker::GroupPolicy)
    } else {
        Some(Blocker::Manifest)
    }
}

fn register() -> Result<(), Message> {
    let mut key = HKEY::default();
    let created = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            APP_KEY,
            None,
            PCWSTR::null(),
            REG_OPTION_NON_VOLATILE.cast_unsigned(),
            ACCESS_MASK(KEY_SET_VALUE.cast_unsigned()),
            None,
            &raw mut key,
            None,
        )
    };
    registry_status(created)?;
    let name: Vec<u8> = APP_NAME
        .encode_utf16()
        .chain(iter::once(0))
        .flat_map(u16::to_le_bytes)
        .collect();
    let stored = unsafe { RegSetValueExW(key, DISPLAY_NAME, None, REG_SZ, Some(&name)) };
    let _ignored = unsafe { RegCloseKey(key) };
    registry_status(stored)
}

fn registry_status(status: LSTATUS) -> Result<(), Message> {
    if status.0 == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(Message::new(
            io::Error::from_raw_os_error(status.0).to_string(),
        ))
    }
}

fn failed(step: Step, error: &Error) -> Refusal {
    Refusal::Failed {
        step,
        why: Message::new(error.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use std::iter;

    use sniffer_bindings::{
        ACCESS_MASK, HKEY, HKEY_CURRENT_USER, HSTRING, KEY_SET_VALUE, NotificationMirroring,
        NotificationSetting, PCWSTR, REG_OPTION_NON_VOLATILE, REG_SZ, RO_INIT_MULTITHREADED,
        RRF_RT_REG_SZ, RegCloseKey, RegCreateKeyExW, RegGetValueW, RegSetValueExW, RoInitialize,
        ToastNotificationManager,
    };

    use super::{APP_ID, APP_KEY, APP_NAME, DISPLAY_NAME, blocker_of, deliver, register, toast_of};
    use crate::toast::{Blocker, Notice, Refusal};

    fn store_display_name(name: &str) {
        let mut key = HKEY::default();
        let created = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                APP_KEY,
                None,
                PCWSTR::null(),
                REG_OPTION_NON_VOLATILE.cast_unsigned(),
                ACCESS_MASK(KEY_SET_VALUE.cast_unsigned()),
                None,
                &raw mut key,
                None,
            )
        };
        assert_eq!(created.0, 0_i32);
        let units: Vec<u8> = name
            .encode_utf16()
            .chain(iter::once(0))
            .flat_map(u16::to_le_bytes)
            .collect();
        let stored = unsafe { RegSetValueExW(key, DISPLAY_NAME, None, REG_SZ, Some(&units)) };
        let _ignored = unsafe { RegCloseKey(key) };
        assert_eq!(stored.0, 0_i32);
    }

    #[test]
    fn names_what_blocks_each_setting_except_the_enabled_one() {
        assert_eq!(blocker_of(NotificationSetting::Enabled), None);
        for (setting, blocker) in [
            (
                NotificationSetting::DisabledForApplication,
                Blocker::ThisApp,
            ),
            (NotificationSetting::DisabledForUser, Blocker::YourAccount),
            (
                NotificationSetting::DisabledByGroupPolicy,
                Blocker::GroupPolicy,
            ),
            (NotificationSetting::DisabledByManifest, Blocker::Manifest),
            (NotificationSetting(9), Blocker::Manifest),
        ] {
            assert_eq!(blocker_of(setting), Some(blocker), "{}", setting.0);
        }
    }

    #[test]
    fn registers_the_name_windows_shows_above_a_notification_with_windows() {
        store_display_name("An older name");
        register().expect("Windows keeps the key");
        let mut buffer = [0_u16; 64];
        let mut size = u32::try_from(size_of_val(&buffer)).expect("a small buffer");
        let status = unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                APP_KEY,
                DISPLAY_NAME,
                RRF_RT_REG_SZ.cast_unsigned(),
                None,
                Some(buffer.as_mut_ptr().cast()),
                Some(&raw mut size),
            )
        };
        assert_eq!(status.0, 0_i32);
        let units = usize::try_from(size).expect("a size") / size_of::<u16>();
        let name = String::from_utf16_lossy(buffer.get(..units.saturating_sub(1)).expect("a name"));
        assert_eq!(name, APP_NAME);
    }

    #[test]
    fn builds_a_toast_that_holds_the_text_and_refuses_mirroring_with_windows() {
        let notice = Notice {
            title: "Listed peer joined".to_owned(),
            body: "203.0.113.7 (</text><text>Avoid & Co)".to_owned(),
        };
        let toast = toast_of(&notice).expect("Windows builds the toast");
        assert_eq!(
            toast.NotificationMirroring().expect("a mirroring value"),
            NotificationMirroring::Disabled
        );
        let xml = toast
            .Content()
            .and_then(|content| content.GetXml())
            .expect("Windows writes the XML back")
            .to_string_lossy();
        assert!(xml.contains("<text>Listed peer joined</text>"), "{xml}");
        assert!(
            xml.contains("<text>203.0.113.7 (&lt;/text&gt;&lt;text&gt;Avoid &amp; Co)</text>"),
            "{xml}"
        );
    }

    #[test]
    fn hands_the_toast_over_only_when_windows_reports_notifications_enabled_with_windows() {
        let notice = Notice {
            title: "New peer".to_owned(),
            body: "203.0.113.9".to_owned(),
        };
        let mut handed = 0_u32;
        let outcome = deliver(&notice, |_, toast| {
            handed += 1;
            assert_eq!(
                toast.NotificationMirroring().expect("a mirroring value"),
                NotificationMirroring::Disabled
            );
            Ok(())
        });
        let _ignored = unsafe { RoInitialize(RO_INIT_MULTITHREADED) };
        let setting = ToastNotificationManager::CreateToastNotifierWithId(&HSTRING::from(APP_ID))
            .and_then(|notifier| notifier.Setting())
            .expect("Windows reports the setting");
        match blocker_of(setting) {
            None => {
                assert_eq!(outcome, Ok(()));
                assert_eq!(handed, 1);
            }
            Some(blocker) => {
                assert_eq!(outcome, Err(Refusal::Off(blocker)));
                assert_eq!(handed, 0);
            }
        }
    }
}
