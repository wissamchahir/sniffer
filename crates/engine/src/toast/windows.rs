use std::cell::RefCell;
use std::iter;
use std::ptr;
use std::sync::OnceLock;

use crate::apartment;
use crate::message::Message;
use sniffer_bindings::LSTATUS;
use sniffer_bindings::{ERROR_SUCCESS, KEY_SET_VALUE, REG_OPTION_NON_VOLATILE, REG_SZ};
use sniffer_bindings::{Error, EventRevoker, HKEY_CURRENT_USER, HSTRING, PCWSTR, w};
use sniffer_bindings::{
    NotificationMirroring, NotificationSetting, ToastNotification, ToastNotifier,
};
use sniffer_bindings::{RegCloseKey, RegCreateKeyExW, RegSetValueExW};
use sniffer_bindings::{ToastNotificationManager, XmlDocument};

use super::{APP_ID, APP_NAME, Audio, Blocker, Listening, Notice, Refusal, Step, activate, xml};

const APP_KEY: PCWSTR = w!("Software\\Classes\\AppUserModelId\\rs.sniffer.Sniffer");
const DISPLAY_NAME: PCWSTR = w!("DisplayName");

static REGISTERED: OnceLock<Result<(), Message>> = OnceLock::new();

thread_local! {
    static LISTENING: RefCell<Listening<EventRevoker>> = const { RefCell::new(Listening::new()) };
}

pub fn show(notice: &Notice) -> Result<(), Refusal> {
    deliver(notice, Audio::System, |notifier, toast| {
        notifier.Show(toast)
    })
}

pub fn show_opening(notice: &Notice, tag: &str) -> Result<(), Refusal> {
    let opened = tag.to_owned();
    deliver(notice, Audio::Silent, move |notifier, toast| {
        let revoker = toast.Activated(move |_, _| activate(opened.clone()))?;
        LISTENING.with_borrow_mut(|listening| listening.keep(revoker));
        notifier.Show(toast)
    })
}

fn deliver(
    notice: &Notice,
    audio: Audio,
    send: impl FnOnce(&ToastNotifier, &ToastNotification) -> Result<(), Error>,
) -> Result<(), Refusal> {
    apartment::keep().map_err(|why| Refusal::Failed {
        step: Step::Notifier,
        why,
    })?;
    notify(notice, audio, send)
}

fn notify(
    notice: &Notice,
    audio: Audio,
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
    let toast = toast_of(notice, audio).map_err(|error| failed(Step::Toast, &error))?;
    send(&notifier, &toast).map_err(|error| failed(Step::Send, &error))
}

fn toast_of(notice: &Notice, audio: Audio) -> Result<ToastNotification, Error> {
    let document = XmlDocument::new()?;
    document.LoadXml(&HSTRING::from(xml(notice, audio)))?;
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
    let mut key = ptr::null_mut();
    let created = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            APP_KEY,
            None,
            PCWSTR::null(),
            REG_OPTION_NON_VOLATILE.cast_unsigned(),
            KEY_SET_VALUE.cast_unsigned(),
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
    let stored = unsafe {
        RegSetValueExW(
            key,
            DISPLAY_NAME,
            None,
            REG_SZ,
            Some(name.as_ptr()),
            u32::try_from(name.len()).unwrap_or(u32::MAX),
        )
    };
    let _ignored = unsafe { RegCloseKey(key) };
    registry_status(stored)
}

fn registry_status(status: LSTATUS) -> Result<(), Message> {
    if status == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(Message::Code(status))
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
    use std::ptr;

    use sniffer_bindings::{
        HKEY_CURRENT_USER, HSTRING, KEY_SET_VALUE, NotificationMirroring, NotificationSetting,
        PCWSTR, REG_OPTION_NON_VOLATILE, REG_SZ, RRF_RT_REG_SZ, RegCloseKey, RegCreateKeyExW,
        RegGetValueW, RegSetValueExW, ToastNotificationManager,
    };

    use super::{
        APP_ID, APP_KEY, APP_NAME, DISPLAY_NAME, blocker_of, deliver, failed, register, toast_of,
    };
    use crate::toast::{Audio, Blocker, Notice, Refusal, Step};

    fn store_display_name(name: &str) {
        let mut key = ptr::null_mut();
        let created = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                APP_KEY,
                None,
                PCWSTR::null(),
                REG_OPTION_NON_VOLATILE.cast_unsigned(),
                KEY_SET_VALUE.cast_unsigned(),
                None,
                &raw mut key,
                None,
            )
        };
        assert_eq!(created, 0_i32);
        let units: Vec<u8> = name
            .encode_utf16()
            .chain(iter::once(0))
            .flat_map(u16::to_le_bytes)
            .collect();
        let stored = unsafe {
            RegSetValueExW(
                key,
                DISPLAY_NAME,
                None,
                REG_SZ,
                Some(units.as_ptr()),
                u32::try_from(units.len()).unwrap_or(u32::MAX),
            )
        };
        let _ignored = unsafe { RegCloseKey(key) };
        assert_eq!(stored, 0_i32);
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
        assert_eq!(status, 0_i32);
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
        let toast = toast_of(&notice, Audio::Silent).expect("Windows builds the toast");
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
        assert!(xml.contains("<audio silent=\"true\"/>"), "{xml}");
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
        let outcome = deliver(&notice, Audio::System, |_, toast| {
            handed += 1;
            assert_eq!(
                toast.NotificationMirroring().expect("a mirroring value"),
                NotificationMirroring::Disabled
            );
            Ok(())
        });
        let expected =
            match ToastNotificationManager::CreateToastNotifierWithId(&HSTRING::from(APP_ID)) {
                Err(error) => Err(failed(Step::Notifier, &error)),
                Ok(notifier) => match notifier.Setting() {
                    Err(error) => Err(failed(Step::Setting, &error)),
                    Ok(setting) => match blocker_of(setting) {
                        Some(blocker) => Err(Refusal::Off(blocker)),
                        None => Ok(()),
                    },
                },
            };
        assert_eq!(outcome, expected);
        assert_eq!(handed, u32::from(expected.is_ok()));
    }
}
