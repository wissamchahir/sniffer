use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt as _;
use std::path::PathBuf;
#[cfg(test)]
use std::process::Command;

use sniffer_bindings::CoTaskMemFree;
use sniffer_bindings::{GUID, PWSTR};
use sniffer_bindings::{KF_FLAG_DEFAULT, SHGetKnownFolderPath};

use super::FolderError;
use crate::message::Message;

pub(crate) fn known_folder(folder: &GUID) -> Result<PathBuf, FolderError> {
    let mut path = PWSTR::null();
    let status = SHGetKnownFolderPath(folder, KF_FLAG_DEFAULT, &mut path);
    let located = status
        .ok()
        .map(|()| PathBuf::from(OsString::from_wide(unsafe { path.as_wide() })))
        .map_err(|error| FolderError::Windows(Message::new(error.message())));
    unsafe { CoTaskMemFree(path.as_ptr().cast()) };
    located
}

#[cfg(test)]
pub(crate) fn folder_dot_net_reports(name: &str) -> PathBuf {
    let output = Command::new("powershell")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            &format!("[Environment]::GetFolderPath('{name}')"),
        ])
        .output()
        .expect("PowerShell runs");
    assert!(
        output.status.success(),
        "PowerShell names the {name} folder"
    );
    PathBuf::from(String::from_utf8_lossy(&output.stdout).trim_end())
}

#[cfg(test)]
mod tests {
    use sniffer_bindings::GUID;

    use super::{folder_dot_net_reports, known_folder};
    use crate::folders::{FolderError, Folders};
    use crate::testing::Scratch;

    #[test]
    fn locates_the_application_data_folders_windows_gives_this_user() {
        assert_eq!(
            Folders::locate(),
            Ok(Folders::under(
                &folder_dot_net_reports("ApplicationData"),
                &folder_dot_net_reports("LocalApplicationData")
            ))
        );
    }

    #[test]
    #[should_panic(expected = "a test must use scratch folders")]
    fn refuses_to_give_the_real_local_folder_to_a_test() {
        let folders = Folders::locate().expect("both folders exist for a signed-in user");
        let _local = folders.local();
    }

    #[test]
    #[should_panic(expected = "a test must use scratch folders")]
    fn refuses_to_give_the_real_roaming_folder_to_a_test() {
        let folders = Folders::locate().expect("both folders exist for a signed-in user");
        let _roaming = folders.roaming();
    }

    #[test]
    fn gives_a_scratch_folder_to_a_test() {
        let scratch = Scratch::new();
        let folders = scratch.folders();
        assert!(folders.local().starts_with(scratch.path()));
        assert!(folders.roaming().starts_with(scratch.path()));
    }

    #[test]
    fn refuses_a_folder_windows_does_not_know() {
        assert!(matches!(
            known_folder(&GUID::zeroed()),
            Err(FolderError::Windows(_))
        ));
    }
}
