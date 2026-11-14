use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;

use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::UI::Shell::{
    FOLDERID_LocalAppData, FOLDERID_RoamingAppData, KF_FLAG_DEFAULT, SHGetKnownFolderPath,
};
use windows::core::GUID;

use super::{FolderError, Folders};
use crate::message::Message;

impl Folders {
    pub fn locate() -> Result<Self, FolderError> {
        Ok(Self::under(
            &known_folder(&FOLDERID_RoamingAppData)?,
            &known_folder(&FOLDERID_LocalAppData)?,
        ))
    }
}

pub(crate) fn known_folder(folder: &GUID) -> Result<PathBuf, FolderError> {
    match unsafe { SHGetKnownFolderPath(folder, KF_FLAG_DEFAULT, None) } {
        Ok(path) => {
            let located = PathBuf::from(OsString::from_wide(unsafe { path.as_wide() }));
            unsafe { CoTaskMemFree(Some(path.as_ptr().cast_const().cast())) };
            Ok(located)
        }
        Err(error) => Err(FolderError::Windows(Message::new(error.message()))),
    }
}

#[cfg(test)]
pub(crate) fn folder_dot_net_reports(name: &str) -> PathBuf {
    let output = std::process::Command::new("powershell")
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
    use std::process;

    use windows::core::GUID;

    use super::{Folders, folder_dot_net_reports, known_folder};
    use crate::cache::{Durability, FileName, LOOKUPS_SHELF};

    #[test]
    fn locates_the_application_data_folders_windows_gives_this_user() {
        let folders = Folders::locate().expect("both folders exist for a signed-in user");
        assert_eq!(
            folders.roaming(),
            folder_dot_net_reports("ApplicationData").join("Sniffer")
        );
        assert_eq!(
            folders.local(),
            folder_dot_net_reports("LocalApplicationData").join("Sniffer")
        );
    }

    #[test]
    fn finds_the_lookups_cache_shelf_through_windows() {
        let folders = Folders::locate().expect("both folders exist for a signed-in user");
        let shelf = folders
            .cache(LOOKUPS_SHELF)
            .expect("the lookups shelf is named");
        let name =
            FileName::new(&format!("lookups-shelf-test-{}", process::id())).expect("a plain name");
        shelf
            .put(&name, b"held", Durability::Unsynced)
            .expect("the lookups shelf takes a file");
        assert_eq!(
            std::fs::read(
                folders
                    .local()
                    .join("Cache")
                    .join(LOOKUPS_SHELF)
                    .join(name.text())
            )
            .expect("the file is in the local cache"),
            b"held"
        );
        shelf.remove(&name).expect("the test file is removed");
    }

    #[test]
    fn refuses_a_folder_windows_does_not_know() {
        assert!(known_folder(&GUID::zeroed()).is_err());
    }
}
