use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;

use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::UI::Shell::{
    FOLDERID_LocalAppData, FOLDERID_RoamingAppData, KF_FLAG_DEFAULT, KNOWN_FOLDER_FLAG,
};
use windows::core::{GUID, HRESULT, PWSTR};

use super::{FolderError, Folders};

windows::core::link!("shell32.dll" "system" fn SHGetKnownFolderPath(folder: *const GUID, flags: KNOWN_FOLDER_FLAG, token: HANDLE, path: *mut PWSTR) -> HRESULT);

impl Folders {
    pub fn locate() -> Result<Self, FolderError> {
        Ok(Self::under(
            &known_folder(&FOLDERID_RoamingAppData)?,
            &known_folder(&FOLDERID_LocalAppData)?,
        ))
    }
}

pub(crate) fn known_folder(folder: &GUID) -> Result<PathBuf, FolderError> {
    let mut path = PWSTR::null();
    let found =
        unsafe { SHGetKnownFolderPath(folder, KF_FLAG_DEFAULT, HANDLE::default(), &raw mut path) };
    let located = found
        .ok()
        .map(|()| PathBuf::from(OsString::from_wide(unsafe { path.as_wide() })));
    unsafe { CoTaskMemFree(Some(path.as_ptr().cast_const().cast())) };
    located.map_err(|error| FolderError(error.message()))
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
    use windows::core::GUID;

    use super::{Folders, folder_dot_net_reports, known_folder};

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
    fn refuses_a_folder_windows_does_not_know() {
        assert!(known_folder(&GUID::zeroed()).is_err());
    }
}
