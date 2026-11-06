use std::ffi::{CStr, c_char};
use std::path::PathBuf;
use std::ptr;

use windows::Win32::Foundation::{FreeLibrary, HMODULE};
use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
use windows::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, RRF_RT_REG_DWORD, RegCloseKey, RegGetValueW, RegOpenKeyExW,
};
use windows::Win32::UI::Shell::{FOLDERID_System, KF_FLAG_DEFAULT, SHGetKnownFolderPath};
use windows::core::{HSTRING, s, w};

use super::{Npcap, NpcapInstall, NpcapProblem};

pub fn detect() -> Result<Npcap, NpcapProblem> {
    let library = Library::load();
    let npcap = NpcapInstall {
        is_service_registered: is_service_registered(),
        is_admin_only: is_admin_only(),
        library_version: library.as_ref().and_then(Library::version),
    }
    .check();
    if let (Some(library), Ok(_)) = (library, npcap) {
        library.keep_loaded();
    }
    npcap
}

fn is_service_registered() -> bool {
    let mut key = HKEY::default();
    let opened = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            w!("SYSTEM\\CurrentControlSet\\Services\\npcap"),
            None,
            KEY_READ,
            &raw mut key,
        )
    };
    if opened.is_err() {
        return false;
    }
    let _ = unsafe { RegCloseKey(key) };
    true
}

fn is_admin_only() -> bool {
    let mut setting = 0_u32;
    let mut size = u32::try_from(size_of::<u32>()).unwrap_or_default();
    let read = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            w!("SYSTEM\\CurrentControlSet\\Services\\npcap\\Parameters"),
            w!("AdminOnly"),
            RRF_RT_REG_DWORD,
            None,
            Some(ptr::from_mut(&mut setting).cast()),
            Some(&raw mut size),
        )
    };
    read.is_ok() && setting == 1
}

struct Library(HMODULE);

impl Library {
    fn load() -> Option<Self> {
        let path = npcap_folder()?.join("wpcap.dll");
        let module = unsafe {
            LoadLibraryExW(
                &HSTRING::from(path.as_path()),
                None,
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        }
        .ok()?;
        Some(Self(module))
    }

    fn version(&self) -> Option<String> {
        let symbol = unsafe { GetProcAddress(self.0, s!("pcap_lib_version")) }?;
        let report_version = unsafe {
            std::mem::transmute::<
                unsafe extern "system" fn() -> isize,
                unsafe extern "C" fn() -> *const c_char,
            >(symbol)
        };
        let text = unsafe { report_version() };
        if text.is_null() {
            return None;
        }
        Some(
            unsafe { CStr::from_ptr(text) }
                .to_string_lossy()
                .into_owned(),
        )
    }

    fn keep_loaded(self) {
        std::mem::forget(self);
    }
}

impl Drop for Library {
    fn drop(&mut self) {
        let _ = unsafe { FreeLibrary(self.0) };
    }
}

fn npcap_folder() -> Option<PathBuf> {
    let system = unsafe { SHGetKnownFolderPath(&FOLDERID_System, KF_FLAG_DEFAULT, None) }.ok()?;
    let folder = unsafe { system.to_string() };
    unsafe { CoTaskMemFree(Some(system.as_ptr().cast_const().cast())) };
    Some(PathBuf::from(folder.ok()?).join("Npcap"))
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use super::{detect, is_admin_only, is_service_registered};

    fn registry_query(arguments: &[&str]) -> Option<String> {
        let output = Command::new("reg")
            .arg("query")
            .args(arguments)
            .output()
            .ok()?;
        output
            .status
            .success()
            .then(|| String::from_utf8_lossy(&output.stdout).into_owned())
    }

    #[test]
    fn reads_the_service_registration_like_the_registry_tool() {
        let registered = registry_query(&["HKLM\\SYSTEM\\CurrentControlSet\\Services\\npcap"]);
        assert_eq!(is_service_registered(), registered.is_some());
    }

    #[test]
    fn reads_the_admin_only_setting_like_the_registry_tool() {
        let setting = registry_query(&[
            "HKLM\\SYSTEM\\CurrentControlSet\\Services\\npcap\\Parameters",
            "/v",
            "AdminOnly",
        ]);
        let expected = setting.is_some_and(|text| text.trim_end().ends_with("0x1"));
        assert_eq!(is_admin_only(), expected);
    }

    #[test]
    fn detects_the_version_the_npcap_installer_registered() {
        let registered = registry_query(&[
            "HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\NpcapInst",
            "/v",
            "DisplayVersion",
        ])
        .and_then(|text| text.split_whitespace().last().map(str::to_owned));
        let detected = detect().ok().map(|npcap| npcap.version.to_string());
        assert_eq!(detected, registered);
    }
}
