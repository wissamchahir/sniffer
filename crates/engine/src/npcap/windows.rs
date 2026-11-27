use std::ffi::{CStr, c_char};
use std::mem::{self, ManuallyDrop};
use std::path::PathBuf;
use std::ptr;

use sniffer_bindings::FOLDERID_System;
use sniffer_bindings::{ACCESS_MASK, ERROR_SUCCESS, FreeLibrary, HMODULE};
use sniffer_bindings::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
use sniffer_bindings::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, RRF_RT_REG_DWORD, RegCloseKey, RegGetValueW, RegOpenKeyExW,
};
use sniffer_bindings::{HSTRING, PCWSTR, s, w};

use super::{Defect, Npcap, NpcapInstall};
use crate::folders::known_folder;
use crate::libpcap::{self, Functions};
use crate::sizes::bytes_of;

const NPCAP_SERVICE: PCWSTR = w!("SYSTEM\\CurrentControlSet\\Services\\npcap");
const NPCAP_PARAMETERS: PCWSTR = w!("SYSTEM\\CurrentControlSet\\Services\\npcap\\Parameters");

#[derive(Clone, Debug)]
pub struct NpcapLibrary {
    npcap: Npcap,
    functions: Result<Functions, libpcap::Error>,
}

impl NpcapLibrary {
    #[must_use]
    pub fn npcap(&self) -> Npcap {
        self.npcap
    }

    pub(crate) fn functions(&self) -> Result<Functions, libpcap::Error> {
        self.functions.clone()
    }
}

struct Library(HMODULE);

impl Library {
    fn load() -> Option<Self> {
        let path = npcap_folder()?.join("wpcap.dll");
        let module = unsafe {
            LoadLibraryExW(
                &HSTRING::from(path.as_path()),
                None,
                (LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32).cast_unsigned(),
            )
        };
        (!module.0.is_null()).then_some(Self(module))
    }

    fn version(&self) -> Option<String> {
        let symbol = unsafe { GetProcAddress(self.0, s!("pcap_lib_version")) }?;
        let report_version = unsafe {
            mem::transmute::<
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
        let _ignored = ManuallyDrop::new(self);
    }
}

impl Drop for Library {
    fn drop(&mut self) {
        let _ignored = unsafe { FreeLibrary(self.0) };
    }
}

pub fn detect() -> Result<NpcapLibrary, Defect> {
    let library = Library::load();
    let install = NpcapInstall {
        is_service_registered: has_registry_key(NPCAP_SERVICE),
        is_admin_only: registry_number(NPCAP_PARAMETERS, w!("AdminOnly")) == Some(1),
        library_version: library.as_ref().and_then(Library::version),
    };
    let npcap = install.check()?;
    let loaded_library = library.ok_or(Defect::Broken)?;
    let module = loaded_library.0;
    loaded_library.keep_loaded();
    let functions = unsafe { Functions::load(module) };
    Ok(NpcapLibrary { npcap, functions })
}

fn has_registry_key(key: PCWSTR) -> bool {
    let mut opened = HKEY::default();
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            key,
            None,
            ACCESS_MASK(KEY_READ.cast_unsigned()),
            &raw mut opened,
        )
    };
    if status.0 != ERROR_SUCCESS {
        return false;
    }
    let _ignored = unsafe { RegCloseKey(opened) };
    true
}

fn registry_number(key: PCWSTR, entry: PCWSTR) -> Option<u32> {
    let mut number = 0_u32;
    let mut size = bytes_of::<u32>();
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key,
            entry,
            RRF_RT_REG_DWORD.cast_unsigned(),
            None,
            Some(ptr::from_mut(&mut number).cast()),
            Some(&raw mut size),
        )
    };
    (status.0 == ERROR_SUCCESS).then_some(number)
}

fn npcap_folder() -> Option<PathBuf> {
    known_folder(&FOLDERID_System)
        .ok()
        .map(|system| system.join("Npcap"))
}

#[cfg(test)]
mod tests {
    mod alone {
        use sniffer_bindings::w;

        use super::{Library, detect, is_loaded, loaded_module, npcap_folder, wpcap};

        #[test]
        #[ignore = "runs alone in a fresh process, started by the test of the same name"]
        fn binds_npcap_packet_library_from_npcap_folder_with_npcap() {
            assert_eq!(loaded_module(w!("Packet.dll")), None);
            let library = Library::load().expect("Npcap's library loads");
            let packet = loaded_module(w!("Packet.dll")).expect("Packet.dll loaded with it");
            let expected = npcap_folder().expect("Npcap's folder").join("Packet.dll");
            assert!(
                packet
                    .as_os_str()
                    .eq_ignore_ascii_case(expected.as_os_str()),
                "{} instead of {}",
                packet.display(),
                expected.display()
            );
            drop(library);
        }

        #[test]
        #[ignore = "runs alone in a fresh process, started by the test of the same name"]
        fn keeps_npcap_loaded_after_a_successful_detection_with_npcap() {
            assert!(!is_loaded(&wpcap()));
            assert_eq!(detect().map(|_| ()), Ok(()));
            assert!(is_loaded(&wpcap()));
        }

        #[test]
        #[ignore = "runs alone in a fresh process, started by the test of the same name"]
        fn unloads_the_npcap_library_it_drops_with_npcap() {
            let library = Library::load().expect("Npcap's library loads");
            assert!(is_loaded(&wpcap()));
            drop(library);
            assert!(!is_loaded(&wpcap()));
        }
    }

    use std::env;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    use sniffer_bindings::MAX_PATH;
    use sniffer_bindings::{GetModuleFileNameW, GetModuleHandleW};
    use sniffer_bindings::{HSTRING, PCWSTR, PWSTR, w};

    use super::{Library, detect, has_registry_key, npcap_folder, registry_number};
    use crate::folders::folder_dot_net_reports;
    use crate::npcap::CaptureAccess;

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
    fn finds_a_registry_key_every_windows_has_and_not_one_none_has() {
        assert!(has_registry_key(w!(
            "SYSTEM\\CurrentControlSet\\Services\\Tcpip"
        )));
        assert!(!has_registry_key(w!(
            "SYSTEM\\CurrentControlSet\\Services\\Sniffer"
        )));
    }

    #[test]
    fn reads_the_registry_numbers_every_windows_11_has() {
        let version = w!("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion");
        assert_eq!(
            registry_number(version, w!("CurrentMajorVersionNumber")),
            Some(10)
        );
        assert_eq!(
            registry_number(version, w!("CurrentMinorVersionNumber")),
            Some(0)
        );
        assert_eq!(registry_number(version, w!("CurrentBuild")), None);
        assert_eq!(registry_number(version, w!("SnifferVersion")), None);
    }

    #[test]
    fn detects_the_capture_access_the_admin_only_setting_gives_with_npcap() {
        let setting = registry_query(&[
            "HKLM\\SYSTEM\\CurrentControlSet\\Services\\npcap\\Parameters",
            "/v",
            "AdminOnly",
        ]);
        let expected = if setting.is_some_and(|text| text.trim_end().ends_with("0x1")) {
            CaptureAccess::Administrators
        } else {
            CaptureAccess::StandardUser
        };
        assert_eq!(detect().map(|loaded| loaded.npcap().access), Ok(expected));
    }

    #[test]
    fn looks_for_npcap_in_its_folder_under_the_system_folder() {
        assert_eq!(
            npcap_folder(),
            Some(folder_dot_net_reports("System").join("Npcap"))
        );
    }

    #[test]
    fn detects_the_version_the_npcap_installer_registered_with_npcap() {
        let registered = registry_query(&[
            "HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\NpcapInst",
            "/v",
            "DisplayVersion",
        ])
        .and_then(|text| text.split_whitespace().last().map(str::to_owned));
        let detected = detect()
            .ok()
            .map(|loaded| loaded.npcap().version.to_string());
        assert_eq!(detected, registered);
    }

    fn run_alone(test: &str) {
        let output = Command::new(env::current_exe().expect("the test binary"))
            .args(["--exact", test, "--ignored", "--test-threads=1"])
            .output()
            .expect("the test binary runs");
        let report = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && report.contains("1 passed"),
            "{report}{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn wpcap() -> PathBuf {
        npcap_folder().expect("Npcap's folder").join("wpcap.dll")
    }

    fn loaded_module(name: PCWSTR) -> Option<PathBuf> {
        let module = unsafe { GetModuleHandleW(name) };
        if module.0.is_null() {
            return None;
        }
        #[expect(
            clippy::as_conversions,
            reason = "an array length is a const, which cannot call From, and MAX_PATH is a small positive number"
        )]
        let mut path = [0_u16; MAX_PATH as usize];
        let length = usize::try_from(unsafe {
            GetModuleFileNameW(
                Some(module),
                PWSTR(path.as_mut_ptr()),
                MAX_PATH.cast_unsigned(),
            )
        })
        .expect("a length fits");
        assert!(length < path.len(), "a module path shorter than MAX_PATH");
        Some(PathBuf::from(String::from_utf16_lossy(&path[..length])))
    }

    fn is_loaded(path: &Path) -> bool {
        loaded_module(PCWSTR(HSTRING::from(path).as_ptr())).is_some()
    }

    #[test]
    fn binds_npcap_packet_library_from_npcap_folder_with_npcap() {
        run_alone(
            "npcap::windows::tests::alone::binds_npcap_packet_library_from_npcap_folder_with_npcap",
        );
    }

    #[test]
    fn keeps_npcap_loaded_after_a_successful_detection_with_npcap() {
        run_alone(
            "npcap::windows::tests::alone::keeps_npcap_loaded_after_a_successful_detection_with_npcap",
        );
    }

    #[test]
    fn unloads_the_npcap_library_it_drops_with_npcap() {
        run_alone("npcap::windows::tests::alone::unloads_the_npcap_library_it_drops_with_npcap");
    }
}
