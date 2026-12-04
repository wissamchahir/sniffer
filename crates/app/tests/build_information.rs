#![cfg(windows)]

use std::os::windows::ffi::OsStrExt as _;
use std::{env, ptr, slice};

use sniffer_bindings::{
    FindResourceW, GetFileVersionInfoSizeW, GetFileVersionInfoW, GetModuleHandleW, LoadResource,
    LockResource, PCWSTR, RT_MANIFEST, SizeofResource, VerQueryValueW,
};

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn version_value(data: &[u8], label: &str) -> String {
    let name = wide(label);
    let mut value = ptr::null_mut();
    let mut length = 0;
    let found = unsafe {
        VerQueryValueW(
            data.as_ptr().cast(),
            PCWSTR(name.as_ptr()),
            &raw mut value,
            &raw mut length,
        )
    };
    assert!(
        found.as_bool(),
        "{label} is missing from the version resource"
    );
    let word_count = usize::try_from(length).unwrap_or_default();
    assert!(word_count > 0, "{label} is empty");
    let words = unsafe { slice::from_raw_parts(value.cast::<u16>(), word_count) };
    String::from_utf16_lossy(words)
        .trim_end_matches('\0')
        .to_owned()
}

#[test]
fn the_executable_shows_the_package_version_in_windows_properties() {
    let executable = env::current_exe().expect("the test executable");
    let path = executable
        .as_os_str()
        .encode_wide()
        .chain([0])
        .collect::<Vec<_>>();
    let size = unsafe { GetFileVersionInfoSizeW(PCWSTR(path.as_ptr()), None) };
    assert!(size > 0, "{} has no version resource", executable.display());
    let mut data = vec![0_u8; usize::try_from(size).expect("a size fits")];
    let loaded =
        unsafe { GetFileVersionInfoW(PCWSTR(path.as_ptr()), None, size, data.as_mut_ptr().cast()) };
    assert!(loaded.as_bool(), "the version resource could not be read");
    for label in ["FileVersion", "ProductVersion"] {
        assert_eq!(
            version_value(&data, &format!(r"\StringFileInfo\040904B0\{label}")),
            env!("CARGO_PKG_VERSION"),
            "{label} in the exe differs from the package version"
        );
    }
    assert_eq!(
        version_value(&data, r"\StringFileInfo\040904B0\OriginalFilename"),
        "sniffer.exe"
    );
}

#[test]
fn the_executable_carries_the_manifest_windows_reads() {
    let module = unsafe { GetModuleHandleW(PCWSTR::null()) };
    let resource = unsafe {
        FindResourceW(
            Some(module),
            PCWSTR(ptr::without_provenance(1)),
            PCWSTR(RT_MANIFEST.0.cast()),
        )
    };
    assert!(!resource.is_null(), "the executable carries no manifest");
    let loaded = unsafe { LoadResource(Some(module), resource) };
    assert!(!loaded.is_null(), "the manifest could not be loaded");
    let pointer = unsafe { LockResource(loaded) };
    assert!(!pointer.is_null(), "the manifest could not be locked");
    let size = unsafe { SizeofResource(Some(module), resource) };
    assert!(size > 0, "the manifest is empty");
    let bytes = unsafe {
        slice::from_raw_parts(
            pointer.cast::<u8>(),
            usize::try_from(size).expect("a size fits"),
        )
    };
    let manifest = String::from_utf8_lossy(bytes);
    assert!(
        manifest.contains("urn:schemas-microsoft-com:asm.v1"),
        "the manifest is not an application manifest"
    );
    assert!(
        manifest.contains("{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"),
        "the manifest does not target Windows 11"
    );
    assert!(
        manifest.contains(r#"level="asInvoker""#),
        "the manifest does not declare that Sniffer runs as the user"
    );
}
