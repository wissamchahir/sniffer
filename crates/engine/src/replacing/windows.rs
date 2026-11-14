use std::ffi::{OsStr, c_void};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::mem::{offset_of, size_of};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::ptr;

use windows::Wdk::Storage::FileSystem::{
    FILE_RENAME_IGNORE_READONLY_ATTRIBUTE, FILE_RENAME_POSIX_SEMANTICS,
    FILE_RENAME_REPLACE_IF_EXISTS,
};
use windows::Win32::Foundation::{
    ERROR_INVALID_FUNCTION, ERROR_INVALID_PARAMETER, ERROR_NOT_SUPPORTED, HANDLE,
};
use windows::Win32::Storage::FileSystem::{
    DELETE, FILE_DISPOSITION_FLAG_DELETE, FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
    FILE_DISPOSITION_FLAG_POSIX_SEMANTICS, FILE_DISPOSITION_INFO_EX,
    FILE_DISPOSITION_INFO_EX_FLAGS, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_RENAME_INFO, FileDispositionInfoEx, FileRenameInfoEx, SetFileInformationByHandle,
};
use windows::core::{Error, HRESULT};

const VERBATIM: &str = r"\\?\";
const UNC: &str = r"\\?\UNC\";

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().collect()
}

fn extended_path(target: &OsStr) -> Vec<u16> {
    let target: Vec<u16> = target.encode_wide().collect();
    if target.starts_with(&wide(VERBATIM)) {
        return target;
    }
    match target.strip_prefix(wide(r"\\").as_slice()) {
        Some(share) => wide(UNC).into_iter().chain(share.iter().copied()).collect(),
        None => wide(VERBATIM).into_iter().chain(target).collect(),
    }
}

fn open_for_delete(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .access_mode(DELETE.0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0 | FILE_FLAG_BACKUP_SEMANTICS.0)
        .open(path)
}

fn os_error(error: Error) -> io::Error {
    let code = error.code();
    let [low, high, ..] = code.0.to_le_bytes();
    let win32 = u16::from_le_bytes([low, high]);
    if HRESULT::from_win32(u32::from(win32)) == code {
        io::Error::from_raw_os_error(i32::from(win32))
    } else {
        io::Error::from(error)
    }
}

fn length(bytes: usize) -> io::Result<u32> {
    u32::try_from(bytes).map_err(io::Error::other)
}

fn is_rename_unsupported(error: &Error) -> bool {
    let code = error.code();
    [
        ERROR_INVALID_FUNCTION,
        ERROR_NOT_SUPPORTED,
        ERROR_INVALID_PARAMETER,
    ]
    .into_iter()
    .any(|number| number.to_hresult() == code)
}

pub(crate) fn remove_entry(path: &Path) -> io::Result<()> {
    let entry = open_for_delete(path)?;
    let disposition = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_INFO_EX_FLAGS(
            FILE_DISPOSITION_FLAG_DELETE.0
                | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS.0
                | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE.0,
        ),
    };
    let size = length(size_of::<FILE_DISPOSITION_INFO_EX>())?;
    unsafe {
        SetFileInformationByHandle(
            HANDLE(entry.as_raw_handle()),
            FileDispositionInfoEx,
            (&raw const disposition).cast::<c_void>(),
            size,
        )
    }
    .map_err(os_error)
}

pub(crate) fn replace(source: &Path, target: &Path) -> io::Result<()> {
    let partial = open_for_delete(source)?;
    let old_copy = open_for_delete(target);
    let name = extended_path(target.as_os_str());
    let name_bytes = name.len() * size_of::<u16>();
    let size = offset_of!(FILE_RENAME_INFO, FileName) + name_bytes + size_of::<u16>();
    let mut buffer = vec![0_u64; size.div_ceil(size_of::<u64>())];
    let information = buffer.as_mut_ptr().cast::<FILE_RENAME_INFO>();
    let name_length = length(name_bytes)?;
    let buffer_size = length(size)?;
    let renamed = unsafe {
        (*information).Anonymous.Flags = FILE_RENAME_REPLACE_IF_EXISTS
            | FILE_RENAME_POSIX_SEMANTICS
            | FILE_RENAME_IGNORE_READONLY_ATTRIBUTE;
        (*information).FileNameLength = name_length;
        ptr::copy_nonoverlapping(
            name.as_ptr(),
            (&raw mut (*information).FileName).cast::<u16>(),
            name.len(),
        );
        SetFileInformationByHandle(
            HANDLE(partial.as_raw_handle()),
            FileRenameInfoEx,
            information.cast_const().cast::<c_void>(),
            buffer_size,
        )
    };
    drop(old_copy);
    match renamed {
        Err(error) if is_rename_unsupported(&error) => fs::rename(source, target),
        renamed => renamed.map_err(os_error),
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;

    use super::extended_path;

    #[test]
    fn extends_each_path_with_the_verbatim_prefix_its_kind_needs() {
        for (target, expected) in [
            (
                r"C:\Users\Player\AppData\Local\Sniffer\Cache\lists\mullvad.json",
                r"\\?\C:\Users\Player\AppData\Local\Sniffer\Cache\lists\mullvad.json",
            ),
            (
                r"\\server\share\Sniffer\Cache\lists\mullvad.json",
                r"\\?\UNC\server\share\Sniffer\Cache\lists\mullvad.json",
            ),
            (
                r"\\?\C:\Users\Player\AppData\Local\Sniffer\Cache\lists\mullvad.json",
                r"\\?\C:\Users\Player\AppData\Local\Sniffer\Cache\lists\mullvad.json",
            ),
            (
                r"\\?\UNC\server\share\Sniffer\Cache\lists\mullvad.json",
                r"\\?\UNC\server\share\Sniffer\Cache\lists\mullvad.json",
            ),
        ] {
            assert_eq!(
                String::from_utf16(&extended_path(OsStr::new(target))).expect("a UTF-16 path"),
                expected
            );
        }
    }
}
