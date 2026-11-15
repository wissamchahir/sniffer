use std::ffi::{OsStr, c_void};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::mem::{offset_of, size_of};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::ptr;

use sniffer_bindings::{
    DELETE, ERROR_INVALID_FUNCTION, ERROR_INVALID_PARAMETER, ERROR_NOT_SUPPORTED,
    FILE_DISPOSITION_FLAG_DELETE, FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
    FILE_DISPOSITION_FLAG_POSIX_SEMANTICS, FILE_DISPOSITION_INFO_EX, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_INFO_BY_HANDLE_CLASS, FILE_RENAME_IGNORE_READONLY_ATTRIBUTE,
    FILE_RENAME_INFO, FILE_RENAME_POSIX_SEMANTICS, FILE_RENAME_REPLACE_IF_EXISTS,
    FileDispositionInfoEx, FileRenameInfoEx, HANDLE, SetFileInformationByHandle,
};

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
        .access_mode(DELETE.cast_unsigned())
        .custom_flags((FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS).cast_unsigned())
        .open(path)
}

fn length(bytes: usize) -> io::Result<u32> {
    u32::try_from(bytes).map_err(io::Error::other)
}

fn is_rename_unsupported(error: &io::Error) -> bool {
    error.raw_os_error().is_some_and(|code| {
        [
            ERROR_INVALID_FUNCTION,
            ERROR_NOT_SUPPORTED,
            ERROR_INVALID_PARAMETER,
        ]
        .contains(&code)
    })
}

fn set_information(
    handle: HANDLE,
    class: FILE_INFO_BY_HANDLE_CLASS,
    information: *const c_void,
    size: u32,
) -> io::Result<()> {
    if unsafe { SetFileInformationByHandle(handle, class, information, size) }.as_bool() {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub(crate) fn remove_entry(path: &Path) -> io::Result<()> {
    let entry = open_for_delete(path)?;
    let disposition = FILE_DISPOSITION_INFO_EX {
        Flags: (FILE_DISPOSITION_FLAG_DELETE
            | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS
            | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE)
            .cast_unsigned(),
    };
    let size = length(size_of::<FILE_DISPOSITION_INFO_EX>())?;
    set_information(
        HANDLE(entry.as_raw_handle()),
        FileDispositionInfoEx,
        (&raw const disposition).cast::<c_void>(),
        size,
    )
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
    unsafe {
        (*information).Anonymous.Flags = (FILE_RENAME_REPLACE_IF_EXISTS
            | FILE_RENAME_POSIX_SEMANTICS
            | FILE_RENAME_IGNORE_READONLY_ATTRIBUTE)
            .cast_unsigned();
        (*information).FileNameLength = name_length;
        ptr::copy_nonoverlapping(
            name.as_ptr(),
            (&raw mut (*information).FileName).cast::<u16>(),
            name.len(),
        );
    }
    let renamed = set_information(
        HANDLE(partial.as_raw_handle()),
        FileRenameInfoEx,
        information.cast_const().cast::<c_void>(),
        buffer_size,
    );
    drop(old_copy);
    match renamed {
        Err(error) if is_rename_unsupported(&error) => fs::rename(source, target),
        renamed => renamed,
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
