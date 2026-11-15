use sniffer_bindings::{BCRYPT_SHA256_ALG_HANDLE, BCryptHash};

use super::{ListsSystem, SHA_256_BYTES};

pub struct WindowsLists;

impl ListsSystem for WindowsLists {
    fn sha256(&self, bytes: &[u8]) -> Option<[u8; SHA_256_BYTES]> {
        let mut digest = [0; SHA_256_BYTES];
        let length = u32::try_from(digest.len()).ok()?;
        unsafe {
            BCryptHash(
                BCRYPT_SHA256_ALG_HANDLE,
                None,
                bytes,
                digest.as_mut_ptr(),
                length,
            )
        }
        .is_ok()
        .then_some(digest)
    }
}

#[cfg(test)]
mod tests {
    use std::fmt::Write;

    use super::WindowsLists;
    use crate::lists::ListsSystem;

    #[test]
    fn hashes_with_windows_sha256() {
        let digest = WindowsLists.sha256(b"abc").expect("CNG hashes");
        let hex = digest.iter().fold(String::new(), |mut hex, byte| {
            let _ = write!(hex, "{byte:02x}");
            hex
        });
        assert_eq!(
            hex,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
