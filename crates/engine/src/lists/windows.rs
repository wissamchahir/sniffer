use sniffer_bindings::{BCRYPT_SHA256_ALG_HANDLE, BCryptHash};

use super::{ListsSystem, SHA_256_BYTES};
use crate::sizes::bytes_of;

const DIGEST_LENGTH: u32 = bytes_of::<[u8; SHA_256_BYTES]>();

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct WindowsLists;

impl ListsSystem for WindowsLists {
    fn sha256(&self, bytes: &[u8]) -> Option<[u8; SHA_256_BYTES]> {
        let mut digest = [0; SHA_256_BYTES];
        unsafe {
            BCryptHash(
                BCRYPT_SHA256_ALG_HANDLE,
                None,
                bytes,
                digest.as_mut_ptr(),
                DIGEST_LENGTH,
            )
        }
        .is_ok()
        .then_some(digest)
    }
}

#[cfg(test)]
mod tests {
    use super::WindowsLists;
    use crate::lists::known_digests::KNOWN;
    use crate::lists::{KnownDigests, ListsSystem as _};

    #[test]
    fn answers_every_digest_the_test_adapter_knows() {
        for (input, digest) in KNOWN {
            assert_eq!(WindowsLists.sha256(input), Some(digest));
            assert_eq!(KnownDigests::default().sha256(input), Some(digest));
        }
    }
}
