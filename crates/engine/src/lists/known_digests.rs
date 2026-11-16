use std::fmt::Write as _;

use super::{Hasher, SHA_256_BYTES};
use crate::test_support;
use crate::test_support::fixtures::{COUNTRIES, NETWORKS};

const ABC_FROM_FIPS_180_2_APPENDIX_B_1: (&[u8], Digest) = (
    b"abc",
    [
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22,
        0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00,
        0x15, 0xad,
    ],
);

const COUNTRIES_FROM_SHASUM_A_256: (&[u8], Digest) = (
    COUNTRIES,
    [
        0x96, 0xf6, 0x0d, 0xfb, 0xe4, 0x97, 0xb0, 0x46, 0x91, 0x50, 0x3e, 0x35, 0x44, 0x43, 0x1c,
        0x36, 0x8e, 0xbd, 0xbc, 0xac, 0x30, 0xf3, 0xd9, 0x0e, 0xe3, 0x82, 0xbd, 0xab, 0x3b, 0xe3,
        0xe8, 0x98,
    ],
);

const NETWORKS_FROM_SHASUM_A_256: (&[u8], Digest) = (
    NETWORKS,
    [
        0xc9, 0x06, 0xe5, 0x95, 0xf6, 0x13, 0x7a, 0x74, 0x8b, 0xca, 0x34, 0x4b, 0x85, 0xe2, 0x16,
        0x7e, 0x7a, 0x14, 0xe0, 0x3a, 0x6e, 0x35, 0xfe, 0xee, 0xb9, 0xb2, 0xc7, 0xcb, 0xd2, 0x2e,
        0x1e, 0x7d,
    ],
);

const ANOTHER_FILE_FROM_SHASUM_A_256: (&[u8], Digest) = (
    b"another file",
    [
        0x10, 0x0e, 0xf6, 0xa7, 0x1b, 0xac, 0x92, 0x5f, 0x70, 0x9f, 0xe9, 0xc1, 0x14, 0xc6, 0x04,
        0x60, 0xbf, 0x6e, 0x47, 0x2c, 0xfd, 0xb9, 0xd4, 0x4b, 0xd8, 0xad, 0xf1, 0x69, 0x81, 0x35,
        0x26, 0x0f,
    ],
);

const NOT_A_DATABASE_FROM_SHASUM_A_256: (&[u8], Digest) = (
    b"not a database",
    [
        0x9e, 0xae, 0xd1, 0xa5, 0x00, 0xd1, 0xc8, 0x8f, 0x2a, 0x68, 0xf5, 0xca, 0x13, 0x87, 0x5f,
        0xe3, 0x8f, 0xc1, 0xb5, 0xf9, 0xb3, 0x94, 0x55, 0x5c, 0x8d, 0x34, 0x61, 0x8d, 0x63, 0x4f,
        0x65, 0x86,
    ],
);

pub(crate) const KNOWN: [(&[u8], Digest); 5] = [
    ABC_FROM_FIPS_180_2_APPENDIX_B_1,
    COUNTRIES_FROM_SHASUM_A_256,
    NETWORKS_FROM_SHASUM_A_256,
    ANOTHER_FILE_FROM_SHASUM_A_256,
    NOT_A_DATABASE_FROM_SHASUM_A_256,
];

type Digest = [u8; SHA_256_BYTES];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct KnownDigests {
    is_refusing: bool,
}

impl KnownDigests {
    #[must_use]
    pub const fn refusing() -> Self {
        Self { is_refusing: true }
    }

    #[must_use]
    pub fn published(bytes: &[u8]) -> Vec<u8> {
        let hex = digest_of(bytes)
            .iter()
            .fold(String::new(), |mut hex, byte| {
                write!(hex, "{byte:02x}").unwrap_or_default();
                hex
            });
        format!("{hex}  file.mmdb\n").into_bytes()
    }
}

impl Hasher for KnownDigests {
    fn sha256(&self, bytes: &[u8]) -> Option<Digest> {
        (!self.is_refusing).then(|| digest_of(bytes))
    }
}

fn digest_of(bytes: &[u8]) -> Digest {
    let known = KNOWN.iter().find(|(input, _)| *input == bytes);
    test_support::gives_up_when(
        known.is_none(),
        "a test hashed bytes whose SHA-256 KnownDigests doesn't hold",
    );
    known.map_or_default(|(_, digest)| *digest)
}

#[cfg(test)]
mod tests {
    use super::KnownDigests;
    use crate::lists::Hasher as _;

    #[test]
    #[should_panic(expected = "a test hashed bytes whose SHA-256 KnownDigests doesn't hold")]
    fn refuses_to_make_up_a_digest_it_does_not_hold() {
        let _ignored = KnownDigests::default().sha256(b"bytes no table holds");
    }
}
