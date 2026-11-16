use std::fmt::Write as _;

use super::{Hasher, SHA_256_BYTES};
use crate::test_support;
use crate::test_support::fixtures::{COUNTRIES, NETWORKS};

const ABC_FROM_FIPS_180_2_APPENDIX_B_1: (&[u8], Digest) = (
    b"abc",
    [
        0xBA, 0x78, 0x16, 0xBF, 0x8F, 0x01, 0xCF, 0xEA, 0x41, 0x41, 0x40, 0xDE, 0x5D, 0xAE, 0x22,
        0x23, 0xB0, 0x03, 0x61, 0xA3, 0x96, 0x17, 0x7A, 0x9C, 0xB4, 0x10, 0xFF, 0x61, 0xF2, 0x00,
        0x15, 0xAD,
    ],
);

const COUNTRIES_FROM_SHASUM_A_256: (&[u8], Digest) = (
    COUNTRIES,
    [
        0x96, 0xF6, 0x0D, 0xFB, 0xE4, 0x97, 0xB0, 0x46, 0x91, 0x50, 0x3E, 0x35, 0x44, 0x43, 0x1C,
        0x36, 0x8E, 0xBD, 0xBC, 0xAC, 0x30, 0xF3, 0xD9, 0x0E, 0xE3, 0x82, 0xBD, 0xAB, 0x3B, 0xE3,
        0xE8, 0x98,
    ],
);

const NETWORKS_FROM_SHASUM_A_256: (&[u8], Digest) = (
    NETWORKS,
    [
        0xC9, 0x06, 0xE5, 0x95, 0xF6, 0x13, 0x7A, 0x74, 0x8B, 0xCA, 0x34, 0x4B, 0x85, 0xE2, 0x16,
        0x7E, 0x7A, 0x14, 0xE0, 0x3A, 0x6E, 0x35, 0xFE, 0xEE, 0xB9, 0xB2, 0xC7, 0xCB, 0xD2, 0x2E,
        0x1E, 0x7D,
    ],
);

const ANOTHER_FILE_FROM_SHASUM_A_256: (&[u8], Digest) = (
    b"another file",
    [
        0x10, 0x0E, 0xF6, 0xA7, 0x1B, 0xAC, 0x92, 0x5F, 0x70, 0x9F, 0xE9, 0xC1, 0x14, 0xC6, 0x04,
        0x60, 0xBF, 0x6E, 0x47, 0x2C, 0xFD, 0xB9, 0xD4, 0x4B, 0xD8, 0xAD, 0xF1, 0x69, 0x81, 0x35,
        0x26, 0x0F,
    ],
);

const NOT_A_DATABASE_FROM_SHASUM_A_256: (&[u8], Digest) = (
    b"not a database",
    [
        0x9E, 0xAE, 0xD1, 0xA5, 0x00, 0xD1, 0xC8, 0x8F, 0x2A, 0x68, 0xF5, 0xCA, 0x13, 0x87, 0x5F,
        0xE3, 0x8F, 0xC1, 0xB5, 0xF9, 0xB3, 0x94, 0x55, 0x5C, 0x8D, 0x34, 0x61, 0x8D, 0x63, 0x4F,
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
