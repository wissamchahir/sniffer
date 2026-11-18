use std::io::Read as _;

use flate2::read::GzDecoder;

pub(super) fn inflate(packed: &[u8]) -> Option<Vec<u8>> {
    let trailer = packed.last_chunk::<4>()?;
    let length = usize::try_from(u32::from_le_bytes(*trailer)).ok()?;
    let mut bytes = Vec::with_capacity(length);
    GzDecoder::new(packed).read_to_end(&mut bytes).ok()?;
    Some(bytes)
}
