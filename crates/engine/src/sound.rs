#[cfg(windows)]
mod windows;

#[cfg(windows)]
pub use windows::play;

use crate::alerts::Volume;
#[cfg(windows)]
use crate::message::Message;

const RIFF: &[u8; 4] = b"RIFF";
const WAVE: &[u8; 4] = b"WAVE";
const FORMAT: &[u8; 4] = b"fmt ";
const DATA: &[u8; 4] = b"data";
const PCM: u16 = 1;
const EXTENSIBLE: u16 = 0xFFFE;
const HEADER: usize = 12;
const CHUNK_HEADER: usize = 8;
const SILENCE_OF_BYTES: i32 = 128;
const PERCENT: i32 = 100;

#[cfg(windows)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Unplayed {
    Unnamed(Message),
    Unread(Message),
    Poisoned,
    Refused,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Samples {
    Bytes,
    Shorts,
}

#[must_use]
pub fn scaled(wave: &[u8], volume: Volume) -> Option<Vec<u8>> {
    if wave.get(..4)? != RIFF || wave.get(8..HEADER)? != WAVE {
        return None;
    }
    let mut samples = None;
    let mut offset = HEADER;
    while let Some(header) = wave.get(offset..offset.checked_add(CHUNK_HEADER)?) {
        let (name, size) = header.split_at(4);
        let length = usize::try_from(u32::from_le_bytes(size.try_into().ok()?)).ok()?;
        let start = offset.checked_add(CHUNK_HEADER)?;
        let end = start.checked_add(length)?;
        if name == FORMAT {
            samples = Some(samples_of(wave.get(start..end)?)?);
        } else if name == DATA {
            let mut louder = wave.to_vec();
            scale(louder.get_mut(start..end)?, samples?, volume);
            return Some(louder);
        }
        offset = end.checked_add(length & 1)?;
    }
    None
}

fn samples_of(format: &[u8]) -> Option<Samples> {
    let tag = u16::from_le_bytes(format.get(..2)?.try_into().ok()?);
    let bits = u16::from_le_bytes(format.get(14..16)?.try_into().ok()?);
    if tag != PCM && tag != EXTENSIBLE {
        return None;
    }
    match bits {
        8 => Some(Samples::Bytes),
        16 => Some(Samples::Shorts),
        _ => None,
    }
}

fn scale(data: &mut [u8], samples: Samples, volume: Volume) {
    let percent = i32::from(volume.percent());
    match samples {
        Samples::Bytes => {
            for byte in data {
                let centered = i32::from(*byte).saturating_sub(SILENCE_OF_BYTES);
                let quieter = part(centered, percent).saturating_add(SILENCE_OF_BYTES);
                *byte = u8::try_from(quieter).unwrap_or(u8::MAX);
            }
        }
        Samples::Shorts => {
            for pair in data.as_chunks_mut::<2>().0 {
                let sample = i32::from(i16::from_le_bytes(*pair));
                *pair = i16::try_from(part(sample, percent))
                    .unwrap_or(i16::MAX)
                    .to_le_bytes();
            }
        }
    }
}

fn part(sample: i32, percent: i32) -> i32 {
    sample
        .saturating_mul(percent)
        .checked_div(PERCENT)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests;
