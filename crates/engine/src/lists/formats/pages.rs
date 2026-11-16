use super::super::SHA_256_BYTES;
use super::super::catalogue::CatalogueLink;
use super::{ParseError, text};

const HEX_DIGITS_PER_BYTE: usize = 2;
const SHA_256_HEX_DIGITS: usize = SHA_256_BYTES * HEX_DIGITS_PER_BYTE;

pub(crate) fn link(page: &str, link: CatalogueLink) -> Result<&str, ParseError> {
    let CatalogueLink { starts, ends } = link;
    if starts.is_empty() || ends.is_empty() {
        return Err(ParseError::NoPageLink);
    }
    let mut found: Option<&str> = None;
    let mut rest = page;
    while let Some(start) = rest.find(starts) {
        let tail = rest.get(start..).unwrap_or_default();
        let end = tail
            .get(starts.len()..)
            .and_then(|path| {
                path.find(|character: char| {
                    !(character.is_ascii_alphanumeric()
                        || matches!(character, '/' | '_' | '.' | '-'))
                })
            })
            .map_or(tail.len(), |path_end| starts.len().saturating_add(path_end));
        let candidate = tail.get(..end).unwrap_or_default();
        if candidate.ends_with(ends) {
            if let Some(known) = found
                && known != candidate
            {
                return Err(ParseError::TwoPageFiles {
                    first: known.to_owned(),
                    second: candidate.to_owned(),
                });
            }
            found = Some(candidate);
        }
        rest = tail.get(end..).unwrap_or_default();
    }
    found.ok_or_else(|| ParseError::NoPageFile {
        starts: starts.to_owned(),
        ends: ends.to_owned(),
    })
}

pub(crate) fn checksum(download: &[u8]) -> Result<[u8; SHA_256_BYTES], ParseError> {
    let refusal = || ParseError::NoChecksum;
    let digits = text(download)?
        .split_whitespace()
        .next()
        .ok_or_else(refusal)?;
    if digits.len() != SHA_256_HEX_DIGITS || !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(refusal());
    }
    let mut digest = [0; SHA_256_BYTES];
    for (index, byte) in digest.iter_mut().enumerate() {
        let from = index.saturating_mul(HEX_DIGITS_PER_BYTE);
        *byte = digits
            .get(from..from.saturating_add(HEX_DIGITS_PER_BYTE))
            .and_then(|pair| u8::from_str_radix(pair, 16).ok())
            .ok_or_else(refusal)?;
    }
    Ok(digest)
}
