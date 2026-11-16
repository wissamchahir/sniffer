use std::str;

use super::super::csv::{Rows, is_blank};
use super::super::index::{AssignmentSize, Makers};
use super::ParseError;
use crate::text::{BITS_PER_HEXADECIMAL_DIGIT, HEXADECIMAL_RADIX};

pub(crate) fn makers(download: &[u8], size: AssignmentSize) -> Result<Makers, ParseError> {
    let mut rows = Rows::new(download);
    let mut fields = Vec::new();
    rows.next_into(&mut fields);
    let column = |name: &str| fields.iter().position(|field| **field == *name.as_bytes());
    let (assignment, organization) = column("Assignment")
        .zip(column("Organization Name"))
        .ok_or(ParseError::NoMakerColumns)?;
    let mut kept = Vec::new();
    while let Some(line) = rows.next_into(&mut fields) {
        if is_blank(&fields) {
            continue;
        }
        let row = fields
            .get(assignment)
            .and_then(|digits| str::from_utf8(digits).ok())
            .and_then(|digits| prefix(digits, size))
            .zip(
                fields
                    .get(organization)
                    .map(|maker| String::from_utf8_lossy(maker).trim().into()),
            )
            .ok_or(ParseError::NoAssignment { line })?;
        kept.push(row);
    }
    Ok(Makers::keeping_the_first(size, kept))
}

fn prefix(digits: &str, size: AssignmentSize) -> Option<u64> {
    let bits = u32::try_from(digits.len())
        .ok()?
        .saturating_mul(BITS_PER_HEXADECIMAL_DIGIT);
    if bits != size.bits() || !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(digits, HEXADECIMAL_RADIX).ok()
}
