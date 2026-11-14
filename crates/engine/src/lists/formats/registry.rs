use super::super::csv::{Rows, is_blank};
use super::super::index::Makers;
use super::ParseError;

pub(crate) fn makers(download: &[u8]) -> Result<Makers, ParseError> {
    let mut rows = Rows::new(download);
    let mut fields = Vec::new();
    rows.next_into(&mut fields);
    let column = |name: &str| fields.iter().position(|field| **field == *name.as_bytes());
    let (assignment, organization) = column("Assignment")
        .zip(column("Organization Name"))
        .ok_or_else(|| ParseError::NoColumns {
            list: "the registry".to_owned(),
            columns: "Assignment and Organization Name".to_owned(),
        })?;
    let mut kept = Vec::new();
    while let Some(line) = rows.next_into(&mut fields) {
        if is_blank(&fields) {
            continue;
        }
        let row = fields
            .get(assignment)
            .and_then(|digits| std::str::from_utf8(digits).ok())
            .and_then(prefix)
            .zip(
                fields
                    .get(organization)
                    .map(|maker| String::from_utf8_lossy(maker).trim().into()),
            )
            .ok_or(ParseError::NoAssignment { line })?;
        kept.push(row);
    }
    Ok(Makers::keeping_the_first(kept))
}

fn prefix(digits: &str) -> Option<[u8; 3]> {
    if digits.len() != 6 || !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let [_, first, second, third] = u32::from_str_radix(digits, 16).ok()?.to_be_bytes();
    Some([first, second, third])
}
