use super::super::csv::records;
use super::super::index::Makers;
use super::ParseError;

pub(crate) fn makers(download: &[u8]) -> Result<Makers, ParseError> {
    let registry = String::from_utf8_lossy(download);
    let mut rows = records(&registry);
    let header = rows.next().map(|row| row.fields).unwrap_or_default();
    let column = |name: &str| header.iter().position(|field| field == name);
    let (assignment, organization) = column("Assignment")
        .zip(column("Organization Name"))
        .ok_or_else(|| ParseError::NoColumns {
            list: "the registry".to_owned(),
            columns: "Assignment and Organization Name".to_owned(),
        })?;
    rows.filter(|row| !row.is_blank())
        .map(|row| {
            row.fields
                .get(assignment)
                .and_then(|digits| prefix(digits))
                .zip(
                    row.fields
                        .get(organization)
                        .map(|maker| maker.trim().into()),
                )
                .ok_or(ParseError::NoAssignment { line: row.line })
        })
        .collect::<Result<Vec<_>, _>>()
        .map(Makers::keeping_the_first)
}

fn prefix(digits: &str) -> Option<[u8; 3]> {
    if digits.len() != 6 || !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let [_, first, second, third] = u32::from_str_radix(digits, 16).ok()?.to_be_bytes();
    Some([first, second, third])
}
