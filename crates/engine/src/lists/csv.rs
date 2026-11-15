use std::borrow::Cow;

pub(crate) struct Record<Field> {
    pub(crate) line: usize,
    pub(crate) fields: Vec<Field>,
}

impl<Field: AsRef<str>> Record<Field> {
    pub(crate) fn is_blank(&self) -> bool {
        self.fields.len() == 1
            && self
                .fields
                .first()
                .is_some_and(|field| field.as_ref().trim().is_empty())
    }
}

pub(crate) fn is_blank(fields: &[Cow<'_, [u8]>]) -> bool {
    fields.len() == 1
        && fields
            .first()
            .is_some_and(|field| String::from_utf8_lossy(field).trim().is_empty())
}

pub(crate) fn rows(text: &str) -> impl Iterator<Item = Record<Cow<'_, str>>> {
    let mut rows = Rows::new(text.as_bytes());
    let mut width = 0;
    std::iter::from_fn(move || {
        let mut fields = Vec::with_capacity(width);
        let line = rows.next_into(&mut fields)?;
        width = fields.len();
        Some(Record {
            line,
            fields: fields.into_iter().map(text_of).collect(),
        })
    })
}

fn text_of(field: Cow<'_, [u8]>) -> Cow<'_, str> {
    match field {
        Cow::Borrowed(bytes) => String::from_utf8_lossy(bytes),
        Cow::Owned(bytes) => Cow::Owned(String::from_utf8_lossy(&bytes).into_owned()),
    }
}

#[cfg(test)]
pub(crate) fn records(text: &str) -> impl Iterator<Item = Record<String>> + '_ {
    rows(text).map(|row| Record {
        line: row.line,
        fields: row.fields.into_iter().map(Cow::into_owned).collect(),
    })
}

pub(crate) struct Rows<'input> {
    bytes: &'input [u8],
    position: usize,
    line: usize,
}

#[derive(PartialEq)]
enum Ending {
    Field,
    Record,
    Input,
}

impl<'input> Rows<'input> {
    pub(crate) fn new(bytes: &'input [u8]) -> Self {
        Self {
            bytes,
            position: 0,
            line: 1,
        }
    }

    pub(crate) fn next_into(&mut self, fields: &mut Vec<Cow<'input, [u8]>>) -> Option<usize> {
        fields.clear();
        if self.position >= self.bytes.len() {
            return None;
        }
        let line = self.line;
        loop {
            let (field, ending) = self.field();
            fields.push(field);
            if ending != Ending::Field {
                return Some(line);
            }
        }
    }

    fn field(&mut self) -> (Cow<'input, [u8]>, Ending) {
        let bytes = self.bytes;
        let mut field = Cow::Borrowed(&[][..]);
        let mut is_quoted = false;
        let mut run = self.position;
        let mut index = self.position;
        loop {
            let Some(found) = bytes.get(index..).and_then(|rest| {
                if is_quoted {
                    quoted_special(rest)
                } else {
                    special(rest)
                }
            }) else {
                append(&mut field, bytes.get(run..).unwrap_or_default());
                self.position = bytes.len();
                return (field, Ending::Input);
            };
            index += found;
            let next = bytes.get(index + 1).copied();
            match bytes.get(index).copied() {
                Some(b'"') => {
                    append(&mut field, bytes.get(run..index).unwrap_or_default());
                    if is_quoted && next == Some(b'"') {
                        append(&mut field, bytes.get(index..=index).unwrap_or_default());
                        index += 2;
                    } else {
                        is_quoted = !is_quoted;
                        index += 1;
                    }
                    run = index;
                }
                Some(b',') if !is_quoted => {
                    append(&mut field, bytes.get(run..index).unwrap_or_default());
                    self.position = index + 1;
                    return (field, Ending::Field);
                }
                Some(b'\r') if !is_quoted && matches!(next, None | Some(b'\n')) => {
                    append(&mut field, bytes.get(run..index).unwrap_or_default());
                    index += 1;
                    run = index;
                }
                Some(b'\n') if !is_quoted => {
                    self.line += 1;
                    append(&mut field, bytes.get(run..index).unwrap_or_default());
                    self.position = index + 1;
                    return (field, Ending::Record);
                }
                Some(b'\n') => {
                    self.line += 1;
                    index += 1;
                }
                _ => index += 1,
            }
        }
    }
}

fn append<'input>(field: &mut Cow<'input, [u8]>, piece: &'input [u8]) {
    if piece.is_empty() {
        return;
    }
    if field.is_empty() {
        *field = Cow::Borrowed(piece);
    } else {
        field.to_mut().extend_from_slice(piece);
    }
}

const ONES: u64 = u64::from_le_bytes([1; 8]);
const HIGHS: u64 = u64::from_le_bytes([0x80; 8]);

fn special(bytes: &[u8]) -> Option<usize> {
    first(bytes, |word| {
        holding(word, b'"') | holding(word, b',') | holding(word, b'\r') | holding(word, b'\n')
    })
    .or_else(|| last(bytes, |byte| matches!(byte, b'"' | b',' | b'\r' | b'\n')))
}

fn quoted_special(bytes: &[u8]) -> Option<usize> {
    first(bytes, |word| holding(word, b'"') | holding(word, b'\n'))
        .or_else(|| last(bytes, |byte| matches!(byte, b'"' | b'\n')))
}

fn first(bytes: &[u8], found: impl Fn(u64) -> u64) -> Option<usize> {
    let (words, _) = bytes.as_chunks::<8>();
    words.iter().enumerate().find_map(|(number, word)| {
        let found = found(u64::from_le_bytes(*word));
        (found != 0).then(|| number * 8 + found.trailing_zeros() as usize / 8)
    })
}

fn last(bytes: &[u8], is_special: impl Fn(&u8) -> bool) -> Option<usize> {
    let (words, remainder) = bytes.as_chunks::<8>();
    remainder
        .iter()
        .position(is_special)
        .map(|found| words.len() * 8 + found)
}

fn holding(word: u64, byte: u8) -> u64 {
    let difference = word ^ (ONES * u64::from(byte));
    difference.wrapping_sub(ONES) & !difference & HIGHS
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    use super::{Rows, is_blank, quoted_special, records, special};

    fn fixed(cases: u32) -> ProptestConfig {
        ProptestConfig {
            cases,
            rng_seed: RngSeed::Fixed(0),
            failure_persistence: None,
            ..ProptestConfig::default()
        }
    }

    fn rows(text: &str) -> Vec<String> {
        records(text)
            .map(|record| format!("{}:{}", record.line, record.fields.join("|")))
            .collect()
    }

    #[test]
    fn reads_quoted_fields_as_the_registry_writes_them() {
        let text = r#"0.0.0.0/8,"""This network""","[RFC 791, Section 3.2]",1981-09,N/A,True"#;
        let record = records(text).next().expect("a record");
        assert_eq!(record.line, 1);
        assert_eq!(
            record.fields,
            [
                "0.0.0.0/8",
                "\"This network\"",
                "[RFC 791, Section 3.2]",
                "1981-09",
                "N/A",
                "True"
            ]
        );
        assert_eq!(
            records(r#""",,x"#)
                .map(|record| record.fields)
                .collect::<Vec<_>>(),
            [vec!["", "", "x"]]
        );
    }

    #[test]
    fn reads_a_record_across_the_lines_of_a_quoted_field() {
        let text = "MA-L,001122,\"Split, Inc.\",\"First line\r\nSecond line\"\r\nMA-L,334455,Last,One line\r\n";
        assert_eq!(
            rows(text),
            [
                "1:MA-L|001122|Split, Inc.|First line\r\nSecond line",
                "3:MA-L|334455|Last|One line"
            ]
        );
    }

    #[test]
    fn reads_one_record_a_line_and_no_empty_record_after_the_last_break() {
        let text = "ASN,Entity\n1442,First\n\n3223,Second\r\n";
        assert_eq!(
            rows(text),
            ["1:ASN|Entity", "2:1442|First", "3:", "4:3223|Second"]
        );
        assert!(records("").next().is_none());
        assert_eq!(rows("a\r"), ["1:a"]);
    }

    #[test]
    fn reads_only_a_carriage_return_before_a_line_break_as_a_line_ending() {
        assert_eq!(rows("a\rb"), ["1:a\rb"]);
        let text = "a\r\nb\r";
        assert_eq!(rows(text), ["1:a", "2:b"]);
    }

    #[test]
    fn tells_a_blank_record_from_one_that_carries_a_field() {
        assert!(records("\n").next().expect("a record").is_blank());
        assert!(!records("AS123").next().expect("a record").is_blank());
        assert!(!records(",").next().expect("a record").is_blank());
    }

    #[test]
    fn tells_a_blank_row_of_bytes_from_one_that_carries_a_field() {
        let blank = |fields: &[&'static [u8]]| {
            let fields: Vec<Cow<'_, [u8]>> =
                fields.iter().map(|field| Cow::Borrowed(*field)).collect();
            is_blank(&fields)
        };
        assert!(blank(&[b" \t"]));
        assert!(blank(&[b""]));
        assert!(!blank(&[b"AS123"]));
        assert!(!blank(&[b"", b"AS123"]));
        assert!(!blank(&[b"", b""]));
        assert!(!blank(&[]));
    }

    #[test]
    fn lends_every_field_from_the_input_unless_a_doubled_quote_splits_it() {
        let input = b"plain,\"quoted, with a comma\",\"\"\"doubled\"\"\"\r\n";
        let mut fields = Vec::new();
        assert_eq!(Rows::new(input).next_into(&mut fields), Some(1));
        let lent: Vec<_> = fields
            .iter()
            .map(|field| matches!(field, Cow::Borrowed(_)))
            .collect();
        assert_eq!(lent, [true, true, false]);
        assert_eq!(
            fields,
            [&b"plain"[..], b"quoted, with a comma", b"\"doubled\""]
        );
    }

    proptest! {
        #![proptest_config(fixed(512))]

        #[test]
        fn finds_the_same_first_special_byte_a_word_at_a_time(
            bytes in prop::collection::vec(
                prop_oneof![
                    16 => Just(b'a'),
                    1 => prop::sample::select(vec![b'"', b',', b'\r', b'\n', 0x80, 0xFF]),
                ],
                0..64,
            )
        ) {
            prop_assert_eq!(
                special(&bytes),
                bytes.iter().position(|byte| matches!(byte, b'"' | b',' | b'\r' | b'\n'))
            );
            prop_assert_eq!(
                quoted_special(&bytes),
                bytes.iter().position(|byte| matches!(byte, b'"' | b'\n'))
            );
        }
    }
}
