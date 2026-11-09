use std::iter::Peekable;
use std::str::Chars;

pub(crate) struct Record {
    pub(crate) line: usize,
    pub(crate) fields: Vec<String>,
}

impl Record {
    pub(crate) fn is_blank(&self) -> bool {
        self.fields.len() == 1
            && self
                .fields
                .first()
                .is_some_and(|field| field.trim().is_empty())
    }
}

pub(crate) fn records(text: &str) -> Records<'_> {
    Records {
        characters: text.chars().peekable(),
        is_quoted: false,
        line: 1,
    }
}

pub(crate) struct Records<'text> {
    characters: Peekable<Chars<'text>>,
    is_quoted: bool,
    line: usize,
}

impl Iterator for Records<'_> {
    type Item = Record;

    fn next(&mut self) -> Option<Record> {
        let line = self.line;
        let mut fields = Vec::new();
        let mut field = String::new();
        let mut has_characters = false;
        while let Some(character) = self.characters.next() {
            has_characters = true;
            match character {
                '"' if self.is_quoted && self.characters.peek() == Some(&'"') => {
                    field.push('"');
                    self.characters.next();
                }
                '"' => self.is_quoted = !self.is_quoted,
                ',' if !self.is_quoted => fields.push(std::mem::take(&mut field)),
                '\r' if !self.is_quoted && matches!(self.characters.peek(), None | Some('\n')) => {}
                '\n' => {
                    self.line += 1;
                    if self.is_quoted {
                        field.push('\n');
                        continue;
                    }
                    fields.push(field);
                    return Some(Record { line, fields });
                }
                other => field.push(other),
            }
        }
        if !has_characters {
            return None;
        }
        fields.push(field);
        Some(Record { line, fields })
    }
}

#[cfg(test)]
mod tests {
    use super::records;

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
}
