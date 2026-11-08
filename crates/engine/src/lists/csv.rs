pub(crate) fn fields(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut field = String::new();
    let mut is_quoted = false;
    let mut characters = line.chars().peekable();
    while let Some(character) = characters.next() {
        match character {
            '"' if is_quoted && characters.peek() == Some(&'"') => {
                field.push('"');
                characters.next();
            }
            '"' => is_quoted = !is_quoted,
            ',' if !is_quoted => fields.push(std::mem::take(&mut field)),
            other => field.push(other),
        }
    }
    fields.push(field);
    fields
}

#[cfg(test)]
mod tests {
    use super::fields;

    #[test]
    fn reads_quoted_fields_as_the_registry_writes_them() {
        assert_eq!(
            fields(r#"0.0.0.0/8,"""This network""","[RFC 791, Section 3.2]",1981-09,N/A,True"#),
            [
                "0.0.0.0/8",
                "\"This network\"",
                "[RFC 791, Section 3.2]",
                "1981-09",
                "N/A",
                "True"
            ]
        );
        assert_eq!(fields(r#""",,x"#), ["", "", "x"]);
    }
}
