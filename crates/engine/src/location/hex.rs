use std::fmt;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum HexProblem {
    NotHexadecimal,
    OddDigits,
}

impl fmt::Display for HexProblem {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotHexadecimal => write!(
                formatter,
                "the file holds a character that is not hexadecimal or whitespace"
            ),
            Self::OddDigits => write!(
                formatter,
                "the file holds a digit count that is not a whole byte"
            ),
        }
    }
}

pub(crate) fn decode(text: &str) -> Result<Vec<u8>, HexProblem> {
    let digits: Vec<u8> = text
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    if digits.iter().any(|digit| !digit.is_ascii_hexdigit()) {
        return Err(HexProblem::NotHexadecimal);
    }
    if !digits.len().is_multiple_of(2) {
        return Err(HexProblem::OddDigits);
    }
    let mut bytes = Vec::with_capacity(digits.len() / 2);
    for pair in digits.as_chunks::<2>().0 {
        let [first, second] = *pair;
        bytes.push(nibble(first) << 4_i32 | nibble(second));
    }
    Ok(bytes)
}

fn nibble(digit: u8) -> u8 {
    match digit {
        b'0'..=b'9' => digit.saturating_sub(b'0'),
        b'a'..=b'f' => digit.saturating_sub(b'a').saturating_add(10),
        _ => digit.saturating_sub(b'A').saturating_add(10),
    }
}

#[cfg(test)]
mod tests {
    use super::{HexProblem, decode};

    #[test]
    fn reads_bytes_from_hexadecimal_digits_and_whitespace() {
        assert_eq!(
            decode("00 ff\n1a\tB2\r\n"),
            Ok(vec![0x00, 0xFF, 0x1A, 0xB2])
        );
        assert_eq!(decode(""), Ok(Vec::new()));
    }

    #[test]
    fn refuses_a_digit_count_that_leaves_half_a_byte() {
        assert_eq!(
            decode("abc").err().map(|problem| problem.to_string()),
            Some("the file holds a digit count that is not a whole byte".to_owned())
        );
        assert_eq!(decode("ab c"), Err(HexProblem::OddDigits));
    }

    #[test]
    fn refuses_a_character_that_is_not_hexadecimal_or_whitespace() {
        assert_eq!(
            decode("00zz").err().map(|problem| problem.to_string()),
            Some("the file holds a character that is not hexadecimal or whitespace".to_owned())
        );
        assert_eq!(decode("0g"), Err(HexProblem::NotHexadecimal));
    }
}
