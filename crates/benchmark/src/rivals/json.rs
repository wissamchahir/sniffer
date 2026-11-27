#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::fmt::{self, Write as _};
use std::iter::Peekable;
use std::str::Chars;

const DEEPEST: usize = 32;

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Json {
    Null,
    Bool(bool),
    Unsigned(u64),
    Signed(i64),
    Float(f64),
    Text(String),
    Array(Vec<Json>),
    Object(BTreeMap<String, Json>),
}

impl Json {
    pub(crate) fn object<'name>(fields: impl IntoIterator<Item = (&'name str, Self)>) -> Self {
        Self::Object(
            fields
                .into_iter()
                .map(|(name, value)| (name.to_owned(), value))
                .collect(),
        )
    }

    pub(crate) fn parse(text: &str) -> Option<Self> {
        let mut reader = Reader {
            chars: text.chars().peekable(),
        };
        let value = reader.value(0)?;
        reader.skip_space();
        reader.chars.peek().is_none().then_some(value)
    }

    pub(crate) fn get(&self, name: &str) -> Option<&Self> {
        match self {
            Self::Object(fields) => fields.get(name),
            Self::Null
            | Self::Bool(_)
            | Self::Unsigned(_)
            | Self::Signed(_)
            | Self::Float(_)
            | Self::Text(_)
            | Self::Array(_) => None,
        }
    }

    pub(crate) fn as_array(&self) -> Option<&[Self]> {
        match self {
            Self::Array(items) => Some(items),
            Self::Null
            | Self::Bool(_)
            | Self::Unsigned(_)
            | Self::Signed(_)
            | Self::Float(_)
            | Self::Text(_)
            | Self::Object(_) => None,
        }
    }

    pub(crate) fn as_str(&self) -> Option<&str> {
        match self {
            Self::Text(text) => Some(text),
            Self::Null
            | Self::Bool(_)
            | Self::Unsigned(_)
            | Self::Signed(_)
            | Self::Float(_)
            | Self::Array(_)
            | Self::Object(_) => None,
        }
    }

    pub(crate) fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Unsigned(number) => Some(*number),
            Self::Null
            | Self::Bool(_)
            | Self::Signed(_)
            | Self::Float(_)
            | Self::Text(_)
            | Self::Array(_)
            | Self::Object(_) => None,
        }
    }
}

impl From<bool> for Json {
    fn from(value: bool) -> Self {
        Self::Bool(value)
    }
}

impl From<u64> for Json {
    fn from(value: u64) -> Self {
        Self::Unsigned(value)
    }
}

impl From<i64> for Json {
    fn from(value: i64) -> Self {
        Self::Signed(value)
    }
}

impl From<usize> for Json {
    fn from(value: usize) -> Self {
        Self::Unsigned(u64::try_from(value).unwrap_or(u64::MAX))
    }
}

impl From<f64> for Json {
    fn from(value: f64) -> Self {
        Self::Float(value)
    }
}

impl From<&str> for Json {
    fn from(value: &str) -> Self {
        Self::Text(value.to_owned())
    }
}

impl From<String> for Json {
    fn from(value: String) -> Self {
        Self::Text(value)
    }
}

impl<Item: Into<Self>> From<Option<Item>> for Json {
    fn from(value: Option<Item>) -> Self {
        value.map_or(Self::Null, Into::into)
    }
}

impl<Item: Into<Self>> From<Vec<Item>> for Json {
    fn from(value: Vec<Item>) -> Self {
        Self::Array(value.into_iter().map(Into::into).collect())
    }
}

impl fmt::Display for Json {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Null => formatter.write_str("null"),
            Self::Bool(value) => write!(formatter, "{value}"),
            Self::Unsigned(number) => write!(formatter, "{number}"),
            Self::Signed(number) => write!(formatter, "{number}"),
            Self::Float(number) => write_float(formatter, *number),
            Self::Text(text) => write_text(formatter, text),
            Self::Array(items) => {
                formatter.write_char('[')?;
                for (index, item) in items.iter().enumerate() {
                    if index > 0 {
                        formatter.write_char(',')?;
                    }
                    write!(formatter, "{item}")?;
                }
                formatter.write_char(']')
            }
            Self::Object(fields) => {
                formatter.write_char('{')?;
                for (index, (name, value)) in fields.iter().enumerate() {
                    if index > 0 {
                        formatter.write_char(',')?;
                    }
                    write_text(formatter, name)?;
                    write!(formatter, ":{value}")?;
                }
                formatter.write_char('}')
            }
        }
    }
}

struct Reader<'text> {
    chars: Peekable<Chars<'text>>,
}

impl Reader<'_> {
    fn skip_space(&mut self) {
        while self.chars.next_if(char::is_ascii_whitespace).is_some() {}
    }

    fn value(&mut self, depth: usize) -> Option<Json> {
        if depth > DEEPEST {
            return None;
        }
        self.skip_space();
        match *self.chars.peek()? {
            '{' => self.object(depth),
            '[' => self.array(depth),
            '"' => self.text().map(Json::Text),
            't' => self.word("true", Json::Bool(true)),
            'f' => self.word("false", Json::Bool(false)),
            'n' => self.word("null", Json::Null),
            _ => self.number(),
        }
    }

    fn word(&mut self, word: &str, value: Json) -> Option<Json> {
        word.chars()
            .all(|expected| self.chars.next() == Some(expected))
            .then_some(value)
    }

    fn number(&mut self) -> Option<Json> {
        let mut digits = String::new();
        while let Some(character) = self
            .chars
            .next_if(|character| matches!(character, '0'..='9' | '-' | '+' | '.' | 'e' | 'E'))
        {
            digits.push(character);
        }
        if let Ok(number) = digits.parse::<u64>() {
            return Some(Json::Unsigned(number));
        }
        if let Ok(number) = digits.parse::<i64>() {
            return Some(Json::Signed(number));
        }
        digits.parse::<f64>().ok().map(Json::Float)
    }

    fn array(&mut self, depth: usize) -> Option<Json> {
        self.chars.next();
        let mut items = Vec::new();
        self.skip_space();
        if self.chars.next_if_eq(&']').is_some() {
            return Some(Json::Array(items));
        }
        loop {
            items.push(self.value(depth.saturating_add(1))?);
            self.skip_space();
            match self.chars.next()? {
                ',' => {}
                ']' => return Some(Json::Array(items)),
                _ => return None,
            }
        }
    }

    fn object(&mut self, depth: usize) -> Option<Json> {
        self.chars.next();
        let mut fields = BTreeMap::new();
        self.skip_space();
        if self.chars.next_if_eq(&'}').is_some() {
            return Some(Json::Object(fields));
        }
        loop {
            self.skip_space();
            let name = self.text()?;
            self.skip_space();
            self.chars.next_if_eq(&':')?;
            fields.insert(name, self.value(depth.saturating_add(1))?);
            self.skip_space();
            match self.chars.next()? {
                ',' => {}
                '}' => return Some(Json::Object(fields)),
                _ => return None,
            }
        }
    }

    fn text(&mut self) -> Option<String> {
        self.chars.next_if_eq(&'"')?;
        let mut text = String::new();
        loop {
            match self.chars.next()? {
                '"' => return Some(text),
                '\\' => text.push(self.escaped()?),
                character if character < ' ' => return None,
                character => text.push(character),
            }
        }
    }

    fn escaped(&mut self) -> Option<char> {
        match self.chars.next()? {
            '"' => Some('"'),
            '\\' => Some('\\'),
            '/' => Some('/'),
            'b' => Some('\u{8}'),
            'f' => Some('\u{c}'),
            'n' => Some('\n'),
            'r' => Some('\r'),
            't' => Some('\t'),
            'u' => self.unit(),
            _ => None,
        }
    }

    fn unit(&mut self) -> Option<char> {
        let first = self.hexadecimal()?;
        if (0xD800..0xDC00).contains(&first) {
            self.chars.next_if_eq(&'\\')?;
            self.chars.next_if_eq(&'u')?;
            let second = self.hexadecimal()?;
            return char::decode_utf16([first, second]).next()?.ok();
        }
        char::from_u32(u32::from(first))
    }

    fn hexadecimal(&mut self) -> Option<u16> {
        let mut value = 0_u32;
        for _ in 0_u8..4 {
            let digit = self.chars.next()?.to_digit(16)?;
            value = value.checked_mul(16)?.checked_add(digit)?;
        }
        u16::try_from(value).ok()
    }
}

fn write_float(formatter: &mut fmt::Formatter<'_>, number: f64) -> fmt::Result {
    if !number.is_finite() {
        return formatter.write_str("null");
    }
    let digits = number.to_string();
    formatter.write_str(&digits)?;
    if digits.contains('.') {
        Ok(())
    } else {
        formatter.write_str(".0")
    }
}

fn write_text(formatter: &mut fmt::Formatter<'_>, text: &str) -> fmt::Result {
    formatter.write_char('"')?;
    for character in text.chars() {
        match character {
            '"' => formatter.write_str("\\\"")?,
            '\\' => formatter.write_str("\\\\")?,
            '\n' => formatter.write_str("\\n")?,
            '\r' => formatter.write_str("\\r")?,
            '\t' => formatter.write_str("\\t")?,
            '\u{8}' => formatter.write_str("\\b")?,
            '\u{c}' => formatter.write_str("\\f")?,
            control if control < ' ' => write!(formatter, "\\u{:04x}", u32::from(control))?,
            other => formatter.write_char(other)?,
        }
    }
    formatter.write_char('"')
}
