use std::borrow::Cow;
use std::fmt;
use std::ops::Range;

const HIGH_SURROGATES: Range<u32> = 0xD800..0xDC00;
const LOW_SURROGATES: Range<u32> = 0xDC00..0xE000;
const SUPPLEMENTARY_CODE_POINT_BASE: u32 = 0x10000;
const SURROGATE_PAYLOAD_BITS: u32 = 10;
const ESCAPE_HEX_DIGITS: usize = 4;
const EVERY_BYTE: u64 = u64::from_le_bytes([1; size_of::<u64>()]);
const EVERY_TOP_BIT: u64 = EVERY_BYTE << (u8::BITS - 1);

fn zero_bytes(word: u64) -> u64 {
    word.wrapping_sub(EVERY_BYTE) & !word & EVERY_TOP_BIT
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Step<'text> {
    Key(Cow<'text, str>),
    Index(usize),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Scalar<'text> {
    Text(Cow<'text, str>),
    Number(&'text str),
    Boolean(bool),
    Null,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum JsonEvent<'text> {
    Object,
    List,
    End,
    Scalar(Scalar<'text>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum JsonError {
    NotJson { offset: usize },
    TooDeep { offset: usize, deepest: usize },
}

impl fmt::Display for JsonError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotJson { offset } => write!(formatter, "not JSON at byte {offset}"),
            Self::TooDeep { offset, deepest } => {
                write!(
                    formatter,
                    "nested deeper than {deepest} levels at byte {offset}"
                )
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Part<'name> {
    Key(&'name str),
    Each,
    Any,
}

pub(crate) fn texts_at<'text>(
    text: &'text str,
    deepest: usize,
    patterns: &[&[Part<'_>]],
) -> Result<Vec<Cow<'text, str>>, JsonError> {
    let mut found = Vec::new();
    visit(text, deepest, &mut |path, scalar| {
        if let Scalar::Text(text) = scalar
            && patterns.iter().any(|pattern| is_matching(pattern, path))
        {
            found.push(text);
        }
    })?;
    Ok(found)
}

fn is_matching(pattern: &[Part<'_>], path: &[Step<'_>]) -> bool {
    pattern.len() == path.len() && is_leading_to(pattern, path)
}

fn is_leading_to(pattern: &[Part<'_>], path: &[Step<'_>]) -> bool {
    path.len() <= pattern.len()
        && pattern
            .iter()
            .zip(path)
            .all(|(part, step)| match (part, step) {
                (Part::Key(name), Step::Key(key)) => name == key,
                (Part::Each, Step::Index(_)) | (Part::Any, Step::Key(_)) => true,
                _ => false,
            })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Frame {
    Object,
    Array,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Expect {
    Value,
    KeyOrEnd,
    AfterValue,
}

struct Reader<'text, 'patterns> {
    text: &'text str,
    offset: usize,
    deepest: usize,
    frames: Vec<Frame>,
    path: Vec<Step<'text>>,
    patterns: Option<&'patterns [&'patterns [Part<'patterns>]]>,
}

pub(crate) fn visit<'text>(
    text: &'text str,
    deepest: usize,
    visitor: &mut dyn FnMut(&[Step<'text>], Scalar<'text>),
) -> Result<(), JsonError> {
    walk(text, deepest, &mut |path, event| {
        if let JsonEvent::Scalar(scalar) = event {
            visitor(path, scalar);
        }
    })
}

pub(crate) fn visit_along<'text>(
    text: &'text str,
    deepest: usize,
    patterns: &[&[Part<'_>]],
    visitor: &mut dyn FnMut(&[Step<'text>], Scalar<'text>),
) -> Result<(), JsonError> {
    read(text, deepest, Some(patterns), &mut |path, event| {
        if let JsonEvent::Scalar(scalar) = event {
            visitor(path, scalar);
        }
    })
}

pub(crate) fn walk<'text>(
    text: &'text str,
    deepest: usize,
    visitor: &mut dyn FnMut(&[Step<'text>], JsonEvent<'text>),
) -> Result<(), JsonError> {
    read(text, deepest, None, visitor)
}

fn read<'text>(
    text: &'text str,
    deepest: usize,
    patterns: Option<&[&[Part<'_>]]>,
    visitor: &mut dyn FnMut(&[Step<'text>], JsonEvent<'text>),
) -> Result<(), JsonError> {
    let mut reader = Reader {
        text,
        offset: 0,
        deepest,
        frames: Vec::new(),
        path: Vec::new(),
        patterns,
    };
    reader.document(visitor)
}

impl<'text> Reader<'text, '_> {
    fn document(
        &mut self,
        visitor: &mut dyn FnMut(&[Step<'text>], JsonEvent<'text>),
    ) -> Result<(), JsonError> {
        let mut expect = Expect::Value;
        loop {
            expect = match expect {
                Expect::Value => self.value(visitor)?,
                Expect::KeyOrEnd => {
                    self.skip_space();
                    if self.peek() == Some(b'}') {
                        self.close_empty(visitor);
                        Expect::AfterValue
                    } else {
                        self.key()?;
                        Expect::Value
                    }
                }
                Expect::AfterValue => {
                    self.skip_space();
                    let is_object = match self.frames.last() {
                        None => {
                            return if self.offset == self.text.len() {
                                Ok(())
                            } else {
                                Err(self.error())
                            };
                        }
                        Some(Frame::Object) => true,
                        Some(Frame::Array) => false,
                    };
                    if is_object {
                        match self.peek() {
                            Some(b',') => {
                                self.offset += 1;
                                self.path.pop();
                                self.key()?;
                                Expect::Value
                            }
                            Some(b'}') => {
                                self.close(visitor);
                                Expect::AfterValue
                            }
                            _ => return Err(self.error()),
                        }
                    } else {
                        match self.peek() {
                            Some(b',') => {
                                self.offset += 1;
                                self.next_index();
                                Expect::Value
                            }
                            Some(b']') => {
                                self.close(visitor);
                                Expect::AfterValue
                            }
                            _ => return Err(self.error()),
                        }
                    }
                }
            };
        }
    }

    fn enter(&mut self) -> Result<(), JsonError> {
        if self.frames.len() < self.deepest {
            Ok(())
        } else {
            Err(JsonError::TooDeep {
                offset: self.offset,
                deepest: self.deepest,
            })
        }
    }

    fn value(
        &mut self,
        visitor: &mut dyn FnMut(&[Step<'text>], JsonEvent<'text>),
    ) -> Result<Expect, JsonError> {
        if self.is_off_every_pattern() {
            self.pass_over()?;
            return Ok(Expect::AfterValue);
        }
        self.skip_space();
        match self.peek() {
            Some(b'{') => {
                self.enter()?;
                self.offset += 1;
                self.frames.push(Frame::Object);
                self.emit(visitor, JsonEvent::Object);
                Ok(Expect::KeyOrEnd)
            }
            Some(b'[') => {
                self.enter()?;
                self.offset += 1;
                self.frames.push(Frame::Array);
                self.emit(visitor, JsonEvent::List);
                self.skip_space();
                if self.peek() == Some(b']') {
                    self.close_empty(visitor);
                    Ok(Expect::AfterValue)
                } else {
                    self.path.push(Step::Index(0));
                    Ok(Expect::Value)
                }
            }
            Some(b'"') => {
                let text = self.string()?;
                self.emit(visitor, JsonEvent::Scalar(Scalar::Text(text)));
                Ok(Expect::AfterValue)
            }
            Some(b't') => {
                self.literal("true", Scalar::Boolean(true), visitor)?;
                Ok(Expect::AfterValue)
            }
            Some(b'f') => {
                self.literal("false", Scalar::Boolean(false), visitor)?;
                Ok(Expect::AfterValue)
            }
            Some(b'n') => {
                self.literal("null", Scalar::Null, visitor)?;
                Ok(Expect::AfterValue)
            }
            Some(b'-' | b'0'..=b'9') => {
                let number = self.number()?;
                self.emit(visitor, JsonEvent::Scalar(Scalar::Number(number)));
                Ok(Expect::AfterValue)
            }
            _ => Err(self.error()),
        }
    }

    fn is_off_every_pattern(&self) -> bool {
        self.patterns.is_some_and(|patterns| {
            !patterns
                .iter()
                .any(|pattern| is_leading_to(pattern, &self.path))
        })
    }

    fn pass_over(&mut self) -> Result<(), JsonError> {
        let floor = self.frames.len();
        loop {
            self.skip_space();
            match self.peek() {
                Some(b'{') => {
                    self.enter()?;
                    self.offset += 1;
                    self.frames.push(Frame::Object);
                    self.skip_space();
                    if self.peek() == Some(b'}') {
                        self.offset += 1;
                        self.frames.pop();
                    } else {
                        self.pass_over_key()?;
                        continue;
                    }
                }
                Some(b'[') => {
                    self.enter()?;
                    self.offset += 1;
                    self.frames.push(Frame::Array);
                    self.skip_space();
                    if self.peek() == Some(b']') {
                        self.offset += 1;
                        self.frames.pop();
                    } else {
                        continue;
                    }
                }
                Some(b'"') => self.pass_over_string()?,
                Some(b't') => self.word("true")?,
                Some(b'f') => self.word("false")?,
                Some(b'n') => self.word("null")?,
                Some(b'-' | b'0'..=b'9') => {
                    self.number()?;
                }
                _ => return Err(self.error()),
            }
            loop {
                if self.frames.len() == floor {
                    return Ok(());
                }
                self.skip_space();
                match (self.frames.last(), self.peek()) {
                    (Some(Frame::Object), Some(b',')) => {
                        self.offset += 1;
                        self.pass_over_key()?;
                        break;
                    }
                    (Some(Frame::Array), Some(b',')) => {
                        self.offset += 1;
                        break;
                    }
                    (Some(Frame::Object), Some(b'}')) | (Some(Frame::Array), Some(b']')) => {
                        self.offset += 1;
                        self.frames.pop();
                    }
                    _ => return Err(self.error()),
                }
            }
        }
    }

    fn pass_over_key(&mut self) -> Result<(), JsonError> {
        self.skip_space();
        if self.peek() != Some(b'"') {
            return Err(self.error());
        }
        self.pass_over_string()?;
        self.skip_space();
        if self.peek() != Some(b':') {
            return Err(self.error());
        }
        self.offset += 1;
        Ok(())
    }

    fn pass_over_string(&mut self) -> Result<(), JsonError> {
        self.offset += 1;
        loop {
            self.plain();
            match self.peek() {
                Some(b'"') => {
                    self.offset += 1;
                    return Ok(());
                }
                Some(b'\\') => {
                    self.offset += 1;
                    self.escape()?;
                }
                _ => return Err(self.error()),
            }
        }
    }

    fn plain(&mut self) {
        let mut rest = self.text.as_bytes().get(self.offset..).unwrap_or_default();
        while let Some((bytes, after)) = rest.split_first_chunk() {
            let word = u64::from_le_bytes(*bytes);
            let ends = zero_bytes(word ^ (EVERY_BYTE * u64::from(b'"')))
                | zero_bytes(word ^ (EVERY_BYTE * u64::from(b'\\')))
                | word.wrapping_sub(EVERY_BYTE * u64::from(b' ')) & !word & EVERY_TOP_BIT;
            if ends != 0 {
                self.offset += usize::try_from(ends.trailing_zeros() / u8::BITS).unwrap_or(0);
                return;
            }
            self.offset += bytes.len();
            rest = after;
        }
        self.offset += rest
            .iter()
            .position(|byte| matches!(byte, b'"' | b'\\' | ..b' '))
            .unwrap_or(rest.len());
    }

    fn close(&mut self, visitor: &mut dyn FnMut(&[Step<'text>], JsonEvent<'text>)) {
        self.offset += 1;
        self.path.pop();
        self.frames.pop();
        self.emit(visitor, JsonEvent::End);
    }

    fn close_empty(&mut self, visitor: &mut dyn FnMut(&[Step<'text>], JsonEvent<'text>)) {
        self.offset += 1;
        self.frames.pop();
        self.emit(visitor, JsonEvent::End);
    }

    fn next_index(&mut self) {
        if let Some(Step::Index(index)) = self.path.last_mut() {
            *index = index.saturating_add(1);
        }
    }

    fn key(&mut self) -> Result<(), JsonError> {
        self.skip_space();
        if self.peek() != Some(b'"') {
            return Err(self.error());
        }
        let key = self.string()?;
        self.skip_space();
        if self.peek() != Some(b':') {
            return Err(self.error());
        }
        self.offset += 1;
        self.path.push(Step::Key(key));
        Ok(())
    }

    fn emit(
        &self,
        visitor: &mut dyn FnMut(&[Step<'text>], JsonEvent<'text>),
        event: JsonEvent<'text>,
    ) {
        visitor(&self.path, event);
    }

    fn literal(
        &mut self,
        word: &str,
        scalar: Scalar<'text>,
        visitor: &mut dyn FnMut(&[Step<'text>], JsonEvent<'text>),
    ) -> Result<bool, JsonError> {
        self.word(word)?;
        self.emit(visitor, JsonEvent::Scalar(scalar));
        Ok(true)
    }

    fn word(&mut self, word: &str) -> Result<(), JsonError> {
        let end = self.offset + word.len();
        if self.text.get(self.offset..end) != Some(word) {
            return Err(self.error());
        }
        self.offset = end;
        Ok(())
    }

    fn number(&mut self) -> Result<&'text str, JsonError> {
        let start = self.offset;
        self.has_eaten(b'-');
        if !self.has_eaten(b'0') && self.digits() == 0 {
            return Err(self.error());
        }
        if self.has_eaten(b'.') && self.digits() == 0 {
            return Err(self.error());
        }
        if self.has_eaten(b'e') || self.has_eaten(b'E') {
            let _ = self.has_eaten(b'+') || self.has_eaten(b'-');
            if self.digits() == 0 {
                return Err(self.error());
            }
        }
        self.text
            .get(start..self.offset)
            .ok_or_else(|| self.error())
    }

    fn digits(&mut self) -> usize {
        let start = self.offset;
        while self.peek().is_some_and(|byte| byte.is_ascii_digit()) {
            self.offset += 1;
        }
        self.offset - start
    }

    fn string(&mut self) -> Result<Cow<'text, str>, JsonError> {
        self.offset += 1;
        let start = self.offset;
        self.plain();
        match self.peek() {
            Some(b'"') => {
                let text = self
                    .text
                    .get(start..self.offset)
                    .ok_or_else(|| self.error())?;
                self.offset += 1;
                Ok(Cow::Borrowed(text))
            }
            Some(b'\\') => {
                let mut text = self
                    .text
                    .get(start..self.offset)
                    .ok_or_else(|| self.error())?
                    .to_owned();
                self.escaped(&mut text)?;
                Ok(Cow::Owned(text))
            }
            _ => Err(self.error()),
        }
    }

    fn escaped(&mut self, text: &mut String) -> Result<(), JsonError> {
        loop {
            match self.peek() {
                Some(b'"') => {
                    self.offset += 1;
                    return Ok(());
                }
                Some(b'\\') => {
                    self.offset += 1;
                    let character = self.escape()?;
                    text.push(character);
                }
                Some(b' '..) => {
                    let character = self
                        .text
                        .get(self.offset..)
                        .and_then(|rest| rest.chars().next())
                        .ok_or_else(|| self.error())?;
                    self.offset += character.len_utf8();
                    text.push(character);
                }
                _ => return Err(self.error()),
            }
        }
    }

    fn escape(&mut self) -> Result<char, JsonError> {
        let backslash = JsonError::NotJson {
            offset: self.offset.saturating_sub(1),
        };
        self.escaped_character().ok_or(backslash)
    }

    fn escaped_character(&mut self) -> Option<char> {
        let byte = self.peek()?;
        self.offset += 1;
        match byte {
            b'"' => Some('"'),
            b'\\' => Some('\\'),
            b'/' => Some('/'),
            b'b' => Some('\u{8}'),
            b'f' => Some('\u{c}'),
            b'n' => Some('\n'),
            b'r' => Some('\r'),
            b't' => Some('\t'),
            b'u' => {
                let first = self.hexadecimal()?;
                let code = if HIGH_SURROGATES.contains(&first) {
                    if !(self.has_eaten(b'\\') && self.has_eaten(b'u')) {
                        return None;
                    }
                    let second = self.hexadecimal()?;
                    if !LOW_SURROGATES.contains(&second) {
                        return None;
                    }
                    SUPPLEMENTARY_CODE_POINT_BASE
                        + ((first - HIGH_SURROGATES.start) << SURROGATE_PAYLOAD_BITS)
                        + (second - LOW_SURROGATES.start)
                } else {
                    first
                };
                char::from_u32(code)
            }
            _ => None,
        }
    }

    fn hexadecimal(&mut self) -> Option<u32> {
        let digits = self
            .text
            .get(self.offset..self.offset + ESCAPE_HEX_DIGITS)
            .filter(|digits| digits.bytes().all(|byte| byte.is_ascii_hexdigit()))?;
        self.offset += ESCAPE_HEX_DIGITS;
        u32::from_str_radix(digits, 16).ok()
    }

    fn has_eaten(&mut self, byte: u8) -> bool {
        let is_next = self.peek() == Some(byte);
        if is_next {
            self.offset += 1;
        }
        is_next
    }

    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.offset).copied()
    }

    fn skip_space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.offset += 1;
        }
    }

    fn error(&self) -> JsonError {
        JsonError::NotJson {
            offset: self.offset,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use super::{JsonError, Part, Scalar, Step, texts_at, visit, visit_along};

    const DEEPEST: usize = 8;

    fn scalars(text: &str) -> Result<Vec<(String, Scalar<'_>)>, JsonError> {
        scalars_to(text, DEEPEST)
    }

    fn scalars_to(text: &str, deepest: usize) -> Result<Vec<(String, Scalar<'_>)>, JsonError> {
        let mut found = Vec::new();
        visit(text, deepest, &mut |path, scalar| {
            let path: Vec<String> = path
                .iter()
                .map(|step| match step {
                    Step::Key(key) => key.to_string(),
                    Step::Index(index) => index.to_string(),
                })
                .collect();
            found.push((path.join("."), scalar));
        })?;
        Ok(found)
    }

    #[test]
    fn collects_the_texts_at_any_of_its_patterns() {
        let windscribe = r#"{"data":[{"name":"US Central","nodes":[{"ip":"198.44.138.19","ip2":"198.44.138.20","ip3":"198.44.138.21","weight":1}]},{"nodes":[{"ip":"104.129.18.3"}]}]}"#;
        assert_eq!(
            texts_at(
                windscribe,
                DEEPEST,
                &[
                    &[
                        Part::Key("data"),
                        Part::Each,
                        Part::Key("nodes"),
                        Part::Each,
                        Part::Key("ip")
                    ],
                    &[
                        Part::Key("data"),
                        Part::Each,
                        Part::Key("nodes"),
                        Part::Each,
                        Part::Key("ip3")
                    ],
                ]
            )
            .expect("the sample is JSON"),
            ["198.44.138.19", "198.44.138.21", "104.129.18.3"]
        );
        let servers = r#"{"regions":[{"servers":{"wg":[{"ip":"158.173.25.24"}],"meta":[{"ip":"37.19.198.164"}]},"dns":"x"}]}"#;
        assert_eq!(
            texts_at(
                servers,
                DEEPEST,
                &[&[
                    Part::Key("regions"),
                    Part::Each,
                    Part::Key("servers"),
                    Part::Any,
                    Part::Each,
                    Part::Key("ip")
                ]]
            )
            .expect("the sample is JSON"),
            ["158.173.25.24", "37.19.198.164"]
        );
        assert_eq!(
            texts_at(
                r#"[{"station":"89.35.28.131"},{"station":7}]"#,
                DEEPEST,
                &[&[Part::Each, Part::Key("station")]]
            )
            .expect("the sample is JSON"),
            ["89.35.28.131"]
        );
        assert_eq!(
            texts_at(
                r#"{"a":{"station":"89.35.28.131"}}"#,
                DEEPEST,
                &[&[Part::Each, Part::Key("station")]]
            )
            .expect("the sample is JSON"),
            Vec::<Cow<'_, str>>::new()
        );
        assert!(texts_at("[1,", DEEPEST, &[&[Part::Each]]).is_err());
    }

    #[test]
    fn names_each_scalar_by_its_path() {
        let relays = r#"{"revision":1793736599,"pops":{"ams":{"geo":[4.9,52.37],"relays":[{"ipv4":"155.133.248.36"},{"ipv4":"155.133.248.37"}]},"atl":{"relays":[]}}}"#;
        assert_eq!(
            scalars(relays).expect("the sample is JSON"),
            vec![
                ("revision".to_owned(), Scalar::Number("1793736599")),
                ("pops.ams.geo.0".to_owned(), Scalar::Number("4.9")),
                ("pops.ams.geo.1".to_owned(), Scalar::Number("52.37")),
                (
                    "pops.ams.relays.0.ipv4".to_owned(),
                    Scalar::Text(Cow::Borrowed("155.133.248.36"))
                ),
                (
                    "pops.ams.relays.1.ipv4".to_owned(),
                    Scalar::Text(Cow::Borrowed("155.133.248.37"))
                ),
            ]
        );
    }

    #[test]
    fn reads_every_kind_of_scalar_around_white_space() {
        assert_eq!(
            scalars(" [ true , false , null , -0.5e+3 , 0 , 12E-2 , \"\" ]\r\n\t")
                .expect("the sample is JSON"),
            vec![
                ("0".to_owned(), Scalar::Boolean(true)),
                ("1".to_owned(), Scalar::Boolean(false)),
                ("2".to_owned(), Scalar::Null),
                ("3".to_owned(), Scalar::Number("-0.5e+3")),
                ("4".to_owned(), Scalar::Number("0")),
                ("5".to_owned(), Scalar::Number("12E-2")),
                ("6".to_owned(), Scalar::Text(Cow::Borrowed(""))),
            ]
        );
        assert_eq!(
            scalars("7").expect("a bare number is JSON"),
            vec![(String::new(), Scalar::Number("7"))]
        );
    }

    #[test]
    fn decodes_escapes_in_keys_and_text() {
        assert_eq!(
            scalars(r#"{"tz":"America\/Chicago","\u00e9":"\"\\\b\f\n\r\t\ud83d\ude00é"}"#)
                .expect("the sample is JSON"),
            vec![
                (
                    "tz".to_owned(),
                    Scalar::Text(Cow::Owned("America/Chicago".to_owned()))
                ),
                (
                    "é".to_owned(),
                    Scalar::Text(Cow::Owned("\"\\\u{8}\u{c}\n\r\t😀é".to_owned()))
                ),
            ]
        );
    }

    #[test]
    fn visits_nothing_inside_empty_containers() {
        assert_eq!(
            scalars(r#"{"a":{},"b":[],"c":[{}, []],"d":1}"#).expect("the sample is JSON"),
            vec![("d".to_owned(), Scalar::Number("1"))]
        );
    }

    #[test]
    fn refuses_every_cut_of_a_document() {
        let document =
            r#"{"data":[{"ip":"198.44.138.19","weight":1.5e2,"on":true,"x":null}],"e":"\u00e9 é"}"#;
        for (end, _) in document.char_indices() {
            let cut = document.get(..end).expect("a character boundary");
            assert!(scalars(cut).is_err(), "{cut}");
        }
        assert!(scalars(document).is_ok());
    }

    #[test]
    fn reads_a_value_after_a_comma_and_rejects_anything_else() {
        assert_eq!(
            scalars(r#"{"a":[1,{"b":2}],"c":[]}"#).expect("the sample is JSON"),
            vec![
                ("a.0".to_owned(), Scalar::Number("1")),
                ("a.1.b".to_owned(), Scalar::Number("2")),
            ]
        );
        for text in [
            r#"{"a":1,,"b":2}"#,
            "[1,,2]",
            r#"{"a":1 "b":2}"#,
            "[1 2]",
            r#"{"a":}"#,
            "{a:1}",
            r#"{"a":1]"#,
            "[1}",
        ] {
            assert!(scalars(text).is_err(), "{text}");
        }
    }

    #[test]
    fn refuses_what_is_not_json() {
        for text in [
            "",
            "{\"a\" 1}",
            "{\"a\":1,}",
            "[1,]",
            "{,}",
            "[01]",
            "[1.]",
            "[1e]",
            "[-]",
            "[.5]",
            "[\"\\x\"]",
            "[\"\\u12\"]",
            "[\"\\ud83d\"]",
            "[\"\\ud83d\\u0041\"]",
            "[\"\\ude00\"]",
            "[\"a\u{1}\"]",
            "[\"\\na\u{1}\"]",
            "[t]",
            "[f]",
            "[n]",
            "[1] [2]",
            "[1] x",
            "{1:2}",
            "[1}",
            "{\"a\":1]",
            "}",
        ] {
            assert!(scalars(text).is_err(), "{text:?}");
        }
    }

    #[test]
    fn reads_deep_nesting_without_recursion() {
        let depth = 100_000;
        let nested = format!("{}1{}", "[".repeat(depth), "]".repeat(depth));
        let found = scalars_to(&nested, depth).expect("deep nesting is JSON");
        assert_eq!(found.len(), 1);
        assert!(scalars_to(nested.strip_suffix(']').expect("a closed array"), depth).is_err());
    }

    #[test]
    fn refuses_nesting_past_the_depth_it_is_given() {
        let allowed = format!("{}1{}", "[".repeat(6), "]".repeat(6));
        assert_eq!(
            scalars_to(&allowed, 6).expect("six levels are allowed"),
            vec![("0.0.0.0.0.0".to_owned(), Scalar::Number("1"))]
        );
        let deeper = format!("{}1{}", "[".repeat(7), "]".repeat(7));
        assert_eq!(
            scalars_to(&deeper, 6)
                .expect_err("seven levels are too deep")
                .to_string(),
            "nested deeper than 6 levels at byte 6"
        );
    }

    fn scalars_along<'text>(
        text: &'text str,
        patterns: &[&[Part<'_>]],
    ) -> Result<Vec<(String, Scalar<'text>)>, JsonError> {
        let mut found = Vec::new();
        visit_along(text, DEEPEST, patterns, &mut |path, scalar| {
            let path: Vec<String> = path
                .iter()
                .map(|step| match step {
                    Step::Key(key) => key.to_string(),
                    Step::Index(index) => index.to_string(),
                })
                .collect();
            found.push((path.join("."), scalar));
        })?;
        Ok(found)
    }

    const NOTHING: &[&[Part<'_>]] = &[];
    const ROOT_ONLY: &[&[Part<'_>]] = &[&[]];
    const ONE_KEY: &[&[Part<'_>]] = &[&[Part::Key("data")]];
    const EACH_ITEM: &[&[Part<'_>]] = &[&[Part::Each], &[Part::Any, Part::Each, Part::Key("ip")]];

    #[test]
    fn visits_only_the_scalars_its_patterns_lead_to() {
        let networks = r#"[{"asn":1,"metadata":{"handle":"LVLT-1","description":"a \"b\" \u00e9","category":"isp"},"stats":{"ipv4":{"prefixes":8},"ipv6":null,"providers":[7046,{"a":[]},[true,false]],"none":{},"empty":[]},"last":"2026-11-14"},7,{"asn":2,"metadata":"none"}]"#;
        assert_eq!(
            scalars_along(
                networks,
                &[
                    &[Part::Each, Part::Key("asn")],
                    &[Part::Each, Part::Key("metadata"), Part::Key("category")],
                ]
            )
            .expect("the sample is JSON"),
            vec![
                ("0.asn".to_owned(), Scalar::Number("1")),
                (
                    "0.metadata.category".to_owned(),
                    Scalar::Text(Cow::Borrowed("isp"))
                ),
                ("1".to_owned(), Scalar::Number("7")),
                ("2.asn".to_owned(), Scalar::Number("2")),
                ("2.metadata".to_owned(), Scalar::Text(Cow::Borrowed("none"))),
            ]
        );
        assert_eq!(scalars_along(networks, NOTHING), Ok(Vec::new()));
        assert_eq!(scalars_along(" 7 ", NOTHING), Ok(Vec::new()));
        assert_eq!(
            scalars_along("7", ROOT_ONLY),
            Ok(vec![(String::new(), Scalar::Number("7"))])
        );
    }

    #[test]
    fn refuses_a_value_it_passes_over_as_it_refuses_one_it_visits() {
        let document = r#"{"data":[{"ip":"198.44.138.19","weight":1.5e2,"on":true,"off":false,"x":null,"e":{},"l":[]}],"e":"\u00e9 \ud83d\ude00 é"}"#;
        let mut texts: Vec<String> = document
            .char_indices()
            .map(|(end, _)| {
                document
                    .get(..end)
                    .expect("a character boundary")
                    .to_owned()
            })
            .collect();
        texts.extend(
            [
                "",
                "{\"a\" 1}",
                "{\"a\":1,}",
                "{\"a\":1,,\"b\":2}",
                "{\"a\":1 \"b\":2}",
                "{\"a\":}",
                "{a:1}",
                "{\"a\":{b:1}}",
                "{\"a\":{\"b\" 1}}",
                "{\"a\":{\"b\":1,c}}",
                "{\"a\":{\"b\":1 \"c\":2}}",
                "[1,]",
                "[1,,2]",
                "[1 2]",
                "[[1 2]]",
                "[[1,]]",
                "[[1}]",
                "[{\"a\":1]]",
                "{,}",
                "[01]",
                "[1.]",
                "[1e]",
                "[-]",
                "[.5]",
                "[\"\\x\"]",
                "[\"\\u12\"]",
                "[\"\\ud83d\"]",
                "[\"\\ud83d\\u0041\"]",
                "[\"\\ude00\"]",
                "[\"a\u{1}\"]",
                "[\"\\na\u{1}\"]",
                "[\"a",
                "[\"a\\",
                "[t]",
                "[f]",
                "[n]",
                "[1] [2]",
                "[1] x",
                "{1:2}",
                "[1}",
                "{\"a\":1]",
                "}",
                "[[[[[[[[1]]]]]]]]",
                "[[[[[[[[[1]]]]]]]]]",
                "{\"data\":[[[[[[[{\"a\":1}]]]]]]]}",
                " [ { \"data\" : [ 1 , { \"ip\" : \"a\" } ] , \"b\" : [ ] , \"c\" : { } } ] \r\n\t",
            ]
            .map(str::to_owned),
        );
        texts.push(document.to_owned());
        for text in &texts {
            let visited = scalars(text).map(|_| ());
            for patterns in [NOTHING, ROOT_ONLY, ONE_KEY, EACH_ITEM] {
                assert_eq!(
                    scalars_along(text, patterns).map(|_| ()),
                    visited,
                    "{text:?} along {patterns:?}"
                );
            }
        }
    }

    #[test]
    fn refuses_nesting_past_its_depth_inside_a_value_it_passes_over() {
        let allowed = format!("{}1{}", "[".repeat(6), "]".repeat(6));
        let deeper = format!("{}1{}", "[".repeat(7), "]".repeat(7));
        let mut found = Vec::new();
        assert_eq!(
            visit_along(&allowed, 6, NOTHING, &mut |_, scalar| found.push(scalar)),
            Ok(())
        );
        assert_eq!(
            visit_along(&deeper, 6, NOTHING, &mut |_, scalar| found.push(scalar))
                .expect_err("seven levels are too deep")
                .to_string(),
            "nested deeper than 6 levels at byte 6"
        );
        let keyed = format!("{{\"a\":{}}}", "{\"a\":".repeat(6) + "1" + &"}".repeat(6));
        assert_eq!(
            visit_along(&keyed, 6, ONE_KEY, &mut |_, scalar| found.push(scalar))
                .expect_err("seven levels are too deep")
                .to_string(),
            "nested deeper than 6 levels at byte 30"
        );
        assert_eq!(found, Vec::new());
    }

    #[test]
    fn ends_a_text_at_every_place_in_a_run_of_bytes() {
        for length in 0..20 {
            let run = "x".repeat(length);
            let accented = format!("{run}é\u{7f}\u{80}😀{run}");
            for patterns in [ROOT_ONLY, NOTHING] {
                let closed = format!("\"{accented}\"");
                let expected = if patterns == ROOT_ONLY {
                    vec![(
                        String::new(),
                        Scalar::Text(Cow::Borrowed(accented.as_str())),
                    )]
                } else {
                    Vec::new()
                };
                assert_eq!(scalars_along(&closed, patterns), Ok(expected), "{closed}");
                for (stop, offset) in [
                    (format!("\"{run}\u{1}{run}\""), length + 1),
                    (format!("\"{run}\u{1f}{run}\""), length + 1),
                    (format!("\"{run}\n\\{run}\""), length + 1),
                    (format!("\"{run}\\x{run}\""), length + 1),
                    (format!("\"{run}\"{run}\""), length + 2),
                    (format!("\"{run}"), length + 1),
                ] {
                    assert_eq!(
                        scalars_along(&stop, patterns),
                        Err(JsonError::NotJson { offset }),
                        "{stop:?}"
                    );
                }
            }
            let escaped = format!("\"{run}\\\"{run}\\\\{run}\"");
            assert_eq!(
                scalars(&escaped),
                Ok(vec![(
                    String::new(),
                    Scalar::Text(Cow::Owned(format!("{run}\"{run}\\{run}")))
                )]),
                "{escaped}"
            );
            assert_eq!(
                scalars_along(&escaped, NOTHING),
                Ok(Vec::new()),
                "{escaped}"
            );
        }
    }

    #[test]
    fn says_where_the_text_stops_being_json() {
        let error = scalars("[1, x]").expect_err("x is not JSON");
        assert_eq!(error.to_string(), "not JSON at byte 4");
        for escape in [
            r#"["\x"]"#,
            r#"["\ude00"]"#,
            r#"["\ud83dA"]"#,
            r#"["\"#,
            r#"["a\u12"]"#,
        ] {
            let error = scalars(escape).expect_err("a bad escape is not JSON");
            let backslash = escape.find('\\').expect("an escape");
            assert_eq!(
                error.to_string(),
                format!("not JSON at byte {backslash}"),
                "{escape}"
            );
        }
    }
}
