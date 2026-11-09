use std::borrow::Cow;
use std::fmt;
use std::ops::Range;

const HIGH_SURROGATES: Range<u32> = 0xD800..0xDC00;
const LOW_SURROGATES: Range<u32> = 0xDC00..0xE000;
const SUPPLEMENTARY_CODE_POINT_BASE: u32 = 0x10000;
const SURROGATE_PAYLOAD_BITS: u32 = 10;
const ESCAPE_HEX_DIGITS: usize = 4;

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
    pattern.len() == path.len()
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

struct Reader<'text> {
    text: &'text str,
    offset: usize,
    deepest: usize,
    frames: Vec<Frame>,
    path: Vec<Step<'text>>,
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

pub(crate) fn walk<'text>(
    text: &'text str,
    deepest: usize,
    visitor: &mut dyn FnMut(&[Step<'text>], JsonEvent<'text>),
) -> Result<(), JsonError> {
    let mut reader = Reader {
        text,
        offset: 0,
        deepest,
        frames: Vec::new(),
        path: Vec::new(),
    };
    reader.document(visitor)
}

impl<'text> Reader<'text> {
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
        let end = self.offset + word.len();
        if self.text.get(self.offset..end) != Some(word) {
            return Err(self.error());
        }
        self.offset = end;
        self.emit(visitor, JsonEvent::Scalar(scalar));
        Ok(true)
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
        loop {
            match self.peek() {
                Some(b'"') => {
                    let text = self
                        .text
                        .get(start..self.offset)
                        .ok_or_else(|| self.error())?;
                    self.offset += 1;
                    return Ok(Cow::Borrowed(text));
                }
                Some(b'\\') => {
                    let mut text = self
                        .text
                        .get(start..self.offset)
                        .ok_or_else(|| self.error())?
                        .to_owned();
                    self.escaped(&mut text)?;
                    return Ok(Cow::Owned(text));
                }
                Some(b' '..) => self.offset += 1,
                _ => return Err(self.error()),
            }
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

    use super::{JsonError, Part, Scalar, Step, texts_at, visit};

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
