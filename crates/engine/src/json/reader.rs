use std::borrow::Cow;
use std::ops::Range;

use super::{FALSE_WORD, NULL_WORD, TRUE_WORD};
use crate::text::HEXADECIMAL_RADIX;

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
        if let Scalar::Text(scalar_text) = scalar
            && patterns.iter().any(|pattern| is_matching(pattern, path))
        {
            found.push(scalar_text);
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
                                self.advance(1);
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
                                self.advance(1);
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

    fn enter(&self) -> Result<(), JsonError> {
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
                self.advance(1);
                self.frames.push(Frame::Object);
                self.emit(visitor, JsonEvent::Object);
                Ok(Expect::KeyOrEnd)
            }
            Some(b'[') => {
                self.enter()?;
                self.advance(1);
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
                self.literal(TRUE_WORD, Scalar::Boolean(true), visitor)?;
                Ok(Expect::AfterValue)
            }
            Some(b'f') => {
                self.literal(FALSE_WORD, Scalar::Boolean(false), visitor)?;
                Ok(Expect::AfterValue)
            }
            Some(b'n') => {
                self.literal(NULL_WORD, Scalar::Null, visitor)?;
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
                    self.advance(1);
                    self.frames.push(Frame::Object);
                    self.skip_space();
                    if self.peek() == Some(b'}') {
                        self.advance(1);
                        self.frames.pop();
                    } else {
                        self.pass_over_key()?;
                        continue;
                    }
                }
                Some(b'[') => {
                    self.enter()?;
                    self.advance(1);
                    self.frames.push(Frame::Array);
                    self.skip_space();
                    if self.peek() == Some(b']') {
                        self.advance(1);
                        self.frames.pop();
                    } else {
                        continue;
                    }
                }
                Some(b'"') => self.pass_over_string()?,
                Some(b't') => self.word(TRUE_WORD)?,
                Some(b'f') => self.word(FALSE_WORD)?,
                Some(b'n') => self.word(NULL_WORD)?,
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
                        self.advance(1);
                        self.pass_over_key()?;
                        break;
                    }
                    (Some(Frame::Array), Some(b',')) => {
                        self.advance(1);
                        break;
                    }
                    (Some(Frame::Object), Some(b'}')) | (Some(Frame::Array), Some(b']')) => {
                        self.advance(1);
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
        self.advance(1);
        Ok(())
    }

    fn pass_over_string(&mut self) -> Result<(), JsonError> {
        self.advance(1);
        loop {
            self.plain();
            match self.peek() {
                Some(b'"') => {
                    self.advance(1);
                    return Ok(());
                }
                Some(b'\\') => {
                    self.advance(1);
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
                self.advance(usize::try_from(ends.trailing_zeros() / u8::BITS).unwrap_or(0));
                return;
            }
            self.advance(bytes.len());
            rest = after;
        }
        self.advance(
            rest.iter()
                .position(|byte| matches!(byte, b'"' | b'\\' | ..b' '))
                .unwrap_or(rest.len()),
        );
    }

    fn close(&mut self, visitor: &mut dyn FnMut(&[Step<'text>], JsonEvent<'text>)) {
        self.advance(1);
        self.path.pop();
        self.frames.pop();
        self.emit(visitor, JsonEvent::End);
    }

    fn close_empty(&mut self, visitor: &mut dyn FnMut(&[Step<'text>], JsonEvent<'text>)) {
        self.advance(1);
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
        self.advance(1);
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
    ) -> Result<(), JsonError> {
        self.word(word)?;
        self.emit(visitor, JsonEvent::Scalar(scalar));
        Ok(())
    }

    fn word(&mut self, word: &str) -> Result<(), JsonError> {
        let end = self.offset.saturating_add(word.len());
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
            let _ignored = self.has_eaten(b'+') || self.has_eaten(b'-');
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
            self.advance(1);
        }
        self.offset.saturating_sub(start)
    }

    fn string(&mut self) -> Result<Cow<'text, str>, JsonError> {
        self.advance(1);
        let start = self.offset;
        self.plain();
        match self.peek() {
            Some(b'"') => {
                let text = self
                    .text
                    .get(start..self.offset)
                    .ok_or_else(|| self.error())?;
                self.advance(1);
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
                    self.advance(1);
                    return Ok(());
                }
                Some(b'\\') => {
                    self.advance(1);
                    let character = self.escape()?;
                    text.push(character);
                }
                Some(b' '..) => {
                    let character = self
                        .text
                        .get(self.offset..)
                        .and_then(|rest| rest.chars().next())
                        .ok_or_else(|| self.error())?;
                    self.advance(character.len_utf8());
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
        self.advance(1);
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
                        .saturating_add(
                            first.saturating_sub(HIGH_SURROGATES.start) << SURROGATE_PAYLOAD_BITS,
                        )
                        .saturating_add(second.saturating_sub(LOW_SURROGATES.start))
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
            .get(self.offset..self.offset.saturating_add(ESCAPE_HEX_DIGITS))
            .filter(|digits| digits.bytes().all(|byte| byte.is_ascii_hexdigit()))?;
        self.advance(ESCAPE_HEX_DIGITS);
        u32::from_str_radix(digits, HEXADECIMAL_RADIX).ok()
    }

    fn has_eaten(&mut self, byte: u8) -> bool {
        let is_next = self.peek() == Some(byte);
        if is_next {
            self.advance(1);
        }
        is_next
    }

    fn advance(&mut self, count: usize) {
        self.offset = self.offset.saturating_add(count);
    }

    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.offset).copied()
    }

    fn skip_space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.advance(1);
        }
    }

    fn error(&self) -> JsonError {
        JsonError::NotJson {
            offset: self.offset,
        }
    }
}

#[cfg(test)]
mod tests;
