mod reader;
#[cfg(test)]
pub(crate) mod tests;

use std::fmt::Write as _;
use std::mem::size_of;

use crate::storage::LONGEST_FILE;

pub(crate) use reader::{JsonError, Part, Scalar, Step, texts_at, visit_along};
use reader::{JsonEvent, walk};

pub(crate) const DEEPEST_NESTING: usize = 512;
const TRUE_WORD: &str = "true";
const FALSE_WORD: &str = "false";
const NULL_WORD: &str = "null";
const MOST_VALUES: usize = LONGEST_FILE / size_of::<Json>();

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Json {
    Null,
    Bool(bool),
    Number(f64),
    Text(String),
    List(Vec<Json>),
    Object(Vec<(String, Json)>),
}

impl Json {
    #[must_use]
    pub(crate) fn member(&self, name: &str) -> Option<&Self> {
        match self {
            Self::Object(members) => members
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, found)| found),
            Self::Null | Self::Bool(_) | Self::Number(_) | Self::Text(_) | Self::List(_) => None,
        }
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn members(&self) -> &[(String, Self)] {
        match self {
            Self::Object(members) => members,
            Self::Null | Self::Bool(_) | Self::Number(_) | Self::Text(_) | Self::List(_) => &[],
        }
    }

    #[must_use]
    pub(crate) fn text(&self) -> Option<&str> {
        match self {
            Self::Text(text) => Some(text),
            Self::Null | Self::Bool(_) | Self::Number(_) | Self::List(_) | Self::Object(_) => None,
        }
    }

    #[must_use]
    pub(crate) fn known<Kind>(&self, read: impl FnOnce(&str) -> Option<Kind>) -> Option<Kind> {
        read(self.text()?)
    }

    #[must_use]
    pub(crate) fn known_items<Kind>(
        &self,
        read: impl Fn(&str) -> Option<Kind>,
    ) -> Option<Vec<Kind>> {
        self.items().iter().map(|item| item.known(&read)).collect()
    }

    #[must_use]
    pub(crate) fn items(&self) -> &[Self] {
        match self {
            Self::List(items) => items,
            Self::Null | Self::Bool(_) | Self::Number(_) | Self::Text(_) | Self::Object(_) => &[],
        }
    }
}

#[derive(Default)]
struct Tree {
    open: Vec<(Option<String>, Json)>,
    root: Option<Json>,
    values: usize,
}

impl Tree {
    fn take(&mut self, path: &[Step<'_>], event: JsonEvent<'_>) {
        if !matches!(event, JsonEvent::End) {
            self.values = self.values.saturating_add(1);
            if self.is_past_ceiling() {
                return;
            }
        }
        let container = match event {
            JsonEvent::Object => Json::Object(Vec::new()),
            JsonEvent::List => Json::List(Vec::new()),
            JsonEvent::End => {
                if let Some((key, done)) = self.open.pop() {
                    self.attach(key, done);
                }
                return;
            }
            JsonEvent::Scalar(scalar) => {
                self.attach(key(path), leaf(scalar));
                return;
            }
        };
        self.open.push((key(path), container));
    }

    const fn is_past_ceiling(&self) -> bool {
        self.values > MOST_VALUES
    }

    fn attach(&mut self, key: Option<String>, node: Json) {
        match self.open.last_mut() {
            Some((_, Json::Object(members))) => members.push((key.unwrap_or_default(), node)),
            Some((_, Json::List(items))) => items.push(node),
            _ => self.root = Some(node),
        }
    }
}

#[cfg(feature = "fuzzing")]
#[must_use]
pub(crate) fn reads_bytes(bytes: &[u8]) -> bool {
    parse(bytes).is_some()
}

#[must_use]
pub(crate) fn parse(bytes: &[u8]) -> Option<Json> {
    let text = str::from_utf8(bytes).ok()?;
    let mut tree = Tree::default();
    walk(text, DEEPEST_NESTING, &mut |path, event| {
        tree.take(path, event);
    })
    .ok()?;
    if tree.is_past_ceiling() {
        None
    } else {
        tree.root
    }
}

#[must_use]
pub(crate) fn print(json: &Json) -> String {
    let mut text = String::new();
    write_json(json, &mut text);
    text
}

fn write_json(json: &Json, text: &mut String) {
    match json {
        Json::Null => text.push_str(NULL_WORD),
        Json::Bool(is_true) => text.push_str(if *is_true { TRUE_WORD } else { FALSE_WORD }),
        Json::Number(number) => text.push_str(&number.to_string()),
        Json::Text(content) => write_text(content, text),
        Json::List(items) => {
            text.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    text.push(',');
                }
                write_json(item, text);
            }
            text.push(']');
        }
        Json::Object(members) => {
            text.push('{');
            for (index, (name, member)) in members.iter().enumerate() {
                if index > 0 {
                    text.push(',');
                }
                write_text(name, text);
                text.push(':');
                write_json(member, text);
            }
            text.push('}');
        }
    }
}

pub(crate) fn write_text(content: &str, text: &mut String) {
    text.push('"');
    let mut plain_from = 0;
    for (position, character) in content.char_indices() {
        if !(matches!(character, '"' | '\\') || character.is_control()) {
            continue;
        }
        text.push_str(content.get(plain_from..position).unwrap_or_default());
        match character {
            '"' => text.push_str("\\\""),
            '\\' => text.push_str("\\\\"),
            control => {
                write!(text, "\\u{:04x}", u32::from(control)).unwrap_or_default();
            }
        }
        plain_from = position.saturating_add(character.len_utf8());
    }
    text.push_str(content.get(plain_from..).unwrap_or_default());
    text.push('"');
}

fn key(path: &[Step<'_>]) -> Option<String> {
    match path.last() {
        Some(Step::Key(key)) => Some(key.clone().into_owned()),
        Some(Step::Index(_)) | None => None,
    }
}

fn leaf(scalar: Scalar<'_>) -> Json {
    match scalar {
        Scalar::Null => Json::Null,
        Scalar::Boolean(is_true) => Json::Bool(is_true),
        Scalar::Number(number) => Json::Number(number.parse().unwrap_or_default()),
        Scalar::Text(text) => Json::Text(text.into_owned()),
    }
}
