#[cfg(any(test, feature = "test-support"))]
use std::time::SystemTime;

#[cfg(any(test, feature = "test-support"))]
use super::date;

pub(super) fn is_field_value(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|byte| byte.is_ascii_graphic() || byte == b' ' || byte == b'\t')
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntityTag(String);

impl EntityTag {
    pub(crate) fn of(text: String) -> Self {
        Self(text)
    }

    pub(crate) fn text(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LastModified(String);

impl LastModified {
    pub(crate) fn of(text: String) -> Self {
        Self(text)
    }

    pub(crate) fn text(&self) -> &str {
        &self.0
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn is_no_later_than(&self, other: &Self, received: SystemTime) -> bool {
        match (
            date::http_date(self.text(), received),
            date::http_date(other.text(), received),
        ) {
            (Some(page), Some(asked)) => page <= asked,
            _ => false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetryAfter(String);

impl RetryAfter {
    pub(crate) fn of(text: String) -> Self {
        Self(text)
    }

    pub(crate) fn text(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Validators {
    pub entity_tag: Option<EntityTag>,
    pub last_modified: Option<LastModified>,
}

impl Validators {
    #[must_use]
    pub fn parse(entity_tag: Option<String>, last_modified: Option<String>) -> Self {
        Self {
            entity_tag: entity_tag
                .filter(|text| is_field_value(text))
                .map(EntityTag::of),
            last_modified: last_modified
                .filter(|text| is_field_value(text))
                .map(LastModified::of),
        }
    }
}
