use super::validators::{EntityTag, LastModified, RetryAfter};

const ENTITY_TAG: &str = "ETag";
const LAST_MODIFIED: &str = "Last-Modified";
const RETRY_AFTER: &str = "Retry-After";
const CONTENT_LENGTH: &str = "Content-Length";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Header {
    AcceptRdapJson,
    IfNoneMatch(EntityTag),
    IfModifiedSince(LastModified),
}

impl Header {
    #[must_use]
    pub fn line(&self) -> String {
        match self {
            Self::AcceptRdapJson => "Accept: application/rdap+json\r\n".to_owned(),
            Self::IfNoneMatch(tag) => format!("If-None-Match: {}\r\n", tag.text()),
            Self::IfModifiedSince(date) => format!("If-Modified-Since: {}\r\n", date.text()),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Headers {
    pub entity_tag: Option<EntityTag>,
    pub last_modified: Option<LastModified>,
    pub retry_after: Option<RetryAfter>,
    pub content_length: Option<u64>,
}

impl Headers {
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        let mut headers = Self::default();
        let mut entity_tag = None;
        let mut last_modified = None;
        for line in raw.split('\n') {
            let Some((name, field)) = line.trim_end_matches('\r').split_once(':') else {
                continue;
            };
            let trimmed_field = field.trim();
            if name.eq_ignore_ascii_case(ENTITY_TAG) {
                entity_tag.get_or_insert(trimmed_field);
            } else if name.eq_ignore_ascii_case(LAST_MODIFIED) {
                last_modified.get_or_insert(trimmed_field);
            } else if name.eq_ignore_ascii_case(RETRY_AFTER) {
                headers
                    .retry_after
                    .get_or_insert_with(|| RetryAfter::of(trimmed_field.to_owned()));
            } else if name.eq_ignore_ascii_case(CONTENT_LENGTH) {
                headers.content_length = headers
                    .content_length
                    .or_else(|| trimmed_field.parse().ok());
            }
        }
        headers.entity_tag = entity_tag.and_then(|field| EntityTag::parse(field.to_owned()));
        headers.last_modified =
            last_modified.and_then(|field| LastModified::parse(field.to_owned()));
        headers
    }
}
