#[cfg(windows)]
mod windows;

#[cfg(windows)]
pub use windows::parse;

#[derive(Clone, Debug, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Number(f64),
    Text(String),
    List(Vec<Json>),
    Object(Vec<(String, Json)>),
}

impl Json {
    #[must_use]
    pub fn member(&self, name: &str) -> Option<&Self> {
        match self {
            Self::Object(members) => members
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, found)| found),
            Self::Null | Self::Bool(_) | Self::Number(_) | Self::Text(_) | Self::List(_) => None,
        }
    }

    #[must_use]
    pub fn text(&self) -> Option<&str> {
        match self {
            Self::Text(text) => Some(text),
            Self::Null | Self::Bool(_) | Self::Number(_) | Self::List(_) | Self::Object(_) => None,
        }
    }

    #[must_use]
    pub fn items(&self) -> &[Self] {
        match self {
            Self::List(items) => items,
            Self::Null | Self::Bool(_) | Self::Number(_) | Self::Text(_) | Self::Object(_) => &[],
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::Json;

    pub(crate) fn object(members: Vec<(&str, Json)>) -> Json {
        Json::Object(
            members
                .into_iter()
                .map(|(key, member)| (key.to_owned(), member))
                .collect(),
        )
    }

    pub(crate) fn text(content: &str) -> Json {
        Json::Text(content.to_owned())
    }

    #[test]
    fn finds_a_member_only_in_an_object() {
        let answer = object(vec![("name", text("GOGL")), ("country", Json::Null)]);
        assert_eq!(answer.member("name"), Some(&text("GOGL")));
        assert_eq!(answer.member("country"), Some(&Json::Null));
        assert_eq!(answer.member("handle"), None);
        assert_eq!(text("name").member("name"), None);
    }

    #[test]
    fn reads_text_and_items_only_from_their_own_kind() {
        let list = Json::List(vec![text("registrant"), Json::Bool(true)]);
        assert_eq!(list.items(), [text("registrant"), Json::Bool(true)]);
        assert_eq!(text("abuse").text(), Some("abuse"));
        assert_eq!(Json::Number(24.0).text(), None);
        assert_eq!(text("abuse").items(), &[] as &[Json]);
    }
}
