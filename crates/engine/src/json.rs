mod reader;

use reader::{Event, walk};
pub(crate) use reader::{Part, Scalar, Step, texts_at, visit};

const DEEPEST_NESTING: usize = 512;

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

#[must_use]
pub fn parse(bytes: &[u8]) -> Option<Json> {
    let text = str::from_utf8(bytes).ok()?;
    let mut tree = Tree::default();
    walk(text, &mut |path, event| tree.take(path, event)).ok()?;
    tree.root.filter(|_| !tree.is_too_deep)
}

#[derive(Default)]
struct Tree {
    open: Vec<(Option<String>, Json)>,
    root: Option<Json>,
    is_too_deep: bool,
}

impl Tree {
    fn take(&mut self, path: &[Step<'_>], event: Event<'_>) {
        if self.is_too_deep {
            return;
        }
        let container = match event {
            Event::Object => Json::Object(Vec::new()),
            Event::List => Json::List(Vec::new()),
            Event::End => {
                if let Some((key, done)) = self.open.pop() {
                    self.attach(key, done);
                }
                return;
            }
            Event::Scalar(scalar) => {
                self.attach(key(path), leaf(scalar));
                return;
            }
        };
        self.is_too_deep = self.open.len() == DEEPEST_NESTING;
        self.open.push((key(path), container));
    }

    fn attach(&mut self, key: Option<String>, node: Json) {
        match self.open.last_mut() {
            Some((_, Json::Object(members))) => members.push((key.unwrap_or_default(), node)),
            Some((_, Json::List(items))) => items.push(node),
            _ => self.root = Some(node),
        }
    }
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

#[cfg(test)]
pub(crate) mod tests {
    use super::{Json, parse};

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

    #[test]
    fn copies_every_kind_of_value_into_the_tree_in_order() {
        assert_eq!(
            parse(br#"{"a":null,"b":true,"c":-1.5e1,"d":"a\/b","e":[2,{}],"f":{"g":[]}}"#),
            Some(object(vec![
                ("a", Json::Null),
                ("b", Json::Bool(true)),
                ("c", Json::Number(-15.0)),
                ("d", text("a/b")),
                ("e", Json::List(vec![Json::Number(2.0), object(vec![])])),
                ("f", object(vec![("g", Json::List(vec![]))])),
            ]))
        );
        assert_eq!(parse(br#" "bare" "#), Some(text("bare")));
    }

    #[test]
    fn reads_a_real_rdap_answer() {
        let answer = parse(include_bytes!("../samples/rdap-arin-8.8.8.8.json"))
            .expect("ARIN's answer parses");
        assert_eq!(
            answer.member("startAddress").and_then(Json::text),
            Some("8.8.8.0")
        );
        assert_eq!(
            answer.member("entities").map(|list| list.items().len()),
            Some(1)
        );
    }

    #[test]
    fn refuses_text_that_is_not_json_or_not_utf_8() {
        assert_eq!(parse(br#"{"a":1,}"#), None);
        assert_eq!(parse(b"{\"a\":\"\xff\"}"), None);
        assert_eq!(parse(br#"{"\ud800":1,"\udbff":2}"#), None);
        assert_eq!(parse(br#"["\ud800"]"#), None);
    }

    #[test]
    fn refuses_nesting_deeper_than_windows_data_json_allowed() {
        let deepest = format!("{}{}", "[".repeat(512), "]".repeat(512));
        let deeper = format!("{}{}", "[".repeat(513), "]".repeat(513));
        let deeper_then_more = format!("[{deeper},1,{{\"a\":2}}]");
        assert!(parse(deepest.as_bytes()).is_some());
        assert_eq!(parse(deeper.as_bytes()), None);
        assert_eq!(parse(deeper_then_more.as_bytes()), None);
    }
}
