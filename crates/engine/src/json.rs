mod reader;

use std::fmt::Write as _;
use std::mem::size_of;

use crate::storage::LONGEST_FILE;

pub(crate) use reader::{JsonError, Part, Scalar, Step, texts_at, visit_along};
use reader::{JsonEvent, walk};

pub(crate) const DEEPEST_NESTING: usize = 512;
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
    if tree.is_past_ceiling {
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
        Json::Null => text.push_str("null"),
        Json::Bool(is_true) => text.push_str(if *is_true { "true" } else { "false" }),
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
    for character in content.chars() {
        match character {
            '"' => text.push_str("\\\""),
            '\\' => text.push_str("\\\\"),
            character if character.is_control() => {
                let _ = write!(text, "\\u{:04x}", u32::from(character));
            }
            character => text.push(character),
        }
    }
    text.push('"');
}

#[derive(Default)]
struct Tree {
    open: Vec<(Option<String>, Json)>,
    root: Option<Json>,
    values: usize,
    is_past_ceiling: bool,
}

impl Tree {
    fn take(&mut self, path: &[Step<'_>], event: JsonEvent<'_>) {
        if !matches!(event, JsonEvent::End) {
            self.values = self.values.saturating_add(1);
            if self.values > MOST_VALUES {
                self.is_past_ceiling = true;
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
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    use super::{Json, parse, print};

    fn fixed(cases: u32) -> ProptestConfig {
        ProptestConfig {
            cases,
            rng_seed: RngSeed::Fixed(0),
            failure_persistence: None,
            ..ProptestConfig::default()
        }
    }

    fn a_text() -> impl Strategy<Value = String> {
        prop::collection::vec(any::<char>(), 0..8)
            .prop_map(|characters| characters.into_iter().collect())
    }

    fn a_tree() -> impl Strategy<Value = Json> {
        let leaf = prop_oneof![
            Just(Json::Null),
            any::<bool>().prop_map(Json::Bool),
            any::<f64>()
                .prop_filter("a finite number", |number| number.is_finite())
                .prop_map(Json::Number),
            a_text().prop_map(Json::Text),
        ];
        leaf.prop_recursive(3, 32, 4, |inner| {
            prop_oneof![
                prop::collection::vec(inner.clone(), 0..4).prop_map(Json::List),
                prop::collection::vec((a_text(), inner), 0..4)
                    .prop_map(|members| Json::Object(members.into_iter().collect())),
            ]
        })
    }

    fn printed(json: &Json) -> String {
        print(json)
    }

    fn a_list_of_values(values: usize) -> Vec<u8> {
        let mut text = String::with_capacity(values.saturating_mul(2).saturating_add(2));
        text.push('[');
        for index in 0..values.saturating_sub(1) {
            if index > 0 {
                text.push(',');
            }
            text.push('0');
        }
        text.push(']');
        text.into_bytes()
    }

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
        let answer = object(vec![("name", text("GOGL"))]);
        assert_eq!(answer.members(), [("name".to_owned(), text("GOGL"))]);
        assert_eq!(text("name").members(), &[] as &[(String, Json)]);
    }

    #[test]
    fn reads_a_value_only_when_it_is_text_the_reader_knows() {
        let read = |word: &str| (word == "org").then_some(word.len());
        assert_eq!(text("org").known(read), Some(3));
        assert_eq!(text("group").known(read), None);
        assert_eq!(Json::Number(3.0).known(read), None);
        assert_eq!(Json::Null.known(read), None);
    }

    #[test]
    fn reads_a_list_only_when_every_item_is_known() {
        let read = |word: &str| (word != "later").then(|| word.to_owned());
        let list = |words: &[&str]| Json::List(words.iter().map(|word| text(word)).collect());
        assert_eq!(
            list(&["a", "b"]).known_items(read),
            Some(vec!["a".to_owned(), "b".to_owned()])
        );
        assert_eq!(list(&[]).known_items(read), Some(vec![]));
        assert_eq!(list(&["a", "later"]).known_items(read), None);
        assert_eq!(
            Json::List(vec![text("a"), Json::Bool(true)]).known_items(read),
            None
        );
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
    fn prints_text_with_only_the_escapes_json_needs() {
        let tree = object(vec![
            ("quote", text("\"quoted\"")),
            ("backslash", text("a\\b")),
            ("controls", text("tab\tnewline\nreturn\r")),
            ("unicode", text("café")),
        ]);
        assert_eq!(
            printed(&tree),
            r#"{"quote":"\"quoted\"","backslash":"a\\b","controls":"tab\u0009newline\u000areturn\u000d","unicode":"café"}"#
        );
    }

    #[test]
    fn refuses_nesting_deeper_than_windows_data_json_allowed() {
        let deepest = format!("{}{}", "[".repeat(512), "]".repeat(512));
        let deeper = format!("{}{}", "[".repeat(513), "]".repeat(513));
        let deeper_then_more = format!("[{deeper},1,{{\"a\":2}}]");
        parse(deepest.as_bytes()).expect("512 levels of nesting read");
        assert_eq!(parse(deeper.as_bytes()), None);
        assert_eq!(parse(deeper_then_more.as_bytes()), None);
    }

    #[test]
    fn measurements_names_the_nesting_ceiling() {
        assert_eq!(
            crate::test_support::measurement("A JSON document's deepest nesting"),
            Some(u64::try_from(super::DEEPEST_NESTING).expect("the ceiling fits a u64"))
        );
    }

    #[test]
    fn refuses_a_document_with_more_values_than_the_notebook_allows() {
        let ceiling = crate::storage::LONGEST_FILE / std::mem::size_of::<Json>();
        parse(&a_list_of_values(ceiling)).expect("a list at the value ceiling reads");
        assert_eq!(parse(&a_list_of_values(ceiling + 1)), None);
    }

    proptest! {
        #![proptest_config(fixed(128))]

        #[test]
        fn reads_back_every_tree_it_prints(tree in a_tree()) {
            let text = printed(&tree);
            prop_assert_eq!(parse(text.as_bytes()), Some(tree), "{}", text);
        }

        #[test]
        fn reads_any_bytes_without_panicking(bytes in prop::collection::vec(any::<u8>(), 0..256)) {
            let _ = parse(&bytes);
        }
    }
}
