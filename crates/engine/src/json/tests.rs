use proptest::prelude::*;

use super::{Json, parse, print};
use crate::storage::LONGEST_FILE;
use crate::test_support::{self, fixed};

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
    assert_eq!(text("abuse").items(), Vec::<Json>::new());
    let answer = object(vec![("name", text("GOGL"))]);
    assert_eq!(answer.members(), [("name".to_owned(), text("GOGL"))]);
    assert_eq!(text("name").members(), Vec::<(String, Json)>::new());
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
    let answer = parse(include_bytes!("../../samples/rdap-arin-8.8.8.8.json"))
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
        ("unicode", text("caf\u{e9}")),
    ]);
    assert_eq!(
        printed(&tree),
        concat!(
            r#"{"quote":"\"quoted\"","backslash":"a\\b","controls":"tab\u0009newline\u000areturn\u000d","unicode":"caf"#,
            "\u{e9}",
            r#""}"#
        )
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
        test_support::measurement("A JSON document's deepest nesting"),
        Some(u64::try_from(super::DEEPEST_NESTING).expect("the ceiling fits a u64"))
    );
}

#[test]
fn refuses_a_document_with_more_values_than_the_notebook_allows() {
    let ceiling = LONGEST_FILE / size_of::<Json>();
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
        drop(parse(&bytes));
    }
}
