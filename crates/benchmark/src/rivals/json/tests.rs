use std::collections::BTreeMap;

use super::Json;

#[test]
fn writes_an_object_with_its_keys_sorted() {
    let object = Json::object([
        ("tool", Json::from("sniffer")),
        ("address", Json::from("1.0.0.128")),
        ("rate", Json::from(0_u64)),
        ("dropped", Json::from(-3_i64)),
        ("busy", Json::Null),
        ("failed", Json::from(true)),
    ]);
    assert_eq!(
        object.to_string(),
        "{\"address\":\"1.0.0.128\",\"busy\":null,\"dropped\":-3,\"failed\":true,\"rate\":0,\"tool\":\"sniffer\"}"
    );
}

#[test]
fn writes_floats_with_a_point_and_non_finite_numbers_as_null() {
    assert_eq!(Json::from(0.0_f64).to_string(), "0.0");
    assert_eq!(Json::from(20.5_f64).to_string(), "20.5");
    assert_eq!(Json::from(1e21_f64).to_string(), "1000000000000000000000.0");
    assert_eq!(Json::from(f64::NAN).to_string(), "null");
    assert_eq!(Json::from(f64::INFINITY).to_string(), "null");
}

#[test]
fn writes_options_and_arrays() {
    assert_eq!(Json::from(None::<u64>).to_string(), "null");
    assert_eq!(Json::from(Some(4_u64)).to_string(), "4");
    assert_eq!(Json::from(Vec::<String>::new()).to_string(), "[]");
    assert_eq!(
        Json::from(vec!["a".to_owned(), "b".to_owned()]).to_string(),
        "[\"a\",\"b\"]"
    );
    assert_eq!(Json::from(7_usize).to_string(), "7");
    assert_eq!(Json::object([]).to_string(), "{}");
}

#[test]
fn escapes_quotes_backslashes_and_control_characters() {
    let text = Json::from("a\"b\\c\nd\re\tf\u{8}g\u{c}h\u{1}i\u{7f}j caf\u{e9}");
    assert_eq!(
        text.to_string(),
        "\"a\\\"b\\\\c\\nd\\re\\tf\\bg\\fh\\u0001i\u{7f}j caf\u{e9}\""
    );
}

#[test]
fn reads_what_it_writes() {
    let object = Json::object([
        ("list", Json::from(vec![1_u64, 2, 3])),
        ("name", Json::from("line\n\"two\"")),
        ("none", Json::Null),
        ("ratio", Json::from(0.25_f64)),
        ("signed", Json::from(-9_i64)),
        ("yes", Json::from(false)),
    ]);
    assert_eq!(Json::parse(&object.to_string()), Some(object));
}

#[test]
fn reads_a_frame_shaped_like_watch_json() {
    let frame = "{\"capture\":{\"npcap\":\"ready\",\"adapter\":{\"id\":\"{BDB65D87-5C07-41B0-8525-48A4D0B89D94}\",\"name\":\"VirtualBox Host-Only Ethernet Adapter\"},\"peers\":1,\"lines\":[\"Npcap 1.88, captures as a standard user\",\"Capturing, run 1, kernel drops 3\",\"1 peer\"]},\"peers\":[{\"address\":\"1.0.0.210\",\"country\":null,\"sent_packets\":0,\"received_packets\":1018,\"network_name\":\"Cloudflare, Inc.\",\"remote_ports_has_more\":false}]}";
    let parsed = Json::parse(frame).expect("a frame");
    let lines = parsed
        .get("capture")
        .and_then(|capture| capture.get("lines"))
        .and_then(Json::as_array)
        .expect("the capture lines");
    assert_eq!(lines.len(), 3);
    assert_eq!(
        lines.get(1).and_then(Json::as_str),
        Some("Capturing, run 1, kernel drops 3")
    );
    let peer = parsed
        .get("peers")
        .and_then(Json::as_array)
        .and_then(|peers| peers.first())
        .expect("a peer");
    assert_eq!(
        peer.get("address").and_then(Json::as_str),
        Some("1.0.0.210")
    );
    assert_eq!(
        peer.get("received_packets").and_then(Json::as_u64),
        Some(1018)
    );
    assert_eq!(peer.get("country"), Some(&Json::Null));
}

#[test]
fn reads_numbers_by_their_kind() {
    assert_eq!(Json::parse("12"), Some(Json::Unsigned(12)));
    assert_eq!(Json::parse("-12"), Some(Json::Signed(-12)));
    assert_eq!(Json::parse("1.5"), Some(Json::Float(1.5)));
    assert_eq!(Json::parse("2e3"), Some(Json::Float(2000.0)));
    assert_eq!(
        Json::parse("18446744073709551616"),
        Some(Json::Float(18_446_744_073_709_551_616.0))
    );
    assert_eq!(Json::parse("1.5").and_then(|number| number.as_u64()), None);
    assert_eq!(Json::parse("-1").and_then(|number| number.as_u64()), None);
}

#[test]
fn reads_escapes_and_surrogate_pairs() {
    assert_eq!(
        Json::parse("\"a\\\"\\\\\\/\\b\\f\\n\\r\\t\\u00e9\\ud83d\\ude00\""),
        Some(Json::Text(
            "a\"\\/\u{8}\u{c}\n\r\t\u{e9}\u{1f600}".to_owned()
        ))
    );
}

#[test]
fn reads_whitespace_and_empty_containers() {
    assert_eq!(
        Json::parse(" { \"a\" : [ ] , \"b\" : { } , \"c\" : [ true , false , null ] } "),
        Some(Json::Object(BTreeMap::from([
            ("a".to_owned(), Json::Array(Vec::new())),
            ("b".to_owned(), Json::Object(BTreeMap::new())),
            (
                "c".to_owned(),
                Json::Array(vec![Json::Bool(true), Json::Bool(false), Json::Null])
            ),
        ])))
    );
}

#[test]
fn refuses_what_is_not_json() {
    for text in [
        "",
        "Capturing on 'Ethernet 3'",
        "{",
        "{\"a\"}",
        "{\"a\":1,}",
        "{1:2}",
        "[1 2]",
        "[1,",
        "\"open",
        "\"bad\\x\"",
        "\"bad\\u12\"",
        "\"bad\\uzzzz\"",
        "\"\\ud83d\"",
        "\"\\ud83dx\"",
        "\"\\ud83d\\u0041\"",
        "\"\\udc00\"",
        "\"tab\there\"",
        "tru",
        "nul",
        "1 2",
        "--",
        "[] x",
    ] {
        assert_eq!(Json::parse(text), None, "{text:?}");
    }
}

#[test]
fn refuses_containers_nested_deeper_than_it_reads() {
    let shallow = format!("{}{}", "[".repeat(32), "]".repeat(32));
    assert!(Json::parse(&shallow).is_some());
    let deep = format!("{}{}", "[".repeat(40), "]".repeat(40));
    assert_eq!(Json::parse(&deep), None);
}

#[test]
fn answers_none_for_the_wrong_kind() {
    let number = Json::Unsigned(3);
    assert_eq!(number.get("a"), None);
    assert_eq!(number.as_array(), None);
    assert_eq!(number.as_str(), None);
    let text = Json::from("a");
    assert_eq!(text.as_u64(), None);
    assert_eq!(text.as_array(), None);
    assert_eq!(Json::Null.as_str(), None);
    assert_eq!(Json::Array(Vec::new()).get("a"), None);
    assert_eq!(Json::Array(Vec::new()).as_u64(), None);
    assert_eq!(Json::Array(Vec::new()).as_str(), None);
    assert_eq!(Json::object([]).as_array(), None);
    assert_eq!(Json::object([]).as_str(), None);
    assert_eq!(Json::object([]).as_u64(), None);
    assert_eq!(Json::from(3_i64).as_u64(), None);
    assert_eq!(Json::from(3.0_f64).as_u64(), None);
    assert_eq!(Json::from(true).as_u64(), None);
    assert_eq!(Json::from(true).as_str(), None);
    assert_eq!(Json::from(true).as_array(), None);
    assert_eq!(Json::from(true).get("a"), None);
}
