use std::borrow::Cow;

use super::{JsonError, Part, Scalar, Step, texts_at, visit, visit_along};

const DEEPEST: usize = 8;

const NOTHING: &[&[Part<'_>]] = &[];
const ROOT_ONLY: &[&[Part<'_>]] = &[&[]];
const ONE_KEY: &[&[Part<'_>]] = &[&[Part::Key("data")]];
const EACH_ITEM: &[&[Part<'_>]] = &[&[Part::Each], &[Part::Any, Part::Each, Part::Key("ip")]];

fn scalars(text: &str) -> Result<Vec<(String, Scalar<'_>)>, JsonError> {
    scalars_to(text, DEEPEST)
}

fn scalars_to(text: &str, deepest: usize) -> Result<Vec<(String, Scalar<'_>)>, JsonError> {
    let mut found = Vec::new();
    visit(text, deepest, &mut |path, scalar| {
        let path_names: Vec<String> = path
            .iter()
            .map(|step| match step {
                Step::Key(key) => key.to_string(),
                Step::Index(index) => index.to_string(),
            })
            .collect();
        found.push((path_names.join("."), scalar));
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
    assert!(matches!(
        texts_at("[1,", DEEPEST, &[&[Part::Each]]),
        Err(JsonError::NotJson { .. })
    ));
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
        scalars(concat!(
            r#"{"tz":"America\/Chicago","\u00e9":"\"\\\b\f\n\r\t\ud83d\ude00"#,
            "\u{e9}",
            r#""}"#
        ))
        .expect("the sample is JSON"),
        vec![
            (
                "tz".to_owned(),
                Scalar::Text(Cow::Owned("America/Chicago".to_owned()))
            ),
            (
                "\u{e9}".to_owned(),
                Scalar::Text(Cow::Owned("\"\\\u{8}\u{c}\n\r\t\u{1f600}\u{e9}".to_owned()))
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
    let document = concat!(
        r#"{"data":[{"ip":"198.44.138.19","weight":1.5e2,"on":true,"x":null}],"e":"\u00e9 "#,
        "\u{e9}",
        r#""}"#
    );
    for (end, _) in document.char_indices() {
        let cut = document.get(..end).expect("a character boundary");
        assert!(
            matches!(scalars(cut), Err(JsonError::NotJson { .. })),
            "{cut}"
        );
    }
    scalars(document).expect("the whole document reads");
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
        assert!(
            matches!(scalars(text), Err(JsonError::NotJson { .. })),
            "{text}"
        );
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
        assert!(
            matches!(scalars(text), Err(JsonError::NotJson { .. })),
            "{text:?}"
        );
    }
}

#[test]
fn reads_deep_nesting_without_recursion() {
    let depth = 100_000;
    let nested = format!("{}1{}", "[".repeat(depth), "]".repeat(depth));
    let found = scalars_to(&nested, depth).expect("deep nesting is JSON");
    assert_eq!(found.len(), 1);
    let unclosed = nested.strip_suffix(']').expect("a closed array");
    assert_eq!(
        scalars_to(unclosed, depth),
        Err(JsonError::NotJson {
            offset: unclosed.len()
        })
    );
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
        scalars_to(&deeper, 6).expect_err("seven levels are too deep"),
        JsonError::TooDeep {
            offset: 6,
            deepest: 6,
        }
    );
}

fn scalars_along<'text>(
    text: &'text str,
    patterns: &[&[Part<'_>]],
) -> Result<Vec<(String, Scalar<'text>)>, JsonError> {
    let mut found = Vec::new();
    visit_along(text, DEEPEST, patterns, &mut |path, scalar| {
        let path_names: Vec<String> = path
            .iter()
            .map(|step| match step {
                Step::Key(key) => key.to_string(),
                Step::Index(index) => index.to_string(),
            })
            .collect();
        found.push((path_names.join("."), scalar));
    })?;
    Ok(found)
}

#[test]
fn visits_only_the_scalars_its_patterns_lead_to() {
    let networks = r#"[{"asn":1,"metadata":{"handle":"LVLT-1","description":"a \"b\" \u00e9","category":"isp"},"stats":{"ipv4":{"prefixes":8},"ipv6":null,"providers":[7046,{"a":[]},[true,false]],"none":{},"empty":[]},"last":"2026-11-14"},7,{"asn":2,"metadata":"none"}]"#;
    assert_eq!(
        scalars_along(
            networks,
            &[
                &[Part::Each, Part::Key("asn")],
                &[Part::Each, Part::Key("metadata"), Part::Key("category")],
            ]
        )
        .expect("the sample is JSON"),
        vec![
            ("0.asn".to_owned(), Scalar::Number("1")),
            (
                "0.metadata.category".to_owned(),
                Scalar::Text(Cow::Borrowed("isp"))
            ),
            ("1".to_owned(), Scalar::Number("7")),
            ("2.asn".to_owned(), Scalar::Number("2")),
            ("2.metadata".to_owned(), Scalar::Text(Cow::Borrowed("none"))),
        ]
    );
    assert_eq!(scalars_along(networks, NOTHING), Ok(Vec::new()));
    assert_eq!(scalars_along(" 7 ", NOTHING), Ok(Vec::new()));
    assert_eq!(
        scalars_along("7", ROOT_ONLY),
        Ok(vec![(String::new(), Scalar::Number("7"))])
    );
}

#[test]
fn refuses_a_value_it_passes_over_as_it_refuses_one_it_visits() {
    let document = concat!(
        r#"{"data":[{"ip":"198.44.138.19","weight":1.5e2,"on":true,"off":false,"x":null,"e":{},"l":[]}],"e":"\u00e9 \ud83d\ude00 "#,
        "\u{e9}",
        r#""}"#
    );
    let mut texts: Vec<String> = document
        .char_indices()
        .map(|(end, _)| {
            document
                .get(..end)
                .expect("a character boundary")
                .to_owned()
        })
        .collect();
    texts.extend(
        [
            "",
            "{\"a\" 1}",
            "{\"a\":1,}",
            "{\"a\":1,,\"b\":2}",
            "{\"a\":1 \"b\":2}",
            "{\"a\":}",
            "{a:1}",
            "{\"a\":{b:1}}",
            "{\"a\":{\"b\" 1}}",
            "{\"a\":{\"b\":1,c}}",
            "{\"a\":{\"b\":1 \"c\":2}}",
            "[1,]",
            "[1,,2]",
            "[1 2]",
            "[[1 2]]",
            "[[1,]]",
            "[[1}]",
            "[{\"a\":1]]",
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
            "[\"a",
            "[\"a\\",
            "[t]",
            "[f]",
            "[n]",
            "[1] [2]",
            "[1] x",
            "{1:2}",
            "[1}",
            "{\"a\":1]",
            "}",
            "[[[[[[[[1]]]]]]]]",
            "[[[[[[[[[1]]]]]]]]]",
            "{\"data\":[[[[[[[{\"a\":1}]]]]]]]}",
            " [ { \"data\" : [ 1 , { \"ip\" : \"a\" } ] , \"b\" : [ ] , \"c\" : { } } ] \r\n\t",
        ]
        .map(str::to_owned),
    );
    texts.push(document.to_owned());
    for text in &texts {
        let visited = scalars(text).map(|_| ());
        for patterns in [NOTHING, ROOT_ONLY, ONE_KEY, EACH_ITEM] {
            assert_eq!(
                scalars_along(text, patterns).map(|_| ()),
                visited,
                "{text:?} along {patterns:?}"
            );
        }
    }
}

#[test]
fn refuses_nesting_past_its_depth_inside_a_value_it_passes_over() {
    let allowed = format!("{}1{}", "[".repeat(6), "]".repeat(6));
    let deeper = format!("{}1{}", "[".repeat(7), "]".repeat(7));
    let mut found = Vec::new();
    assert_eq!(
        visit_along(&allowed, 6, NOTHING, &mut |_, scalar| found.push(scalar)),
        Ok(())
    );
    assert_eq!(
        visit_along(&deeper, 6, NOTHING, &mut |_, scalar| found.push(scalar))
            .expect_err("seven levels are too deep"),
        JsonError::TooDeep {
            offset: 6,
            deepest: 6,
        }
    );
    let keyed = format!("{{\"a\":{}1{}}}", "{\"a\":".repeat(6), "}".repeat(6));
    assert_eq!(
        visit_along(&keyed, 6, ONE_KEY, &mut |_, scalar| found.push(scalar))
            .expect_err("seven levels are too deep"),
        JsonError::TooDeep {
            offset: 30,
            deepest: 6,
        }
    );
    assert_eq!(found, Vec::new());
}

#[test]
fn ends_a_text_at_every_place_in_a_run_of_bytes() {
    for length in 0..20 {
        let run = "x".repeat(length);
        let accented = format!("{run}é\u{7f}\u{80}😀{run}");
        for patterns in [ROOT_ONLY, NOTHING] {
            let closed = format!("\"{accented}\"");
            let expected = if patterns == ROOT_ONLY {
                vec![(
                    String::new(),
                    Scalar::Text(Cow::Borrowed(accented.as_str())),
                )]
            } else {
                Vec::new()
            };
            assert_eq!(scalars_along(&closed, patterns), Ok(expected), "{closed}");
            for (stop, offset) in [
                (format!("\"{run}\u{1}{run}\""), length + 1),
                (format!("\"{run}\u{1f}{run}\""), length + 1),
                (format!("\"{run}\n\\{run}\""), length + 1),
                (format!("\"{run}\\x{run}\""), length + 1),
                (format!("\"{run}\"{run}\""), length + 2),
                (format!("\"{run}"), length + 1),
            ] {
                assert_eq!(
                    scalars_along(&stop, patterns),
                    Err(JsonError::NotJson { offset }),
                    "{stop:?}"
                );
            }
        }
        let escaped = format!("\"{run}\\\"{run}\\\\{run}\"");
        assert_eq!(
            scalars(&escaped),
            Ok(vec![(
                String::new(),
                Scalar::Text(Cow::Owned(format!("{run}\"{run}\\{run}")))
            )]),
            "{escaped}"
        );
        assert_eq!(
            scalars_along(&escaped, NOTHING),
            Ok(Vec::new()),
            "{escaped}"
        );
    }
}

#[test]
fn says_where_the_text_stops_being_json() {
    let error = scalars("[1, x]").expect_err("x is not JSON");
    assert_eq!(error, JsonError::NotJson { offset: 4 });
    for escape in [
        r#"["\x"]"#,
        r#"["\ude00"]"#,
        r#"["\ud83dA"]"#,
        r#"["\"#,
        r#"["a\u12"]"#,
    ] {
        let escape_error = scalars(escape).expect_err("a bad escape is not JSON");
        let backslash = escape.find('\\').expect("an escape");
        assert_eq!(
            escape_error,
            JsonError::NotJson { offset: backslash },
            "{escape}"
        );
    }
}
