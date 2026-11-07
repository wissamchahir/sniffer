use windows::Data::Json::{IJsonValue, JsonValue, JsonValueType};
use windows::core::{HSTRING, Interface};

use super::Json;

#[must_use]
pub fn parse(bytes: &[u8]) -> Option<Json> {
    let text = str::from_utf8(bytes).ok()?;
    let root = JsonValue::Parse(&HSTRING::from(text)).ok()?;
    convert(&root.cast().ok()?)
}

fn convert(node: &IJsonValue) -> Option<Json> {
    Some(match node.ValueType().ok()? {
        JsonValueType::Null => Json::Null,
        JsonValueType::Boolean => Json::Bool(node.GetBoolean().ok()?),
        JsonValueType::Number => Json::Number(node.GetNumber().ok()?),
        JsonValueType::String => Json::Text(String::from_utf16(&node.GetString().ok()?).ok()?),
        JsonValueType::Array => Json::List(
            node.GetArray()
                .ok()?
                .into_iter()
                .map(|item| convert(&item))
                .collect::<Option<_>>()?,
        ),
        JsonValueType::Object => Json::Object(
            node.GetObject()
                .ok()?
                .into_iter()
                .map(|pair| {
                    Some((
                        String::from_utf16(&pair.Key().ok()?).ok()?,
                        convert(&pair.Value().ok()?)?,
                    ))
                })
                .collect::<Option<_>>()?,
        ),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::parse;
    use crate::json::Json;
    use crate::json::tests::{object, text};

    #[test]
    fn copies_every_kind_of_value_into_the_tree() {
        let parsed = parse(br#"{"a":null,"b":true,"c":1.5,"d":"x","e":[2]}"#);
        let mut members = match parsed {
            Some(Json::Object(members)) => members,
            other => panic!("not an object: {other:?}"),
        };
        members.sort_by(|first, second| first.0.cmp(&second.0));
        assert_eq!(
            Json::Object(members),
            object(vec![
                ("a", Json::Null),
                ("b", Json::Bool(true)),
                ("c", Json::Number(1.5)),
                ("d", text("x")),
                ("e", Json::List(vec![Json::Number(2.0)])),
            ])
        );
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
    fn refuses_nesting_deeper_than_windows_allows_without_crashing() {
        let deepest = format!("{}{}", "[".repeat(512), "]".repeat(512));
        let deeper = format!("{}{}", "[".repeat(513), "]".repeat(513));
        assert!(parse(deepest.as_bytes()).is_some());
        assert_eq!(parse(deeper.as_bytes()), None);
    }
}
