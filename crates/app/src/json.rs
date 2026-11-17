use std::fmt;
use std::net::IpAddr;
use std::time::{Duration, SystemTime};

use sniffer_engine::export::{json_text, seconds_text};
use sniffer_engine::text;

pub(crate) const JSON_FLAG: &str = "--json";
pub(crate) const KIND_KEY: &str = "kind";

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Json {
    Null,
    Flag(bool),
    Number(u64),
    Seconds(Duration),
    Time(SystemTime),
    Text(String),
    List(Vec<Self>),
    Object(Vec<(&'static str, Self)>),
    Written(String),
}

impl Json {
    pub(crate) fn text(content: impl Into<String>) -> Self {
        Self::Text(content.into())
    }

    pub(crate) fn count(count: impl TryInto<u64>) -> Self {
        Self::Number(count.try_into().unwrap_or(u64::MAX))
    }

    pub(crate) fn address(address: IpAddr) -> Self {
        Self::Text(address.to_string())
    }

    pub(crate) fn optional<T>(value: Option<T>, made: impl FnOnce(T) -> Self) -> Self {
        value.map_or(Self::Null, made)
    }

    pub(crate) fn list<T>(items: impl IntoIterator<Item = T>, made: impl FnMut(T) -> Self) -> Self {
        Self::List(items.into_iter().map(made).collect())
    }
}

impl fmt::Display for Json {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Null => formatter.write_str("null"),
            Self::Flag(is_true) => write!(formatter, "{is_true}"),
            Self::Number(number) => write!(formatter, "{number}"),
            Self::Seconds(duration) => formatter.write_str(&seconds_text(*duration)),
            Self::Time(time) => formatter.write_str(&json_text(&text::rfc3339(*time))),
            Self::Written(written) => formatter.write_str(written),
            Self::Text(content) => formatter.write_str(&json_text(content)),
            Self::List(items) => write_separated(formatter, ("[", "]"), items, |output, item| {
                write!(output, "{item}")
            }),
            Self::Object(members) => {
                write_separated(formatter, ("{", "}"), members, |output, (key, member)| {
                    write!(output, "{}:{member}", json_text(key))
                })
            }
        }
    }
}

fn write_separated<Item>(
    formatter: &mut fmt::Formatter<'_>,
    (open, close): (&str, &str),
    items: &[Item],
    write_item: impl Fn(&mut fmt::Formatter<'_>, &Item) -> fmt::Result,
) -> fmt::Result {
    formatter.write_str(open)?;
    for (position, item) in items.iter().enumerate() {
        if position > 0 {
            formatter.write_str(",")?;
        }
        write_item(formatter, item)?;
    }
    formatter.write_str(close)
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::{Duration, SystemTime};

    use sniffer_engine::test_support;

    use super::Json;

    #[test]
    fn writes_each_value_and_escapes_its_text() {
        let written = Json::Object(vec![
            (
                "peer",
                Json::address(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))),
            ),
            ("bytes", Json::count(96_usize)),
            ("is_listed", Json::Flag(false)),
            (
                "last_seen",
                Json::Time(SystemTime::UNIX_EPOCH + Duration::from_secs(1_762_527_385)),
            ),
            ("row", Json::Written("{\"a\":1}".to_owned())),
            (
                "stayed_seconds",
                Json::Seconds(Duration::from_millis(1_500)),
            ),
            ("label", Json::optional(None::<&str>, Json::text)),
            ("lists", Json::list(["Friends", "Say \"hi\"\n"], Json::text)),
            ("empty", Json::Object(Vec::new())),
        ]);
        assert_eq!(
            written.to_string(),
            "{\"peer\":\"203.0.113.7\",\"bytes\":96,\"is_listed\":false,\"last_seen\":\"2025-11-07T14:56:25Z\",\"row\":{\"a\":1},\"stayed_seconds\":1.5,\"label\":null,\"lists\":[\"Friends\",\"Say \\\"hi\\\"\\u000a\"],\"empty\":{}}"
        );
        let paths = test_support::json_paths(&written.to_string());
        assert_eq!(
            paths.map(|present_paths| present_paths.into_iter().collect::<Vec<_>>()),
            Some(
                [
                    "bytes",
                    "empty",
                    "is_listed",
                    "label",
                    "last_seen",
                    "lists",
                    "peer",
                    "row",
                    "row.a",
                    "stayed_seconds"
                ]
                .map(str::to_owned)
                .to_vec()
            )
        );
    }
}
