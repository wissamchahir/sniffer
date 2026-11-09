use std::fmt;
use std::time::SystemTime;

use super::formats::ParseError;
use crate::http::FetchError;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Failure {
    Address(String),
    Fetch(FetchError),
    Unparsed(ParseError),
    Empty,
    TooFew {
        records: usize,
        held: usize,
    },
    Older {
        built: Option<SystemTime>,
        held: Option<SystemTime>,
    },
    Checksum,
    Unhashed,
    UnknownList(String),
    NoTrial(String),
    NotPublished(String),
    Unpacked(String),
    Unsaved(String),
    Unstarted(String),
    ThreadStopped,
    Saved {
        list: String,
        reason: String,
    },
    Stored(String),
    Stopped,
}

impl fmt::Display for Failure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&escaped(&self.plain()))
    }
}

impl Failure {
    pub(crate) fn plain(&self) -> String {
        match self {
            Self::Address(address) => format!("{address} is no HTTPS address"),
            Self::Fetch(FetchError::Stack(reason)) => {
                format!("Sniffer couldn't open Windows' HTTP stack: {reason}")
            }
            Self::Fetch(FetchError::Unreachable(reason)) => {
                format!("the server can't be reached: {reason}")
            }
            Self::Fetch(FetchError::Status { code, .. }) => {
                format!("the server answered {code}")
            }
            Self::Fetch(FetchError::TooLarge(ceiling)) => {
                format!("the download passed its ceiling of {} bytes", ceiling.0)
            }
            Self::Fetch(FetchError::RefusedRedirect | FetchError::LeftHttps(_)) => {
                "the server sent Sniffer away from HTTPS".to_owned()
            }
            Self::Fetch(FetchError::Interrupted(reason) | FetchError::Unsaved(reason))
            | Self::Unsaved(reason) => format!("the download didn't finish: {reason}"),
            Self::Unparsed(error) => format!("the download isn't the list: {error}"),
            Self::Empty => "the download holds no records".to_owned(),
            Self::TooFew { records, held } => format!(
                "the download holds {records} records, fewer than half of the {held} in use"
            ),
            Self::Older { .. } => "the download is older than the copy in use".to_owned(),
            Self::Checksum => "the download doesn't match its published SHA-256".to_owned(),
            Self::Unhashed => "Sniffer couldn't hash the download to check it".to_owned(),
            Self::UnknownList(key) => format!("no list is named {key}"),
            Self::Unstarted(reason) => format!("Sniffer couldn't start the download: {reason}"),
            Self::ThreadStopped => "Sniffer's trial thread stopped before it answered".to_owned(),
            Self::Saved { list, reason } => {
                format!("Sniffer couldn't read the saved {list} list: {reason}")
            }
            Self::Stored(words) => words.clone(),
            Self::NotPublished(month) => format!("the file for {month} isn't published yet"),
            Self::NoTrial(key) => format!(
                "{key} takes no other address, since it is built in or checked against its own files"
            ),
            Self::Unpacked(reason) => format!("the download doesn't unpack: {reason}"),
            Self::Fetch(FetchError::TimedOut) => "the server didn't answer in time".to_owned(),
            Self::Fetch(FetchError::Lost) => {
                "the download thread stopped before it answered".to_owned()
            }
            Self::Fetch(FetchError::Stopped) | Self::Stopped => {
                "a capture started, so the download waits".to_owned()
            }
        }
    }
}

pub(crate) fn escaped(text: &str) -> String {
    text.chars()
        .flat_map(|character| {
            let shown = character.is_control().then(|| character.escape_default());
            let plain = shown.is_none().then_some(character);
            shown.into_iter().flatten().chain(plain)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::Failure;
    use crate::http::{Ceiling, FetchError};
    use crate::lists::formats::ParseError;

    #[test]
    fn says_in_plain_words_why_a_refresh_failed() {
        let failures = [
            (
                Failure::Address("ftp://x".to_owned()),
                "ftp://x is no HTTPS address",
            ),
            (
                Failure::Fetch(FetchError::Stack("WinHTTP didn't open".to_owned())),
                "Sniffer couldn't open Windows' HTTP stack: WinHTTP didn't open",
            ),
            (
                Failure::Fetch(FetchError::Unreachable("0x80072EE7".to_owned())),
                "the server can't be reached: 0x80072EE7",
            ),
            (
                Failure::Fetch(FetchError::Status {
                    code: 503,
                    wait: None,
                }),
                "the server answered 503",
            ),
            (
                Failure::Fetch(FetchError::TooLarge(Ceiling(920))),
                "the download passed its ceiling of 920 bytes",
            ),
            (
                Failure::Fetch(FetchError::RefusedRedirect),
                "the server sent Sniffer away from HTTPS",
            ),
            (
                Failure::Fetch(FetchError::LeftHttps("http://x".to_owned())),
                "the server sent Sniffer away from HTTPS",
            ),
            (
                Failure::Fetch(FetchError::Interrupted("cut".to_owned())),
                "the download didn't finish: cut",
            ),
            (
                Failure::Fetch(FetchError::Unsaved("full".to_owned())),
                "the download didn't finish: full",
            ),
            (
                Failure::Unsaved("disk".to_owned()),
                "the download didn't finish: disk",
            ),
            (
                Failure::Unparsed(ParseError::NoAddressBlock { line: 2 }),
                "the download isn't the list: line 2 holds no address block",
            ),
            (Failure::Empty, "the download holds no records"),
            (
                Failure::TooFew {
                    records: 1,
                    held: 4,
                },
                "the download holds 1 records, fewer than half of the 4 in use",
            ),
            (
                Failure::Older {
                    built: None,
                    held: None,
                },
                "the download is older than the copy in use",
            ),
            (
                Failure::Checksum,
                "the download doesn't match its published SHA-256",
            ),
            (
                Failure::Unhashed,
                "Sniffer couldn't hash the download to check it",
            ),
            (
                Failure::NotPublished("2026-11".to_owned()),
                "the file for 2026-11 isn't published yet",
            ),
            (
                Failure::NoTrial("origin-asn".to_owned()),
                "origin-asn takes no other address, since it is built in or checked against its own files",
            ),
            (
                Failure::Unpacked("corrupt".to_owned()),
                "the download doesn't unpack: corrupt",
            ),
            (Failure::Stopped, "a capture started, so the download waits"),
            (
                Failure::Fetch(FetchError::TimedOut),
                "the server didn't answer in time",
            ),
        ];
        for (failure, words) in failures {
            assert_eq!(failure.to_string(), words);
        }
    }

    #[test]
    fn says_why_a_trial_could_not_start_or_find_its_list() {
        let failures = [
            (
                Failure::UnknownList("missing".to_owned()),
                "no list is named missing",
            ),
            (
                Failure::Unstarted("Resource temporarily unavailable".to_owned()),
                "Sniffer couldn't start the download: Resource temporarily unavailable",
            ),
            (
                Failure::ThreadStopped,
                "Sniffer's trial thread stopped before it answered",
            ),
            (
                Failure::Saved {
                    list: "cloudflare".to_owned(),
                    reason: "it holds no records".to_owned(),
                },
                "Sniffer couldn't read the saved cloudflare list: it holds no records",
            ),
            (
                Failure::Stored("the server answered 503".to_owned()),
                "the server answered 503",
            ),
        ];
        for (failure, words) in failures {
            assert_eq!(failure.to_string(), words);
        }
    }

    #[test]
    fn escapes_control_characters_a_server_or_a_download_could_carry() {
        let reached = Failure::Fetch(FetchError::Unreachable("line 1\nfake\u{1b}[31m".to_owned()));
        assert_eq!(
            reached.to_string(),
            "the server can't be reached: line 1\\nfake\\u{1b}[31m"
        );
        let parsed = Failure::Unparsed(ParseError::NotAnAddress(
            "line 1\nfake\u{1b}[31m".to_owned(),
        ));
        assert_eq!(
            parsed.to_string(),
            "the download isn't the list: line 1\\nfake\\u{1b}[31m is no IP address or block"
        );
    }
}
