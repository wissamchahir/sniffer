use std::time::SystemTime;

use super::formats::ParseError;
use crate::http::FetchError;
use crate::message::Message;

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
    Unpacked(Message),
    Unsaved(Message),
    Unstarted(Message),
    ThreadStopped,
    Saved {
        list: String,
        reason: Message,
    },
    Stored(Message),
    Stopped,
}

impl Failure {
    pub(crate) fn recorded(&self) -> String {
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
            Self::Fetch(FetchError::Interrupted(reason) | FetchError::Unsaved(reason)) => {
                format!("the download didn't finish: {reason}")
            }
            Self::Unsaved(reason) => format!("the download didn't finish: {}", reason.text()),
            Self::Unparsed(error) => format!("the download isn't the list: {error}"),
            Self::Empty => "the download holds no records".to_owned(),
            Self::TooFew { records, held } => format!(
                "the download holds {records} records, fewer than half of the {held} in use"
            ),
            Self::Older { .. } => "the download is older than the copy in use".to_owned(),
            Self::Checksum => "the download doesn't match its published SHA-256".to_owned(),
            Self::Unhashed => "Sniffer couldn't hash the download to check it".to_owned(),
            Self::UnknownList(key) => format!("no list is named {key}"),
            Self::Unstarted(reason) => {
                format!("Sniffer couldn't start the download: {}", reason.text())
            }
            Self::ThreadStopped => "Sniffer's trial thread stopped before it answered".to_owned(),
            Self::Saved { list, reason } => {
                format!(
                    "Sniffer couldn't read the saved {list} list: {}",
                    reason.text()
                )
            }
            Self::Stored(words) => words.text().to_owned(),
            Self::NotPublished(month) => format!("the file for {month} isn't published yet"),
            Self::NoTrial(key) => format!(
                "{key} takes no other address, since it is built in or checked against its own files"
            ),
            Self::Unpacked(reason) => format!("the download doesn't unpack: {}", reason.text()),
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

#[cfg(test)]
mod tests {
    use super::Failure;
    use crate::http::{Ceiling, FetchError};
    use crate::lists::formats::ParseError;
    use crate::message::Message;

    #[test]
    fn records_every_failure_in_the_ledger() {
        let failures = [
            Failure::Address("ftp://x".to_owned()),
            Failure::Fetch(FetchError::Stack("WinHTTP didn't open".to_owned())),
            Failure::Fetch(FetchError::Unreachable("0x80072EE7".to_owned())),
            Failure::Fetch(FetchError::Status {
                code: 503,
                wait: None,
            }),
            Failure::Fetch(FetchError::TooLarge(Ceiling(920))),
            Failure::Fetch(FetchError::RefusedRedirect),
            Failure::Fetch(FetchError::LeftHttps("http://x".to_owned())),
            Failure::Fetch(FetchError::Interrupted("cut".to_owned())),
            Failure::Fetch(FetchError::Unsaved("full".to_owned())),
            Failure::Unsaved(Message::new("disk")),
            Failure::Unparsed(ParseError::NoAddressBlock { line: 2 }),
            Failure::Empty,
            Failure::TooFew {
                records: 1,
                held: 4,
            },
            Failure::Older {
                built: None,
                held: None,
            },
            Failure::Checksum,
            Failure::Unhashed,
            Failure::UnknownList("missing".to_owned()),
            Failure::Unstarted(Message::new("no thread")),
            Failure::ThreadStopped,
            Failure::Saved {
                list: "cloudflare".to_owned(),
                reason: Message::new("it holds no records"),
            },
            Failure::Stored(Message::new("the server answered 503")),
            Failure::NotPublished("2026-11".to_owned()),
            Failure::NoTrial("origin-asn".to_owned()),
            Failure::Unpacked(Message::new("corrupt")),
            Failure::Stopped,
            Failure::Fetch(FetchError::TimedOut),
            Failure::Fetch(FetchError::Lost),
            Failure::Fetch(FetchError::Stopped),
        ];
        for failure in failures {
            assert!(!failure.recorded().is_empty(), "{failure:?}");
        }
    }
}
