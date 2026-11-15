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
    NoFileName(String),
    NotAFileName(String),
    Unstarted(Message),
    ThreadStopped,
    Saved {
        list: String,
        reason: SavedFailure,
    },
    Recorded(FailureKind),
    Stopped,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SavedFailure {
    File(Message),
    Unparsed(ParseError),
    Empty,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailureKind {
    Unknown,
    Address,
    Stack,
    Unreachable,
    Status,
    TooLarge,
    AwayFromHttps,
    Unfinished,
    Unparsed,
    Empty,
    TooFew,
    Older,
    Checksum,
    Unhashed,
    UnknownList,
    NoTrial,
    NotPublished,
    Unpacked,
    Unstarted,
    ThreadStopped,
    Saved,
    TimedOut,
    Lost,
    Stopped,
}

impl FailureKind {
    pub(crate) const ALL: [Self; 24] = [
        Self::Unknown,
        Self::Address,
        Self::Stack,
        Self::Unreachable,
        Self::Status,
        Self::TooLarge,
        Self::AwayFromHttps,
        Self::Unfinished,
        Self::Unparsed,
        Self::Empty,
        Self::TooFew,
        Self::Older,
        Self::Checksum,
        Self::Unhashed,
        Self::UnknownList,
        Self::NoTrial,
        Self::NotPublished,
        Self::Unpacked,
        Self::Unstarted,
        Self::ThreadStopped,
        Self::Saved,
        Self::TimedOut,
        Self::Lost,
        Self::Stopped,
    ];

    pub(crate) fn word(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Address => "address",
            Self::Stack => "stack",
            Self::Unreachable => "unreachable",
            Self::Status => "status",
            Self::TooLarge => "too-large",
            Self::AwayFromHttps => "away-from-https",
            Self::Unfinished => "unfinished",
            Self::Unparsed => "unparsed",
            Self::Empty => "empty",
            Self::TooFew => "too-few",
            Self::Older => "older",
            Self::Checksum => "checksum",
            Self::Unhashed => "unhashed",
            Self::UnknownList => "unknown-list",
            Self::NoTrial => "no-trial",
            Self::NotPublished => "not-published",
            Self::Unpacked => "unpacked",
            Self::Unstarted => "unstarted",
            Self::ThreadStopped => "thread-stopped",
            Self::Saved => "saved",
            Self::TimedOut => "timed-out",
            Self::Lost => "lost",
            Self::Stopped => "stopped",
        }
    }

    pub(crate) fn of(word: &str) -> Self {
        Self::ALL
            .into_iter()
            .find(|kind| kind.word() == word)
            .unwrap_or(Self::Unknown)
    }
}

impl Failure {
    #[must_use]
    pub fn kind(&self) -> FailureKind {
        match self {
            Self::Address(_) => FailureKind::Address,
            Self::Fetch(FetchError::Stack(_)) => FailureKind::Stack,
            Self::Fetch(FetchError::Unreachable(_)) => FailureKind::Unreachable,
            Self::Fetch(FetchError::Status { .. }) => FailureKind::Status,
            Self::Fetch(FetchError::TooLarge(_)) => FailureKind::TooLarge,
            Self::Fetch(FetchError::RefusedRedirect | FetchError::LeftHttps(_)) => {
                FailureKind::AwayFromHttps
            }
            Self::Fetch(
                FetchError::Interrupted(_) | FetchError::Unsaved(_) | FetchError::Short { .. },
            )
            | Self::Unsaved(_)
            | Self::NoFileName(_)
            | Self::NotAFileName(_) => FailureKind::Unfinished,
            Self::Fetch(FetchError::TimedOut) => FailureKind::TimedOut,
            Self::Fetch(FetchError::Lost) => FailureKind::Lost,
            Self::Fetch(FetchError::Stopped) | Self::Stopped => FailureKind::Stopped,
            Self::Unparsed(_) => FailureKind::Unparsed,
            Self::Empty => FailureKind::Empty,
            Self::TooFew { .. } => FailureKind::TooFew,
            Self::Older { .. } => FailureKind::Older,
            Self::Checksum => FailureKind::Checksum,
            Self::Unhashed => FailureKind::Unhashed,
            Self::UnknownList(_) => FailureKind::UnknownList,
            Self::NoTrial(_) => FailureKind::NoTrial,
            Self::NotPublished(_) => FailureKind::NotPublished,
            Self::Unpacked(_) => FailureKind::Unpacked,
            Self::Unstarted(_) => FailureKind::Unstarted,
            Self::ThreadStopped => FailureKind::ThreadStopped,
            Self::Saved { .. } => FailureKind::Saved,
            Self::Recorded(kind) => *kind,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Failure, FailureKind, SavedFailure};
    use crate::http::Unreached;
    use crate::http::{Ceiling, FetchError};
    use crate::lists::formats::ParseError;
    use crate::location::GeoIpError;
    use crate::message::Message;

    #[test]
    fn names_every_failure_by_the_kind_the_ledger_keeps() {
        let cases = [
            (Failure::Address("ftp://x".to_owned()), "address"),
            (
                Failure::Fetch(FetchError::Stack(Message::new("WinHTTP didn't open"))),
                "stack",
            ),
            (
                Failure::Fetch(FetchError::Unreachable(Unreached::Said(Message::new(
                    "0x80072EE7",
                )))),
                "unreachable",
            ),
            (
                Failure::Fetch(FetchError::Status {
                    code: 503,
                    wait: None,
                }),
                "status",
            ),
            (
                Failure::Fetch(FetchError::TooLarge(Ceiling(920))),
                "too-large",
            ),
            (
                Failure::Fetch(FetchError::RefusedRedirect),
                "away-from-https",
            ),
            (
                Failure::Fetch(FetchError::LeftHttps(Message::new("http://x"))),
                "away-from-https",
            ),
            (
                Failure::Fetch(FetchError::Interrupted(Message::new("cut"))),
                "unfinished",
            ),
            (
                Failure::Fetch(FetchError::Short {
                    promised: 10,
                    sent: 3,
                }),
                "unfinished",
            ),
            (
                Failure::Fetch(FetchError::Unsaved(Message::new("full"))),
                "unfinished",
            ),
            (Failure::Unsaved(Message::new("disk")), "unfinished"),
            (Failure::NoFileName("cloudflare".to_owned()), "unfinished"),
            (
                Failure::NotAFileName("cloud/flare".to_owned()),
                "unfinished",
            ),
            (
                Failure::Unparsed(ParseError::NoAddressBlock { line: 2 }),
                "unparsed",
            ),
            (Failure::Empty, "empty"),
            (
                Failure::TooFew {
                    records: 1,
                    held: 4,
                },
                "too-few",
            ),
            (
                Failure::Older {
                    built: None,
                    held: None,
                },
                "older",
            ),
            (Failure::Checksum, "checksum"),
            (Failure::Unhashed, "unhashed"),
            (Failure::UnknownList("missing".to_owned()), "unknown-list"),
            (Failure::NoTrial("origin-asn".to_owned()), "no-trial"),
            (Failure::NotPublished("2026-11".to_owned()), "not-published"),
            (Failure::Unpacked(Message::new("corrupt")), "unpacked"),
            (Failure::Unstarted(Message::new("no thread")), "unstarted"),
            (Failure::ThreadStopped, "thread-stopped"),
            (
                Failure::Saved {
                    list: "cloudflare".to_owned(),
                    reason: SavedFailure::Empty,
                },
                "saved",
            ),
            (
                Failure::Saved {
                    list: "dbip-city-lite".to_owned(),
                    reason: SavedFailure::Unparsed(ParseError::GeoIp(GeoIpError::Loops)),
                },
                "saved",
            ),
            (Failure::Fetch(FetchError::TimedOut), "timed-out"),
            (Failure::Fetch(FetchError::Lost), "lost"),
            (Failure::Fetch(FetchError::Stopped), "stopped"),
            (Failure::Stopped, "stopped"),
            (Failure::Recorded(FailureKind::Unknown), "unknown"),
            (Failure::Recorded(FailureKind::Checksum), "checksum"),
        ];
        for (failure, word) in cases {
            assert_eq!(failure.kind().word(), word, "{failure:?}");
            assert_eq!(FailureKind::of(word), failure.kind(), "{failure:?}");
        }
    }

    #[test]
    fn reads_back_every_kind_from_its_own_word() {
        for kind in FailureKind::ALL {
            assert_eq!(FailureKind::of(kind.word()), kind);
        }
    }

    #[test]
    fn reads_a_word_it_does_not_know_as_an_unknown_failure() {
        assert_eq!(
            FailureKind::of("the server answered 503"),
            FailureKind::Unknown
        );
    }
}
