use std::fmt::{self, Write as _};

use crate::microseconds::Microseconds;
use crate::session::Measurement;
use crate::session::numbers::{
    BYTES_SUFFIX, EVIDENCE_SEPARATOR, FROM_PREFIX, HEADING, ITEM_PREFIX, NOT_MEASURED,
    PACKETS_SUFFIX, PEERS_SUFFIX, RECORDING, SECONDS_SUFFIX, VALUE_SEPARATOR,
};

use crate::analysis::Facts;

pub(super) fn how<'text>(number: Measurement) -> &'text str {
    match number {
        Measurement::QuietAfter => {
            "the longest gap between two packets received from one unlisted address that went both ways, both inside one playing stretch"
        }
        Measurement::LeftAfter => {
            "the longest gap between two packets received from one unlisted address that went both ways, both inside one run of playing and idle stretches"
        }
        Measurement::PacketsToShow => {
            "one more than the most packets, in its scarcer direction, that an unlisted address exchanged with the console while at home"
        }
        Measurement::StreamGap => {
            "the longest gap both ways in the stream of the company address with the most packets in each playing stretch"
        }
        Measurement::StreamLasts => {
            "the longest burst of a company address at home with party chat off, its packets never further apart than Stream gap"
        }
        Measurement::TogetherWithin => {
            "the largest distance between the last packet received in a joining stretch from an unlisted address that then went silent and the first packet of the next playing stretch's relay"
        }
        Measurement::TogetherCount => {
            "the fewest unlisted addresses that went silent after one joining stretch whose playing stretch had a relay"
        }
        Measurement::VoiceSmallest => {
            "the smallest packet of the Sony or Microsoft address with the most packets at home with party chat on"
        }
        Measurement::VoiceLargest => {
            "the largest packet of the Sony or Microsoft address with the most packets at home with party chat on"
        }
        Measurement::RelayingAbove => "nothing at the console tells which player relays others",
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]

pub enum MeasuredValue {
    Microseconds(u64),
    Packets(u64),
    Peers(u64),
    Bytes(u64),
}

impl fmt::Display for MeasuredValue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Microseconds(microseconds) => {
                write!(
                    formatter,
                    "{}{SECONDS_SUFFIX}",
                    Microseconds::of(*microseconds)
                )
            }
            Self::Packets(count) => write!(formatter, "{count}{PACKETS_SUFFIX}"),
            Self::Peers(count) => write!(formatter, "{count}{PEERS_SUFFIX}"),
            Self::Bytes(count) => write!(formatter, "{count}{BYTES_SUFFIX}"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]

pub enum Outcome {
    Measured {
        value: MeasuredValue,
        count: usize,
        counted: String,
    },
    NotMeasured(String),
}

impl Facts {
    #[must_use]
    pub fn section(&self) -> String {
        let mut text = String::new();
        let _ = writeln!(
            text,
            "{HEADING}\n\n{ITEM_PREFIX}{RECORDING}{VALUE_SEPARATOR}{}{EVIDENCE_SEPARATOR}{}{SECONDS_SUFFIX}{EVIDENCE_SEPARATOR}{}{PACKETS_SUFFIX}",
            self.name.text(),
            Microseconds::of(self.observed),
            self.packets
        );
        for (name, outcome) in self.measure() {
            let _ = match outcome {
                Outcome::Measured {
                    value: measured,
                    count,
                    counted,
                } => writeln!(
                    text,
                    "{ITEM_PREFIX}{name}{VALUE_SEPARATOR}{measured}{EVIDENCE_SEPARATOR}{FROM_PREFIX}{count} {counted}{EVIDENCE_SEPARATOR}{}",
                    how(name)
                ),
                Outcome::NotMeasured(why) => {
                    writeln!(
                        text,
                        "{ITEM_PREFIX}{name}{VALUE_SEPARATOR}{NOT_MEASURED}{why}"
                    )
                }
            };
        }
        text
    }
}
