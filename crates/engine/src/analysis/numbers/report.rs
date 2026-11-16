use std::fmt::{self, Write as _};

use crate::analysis::Facts;
use crate::microseconds::Microseconds;
use crate::session::Measurement;
use crate::session::numbers::{
    BYTES_SUFFIX, EVIDENCE_SEPARATOR, FROM_PREFIX, HEADING, ITEM_PREFIX, NOT_MEASURED,
    PACKETS_SUFFIX, PEERS_SUFFIX, RECORDING, SECONDS_SUFFIX, VALUE_SEPARATOR,
};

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sample {
    Gaps,
    SilentPeers,
    BurstLengths,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Players,
    RelayStreams,
    Joins,
    CompanyAddresses,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Evidence {
    Of {
        sample: Sample,
        sources: usize,
        source: Source,
    },
    UnlistedAtHome,
    Joins,
    PartyChat,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unmeasured {
    Nothing(Sample),
    NoUnlistedAtHome,
    NoStreamGap,
    NoRelayedJoin,
    NoPartyChat,
    NoRelaySign,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Measured {
        value: MeasuredValue,
        count: usize,
        evidence: Evidence,
    },
    NotMeasured(Unmeasured),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Prose {
    UnnamedRecording,
    Evidence(Evidence),
    How(Measurement),
    Unmeasured(Unmeasured),
}

impl Facts {
    #[must_use]
    pub fn section(&self, prose: impl Fn(Prose) -> String) -> String {
        let mut text = String::new();
        let recording_name = self
            .name
            .text()
            .map_or_else(|| prose(Prose::UnnamedRecording), str::to_owned);
        writeln!(
            text,
            "{HEADING}\n\n{ITEM_PREFIX}{RECORDING}{VALUE_SEPARATOR}{recording_name}{EVIDENCE_SEPARATOR}{}{SECONDS_SUFFIX}{EVIDENCE_SEPARATOR}{}{PACKETS_SUFFIX}",
            Microseconds::of(self.observed),
            self.packets
        )
        .unwrap_or_default();
        for (measurement, outcome) in self.measure() {
            match outcome {
                Outcome::Measured {
                    value: measured,
                    count,
                    evidence,
                } => writeln!(
                    text,
                    "{ITEM_PREFIX}{measurement}{VALUE_SEPARATOR}{measured}{EVIDENCE_SEPARATOR}{FROM_PREFIX}{count} {}{EVIDENCE_SEPARATOR}{}",
                    prose(Prose::Evidence(evidence)),
                    prose(Prose::How(measurement))
                ),
                Outcome::NotMeasured(why) => {
                    writeln!(
                        text,
                        "{ITEM_PREFIX}{measurement}{VALUE_SEPARATOR}{NOT_MEASURED}{}",
                        prose(Prose::Unmeasured(why))
                    )
                }
            }
            .unwrap_or_default();
        }
        text
    }
}
