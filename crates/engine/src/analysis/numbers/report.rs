use std::fmt;

use crate::microseconds::Microseconds;
use crate::session::Measurement;
use crate::session::numbers::{BYTES_SUFFIX, PACKETS_SUFFIX, SECONDS_SUFFIX};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum MeasuredValue {
    Microseconds(Microseconds),
    Packets(u64),
    Bytes(u64),
}

impl fmt::Display for MeasuredValue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Microseconds(microseconds) => {
                write!(formatter, "{microseconds}{SECONDS_SUFFIX}")
            }
            Self::Packets(count) => write!(formatter, "{count}{PACKETS_SUFFIX}"),
            Self::Bytes(count) => write!(formatter, "{count}{BYTES_SUFFIX}"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sample {
    Gaps,
    BurstLengths,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    RelayStreams,
    CompanyAddresses,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Evidence {
    Of {
        sample: Sample,
        sources: usize,
        source: Source,
    },
    Answers,
    AfterSilence,
    PartyChat,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unmeasured {
    Nothing(Sample),
    NoAnswer,
    NoGoodbye,
    NoStreamGap,
    NoPartyChat,
    NoRelaySign,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Outcome {
    Measured {
        quantity: MeasuredValue,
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
