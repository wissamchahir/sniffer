use std::fmt;

use crate::microseconds::Microseconds;
use crate::session::Measurement;
use crate::session::numbers::{BYTES_SUFFIX, PACKETS_SUFFIX, SECONDS_SUFFIX};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum MeasuredValue {
    Microseconds(u64),
    Packets(u64),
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
    Goodbyes,
    AfterSilence,
    PartyChat,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unmeasured {
    Nothing(Sample),
    NoGoodbyeSize,
    NoJoinBeforeGoodbye,
    NoGoodbye,
    NoStreamGap,
    NoPartyChat,
    NoRelaySign,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Outcome {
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
