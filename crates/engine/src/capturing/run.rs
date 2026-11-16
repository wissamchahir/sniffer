use std::fmt;
use std::num::ParseIntError;
use std::str::FromStr;

use crate::adapter::CaptureAdapter;
use crate::capture::{Fault, Statistics};
use crate::datagram::Datagram;
use crate::log::LogEntry;
use crate::recording::{Opening, RunLifecycle, RunStatistics};

use super::discovery::StartRefusal;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Runs {
    last: u64,
    list_start: Option<RunNumber>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RunList {
    New,
    Same,
}

impl Runs {
    pub(super) fn next(&mut self, list: RunList) -> RunNumber {
        self.last = self.last.saturating_add(1);
        let number = RunNumber(self.last);
        if list == RunList::New {
            self.list_start = Some(number);
        }
        number
    }

    pub(super) fn began_list(&self, number: RunNumber) -> bool {
        self.list_start == Some(number)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RunNumber(pub(crate) u64);

impl RunNumber {
    #[must_use]
    pub const fn of(number: u64) -> Self {
        Self(number)
    }
}

impl fmt::Display for RunNumber {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.0)
    }
}

impl FromStr for RunNumber {
    type Err = ParseIntError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        text.parse::<u64>().map(Self)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Run {
    pub number: RunNumber,
    pub adapter: CaptureAdapter,
}

impl Run {
    #[must_use]
    pub fn opening(&self) -> Opening {
        Opening {
            run: self.number,
            origin: self.adapter.origin,
            network: self.adapter.network,
            adapter: self.adapter.id(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PauseReason {
    Adapter,
    Process,
    You,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CaptureState {
    Stopped,
    Capturing {
        run: Run,
        statistics: Option<Statistics>,
    },
    Paused {
        run: Run,
        reason: PauseReason,
    },
    Failed {
        run: Run,
        reason: Fault,
    },
}

impl CaptureState {
    #[must_use]
    pub fn run(&self) -> Option<&Run> {
        match self {
            Self::Stopped => None,
            Self::Capturing { run, .. } | Self::Paused { run, .. } | Self::Failed { run, .. } => {
                Some(run)
            }
        }
    }

    #[must_use]
    pub fn pause_reason(&self) -> Option<PauseReason> {
        match self {
            Self::Paused { reason, .. } => Some(*reason),
            Self::Stopped | Self::Capturing { .. } | Self::Failed { .. } => None,
        }
    }

    #[must_use]
    pub fn live_run(&self) -> Option<&Run> {
        match self {
            Self::Capturing { run, .. } => Some(run),
            Self::Stopped | Self::Paused { .. } | Self::Failed { .. } => None,
        }
    }

    #[must_use]
    pub fn statistics(&self) -> Option<Statistics> {
        match self {
            Self::Capturing { statistics, .. } => *statistics,
            Self::Stopped | Self::Paused { .. } | Self::Failed { .. } => None,
        }
    }

    #[must_use]
    pub fn failure(&self) -> Option<&Fault> {
        match self {
            Self::Failed { reason, .. } => Some(reason),
            Self::Stopped | Self::Capturing { .. } | Self::Paused { .. } => None,
        }
    }

    #[must_use]
    pub fn is_over(&self) -> bool {
        matches!(self, Self::Stopped | Self::Failed { .. })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Closing {
    pub run: RunNumber,
    pub statistics: Option<Statistics>,
}

impl Closing {
    pub(crate) fn run_statistics(&self) -> Option<RunStatistics> {
        Some(RunStatistics {
            run: self.run,
            statistics: self.statistics?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Feed {
    Started(Run),
    Resumed(Run),
    Datagram(Datagram),
    Paused(Closing),
    Closed(Closing),
}

impl Feed {
    #[must_use]
    pub fn is_run_letter(&self) -> bool {
        !matches!(self, Self::Datagram(_))
    }

    #[must_use]
    pub fn run_lifecycle(&self) -> Option<RunLifecycle> {
        match self {
            Self::Started(_) => Some(RunLifecycle::Started),
            Self::Resumed(_) => Some(RunLifecycle::Resumed),
            Self::Paused(_) => Some(RunLifecycle::Paused),
            Self::Closed(_) => Some(RunLifecycle::Closed),
            Self::Datagram(_) => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Transition {
    Opened { run: Run, list: RunList },
    Paused(Closing),
    Closed(Closing),
}

impl Transition {
    pub(super) fn feed(&self) -> Feed {
        match self {
            Self::Opened {
                run,
                list: RunList::New,
            } => Feed::Started(run.clone()),
            Self::Opened {
                run,
                list: RunList::Same,
            } => Feed::Resumed(run.clone()),
            Self::Paused(closing) => Feed::Paused(*closing),
            Self::Closed(closing) => Feed::Closed(*closing),
        }
    }

    fn lifecycle(&self) -> RunLifecycle {
        match self {
            Self::Opened {
                list: RunList::New, ..
            } => RunLifecycle::Started,
            Self::Opened { .. } => RunLifecycle::Resumed,
            Self::Paused(_) => RunLifecycle::Paused,
            Self::Closed(_) => RunLifecycle::Closed,
        }
    }

    fn number(&self) -> RunNumber {
        match self {
            Self::Opened { run, .. } => run.number,
            Self::Paused(closing) | Self::Closed(closing) => closing.run,
        }
    }

    pub(super) fn entry(&self) -> LogEntry<'static> {
        LogEntry::Run(self.number(), self.lifecycle())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StartAnswer {
    Started(Run),
    Refused(StartRefusal),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PauseAnswer {
    Paused(RunNumber),
    AlreadyPaused(RunNumber),
    NotCapturing,
    Stopped,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResumeAnswer {
    Resumed(Run),
    NotPaused,
    NoAdapter,
    Stopped,
}
