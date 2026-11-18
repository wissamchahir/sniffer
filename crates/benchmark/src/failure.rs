use std::error::Error;
use std::ffi::OsString;
use std::{fmt, io};

use sniffer_engine::capturing::StartRefusal;
use sniffer_engine::recording::ReadError;
use sniffer_engine::service::{StartError, Stopped};
use sniffer_engine::sniffer::{StopError, Why};

use super::measure::WAIT_LIMIT;

pub(crate) const USAGE: &str = "usage: sniffer-benchmark RECORDING";

#[derive(Debug)]
pub(crate) enum BenchmarkFailure {
    Usage,
    Unreadable { path: OsString, source: io::Error },
    Recording(ReadError),
    TooManyDatagrams,
    EngineStart(StartError),
    EngineStop(StopError),
    DeadlineTooFar,
    StoppedBeforeReplay(Why),
    NotReady { step: &'static str },
    ReplayRefused(Option<StartRefusal>),
    ReplayIncomplete { handled: u64, total: u64 },
    LeftBehind { left_behind: u64, total: u64 },
    StoppedDuringReplay(Stopped),
}

impl fmt::Display for BenchmarkFailure {
    #[expect(
        clippy::use_debug,
        reason = "the engine's errors carry no wording of their own"
    )]
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage => write!(formatter, "{USAGE}"),
            Self::Unreadable { path, source } => write!(
                formatter,
                "the recording {} can't be read: {source}",
                path.to_string_lossy()
            ),
            Self::Recording(error) => write!(formatter, "{error:?}"),
            Self::TooManyDatagrams => write!(
                formatter,
                "the recording holds more datagrams than the benchmark counts"
            ),
            Self::EngineStart(error) => write!(
                formatter,
                "the engine did not start: {} {:?}",
                error.thread, error.failure
            ),
            Self::EngineStop(error) => write!(formatter, "the engine did not stop: {error:?}"),
            Self::DeadlineTooFar => write!(formatter, "the benchmark's deadline is too far away"),
            Self::StoppedBeforeReplay(why) => {
                write!(formatter, "a service stopped before the replay: {why:?}")
            }
            Self::NotReady { step } => write!(
                formatter,
                "the engine did not {step} in {} seconds",
                WAIT_LIMIT.as_secs()
            ),
            Self::ReplayRefused(refusal) => {
                write!(formatter, "the engine refused the replay: {refusal:?}")
            }
            Self::ReplayIncomplete { handled, total } => write!(
                formatter,
                "the replay handled {handled} of {total} datagrams in {} seconds",
                WAIT_LIMIT.as_secs()
            ),
            Self::LeftBehind { left_behind, total } => write!(
                formatter,
                "the engine left {left_behind} of {total} datagrams behind, so the replay has no rate"
            ),
            Self::StoppedDuringReplay(stopped) => {
                write!(
                    formatter,
                    "a service stopped during the replay: {stopped:?}"
                )
            }
        }
    }
}

impl Error for BenchmarkFailure {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Unreadable { source, .. } => Some(source),
            Self::Usage
            | Self::Recording(_)
            | Self::TooManyDatagrams
            | Self::EngineStart(_)
            | Self::EngineStop(_)
            | Self::DeadlineTooFar
            | Self::StoppedBeforeReplay(_)
            | Self::NotReady { .. }
            | Self::ReplayRefused(_)
            | Self::ReplayIncomplete { .. }
            | Self::LeftBehind { .. }
            | Self::StoppedDuringReplay(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error as _;
    use std::ffi::OsString;
    use std::io::ErrorKind;

    use sniffer_engine::capturing::StartRefusal;
    use sniffer_engine::recording::ReadError;
    use sniffer_engine::service::{StartError, StartFailure};
    use sniffer_engine::sniffer::{StopError, Why};
    use sniffer_engine::storage::Problem;

    use super::BenchmarkFailure;

    #[test]
    fn says_what_went_wrong_in_each_case() {
        let cases = [
            (
                BenchmarkFailure::Usage,
                "usage: sniffer-benchmark RECORDING".to_owned(),
            ),
            (
                BenchmarkFailure::Unreadable {
                    path: OsString::from("evening.recording"),
                    source: ErrorKind::NotFound.into(),
                },
                "the recording evening.recording can't be read: entity not found".to_owned(),
            ),
            (
                BenchmarkFailure::Recording(ReadError::Unreadable { line: 3 }),
                "Unreadable { line: 3 }".to_owned(),
            ),
            (
                BenchmarkFailure::TooManyDatagrams,
                "the recording holds more datagrams than the benchmark counts".to_owned(),
            ),
            (
                BenchmarkFailure::EngineStart(StartError {
                    thread: "capture".to_owned(),
                    failure: StartFailure::FeedRefused,
                }),
                "the engine did not start: capture FeedRefused".to_owned(),
            ),
            (
                BenchmarkFailure::EngineStop(StopError::StillRunning("lists".to_owned())),
                "the engine did not stop: StillRunning(\"lists\")".to_owned(),
            ),
            (
                BenchmarkFailure::DeadlineTooFar,
                "the benchmark's deadline is too far away".to_owned(),
            ),
            (
                BenchmarkFailure::StoppedBeforeReplay(Why::Notebook(Problem::Held)),
                "a service stopped before the replay: Notebook(Held)".to_owned(),
            ),
            (
                BenchmarkFailure::NotReady {
                    step: "open the replay",
                },
                "the engine did not open the replay in 60 seconds".to_owned(),
            ),
            (
                BenchmarkFailure::ReplayRefused(Some(StartRefusal::Stopped)),
                "the engine refused the replay: Some(Stopped)".to_owned(),
            ),
            (
                BenchmarkFailure::ReplayIncomplete {
                    handled: 5,
                    total: 9,
                },
                "the replay handled 5 of 9 datagrams in 60 seconds".to_owned(),
            ),
            (
                BenchmarkFailure::LeftBehind {
                    left_behind: 4,
                    total: 9,
                },
                "the engine left 4 of 9 datagrams behind, so the replay has no rate".to_owned(),
            ),
        ];
        for (failure, said) in cases {
            assert_eq!(failure.to_string(), said);
        }
    }

    #[test]
    fn keeps_the_cause_of_an_unreadable_recording() {
        let failure = BenchmarkFailure::Unreadable {
            path: OsString::from("evening.recording"),
            source: ErrorKind::NotFound.into(),
        };
        assert_eq!(
            failure.source().map(ToString::to_string),
            Some("entity not found".to_owned())
        );
        assert!(BenchmarkFailure::Usage.source().is_none());
    }
}
