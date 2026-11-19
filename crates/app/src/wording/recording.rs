use std::fmt::Display;

use sniffer_engine::VariantArray as _;
use sniffer_engine::recorder::{RecordingError, RecordingFailure};
use sniffer_engine::recording::{LONGEST_LINE, Marker, ReadError};
use sniffer_engine::storage::SaveFailure;
use sniffer_engine::watch::RecordingProgress;

use super::general::{
    ADAPTER_OPTION, FILE_EXISTS, JSON_OPTION, PROCESS_OPTION, RUN_FOR_OPTION, counted,
    create_reason, shown, shown_path, start_failure, still_running, stopped_text,
};
use crate::command::{CommandOption, CommandText, SAVE_FLAG};

pub(crate) const RECORD_COMMAND: CommandText = CommandText {
    usage: "sniffer record FILE [--adapter ID] [--for N] [--process NAME]",
    summary: "Captures as watch does and saves each packet's time, direction, addresses, ports and size to a new FILE, with each line you type as a note",
    options: &[ADAPTER_OPTION, RUN_FOR_OPTION, PROCESS_OPTION],
    examples: &[
        "sniffer record evening.recording",
        "sniffer record evening.recording --for 600",
        "sniffer record evening.recording --process cs2.exe",
    ],
};
pub(crate) const ANALYSE_COMMAND: CommandText = CommandText {
    usage: "sniffer analyse FILE [--save NEW] [--json]",
    summary: "Prints the report of a recording, with the session numbers, and saves those numbers alone to a new file",
    options: &[
        CommandOption::new(
            SAVE_FLAG,
            Some("NEW"),
            None,
            "Saves the session numbers alone to this new file, for watch --numbers",
        ),
        JSON_OPTION,
    ],
    examples: &[
        "sniffer analyse evening.recording",
        "sniffer analyse evening.recording --save evening-numbers",
        "sniffer analyse evening.recording --json",
    ],
};
pub(crate) const NO_RECORDING_FILE: &str = "record takes one new file to record to.";
pub(crate) const NO_RECORDING_TO_ANALYSE: &str = "analyse takes one recording to read.";
const DRIVE_CANNOT_HOLD: &str =
    "this drive can't hold it, so free space or name a file on another drive";

pub(crate) fn save_failure(failure: &SaveFailure) -> String {
    match failure {
        SaveFailure::DriveCannotHold => DRIVE_CANNOT_HOLD.to_owned(),
        SaveFailure::AlreadyExists => FILE_EXISTS.to_owned(),
        SaveFailure::Other(error) => error.to_string(),
    }
}

pub(crate) fn recording_to(path: &str, recording: &RecordingProgress) -> String {
    format!(
        "Recording to {path}: {}, {}{}.\nType a note and press Enter, marking what you do with one of: {}. Type pause or resume and press Enter to pause or resume the capture.\n",
        counted(recording.progress.datagrams, "packet", "packets"),
        counted(recording.progress.notes, "note", "notes"),
        leaving(recording.left_behind),
        Marker::VARIANTS
            .iter()
            .map(|marker| marker.word())
            .collect::<Vec<_>>()
            .join(", ")
    )
}

pub(crate) fn saved(path: &str, recording: &RecordingProgress) -> String {
    format!(
        "\nSaved {} and {} to {path}{}.",
        counted(recording.progress.datagrams, "packet", "packets"),
        counted(recording.progress.notes, "note", "notes"),
        leaving(recording.left_behind)
    )
}

fn leaving(left_behind: u64) -> String {
    match left_behind {
        0 => String::new(),
        count => format!(", leaving {} behind", counted(count, "packet", "packets")),
    }
}

pub(crate) fn unanalysable(path: &str, reason: &dyn Display) -> String {
    format!("Sniffer couldn't analyse {path}: {reason}")
}

pub(crate) fn numbers_unsaved(saved: &str, failure: &SaveFailure) -> String {
    format!(
        "Sniffer couldn't save the numbers to {saved}: {}",
        save_failure(failure)
    )
}

pub(crate) fn recording_error(error: &RecordingError) -> String {
    match error {
        RecordingError::Create { path, kind, reason } => {
            format!(
                "Sniffer couldn't create {}: {}",
                shown_path(path),
                create_reason(*kind, reason.text())
            )
        }
        RecordingError::Start(start_error) => {
            format!(
                "Sniffer couldn't start its {} thread: {}",
                start_error.thread,
                start_failure(&start_error.failure)
            )
        }
        RecordingError::Stopped(stopped) => stopped_text(stopped),
        RecordingError::StillRunning(thread) => still_running(thread),
        RecordingError::Failed(failure) => recording_failure(failure),
    }
}

pub(crate) fn recording_failure(failure: &RecordingFailure) -> String {
    format!(
        "Sniffer couldn't write the recording: {}",
        failure.reason.text()
    )
}

pub(crate) fn read_error(error: &ReadError) -> String {
    match error {
        ReadError::NotARecording => "This file isn't a Sniffer recording.".to_owned(),
        ReadError::Newer { found, known } => format!(
            "This recording is in version {found}, and this Sniffer reads up to version {known}."
        ),
        ReadError::Unreadable { line } => format!("Line {line} isn't a line Sniffer writes."),
        ReadError::TooLong { line } => format!(
            "Line {line} is longer than {LONGEST_LINE} bytes, the longest line Sniffer reads."
        ),
        ReadError::Cut { line } => {
            format!("The recording is cut short in line {line}, which was left out.")
        }
        ReadError::Run {
            named,
            open: Some(open),
        } => format!("The recording names run {named} while run {open} is open."),
        ReadError::Run { named, open: None } => {
            format!("The recording names run {named} while no run is open.")
        }
        ReadError::Failed(reason) => {
            format!("The recording can't be read: {}", shown(reason.text()))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use sniffer_engine::capturing::RunNumber;
    use sniffer_engine::message::Message;
    use sniffer_engine::recorder::{RecordingError, RecordingFailure};
    use sniffer_engine::recording::ReadError;
    use sniffer_engine::service::{StartError, StartFailure};
    use sniffer_engine::storage::SaveFailure;

    use super::{numbers_unsaved, read_error, recording_error, recording_failure};

    #[test]
    fn words_why_a_recording_failed() {
        assert_eq!(
            recording_failure(&RecordingFailure {
                reason: Message::new("the disk is full")
            }),
            "Sniffer couldn't write the recording: the disk is full"
        );
    }

    #[test]
    fn words_why_a_recording_could_not_start_or_be_kept() {
        assert_eq!(
            recording_error(&RecordingError::Create {
                path: "full.recording".to_owned(),
                kind: io::ErrorKind::StorageFull,
                reason: Message::new("the disk is full"),
            }),
            "Sniffer couldn't create full.recording: the disk is full"
        );
        assert_eq!(
            recording_error(&RecordingError::Create {
                path: "taken.recording".to_owned(),
                kind: io::ErrorKind::AlreadyExists,
                reason: Message::new("Cannot create a file when that file already exists."),
            }),
            "Sniffer couldn't create taken.recording: the file already exists, so name a file that doesn't exist yet"
        );
        assert_eq!(
            recording_error(&RecordingError::Start(StartError {
                thread: "recorder".to_owned(),
                failure: StartFailure::FeedRefused,
            })),
            "Sniffer couldn't start its recorder thread: the capture feed refused it"
        );
        assert_eq!(
            recording_error(&RecordingError::StillRunning("recorder".to_owned())),
            "Sniffer's recorder service didn't stop in time"
        );
        assert_eq!(
            recording_error(&RecordingError::Failed(RecordingFailure {
                reason: Message::new("the disk is full")
            })),
            "Sniffer couldn't write the recording: the disk is full"
        );
    }

    #[test]
    fn words_why_a_recording_cannot_be_read() {
        let errors = [
            (
                ReadError::NotARecording,
                "This file isn't a Sniffer recording.",
            ),
            (
                ReadError::Newer { found: 5, known: 4 },
                "This recording is in version 5, and this Sniffer reads up to version 4.",
            ),
            (
                ReadError::Unreadable { line: 5 },
                "Line 5 isn't a line Sniffer writes.",
            ),
            (
                ReadError::TooLong { line: 2 },
                "Line 2 is longer than 16384 bytes, the longest line Sniffer reads.",
            ),
            (
                ReadError::Cut { line: 6 },
                "The recording is cut short in line 6, which was left out.",
            ),
            (
                ReadError::Run {
                    named: RunNumber::of(2),
                    open: Some(RunNumber::of(1)),
                },
                "The recording names run 2 while run 1 is open.",
            ),
            (
                ReadError::Run {
                    named: RunNumber::of(1),
                    open: None,
                },
                "The recording names run 1 while no run is open.",
            ),
            (
                ReadError::Failed(Message::new("the disk is gone")),
                "The recording can't be read: the disk is gone",
            ),
        ];
        for (error, sentence) in errors {
            assert_eq!(read_error(&error), sentence);
        }
    }

    #[test]
    fn words_each_way_a_save_can_fail() {
        let failures = [
            (
                SaveFailure::DriveCannotHold,
                "this drive can't hold it, so free space or name a file on another drive",
            ),
            (
                SaveFailure::AlreadyExists,
                "the file already exists, so name a file that doesn't exist yet",
            ),
            (
                SaveFailure::Other(io::Error::other("the disk is full")),
                "the disk is full",
            ),
        ];
        for (failure, reason) in failures {
            assert_eq!(
                numbers_unsaved("numbers.md", &failure),
                format!("Sniffer couldn't save the numbers to numbers.md: {reason}")
            );
        }
    }
}
