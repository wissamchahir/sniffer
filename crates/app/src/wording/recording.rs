use sniffer_engine::recorder::{RecordingError, RecordingFailure};
use sniffer_engine::recording::{LONGEST_LINE, ReadError};

use super::general::{shown, start_failure, still_running, stopped_text};

pub(crate) fn recording_error(error: &RecordingError) -> String {
    match error {
        RecordingError::Create { path, reason } => {
            format!("Sniffer couldn't create {path}: {}", reason.text())
        }
        RecordingError::Start(error) => {
            format!(
                "Sniffer couldn't start its {} thread: {}",
                error.thread,
                start_failure(&error.failure)
            )
        }
        RecordingError::Stopped(stopped) => stopped_text(stopped),
        RecordingError::StillRunning(thread) => still_running(thread),
        RecordingError::Failed(failure) => recording_failure(failure),
    }
}

pub(crate) fn recording_failure(failure: &RecordingFailure) -> String {
    match failure {
        RecordingFailure::Write(message) => {
            format!("Sniffer couldn't write the recording: {}", message.text())
        }
        RecordingFailure::Read(message) => {
            format!("Sniffer couldn't read a note: {}", message.text())
        }
    }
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
    use sniffer_engine::capturing::RunNumber;
    use sniffer_engine::message::Message;
    use sniffer_engine::recorder::{RecordingError, RecordingFailure};
    use sniffer_engine::recording::ReadError;
    use sniffer_engine::service::{StartError, StartFailure};

    use super::{read_error, recording_error, recording_failure};

    #[test]
    fn words_why_a_recording_failed() {
        assert_eq!(
            recording_failure(&RecordingFailure::Write(Message::new("the disk is full"))),
            "Sniffer couldn't write the recording: the disk is full"
        );
        assert_eq!(
            recording_failure(&RecordingFailure::Read(Message::new("the console is gone"))),
            "Sniffer couldn't read a note: the console is gone"
        );
    }

    #[test]
    fn words_why_a_recording_could_not_start_or_be_kept() {
        assert_eq!(
            recording_error(&RecordingError::Create {
                path: "full.recording".to_owned(),
                reason: Message::new("the disk is full"),
            }),
            "Sniffer couldn't create full.recording: the disk is full"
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
            recording_error(&RecordingError::Failed(RecordingFailure::Read(
                Message::new("the console is gone")
            ))),
            "Sniffer couldn't read a note: the console is gone"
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
                ReadError::Newer { found: 4, known: 3 },
                "This recording is in version 4, and this Sniffer reads up to version 3.",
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
}
