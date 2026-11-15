use std::io;
use std::time::{Duration, SystemTime};

use sniffer_engine::folders::FolderError;
use sniffer_engine::peers::Traffic;
use sniffer_engine::service::{Cause, StartError, StartFailure, Step, Stopped};
use sniffer_engine::sniffer::{CAPTURE_PATIENCE, Need, StopError, Why};
use sniffer_engine::text::{self, Counted};

use crate::command::FOR_FLAG;

use super::lists::CREDITS_HEADING;
use super::storage::storage_problem;

pub(crate) const UNKNOWN: &str = text::UNKNOWN;

pub(crate) fn counted(count: impl Counted, singular: &str, plural: &str) -> String {
    text::counted(count, singular, plural)
}

pub(crate) fn counted_grouped(count: impl Counted, singular: &str, plural: &str) -> String {
    text::counted_grouped(count, singular, plural)
}

pub(crate) fn traffic(traffic: Traffic) -> String {
    traffic.to_string()
}

pub(crate) fn ago(now: SystemTime, then: SystemTime) -> String {
    text::ago(now, then)
}

pub(crate) fn duration(duration: Duration) -> String {
    text::duration(duration)
}

pub(crate) fn utc(time: SystemTime) -> String {
    text::utc(time)
}

pub(crate) fn start_failure(failure: &StartFailure) -> String {
    match failure {
        StartFailure::Thread(message) => message.text().to_owned(),
        StartFailure::StoppedBefore(step) => format!("it stopped before {}", step_text(*step)),
        StartFailure::FeedRefused => "the capture feed refused it".to_owned(),
    }
}

fn step_text(step: Step) -> String {
    match step {
        Step::SessionFeed => "the session feed joined it".to_owned(),
        Step::HistoryFeed => "the history feed joined it".to_owned(),
        Step::SavedAdapterChoice => "the saved adapter choice was sent".to_owned(),
        Step::SavedDeviceChoice => "the saved device choice was sent".to_owned(),
        Step::LookupPeers => "the lookup peers joined it".to_owned(),
        Step::ListFeed => "the list feed joined it".to_owned(),
        Step::LineFeed => "the line feed joined it".to_owned(),
    }
}

pub(crate) fn cause(cause: &Cause) -> String {
    match cause {
        Cause::Said(message) => message.text().to_owned(),
        Cause::Unsaid => "it didn't say why".to_owned(),
    }
}

pub(crate) fn stopped_text(stopped: &Stopped) -> String {
    format!(
        "Sniffer's {} service stopped: {}",
        stopped.thread,
        cause(&stopped.cause)
    )
}

pub(crate) fn stop_error(error: &StopError) -> String {
    match error {
        StopError::Save(problem) => storage_problem(problem),
        StopError::Service(stopped) => stopped_text(stopped),
        StopError::StillRunning(thread) => still_running(thread),
    }
}

pub(crate) fn why(why: &Why) -> String {
    match why {
        Why::Service(stopped) => stopped_text(stopped),
        Why::Notebook(problem) => storage_problem(problem),
    }
}

pub(crate) fn late(need: &Need) -> String {
    match need {
        Need::Started(_) | Need::Settled(_) | Need::Failed => format!(
            "Sniffer's capture service didn't finish starting within {} seconds.",
            CAPTURE_PATIENCE.as_secs()
        ),
        Need::Notebook => "Sniffer's storage service didn't answer in time.".to_owned(),
        Need::Lists | Need::Refreshed | Need::Tried { .. } => {
            "Sniffer's lists service didn't answer in time.".to_owned()
        }
        Need::Addresses(_) => "Sniffer's lookups service didn't answer in time.".to_owned(),
    }
}

pub(super) fn still_running(thread: &str) -> String {
    format!("Sniffer's {thread} service didn't stop in time")
}

pub(crate) fn shown(text: &str) -> String {
    text::shown(text)
}

pub(crate) fn unknown_option(given: &str) -> String {
    format!("Unknown option {given}.")
}

pub(super) fn folder_error(error: &FolderError) -> String {
    match error {
        FolderError::Unnamed => "Sniffer's cache files have no names".to_owned(),
        FolderError::Windows(reason) => shown(reason.text()),
    }
}

pub(crate) const HELP_USAGE: &str = "sniffer help";
pub(crate) const HELP_SUMMARY: &str = "Lists every command with its usage";
pub(crate) const ABOUT_USAGE: &str = "sniffer about";
pub(crate) const ABOUT_SUMMARY: &str =
    "Prints Sniffer's version, its copyright holder and license, and credits the data it reads";
pub(crate) const COMMANDS_HEADING: &str = "Commands:";

pub(crate) fn about(version: &str, credits: &str) -> String {
    format!(
        "Sniffer {version}\nCopyright (C) 2026 Wissam Chahir\n\nSniffer is free software under the GNU General Public License, version 3 only, and comes with no warranty.\nThe license is at https://www.gnu.org/licenses/gpl-3.0.html.\n\n{CREDITS_HEADING}\n\n{credits}"
    )
}

pub(crate) fn unwritable(error: &io::Error) -> String {
    format!("Sniffer couldn't write its output: {error}")
}

pub(crate) fn unable_to_start(error: &StartError) -> String {
    format!(
        "Sniffer couldn't start its {} thread: {}",
        error.thread,
        start_failure(&error.failure)
    )
}

pub(crate) fn not_text(position: usize) -> String {
    format!("Sniffer couldn't read argument {position}, since it isn't text.")
}

pub(crate) fn unknown_command(given: &str, listing: &str) -> String {
    format!("Unknown command {given}.\n\n{listing}")
}

pub(crate) fn with_usage(problem: &str, usage: &str) -> String {
    format!("{problem}\nUsage: {usage}")
}

pub(crate) fn no_value(name: &str) -> String {
    format!("{name} needs a value.")
}

pub(crate) fn given_twice(name: &str) -> String {
    format!("{name} is given twice.")
}

pub(crate) fn not_whole_seconds(seconds: &str) -> String {
    format!("{FOR_FLAG} takes a whole number of seconds, not {seconds}.")
}

pub(crate) fn not_waitable_seconds(seconds: &str) -> String {
    format!("{FOR_FLAG} takes a number of seconds Sniffer can wait, not {seconds}.")
}

pub(crate) fn too_long() -> String {
    format!("{FOR_FLAG} is longer than Sniffer can wait.")
}

#[cfg(test)]
mod tests {
    use sniffer_engine::http::HttpsAddress;
    use sniffer_engine::message::Message;
    use sniffer_engine::service::{Cause, StartFailure, Step};
    use sniffer_engine::sniffer::{Need, StopError, Why};
    use sniffer_engine::storage::{Problem, ProblemFailure};

    use super::{cause, late, start_failure, stop_error, why};

    #[test]
    fn words_why_a_service_could_not_start() {
        assert_eq!(
            start_failure(&StartFailure::Thread(Message::new(
                "Resource temporarily unavailable (os error 35)"
            ))),
            "Resource temporarily unavailable (os error 35)"
        );
        for (step, sentence) in [
            (Step::SessionFeed, "the session feed joined it"),
            (Step::HistoryFeed, "the history feed joined it"),
            (
                Step::SavedAdapterChoice,
                "the saved adapter choice was sent",
            ),
            (Step::SavedDeviceChoice, "the saved device choice was sent"),
            (Step::LookupPeers, "the lookup peers joined it"),
            (Step::ListFeed, "the list feed joined it"),
            (Step::LineFeed, "the line feed joined it"),
        ] {
            assert_eq!(
                start_failure(&StartFailure::StoppedBefore(step)),
                format!("it stopped before {sentence}")
            );
        }
        assert_eq!(
            start_failure(&StartFailure::FeedRefused),
            "the capture feed refused it"
        );
    }

    #[test]
    fn words_why_stopping_fell_short() {
        assert_eq!(
            stop_error(&StopError::Save(Problem::Failed(ProblemFailure::Refused(
                Message::new("disk I/O error")
            )))),
            "Sniffer couldn't use its storage: disk I/O error"
        );
        assert_eq!(
            stop_error(&StopError::StillRunning("capturing".to_owned())),
            "Sniffer's capturing service didn't stop in time"
        );
    }

    #[test]
    fn words_what_a_command_was_still_waiting_for() {
        let capture = "Sniffer's capture service didn't finish starting within 30 seconds.";
        let lists = "Sniffer's lists service didn't answer in time.";
        let needs = [
            (Need::Started(None), capture),
            (Need::Settled(None), capture),
            (Need::Failed, capture),
            (
                Need::Notebook,
                "Sniffer's storage service didn't answer in time.",
            ),
            (Need::Lists, lists),
            (Need::Refreshed, lists),
            (
                Need::Tried {
                    key: "cloudflare".to_owned(),
                    from: HttpsAddress::parse("https://example.com/").expect("an HTTPS address"),
                },
                lists,
            ),
            (
                Need::Addresses(Vec::new()),
                "Sniffer's lookups service didn't answer in time.",
            ),
        ];
        for (need, sentence) in needs {
            assert_eq!(late(&need), sentence, "{need:?}");
        }
    }

    #[test]
    fn words_a_notebook_it_cannot_read_as_the_storage_problem() {
        assert_eq!(
            why(&Why::Notebook(Problem::Failed(ProblemFailure::Refused(
                Message::new("disk I/O error")
            )))),
            "Sniffer couldn't use its storage: disk I/O error"
        );
    }

    #[test]
    fn words_why_a_service_stopped() {
        assert_eq!(
            cause(&Cause::Said(Message::new("the disk vanished"))),
            "the disk vanished"
        );
        assert_eq!(cause(&Cause::Unsaid), "it didn't say why");
    }
}
