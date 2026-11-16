use std::io;
use std::time::{Duration, SystemTime};

use sniffer_engine::folders::FolderError;
use sniffer_engine::http::Unreached;
use sniffer_engine::message::Message;
use sniffer_engine::peers::Traffic;
use sniffer_engine::rates::Rate;
use sniffer_engine::service::{Cause, StartError, StartFailure, Step, Stopped};
use sniffer_engine::sniffer::{CAPTURE_PATIENCE, Need, StopError, Why};
use sniffer_engine::source::{Origin, Source};
use sniffer_engine::text;

use crate::command::{ADAPTER_FLAG, CommandOption, CommandText, FOR_FLAG, PROCESS_FLAG};
use crate::json::JSON_FLAG;
use crate::table;

use super::lists::CREDITS_HEADING;
use super::storage::storage_problem;

pub(super) const MICROSECONDS_PER_MILLISECOND: u64 = 1_000;
pub(crate) const HTTP_STACK_NOT_OPENED: &str = "Sniffer couldn't open Windows' HTTP stack";

pub(crate) fn http_stack_failure(reason: &Message) -> String {
    format!("{HTTP_STACK_NOT_OPENED}: {}", reason.text())
}

pub(crate) fn unreached(reason: &Unreached) -> String {
    match reason {
        Unreached::Said(said_reason) => said_reason.text().to_owned(),
        Unreached::NoStatusCode => "WinHTTP gave no status code".to_owned(),
        Unreached::NoNetwork => "Sniffer looks nothing up without a network".to_owned(),
    }
}

pub(crate) const UNKNOWN: &str = "Unknown";

const UNITS: [(u64, &str); 4] = [
    (24 * 60 * 60, "day"),
    (60 * 60, "hour"),
    (60, "minute"),
    (1, "second"),
];

pub(crate) trait Counted {
    fn number(self) -> u64;
}

impl Counted for u64 {
    fn number(self) -> u64 {
        self
    }
}

impl Counted for u32 {
    fn number(self) -> u64 {
        u64::from(self)
    }
}

impl Counted for usize {
    fn number(self) -> u64 {
        u64::try_from(self).unwrap_or(u64::MAX)
    }
}

pub(crate) fn counted(count: impl Counted, singular: &str, plural: &str) -> String {
    let counted_number = count.number();
    let unit = if counted_number == 1 {
        singular
    } else {
        plural
    };
    format!("{counted_number} {unit}")
}

pub(crate) fn counted_grouped(count: impl Counted, singular: &str, plural: &str) -> String {
    let counted_number = count.number();
    let unit = if counted_number == 1 {
        singular
    } else {
        plural
    };
    format!("{} {unit}", text::grouped(counted_number))
}

pub(crate) fn ago(now: SystemTime, then: SystemTime) -> String {
    format!("{} ago", span(now.duration_since(then).unwrap_or_default()))
}

pub(crate) fn duration(duration: Duration) -> String {
    let mut seconds = duration.as_secs();
    let mut parts = Vec::new();
    for (size, unit) in UNITS {
        if parts.len() == 2 {
            break;
        }
        let count = seconds.checked_div(size).unwrap_or(0);
        if count > 0 || (size == 1 && parts.is_empty()) {
            parts.push(counted(count, unit, &format!("{unit}s")));
            seconds = seconds.checked_rem(size).unwrap_or(0);
        }
    }
    parts.join(" ")
}

fn span(duration: Duration) -> String {
    let seconds = duration.as_secs();
    let (size, unit) = UNITS
        .iter()
        .find(|(size, _)| seconds >= *size)
        .copied()
        .unwrap_or((1, "second"));
    counted(
        seconds.checked_div(size).unwrap_or(0),
        unit,
        &format!("{unit}s"),
    )
}

pub(crate) fn traffic(traffic: Traffic) -> String {
    format!(
        "{}, {}",
        text::size(traffic.bytes),
        counted(traffic.packets, "packet", "packets")
    )
}

pub(crate) fn rate(rate: Rate) -> String {
    format!(
        "{}/s, {}/s",
        counted(rate.packets, "packet", "packets"),
        text::size(rate.bytes)
    )
}

pub(crate) fn source(source: Source) -> String {
    let origin = match source.origin {
        Origin::List(list) => format!("{} {}", list.owner(), list.key()),
        Origin::Rdap => "RDAP".to_owned(),
        Origin::ReverseDns => "reverse DNS".to_owned(),
    };
    format!("from {origin}, {}", text::date(source.as_of))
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
        Step::SavedMirroring => "the saved mirroring choice was sent".to_owned(),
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

pub(crate) const HELP_COMMAND: CommandText = CommandText {
    usage: "sniffer help [COMMAND] [--json]",
    summary: "Lists every command with its usage, or prints one command's options and examples",
    options: JSON_ONLY,
    examples: &[
        "sniffer help",
        "sniffer help watch",
        "sniffer help watch --json",
    ],
};
pub(crate) const ABOUT_COMMAND: CommandText = CommandText {
    usage: "sniffer about [--json]",
    summary: "Prints Sniffer's version, its copyright holder and license, and credits the data it reads",
    options: JSON_ONLY,
    examples: &["sniffer about", "sniffer about --json"],
};
pub(crate) const COMMANDS_HEADING: &str = "Commands:";
pub(crate) const OPTIONS_HEADING: &str = "Options:";
pub(crate) const EXAMPLES_HEADING: &str = "Examples:";
pub(crate) const OPTION_HEADINGS: [&str; 4] = ["Option", "Takes", "Default", "Does"];
pub(crate) const ADAPTER_OPTION: CommandOption = CommandOption::new(
    ADAPTER_FLAG,
    Some("ID"),
    Some("The adapter sniffer choose saved, or Automatic"),
    "Uses this adapter, an ID from sniffer adapters in any case, or automatic",
)
.with_values(AUTOMATIC);
pub(crate) const AUTOMATIC: &[&str] = &["automatic"];
pub(crate) const ALL_DEVICES: &[&str] = &["all"];
pub(crate) const ON_OR_OFF: &[&str] = &["on", "off"];
pub(crate) const ON_OR_OFF_TAKES: &str = "on or off";
pub(crate) const OFF_DEFAULT: &str = "off";
pub(crate) const RUN_FOR_OPTION: CommandOption = CommandOption::new(
    FOR_FLAG,
    Some("N"),
    None,
    "Stops after this many whole seconds, and runs until you press Ctrl+C without it",
);
pub(crate) const PROCESS_OPTION: CommandOption = CommandOption::new(
    PROCESS_FLAG,
    Some("NAME"),
    None,
    "Counts only this program's packets, named as Task Manager's Details tab shows it",
);
pub(crate) const JSON_OPTION: CommandOption = CommandOption::new(
    JSON_FLAG,
    None,
    None,
    "Prints one JSON object instead of text",
);
pub(crate) const JSON_LINES_OPTION: CommandOption = CommandOption::new(
    JSON_FLAG,
    None,
    None,
    "Prints one JSON object per line instead of text",
);
pub(crate) const JSON_ONLY: &[CommandOption] = &[JSON_OPTION];
pub(crate) const INTERRUPTED: &str = "You stopped Sniffer before it was ready.";
pub(crate) const REPORTED: &str =
    "Sniffer couldn't do all of it, and its output says what went wrong.";
pub(crate) const NONE: &str = "none";

pub(crate) fn option_cells(option: &CommandOption) -> Vec<String> {
    vec![
        option.flag.to_owned(),
        option.takes.unwrap_or(NONE).to_owned(),
        option.default.unwrap_or(NONE).to_owned(),
        option.does.to_owned(),
    ]
}

pub(crate) fn command_help(
    usage: &str,
    summary: &str,
    options: &[CommandOption],
    examples: &[&str],
) -> String {
    let rows = options.iter().map(option_cells);
    let table = table::headed(&OPTION_HEADINGS, rows);
    [
        usage.to_owned(),
        summary.to_owned(),
        format!("{OPTIONS_HEADING}\n  {}", table.join("\n  ")),
        format!("{EXAMPLES_HEADING}\n  {}", examples.join("\n  ")),
    ]
    .join("\n\n")
}

pub(crate) const COPYRIGHT: &str = "Copyright (C) 2026 Wissam Chahir";
pub(crate) const LICENSE_ADDRESS: &str = "https://www.gnu.org/licenses/gpl-3.0.html";

pub(crate) fn about(version: &str, credits: &str) -> String {
    format!(
        "Sniffer {version}\n{COPYRIGHT}\n\nSniffer is free software under the GNU General Public License, version 3 only, and comes with no warranty.\nThe license is at {LICENSE_ADDRESS}.\n\n{CREDITS_HEADING}\n\n{credits}"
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
    use std::time::{Duration, SystemTime};

    use sniffer_engine::http::{HttpsAddress, Unreached};
    use sniffer_engine::message::Message;
    use sniffer_engine::peers::Traffic;
    use sniffer_engine::rates::Rate;
    use sniffer_engine::service::{Cause, StartFailure, Step};
    use sniffer_engine::sniffer::{Need, StopError, Why};
    use sniffer_engine::source::{Origin, Source};
    use sniffer_engine::storage::{DatabaseFailure, Problem, ProblemFailure};

    use super::{
        ago, cause, counted, counted_grouped, duration, late, rate, source, start_failure,
        stop_error, traffic, unreached, why,
    };

    #[test]
    fn words_why_a_server_could_not_be_reached() {
        assert_eq!(
            [
                Unreached::Said(Message::new("0x80072EE7")),
                Unreached::NoStatusCode,
                Unreached::NoNetwork,
            ]
            .iter()
            .map(unreached)
            .collect::<Vec<_>>(),
            [
                "0x80072EE7",
                "WinHTTP gave no status code",
                "Sniffer looks nothing up without a network",
            ]
        );
    }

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
            (Step::SavedMirroring, "the saved mirroring choice was sent"),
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
                DatabaseFailure::Said(Message::new("disk I/O error"))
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
                DatabaseFailure::Said(Message::new("disk I/O error"))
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

    #[test]
    fn writes_a_duration_in_its_two_largest_units() {
        let at = |seconds| duration(Duration::from_secs(seconds));
        assert_eq!(at(0), "0 seconds");
        assert_eq!(at(1), "1 second");
        assert_eq!(at(59), "59 seconds");
        assert_eq!(at(60), "1 minute");
        assert_eq!(at(61), "1 minute 1 second");
        assert_eq!(at(90), "1 minute 30 seconds");
        assert_eq!(at(3_600), "1 hour");
        assert_eq!(at(3_661), "1 hour 1 minute");
        assert_eq!(at(90_061), "1 day 1 hour");
    }

    #[test]
    fn words_a_count_in_its_singular_or_plural() {
        assert_eq!(counted(0_u64, "packet", "packets"), "0 packets");
        assert_eq!(counted(1_u64, "packet", "packets"), "1 packet");
        assert_eq!(counted(2_u64, "packet", "packets"), "2 packets");
        assert_eq!(counted(1_usize, "record", "records"), "1 record");
        assert_eq!(counted(4_usize, "record", "records"), "4 records");
    }

    #[test]
    fn groups_a_large_count_into_thousands() {
        assert_eq!(counted_grouped(0_u64, "packet", "packets"), "0 packets");
        assert_eq!(counted_grouped(1_u64, "packet", "packets"), "1 packet");
        assert_eq!(counted_grouped(999_u64, "packet", "packets"), "999 packets");
        assert_eq!(
            counted_grouped(1_000_u64, "packet", "packets"),
            "1,000 packets"
        );
        assert_eq!(
            counted_grouped(1_204_u64, "packet", "packets"),
            "1,204 packets"
        );
        assert_eq!(
            counted_grouped(1_234_567_u64, "packet", "packets"),
            "1,234,567 packets"
        );
    }

    #[test]
    fn writes_an_age_in_whole_units() {
        let at = |seconds| {
            ago(
                SystemTime::UNIX_EPOCH + Duration::from_secs(seconds),
                SystemTime::UNIX_EPOCH,
            )
        };
        assert_eq!(at(0), "0 seconds ago");
        assert_eq!(at(1), "1 second ago");
        assert_eq!(at(61), "1 minute ago");
        assert_eq!(at(3_600), "1 hour ago");
        assert_eq!(at(7_200), "2 hours ago");
        assert_eq!(at(259_200), "3 days ago");
        assert_eq!(
            ago(
                SystemTime::UNIX_EPOCH,
                SystemTime::UNIX_EPOCH + Duration::from_secs(2)
            ),
            "0 seconds ago",
            "a packet stamped after the clock still has an age"
        );
    }

    #[test]
    fn words_traffic_in_its_size_and_count() {
        let written = |bytes, packets| {
            traffic(Traffic {
                packets,
                bytes,
                sizes: None,
            })
        };
        assert_eq!(written(0, 0), "0 B, 0 packets");
        assert_eq!(written(999, 1), "999 B, 1 packet");
        assert_eq!(written(1_000, 2), "1.0 kB, 2 packets");
        assert_eq!(written(11_437, 17), "11.4 kB, 17 packets");
        assert_eq!(written(999_999, 17), "999.9 kB, 17 packets");
        assert_eq!(written(1_000_000, 17), "1.0 MB, 17 packets");
        assert_eq!(written(26_583_120, 17), "26.5 MB, 17 packets");
        assert_eq!(written(1_000_000_000, 17), "1.0 GB, 17 packets");
        assert_eq!(written(4_512_000_000, 17), "4.5 GB, 17 packets");
    }

    #[test]
    fn words_a_rate_in_packets_and_bytes_a_second() {
        let written = |packets, bytes| rate(Rate { packets, bytes });
        assert_eq!(written(0, 0), "0 packets/s, 0 B/s");
        assert_eq!(written(1, 999), "1 packet/s, 999 B/s");
        assert_eq!(written(12, 1_437), "12 packets/s, 1.4 kB/s");
        assert_eq!(written(3, 4_512_000), "3 packets/s, 4.5 MB/s");
    }

    #[test]
    fn words_each_origin_and_the_date_a_value_is_from() {
        let as_of = SystemTime::UNIX_EPOCH + Duration::from_secs(1_762_527_385);
        assert_eq!(
            source(Source {
                origin: Origin::Rdap,
                as_of,
            }),
            "from RDAP, 2025-11-07"
        );
        assert_eq!(
            source(Source {
                origin: Origin::ReverseDns,
                as_of,
            }),
            "from reverse DNS, 2025-11-07"
        );
    }
}
