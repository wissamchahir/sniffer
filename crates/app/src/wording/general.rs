#[cfg(test)]
mod tests;

use std::io;
use std::net::IpAddr;
use std::time::{Duration, SystemTime};

use sniffer_engine::folders::FolderError;
use sniffer_engine::http::Unreached;
use sniffer_engine::message::Message;
use sniffer_engine::peers::Traffic;
use sniffer_engine::rates::Rate;
use sniffer_engine::service::{Cause, StartError, StartFailure, Step, Stopped};
use sniffer_engine::sniffer::{CAPTURE_PATIENCE, Need, StopError, Why};
use sniffer_engine::source::Source;
use sniffer_engine::text;

use crate::command::{ADAPTER_FLAG, CommandOption, CommandText, FOR_FLAG, PROCESS_FLAG};
use crate::json::JSON_FLAG;
use crate::table;

use super::lists::CREDITS_HEADING;
use super::storage::storage_problem;

pub(super) const MICROSECONDS_PER_MILLISECOND: u64 = 1_000;
pub(crate) const HTTP_STACK_NOT_OPENED: &str = "Sniffer couldn't open Windows' HTTP stack";

const UNITS: [(u64, &str, &str); 4] = [
    (24 * 60 * 60, "day", "days"),
    (60 * 60, "hour", "hours"),
    (60, "minute", "minutes"),
    (1, "second", "seconds"),
];

pub(crate) const UNKNOWN: &str = "Unknown";
pub(crate) const LOADING: &str = "Loading";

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
pub(crate) const NONE: &str = "none";
pub(crate) const FILE_EXISTS: &str =
    "the file already exists, so name a file that doesn't exist yet";

pub(crate) const COPYRIGHT: &str = "Copyright (C) 2026 Wissam Chahir";
pub(crate) const LICENSE_ADDRESS: &str = "https://www.gnu.org/licenses/gpl-3.0.html";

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

pub(crate) fn said(message: &Message) -> String {
    match message {
        Message::Code(code) => io::Error::from_raw_os_error(*code).to_string(),
        Message::Kind(kind) => io::Error::from(*kind).to_string(),
        Message::Text(text) => text.clone(),
    }
}

pub(crate) fn http_stack_failure(reason: &Message) -> String {
    format!("{HTTP_STACK_NOT_OPENED}: {}", said(reason))
}

pub(crate) fn unreached(reason: &Unreached) -> String {
    match reason {
        Unreached::Said(said_reason) => said(said_reason),
        Unreached::NoStatusCode => "WinHTTP gave no status code".to_owned(),
        Unreached::NoNetwork => "Sniffer looks nothing up without a network".to_owned(),
    }
}

pub(crate) fn counted(count: impl Counted, singular: &str, plural: &str) -> String {
    let counted_number = count.number();
    format!(
        "{counted_number} {}",
        unit(counted_number, singular, plural)
    )
}

pub(crate) fn addresses_text(addresses: &[IpAddr]) -> String {
    addresses
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

pub(crate) fn packets_text(count: impl Counted) -> String {
    counted(count, "packet", "packets")
}

pub(crate) fn peers_text(count: impl Counted) -> String {
    counted(count, "peer", "peers")
}

pub(crate) fn ipv6_packets(count: impl Counted) -> String {
    counted(count, "IPv6 packet", "IPv6 packets")
}

pub(crate) fn teredo_packets(count: impl Counted) -> String {
    counted(count, "Teredo packet", "Teredo packets")
}

pub(crate) fn counted_grouped(count: impl Counted, singular: &str, plural: &str) -> String {
    let counted_number = count.number();
    format!(
        "{} {}",
        text::grouped(counted_number),
        unit(counted_number, singular, plural)
    )
}

fn unit<'word>(number: u64, singular: &'word str, plural: &'word str) -> &'word str {
    if number == 1 { singular } else { plural }
}

pub(crate) fn elapsed(now: SystemTime, then: SystemTime) -> Duration {
    now.duration_since(then).unwrap_or(Duration::ZERO)
}

pub(crate) fn ago(now: SystemTime, then: SystemTime) -> String {
    format!("{} ago", span(elapsed(now, then)))
}

pub(crate) fn duration(duration: Duration) -> String {
    let mut seconds = duration.as_secs();
    let mut parts = Vec::new();
    for (size, singular, plural) in UNITS {
        if parts.len() == 2 {
            break;
        }
        let count = seconds.checked_div(size).unwrap_or(0);
        if count > 0 || (size == 1 && parts.is_empty()) {
            parts.push(counted(count, singular, plural));
            seconds = seconds.checked_rem(size).unwrap_or(0);
        }
    }
    parts.join(" ")
}

fn span(duration: Duration) -> String {
    let seconds = duration.as_secs();
    let (size, singular, plural) = UNITS
        .iter()
        .find(|(size, _, _)| seconds >= *size)
        .copied()
        .unwrap_or((1, "second", "seconds"));
    counted(seconds.checked_div(size).unwrap_or(0), singular, plural)
}

pub(crate) fn traffic(traffic: Traffic) -> String {
    format!(
        "{}, {}",
        text::size(traffic.bytes),
        packets_text(traffic.packets)
    )
}

pub(crate) fn rate(rate: Rate) -> String {
    format!(
        "{}/s, {}/s",
        packets_text(rate.packets),
        text::size(rate.bytes)
    )
}

pub(crate) fn source(source: Source) -> String {
    let origin = source.origin.to_string();
    format!("from {origin}, {}", text::date(source.as_of))
}

pub(crate) fn utc(time: SystemTime) -> String {
    text::utc(time)
}

pub(crate) fn start_failure(failure: &StartFailure) -> String {
    match failure {
        StartFailure::Thread(message) => said(message),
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
        Step::LinePeers => "the line peers joined it".to_owned(),
    }
}

pub(crate) fn cause(cause: &Cause) -> String {
    match cause {
        Cause::Said(message) => said(message),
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

pub(crate) fn shown_path(path: &str) -> String {
    path.chars()
        .flat_map(|character| {
            if character.is_control() {
                character.escape_unicode().collect::<Vec<char>>()
            } else {
                vec![character]
            }
        })
        .collect()
}

pub(crate) fn unknown_option(given: &str) -> String {
    format!("Unknown option {}.", shown(given))
}

pub(super) fn folder_error(error: &FolderError) -> String {
    match error {
        FolderError::Unnamed => "Sniffer's cache files have no names".to_owned(),
        FolderError::Windows(reason) => shown(&said(reason)),
    }
}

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

pub(crate) fn about(version: &str, credits: &str) -> String {
    format!(
        "Sniffer {version}\n{COPYRIGHT}\n\nSniffer is free software under the GNU General Public License, version 3 only, and comes with no warranty.\nThe license is at {LICENSE_ADDRESS}.\n\n{CREDITS_HEADING}\n\n{credits}"
    )
}

pub(crate) fn create_reason(kind: io::ErrorKind, reason: &str) -> String {
    if kind == io::ErrorKind::AlreadyExists {
        FILE_EXISTS.to_owned()
    } else {
        reason.to_owned()
    }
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
    format!("Sniffer couldn't read argument {position} because it isn't text.")
}

pub(crate) fn unknown_command(given: &str, listing: &str) -> String {
    format!("Unknown command {}.\n\n{listing}", shown(given))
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
    format!(
        "{FOR_FLAG} takes a whole number of seconds, not {}.",
        shown(seconds)
    )
}

pub(crate) fn not_waitable_seconds(seconds: &str) -> String {
    format!(
        "{FOR_FLAG} takes a number of seconds Sniffer can wait, not {}.",
        shown(seconds)
    )
}

pub(crate) fn too_long() -> String {
    format!("{FOR_FLAG} is longer than Sniffer can wait.")
}
