use crate::details::{Fact, Section};
use crate::engine::{Control, Unstarted};
use crate::menu::Choice;
use crate::peers::{Column, Value};
use crate::saved::{self, Group, ListsColumn};
use crate::search::Query;
use crate::transfer::{Entries, Outcome, Unread};
use sniffer_engine::capture::Fault;
use sniffer_engine::capturing::{CaptureState, PauseReason, Snapshot, StartRefusal};
use sniffer_engine::folders::FolderError;
use sniffer_engine::hiding::{HideError, Refusal};
use sniffer_engine::lists::ip_types::IpType;
use sniffer_engine::location::NetworkName;
use sniffer_engine::source::Source;
use sniffer_engine::storage::{
    Contents, Counts, EditError, EntryProblem, ExportFailure, ImportFailure, ImportMode,
    ImportReport, Problem, SaveFailure, Section as Part, TextKind,
};
use sniffer_engine::text;
use std::net::IpAddr;
use std::time::Duration;

#[cfg(test)]
mod tests;

const SECONDS_PER_MINUTE: u64 = 60;
const SECONDS_PER_HOUR: u64 = 3_600;

pub(crate) const NAME: &str = "Sniffer";
pub(crate) const SESSION: &str = "Session";
pub(crate) const SAVED: &str = "Saved";
pub(crate) const BROWSE: &str = "Browse";
pub(crate) const EVERYONE: &str = "Everyone";
pub(crate) const JOINED: &str = "Joined";
pub(crate) const LEFT: &str = "Left";
pub(crate) const NO_DIRECT_LINK: &str = "No direct link";
pub(crate) const SERVICES: &str = "Services and relays";
pub(crate) const HIDDEN: &str = "Hidden";
pub(crate) const ALL_SAVED: &str = "All saved";
pub(crate) const HISTORY: &str = "History";
pub(crate) const DEVICES: &str = "Devices";
pub(crate) const SETTINGS: &str = "Settings";
pub(crate) const READY: &str = "Ready to capture";
pub(crate) const CANT_CAPTURE: &str = "Sniffer can't capture";
pub(crate) const SCROLL_COLUMNS: &str = "Scroll the columns";
pub(crate) const READY_STEPS: &str = "Start a capture, and then join a game on your console.";
pub(crate) const NO_ONE_SAVED: &str = "No one is saved";
pub(crate) const HOW_TO_SAVE: &str =
    "To save someone, give them a label or a note, or add them to a list.";
pub(crate) const HOW_TO_ADD_TO_A_LIST: &str =
    "To add someone, right-click them in another view and select this list.";
pub(crate) const NEVER: &str = "Never";
pub(crate) const NOT_IN_THE_CAPTURE: &str = "This address isn't in the current capture.";
pub(crate) const LABEL: &str = "Label";
pub(crate) const NOTE: &str = "Note";
pub(crate) const NEW_LIST: &str = "New list";
pub(crate) const COPY_ADDRESS: &str = "Copy address";
pub(crate) const CLOSE_DETAILS: &str = "Close details";
pub(crate) const CLOSE_MESSAGE: &str = "Close message";
pub(crate) const SEARCH: &str = "Search";
pub(crate) const SEARCH_COVERS: &str =
    "Search looks through labels, notes, lists, addresses, countries and networks.";

pub(crate) const IMPORT: &str = "Import";
pub(crate) const EXPORT: &str = "Export";
pub(crate) const CHOOSE: &str = "Choose";
pub(crate) const IMPORT_TITLE: &str = "Import saved people";
pub(crate) const DIFFERENCES: &str = "Labels and notes that differ";
pub(crate) const NOTHING_TO_IMPORT: &str = "This file has nothing to add to your saved people.";
pub(crate) const CANCEL: &str = "Cancel";
pub(crate) const CLOSE: &str = "Close";
pub(crate) const NO_OPEN_WINDOW: &str = "The Open window didn't open.";
pub(crate) const NO_SAVE_WINDOW: &str = "The Save window didn't open.";

pub(crate) fn outcome(outcome: Outcome) -> &'static str {
    match outcome {
        Outcome::Add => "Add",
        Outcome::Keep => "Keep",
        Outcome::Replace => "Replace",
    }
}

pub(crate) fn entries(entries: Entries) -> &'static str {
    match entries {
        Entries::Labels => "Labels",
        Entries::Notes => "Notes",
        Entries::Lists => "List entries",
    }
}

pub(crate) fn mode(mode: ImportMode) -> &'static str {
    match mode {
        ImportMode::KeepExisting => "Keep mine",
        ImportMode::Replace => "Use the file\u{2019}s",
    }
}

pub(crate) fn imported(name: &str, report: &ImportReport) -> String {
    let parts = [report.labels, report.notes, report.lists];
    let total =
        |of: fn(&Counts) -> usize| parts.iter().map(of).fold(0_usize, usize::saturating_add);
    format!(
        "Imported {name}. Sniffer added {}, kept {} and replaced {}.",
        counted(total(|counts| counts.added), "entry", "entries"),
        total(|counts| counts.kept),
        total(|counts| counts.replaced)
    )
}

pub(crate) fn unread(name: &str, unread: &Unread) -> String {
    match unread {
        Unread::Unopened(error) => format!(
            "Sniffer couldn't open {name}, because the system reported \u{201C}{error}\u{201D}."
        ),
        Unread::Refused(failure) => {
            format!(
                "Sniffer couldn't import {name}, because {}.",
                import_failure(failure)
            )
        }
    }
}

fn import_failure(failure: &ImportFailure) -> String {
    match failure {
        ImportFailure::TooBig { longest } => {
            format!("it's larger than {} bytes", text::grouped(wide(*longest)))
        }
        ImportFailure::Unreadable(_) => "the system couldn't read it".to_owned(),
        ImportFailure::NotJson => "it isn't JSON".to_owned(),
        ImportFailure::Missing(part) => format!("it has no {}", part.name()),
        ImportFailure::NotObject(part) => {
            format!("its {} aren't an object keyed by address", part.name())
        }
        ImportFailure::WrongFormat { .. } => {
            "it isn't a file of saved people from Sniffer".to_owned()
        }
        ImportFailure::WrongVersion => "its version isn't valid".to_owned(),
        ImportFailure::Newer { .. } => "it needs a newer Sniffer".to_owned(),
        ImportFailure::Entry { problem, .. } => {
            format!("one of its entries {}", entry_problem(*problem))
        }
    }
}

fn entry_problem(problem: EntryProblem) -> &'static str {
    match problem {
        EntryProblem::NotAnAddress => "isn't an IPv4 or IPv6 address",
        EntryProblem::NotText(Part::Labels) => "has a label that isn't text",
        EntryProblem::NotText(Part::Notes) => "has a note that isn't text",
        EntryProblem::NotText(Part::Lists) => "has a list name that isn't text",
        EntryProblem::NotLists => "doesn't hold a list of list names",
        EntryProblem::Empty(Part::Labels) => "has an empty label",
        EntryProblem::Empty(Part::Notes) => "has an empty note",
        EntryProblem::Empty(Part::Lists) => "has an empty list name",
        EntryProblem::LabelTooLong => "has a label that's too long",
        EntryProblem::NoteTooLong => "has a note that's too long",
        EntryProblem::ListNameTooLong => "has a list name that's too long",
    }
}

pub(crate) fn exported(name: &str, contents: Contents) -> String {
    format!(
        "Exported {}, {} and {} to {name}.",
        counted(contents.labels, "label", "labels"),
        counted(contents.notes, "note", "notes"),
        counted(contents.lists, "list entry", "list entries")
    )
}

pub(crate) fn unexported(failure: &ExportFailure) -> String {
    match failure {
        ExportFailure::Notebook(problem) => format!(
            "Sniffer couldn't export your saved people. {}",
            notebook_problem(problem)
        ),
        ExportFailure::Refused(refusal) => format!(
            "Sniffer couldn't export your saved people, because {}.",
            import_failure(refusal)
        ),
    }
}

pub(crate) fn unsaved_file(name: &str, failure: &SaveFailure) -> String {
    match failure {
        SaveFailure::DriveCannotHold => {
            format!("Sniffer couldn't save {name}, because the drive can't hold it.")
        }
        SaveFailure::AlreadyExists => {
            format!("Sniffer couldn't save {name}, because a file already has that name.")
        }
        SaveFailure::Other(_) => format!("Sniffer couldn't save {name}."),
    }
}

fn counted(count: usize, one: &str, many: &str) -> String {
    match count {
        1 => format!("1 {one}"),
        _ => format!("{} {many}", text::grouped(wide(count))),
    }
}

fn wide(count: usize) -> u64 {
    u64::try_from(count).unwrap_or(u64::MAX)
}

pub(crate) fn no_match(query: &Query) -> String {
    format!("No one matches \u{201C}{}\u{201D}", query.text())
}

pub(crate) fn group(group: Group) -> &'static str {
    match group {
        Group::HereNow => "Here now",
        Group::NotHere => "Not here",
    }
}

pub(crate) fn saved_heading(column: saved::Column) -> &'static str {
    match column {
        saved::Column::Label => "Label",
        saved::Column::Address => "Address",
        saved::Column::Country => "Country",
        saved::Column::Network => "Network",
        saved::Column::City => "City",
        saved::Column::Lists(ListsColumn::Lists) => "Lists",
        saved::Column::Lists(ListsColumn::AlsoIn) => "Also in",
        saved::Column::Note => "Note",
    }
}

pub(crate) fn section(section: Section) -> &'static str {
    match section {
        Section::Location => "Location",
        Section::Network => "Network",
        Section::Traffic => "Traffic",
        Section::Notes => "Your notes",
    }
}

pub(crate) fn fact(fact: Fact) -> &'static str {
    match fact {
        Fact::Country => "Country",
        Fact::City => "City",
        Fact::Network => "Network",
        Fact::Organization => "Organization",
        Fact::Type => "IP type",
        Fact::Hostname => "Hostname",
        Fact::Received => "Received",
        Fact::Sent => "Sent",
        Fact::LastPacket => "Last packet",
        Fact::Stayed => "Stayed",
        Fact::SeenBefore => "Seen before",
    }
}

pub(crate) fn source(source: Source) -> String {
    format!("From {}, {}", source.origin, text::date(source.as_of))
}

pub(crate) fn network(network: &NetworkName) -> String {
    let number = network.number.number();
    if network.name.is_empty() {
        format!("AS{number}")
    } else {
        format!("{} (AS{number})", text::shown(&network.name))
    }
}

pub(crate) fn notebook_problem(problem: &Problem) -> String {
    match problem {
        Problem::NoFolders(FolderError::Unnamed) => {
            "This window runs without Sniffer's folders, so it has no notebook to save labels, notes and lists in.".to_owned()
        }
        Problem::NoFolders(FolderError::Windows(_)) => {
            "Sniffer can't find its folders, so it can't open your notebook.".to_owned()
        }
        Problem::Held => {
            "Another Sniffer is using your notebook. Close it, and then open this window again."
                .to_owned()
        }
        Problem::Newer { .. } => {
            "A newer Sniffer saved your notebook, so this one leaves it as it is.".to_owned()
        }
        Problem::Edit(error) => edit_error(error),
        Problem::Corrupt { file, kept_as } => format!(
            "Sniffer couldn't read {file}, so it kept it as {kept_as} and started a new notebook."
        ),
        Problem::Failed(_) => "Sniffer couldn't use your notebook.".to_owned(),
        Problem::Stopped => "Sniffer's storage stopped, so your notebook is closed.".to_owned(),
    }
}

fn edit_error(error: &EditError) -> String {
    match error {
        EditError::EmptyListName => "A list name needs at least one letter or number.".to_owned(),
        EditError::NotOnList => "That address isn't on that list.".to_owned(),
        EditError::DuplicateRule | EditError::NoSuchRule | EditError::RuleNotReturned => {
            "Sniffer couldn't change the hide rule.".to_owned()
        }
        EditError::TooLong { kind, longest } => {
            format!("The {} is longer than {longest} bytes.", text_kind(*kind))
        }
        EditError::Failed(_) => "Sniffer couldn't write to your notebook.".to_owned(),
    }
}

fn text_kind(kind: TextKind) -> &'static str {
    match kind {
        TextKind::Label => "label",
        TextKind::Note => "note",
        TextKind::ListName => "list name",
    }
}

pub(crate) fn choice(choice: &Choice) -> String {
    match choice {
        Choice::Copy => COPY_ADDRESS.to_owned(),
        Choice::Label => "Label".to_owned(),
        Choice::List { name, is_on: false } => format!("Add to {}", text::shown(name)),
        Choice::List { name, is_on: true } => format!("Remove from {}", text::shown(name)),
        Choice::NewList => "Add to a new list".to_owned(),
        Choice::Hide => "Hide".to_owned(),
    }
}

pub(crate) fn unhidden(address: IpAddr, error: &HideError) -> String {
    match error {
        HideError::Refused(Refusal::Unconfirmed { .. }) => format!(
            "Sniffer didn't hide {address}, because it's in a Game server network, where game relays live. To hide it anyway, use sniffer types with --hide-address and --confirm."
        ),
        HideError::Refused(Refusal::Stray(_)) => format!("Sniffer didn't hide {address}."),
        HideError::Unsaved(problem) => {
            format!(
                "Sniffer didn't hide {address}. {}",
                notebook_problem(problem)
            )
        }
    }
}

pub(crate) fn unsaved(problem: &Problem) -> String {
    format!(
        "Sniffer didn't save your change. {}",
        notebook_problem(problem)
    )
}

pub(crate) fn empty_list(name: &str) -> String {
    format!("{name} is empty")
}
pub(crate) fn control(control: Control) -> &'static str {
    match control {
        Control::Start => "Start",
        Control::Pause => "Pause",
        Control::Resume => "Resume",
        Control::Stop => "Stop",
    }
}

pub(crate) fn capture(capture: &Snapshot) -> String {
    match &capture.state {
        CaptureState::Stopped => capture.start_refusal.as_ref().map_or_else(
            || "Stopped".to_owned(),
            |refusal| start_refusal(refusal).to_owned(),
        ),
        CaptureState::Capturing { run, .. } => format!("Capturing on {}", run.adapter.description),
        CaptureState::Paused { run, reason } => match reason {
            PauseReason::You => format!("Paused on {}", run.adapter.description),
            PauseReason::Adapter => "Paused until the adapter comes back".to_owned(),
            PauseReason::Process => "Paused until the program starts".to_owned(),
        },
        CaptureState::Failed { reason, .. } => format!("Failed because {}", fault(reason)),
    }
}

fn start_refusal(refusal: &StartRefusal) -> &'static str {
    match refusal {
        StartRefusal::Stopped => "The capture service stopped",
        StartRefusal::Unchecked => "Checking Npcap and the adapters",
        StartRefusal::Npcap(_) => "Npcap isn't ready",
        StartRefusal::NoAutomaticAdapter => "No adapter to capture on",
        StartRefusal::UnknownAdapter(_) => "The chosen adapter is missing",
        StartRefusal::AdapterWithoutAddress(_) => "The chosen adapter has no address",
        StartRefusal::Unlisted(_) => "Sniffer can't list the adapters",
    }
}

fn fault(fault: &Fault) -> &'static str {
    match fault {
        Fault::Npcap(_) => "Npcap reported an error",
        Fault::UnreadableLink(_) => "Npcap can't read the adapter's link type",
        Fault::Unopened(_) => "the adapter didn't open",
        Fault::Panicked(_) | Fault::PanickedUnsaid => "the capture thread panicked",
        Fault::Vanished => "the adapter went away",
        Fault::EndedOnItsOwn => "the capture ended on its own",
    }
}

pub(crate) fn unstarted(unstarted: &Unstarted) -> String {
    match unstarted {
        Unstarted::Usage => "The window takes only --replay FILE and --numbers REPORT.".to_owned(),
        Unstarted::OnlyOnWindows => {
            "Sniffer captures on Windows 11 only. To see a recording, open the window with --replay FILE.".to_owned()
        }
        Unstarted::Unread(path) => format!("Sniffer can't read {}.", path.display()),
        Unstarted::NotARecording(path) => {
            format!("{} isn't a recording that sniffer record saved.", path.display())
        }
        Unstarted::NotNumbers(path) => format!(
            "{} isn't a session numbers report that sniffer analyse saved.",
            path.display()
        ),
        Unstarted::Failed(error) => format!("Sniffer's {} service didn't start.", error.thread),
    }
}

pub(crate) fn heading(column: Column) -> &'static str {
    match column {
        Column::Address => "Address",
        Column::Label => "Label",
        Column::Country => "Country",
        Column::City => "City",
        Column::Network => "Network",
        Column::Type => "Type",
        Column::ReceivedRate => "Received/s",
        Column::SentRate => "Sent/s",
        Column::Received => "Received",
        Column::Sent => "Sent",
        Column::Stayed => "Stayed",
        Column::LastPacket => "Last packet",
        Column::SeenBefore => "Seen before",
        Column::Note => "Note",
    }
}

pub(crate) fn sorted_heading(column: Column, is_descending: Option<bool>) -> String {
    let name = heading(column);
    match is_descending {
        None => name.to_owned(),
        Some(true) => format!("{name} \u{2193}"),
        Some(false) => format!("{name} \u{2191}"),
    }
}

pub(crate) fn pinned(count: usize) -> String {
    match count {
        1 => "1 column is pinned. Drag the line to pin up to 3.".to_owned(),
        _ => format!("{count} columns are pinned. Drag the line to pin up to 3."),
    }
}

pub(crate) fn sort_by(column: Column) -> String {
    format!("Sort by {}", heading(column))
}

pub(crate) fn cell(value: &Value) -> String {
    match value {
        Value::Blank => String::new(),
        Value::Address(address) => address.to_string(),
        Value::Text(text) => text.clone().unwrap_or_default(),
        Value::Type(ip_type) => self::ip_type(*ip_type).to_owned(),
        Value::Rate(packets) => packets.map_or_else(String::new, text::grouped),
        Value::Bytes(bytes) => bytes.map_or_else(String::new, text::size),
        Value::Stayed(stayed) => stayed.map_or_else(String::new, minutes_and_seconds),
        Value::Since(since) => since.map_or_else(String::new, since_text),
        Value::SeenBefore(count) => match count {
            None => String::new(),
            Some(0) => NEVER.to_owned(),
            Some(times) => text::grouped(*times),
        },
    }
}

pub(crate) fn ip_type(ip_type: IpType) -> &'static str {
    match ip_type {
        IpType::Local => "Local",
        IpType::GameServer => "Game server",
        IpType::Relay => "Relay",
        IpType::Vpn => "VPN",
        IpType::Satellite => "Satellite",
        IpType::Hosting => "Hosting",
        IpType::Mobile => "Mobile",
        IpType::Education => "Education",
        IpType::Isp => "ISP",
        IpType::Unknown => "Unknown",
    }
}

pub(crate) fn minutes_and_seconds(stayed: Duration) -> String {
    let seconds = stayed.as_secs();
    format!(
        "{}:{:02}",
        seconds.checked_div(SECONDS_PER_MINUTE).unwrap_or_default(),
        seconds.checked_rem(SECONDS_PER_MINUTE).unwrap_or_default()
    )
}

pub(crate) fn since_text(since: Duration) -> String {
    match since.as_secs() {
        0 => "now".to_owned(),
        seconds if seconds < SECONDS_PER_MINUTE => format!("{seconds} s"),
        seconds if seconds < SECONDS_PER_HOUR => {
            format!(
                "{} min",
                seconds.checked_div(SECONDS_PER_MINUTE).unwrap_or_default()
            )
        }
        seconds => format!(
            "{} h",
            seconds.checked_div(SECONDS_PER_HOUR).unwrap_or_default()
        ),
    }
}
