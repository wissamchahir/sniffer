#[cfg(test)]
mod tests;

use std::fmt::Display;
use std::net::IpAddr;

use sniffer_engine::VariantArray as _;
use sniffer_engine::adapter::Choice;
use sniffer_engine::devices::DeviceChoice;
use sniffer_engine::folders::FolderError;
use sniffer_engine::log::Trouble;
use sniffer_engine::mirroring::Mirroring;
use sniffer_engine::storage::{
    AddressListFailure, Contents, Counts, DatabaseFailure, DatabaseRefusal, EditError,
    EntryProblem, ExportFailure, FORMAT, FileFailure, ImportFailure, ImportReport, LONGEST_LABEL,
    LONGEST_LIST_NAME, LONGEST_NOTE, ListColor, Problem, ProblemFailure, SaveFailure,
    SavedListProblem, Section, TextKind, VERSION,
};
use sniffer_engine::text;

use crate::command::{
    ADAPTER_FLAG, ADD_FLAG, CHECK_FLAG, CommandOption, CommandText, DEVICE_FLAG, FOLLOW_FLAG,
    FROM_FLAG, MIRROR_FLAG, PEER_FLAG, REMOVE_FLAG, REPLACE_FLAG, TEXT_FLAG,
};

use super::general::{
    ALL_DEVICES, AUTOMATIC, JSON_LINES_OPTION, JSON_ONLY, JSON_OPTION, OFF_DEFAULT, ON_OR_OFF,
    ON_OR_OFF_TAKES, counted, said, shown, shown_path,
};
use super::recording::save_failure;

pub(crate) const LABEL_COMMAND: CommandText = CommandText {
    usage: "sniffer label --peer PEER [--text TEXT] [--json]",
    summary: "Saves a peer's label, or clears it without --text",
    options: &[
        PEER_OPTION,
        CommandOption::new(
            TEXT_FLAG,
            Some("TEXT"),
            None,
            "Saves this text as the label, and clears the label without it",
        ),
        JSON_OPTION,
    ],
    examples: &[
        "sniffer label --peer 203.0.113.7 --text \"Friend from the lobby\"",
        "sniffer label --peer 203.0.113.7",
        "sniffer label --peer \"Friend from the lobby\" --text Pal",
        "sniffer label --peer 203.0.113.7 --text Friend --json",
    ],
};
pub(crate) const NOTE_COMMAND: CommandText = CommandText {
    usage: "sniffer note --peer PEER [--text TEXT] [--json]",
    summary: "Saves a peer's note, or clears it without --text",
    options: &[
        PEER_OPTION,
        CommandOption::new(
            TEXT_FLAG,
            Some("TEXT"),
            None,
            "Saves this text as the note, and clears the note without it",
        ),
        JSON_OPTION,
    ],
    examples: &[
        "sniffer note --peer 203.0.113.7 --text \"Met in a heist\"",
        "sniffer note --peer 203.0.113.7",
        "sniffer note --peer 203.0.113.7 --json",
    ],
};
pub(crate) const LIST_COMMAND: CommandText = CommandText {
    usage: "sniffer list (--peer PEER --add LIST | --peer PEER --remove LIST | --add LIST --from FILE [--check]) [--json]",
    summary: "Adds a peer to one of your lists, takes it off, or adds every address in a file",
    options: &[
        PEER_OPTION,
        CommandOption::new(
            ADD_FLAG,
            Some("LIST"),
            None,
            "Adds the peer, or every address in the --from file, to this list",
        ),
        CommandOption::new(
            REMOVE_FLAG,
            Some("LIST"),
            None,
            "Takes the peer off this list",
        ),
        CommandOption::new(
            FROM_FLAG,
            Some("FILE"),
            None,
            "Reads one IPv4 or IPv6 address per line from this text file, to add to the --add list",
        ),
        CHECK_OPTION,
        JSON_OPTION,
    ],
    examples: &[
        "sniffer list --peer 203.0.113.7 --add Friends",
        "sniffer list --peer 203.0.113.7 --remove Friends",
        "sniffer list --add Friends --from addresses.txt",
        "sniffer list --add Friends --from addresses.txt --check",
        "sniffer list --peer 203.0.113.7 --add Friends --json",
    ],
};
pub(crate) const CHOOSE_COMMAND: CommandText = CommandText {
    usage: "sniffer choose (--adapter (ID | automatic) | --device (HARDWARE | all) | --mirror (on | off)) [--json]",
    summary: "Remembers the adapter, the device and switch mirroring that devices, status, watch, check and record use",
    options: &[
    CommandOption::new(
        ADAPTER_FLAG,
        Some("ID"),
        Some("Automatic"),
        "Remembers this adapter, an ID from sniffer adapters in any case, or automatic",
    )
    .with_values(AUTOMATIC),
    CommandOption::new(
        DEVICE_FLAG,
        Some("HARDWARE"),
        Some("all"),
        "Counts only this device's packets, a hardware address in any common form, or all for every device",
    )
    .with_values(ALL_DEVICES),
    CommandOption::new(
        MIRROR_FLAG,
        Some(ON_OR_OFF_TAKES),
        Some(OFF_DEFAULT),
        "Opens the adapter in promiscuous mode, to hear what a switch mirrors to it",
    )
    .with_values(ON_OR_OFF),
    JSON_OPTION,
],
    examples: &[
    "sniffer choose --adapter automatic",
    "sniffer choose --device A4:FC:77:01:02:03",
    "sniffer choose --mirror on",
    "sniffer choose --adapter automatic --json",
],
};
pub(crate) const PEER_COMMAND: CommandText = CommandText {
    usage: "sniffer peer --peer PEER [--json]",
    summary: "Prints a peer's label, note, lists, source-dated details, history, packet sizes and time between packets",
    options: &[PEER_OPTION, JSON_OPTION],
    examples: &[
        "sniffer peer --peer 203.0.113.7",
        "sniffer peer --peer 1",
        "sniffer peer --peer 203.0.113.7 --json",
    ],
};
pub(crate) const HISTORY_COMMAND: CommandText = CommandText {
    usage: "sniffer history [--json]",
    summary: "Lists every peer in your history, with its sniffs and joins",
    options: JSON_ONLY,
    examples: &["sniffer history", "sniffer history --json"],
};
pub(crate) const EXPORT_COMMAND: CommandText = CommandText {
    usage: "sniffer export FILE [--json]",
    summary: "Writes your labels, notes and lists to one new file",
    options: JSON_ONLY,
    examples: &[
        "sniffer export notebook.json",
        "sniffer export notebook.json --json",
    ],
};
pub(crate) const LOGS_COMMAND: CommandText = CommandText {
    usage: "sniffer logs [--follow] [--json]",
    summary: "Prints Sniffer's log of when its parts started, stopped or failed, and keeps printing new lines with --follow until Ctrl+C",
    options: &[
        CommandOption::new(
            FOLLOW_FLAG,
            None,
            None,
            "Keeps reading the log each second and prints each new line until Ctrl+C",
        ),
        JSON_LINES_OPTION,
    ],
    examples: &[
        "sniffer logs",
        "sniffer logs --follow",
        "sniffer logs --follow --json",
    ],
};
pub(crate) const IMPORT_COMMAND: CommandText = CommandText {
    usage: "sniffer import FILE [--replace] [--check] [--json]",
    summary: "Merges a notebook file into yours, or lets the file win with --replace",
    options: &[
        CommandOption::new(
            REPLACE_FLAG,
            None,
            None,
            "Lets the file's label, note or list entry win where both hold one and they differ",
        ),
        CHECK_OPTION,
        JSON_OPTION,
    ],
    examples: &[
        "sniffer import notebook.json",
        "sniffer import notebook.json --replace",
        "sniffer import notebook.json --check",
        "sniffer import notebook.json --check --json",
    ],
};
const CHECK_OPTION: CommandOption = CommandOption::new(
    CHECK_FLAG,
    None,
    None,
    "Reads the file as the real command would, prints what it would do and every refused line, and changes nothing",
);

const PEER_OPTION: CommandOption = CommandOption::new(
    PEER_FLAG,
    Some("PEER"),
    None,
    "Names the peer by an IPv4 or IPv6 address, one of your labels, or a row number from sniffer history",
);
pub(crate) const NO_EXPORT_FILE: &str = "export takes one file to write to.";
pub(crate) const IMPORT_ARGUMENTS: &str = "import takes one file to read.";

pub(crate) fn log_problem(problem: &Trouble) -> String {
    match problem {
        Trouble::Folder(error) => format!(
            "Sniffer couldn't find your AppData folders: {}",
            super::general::folder_error(error)
        ),
        Trouble::Unreadable(why) => format!("Sniffer couldn't read its log: {}", said(why)),
        Trouble::Unwritable(error) => super::unwritable(error),
    }
}

pub(crate) fn no_peer() -> String {
    format!("This command needs {PEER_FLAG} PEER.")
}

pub(crate) fn not_an_address(given: &str) -> String {
    format!("{PEER_FLAG} takes an IP address, not {}.", shown(given))
}

pub(crate) fn not_a_peer(given: &str) -> String {
    format!(
        "{PEER_FLAG} takes an IP address, one of your labels or a row number from sniffer history, not {}.",
        shown(given)
    )
}

pub(crate) fn shared_label(label: &str, peers: &[IpAddr]) -> String {
    let addresses: Vec<String> = peers.iter().map(|peer| text::address(*peer)).collect();
    format!(
        "More than one peer has the label {}, so nothing changed: {}. Give one of their addresses.",
        shown(label),
        addresses.join(", ")
    )
}

pub(crate) fn add_and_remove() -> String {
    format!("list takes {ADD_FLAG} or {REMOVE_FLAG}, not both.")
}

pub(crate) fn neither_add_nor_remove() -> String {
    format!("list takes {ADD_FLAG} or {REMOVE_FLAG}.")
}

pub(crate) fn from_without_add() -> String {
    format!("{FROM_FLAG} needs {ADD_FLAG} LIST.")
}

pub(crate) fn from_with_peer() -> String {
    format!("list takes {FROM_FLAG} with {ADD_FLAG}, not with {PEER_FLAG}.")
}

pub(crate) fn check_without_from() -> String {
    format!("{CHECK_FLAG} needs {ADD_FLAG} LIST {FROM_FLAG} FILE.")
}

pub(crate) fn not_a_hardware_address(given: &str) -> String {
    format!(
        "{DEVICE_FLAG} takes a hardware address, not {}.",
        shown(given)
    )
}

pub(crate) fn no_choice() -> String {
    format!("choose needs {ADAPTER_FLAG}, {DEVICE_FLAG} or {MIRROR_FLAG}.")
}

pub(crate) fn not_on_or_off(flag: &str, given: &str) -> String {
    format!("{flag} takes {ON_OR_OFF_TAKES}, not {}.", shown(given))
}

pub(crate) fn read_failure(path: &str, why: impl Display) -> String {
    format!("Sniffer couldn't read {}: {why}", shown_path(path))
}

pub(crate) fn notebook_refused(path: &str, failure: &ImportFailure) -> String {
    read_failure(path, import_failure(failure))
}

pub(crate) fn address_list_refused(path: &str, failure: &AddressListFailure) -> String {
    read_failure(path, address_list_failure(failure))
}

pub(crate) fn export_unsaved(path: &str, failure: &SaveFailure) -> String {
    match failure {
        SaveFailure::Other(error) => {
            format!("Sniffer couldn't write {}: {error}", shown_path(path))
        }
        SaveFailure::AlreadyExists | SaveFailure::DriveCannotHold => format!(
            "Sniffer couldn't create {}: {}",
            shown_path(path),
            save_failure(failure)
        ),
    }
}

pub(crate) fn label_saved(peer: IpAddr, text: Option<&str>) -> String {
    match text {
        Some(present_text) => format!(
            "Saved {}'s label, {}.",
            text::address(peer),
            shown(present_text)
        ),
        None => format!("Cleared {}'s label.", text::address(peer)),
    }
}

pub(crate) fn note_saved(peer: IpAddr, text: Option<&str>) -> String {
    if text.is_some() {
        format!("Saved {}'s note.", text::address(peer))
    } else {
        format!("Cleared {}'s note.", text::address(peer))
    }
}

pub(crate) fn added(peer: IpAddr, list: &str) -> String {
    format!("Added {} to {}.", text::address(peer), shown(list))
}

pub(crate) fn removed(peer: IpAddr, list: &str) -> String {
    format!("Took {} off {}.", text::address(peer), shown(list))
}

pub(crate) fn adapter_chosen(choice: &Choice) -> String {
    match choice {
        Choice::Automatic => "Sniffer will capture on Automatic's adapter.".to_owned(),
        Choice::Chosen(id) => format!("Sniffer will capture on the adapter {id}."),
    }
}

pub(crate) fn device_chosen(choice: DeviceChoice) -> String {
    match choice {
        DeviceChoice::AllDevices => "Sniffer will count every device's packets.".to_owned(),
        DeviceChoice::Device(_) => {
            format!("Sniffer will count only the packets of {choice}.")
        }
    }
}

pub(crate) fn mirroring_chosen(mirroring: Mirroring) -> String {
    match mirroring {
        Mirroring::On => {
            "Sniffer will open the adapter in promiscuous mode, to hear what a switch mirrors to it."
                .to_owned()
        }
        Mirroring::Off => "Sniffer will open the adapter without promiscuous mode.".to_owned(),
    }
}

pub(crate) fn exported(path: &str, contents: Contents) -> String {
    let parts = [
        counted(contents.labels, "label", "labels"),
        counted(contents.notes, "note", "notes"),
        counted(contents.saved_lists, "list", "lists"),
        counted(contents.lists, "list entry", "list entries"),
    ];
    format!("Exported {} to {path}.", and_list(&parts))
}

pub(crate) fn imported(report: &ImportReport, is_check: bool) -> String {
    [
        format!("Labels: {}.", counts_text(&report.labels, is_check)),
        format!("Notes: {}.", counts_text(&report.notes, is_check)),
        format!("Lists: {}.", counts_text(&report.saved_lists, is_check)),
        format!("List entries: {}.", counts_text(&report.lists, is_check)),
    ]
    .join("\n")
}

pub(crate) fn added_from(list: &str, counts: &Counts, is_check: bool) -> String {
    if is_check {
        format!("For {}: {}.", shown(list), counts_text(counts, true))
    } else {
        format!("Added to {}: {}.", shown(list), counts_text(counts, false))
    }
}

fn counts_text(counts: &Counts, is_check: bool) -> String {
    if is_check {
        format!(
            "would add {}, keep {} and replace {}",
            counts.added, counts.kept, counts.replaced
        )
    } else {
        format!(
            "{} added, {} kept, {} replaced",
            counts.added, counts.kept, counts.replaced
        )
    }
}

fn and_list(parts: &[String]) -> String {
    joined(parts, "and")
}

fn or_list(parts: &[String]) -> String {
    joined(parts, "or")
}

fn joined(parts: &[String], last_word: &str) -> String {
    match parts.split_last() {
        Some((last, [])) => last.clone(),
        Some((last, before)) => format!("{} {last_word} {last}", before.join(", ")),
        None => String::new(),
    }
}

pub(crate) fn storage_problem(problem: &Problem) -> String {
    match problem {
        Problem::NoFolders(FolderError::Unnamed) => {
            "Sniffer couldn't use its storage: Sniffer's cache files have no names".to_owned()
        }
        Problem::NoFolders(FolderError::Windows(reason)) => format!(
            "Sniffer couldn't find your AppData folders: {}",
            shown(&said(reason))
        ),
        Problem::Held => {
            "Another Sniffer is using your storage. Close it and try again.".to_owned()
        }
        Problem::Newer { found, known } => format!(
            "A newer Sniffer saved this storage, in layout {found}; this one knows up to layout {known}, so it leaves the file as it is."
        ),
        Problem::Edit(error) => edit_error(error),
        Problem::Corrupt { file, kept_as } => format!(
            "Sniffer couldn't read {file}, so it kept it as {kept_as} and started a new one."
        ),
        Problem::Failed(failure) => format!(
            "Sniffer couldn't use its storage: {}",
            problem_failure(failure)
        ),
        Problem::Stopped => "Sniffer's storage service stopped.".to_owned(),
    }
}

fn problem_failure(failure: &ProblemFailure) -> String {
    match failure {
        ProblemFailure::Database(underlying_failure)
        | ProblemFailure::Refused(underlying_failure) => database_failure(underlying_failure),
        ProblemFailure::Unreadable => "a storage file is unreadable".to_owned(),
        ProblemFailure::File(error) => shown(&said(error.reason())),
        ProblemFailure::Foreign(name) => format!("{name} holds another program's data"),
    }
}

fn database_failure(failure: &DatabaseFailure) -> String {
    match failure {
        DatabaseFailure::Said(reason) => shown(&said(reason)),
        DatabaseFailure::Refused(refusal) => database_refusal(*refusal).to_owned(),
    }
}

fn database_refusal(refusal: DatabaseRefusal) -> &'static str {
    match refusal {
        DatabaseRefusal::NotUnicodePath => "SQLite takes only a Unicode path",
        DatabaseRefusal::NoConnection => "SQLite couldn't open a connection",
        DatabaseRefusal::NulInSql => "SQL holds a NUL",
        DatabaseRefusal::NoStatement => "SQL holds no statement",
        DatabaseRefusal::ManyStatements => "SQL holds more than one statement",
        DatabaseRefusal::FailedRollback => "SQLite left a transaction open after a failed rollback",
        DatabaseRefusal::EndedTransaction => "SQLite ended the transaction after an earlier error",
        DatabaseRefusal::ValueCount => "SQL takes a different number of values",
        DatabaseRefusal::UnknownValueName => "SQL has no such value name",
        DatabaseRefusal::ValueNamedTwice => "SQL names one value twice",
        DatabaseRefusal::EmptyColumn => "SQLite holds no value in a column that needs one",
        DatabaseRefusal::NoSuchColumn => "SQL returns no such column",
        DatabaseRefusal::OtherType => "SQLite holds another type there",
        DatabaseRefusal::NoText => "SQLite returned no text for a text column",
        DatabaseRefusal::NotUtf8 => "SQLite holds text that isn't UTF-8",
        DatabaseRefusal::HalfPeak => "the storage holds half a peak",
        DatabaseRefusal::RateAboveCount => "the storage holds a rate above its count",
        DatabaseRefusal::SizesWithoutPacket => "the storage holds packet sizes without a packet",
        DatabaseRefusal::SmallestAboveLargest => {
            "the storage holds a smallest packet larger than its largest"
        }
        DatabaseRefusal::OneSizeEnd => "the storage holds only one end of a packet size",
        DatabaseRefusal::NotAPort => "the storage holds a value that isn't a port",
        DatabaseRefusal::PortsOffTrail => "the storage holds ports that do not fit a trail",
        DatabaseRefusal::HalfPortTrail => "the storage holds half a port trail",
        DatabaseRefusal::TooManyGaps => "the storage holds too many gaps",
        DatabaseRefusal::GapCountOutsideRing => "the storage holds a gap count outside the ring",
        DatabaseRefusal::GapsOutOfOrder => "the storage holds gap figures out of order",
        DatabaseRefusal::HalfGapSpread => "the storage holds half a gap spread",
        DatabaseRefusal::NotAPacketSize => "the storage holds a size that isn't a packet size",
        DatabaseRefusal::GapNotACount => "the storage holds a gap that is not a count",
        DatabaseRefusal::PortAboveRange => "the storage holds a port above its range",
        DatabaseRefusal::CountAboveRange => "the storage holds a count above its range",
        DatabaseRefusal::UnsavedTime => "the storage holds a time Sniffer never saved",
        DatabaseRefusal::NotAnAddress => "the storage holds a value that isn't an address",
        DatabaseRefusal::CountBelowZero => "the storage holds a count below zero",
        DatabaseRefusal::RuleWithoutNumber => "the storage holds a hide rule without a number",
        DatabaseRefusal::UnknownRuleKind => "the storage holds a hide rule of an unknown kind",
        DatabaseRefusal::UnreadableRule => "the storage holds a hide rule Sniffer can't read",
    }
}

fn text_kind(kind: TextKind) -> &'static str {
    match kind {
        TextKind::Label => "label",
        TextKind::Note => "note",
        TextKind::ListName => "list name",
    }
}

pub(crate) fn edit_error(error: &EditError) -> String {
    match error {
        EditError::EmptyListName => "A list needs a name.".to_owned(),
        EditError::NotOnList => "That peer isn't on that list.".to_owned(),
        EditError::NoSuchList => "There is no list by that name.".to_owned(),
        EditError::ListExists => "A list by that name already exists.".to_owned(),
        EditError::DuplicateRule => "That hide rule already exists.".to_owned(),
        EditError::NoSuchRule => "There is no such hide rule.".to_owned(),
        EditError::TooLong { kind, longest } => {
            format!("A {} holds at most {longest} bytes.", text_kind(*kind))
        }
        EditError::RuleNotReturned => {
            "Sniffer couldn't use its storage: the stored rule came back empty".to_owned()
        }
        EditError::Failed(reason) => {
            format!(
                "Sniffer couldn't use its storage: {}",
                database_failure(reason)
            )
        }
    }
}

pub(crate) fn export_failure(path: &str, failure: &ExportFailure) -> String {
    match failure {
        ExportFailure::Notebook(problem) => storage_problem(problem),
        ExportFailure::Refused(refusal) => format!(
            "Sniffer couldn't export {path}: {}",
            import_failure(refusal)
        ),
    }
}

pub(crate) fn import_failure(failure: &ImportFailure) -> String {
    match failure {
        ImportFailure::TooBig { longest } => too_big(*longest),
        ImportFailure::Unreadable(error) => unreadable(error),
        ImportFailure::NotJson => "it isn't JSON".to_owned(),
        ImportFailure::Missing(section) => format!("it has no {}", section.name()),
        ImportFailure::NotObject(section) => {
            format!("its {} aren't an object keyed by address", section.name())
        }
        ImportFailure::WrongFormat { found: Some(found) } => {
            format!("it names the format {}, not {FORMAT}", shown(&said(found)))
        }
        ImportFailure::WrongFormat { found: None } => "it has no format name".to_owned(),
        ImportFailure::WrongVersion => format!("its version isn't the number {VERSION}"),
        ImportFailure::Newer { found, known } => {
            format!("its version {} is newer than {known}", shown(&said(found)))
        }
        ImportFailure::Entry { address, problem } => format!(
            "entry {} {}",
            shown(&said(address)),
            entry_problem(*problem)
        ),
        ImportFailure::SavedListsNotOrdered => "its saved_lists aren't an array".to_owned(),
        ImportFailure::SavedList { place, problem } => format!(
            "saved list {} {}",
            place.saturating_add(1),
            saved_list_problem(*problem)
        ),
    }
}

fn saved_list_problem(problem: SavedListProblem) -> String {
    match problem {
        SavedListProblem::NotObject => "isn't an object".to_owned(),
        SavedListProblem::NotText => "has a name that isn't text".to_owned(),
        SavedListProblem::Empty => "has an empty name".to_owned(),
        SavedListProblem::NameTooLong => {
            format!("has a name longer than {LONGEST_LIST_NAME} bytes")
        }
        SavedListProblem::UnknownColor => {
            let words: Vec<String> = ListColor::VARIANTS
                .iter()
                .map(|color| color.word().to_owned())
                .collect();
            format!("has a color that isn't {}", or_list(&words))
        }
        SavedListProblem::Twice => "has the name of a list before it".to_owned(),
    }
}

fn entry_problem(problem: EntryProblem) -> String {
    match problem {
        EntryProblem::NotAnAddress => "isn't an IPv4 or IPv6 address".to_owned(),
        EntryProblem::NotText(Section::Labels) => "has a label that isn't text".to_owned(),
        EntryProblem::NotText(Section::Notes) => "has a note that isn't text".to_owned(),
        EntryProblem::NotText(Section::Lists) => "has a list name that isn't text".to_owned(),
        EntryProblem::NotLists => "doesn't hold a list of list names".to_owned(),
        EntryProblem::Empty(Section::Labels) => "has an empty label".to_owned(),
        EntryProblem::Empty(Section::Notes) => "has an empty note".to_owned(),
        EntryProblem::Empty(Section::Lists) => "has an empty list name".to_owned(),
        EntryProblem::LabelTooLong => format!("has a label longer than {LONGEST_LABEL} bytes"),
        EntryProblem::NoteTooLong => format!("has a note longer than {LONGEST_NOTE} bytes"),
        EntryProblem::ListNameTooLong => {
            format!("has a list name longer than {LONGEST_LIST_NAME} bytes")
        }
    }
}

fn too_big(longest: usize) -> String {
    format!("it is larger than {longest} bytes")
}

fn unreadable(error: &FileFailure) -> String {
    format!("it couldn't be read: {}", shown(&said(error.reason())))
}

pub(crate) fn address_list_failure(failure: &AddressListFailure) -> String {
    match failure {
        AddressListFailure::TooBig { longest } => too_big(*longest),
        AddressListFailure::Unreadable(error) => unreadable(error),
        AddressListFailure::NotText => "it isn't UTF-8 text".to_owned(),
        AddressListFailure::Line { number } => {
            format!("line {number} isn't an IPv4 or IPv6 address")
        }
        AddressListFailure::TooMany { most } => format!("it holds more than {most} addresses"),
    }
}
