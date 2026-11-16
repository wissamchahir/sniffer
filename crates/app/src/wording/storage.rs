use std::fmt::Display;
use std::net::IpAddr;

use sniffer_engine::adapter::Choice;
use sniffer_engine::folders::FolderError;
use sniffer_engine::mirroring::Mirroring;
use sniffer_engine::storage::{
    AddressListFailure, Contents, Counts, DatabaseFailure, DatabaseRefusal, EditError,
    EntryProblem, ExportFailure, FORMAT, ImportFailure, ImportReport, LONGEST_LABEL,
    LONGEST_LIST_NAME, LONGEST_NOTE, Problem, ProblemFailure, Section, TextKind, VERSION,
};
use sniffer_engine::watching::DeviceChoice;

use crate::command::{
    ADAPTER_FLAG, ADD_FLAG, CHECK_FLAG, CommandOption, DEVICE_FLAG, FROM_FLAG, MIRROR_FLAG,
    PEER_FLAG, REMOVE_FLAG, REPLACE_FLAG, TEXT_FLAG,
};

use super::general::{counted, given_twice, shown};

pub(crate) const LABEL_USAGE: &str = "sniffer label --peer ADDRESS [--text TEXT]";
pub(crate) const LABEL_SUMMARY: &str = "Saves a peer's label, or clears it without --text";
pub(crate) const NOTE_USAGE: &str = "sniffer note --peer ADDRESS [--text TEXT]";
pub(crate) const NOTE_SUMMARY: &str = "Saves a peer's note, or clears it without --text";
pub(crate) const LIST_USAGE: &str = "sniffer list (--peer ADDRESS --add LIST | --peer ADDRESS --remove LIST | --add LIST --from FILE [--check])";
pub(crate) const LIST_SUMMARY: &str =
    "Adds a peer to one of your lists, takes it off, or adds every address in a file";
pub(crate) const CHOOSE_USAGE: &str =
    "sniffer choose (--adapter (ID | automatic) | --device (HARDWARE | all) | --mirror (on | off))";
pub(crate) const CHOOSE_SUMMARY: &str = "Remembers the adapter, the device and switch mirroring that watch and status use without flags";
pub(crate) const PEER_USAGE: &str = "sniffer peer --peer ADDRESS";
pub(crate) const PEER_SUMMARY: &str = "Prints a peer's label, note, lists, source-dated details, history, packet sizes and time between packets";
pub(crate) const HISTORY_USAGE: &str = "sniffer history";
pub(crate) const HISTORY_SUMMARY: &str =
    "Lists every peer in your history, with its sniffs and joins";
pub(crate) const EXPORT_USAGE: &str = "sniffer export FILE";
pub(crate) const EXPORT_SUMMARY: &str = "Writes your labels, notes and lists to one new file";
pub(crate) const IMPORT_USAGE: &str = "sniffer import FILE [--replace] [--check]";
pub(crate) const IMPORT_SUMMARY: &str =
    "Merges a notebook file into yours, or lets the file win with --replace";

const CHECK_OPTION: CommandOption = CommandOption::new(
    CHECK_FLAG,
    None,
    None,
    "Reads the file as the real command would, prints what it would do and every refused line, and changes nothing",
);

const PEER_OPTION: CommandOption = CommandOption::new(
    PEER_FLAG,
    Some("ADDRESS"),
    None,
    "Names the peer, an IPv4 or IPv6 address",
);
pub(crate) const LABEL_OPTIONS: &[CommandOption] = &[
    PEER_OPTION,
    CommandOption::new(
        TEXT_FLAG,
        Some("TEXT"),
        None,
        "Saves this text as the label, and clears the label without it",
    ),
];
pub(crate) const LABEL_EXAMPLES: &[&str] = &[
    "sniffer label --peer 203.0.113.7 --text \"Friend from GTA\"",
    "sniffer label --peer 203.0.113.7",
];
pub(crate) const NOTE_OPTIONS: &[CommandOption] = &[
    PEER_OPTION,
    CommandOption::new(
        TEXT_FLAG,
        Some("TEXT"),
        None,
        "Saves this text as the note, and clears the note without it",
    ),
];
pub(crate) const NOTE_EXAMPLES: &[&str] = &[
    "sniffer note --peer 203.0.113.7 --text \"Met in a heist\"",
    "sniffer note --peer 203.0.113.7",
];
pub(crate) const LIST_OPTIONS: &[CommandOption] = &[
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
];
pub(crate) const LIST_EXAMPLES: &[&str] = &[
    "sniffer list --peer 203.0.113.7 --add Friends",
    "sniffer list --peer 203.0.113.7 --remove Friends",
    "sniffer list --add Friends --from addresses.txt",
    "sniffer list --add Friends --from addresses.txt --check",
];
pub(crate) const CHOOSE_OPTIONS: &[CommandOption] = &[
    CommandOption::new(
        ADAPTER_FLAG,
        Some("ID"),
        Some("Automatic"),
        "Remembers this adapter, an ID from sniffer adapters in any case, or automatic",
    ),
    CommandOption::new(
        DEVICE_FLAG,
        Some("HARDWARE"),
        Some("all"),
        "Counts only this device's packets, a hardware address in any common form, or all for every device",
    ),
    CommandOption::new(
        MIRROR_FLAG,
        Some("on or off"),
        Some("off"),
        "Opens the adapter in promiscuous mode, to hear what a switch mirrors to it",
    ),
];
pub(crate) const CHOOSE_EXAMPLES: &[&str] = &[
    "sniffer choose --adapter automatic",
    "sniffer choose --device A4:FC:77:01:02:03",
    "sniffer choose --mirror on",
];
pub(crate) const PEER_OPTIONS: &[CommandOption] = &[PEER_OPTION];
pub(crate) const PEER_EXAMPLES: &[&str] = &["sniffer peer --peer 203.0.113.7"];
pub(crate) const HISTORY_EXAMPLES: &[&str] = &["sniffer history"];
pub(crate) const EXPORT_EXAMPLES: &[&str] = &["sniffer export notebook.json"];
pub(crate) const IMPORT_OPTIONS: &[CommandOption] = &[
    CommandOption::new(
        REPLACE_FLAG,
        None,
        None,
        "Lets the file's label, note or list entry win where both hold one and they differ",
    ),
    CHECK_OPTION,
];
pub(crate) const IMPORT_EXAMPLES: &[&str] = &[
    "sniffer import notebook.json",
    "sniffer import notebook.json --replace",
    "sniffer import notebook.json --check",
];
pub(crate) const NO_EXPORT_FILE: &str = "Give the file to export to.";
pub(crate) const NO_IMPORT_FILE: &str = "Give the file to import.";
pub(crate) const MORE_THAN_ONE_IMPORT_FILE: &str = "Give one file to import.";

pub(crate) fn no_peer() -> String {
    format!("{PEER_FLAG} is needed.")
}

pub(crate) fn not_an_address(given: &str) -> String {
    format!("{PEER_FLAG} takes an IP address, not {given}.")
}

pub(crate) fn add_and_remove() -> String {
    format!("Give {ADD_FLAG} or {REMOVE_FLAG}, not both.")
}

pub(crate) fn neither_add_nor_remove() -> String {
    format!("Give {ADD_FLAG} or {REMOVE_FLAG}.")
}

pub(crate) fn from_without_add() -> String {
    format!("{FROM_FLAG} needs {ADD_FLAG} LIST.")
}

pub(crate) fn from_with_peer() -> String {
    format!("Give {FROM_FLAG} with {ADD_FLAG}, not {PEER_FLAG}.")
}

pub(crate) fn check_without_from() -> String {
    format!("{CHECK_FLAG} needs {ADD_FLAG} LIST {FROM_FLAG} FILE.")
}

pub(crate) fn replace_twice() -> String {
    given_twice(REPLACE_FLAG)
}

pub(crate) fn check_twice() -> String {
    given_twice(CHECK_FLAG)
}

pub(crate) fn not_a_hardware_address(given: &str) -> String {
    format!("{DEVICE_FLAG} takes a hardware address, not {given}.")
}

pub(crate) fn no_choice() -> String {
    format!("{ADAPTER_FLAG}, {DEVICE_FLAG} or {MIRROR_FLAG} is needed.")
}

pub(crate) fn not_on_or_off(flag: &str, given: &str) -> String {
    format!("{flag} takes on or off, not {given}.")
}

pub(crate) fn read_failure(path: &str, why: impl Display) -> String {
    format!("Sniffer couldn't read {path}: {why}")
}

pub(crate) fn notebook_refused(path: &str, failure: &ImportFailure) -> String {
    read_failure(path, import_failure(failure))
}

pub(crate) fn address_list_refused(path: &str, failure: &AddressListFailure) -> String {
    read_failure(path, address_list_failure(failure))
}

pub(crate) fn create_failure(path: &str, why: impl Display) -> String {
    format!("Sniffer couldn't create {path}: {why}")
}

pub(crate) fn write_failure(path: &str, why: impl Display) -> String {
    format!("Sniffer couldn't write {path}: {why}")
}

pub(crate) fn label_saved(peer: IpAddr, text: Option<&str>) -> String {
    match text {
        Some(text) => format!("Saved {peer}'s label, {}.", shown(text)),
        None => format!("Cleared {peer}'s label."),
    }
}

pub(crate) fn note_saved(peer: IpAddr, text: Option<&str>) -> String {
    if text.is_some() {
        format!("Saved {peer}'s note.")
    } else {
        format!("Cleared {peer}'s note.")
    }
}

pub(crate) fn added(peer: IpAddr, list: &str) -> String {
    format!("Added {peer} to {}.", shown(list))
}

pub(crate) fn removed(peer: IpAddr, list: &str) -> String {
    format!("Took {peer} off {}.", shown(list))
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
        counted(contents.lists, "list entry", "list entries"),
    ];
    format!("Exported {} to {path}.", and_list(parts))
}

pub(crate) fn imported(report: &ImportReport) -> String {
    [
        format!("Labels: {}.", counts_text(&report.labels)),
        format!("Notes: {}.", counts_text(&report.notes)),
        format!("List entries: {}.", counts_text(&report.lists)),
    ]
    .join("\n")
}

pub(crate) fn added_from(list: &str, counts: &Counts) -> String {
    format!("Added to {}: {}.", shown(list), counts_text(counts))
}

fn counts_text(counts: &Counts) -> String {
    format!(
        "{} added, {} kept, {} replaced",
        counts.added, counts.kept, counts.replaced
    )
}

fn and_list([first, second, third]: [String; 3]) -> String {
    format!("{first}, {second} and {third}")
}

pub(crate) fn storage_problem(problem: &Problem) -> String {
    match problem {
        Problem::NoFolders(FolderError::Unnamed) => {
            "Sniffer couldn't use its storage: Sniffer's cache files have no names".to_owned()
        }
        Problem::NoFolders(FolderError::Windows(reason)) => format!(
            "Sniffer couldn't find your AppData folders: {}",
            shown(reason.text())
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
        ProblemFailure::Database(failure) | ProblemFailure::Refused(failure) => {
            database_failure(failure)
        }
        ProblemFailure::Unreadable => "a storage file is unreadable".to_owned(),
        ProblemFailure::File(error) => shown(error.reason().text()),
        ProblemFailure::Foreign(name) => format!("{name} holds another program's data"),
    }
}

fn database_failure(failure: &DatabaseFailure) -> String {
    match failure {
        DatabaseFailure::Said(reason) => shown(reason.text()),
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
        ImportFailure::TooBig { longest } => format!("it is larger than {longest} bytes"),
        ImportFailure::Unreadable(error) => {
            format!("it couldn't be read: {}", shown(error.reason().text()))
        }
        ImportFailure::NotJson => "it isn't JSON".to_owned(),
        ImportFailure::Missing(section) => format!("it has no {}", section.name()),
        ImportFailure::NotObject(section) => {
            format!("its {} aren't an object keyed by address", section.name())
        }
        ImportFailure::WrongFormat { found: Some(found) } => {
            format!("it names the format {}, not {FORMAT}", shown(found.text()))
        }
        ImportFailure::WrongFormat { found: None } => "it has no format name".to_owned(),
        ImportFailure::WrongVersion => format!("its version isn't the number {VERSION}"),
        ImportFailure::Newer { found, known } => {
            format!("its version {} is newer than {known}", shown(found.text()))
        }
        ImportFailure::Entry { address, problem } => format!(
            "entry {} {}",
            shown(address.text()),
            entry_problem(*problem)
        ),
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

pub(crate) fn address_list_failure(failure: &AddressListFailure) -> String {
    match failure {
        AddressListFailure::TooBig { longest } => format!("it is larger than {longest} bytes"),
        AddressListFailure::Unreadable(error) => {
            format!("it couldn't be read: {}", shown(error.reason().text()))
        }
        AddressListFailure::NotText => "it isn't UTF-8 text".to_owned(),
        AddressListFailure::Line { number } => {
            format!("line {number} isn't an IPv4 or IPv6 address")
        }
        AddressListFailure::TooMany { most } => format!("it holds more than {most} addresses"),
    }
}

#[cfg(test)]
mod tests {
    use sniffer_engine::folders::FolderError;
    use sniffer_engine::message::Message;
    use sniffer_engine::storage::{
        AddressListFailure, DatabaseFailure, DatabaseRefusal, EditError, EntryProblem,
        ExportFailure, FileFailure, ImportFailure, LONGEST_FILE, LONGEST_LABEL, LONGEST_LIST_NAME,
        LONGEST_NOTE, MOST_ADDRESSES, Problem, ProblemFailure, Section, TextKind,
    };

    use super::{
        address_list_failure, edit_error, export_failure, import_failure, storage_problem,
    };

    #[test]
    fn words_why_storage_cannot_be_used() {
        let file = FileFailure::from(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        let problems = [
            (
                Problem::NoFolders(FolderError::Windows(Message::new("Element not found."))),
                "Sniffer couldn't find your AppData folders: Element not found.",
            ),
            (
                Problem::NoFolders(FolderError::Unnamed),
                "Sniffer couldn't use its storage: Sniffer's cache files have no names",
            ),
            (
                Problem::Held,
                "Another Sniffer is using your storage. Close it and try again.",
            ),
            (
                Problem::Newer { found: 2, known: 1 },
                "A newer Sniffer saved this storage, in layout 2; this one knows up to layout 1, so it leaves the file as it is.",
            ),
            (
                Problem::Edit(EditError::EmptyListName),
                "A list needs a name.",
            ),
            (
                Problem::Edit(EditError::NotOnList),
                "That peer isn't on that list.",
            ),
            (
                Problem::Edit(EditError::DuplicateRule),
                "That hide rule already exists.",
            ),
            (
                Problem::Edit(EditError::NoSuchRule),
                "There is no such hide rule.",
            ),
            (
                Problem::Edit(EditError::TooLong {
                    kind: TextKind::Label,
                    longest: LONGEST_LABEL,
                }),
                "A label holds at most 256 bytes.",
            ),
            (
                Problem::Edit(EditError::TooLong {
                    kind: TextKind::Note,
                    longest: LONGEST_NOTE,
                }),
                "A note holds at most 16384 bytes.",
            ),
            (
                Problem::Edit(EditError::TooLong {
                    kind: TextKind::ListName,
                    longest: LONGEST_LIST_NAME,
                }),
                "A list name holds at most 256 bytes.",
            ),
            (
                Problem::Edit(EditError::Failed(DatabaseFailure::Said(Message::new(
                    "disk I/O error",
                )))),
                "Sniffer couldn't use its storage: disk I/O error",
            ),
            (
                Problem::Edit(EditError::RuleNotReturned),
                "Sniffer couldn't use its storage: the stored rule came back empty",
            ),
            (
                Problem::Corrupt {
                    file: "Sniffer.sqlite".to_owned(),
                    kept_as: "Sniffer.sqlite.corrupt".to_owned(),
                },
                "Sniffer couldn't read Sniffer.sqlite, so it kept it as Sniffer.sqlite.corrupt and started a new one.",
            ),
            (
                Problem::Failed(ProblemFailure::Database(DatabaseFailure::Said(
                    Message::new("database is locked"),
                ))),
                "Sniffer couldn't use its storage: database is locked",
            ),
            (
                Problem::Failed(ProblemFailure::Unreadable),
                "Sniffer couldn't use its storage: a storage file is unreadable",
            ),
            (
                Problem::Failed(ProblemFailure::Refused(DatabaseFailure::Said(
                    Message::new("disk I/O error"),
                ))),
                "Sniffer couldn't use its storage: disk I/O error",
            ),
            (
                Problem::Failed(ProblemFailure::Refused(DatabaseFailure::Said(
                    Message::new("bad\u{1b}[2J"),
                ))),
                "Sniffer couldn't use its storage: bad\\u{1b}[2J",
            ),
            (
                Problem::Failed(ProblemFailure::File(file)),
                "Sniffer couldn't use its storage: permission denied",
            ),
            (
                Problem::Failed(ProblemFailure::Foreign("Sniffer.sqlite".to_owned())),
                "Sniffer couldn't use its storage: Sniffer.sqlite holds another program's data",
            ),
            (Problem::Stopped, "Sniffer's storage service stopped."),
        ];
        for (problem, sentence) in problems {
            assert_eq!(storage_problem(&problem), sentence);
        }
    }

    #[test]
    fn words_why_a_notebook_cannot_be_exported() {
        let failures = [
            (
                ExportFailure::Notebook(Problem::Held),
                "Another Sniffer is using your storage. Close it and try again.",
            ),
            (
                ExportFailure::Refused(ImportFailure::TooBig {
                    longest: 67_108_864,
                }),
                "Sniffer couldn't export notebook.json: it is larger than 67108864 bytes",
            ),
            (
                ExportFailure::Refused(ImportFailure::Entry {
                    address: Message::new("203.0.113.7"),
                    problem: EntryProblem::NoteTooLong,
                }),
                "Sniffer couldn't export notebook.json: entry 203.0.113.7 has a note longer than 16384 bytes",
            ),
        ];
        for (failure, sentence) in failures {
            assert_eq!(export_failure("notebook.json", &failure), sentence);
        }
    }

    #[test]
    fn words_why_a_notebook_file_is_refused() {
        let read_error = FileFailure::from(std::io::Error::from(std::io::ErrorKind::Other));
        let failures = [
            (
                ImportFailure::TooBig {
                    longest: LONGEST_FILE,
                },
                format!("it is larger than {LONGEST_FILE} bytes"),
            ),
            (
                ImportFailure::Unreadable(read_error),
                "it couldn't be read: other error".to_owned(),
            ),
            (ImportFailure::NotJson, "it isn't JSON".to_owned()),
            (
                ImportFailure::Missing(Section::Labels),
                "it has no labels".to_owned(),
            ),
            (
                ImportFailure::NotObject(Section::Notes),
                "its notes aren't an object keyed by address".to_owned(),
            ),
            (
                ImportFailure::WrongFormat {
                    found: Some(Message::new("other")),
                },
                "it names the format other, not sniffer-notebook".to_owned(),
            ),
            (
                ImportFailure::WrongFormat {
                    found: Some(Message::new("bell\u{7}")),
                },
                "it names the format bell\\u{7}, not sniffer-notebook".to_owned(),
            ),
            (
                ImportFailure::WrongFormat { found: None },
                "it has no format name".to_owned(),
            ),
            (
                ImportFailure::WrongVersion,
                "its version isn't the number 1".to_owned(),
            ),
            (
                ImportFailure::Newer {
                    found: Message::new("2"),
                    known: 1,
                },
                "its version 2 is newer than 1".to_owned(),
            ),
        ];
        for (failure, sentence) in failures {
            assert_eq!(import_failure(&failure), sentence);
        }
        let problems = [
            (EntryProblem::NotAnAddress, "isn't an IPv4 or IPv6 address"),
            (
                EntryProblem::NotText(Section::Labels),
                "has a label that isn't text",
            ),
            (
                EntryProblem::NotText(Section::Notes),
                "has a note that isn't text",
            ),
            (
                EntryProblem::NotText(Section::Lists),
                "has a list name that isn't text",
            ),
            (EntryProblem::NotLists, "doesn't hold a list of list names"),
            (EntryProblem::Empty(Section::Labels), "has an empty label"),
            (EntryProblem::Empty(Section::Notes), "has an empty note"),
            (
                EntryProblem::Empty(Section::Lists),
                "has an empty list name",
            ),
            (
                EntryProblem::LabelTooLong,
                "has a label longer than 256 bytes",
            ),
            (
                EntryProblem::NoteTooLong,
                "has a note longer than 16384 bytes",
            ),
            (
                EntryProblem::ListNameTooLong,
                "has a list name longer than 256 bytes",
            ),
        ];
        for (problem, sentence) in problems {
            assert_eq!(
                import_failure(&ImportFailure::Entry {
                    address: Message::new("203.0.113.7"),
                    problem
                }),
                format!("entry 203.0.113.7 {sentence}")
            );
        }
    }

    #[test]
    fn words_why_an_address_list_is_refused() {
        let read_error = FileFailure::from(std::io::Error::from(std::io::ErrorKind::Other));
        let failures = [
            (
                AddressListFailure::TooBig {
                    longest: LONGEST_FILE,
                },
                format!("it is larger than {LONGEST_FILE} bytes"),
            ),
            (
                AddressListFailure::Unreadable(read_error),
                "it couldn't be read: other error".to_owned(),
            ),
            (
                AddressListFailure::NotText,
                "it isn't UTF-8 text".to_owned(),
            ),
            (
                AddressListFailure::Line { number: 2 },
                "line 2 isn't an IPv4 or IPv6 address".to_owned(),
            ),
            (
                AddressListFailure::TooMany {
                    most: MOST_ADDRESSES,
                },
                format!("it holds more than {MOST_ADDRESSES} addresses"),
            ),
        ];
        for (failure, sentence) in failures {
            assert_eq!(address_list_failure(&failure), sentence);
        }
    }

    #[test]
    fn words_each_reason_the_storage_refuses_a_value() {
        for (refusal, text) in [
            (
                DatabaseRefusal::NotUnicodePath,
                "SQLite takes only a Unicode path",
            ),
            (
                DatabaseRefusal::NoConnection,
                "SQLite couldn't open a connection",
            ),
            (DatabaseRefusal::NulInSql, "SQL holds a NUL"),
            (DatabaseRefusal::NoStatement, "SQL holds no statement"),
            (
                DatabaseRefusal::ManyStatements,
                "SQL holds more than one statement",
            ),
            (
                DatabaseRefusal::FailedRollback,
                "SQLite left a transaction open after a failed rollback",
            ),
            (
                DatabaseRefusal::EndedTransaction,
                "SQLite ended the transaction after an earlier error",
            ),
            (
                DatabaseRefusal::ValueCount,
                "SQL takes a different number of values",
            ),
            (
                DatabaseRefusal::UnknownValueName,
                "SQL has no such value name",
            ),
            (
                DatabaseRefusal::ValueNamedTwice,
                "SQL names one value twice",
            ),
            (
                DatabaseRefusal::EmptyColumn,
                "SQLite holds no value in a column that needs one",
            ),
            (DatabaseRefusal::NoSuchColumn, "SQL returns no such column"),
            (
                DatabaseRefusal::OtherType,
                "SQLite holds another type there",
            ),
            (
                DatabaseRefusal::NoText,
                "SQLite returned no text for a text column",
            ),
            (
                DatabaseRefusal::NotUtf8,
                "SQLite holds text that isn't UTF-8",
            ),
            (DatabaseRefusal::HalfPeak, "the storage holds half a peak"),
            (
                DatabaseRefusal::RateAboveCount,
                "the storage holds a rate above its count",
            ),
            (
                DatabaseRefusal::SizesWithoutPacket,
                "the storage holds packet sizes without a packet",
            ),
            (
                DatabaseRefusal::SmallestAboveLargest,
                "the storage holds a smallest packet larger than its largest",
            ),
            (
                DatabaseRefusal::OneSizeEnd,
                "the storage holds only one end of a packet size",
            ),
            (
                DatabaseRefusal::NotAPort,
                "the storage holds a value that isn't a port",
            ),
            (
                DatabaseRefusal::PortsOffTrail,
                "the storage holds ports that do not fit a trail",
            ),
            (
                DatabaseRefusal::HalfPortTrail,
                "the storage holds half a port trail",
            ),
            (
                DatabaseRefusal::TooManyGaps,
                "the storage holds too many gaps",
            ),
            (
                DatabaseRefusal::GapCountOutsideRing,
                "the storage holds a gap count outside the ring",
            ),
            (
                DatabaseRefusal::GapsOutOfOrder,
                "the storage holds gap figures out of order",
            ),
            (
                DatabaseRefusal::HalfGapSpread,
                "the storage holds half a gap spread",
            ),
            (
                DatabaseRefusal::NotAPacketSize,
                "the storage holds a size that isn't a packet size",
            ),
            (
                DatabaseRefusal::GapNotACount,
                "the storage holds a gap that is not a count",
            ),
            (
                DatabaseRefusal::PortAboveRange,
                "the storage holds a port above its range",
            ),
            (
                DatabaseRefusal::CountAboveRange,
                "the storage holds a count above its range",
            ),
            (
                DatabaseRefusal::UnsavedTime,
                "the storage holds a time Sniffer never saved",
            ),
            (
                DatabaseRefusal::NotAnAddress,
                "the storage holds a value that isn't an address",
            ),
            (
                DatabaseRefusal::CountBelowZero,
                "the storage holds a count below zero",
            ),
            (
                DatabaseRefusal::RuleWithoutNumber,
                "the storage holds a hide rule without a number",
            ),
            (
                DatabaseRefusal::UnknownRuleKind,
                "the storage holds a hide rule of an unknown kind",
            ),
            (
                DatabaseRefusal::UnreadableRule,
                "the storage holds a hide rule Sniffer can't read",
            ),
        ] {
            assert_eq!(
                edit_error(&EditError::Failed(DatabaseFailure::Refused(refusal))),
                format!("Sniffer couldn't use its storage: {text}")
            );
        }
    }
}
