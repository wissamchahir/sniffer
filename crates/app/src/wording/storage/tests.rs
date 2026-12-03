use std::io::{self, ErrorKind};

use sniffer_engine::folders::FolderError;
use sniffer_engine::message::Message;
use sniffer_engine::storage::{
    AddressListFailure, DatabaseFailure, DatabaseRefusal, EditError, EntryProblem, ExportFailure,
    FileFailure, ImportFailure, LONGEST_FILE, LONGEST_LABEL, LONGEST_LIST_NAME, LONGEST_NOTE,
    MOST_ADDRESSES, Problem, ProblemFailure, SavedListProblem, Section, TextKind,
};

use super::{address_list_failure, edit_error, export_failure, import_failure, storage_problem};

#[test]
fn words_why_storage_cannot_be_used() {
    let file = FileFailure::from(io::Error::from(ErrorKind::PermissionDenied));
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
            Problem::Edit(EditError::NoSuchList),
            "There is no list by that name.",
        ),
        (
            Problem::Edit(EditError::ListExists),
            "A list by that name already exists.",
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
                longest: 0x0400_0000,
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
    let read_error = FileFailure::from(io::Error::from(ErrorKind::Other));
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
    assert_eq!(
        import_failure(&ImportFailure::SavedListsNotOrdered),
        "its saved_lists aren't an array"
    );
    let saved_list_problems = [
        (SavedListProblem::NotObject, "isn't an object"),
        (SavedListProblem::NotText, "has a name that isn't text"),
        (SavedListProblem::Empty, "has an empty name"),
        (
            SavedListProblem::NameTooLong,
            "has a name longer than 256 bytes",
        ),
        (
            SavedListProblem::UnknownColor,
            "has a color that isn't blue, amber, violet, red, green or pink",
        ),
        (SavedListProblem::Twice, "has the name of a list before it"),
    ];
    for (problem, sentence) in saved_list_problems {
        assert_eq!(
            import_failure(&ImportFailure::SavedList { place: 2, problem }),
            format!("saved list 3 {sentence}")
        );
    }
}

#[test]
fn words_why_an_address_list_is_refused() {
    let read_error = FileFailure::from(io::Error::from(ErrorKind::Other));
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
