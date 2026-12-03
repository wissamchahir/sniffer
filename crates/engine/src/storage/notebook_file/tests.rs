use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Cursor, ErrorKind, Read as _, repeat};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::{
    Contents, EntryProblem, FileFailure, ImportFailure, LONGEST_FILE, LONGEST_LABEL,
    LONGEST_LIST_NAME, LONGEST_NOTE, ListColor, ListName, Message, NotebookFile, SavedList,
    SavedListProblem, Section,
};
use crate::json;

const FRIEND: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 7);
const FRIEND6: Ipv6Addr = Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888);

struct Broken;

impl io::Read for Broken {
    fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::from(ErrorKind::Other))
    }
}

fn file() -> NotebookFile {
    NotebookFile {
        labels: BTreeMap::from([
            (
                IpAddr::from(FRIEND),
                "Friend \"from\" lobby\\two".to_owned(),
            ),
            (
                IpAddr::from(FRIEND6),
                "Tab\tNewline\nReturn\rCaf\u{e9}".to_owned(),
            ),
        ]),
        notes: BTreeMap::from([(IpAddr::from(FRIEND), "Met in a heist, at 03:00.".to_owned())]),
        lists: BTreeMap::from([(
            IpAddr::from(FRIEND),
            BTreeSet::from(["Friends".to_owned(), "Watch".to_owned()]),
        )]),
        saved_lists: vec![
            saved("Watch", ListColor::Amber),
            saved("Friends", ListColor::Pink),
        ],
    }
}

fn saved(name: &str, color: ListColor) -> SavedList {
    SavedList {
        name: ListName::parse(name).expect("a list name"),
        color,
    }
}

fn read(text: &str) -> Result<NotebookFile, ImportFailure> {
    NotebookFile::read_limited(Cursor::new(text))
}

fn document(section: Section, body: &str) -> String {
    let labels = if section == Section::Labels {
        body
    } else {
        "{}"
    };
    let notes = if section == Section::Notes {
        body
    } else {
        "{}"
    };
    let lists = if section == Section::Lists {
        body
    } else {
        "{}"
    };
    format!(
        r#"{{"format":"sniffer-notebook","version":1,"labels":{labels},"notes":{notes},"lists":{lists}}}"#
    )
}

#[test]
fn reads_back_the_file_it_writes_for_a_notebook_of_full_notes() {
    let notebook = NotebookFile {
        notes: (0..4_097_u32)
            .map(|number| {
                (
                    IpAddr::V4(Ipv4Addr::from(0x0B00_0000 + number)),
                    "a".repeat(LONGEST_NOTE),
                )
            })
            .collect(),
        ..NotebookFile::default()
    };
    let written = notebook.write();
    assert_eq!(
        NotebookFile::parse(written.as_bytes()).map(|file| file.notes.len()),
        Ok(4_097)
    );
}

#[test]
fn reads_back_a_file_with_ipv4_ipv6_and_text_that_needs_escaping() {
    let original = file();
    let text = original.write();
    assert!(text.starts_with(
            concat!(r#"{"format":"sniffer-notebook","version":1,"labels":{"203.0.113.7":"Friend \"from\" lobby\\two","2001:4860:4860::8888":"Tab\u0009Newline\u000aReturn\u000dCaf"#, "\u{e9}", r#""},"notes":{"203.0.113.7":"Met in a heist, at 03:00."},"lists":{"203.0.113.7":["Friends","Watch"]},"saved_lists":[{"name":"Watch","color":"amber"},{"name":"Friends","color":"pink"}]}"#)
        ));
    assert!(text.ends_with('\n'));
    assert_eq!(read(&text), Ok(original));
}

#[test]
fn holds_only_the_format_the_version_and_its_four_sections() {
    let text = file().write();
    let root = json::parse(text.as_bytes()).expect("it parses");
    let names: Vec<&str> = root
        .members()
        .iter()
        .map(|(name, _)| name.as_str())
        .collect();
    assert_eq!(
        names,
        [
            "format",
            "version",
            "labels",
            "notes",
            "lists",
            "saved_lists"
        ]
    );
    assert!(!text.contains("adapter"));
    assert!(!text.contains("rule"));
}

#[test]
fn refuses_a_wrong_format_a_wrong_version_and_a_newer_one() {
    assert_eq!(
        read(r#"{"format":"other","version":1,"labels":{},"notes":{},"lists":{}}"#),
        Err(ImportFailure::WrongFormat {
            found: Some(Message::new("other"))
        })
    );
    assert_eq!(
        read(r#"{"version":1,"labels":{},"notes":{},"lists":{}}"#),
        Err(ImportFailure::WrongFormat { found: None })
    );
    for version in ["\"one\"", "1.5", "0", "null"] {
        assert_eq!(
            read(&format!(
                r#"{{"format":"sniffer-notebook","version":{version},"labels":{{}},"notes":{{}},"lists":{{}}}}"#
            )),
            Err(ImportFailure::WrongVersion),
            "{version}"
        );
    }
    assert_eq!(
        read(r#"{"format":"sniffer-notebook","version":2,"labels":{},"notes":{},"lists":{}}"#),
        Err(ImportFailure::Newer {
            found: Message::new("2"),
            known: 1
        })
    );
}

#[test]
fn skips_a_key_it_does_not_know_and_refuses_a_value_it_does_not_know() {
    let known = r#"{"format":"sniffer-notebook","version":1,"labels":{"8.8.8.8":"DNS"},"notes":{},"lists":{}}"#;
    let with_extra = r#"{"future":{"a":[1,2]},"format":"sniffer-notebook","version":1,"labels":{"8.8.8.8":"DNS"},"notes":{},"lists":{},"tags":[]}"#;
    assert_eq!(read(with_extra), read(known));
    assert_eq!(read(known).map(|file| file.labels.len()), Ok(1));
    assert!(read(&known.replace(r#""sniffer-notebook""#, r#""later-notebook""#)).is_err());
    assert!(read(&known.replace(r#""version":1"#, r#""version":{"kind":"later"}"#)).is_err());
    assert_eq!(
        read(&known.replace(r#""DNS""#, r#"{"text":"DNS"}"#)),
        Err(ImportFailure::Entry {
            address: Message::new("8.8.8.8"),
            problem: EntryProblem::NotText(Section::Labels),
        })
    );
}

#[test]
fn names_each_bad_entry_and_the_section_it_is_in() {
    let cases = [
        (
            document(Section::Labels, r#"{"203.0.113.7.8":"x"}"#),
            EntryProblem::NotAnAddress,
            "203.0.113.7.8",
        ),
        (
            document(Section::Labels, r#"{"203.0.113.7":5}"#),
            EntryProblem::NotText(Section::Labels),
            "203.0.113.7",
        ),
        (
            document(Section::Labels, r#"{"203.0.113.7":"  "}"#),
            EntryProblem::Empty(Section::Labels),
            "203.0.113.7",
        ),
        (
            document(Section::Notes, r#"{"203.0.113.7":"\t"}"#),
            EntryProblem::Empty(Section::Notes),
            "203.0.113.7",
        ),
        (
            document(
                Section::Labels,
                &format!(r#"{{"203.0.113.7":"{}"}}"#, "a".repeat(LONGEST_LABEL + 1)),
            ),
            EntryProblem::LabelTooLong,
            "203.0.113.7",
        ),
        (
            document(
                Section::Notes,
                &format!(r#"{{"203.0.113.7":"{}"}}"#, "a".repeat(LONGEST_NOTE + 1)),
            ),
            EntryProblem::NoteTooLong,
            "203.0.113.7",
        ),
        (
            document(Section::Lists, r#"{"203.0.113.7":"Friends"}"#),
            EntryProblem::NotLists,
            "203.0.113.7",
        ),
        (
            document(Section::Lists, r#"{"203.0.113.7":[" "]}"#),
            EntryProblem::Empty(Section::Lists),
            "203.0.113.7",
        ),
        (
            document(
                Section::Lists,
                &format!(
                    r#"{{"203.0.113.7":["{}"]}}"#,
                    "a".repeat(LONGEST_LIST_NAME + 1)
                ),
            ),
            EntryProblem::ListNameTooLong,
            "203.0.113.7",
        ),
        (
            document(Section::Lists, r#"{"203.0.113.7":[7]}"#),
            EntryProblem::NotText(Section::Lists),
            "203.0.113.7",
        ),
    ];
    for (text, problem, address) in cases {
        assert_eq!(
            read(&text),
            Err(ImportFailure::Entry {
                address: Message::new(address),
                problem
            }),
            "{text}"
        );
    }
    assert_eq!(
        read(r#"{"format":"sniffer-notebook","version":1,"labels":{},"notes":{}}"#),
        Err(ImportFailure::Missing(Section::Lists))
    );
    assert_eq!(
        read(r#"{"format":"sniffer-notebook","version":1,"labels":[],"notes":{},"lists":{}}"#),
        Err(ImportFailure::NotObject(Section::Labels))
    );
}

#[test]
fn refuses_a_file_past_its_size_and_a_text_past_its_limit() {
    let oversized = repeat(b'a').take(u64::try_from(LONGEST_FILE).expect("fits") + 1);
    assert_eq!(
        NotebookFile::read_limited(oversized),
        Err(ImportFailure::TooBig {
            longest: LONGEST_FILE
        })
    );
    assert_eq!(
        NotebookFile::read_limited(Broken),
        Err(ImportFailure::Unreadable(FileFailure::from(
            io::Error::from(ErrorKind::Other)
        )))
    );
    let label = format!(r#"{{"203.0.113.7":"{}"}}"#, "a".repeat(LONGEST_LABEL));
    read(&document(Section::Labels, &label)).expect("a label at its longest limit reads");
    let note = format!(r#"{{"203.0.113.7":"{}"}}"#, "a".repeat(LONGEST_NOTE));
    read(&document(Section::Notes, &note)).expect("a note at its longest limit reads");
    let list = format!(r#"{{"203.0.113.7":["{}"]}}"#, "a".repeat(LONGEST_LIST_NAME));
    read(&document(Section::Lists, &list)).expect("a list name at its longest limit reads");
}

fn notes_of(lengths: &[usize]) -> NotebookFile {
    NotebookFile {
        notes: lengths
            .iter()
            .zip(0..)
            .map(|(length, number): (&usize, u32)| {
                (
                    IpAddr::V4(Ipv4Addr::from(0x0B00_0000_u32.saturating_add(number))),
                    "a".repeat(*length),
                )
            })
            .collect(),
        ..NotebookFile::default()
    }
}

#[test]
fn exports_a_notebook_exactly_as_long_as_the_longest_file() {
    let mut lengths = vec![LONGEST_NOTE; 4_097];
    let mut excess = notes_of(&lengths).write().len() - LONGEST_FILE;
    for length in &mut lengths {
        let cut = excess.min(LONGEST_NOTE - 1);
        *length -= cut;
        excess -= cut;
    }
    assert_eq!(excess, 0);
    let export = notes_of(&lengths)
        .export()
        .expect("a file of the longest length");
    assert_eq!(export.text().len(), LONGEST_FILE);
    assert_eq!(
        export.contents(),
        Contents {
            labels: 0,
            notes: 4_097,
            lists: 0,
            saved_lists: 0
        }
    );
}

#[test]
fn refuses_to_export_a_notebook_a_later_import_would_refuse() {
    assert_eq!(
        notes_of(&vec![LONGEST_NOTE; 4_097]).export(),
        Err(ImportFailure::TooBig {
            longest: LONGEST_FILE
        })
    );
    let too_long = NotebookFile {
        notes: [(IpAddr::V4(FRIEND), "a".repeat(LONGEST_NOTE + 1))].into(),
        ..NotebookFile::default()
    };
    assert_eq!(
        too_long.export(),
        Err(ImportFailure::Entry {
            address: Message::new("203.0.113.7"),
            problem: EntryProblem::NoteTooLong
        })
    );
    let within_limits = file();
    let export = within_limits
        .export()
        .expect("a notebook within the limits");
    assert_eq!(
        export.contents(),
        Contents {
            labels: 2,
            notes: 1,
            lists: 2,
            saved_lists: 2
        }
    );
    assert_eq!(
        NotebookFile::read_limited(export.text().as_bytes()),
        Ok(within_limits)
    );
}

#[test]
fn drops_an_address_with_an_empty_list_and_reports_the_first_bad_section() {
    let empty = read(&document(Section::Lists, r#"{"203.0.113.7":[]}"#));
    assert_eq!(empty, Ok(NotebookFile::default()));
    let twice = read(&document(
        Section::Lists,
        r#"{"203.0.113.7":["Friends","Friends"]}"#,
    ))
    .expect("a repeated name reads");
    assert_eq!(
        twice.lists.get(&IpAddr::from(FRIEND)).map(BTreeSet::len),
        Some(1)
    );
    let both_bad = r#"{"format":"sniffer-notebook","version":1,"labels":{"1.1.1.1":" "},"notes":{"1.1.1.1":5},"lists":{}}"#;
    assert_eq!(
        read(both_bad),
        Err(ImportFailure::Entry {
            address: Message::new("1.1.1.1"),
            problem: EntryProblem::Empty(Section::Labels),
        })
    );
}

#[test]
fn reads_a_file_written_before_saved_lists_with_no_saved_lists() {
    let old = r#"{"format":"sniffer-notebook","version":1,"labels":{},"notes":{},"lists":{"203.0.113.7":["Watch","Friends"]}}"#;
    let read_old = read(old).expect("an old file reads");
    assert!(read_old.saved_lists.is_empty());
    assert_eq!(
        read_old.lists.get(&IpAddr::from(FRIEND)),
        Some(&BTreeSet::from(["Friends".to_owned(), "Watch".to_owned()]))
    );
}

#[test]
fn names_each_bad_saved_list_by_its_place_in_the_order() {
    let with = |saved_lists: &str| {
        read(&format!(
            r#"{{"format":"sniffer-notebook","version":1,"labels":{{}},"notes":{{}},"lists":{{}},"saved_lists":{saved_lists}}}"#
        ))
    };
    assert_eq!(
        with(r#"{"name":"Friends","color":"blue"}"#),
        Err(ImportFailure::SavedListsNotOrdered)
    );
    let long_name = "a".repeat(LONGEST_LIST_NAME + 1);
    let cases = [
        (r#""Friends""#.to_owned(), SavedListProblem::NotObject),
        (r#"{"color":"blue"}"#.to_owned(), SavedListProblem::NotText),
        (
            r#"{"name":7,"color":"blue"}"#.to_owned(),
            SavedListProblem::NotText,
        ),
        (
            r#"{"name":" ","color":"blue"}"#.to_owned(),
            SavedListProblem::Empty,
        ),
        (
            format!(r#"{{"name":"{long_name}","color":"blue"}}"#),
            SavedListProblem::NameTooLong,
        ),
        (
            r#"{"name":"Crew"}"#.to_owned(),
            SavedListProblem::UnknownColor,
        ),
        (
            r#"{"name":"Crew","color":"teal"}"#.to_owned(),
            SavedListProblem::UnknownColor,
        ),
        (
            r#"{"name":"Friends","color":"red"}"#.to_owned(),
            SavedListProblem::Twice,
        ),
    ];
    for (second, problem) in cases {
        assert_eq!(
            with(&format!(
                r#"[{{"name":"Friends","color":"blue"}},{second}]"#
            )),
            Err(ImportFailure::SavedList { place: 1, problem }),
            "{second}"
        );
    }
    assert_eq!(
        with(&format!(
            r#"[{{"name":"{}","color":"green"}}]"#,
            "a".repeat(LONGEST_LIST_NAME)
        ))
        .map(|file| file.saved_lists),
        Ok(vec![saved(
            &"a".repeat(LONGEST_LIST_NAME),
            ListColor::Green
        )])
    );
}
