use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::Read;
use std::net::IpAddr;

use crate::json::{self, Json};
use crate::peers::PEER_LIMIT;

use super::files::FileFailure;
use super::notebook::{LONGEST_LABEL, LONGEST_LIST_NAME, LONGEST_NOTE, has_words};

pub(crate) const FORMAT: &str = "sniffer-notebook";
pub(crate) const VERSION: u32 = 1;
pub const LONGEST_FILE: usize = 67_108_864;
pub(crate) const MOST_ADDRESSES: usize = PEER_LIMIT;

const LONGEST_ADDRESS_LINE: usize = 64;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NotebookFile {
    pub labels: BTreeMap<IpAddr, String>,
    pub notes: BTreeMap<IpAddr, String>,
    pub lists: BTreeMap<IpAddr, BTreeSet<String>>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub added: usize,
    pub kept: usize,
    pub replaced: usize,
}

impl Counts {
    pub(crate) fn add(&mut self) {
        self.added = self.added.saturating_add(1);
    }

    pub(crate) fn keep(&mut self) {
        self.kept = self.kept.saturating_add(1);
    }

    pub(crate) fn replace(&mut self) {
        self.replaced = self.replaced.saturating_add(1);
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ImportReport {
    pub labels: Counts,
    pub notes: Counts,
    pub lists: Counts,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Section {
    Labels,
    Notes,
    Lists,
}

impl Section {
    fn of(self) -> crate::StaticText<'static> {
        match self {
            Self::Labels => "labels",
            Self::Notes => "notes",
            Self::Lists => "lists",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryProblem {
    NotAnAddress,
    NotText(Section),
    NotLists,
    Empty(Section),
    LabelTooLong,
    NoteTooLong,
    ListNameTooLong,
}

impl fmt::Display for EntryProblem {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAnAddress => formatter.write_str("isn't an IPv4 or IPv6 address"),
            Self::NotText(Section::Labels) => formatter.write_str("has a label that isn't text"),
            Self::NotText(Section::Notes) => formatter.write_str("has a note that isn't text"),
            Self::NotText(Section::Lists) => formatter.write_str("has a list name that isn't text"),
            Self::NotLists => formatter.write_str("doesn't hold a list of list names"),
            Self::Empty(Section::Labels) => formatter.write_str("has an empty label"),
            Self::Empty(Section::Notes) => formatter.write_str("has an empty note"),
            Self::Empty(Section::Lists) => formatter.write_str("has an empty list name"),
            Self::LabelTooLong => {
                write!(formatter, "has a label longer than {LONGEST_LABEL} bytes")
            }
            Self::NoteTooLong => write!(formatter, "has a note longer than {LONGEST_NOTE} bytes"),
            Self::ListNameTooLong => write!(
                formatter,
                "has a list name longer than {LONGEST_LIST_NAME} bytes"
            ),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ImportFailure {
    TooBig {
        longest: usize,
    },
    Unreadable(FileFailure),
    NotJson,
    Missing(Section),
    NotObject(Section),
    WrongFormat {
        found: Option<String>,
    },
    WrongVersion,
    Newer {
        found: String,
        known: u32,
    },
    Entry {
        address: String,
        problem: EntryProblem,
    },
}

impl fmt::Display for ImportFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooBig { longest } => {
                write!(formatter, "it is larger than {longest} bytes")
            }
            Self::Unreadable(error) => write!(formatter, "it couldn't be read: {error}"),
            Self::NotJson => formatter.write_str("it isn't JSON"),
            Self::Missing(section) => write!(formatter, "it has no {}", section.of()),
            Self::NotObject(section) => write!(
                formatter,
                "its {} aren't an object keyed by address",
                section.of()
            ),
            Self::WrongFormat { found: Some(found) } => {
                write!(formatter, "it names the format {found}, not {FORMAT}")
            }
            Self::WrongFormat { found: None } => {
                write!(formatter, "it has no format name")
            }
            Self::WrongVersion => write!(formatter, "its version isn't the number {VERSION}"),
            Self::Newer { found, known } => {
                write!(formatter, "its version {found} is newer than {known}")
            }
            Self::Entry { address, problem } => write!(formatter, "entry {address} {problem}"),
        }
    }
}

enum ReadProblem {
    TooBig,
    Unreadable(FileFailure),
}

impl NotebookFile {
    pub fn read(mut reader: impl Read) -> Result<Self, ImportFailure> {
        let mut bytes = Vec::new();
        reader
            .read_to_end(&mut bytes)
            .map_err(|error| ImportFailure::Unreadable(FileFailure::from(error)))?;
        Self::parse(&bytes)
    }

    pub fn read_limited(reader: impl Read) -> Result<Self, ImportFailure> {
        let bytes = bounded(reader, LONGEST_FILE).map_err(|problem| match problem {
            ReadProblem::TooBig => ImportFailure::TooBig {
                longest: LONGEST_FILE,
            },
            ReadProblem::Unreadable(error) => ImportFailure::Unreadable(error),
        })?;
        Self::parse(&bytes)
    }

    fn parse(bytes: &[u8]) -> Result<Self, ImportFailure> {
        let root = json::parse(bytes).ok_or(ImportFailure::NotJson)?;
        let name = root.member("format").and_then(Json::text);
        if name != Some(FORMAT) {
            return Err(ImportFailure::WrongFormat {
                found: name.map(str::to_owned),
            });
        }
        let version = match root.member("version") {
            Some(Json::Number(number)) => *number,
            _ => return Err(ImportFailure::WrongVersion),
        };
        let is_whole = version.fract() == 0.0;
        if !is_whole || version < 1.0 {
            return Err(ImportFailure::WrongVersion);
        }
        if version > f64::from(VERSION) {
            return Err(ImportFailure::Newer {
                found: version.to_string(),
                known: VERSION,
            });
        }
        let mut file = Self::default();
        for (address, given) in members(&root, Section::Labels)? {
            let peer = address_of(address)?;
            let text = given
                .text()
                .ok_or_else(|| entry(address, EntryProblem::NotText(Section::Labels)))?;
            if !has_words(text) {
                return Err(entry(address, EntryProblem::Empty(Section::Labels)));
            }
            if text.len() > LONGEST_LABEL {
                return Err(entry(address, EntryProblem::LabelTooLong));
            }
            file.labels.insert(peer, text.to_owned());
        }
        for (address, given) in members(&root, Section::Notes)? {
            let peer = address_of(address)?;
            let text = given
                .text()
                .ok_or_else(|| entry(address, EntryProblem::NotText(Section::Notes)))?;
            if !has_words(text) {
                return Err(entry(address, EntryProblem::Empty(Section::Notes)));
            }
            if text.len() > LONGEST_NOTE {
                return Err(entry(address, EntryProblem::NoteTooLong));
            }
            file.notes.insert(peer, text.to_owned());
        }
        for (address, given) in members(&root, Section::Lists)? {
            let peer = address_of(address)?;
            let Json::List(items) = given else {
                return Err(entry(address, EntryProblem::NotLists));
            };
            let mut names = BTreeSet::new();
            for item in items {
                let name = item
                    .text()
                    .ok_or_else(|| entry(address, EntryProblem::NotText(Section::Lists)))?;
                if !has_words(name) {
                    return Err(entry(address, EntryProblem::Empty(Section::Lists)));
                }
                if name.len() > LONGEST_LIST_NAME {
                    return Err(entry(address, EntryProblem::ListNameTooLong));
                }
                names.insert(name.to_owned());
            }
            if !names.is_empty() {
                file.lists.insert(peer, names);
            }
        }
        Ok(file)
    }

    #[must_use]
    pub fn write(&self) -> String {
        let labels = Json::Object(
            self.labels
                .iter()
                .map(|(peer, text)| (peer.to_string(), Json::Text(text.clone())))
                .collect(),
        );
        let notes = Json::Object(
            self.notes
                .iter()
                .map(|(peer, text)| (peer.to_string(), Json::Text(text.clone())))
                .collect(),
        );
        let lists = Json::Object(
            self.lists
                .iter()
                .map(|(peer, names)| {
                    (
                        peer.to_string(),
                        Json::List(names.iter().cloned().map(Json::Text).collect()),
                    )
                })
                .collect(),
        );
        let root = Json::Object(vec![
            ("format".to_owned(), Json::Text(FORMAT.to_owned())),
            ("version".to_owned(), Json::Number(f64::from(VERSION))),
            ("labels".to_owned(), labels),
            ("notes".to_owned(), notes),
            ("lists".to_owned(), lists),
        ]);
        format!("{}\n", json::print(&root))
    }
}

fn members(root: &Json, section: Section) -> Result<&[(String, Json)], ImportFailure> {
    match root.member(section.of()) {
        None => Err(ImportFailure::Missing(section)),
        Some(Json::Object(members)) => Ok(members),
        Some(_) => Err(ImportFailure::NotObject(section)),
    }
}

fn address_of(address: &str) -> Result<IpAddr, ImportFailure> {
    address
        .parse()
        .map_err(|_| entry(address, EntryProblem::NotAnAddress))
}

fn entry(address: &str, problem: EntryProblem) -> ImportFailure {
    ImportFailure::Entry {
        address: address.to_owned(),
        problem,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressList(Vec<IpAddr>);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AddressListFailure {
    TooBig { longest: usize },
    Unreadable(FileFailure),
    NotText,
    Line { number: usize },
    TooMany { most: usize },
}

impl fmt::Display for AddressListFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooBig { longest } => {
                write!(formatter, "it is larger than {longest} bytes")
            }
            Self::Unreadable(error) => write!(formatter, "it couldn't be read: {error}"),
            Self::NotText => formatter.write_str("it isn't UTF-8 text"),
            Self::Line { number } => {
                write!(formatter, "line {number} isn't an IPv4 or IPv6 address")
            }
            Self::TooMany { most } => write!(formatter, "it holds more than {most} addresses"),
        }
    }
}

impl AddressList {
    pub fn read(reader: impl Read) -> Result<Self, AddressListFailure> {
        let bytes = bounded(reader, LONGEST_FILE).map_err(|problem| match problem {
            ReadProblem::TooBig => AddressListFailure::TooBig {
                longest: LONGEST_FILE,
            },
            ReadProblem::Unreadable(error) => AddressListFailure::Unreadable(error),
        })?;
        let text = String::from_utf8(bytes).map_err(|_| AddressListFailure::NotText)?;
        let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
        let mut addresses = Vec::new();
        for (position, line) in text.lines().enumerate() {
            let number = position.saturating_add(1);
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            if line.len() > LONGEST_ADDRESS_LINE {
                return Err(AddressListFailure::Line { number });
            }
            let peer = line
                .parse()
                .map_err(|_| AddressListFailure::Line { number })?;
            if addresses.len() >= MOST_ADDRESSES {
                return Err(AddressListFailure::TooMany {
                    most: MOST_ADDRESSES,
                });
            }
            addresses.push(peer);
        }
        Ok(Self(addresses))
    }

    #[must_use]
    pub fn addresses(&self) -> &[IpAddr] {
        &self.0
    }
}

fn bounded(reader: impl Read, longest: usize) -> Result<Vec<u8>, ReadProblem> {
    let limit = u64::try_from(longest).unwrap_or(u64::MAX).saturating_add(1);
    let mut bytes = Vec::new();
    reader
        .take(limit)
        .read_to_end(&mut bytes)
        .map_err(|error| ReadProblem::Unreadable(FileFailure::from(error)))?;
    if bytes.len() > longest {
        Err(ReadProblem::TooBig)
    } else {
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fmt::Write as _;
    use std::io::{self, Cursor, ErrorKind, Read as _, repeat};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::{
        AddressList, AddressListFailure, EntryProblem, FileFailure, ImportFailure, LONGEST_FILE,
        LONGEST_LABEL, LONGEST_LIST_NAME, LONGEST_NOTE, MOST_ADDRESSES, NotebookFile, Section,
    };

    struct Broken;

    impl io::Read for Broken {
        fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::from(ErrorKind::Other))
        }
    }

    const FRIEND: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 7);
    const FRIEND6: Ipv6Addr = Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888);

    fn file() -> NotebookFile {
        NotebookFile {
            labels: BTreeMap::from([
                (
                    IpAddr::from(FRIEND),
                    "Friend \"from\" GTA\\heist".to_owned(),
                ),
                (
                    IpAddr::from(FRIEND6),
                    "Tab\tNewline\nReturn\rCafé".to_owned(),
                ),
            ]),
            notes: BTreeMap::from([(IpAddr::from(FRIEND), "Met in a heist, at 03:00.".to_owned())]),
            lists: BTreeMap::from([(
                IpAddr::from(FRIEND),
                BTreeSet::from(["Friends".to_owned(), "Watch".to_owned()]),
            )]),
        }
    }

    fn read(text: &str) -> Result<NotebookFile, ImportFailure> {
        NotebookFile::read(Cursor::new(text))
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
            NotebookFile::read(Cursor::new(written.into_bytes())).map(|file| file.notes.len()),
            Ok(4_097)
        );
    }

    #[test]
    fn reads_back_a_file_with_ipv4_ipv6_and_text_that_needs_escaping() {
        let original = file();
        let text = original.write();
        assert!(text.starts_with(
            r#"{"format":"sniffer-notebook","version":1,"labels":{"203.0.113.7":"Friend \"from\" GTA\\heist","2001:4860:4860::8888":"Tab\u0009Newline\u000aReturn\u000dCafé"},"notes":{"203.0.113.7":"Met in a heist, at 03:00."},"lists":{"203.0.113.7":["Friends","Watch"]}}"#
        ));
        assert!(text.ends_with('\n'));
        assert_eq!(read(&text), Ok(original));
    }

    #[test]
    fn holds_only_the_format_the_version_and_the_three_sections() {
        let text = file().write();
        let root = crate::json::parse(text.as_bytes()).expect("it parses");
        let names: Vec<&str> = root
            .members()
            .iter()
            .map(|(name, _)| name.as_str())
            .collect();
        assert_eq!(names, ["format", "version", "labels", "notes", "lists"]);
        assert!(!text.contains("adapter"));
        assert!(!text.contains("rule"));
    }

    #[test]
    fn refuses_a_wrong_format_a_wrong_version_and_a_newer_one() {
        assert_eq!(
            read(r#"{"format":"other","version":1,"labels":{},"notes":{},"lists":{}}"#),
            Err(ImportFailure::WrongFormat {
                found: Some("other".to_owned())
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
                found: "2".to_owned(),
                known: 1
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
                    address: address.to_owned(),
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
        assert_eq!(
            ImportFailure::Entry {
                address: "203.0.113.7".to_owned(),
                problem: EntryProblem::LabelTooLong
            }
            .to_string(),
            "entry 203.0.113.7 has a label longer than 256 bytes"
        );
    }

    #[test]
    fn says_each_refusal_in_words() {
        let read_error = FileFailure::from(io::Error::from(ErrorKind::Other));
        let failures = [
            (
                ImportFailure::TooBig {
                    longest: LONGEST_FILE,
                },
                format!("it is larger than {LONGEST_FILE} bytes"),
            ),
            (
                ImportFailure::Unreadable(read_error.clone()),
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
                    found: Some("other".to_owned()),
                },
                "it names the format other, not sniffer-notebook".to_owned(),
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
                    found: "2".to_owned(),
                    known: 1,
                },
                "its version 2 is newer than 1".to_owned(),
            ),
        ];
        for (failure, sentence) in failures {
            assert_eq!(failure.to_string(), sentence);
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
                ImportFailure::Entry {
                    address: "203.0.113.7".to_owned(),
                    problem
                }
                .to_string(),
                format!("entry 203.0.113.7 {sentence}")
            );
        }
    }

    #[test]
    fn says_why_an_address_list_is_refused() {
        let read_error = FileFailure::from(io::Error::from(ErrorKind::Other));
        let list_failures = [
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
        for (failure, sentence) in list_failures {
            assert_eq!(failure.to_string(), sentence);
        }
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
            NotebookFile::read(Broken),
            Err(ImportFailure::Unreadable(FileFailure::from(
                io::Error::from(ErrorKind::Other)
            )))
        );
        assert_eq!(
            AddressList::read(Broken),
            Err(AddressListFailure::Unreadable(FileFailure::from(
                io::Error::from(ErrorKind::Other)
            )))
        );
        let label = format!(r#"{{"203.0.113.7":"{}"}}"#, "a".repeat(LONGEST_LABEL));
        assert!(read(&document(Section::Labels, &label)).is_ok());
        let note = format!(r#"{{"203.0.113.7":"{}"}}"#, "a".repeat(LONGEST_NOTE));
        assert!(read(&document(Section::Notes, &note)).is_ok());
    }

    #[test]
    fn reads_a_plain_list_and_names_the_bad_line() {
        let text = "203.0.113.7\r\n\n  \n2001:4860:4860::8888\n";
        let list = AddressList::read(Cursor::new(text)).expect("the list reads");
        assert_eq!(
            list.addresses(),
            [IpAddr::from(FRIEND), IpAddr::from(FRIEND6)]
        );
        assert_eq!(
            AddressList::read(Cursor::new("203.0.113.7\nnot-an-address\n")),
            Err(AddressListFailure::Line { number: 2 })
        );
        assert_eq!(
            AddressList::read(Cursor::new(&format!("{}\n", "a".repeat(100)))),
            Err(AddressListFailure::Line { number: 1 })
        );
        assert_eq!(
            AddressList::read(&b"203.0.113.7\n\xff"[..]),
            Err(AddressListFailure::NotText)
        );
    }

    #[test]
    fn reads_a_list_that_starts_with_a_byte_order_mark() {
        let list = AddressList::read(Cursor::new("\u{feff}203.0.113.7\n")).expect("the list reads");
        assert_eq!(list.addresses(), [IpAddr::from(FRIEND)]);
    }

    #[test]
    fn measurements_names_the_longest_address_line() {
        assert_eq!(
            crate::test_support::measurement("An address line in a plain text list"),
            Some(
                u64::try_from(super::LONGEST_ADDRESS_LINE)
                    .expect("the longest address line fits a u64")
            )
        );
    }

    #[test]
    fn refuses_more_addresses_than_a_capture_keeps() {
        let mut text = String::new();
        for index in 0..=MOST_ADDRESSES {
            let third = u8::try_from(index / 256).expect("a third byte");
            let fourth = u8::try_from(index % 256).expect("a fourth byte");
            let _ = writeln!(text, "10.0.{third}.{fourth}");
        }
        assert_eq!(
            AddressList::read(Cursor::new(text)),
            Err(AddressListFailure::TooMany {
                most: MOST_ADDRESSES
            })
        );
        let oversized = repeat(b'a').take(u64::try_from(LONGEST_FILE).expect("fits") + 1);
        assert_eq!(
            AddressList::read(oversized),
            Err(AddressListFailure::TooBig {
                longest: LONGEST_FILE
            })
        );
    }
}
