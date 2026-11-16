#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::net::IpAddr;

use crate::json::{self, Json};
use crate::message::Message;
use crate::peers::PEER_LIMIT;

use super::files::FileFailure;
use super::notebook::{LONGEST_LABEL, LONGEST_LIST_NAME, LONGEST_NOTE, has_words};
use super::reply::Problem;

pub const FORMAT: &str = "sniffer-notebook";
pub const VERSION: u32 = 1;
pub const LONGEST_FILE: usize = 0x0400_0000;
pub const MOST_ADDRESSES: usize = PEER_LIMIT;

const FORMAT_KEY: &str = "format";
const VERSION_KEY: &str = "version";
const LONGEST_ADDRESS_LINE: usize = 64;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NotebookFile {
    pub labels: BTreeMap<IpAddr, String>,
    pub notes: BTreeMap<IpAddr, String>,
    pub lists: BTreeMap<IpAddr, BTreeSet<String>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Export {
    text: String,
    contents: Contents,
}

impl Export {
    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }

    #[must_use]
    pub fn contents(&self) -> Contents {
        self.contents
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Contents {
    pub labels: usize,
    pub notes: usize,
    pub lists: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExportFailure {
    Notebook(Problem),
    Refused(ImportFailure),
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
    #[must_use]
    pub fn name(self) -> crate::StaticText<'static> {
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
        found: Option<Message>,
    },
    WrongVersion,
    Newer {
        found: Message,
        known: u32,
    },
    Entry {
        address: Message,
        problem: EntryProblem,
    },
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
        let name = root.member(FORMAT_KEY).and_then(Json::text);
        if name != Some(FORMAT) {
            return Err(ImportFailure::WrongFormat {
                found: name.map(Message::new),
            });
        }
        let version = match root.member(VERSION_KEY) {
            Some(Json::Number(number)) => *number,
            _ => return Err(ImportFailure::WrongVersion),
        };
        let is_whole = version.fract() == 0.0_f64;
        if !is_whole || version < 1.0_f64 {
            return Err(ImportFailure::WrongVersion);
        }
        if version > f64::from(VERSION) {
            return Err(ImportFailure::Newer {
                found: Message::new(version.to_string()),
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
                let list_name = item
                    .text()
                    .ok_or_else(|| entry(address, EntryProblem::NotText(Section::Lists)))?;
                if !has_words(list_name) {
                    return Err(entry(address, EntryProblem::Empty(Section::Lists)));
                }
                if list_name.len() > LONGEST_LIST_NAME {
                    return Err(entry(address, EntryProblem::ListNameTooLong));
                }
                names.insert(list_name.to_owned());
            }
            if !names.is_empty() {
                file.lists.insert(peer, names);
            }
        }
        Ok(file)
    }

    pub(crate) fn export(&self) -> Result<Export, ImportFailure> {
        let text = self.write();
        if text.len() > LONGEST_FILE {
            return Err(ImportFailure::TooBig {
                longest: LONGEST_FILE,
            });
        }
        let written = Self::parse(text.as_bytes())?;
        let contents = Contents {
            labels: written.labels.len(),
            notes: written.notes.len(),
            lists: written
                .lists
                .values()
                .fold(0_usize, |total, names| total.saturating_add(names.len())),
        };
        Ok(Export { text, contents })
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
            (FORMAT_KEY.to_owned(), Json::Text(FORMAT.to_owned())),
            (VERSION_KEY.to_owned(), Json::Number(f64::from(VERSION))),
            (Section::Labels.name().to_owned(), labels),
            (Section::Notes.name().to_owned(), notes),
            (Section::Lists.name().to_owned(), lists),
        ]);
        format!("{}\n", json::print(&root))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressList {
    addresses: Vec<IpAddr>,
    refused_lines: Vec<usize>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AddressListFailure {
    TooBig { longest: usize },
    Unreadable(FileFailure),
    NotText,
    Line { number: usize },
    TooMany { most: usize },
}

impl AddressList {
    pub fn read(reader: impl Read) -> Result<Self, AddressListFailure> {
        Self::scan(reader, false)
    }

    pub fn check(reader: impl Read) -> Result<Self, AddressListFailure> {
        Self::scan(reader, true)
    }

    fn scan(reader: impl Read, is_checking: bool) -> Result<Self, AddressListFailure> {
        let bytes = bounded(reader, LONGEST_FILE).map_err(|problem| match problem {
            ReadProblem::TooBig => AddressListFailure::TooBig {
                longest: LONGEST_FILE,
            },
            ReadProblem::Unreadable(error) => AddressListFailure::Unreadable(error),
        })?;
        let text = String::from_utf8(bytes)
            .ok()
            .ok_or(AddressListFailure::NotText)?;
        let unmarked_text = text.strip_prefix('\u{feff}').unwrap_or(&text);
        let mut addresses = Vec::new();
        let mut refused_lines = Vec::new();
        for (position, line) in unmarked_text.lines().enumerate() {
            let number = position.saturating_add(1);
            let trimmed_line = line.trim();
            if trimmed_line.is_empty() {
                continue;
            }
            let Some(peer) = (trimmed_line.len() <= LONGEST_ADDRESS_LINE)
                .then(|| trimmed_line.parse().ok())
                .flatten()
            else {
                if is_checking {
                    refused_lines.push(number);
                    continue;
                }
                return Err(AddressListFailure::Line { number });
            };
            if addresses.len() >= MOST_ADDRESSES {
                return Err(AddressListFailure::TooMany {
                    most: MOST_ADDRESSES,
                });
            }
            addresses.push(peer);
        }
        Ok(Self {
            addresses,
            refused_lines,
        })
    }

    #[must_use]
    pub fn addresses(&self) -> &[IpAddr] {
        &self.addresses
    }

    #[must_use]
    pub fn refused_lines(&self) -> &[usize] {
        &self.refused_lines
    }
}

fn members(root: &Json, section: Section) -> Result<&[(String, Json)], ImportFailure> {
    match root.member(section.name()) {
        None => Err(ImportFailure::Missing(section)),
        Some(Json::Object(members)) => Ok(members),
        Some(_) => Err(ImportFailure::NotObject(section)),
    }
}

fn address_of(address: &str) -> Result<IpAddr, ImportFailure> {
    address
        .parse()
        .ok()
        .ok_or_else(|| entry(address, EntryProblem::NotAnAddress))
}

fn entry(address: &str, problem: EntryProblem) -> ImportFailure {
    ImportFailure::Entry {
        address: Message::new(address),
        problem,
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
