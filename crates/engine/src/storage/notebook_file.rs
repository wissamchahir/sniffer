#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::net::IpAddr;

use crate::json::{self, Json};
use crate::message::Message;
use crate::peers::PEER_LIMIT;

use super::files::FileFailure;
use super::notebook::{
    LONGEST_LABEL, LONGEST_LIST_NAME, LONGEST_NOTE, ListColor, ListName, SavedList, has_words,
};
use super::reply::Problem;

pub const FORMAT: &str = "sniffer-notebook";
pub const VERSION: u32 = 1;
pub const LONGEST_FILE: usize = 0x0400_0000;
pub const MOST_ADDRESSES: usize = PEER_LIMIT;

const FORMAT_KEY: &str = "format";
const VERSION_KEY: &str = "version";
const SAVED_LISTS_KEY: &str = "saved_lists";
const NAME_KEY: &str = "name";
const COLOR_KEY: &str = "color";

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NotebookFile {
    pub labels: BTreeMap<IpAddr, String>,
    pub notes: BTreeMap<IpAddr, String>,
    pub lists: BTreeMap<IpAddr, BTreeSet<String>>,
    pub saved_lists: Vec<SavedList>,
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
    pub saved_lists: usize,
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
    pub saved_lists: Counts,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportMode {
    KeepExisting,
    Replace,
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SavedListProblem {
    NotObject,
    NotText,
    Empty,
    NameTooLong,
    UnknownColor,
    Twice,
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
    SavedListsNotOrdered,
    SavedList {
        place: usize,
        problem: SavedListProblem,
    },
}

#[derive(Debug)]
pub enum ReadProblem {
    TooBig,
    Unreadable(FileFailure),
}

impl NotebookFile {
    pub fn read_limited(reader: impl Read) -> Result<Self, ImportFailure> {
        let bytes = read_bounded(reader).map_err(|problem| match problem {
            ReadProblem::TooBig => ImportFailure::TooBig {
                longest: LONGEST_FILE,
            },
            ReadProblem::Unreadable(error) => ImportFailure::Unreadable(error),
        })?;
        Self::parse(&bytes)
    }

    fn parse(bytes: &[u8]) -> Result<Self, ImportFailure> {
        let root = json::parse(bytes).ok_or(ImportFailure::NotJson)?;
        check_header(&root)?;
        Ok(Self {
            labels: texts_of(
                &root,
                Section::Labels,
                LONGEST_LABEL,
                EntryProblem::LabelTooLong,
            )?,
            notes: texts_of(
                &root,
                Section::Notes,
                LONGEST_NOTE,
                EntryProblem::NoteTooLong,
            )?,
            lists: lists_of(&root)?,
            saved_lists: saved_lists_of(&root)?,
        })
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
            saved_lists: written.saved_lists.len(),
        };
        Ok(Export { text, contents })
    }

    #[must_use]
    pub fn write(&self) -> String {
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
            (Section::Labels.name().to_owned(), texts_json(&self.labels)),
            (Section::Notes.name().to_owned(), texts_json(&self.notes)),
            (Section::Lists.name().to_owned(), lists),
            (
                SAVED_LISTS_KEY.to_owned(),
                saved_lists_json(&self.saved_lists),
            ),
        ]);
        format!("{}\n", json::print(&root))
    }
}

fn texts_json(texts: &BTreeMap<IpAddr, String>) -> Json {
    Json::Object(
        texts
            .iter()
            .map(|(peer, text)| (peer.to_string(), Json::Text(text.clone())))
            .collect(),
    )
}

fn saved_lists_json(saved_lists: &[SavedList]) -> Json {
    Json::List(
        saved_lists
            .iter()
            .map(|saved| {
                Json::Object(vec![
                    (
                        NAME_KEY.to_owned(),
                        Json::Text(saved.name.text().to_owned()),
                    ),
                    (
                        COLOR_KEY.to_owned(),
                        Json::Text(saved.color.word().to_owned()),
                    ),
                ])
            })
            .collect(),
    )
}

fn check_header(root: &Json) -> Result<(), ImportFailure> {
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
    Ok(())
}

fn texts_of(
    root: &Json,
    section: Section,
    longest: usize,
    too_long: EntryProblem,
) -> Result<BTreeMap<IpAddr, String>, ImportFailure> {
    let mut texts = BTreeMap::new();
    for (address, given) in members(root, section)? {
        let peer = address_of(address)?;
        let text = given
            .text()
            .ok_or_else(|| entry(address, EntryProblem::NotText(section)))?;
        if !has_words(text) {
            return Err(entry(address, EntryProblem::Empty(section)));
        }
        if text.len() > longest {
            return Err(entry(address, too_long));
        }
        texts.insert(peer, text.to_owned());
    }
    Ok(texts)
}

fn lists_of(root: &Json) -> Result<BTreeMap<IpAddr, BTreeSet<String>>, ImportFailure> {
    let mut lists = BTreeMap::new();
    for (address, given) in members(root, Section::Lists)? {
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
            lists.insert(peer, names);
        }
    }
    Ok(lists)
}

fn saved_lists_of(root: &Json) -> Result<Vec<SavedList>, ImportFailure> {
    let items = match root.member(SAVED_LISTS_KEY) {
        None => return Ok(Vec::new()),
        Some(Json::List(items)) => items,
        Some(_) => return Err(ImportFailure::SavedListsNotOrdered),
    };
    let mut saved_lists: Vec<SavedList> = Vec::new();
    for (place, item) in items.iter().enumerate() {
        let refused = |problem| ImportFailure::SavedList { place, problem };
        if !matches!(item, Json::Object(_)) {
            return Err(refused(SavedListProblem::NotObject));
        }
        let text = item
            .member(NAME_KEY)
            .and_then(Json::text)
            .ok_or_else(|| refused(SavedListProblem::NotText))?;
        if !has_words(text) {
            return Err(refused(SavedListProblem::Empty));
        }
        let name =
            ListName::parse(text).map_err(|_error| refused(SavedListProblem::NameTooLong))?;
        let color = item
            .member(COLOR_KEY)
            .and_then(Json::text)
            .and_then(ListColor::parse)
            .ok_or_else(|| refused(SavedListProblem::UnknownColor))?;
        if saved_lists.iter().any(|saved| saved.name == name) {
            return Err(refused(SavedListProblem::Twice));
        }
        saved_lists.push(SavedList { name, color });
    }
    Ok(saved_lists)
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

pub fn read_bounded(reader: impl Read) -> Result<Vec<u8>, ReadProblem> {
    let limit = u64::try_from(LONGEST_FILE)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut bytes = Vec::new();
    reader
        .take(limit)
        .read_to_end(&mut bytes)
        .map_err(|error| ReadProblem::Unreadable(FileFailure::from(error)))?;
    if bytes.len() > LONGEST_FILE {
        Err(ReadProblem::TooBig)
    } else {
        Ok(bytes)
    }
}
