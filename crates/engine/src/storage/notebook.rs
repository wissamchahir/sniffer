mod merge;
mod notes;
mod peer_lists;
mod rules;
mod settings;
mod undo;

#[cfg(test)]
mod tests;

use std::collections::BTreeSet;
use std::net::IpAddr;

use crate::hiding::{Outcome, Rule, RuleBook, RuleId, Step};
use crate::recording::LONGEST_LINE;
use crate::storage::Stored;
use crate::storage::address_list::AddressList;
use crate::storage::database::{Database, DatabaseError, DatabaseFailure, Row, Value};
use crate::storage::notebook_file::{Counts, ImportMode, ImportReport, NotebookFile};

use self::merge::Noted;

pub(crate) use notes::Notes;
pub(crate) use peer_lists::PeerLists;
pub use peer_lists::{Attention, ListColor, Mark, SavedList};
pub(crate) use rules::{change as change_rule, remove as remove_rule};
pub use settings::SettingValue;
pub(crate) use settings::Settings;
pub(crate) use undo::{Undo, edit, undo};

const LAYOUT_1: &str = "
    CREATE TABLE peers(
        address INTEGER PRIMARY KEY,
        label TEXT,
        label_changed INTEGER,
        note TEXT,
        note_changed INTEGER
    ) STRICT;
    CREATE TABLE lists(name TEXT PRIMARY KEY) STRICT;
    CREATE TABLE members(
        list TEXT NOT NULL REFERENCES lists(name) ON DELETE CASCADE,
        address INTEGER NOT NULL,
        PRIMARY KEY(list, address)
    ) STRICT;
    CREATE TABLE rules(
        kind TEXT NOT NULL,
        value TEXT NOT NULL,
        note TEXT,
        is_on INTEGER NOT NULL,
        changed INTEGER NOT NULL,
        PRIMARY KEY(kind, value)
    ) STRICT;
    CREATE TABLE settings(name TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT;
";

const LAYOUT_2: &str = "
    CREATE TABLE rules_with_id(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        kind TEXT NOT NULL,
        value TEXT NOT NULL,
        note TEXT,
        is_on INTEGER NOT NULL,
        changed INTEGER NOT NULL,
        UNIQUE(kind, value)
    ) STRICT;
    INSERT INTO rules_with_id(kind, value, note, is_on, changed)
        SELECT kind, value, note, is_on, changed FROM rules ORDER BY rowid;
    UPDATE rules_with_id SET value = CASE value
        WHEN 'Local' THEN 'local'
        WHEN 'Game server' THEN 'game-server'
        WHEN 'VPN' THEN 'vpn'
        WHEN 'Satellite' THEN 'satellite'
        WHEN 'Hosting' THEN 'hosting'
        WHEN 'Mobile' THEN 'mobile'
        WHEN 'ISP' THEN 'isp'
        WHEN 'Unknown' THEN 'unknown'
        ELSE value
    END WHERE kind = 'type';
    DROP TABLE rules;
    ALTER TABLE rules_with_id RENAME TO rules;
";

const LAYOUT_3: &str = "ALTER TABLE rules DROP COLUMN changed;";

const LAYOUT_5: &str = "
    ALTER TABLE peers DROP COLUMN label_changed;
    ALTER TABLE peers DROP COLUMN note_changed;
";

const LAYOUT_4: &str = "
    CREATE TABLE peers_by_text(
        address TEXT PRIMARY KEY,
        label TEXT,
        label_changed INTEGER,
        note TEXT,
        note_changed INTEGER
    ) STRICT;
    INSERT INTO peers_by_text(address, label, label_changed, note, note_changed)
        SELECT printf('%d.%d.%d.%d', (address >> 24) & 255, (address >> 16) & 255, (address >> 8) & 255, address & 255), label, label_changed, note, note_changed FROM peers;
    DROP TABLE peers;
    ALTER TABLE peers_by_text RENAME TO peers;
    CREATE TABLE members_by_text(
        list TEXT NOT NULL REFERENCES lists(name) ON DELETE CASCADE,
        address TEXT NOT NULL,
        PRIMARY KEY(list, address)
    ) STRICT;
    INSERT INTO members_by_text(list, address)
        SELECT list, printf('%d.%d.%d.%d', (address >> 24) & 255, (address >> 16) & 255, (address >> 8) & 255, address & 255) FROM members;
    DROP TABLE members;
    ALTER TABLE members_by_text RENAME TO members;
";

const LAYOUT_6: &str = "
    ALTER TABLE lists ADD COLUMN place INTEGER NOT NULL DEFAULT 0;
    UPDATE lists SET place = (SELECT count(*) FROM lists AS earlier WHERE earlier.name < lists.name);
";

const LAYOUT_7: &str = "
    ALTER TABLE lists ADD COLUMN color TEXT NOT NULL DEFAULT 'blue';
    UPDATE lists SET color = CASE place % 6
        WHEN 0 THEN 'blue'
        WHEN 1 THEN 'amber'
        WHEN 2 THEN 'violet'
        WHEN 3 THEN 'red'
        WHEN 4 THEN 'green'
        ELSE 'pink'
    END;
";

const LAYOUT_8: &str = "
    ALTER TABLE lists ADD COLUMN is_muted INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE lists ADD COLUMN is_unseen INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE lists ADD COLUMN seen_through INTEGER;
";

pub(crate) const TABLES: &[&str] = &["lists", "members", "peers", "rules", "settings"];
pub(crate) const LAYOUTS: &[&str] = &[
    LAYOUT_1, LAYOUT_2, LAYOUT_3, LAYOUT_4, LAYOUT_5, LAYOUT_6, LAYOUT_7, LAYOUT_8,
];

pub const LONGEST_LABEL: usize = 256;
pub const LONGEST_NOTE: usize = LONGEST_LINE;
pub const LONGEST_LIST_NAME: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TextKind {
    Label,
    Note,
    ListName,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NonEmptyText(String);

impl NonEmptyText {
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        has_words(text).then(|| Self(text.to_owned()))
    }

    #[must_use]
    pub fn text(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListName(String);

impl ListName {
    pub fn parse(text: &str) -> Result<Self, EditError> {
        if !has_words(text) {
            return Err(EditError::EmptyListName);
        }
        within_longest(Some(text), LONGEST_LIST_NAME, TextKind::ListName)?;
        Ok(Self(text.to_owned()))
    }

    #[must_use]
    pub fn text(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PeerNotes {
    pub label: Option<String>,
    pub note: Option<String>,
    pub lists: BTreeSet<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Edit {
    Label {
        peer: IpAddr,
        text: Option<NonEmptyText>,
    },
    Note {
        peer: IpAddr,
        text: Option<NonEmptyText>,
    },
    AddToList {
        list: ListName,
        peers: BTreeSet<IpAddr>,
    },
    RemoveFromList {
        list: ListName,
        peers: BTreeSet<IpAddr>,
    },
    MakeList(ListName),
    MoveList {
        list: ListName,
        to: usize,
    },
    ColorList {
        list: ListName,
        color: ListColor,
    },
    RenameList {
        list: ListName,
        to: ListName,
    },
    DeleteList(ListName),
    MuteList {
        list: ListName,
        is_muted: bool,
    },
    MarkList {
        list: ListName,
        mark: Mark,
    },
    Set(Vec<SettingValue>),
}

impl From<SettingValue> for Edit {
    fn from(value: SettingValue) -> Self {
        Self::Set(vec![value])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EditError {
    EmptyListName,
    NotOnList,
    NoSuchList,
    ListExists,
    DuplicateRule,
    NoSuchRule,
    TooLong { kind: TextKind, longest: usize },
    RuleNotReturned,
    Failed(DatabaseFailure),
}

impl From<DatabaseError> for EditError {
    fn from(error: DatabaseError) -> Self {
        Self::Failed(error.into_failure())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Change {
    Note(notes::Change),
    List(peer_lists::Change),
    AddedRule(Rule),
    ChangedRule(Rule),
    RemovedRule(RuleId),
    Set(Vec<SettingValue>),
}

pub(crate) struct Loaded {
    pub notes: Notes,
    pub lists: PeerLists,
    pub rules: RuleBook,
    pub settings: Settings,
    pub skipped: usize,
}

pub(crate) struct Changed<T> {
    pub(crate) value: T,
    pub(crate) changes: Vec<Change>,
}

impl Changed<()> {
    pub(crate) fn one(change: Change) -> Self {
        Self {
            value: (),
            changes: vec![change],
        }
    }
}

struct Read<T> {
    rows: Vec<T>,
    skipped: usize,
}

impl<T> Read<T> {
    fn new() -> Self {
        Self {
            rows: Vec::new(),
            skipped: 0,
        }
    }
}

#[must_use]
pub fn has_words(text: &str) -> bool {
    !text.trim().is_empty()
}

pub(crate) fn load(database: &Database) -> Result<Loaded, DatabaseError> {
    let (notes, notes_skipped) = Notes::load(database)?;
    let (lists, lists_skipped) = PeerLists::load(database)?;
    let (rules, rules_skipped) = rules::load(database)?;
    let (settings, settings_skipped) = Settings::load(database)?;
    Ok(Loaded {
        notes,
        lists,
        rules,
        settings,
        skipped: [
            notes_skipped,
            lists_skipped,
            rules_skipped,
            settings_skipped,
        ]
        .into_iter()
        .sum(),
    })
}

pub(crate) fn write_noted(
    database: &Database,
    noted: Noted,
    peer: IpAddr,
    text: Option<&str>,
) -> Result<Change, EditError> {
    match noted {
        Noted::Label => notes::write_label(database, peer, text),
        Noted::Note => notes::write_note(database, peer, text),
    }
    .map(Change::Note)
}

#[cfg(test)]
pub(crate) fn apply(database: &Database, edit: &Edit) -> Result<Change, EditError> {
    database.transaction(|transaction_database| change(transaction_database, edit))
}

fn change(transaction_database: &Database, edit: &Edit) -> Result<Change, EditError> {
    match edit {
        Edit::Label { peer, text } => write_noted(
            transaction_database,
            Noted::Label,
            *peer,
            text.as_ref().map(NonEmptyText::text),
        ),
        Edit::Note { peer, text } => write_noted(
            transaction_database,
            Noted::Note,
            *peer,
            text.as_ref().map(NonEmptyText::text),
        ),
        Edit::AddToList { list, peers } => {
            peer_lists::add(transaction_database, list, peers).map(Change::List)
        }
        Edit::RemoveFromList { list, peers } => {
            peer_lists::remove(transaction_database, list, peers).map(Change::List)
        }
        Edit::MakeList(list) => peer_lists::make(transaction_database, list).map(Change::List),
        Edit::MoveList { list, to } => {
            peer_lists::place(transaction_database, list, *to).map(Change::List)
        }
        Edit::ColorList { list, color } => {
            peer_lists::color(transaction_database, list, *color).map(Change::List)
        }
        Edit::RenameList { list, to } => {
            peer_lists::rename(transaction_database, list, to).map(Change::List)
        }
        Edit::DeleteList(list) => peer_lists::delete(transaction_database, list).map(Change::List),
        Edit::MuteList { list, is_muted } => {
            peer_lists::mute(transaction_database, list, *is_muted).map(Change::List)
        }
        Edit::MarkList { list, mark } => {
            peer_lists::mark(transaction_database, list, *mark).map(Change::List)
        }
        Edit::Set(values) => settings::write(transaction_database, values).map(Change::Set),
    }
}

pub(crate) fn import(
    database: &Database,
    file: &NotebookFile,
    mode: ImportMode,
) -> Result<Changed<ImportReport>, EditError> {
    database.transaction(|transaction_database| {
        merge::import(transaction_database, file, mode)?.write(transaction_database)
    })
}

pub(crate) fn check_import(
    stored: &Stored,
    file: &NotebookFile,
    mode: ImportMode,
) -> Result<ImportReport, EditError> {
    Ok(merge::import(stored, file, mode)?.report)
}

pub(crate) fn check_add_to_list(
    stored: &Stored,
    list: &ListName,
    addresses: &AddressList,
) -> Result<Counts, DatabaseError> {
    Ok(merge::add_to_list(stored, list, addresses)?.report)
}

pub(crate) fn add_to_list(
    database: &Database,
    list: &ListName,
    addresses: &AddressList,
) -> Result<Changed<Counts>, EditError> {
    database.transaction(|transaction_database| {
        merge::add_to_list(transaction_database, list, addresses)?.write(transaction_database)
    })
}

pub(crate) fn within_longest(
    text: Option<&str>,
    longest: usize,
    kind: TextKind,
) -> Result<Option<&str>, EditError> {
    match text {
        Some(present_text) if present_text.len() > longest => {
            Err(EditError::TooLong { kind, longest })
        }
        other => Ok(other),
    }
}

pub(crate) fn hide(
    database: &Database,
    steps: Vec<Step>,
) -> Result<Changed<Vec<Outcome>>, EditError> {
    database.transaction(|transaction_database| {
        let mut hidden = Changed {
            value: Vec::with_capacity(steps.len()),
            changes: Vec::with_capacity(steps.len()),
        };
        for step in steps {
            let (outcome, change) = match step {
                Step::Keep(id) => (Outcome::AlreadyOn(id), None),
                Step::TurnOn(id) => {
                    let rule = rules::change(transaction_database, id, true)?;
                    (Outcome::TurnedOn(rule.id), Some(Change::ChangedRule(rule)))
                }
                Step::Add(target) => {
                    let rule = rules::add(transaction_database, &target)?;
                    (Outcome::Added(rule.id), Some(Change::AddedRule(rule)))
                }
            };
            hidden.value.push(outcome);
            hidden.changes.extend(change);
        }
        Ok(hidden)
    })
}

fn read<T>(
    database: &Database,
    sql: &str,
    values: &[Value<'_>],
    mut parse: impl FnMut(&Row<'_>) -> Result<T, DatabaseError>,
) -> Result<Read<T>, DatabaseError> {
    let mut found = Read::new();
    database.prepare(sql)?.rows(values, |row| {
        match parse(row) {
            Ok(read_row) => found.rows.push(read_row),
            Err(_) => found.skipped = found.skipped.saturating_add(1),
        }
        Ok(())
    })?;
    Ok(found)
}
