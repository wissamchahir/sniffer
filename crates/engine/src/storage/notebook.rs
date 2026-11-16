use std::collections::BTreeSet;
use std::net::IpAddr;

use crate::adapter::Choice;
use crate::alerts::AlertKind;
use crate::database::{Database, DatabaseError, DatabaseFailure, Row, Value};
use crate::hiding::{Outcome, Rule, RuleBook, RuleId, Step};
use crate::mirroring::Mirroring;
use crate::recording::LONGEST_LINE;
use crate::storage::notebook_file::{AddressList, Counts, ImportReport, NotebookFile};
use crate::watching::DeviceChoice;

mod notes;
mod peer_lists;
mod rules;
mod settings;

pub(crate) use notes::Notes;
pub(crate) use peer_lists::PeerLists;
pub(crate) use settings::Settings;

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

pub(crate) const TABLES: &[&str] = &["lists", "members", "peers", "rules", "settings"];
pub(crate) const LAYOUTS: &[&str] = &[LAYOUT_1, LAYOUT_2, LAYOUT_3, LAYOUT_4, LAYOUT_5];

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
        peer_lists::check_name(text)?;
        Ok(Self(text.to_owned()))
    }

    #[must_use]
    pub fn text(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stamped {
    pub text: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PeerNotes {
    pub label: Option<Stamped>,
    pub note: Option<Stamped>,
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
        list: String,
        peer: IpAddr,
    },
    RemoveFromList {
        list: String,
        peer: IpAddr,
    },
    Choose(Choice),
    ChooseDevice(DeviceChoice),
    ChooseMirroring(Mirroring),
    LineTarget(IpAddr),
    LookupsEnabled(bool),
    SetAlert {
        kind: AlertKind,
        is_enabled: bool,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EditError {
    EmptyListName,
    NotOnList,
    DuplicateRule,
    NoSuchRule,
    TooLong { kind: TextKind, longest: usize },
    RuleNotReturned,
    Failed(DatabaseFailure),
}

impl From<DatabaseError> for EditError {
    fn from(error: DatabaseError) -> Self {
        Self::Failed(error.failure().clone())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Change {
    Note(notes::Change),
    List(peer_lists::Change),
    AddedRule(Rule),
    ChangedRule(Rule),
    RemovedRule(RuleId),
    Chose(Choice),
    ChoseDevice(DeviceChoice),
    ChoseMirroring(Mirroring),
    ChoseTarget(IpAddr),
    SetLookups(bool),
    SetAlert { kind: AlertKind, is_enabled: bool },
}

pub(crate) struct Loaded {
    pub notes: Notes,
    pub lists: PeerLists,
    pub rules: RuleBook,
    pub settings: Settings,
    pub skipped: usize,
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
        skipped: notes_skipped + lists_skipped + rules_skipped + settings_skipped,
    })
}

pub(crate) fn apply(database: &Database, edit: &Edit) -> Result<Change, EditError> {
    database.transaction(|database| match edit {
        Edit::Label { peer, text } => {
            notes::write_label(database, *peer, text.as_ref().map(NonEmptyText::text))
                .map(Change::Note)
        }
        Edit::Note { peer, text } => {
            notes::write_note(database, *peer, text.as_ref().map(NonEmptyText::text))
                .map(Change::Note)
        }
        Edit::AddToList { list, peer } => peer_lists::add(database, list, *peer).map(Change::List),
        Edit::RemoveFromList { list, peer } => {
            peer_lists::remove(database, list, *peer).map(Change::List)
        }
        Edit::Choose(choice) => settings::choose(database, choice).map(Change::Chose),
        Edit::ChooseDevice(choice) => {
            settings::choose_device(database, *choice).map(Change::ChoseDevice)
        }
        Edit::ChooseMirroring(mirroring) => {
            settings::choose_mirroring(database, *mirroring).map(Change::ChoseMirroring)
        }
        Edit::LineTarget(target) => {
            settings::set_line_target(database, *target).map(Change::ChoseTarget)
        }
        Edit::LookupsEnabled(is_enabled) => {
            settings::set_lookups_enabled(database, *is_enabled).map(Change::SetLookups)
        }
        Edit::SetAlert { kind, is_enabled } => settings::set_alert(database, *kind, *is_enabled)
            .map(|(kind, is_enabled)| Change::SetAlert { kind, is_enabled }),
    })
}

pub(crate) struct Imported {
    pub report: ImportReport,
    pub changes: Vec<Change>,
}

pub(crate) fn import(
    database: &Database,
    file: &NotebookFile,
    is_replace: bool,
) -> Result<Imported, EditError> {
    database.transaction(|database| {
        let mut imported = Imported {
            report: ImportReport::default(),
            changes: Vec::new(),
        };
        for (peer, text) in &file.labels {
            match text_of(database, *peer, "label")? {
                None => {
                    let change = notes::write_label(database, *peer, Some(text))?;
                    imported.changes.push(Change::Note(change));
                    imported.report.labels.add();
                }
                Some(current) if is_replace && current != *text => {
                    let change = notes::write_label(database, *peer, Some(text))?;
                    imported.changes.push(Change::Note(change));
                    imported.report.labels.replace();
                }
                Some(_) => imported.report.labels.keep(),
            }
        }
        for (peer, text) in &file.notes {
            match text_of(database, *peer, "note")? {
                None => {
                    let change = notes::write_note(database, *peer, Some(text))?;
                    imported.changes.push(Change::Note(change));
                    imported.report.notes.add();
                }
                Some(current) if is_replace && current != *text => {
                    let change = notes::write_note(database, *peer, Some(text))?;
                    imported.changes.push(Change::Note(change));
                    imported.report.notes.replace();
                }
                Some(_) => imported.report.notes.keep(),
            }
        }
        for (peer, lists) in &file.lists {
            for list in lists {
                join(
                    database,
                    list,
                    *peer,
                    &mut imported.report.lists,
                    &mut imported.changes,
                )?;
            }
        }
        Ok(imported)
    })
}

pub(crate) struct Joined {
    pub counts: Counts,
    pub changes: Vec<Change>,
}

pub(crate) fn add_to_list(
    database: &Database,
    list: &ListName,
    addresses: &AddressList,
) -> Result<Joined, EditError> {
    database.transaction(|database| {
        let mut joined = Joined {
            counts: Counts::default(),
            changes: Vec::new(),
        };
        let peers: BTreeSet<IpAddr> = addresses.addresses().iter().copied().collect();
        for peer in peers {
            join(
                database,
                list.text(),
                peer,
                &mut joined.counts,
                &mut joined.changes,
            )?;
        }
        Ok(joined)
    })
}

fn join(
    database: &Database,
    list: &str,
    peer: IpAddr,
    counts: &mut Counts,
    changes: &mut Vec<Change>,
) -> Result<(), EditError> {
    if is_on_list(database, list, peer)? {
        counts.keep();
    } else {
        changes.push(Change::List(peer_lists::add(database, list, peer)?));
        counts.add();
    }
    Ok(())
}

fn text_of(
    database: &Database,
    peer: IpAddr,
    column: &str,
) -> Result<Option<String>, DatabaseError> {
    let address = peer.to_string();
    let sql = format!("SELECT {column} FROM peers WHERE address = ?");
    let mut found = None;
    database
        .prepare(&sql)?
        .rows(&[Value::Text(&address)], |row| {
            found = row.text(0)?;
            Ok(())
        })?;
    Ok(found.filter(|text| has_words(text)))
}

fn is_on_list(database: &Database, list: &str, peer: IpAddr) -> Result<bool, DatabaseError> {
    let address = peer.to_string();
    let mut found = false;
    database
        .prepare("SELECT 1 FROM members WHERE list = ? AND address = ?")?
        .rows(&[Value::Text(list), Value::Text(&address)], |_row| {
            found = true;
            Ok(())
        })?;
    Ok(found)
}

pub(crate) fn checked(
    text: Option<&str>,
    longest: usize,
    kind: TextKind,
) -> Result<Option<&str>, EditError> {
    match text {
        Some(text) if text.len() > longest => Err(EditError::TooLong { kind, longest }),
        other => Ok(other),
    }
}

pub(crate) struct Hidden {
    pub(crate) outcomes: Vec<Outcome>,
    pub(crate) changes: Vec<Change>,
}

pub(crate) fn hide(database: &Database, steps: Vec<Step>) -> Result<Hidden, EditError> {
    database.transaction(|database| {
        let mut hidden = Hidden {
            outcomes: Vec::with_capacity(steps.len()),
            changes: Vec::with_capacity(steps.len()),
        };
        for step in steps {
            let (outcome, change) = match step {
                Step::Keep(id) => (Outcome::AlreadyOn(id), None),
                Step::TurnOn(id) => {
                    let rule = rules::change(database, id, true)?;
                    (Outcome::TurnedOn(rule.id), Some(Change::ChangedRule(rule)))
                }
                Step::Add(target) => {
                    let rule = rules::add(database, &target)?;
                    (Outcome::Added(rule.id), Some(Change::AddedRule(rule)))
                }
            };
            hidden.outcomes.push(outcome);
            hidden.changes.extend(change);
        }
        Ok(hidden)
    })
}

pub(crate) fn change_rule(database: &Database, id: RuleId, is_on: bool) -> Result<Rule, EditError> {
    rules::change(database, id, is_on)
}

pub(crate) fn remove_rule(database: &Database, id: RuleId) -> Result<RuleId, EditError> {
    rules::remove(database, id)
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

fn read<T>(
    database: &Database,
    sql: &str,
    values: &[Value<'_>],
    mut parse: impl FnMut(&Row<'_>) -> Result<T, DatabaseError>,
) -> Result<Read<T>, DatabaseError> {
    let mut found = Read::new();
    database.prepare(sql)?.rows(values, |row| {
        match parse(row) {
            Ok(row) => found.rows.push(row),
            Err(_) => found.skipped += 1,
        }
        Ok(())
    })?;
    Ok(found)
}

#[cfg(test)]
mod tests;
