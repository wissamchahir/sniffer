use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::time::{Duration, SystemTime};

use crate::storage::columns::{address, saturating};
use crate::storage::database::{Database, DatabaseError, DatabaseRefusal, Value};

use crate::VariantArray;

use super::{EditError, ListName, read};

#[derive(Clone, Copy, Debug, PartialEq, Eq, VariantArray)]
pub enum ListColor {
    Blue,
    Amber,
    Violet,
    Red,
    Green,
    Pink,
}

impl ListColor {
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Blue => "blue",
            Self::Amber => "amber",
            Self::Violet => "violet",
            Self::Red => "red",
            Self::Green => "green",
            Self::Pink => "pink",
        }
    }

    #[must_use]
    pub fn parse(word: &str) -> Option<Self> {
        Self::VARIANTS
            .iter()
            .copied()
            .find(|color| color.word() == word)
    }

    fn after(count: usize) -> Self {
        Self::VARIANTS
            .get(count.checked_rem(Self::VARIANTS.len()).unwrap_or_default())
            .copied()
            .unwrap_or(Self::Blue)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedList {
    pub name: ListName,
    pub color: ListColor,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Attention {
    pub is_muted: bool,
    pub is_unseen: bool,
    pub seen_through: Option<SystemTime>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mark {
    Seen { through: Option<SystemTime> },
    Unseen,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct PeerLists {
    saved: Vec<SavedList>,
    attention: BTreeMap<String, Attention>,
    members: BTreeMap<IpAddr, BTreeSet<String>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Change {
    Added {
        list: ListName,
        peers: BTreeSet<IpAddr>,
    },
    Removed {
        list: ListName,
        peers: BTreeSet<IpAddr>,
    },
    Arranged(PeerLists),
}

impl PeerLists {
    pub(crate) fn load(database: &Database) -> Result<(Self, usize), DatabaseError> {
        let saved = read(
            database,
            "SELECT name, color, is_muted, is_unseen, seen_through FROM lists ORDER BY place, name",
            &[],
            |row| {
                let name = ListName::parse(&row.required_text(0)?)
                    .ok()
                    .ok_or_else(|| DatabaseError::refused(DatabaseRefusal::NoText))?;
                let color = ListColor::parse(&row.required_text(1)?)
                    .ok_or_else(|| DatabaseError::refused(DatabaseRefusal::OtherType))?;
                let attention = Attention {
                    is_muted: row.required_integer(2)? != 0,
                    is_unseen: row.required_integer(3)? != 0,
                    seen_through: row.integer(4)?.and_then(time),
                };
                Ok((SavedList { name, color }, attention))
            },
        )?;
        let members = read(database, "SELECT list, address FROM members", &[], |row| {
            Ok((row.required_text(0)?, address(&row.required_text(1)?)?))
        })?;
        let attention = saved
            .rows
            .iter()
            .map(|(list, attention)| (list.name.text().to_owned(), *attention))
            .collect();
        let mut lists = Self {
            saved: saved.rows.into_iter().map(|(list, _)| list).collect(),
            attention,
            members: BTreeMap::new(),
        };
        for (list, peer) in members.rows {
            lists.members.entry(peer).or_default().insert(list);
        }
        Ok((lists, saved.skipped.saturating_add(members.skipped)))
    }

    pub(crate) fn apply(&mut self, change: Change) {
        match change {
            Change::Added { list, peers } => {
                for peer in peers {
                    self.members
                        .entry(peer)
                        .or_default()
                        .insert(list.text().to_owned());
                }
            }
            Change::Removed { list, peers } => {
                for peer in peers {
                    let is_empty = self.members.get_mut(&peer).is_some_and(|lists| {
                        lists.remove(list.text());
                        lists.is_empty()
                    });
                    if is_empty {
                        self.members.remove(&peer);
                    }
                }
            }
            Change::Arranged(lists) => *self = lists,
        }
    }

    pub(crate) fn of(&self, peer: IpAddr) -> BTreeSet<String> {
        self.members.get(&peer).cloned().unwrap_or_default()
    }

    pub(crate) fn unmuted_of(&self, peer: IpAddr) -> BTreeSet<String> {
        let mut lists = self.of(peer);
        lists.retain(|list| !self.attention_of(list).is_muted);
        lists
    }

    pub(crate) fn attention_of(&self, list: &str) -> Attention {
        self.attention.get(list).copied().unwrap_or_default()
    }

    pub(crate) fn attention(&self) -> &BTreeMap<String, Attention> {
        &self.attention
    }

    pub(crate) fn has(&self, peer: IpAddr, list: &str) -> bool {
        self.members
            .get(&peer)
            .is_some_and(|lists| lists.contains(list))
    }

    pub(crate) fn members(&self) -> &BTreeMap<IpAddr, BTreeSet<String>> {
        &self.members
    }

    pub(crate) fn saved(&self) -> &[SavedList] {
        &self.saved
    }

    #[cfg(test)]
    pub(crate) fn names(&self) -> impl Iterator<Item = &str> {
        self.saved.iter().map(|saved| saved.name.text())
    }

    #[cfg(test)]
    pub(crate) fn peers(&self) -> impl Iterator<Item = IpAddr> {
        self.members.keys().copied()
    }
}

pub(crate) fn add(
    database: &Database,
    list: &ListName,
    peers: &BTreeSet<IpAddr>,
) -> Result<Change, EditError> {
    let is_new = insert(database, list)?;
    let mut statement =
        database.prepare("INSERT OR IGNORE INTO members(list, address) VALUES (?, ?)")?;
    for peer in peers {
        statement.run(&[Value::Text(list.text()), Value::Text(&peer.to_string())])?;
    }
    if is_new {
        arranged(database)
    } else {
        Ok(Change::Added {
            list: list.clone(),
            peers: peers.clone(),
        })
    }
}

pub(crate) fn remove(
    database: &Database,
    list: &ListName,
    peers: &BTreeSet<IpAddr>,
) -> Result<Change, EditError> {
    let mut statement = database.prepare("DELETE FROM members WHERE list = ? AND address = ?")?;
    for peer in peers {
        let count = statement.run(&[Value::Text(list.text()), Value::Text(&peer.to_string())])?;
        if count == 0 {
            return Err(EditError::NotOnList);
        }
    }
    Ok(Change::Removed {
        list: list.clone(),
        peers: peers.clone(),
    })
}

pub(crate) fn make(database: &Database, list: &ListName) -> Result<Change, EditError> {
    if insert(database, list)? {
        arranged(database)
    } else {
        Err(EditError::ListExists)
    }
}

pub(crate) fn make_colored(database: &Database, saved: &SavedList) -> Result<Change, EditError> {
    make(database, &saved.name)?;
    color(database, &saved.name, saved.color)
}

pub(crate) fn place(database: &Database, list: &ListName, to: usize) -> Result<Change, EditError> {
    let (lists, _skipped) = PeerLists::load(database)?;
    let mut names: Vec<ListName> = lists.saved.into_iter().map(|saved| saved.name).collect();
    let from = names
        .iter()
        .position(|name| name == list)
        .ok_or(EditError::NoSuchList)?;
    let moved = names.remove(from);
    names.insert(to.min(names.len()), moved);
    let mut statement = database.prepare("UPDATE lists SET place = ? WHERE name = ?")?;
    for (place, name) in (0_i64..).zip(&names) {
        statement.run(&[Value::Integer(place), Value::Text(name.text())])?;
    }
    arranged(database)
}

pub(crate) fn color(
    database: &Database,
    list: &ListName,
    color: ListColor,
) -> Result<Change, EditError> {
    let count = database
        .prepare("UPDATE lists SET color = ? WHERE name = ?")?
        .run(&[Value::Text(color.word()), Value::Text(list.text())])?;
    if count == 0 {
        return Err(EditError::NoSuchList);
    }
    arranged(database)
}

pub(crate) fn rename(
    database: &Database,
    list: &ListName,
    to: &ListName,
) -> Result<Change, EditError> {
    let old = Value::Text(list.text());
    let new = Value::Text(to.text());
    let is_saved = !read(
        database,
        "SELECT 1 FROM lists WHERE name = ?",
        &[old],
        |_row| Ok(()),
    )?
    .rows
    .is_empty();
    if !is_saved {
        return Err(EditError::NoSuchList);
    }
    if list == to {
        return arranged(database);
    }
    let copied = database
        .prepare(
            "INSERT OR IGNORE INTO lists(name, place, color, is_muted, is_unseen, seen_through) SELECT ?, place, color, is_muted, is_unseen, seen_through FROM lists WHERE name = ?",
        )?
        .run(&[new, old])?;
    if copied == 0 {
        return Err(EditError::ListExists);
    }
    database
        .prepare("UPDATE members SET list = ? WHERE list = ?")?
        .run(&[new, old])?;
    database
        .prepare("DELETE FROM lists WHERE name = ?")?
        .run(&[old])?;
    arranged(database)
}

pub(crate) fn mute(
    database: &Database,
    list: &ListName,
    is_muted: bool,
) -> Result<Change, EditError> {
    let count = database
        .prepare("UPDATE lists SET is_muted = ? WHERE name = ?")?
        .run(&[
            Value::Integer(i64::from(is_muted)),
            Value::Text(list.text()),
        ])?;
    if count == 0 {
        return Err(EditError::NoSuchList);
    }
    arranged(database)
}

pub(crate) fn mark(database: &Database, list: &ListName, mark: Mark) -> Result<Change, EditError> {
    let name = Value::Text(list.text());
    let count = match mark {
        Mark::Unseen => database
            .prepare("UPDATE lists SET is_unseen = 1 WHERE name = ?")?
            .run(&[name])?,
        Mark::Seen { through: None } => database
            .prepare("UPDATE lists SET is_unseen = 0 WHERE name = ?")?
            .run(&[name])?,
        Mark::Seen {
            through: Some(arrival),
        } => {
            let through = Value::Integer(microseconds(arrival));
            database
                .prepare(
                    "UPDATE lists SET is_unseen = 0, seen_through = MAX(IFNULL(seen_through, ?), ?) WHERE name = ?",
                )?
                .run(&[through, through, name])?
        }
    };
    if count == 0 {
        return Err(EditError::NoSuchList);
    }
    arranged(database)
}

pub(crate) fn delete(database: &Database, list: &ListName) -> Result<Change, EditError> {
    let count = database
        .prepare("DELETE FROM lists WHERE name = ?")?
        .run(&[Value::Text(list.text())])?;
    if count == 0 {
        return Err(EditError::NoSuchList);
    }
    arranged(database)
}

fn insert(database: &Database, list: &ListName) -> Result<bool, EditError> {
    let held = read(database, "SELECT count(*) FROM lists", &[], |row| {
        row.required_integer(0)
    })?;
    let count = held
        .rows
        .first()
        .and_then(|count| usize::try_from(*count).ok())
        .unwrap_or_default();
    let inserted = database
        .prepare(
            "INSERT OR IGNORE INTO lists(name, place, color) SELECT ?, COALESCE(MAX(place) + 1, 0), ? FROM lists",
        )?
        .run(&[
            Value::Text(list.text()),
            Value::Text(ListColor::after(count).word()),
        ])?;
    Ok(inserted > 0)
}

fn arranged(database: &Database) -> Result<Change, EditError> {
    let (lists, _skipped) = PeerLists::load(database)?;
    Ok(Change::Arranged(lists))
}

fn microseconds(time: SystemTime) -> i64 {
    time.duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| saturating(since.as_micros()))
}

fn time(microseconds: i64) -> Option<SystemTime> {
    let since = Duration::from_micros(u64::try_from(microseconds).ok()?);
    SystemTime::UNIX_EPOCH.checked_add(since)
}
