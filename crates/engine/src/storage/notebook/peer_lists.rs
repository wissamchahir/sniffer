use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use crate::database::{Database, DatabaseError, Value};
use crate::storage::columns::address;

use super::{EditError, LONGEST_LIST_NAME, TextKind, checked, has_words, read};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct PeerLists {
    names: BTreeSet<String>,
    members: BTreeMap<IpAddr, BTreeSet<String>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Change {
    Added { list: String, peer: IpAddr },
    Removed { list: String, peer: IpAddr },
}

impl PeerLists {
    pub(crate) fn load(database: &Database) -> Result<(Self, usize), DatabaseError> {
        let names = read(database, "SELECT name FROM lists", &[], |row| {
            row.required_text(0)
        })?;
        let members = read(database, "SELECT list, address FROM members", &[], |row| {
            Ok((row.required_text(0)?, address(&row.required_text(1)?)?))
        })?;
        let mut lists = Self::default();
        lists.names.extend(names.rows);
        for (list, peer) in members.rows {
            lists.members.entry(peer).or_default().insert(list);
        }
        Ok((lists, names.skipped.saturating_add(members.skipped)))
    }

    pub(crate) fn apply(&mut self, change: Change) {
        match change {
            Change::Added { list, peer } => {
                self.names.insert(list.clone());
                self.members.entry(peer).or_default().insert(list);
            }
            Change::Removed { list, peer } => {
                let is_empty = self.members.get_mut(&peer).is_some_and(|lists| {
                    lists.remove(&list);
                    lists.is_empty()
                });
                if is_empty {
                    self.members.remove(&peer);
                }
            }
        }
    }

    pub(crate) fn of(&self, peer: IpAddr) -> BTreeSet<String> {
        self.members.get(&peer).cloned().unwrap_or_default()
    }

    pub(crate) fn has(&self, peer: IpAddr, list: &str) -> bool {
        self.members
            .get(&peer)
            .is_some_and(|lists| lists.contains(list))
    }

    pub(crate) fn members(&self) -> &BTreeMap<IpAddr, BTreeSet<String>> {
        &self.members
    }

    #[cfg(test)]
    pub(crate) fn names(&self) -> impl Iterator<Item = &str> {
        self.names.iter().map(String::as_str)
    }

    #[cfg(test)]
    pub(crate) fn peers(&self) -> impl Iterator<Item = IpAddr> {
        self.members.keys().copied()
    }
}

pub(crate) fn check_name(list: &str) -> Result<(), EditError> {
    if !has_words(list) {
        return Err(EditError::EmptyListName);
    }
    checked(Some(list), LONGEST_LIST_NAME, TextKind::ListName)?;
    Ok(())
}

pub(crate) fn add(database: &Database, list: &str, peer: IpAddr) -> Result<Change, EditError> {
    check_name(list)?;
    database
        .prepare("INSERT OR IGNORE INTO lists(name) VALUES (?)")?
        .run(&[Value::Text(list)])?;
    database
        .prepare("INSERT OR IGNORE INTO members(list, address) VALUES (?, ?)")?
        .run(&[Value::Text(list), Value::Text(&peer.to_string())])?;
    Ok(Change::Added {
        list: list.to_owned(),
        peer,
    })
}

pub(crate) fn remove(database: &Database, list: &str, peer: IpAddr) -> Result<Change, EditError> {
    check_name(list)?;
    let count = database
        .prepare("DELETE FROM members WHERE list = ? AND address = ?")?
        .run(&[Value::Text(list), Value::Text(&peer.to_string())])?;
    if count == 0 {
        Err(EditError::NotOnList)
    } else {
        Ok(Change::Removed {
            list: list.to_owned(),
            peer,
        })
    }
}
