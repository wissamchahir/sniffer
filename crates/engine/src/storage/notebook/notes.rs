use std::collections::BTreeMap;
use std::net::IpAddr;

use crate::storage::columns::address;
use crate::storage::database::{Database, DatabaseError, Value};

use super::{EditError, LONGEST_LABEL, LONGEST_NOTE, TextKind, read, within_longest};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Notes {
    peers: BTreeMap<IpAddr, Entry>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Entry {
    label: Option<String>,
    note: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Change {
    Label { peer: IpAddr, text: Option<String> },
    Note { peer: IpAddr, text: Option<String> },
}

impl Notes {
    pub(crate) fn load(database: &Database) -> Result<(Self, usize), DatabaseError> {
        let peers = read(
            database,
            "SELECT address, label, note FROM peers WHERE label IS NOT NULL OR note IS NOT NULL",
            &[],
            |row| Ok((address(&row.required_text(0)?)?, row.text(1)?, row.text(2)?)),
        )?;
        let mut notes = Self::default();
        for (peer, label, note) in peers.rows {
            let entry = notes.entry(peer);
            entry.label = label;
            entry.note = note;
        }
        Ok((notes, peers.skipped))
    }

    pub(crate) fn apply(&mut self, change: Change) {
        match change {
            Change::Label { peer, text } => {
                self.entry(peer).label = text;
                self.forget_empty(peer);
            }
            Change::Note { peer, text } => {
                self.entry(peer).note = text;
                self.forget_empty(peer);
            }
        }
    }

    pub(crate) fn label(&self, peer: IpAddr) -> Option<&str> {
        self.peers.get(&peer)?.label.as_deref()
    }

    pub(crate) fn note(&self, peer: IpAddr) -> Option<&str> {
        self.peers.get(&peer)?.note.as_deref()
    }

    pub(crate) fn labels(&self) -> impl Iterator<Item = (IpAddr, &str)> {
        self.peers
            .iter()
            .filter_map(|(peer, entry)| entry.label.as_deref().map(|label| (*peer, label)))
    }

    pub(crate) fn notes(&self) -> impl Iterator<Item = (IpAddr, &str)> {
        self.peers
            .iter()
            .filter_map(|(peer, entry)| entry.note.as_deref().map(|note| (*peer, note)))
    }

    #[cfg(test)]
    pub(crate) fn peers(&self) -> impl Iterator<Item = IpAddr> {
        self.peers.keys().copied()
    }

    fn entry(&mut self, peer: IpAddr) -> &mut Entry {
        self.peers.entry(peer).or_default()
    }

    fn forget_empty(&mut self, peer: IpAddr) {
        let is_empty = self
            .peers
            .get(&peer)
            .is_some_and(|entry| entry.label.is_none() && entry.note.is_none());
        if is_empty {
            self.peers.remove(&peer);
        }
    }
}

pub(crate) fn write_label(
    database: &Database,
    peer: IpAddr,
    text: Option<&str>,
) -> Result<Change, EditError> {
    let checked_text = within_longest(text, LONGEST_LABEL, TextKind::Label)?;
    save_text(database, "label", peer, checked_text)?;
    let owned_text = checked_text.map(str::to_owned);
    Ok(Change::Label {
        peer,
        text: owned_text,
    })
}

pub(crate) fn write_note(
    database: &Database,
    peer: IpAddr,
    text: Option<&str>,
) -> Result<Change, EditError> {
    let checked_text = within_longest(text, LONGEST_NOTE, TextKind::Note)?;
    save_text(database, "note", peer, checked_text)?;
    let owned_text = checked_text.map(str::to_owned);
    Ok(Change::Note {
        peer,
        text: owned_text,
    })
}

fn save_text(
    database: &Database,
    column: &str,
    peer: IpAddr,
    text: Option<&str>,
) -> Result<(), EditError> {
    let sql = format!(
        "INSERT INTO peers(address, {column}) VALUES (?, ?) \
         ON CONFLICT(address) DO UPDATE SET {column} = excluded.{column}"
    );
    set(database, &sql, peer, text)?;
    Ok(())
}

fn set(
    database: &Database,
    sql: &str,
    peer: IpAddr,
    text: Option<&str>,
) -> Result<(), DatabaseError> {
    database.prepare(sql)?.run(&[
        Value::Text(&peer.to_string()),
        text.map_or(Value::Null, Value::Text),
    ])?;
    Ok(())
}
