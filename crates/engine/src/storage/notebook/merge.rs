use std::collections::BTreeSet;
use std::net::IpAddr;

use crate::database::{Database, DatabaseError, Value};
use crate::storage::Stored;
use crate::storage::notebook_file::{AddressList, Counts, ImportReport, NotebookFile};

use super::{Change, Changed, EditError, ListName, has_words, notes, peer_lists};

#[derive(Clone, Copy)]
pub(crate) enum Noted {
    Label,
    Note,
}

pub(crate) trait Current {
    fn noted(&self, peer: IpAddr, noted: Noted) -> Result<Option<String>, DatabaseError>;

    fn is_listed(&self, peer: IpAddr, list: &str) -> Result<bool, DatabaseError>;
}

enum Write<'file> {
    Noted {
        noted: Noted,
        peer: IpAddr,
        text: &'file str,
    },
    Join {
        peer: IpAddr,
        list: &'file str,
    },
}

pub(crate) struct Merge<'file, Report> {
    pub(crate) report: Report,
    writes: Vec<Write<'file>>,
}

pub(crate) fn import<'file>(
    current: &impl Current,
    file: &'file NotebookFile,
    is_replace: bool,
) -> Result<Merge<'file, ImportReport>, DatabaseError> {
    let mut report = ImportReport::default();
    let mut writes = Vec::new();
    for (noted, entries, counts) in [
        (Noted::Label, &file.labels, &mut report.labels),
        (Noted::Note, &file.notes, &mut report.notes),
    ] {
        for (&peer, text) in entries {
            let write = Write::Noted { noted, peer, text };
            match current
                .noted(peer, noted)?
                .filter(|saved_text| has_words(saved_text))
            {
                None => {
                    writes.push(write);
                    counts.add();
                }
                Some(saved) if is_replace && saved != *text => {
                    writes.push(write);
                    counts.replace();
                }
                Some(_) => counts.keep(),
            }
        }
    }
    for (&peer, lists) in &file.lists {
        for list in lists {
            match join(current, peer, list)? {
                Some(write) => {
                    writes.push(write);
                    report.lists.add();
                }
                None => report.lists.keep(),
            }
        }
    }
    Ok(Merge { report, writes })
}

pub(crate) fn add_to_list<'list>(
    current: &impl Current,
    list: &'list ListName,
    addresses: &AddressList,
) -> Result<Merge<'list, Counts>, DatabaseError> {
    let mut counts = Counts::default();
    let mut writes = Vec::new();
    let peers: BTreeSet<IpAddr> = addresses.addresses().iter().copied().collect();
    for peer in peers {
        match join(current, peer, list.text())? {
            Some(write) => {
                writes.push(write);
                counts.add();
            }
            None => counts.keep(),
        }
    }
    Ok(Merge {
        report: counts,
        writes,
    })
}

fn join<'file>(
    current: &impl Current,
    peer: IpAddr,
    list: &'file str,
) -> Result<Option<Write<'file>>, DatabaseError> {
    Ok((!current.is_listed(peer, list)?).then_some(Write::Join { peer, list }))
}

impl<Report> Merge<'_, Report> {
    pub(crate) fn write(self, database: &Database) -> Result<Changed<Report>, EditError> {
        let changes = self
            .writes
            .into_iter()
            .map(|write| match write {
                Write::Noted {
                    noted: Noted::Label,
                    peer,
                    text,
                } => notes::write_label(database, peer, Some(text)).map(Change::Note),
                Write::Noted {
                    noted: Noted::Note,
                    peer,
                    text,
                } => notes::write_note(database, peer, Some(text)).map(Change::Note),
                Write::Join { peer, list } => {
                    peer_lists::add(database, list, peer).map(Change::List)
                }
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Changed {
            value: self.report,
            changes,
        })
    }
}

impl Current for Database {
    fn noted(&self, peer: IpAddr, noted: Noted) -> Result<Option<String>, DatabaseError> {
        let address = peer.to_string();
        let sql = match noted {
            Noted::Label => "SELECT label FROM peers WHERE address = ?",
            Noted::Note => "SELECT note FROM peers WHERE address = ?",
        };
        let mut found = None;
        self.prepare(sql)?.rows(&[Value::Text(&address)], |row| {
            found = row.text(0)?;
            Ok(())
        })?;
        Ok(found)
    }

    fn is_listed(&self, peer: IpAddr, list: &str) -> Result<bool, DatabaseError> {
        let address = peer.to_string();
        let mut found = false;
        self.prepare("SELECT 1 FROM members WHERE list = ? AND address = ?")?
            .rows(&[Value::Text(list), Value::Text(&address)], |_row| {
                found = true;
                Ok(())
            })?;
        Ok(found)
    }
}

impl Current for Stored {
    fn noted(&self, peer: IpAddr, noted: Noted) -> Result<Option<String>, DatabaseError> {
        let saved = match noted {
            Noted::Label => self.notes.label(peer),
            Noted::Note => self.notes.note(peer),
        };
        Ok(saved.map(str::to_owned))
    }

    fn is_listed(&self, peer: IpAddr, list: &str) -> Result<bool, DatabaseError> {
        Ok(self.lists.has(peer, list))
    }
}
