use std::collections::BTreeSet;
use std::net::IpAddr;

use crate::storage::Stored;
use crate::storage::address_list::AddressList;
use crate::storage::database::{Database, DatabaseError, Value};
use crate::storage::notebook_file::{Counts, ImportMode, ImportReport, NotebookFile};

use super::{
    Change, Changed, EditError, ListColor, ListName, SavedList, has_words, peer_lists, write_noted,
};

#[derive(Clone, Copy)]
pub(crate) enum Noted {
    Label,
    Note,
}

pub(crate) trait Current {
    fn noted(&self, peer: IpAddr, noted: Noted) -> Result<Option<String>, DatabaseError>;

    fn is_listed(&self, peer: IpAddr, list: &str) -> Result<bool, DatabaseError>;

    fn list_color(&self, list: &ListName) -> Result<Option<ListColor>, DatabaseError>;
}

enum Write<'file> {
    Noted {
        noted: Noted,
        peer: IpAddr,
        text: &'file str,
    },
    Join {
        peer: IpAddr,
        list: ListName,
    },
    Make(&'file SavedList),
    Color(&'file SavedList),
}

pub(crate) struct Merge<'file, Report> {
    pub(crate) report: Report,
    writes: Vec<Write<'file>>,
}

impl<Report> Merge<'_, Report> {
    pub(crate) fn write(self, database: &Database) -> Result<Changed<Report>, EditError> {
        let changes = self
            .writes
            .into_iter()
            .map(|write| match write {
                Write::Noted { noted, peer, text } => {
                    write_noted(database, noted, peer, Some(text))
                }
                Write::Join { peer, list } => {
                    peer_lists::add(database, &list, &BTreeSet::from([peer])).map(Change::List)
                }
                Write::Make(saved) => peer_lists::make_colored(database, saved).map(Change::List),
                Write::Color(saved) => {
                    peer_lists::color(database, &saved.name, saved.color).map(Change::List)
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

    fn list_color(&self, list: &ListName) -> Result<Option<ListColor>, DatabaseError> {
        let mut found = None;
        self.prepare("SELECT color FROM lists WHERE name = ?")?
            .rows(&[Value::Text(list.text())], |row| {
                found = row.text(0)?.as_deref().and_then(ListColor::parse);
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

    fn list_color(&self, list: &ListName) -> Result<Option<ListColor>, DatabaseError> {
        Ok(self
            .lists
            .saved()
            .iter()
            .find(|saved| saved.name == *list)
            .map(|saved| saved.color))
    }
}

pub(crate) fn import<'file>(
    current: &impl Current,
    file: &'file NotebookFile,
    mode: ImportMode,
) -> Result<Merge<'file, ImportReport>, EditError> {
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
                Some(saved) if mode == ImportMode::Replace && saved != *text => {
                    writes.push(write);
                    counts.replace();
                }
                Some(_) => counts.keep(),
            }
        }
    }
    for saved in &file.saved_lists {
        match current.list_color(&saved.name)? {
            None => {
                writes.push(Write::Make(saved));
                report.saved_lists.add();
            }
            Some(color) if mode == ImportMode::Replace && color != saved.color => {
                writes.push(Write::Color(saved));
                report.saved_lists.replace();
            }
            Some(_) => report.saved_lists.keep(),
        }
    }
    for (&peer, lists) in &file.lists {
        for list in lists {
            match join(current, peer, ListName::parse(list)?)? {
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
        match join(current, peer, list.clone())? {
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
    list: ListName,
) -> Result<Option<Write<'file>>, DatabaseError> {
    Ok((!current.is_listed(peer, list.text())?).then_some(Write::Join { peer, list }))
}
