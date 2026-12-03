use std::collections::BTreeSet;
use std::net::IpAddr;

use crate::storage::database::{Database, Value};

#[cfg(test)]
mod tests;

use super::{
    Attention, Changed, Edit, EditError, ListName, Mark, NonEmptyText, PeerLists, change, read,
};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Undo(Vec<Edit>);

impl Undo {
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

pub(crate) fn edit(database: &Database, edits: &[Edit]) -> Result<Changed<Undo>, EditError> {
    database.transaction(|transaction_database| {
        let mut reversing = Vec::new();
        let mut changes = Vec::with_capacity(edits.len());
        for edit in edits {
            let mut reversed = reverse(transaction_database, edit)?;
            changes.push(change(transaction_database, edit)?);
            reversed.append(&mut reversing);
            reversing = reversed;
        }
        Ok(Changed {
            value: Undo(reversing),
            changes,
        })
    })
}

pub(crate) fn undo(database: &Database, undo: &Undo) -> Result<Changed<()>, EditError> {
    database.transaction(|transaction_database| {
        let changes = undo
            .0
            .iter()
            .map(|edit| change(transaction_database, edit))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Changed { value: (), changes })
    })
}

fn reverse(database: &Database, edit: &Edit) -> Result<Vec<Edit>, EditError> {
    let reversed = match edit {
        Edit::Label { peer, text } => {
            let before = noted(database, "SELECT label FROM peers WHERE address = ?", *peer)?;
            (before != *text)
                .then_some(Edit::Label {
                    peer: *peer,
                    text: before,
                })
                .into_iter()
                .collect()
        }
        Edit::Note { peer, text } => {
            let before = noted(database, "SELECT note FROM peers WHERE address = ?", *peer)?;
            (before != *text)
                .then_some(Edit::Note {
                    peer: *peer,
                    text: before,
                })
                .into_iter()
                .collect()
        }
        Edit::AddToList { list, peers } => {
            let (lists, _skipped) = PeerLists::load(database)?;
            if place(&lists, list).is_none() {
                vec![Edit::DeleteList(list.clone())]
            } else {
                let added: BTreeSet<IpAddr> = peers
                    .iter()
                    .copied()
                    .filter(|peer| !lists.has(*peer, list.text()))
                    .collect();
                removed(list, added)
            }
        }
        Edit::RemoveFromList { list, peers } => added(list, peers.clone()),
        Edit::MakeList(list) => vec![Edit::DeleteList(list.clone())],
        Edit::MoveList { list, to } => {
            let (lists, _skipped) = PeerLists::load(database)?;
            let last = lists.saved().len().saturating_sub(1);
            place(&lists, list)
                .filter(|from| *from != (*to).min(last))
                .map(|from| Edit::MoveList {
                    list: list.clone(),
                    to: from,
                })
                .into_iter()
                .collect()
        }
        Edit::ColorList { list, color } => {
            let (lists, _skipped) = PeerLists::load(database)?;
            lists
                .saved()
                .iter()
                .find(|saved| saved.name == *list && saved.color != *color)
                .map(|saved| Edit::ColorList {
                    list: list.clone(),
                    color: saved.color,
                })
                .into_iter()
                .collect()
        }
        Edit::RenameList { list, to } => (list != to)
            .then(|| Edit::RenameList {
                list: to.clone(),
                to: list.clone(),
            })
            .into_iter()
            .collect(),
        Edit::DeleteList(list) => {
            let (lists, _skipped) = PeerLists::load(database)?;
            match (
                place(&lists, list),
                lists.saved().iter().find(|saved| saved.name == *list),
            ) {
                (Some(at), Some(saved)) => {
                    let members: BTreeSet<IpAddr> = lists
                        .members()
                        .iter()
                        .filter(|(_, names)| names.contains(list.text()))
                        .map(|(peer, _)| *peer)
                        .collect();
                    let mut remade = vec![
                        Edit::MakeList(list.clone()),
                        Edit::ColorList {
                            list: list.clone(),
                            color: saved.color,
                        },
                        Edit::MoveList {
                            list: list.clone(),
                            to: at,
                        },
                    ];
                    remade.extend(attended(list, lists.attention_of(list.text())));
                    remade.extend(added(list, members));
                    remade
                }
                _ => Vec::new(),
            }
        }
        Edit::MuteList { .. } | Edit::MarkList { .. } | Edit::Set(_) => Vec::new(),
    };
    Ok(reversed)
}

fn noted(database: &Database, sql: &str, peer: IpAddr) -> Result<Option<NonEmptyText>, EditError> {
    let found = read(database, sql, &[Value::Text(&peer.to_string())], |row| {
        row.text(0)
    })?;
    Ok(found.rows.into_iter().flatten().next().map(NonEmptyText))
}

fn place(lists: &PeerLists, list: &ListName) -> Option<usize> {
    lists.saved().iter().position(|saved| saved.name == *list)
}

fn attended(list: &ListName, attention: Attention) -> Vec<Edit> {
    let muted = attention.is_muted.then(|| Edit::MuteList {
        list: list.clone(),
        is_muted: true,
    });
    let seen = attention.seen_through.map(|through| Edit::MarkList {
        list: list.clone(),
        mark: Mark::Seen {
            through: Some(through),
        },
    });
    let unseen = attention.is_unseen.then(|| Edit::MarkList {
        list: list.clone(),
        mark: Mark::Unseen,
    });
    muted.into_iter().chain(seen).chain(unseen).collect()
}

fn added(list: &ListName, peers: BTreeSet<IpAddr>) -> Vec<Edit> {
    if peers.is_empty() {
        Vec::new()
    } else {
        vec![Edit::AddToList {
            list: list.clone(),
            peers,
        }]
    }
}

fn removed(list: &ListName, peers: BTreeSet<IpAddr>) -> Vec<Edit> {
    if peers.is_empty() {
        Vec::new()
    } else {
        vec![Edit::RemoveFromList {
            list: list.clone(),
            peers,
        }]
    }
}
