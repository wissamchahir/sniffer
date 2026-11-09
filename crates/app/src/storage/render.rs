use std::net::IpAddr;

use sniffer_engine::adapter::Choice;
use sniffer_engine::storage::{PeerHistory, PeerNotes};

use crate::wording;

pub(super) fn label(peer: IpAddr, text: Option<&str>) -> String {
    match text {
        Some(text) => format!("Saved {peer}'s label, {}.", wording::shown(text)),
        None => format!("Cleared {peer}'s label."),
    }
}

pub(super) fn note(peer: IpAddr, text: Option<&str>) -> String {
    if text.is_some() {
        format!("Saved {peer}'s note.")
    } else {
        format!("Cleared {peer}'s note.")
    }
}

pub(super) fn added(peer: IpAddr, list: &str) -> String {
    format!("Added {peer} to {}.", wording::shown(list))
}

pub(super) fn removed(peer: IpAddr, list: &str) -> String {
    format!("Took {peer} off {}.", wording::shown(list))
}

pub(super) fn chosen(choice: &Choice) -> String {
    match choice {
        Choice::Automatic => "Sniffer will capture on Automatic's adapter.".to_owned(),
        Choice::Chosen(id) => format!("Sniffer will capture on the adapter {id}."),
    }
}

pub(super) fn peer(peer: IpAddr, notes: &PeerNotes, found: Option<PeerHistory>) -> String {
    let mut lines = notes_of(peer, notes);
    lines.extend(history_of(found));
    lines.join("\n")
}

pub(super) fn history(found: &[PeerHistory]) -> String {
    if found.is_empty() {
        "Your history is empty.".to_owned()
    } else {
        found
            .iter()
            .map(|found| format!("{} {}", found.address, found.summary()))
            .collect::<Vec<_>>()
            .join("\n")
    }
}

fn notes_of(peer: IpAddr, notes: &PeerNotes) -> Vec<String> {
    let mut lines = vec![peer.to_string()];
    lines.push(format!(
        "Label: {}",
        notes
            .label
            .as_ref()
            .map_or_else(|| "none".to_owned(), |label| wording::shown(&label.text))
    ));
    lines.push(format!(
        "Note: {}",
        notes
            .note
            .as_ref()
            .map_or_else(|| "none".to_owned(), |note| wording::shown(&note.text))
    ));
    let lists: Vec<String> = notes
        .lists
        .iter()
        .map(|list| wording::shown(list))
        .collect();
    lines.push(format!(
        "Lists: {}",
        if lists.is_empty() {
            "none".to_owned()
        } else {
            lists.join(", ")
        }
    ));
    lines
}

fn history_of(found: Option<PeerHistory>) -> Vec<String> {
    match found {
        None => vec!["Never seen.".to_owned()],
        Some(found) => {
            let mut lines = vec![found.summary()];
            lines.extend(found.joins.iter().map(|join| {
                format!(
                    "  Sniff {}, from {} to {}, sent {}, received {}",
                    join.sniff,
                    wording::utc(join.first),
                    wording::utc(join.last),
                    wording::traffic(join.sent),
                    wording::traffic(join.received)
                )
            }));
            lines
        }
    }
}
