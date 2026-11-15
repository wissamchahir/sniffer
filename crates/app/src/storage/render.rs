use std::net::IpAddr;

use sniffer_engine::storage::{PeerHistory, PeerNotes};
use sniffer_engine::times::PeerTimes;

use crate::table;
use crate::wording;

pub(super) fn peer(
    peer: IpAddr,
    notes: &PeerNotes,
    found: Option<PeerHistory>,
    details: &[String],
) -> String {
    let mut lines = vec![peer.to_string()];
    lines.extend(wording::peer_notes(notes));
    lines.extend(details.iter().cloned());
    lines.extend(history_of(found));
    lines.join("\n")
}

fn history_of(found: Option<PeerHistory>) -> Vec<String> {
    match found {
        None => vec![wording::NEVER_SEEN.to_owned()],
        Some(found) => {
            let mut lines = vec![wording::peer_summary(&found), wording::seen(found.seen)];
            lines.extend(table::lines(
                wording::times_rows(PeerTimes::of_history(&found)).into_iter(),
            ));
            lines.extend(found.joins.iter().flat_map(wording::join_lines));
            lines
        }
    }
}

pub(super) fn history(found: &[PeerHistory]) -> String {
    if found.is_empty() {
        wording::EMPTY_HISTORY.to_owned()
    } else {
        found
            .iter()
            .map(|found| format!("{} {}", found.address, wording::peer_summary(found)))
            .collect::<Vec<_>>()
            .join("\n")
    }
}
