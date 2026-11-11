use std::net::IpAddr;

use sniffer_engine::adapter::Choice;
use sniffer_engine::rates::{Peak, Peaks};
use sniffer_engine::storage::{Counts, ImportReport, PeerHistory, PeerNotes};
use sniffer_engine::text;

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

pub(super) fn exported(path: &str, labels: usize, notes: usize, lists: usize) -> String {
    let parts = [
        wording::counted(labels, "label", "labels"),
        wording::counted(notes, "note", "notes"),
        wording::counted(lists, "list entry", "list entries"),
    ];
    format!("Exported {} to {path}.", and_list(parts))
}

pub(super) fn imported(report: &ImportReport) -> String {
    [
        format!("Labels: {}.", counts_text(&report.labels)),
        format!("Notes: {}.", counts_text(&report.notes)),
        format!("List entries: {}.", counts_text(&report.lists)),
    ]
    .join("\n")
}

pub(super) fn added_from(list: &str, counts: &Counts) -> String {
    format!(
        "Added to {}: {}.",
        wording::shown(list),
        counts_text(counts)
    )
}

fn counts_text(counts: &Counts) -> String {
    format!(
        "{} added, {} kept, {} replaced",
        counts.added, counts.kept, counts.replaced
    )
}

fn and_list([first, second, third]: [String; 3]) -> String {
    format!("{first}, {second} and {third}")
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
            let mut lines = vec![found.summary(), found.seen.summary()];
            lines.extend(found.joins.iter().flat_map(|join| {
                [
                    format!(
                        "  Sniff {}, from {} to {}, sent {}, received {}",
                        join.sniff,
                        wording::utc(join.first),
                        wording::utc(join.last),
                        wording::traffic(join.sent),
                        wording::traffic(join.received)
                    ),
                    peaks("sent", join.sent_peaks),
                    peaks("received", join.received_peaks),
                ]
            }));
            lines
        }
    }
}

fn peaks(direction: &str, peaks: Peaks) -> String {
    if peaks.packets.is_none() && peaks.bytes.is_none() {
        return format!("  Highest {direction}: none");
    }
    format!(
        "  Highest {direction}: {}, {}",
        peak(peaks.packets, |peak| format!(
            "{}/s at {}",
            text::counted(peak.rate.packets, "packet", "packets"),
            text::utc(peak.start)
        )),
        peak(peaks.bytes, |peak| format!(
            "{}/s at {}",
            text::size(peak.rate.bytes),
            text::utc(peak.start)
        ))
    )
}

fn peak(given: Option<Peak>, written: impl FnOnce(Peak) -> String) -> String {
    given.map_or_else(|| "none".to_owned(), written)
}

#[cfg(test)]
mod tests {
    use std::time::SystemTime;

    use sniffer_engine::rates::{Peak, Rate};

    use super::{Peaks, peaks};

    #[test]
    fn words_a_join_with_no_whole_second_as_none() {
        assert_eq!(peaks("sent", Peaks::default()), "  Highest sent: none");
        assert_eq!(
            peaks("received", Peaks::default()),
            "  Highest received: none"
        );
        let packets = Peaks {
            packets: Some(Peak {
                rate: Rate {
                    packets: 1,
                    bytes: 48,
                },
                start: SystemTime::UNIX_EPOCH,
            }),
            bytes: None,
        };
        assert_eq!(
            peaks("sent", packets),
            "  Highest sent: 1 packet/s at 1970-01-01 00:00:00 UTC, none"
        );
    }
}
