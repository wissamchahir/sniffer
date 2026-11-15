use std::net::IpAddr;
use std::time::{Duration, SystemTime};

use sniffer_engine::adapter::Choice;
use sniffer_engine::analysis::Spread;
use sniffer_engine::peers::Traffic;
use sniffer_engine::ports::PortTrail;
use sniffer_engine::rates::{Peak, Peaks};
use sniffer_engine::storage::{Contents, Counts, ImportReport, PeerHistory, PeerNotes};
use sniffer_engine::text;
use sniffer_engine::times::PeerTimes;
use sniffer_engine::watching::DeviceChoice;

use crate::table;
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

pub(super) fn device_chosen(choice: DeviceChoice) -> String {
    match choice {
        DeviceChoice::AllDevices => "Sniffer will count every device's packets.".to_owned(),
        DeviceChoice::Device(_) => {
            format!("Sniffer will count only the packets of {choice}.")
        }
    }
}

pub(super) fn exported(path: &str, contents: Contents) -> String {
    let parts = [
        wording::counted(contents.labels, "label", "labels"),
        wording::counted(contents.notes, "note", "notes"),
        wording::counted(contents.lists, "list entry", "list entries"),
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

pub(super) fn peer(
    peer: IpAddr,
    notes: &PeerNotes,
    found: Option<PeerHistory>,
    details: &[String],
) -> String {
    let mut lines = notes_of(peer, notes);
    lines.extend(details.iter().cloned());
    lines.extend(history_of(found));
    lines.join("\n")
}

fn history_of(found: Option<PeerHistory>) -> Vec<String> {
    match found {
        None => vec!["Never seen.".to_owned()],
        Some(found) => {
            let mut lines = vec![found.summary(), found.seen.summary()];
            lines.extend(times_of(PeerTimes::of_history(&found)));
            lines.extend(joins_of(&found));
            lines
        }
    }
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

fn times_of(times: PeerTimes) -> Vec<String> {
    table::lines(
        [
            vec![
                String::new(),
                "Last session".to_owned(),
                "All time".to_owned(),
            ],
            vec![
                "Rejoins".to_owned(),
                count_text(times.last_session.map(|times| times.rejoins)),
                count_text(times.all_time.map(|times| times.rejoins)),
            ],
            vec![
                "First seen".to_owned(),
                time_text(times.last_session.map(|times| times.first_seen)),
                time_text(times.all_time.map(|times| times.first_seen)),
            ],
            vec![
                "Last seen".to_owned(),
                time_text(times.last_session.map(|times| times.last_seen)),
                time_text(times.all_time.map(|times| times.last_seen)),
            ],
            vec![
                "Last rejoin".to_owned(),
                rejoin_text(times.last_session.and_then(|times| times.last_rejoin)),
                rejoin_text(times.all_time.and_then(|times| times.last_rejoin)),
            ],
            vec![
                "Time stayed".to_owned(),
                stay_text(times.last_session.map(|times| times.stayed)),
                stay_text(times.all_time.map(|times| times.stayed)),
            ],
        ]
        .into_iter(),
    )
}

fn count_text(count: Option<u64>) -> String {
    count.map_or_else(|| wording::UNKNOWN.to_owned(), |count| count.to_string())
}

fn time_text(time: Option<SystemTime>) -> String {
    time.map_or_else(|| wording::UNKNOWN.to_owned(), wording::utc)
}

fn rejoin_text(time: Option<SystemTime>) -> String {
    time.map_or_else(|| "Never".to_owned(), wording::utc)
}

fn stay_text(stayed: Option<Duration>) -> String {
    stayed.map_or_else(|| wording::UNKNOWN.to_owned(), wording::duration)
}

fn joins_of(found: &PeerHistory) -> Vec<String> {
    found
        .joins
        .iter()
        .flat_map(|join| {
            [
                format!(
                    "  Sniff {}, from {} to {}, sent {}, received {}",
                    join.sniff,
                    wording::utc(join.first),
                    wording::utc(join.last),
                    wording::traffic(join.sent),
                    wording::traffic(join.received)
                ),
                ports("Peer", join.remote_ports),
                ports("Console", join.local_ports),
                peaks("sent", join.sent_peaks),
                peaks("received", join.received_peaks),
                size_line("Sent", join.sent),
                size_line("Received", join.received),
                gaps_line(join.gaps),
            ]
        })
        .collect()
}

fn ports(side: &str, trail: Option<PortTrail>) -> String {
    match trail {
        Some(trail) => format!("  {side} ports: {trail}"),
        None => format!("  {side} ports: none"),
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

fn size_line(direction: &str, traffic: Traffic) -> String {
    match (traffic.sizes, traffic.average_size()) {
        (Some(sizes), Some(average)) => format!(
            "    {direction} packet sizes: {} smallest, {average} average, {} largest",
            text::size(u64::from(sizes.smallest)),
            text::size(u64::from(sizes.largest))
        ),
        _ if traffic.packets == 0 => format!("    {direction} packet sizes: none"),
        _ => format!("    {direction} packet sizes: not recorded"),
    }
}

fn gaps_line(gaps: Option<Spread>) -> String {
    let Some(spread) = gaps else {
        return "  Time between packets: none".to_owned();
    };
    format!(
        "  Time between packets: {} ms median, {} to {} ms middle half, {} ms smallest, {} ms largest, over the last {}",
        milliseconds(spread.median),
        milliseconds(spread.lower_quartile),
        milliseconds(spread.upper_quartile),
        milliseconds(spread.minimum),
        milliseconds(spread.maximum),
        spread.count
    )
}

fn milliseconds(microseconds: u64) -> String {
    let whole = microseconds / 1_000;
    let fraction = microseconds % 1_000;
    if fraction == 0 {
        return whole.to_string();
    }
    format!("{whole}.{fraction:03}")
        .trim_end_matches('0')
        .to_owned()
}

#[cfg(test)]
mod tests {
    use std::time::SystemTime;

    use sniffer_engine::analysis::Spread;
    use sniffer_engine::peers::Traffic;
    use sniffer_engine::ports::PortTrail;
    use sniffer_engine::rates::{Peak, Rate};
    use sniffer_engine::test_support::Sizes;

    use super::{Peaks, gaps_line, milliseconds, peaks, ports, size_line};

    #[test]
    fn words_the_gaps_between_the_packets_a_peer_sent() {
        assert_eq!(gaps_line(None), "  Time between packets: none");
        assert_eq!(
            gaps_line(Some(Spread {
                count: 64,
                minimum: 2_100,
                lower_quartile: 15_900,
                median: 16_600,
                upper_quartile: 17_200,
                maximum: 240_000,
            })),
            "  Time between packets: 16.6 ms median, 15.9 to 17.2 ms middle half, 2.1 ms smallest, 240 ms largest, over the last 64"
        );
    }

    #[test]
    fn words_a_gap_below_a_millisecond() {
        assert_eq!(milliseconds(20), "0.02");
        assert_eq!(milliseconds(16_600), "16.6");
        assert_eq!(milliseconds(240_000), "240");
    }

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

    #[test]
    fn words_each_directions_packet_sizes() {
        assert_eq!(
            size_line(
                "Sent",
                Traffic {
                    packets: 2,
                    bytes: 168,
                    sizes: Some(Sizes {
                        smallest: 48,
                        largest: 120
                    })
                }
            ),
            "    Sent packet sizes: 48 B smallest, 84.0 B average, 120 B largest"
        );
        assert_eq!(
            size_line(
                "Received",
                Traffic {
                    packets: 0,
                    bytes: 0,
                    sizes: None
                }
            ),
            "    Received packet sizes: none"
        );
        assert_eq!(
            size_line(
                "Sent",
                Traffic {
                    packets: 2,
                    bytes: 168,
                    sizes: None
                }
            ),
            "    Sent packet sizes: not recorded"
        );
    }

    #[test]
    fn words_a_joins_ports_or_none_from_an_older_file() {
        let mut trail = PortTrail::of(3074);
        for port in [50_000, 50_001, 61_234] {
            trail.add(port);
        }
        assert_eq!(
            ports("Peer", Some(trail)),
            "  Peer ports: first 3074, last 61234, between 50000 50001, 3 changes"
        );
        assert_eq!(ports("Console", None), "  Console ports: none");
    }
}
