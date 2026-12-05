use sniffer_engine::analysis::Spread;
use sniffer_engine::peers::Traffic;
use sniffer_engine::ports::PortTrail;
use sniffer_engine::rates::{Peak, Peaks};
use sniffer_engine::storage::{PeerNotes, PeerSummary, SeenCounts, StoredJoin};
use sniffer_engine::text;
use sniffer_engine::times::Overview;

use super::general::{MICROSECONDS_PER_MILLISECOND, NONE, counted, packets_text};
use super::sightings::NEVER;
use super::{UNKNOWN, date_time, duration, shown, traffic};

pub(crate) const NEVER_SEEN: &str = "Never seen.";
pub(crate) const EMPTY_HISTORY: &str = "Your history is empty.";

pub(crate) fn peer_summary(found: &PeerSummary) -> String {
    format!(
        "Seen in {}, {}, {}, first {}, last {}",
        counted(found.sniffs, "sniff", "sniffs"),
        counted(found.join_count, "join", "joins"),
        counted(found.rejoins(), "rejoin", "rejoins"),
        date_time(found.first_seen),
        date_time(found.last_seen)
    )
}

pub(crate) fn seen(seen: SeenCounts) -> String {
    format!(
        "Seen in {} in the last 24 hours, {} in 7 days, {} in 30 days, {} in 365 days, {} in all",
        counted(seen.day, "session", "sessions"),
        seen.week,
        seen.month,
        seen.year,
        seen.all_time
    )
}

pub(crate) fn peer_notes(notes: &PeerNotes) -> [String; 3] {
    let lists: Vec<String> = notes.lists.iter().map(|list| shown(list)).collect();
    [
        format!("Label: {}", or_text(notes.label.as_deref(), NONE, shown)),
        format!("Note: {}", or_text(notes.note.as_deref(), NONE, shown)),
        format!(
            "Lists: {}",
            if lists.is_empty() {
                NONE.to_owned()
            } else {
                lists.join(", ")
            }
        ),
    ]
}

pub(crate) fn times_rows(times: Overview) -> [Vec<String>; 6] {
    [
        vec![
            String::new(),
            "Last session".to_owned(),
            "All time".to_owned(),
        ],
        vec![
            "Rejoins".to_owned(),
            or_text(
                times
                    .last_session
                    .map(|present_times| present_times.rejoins),
                UNKNOWN,
                |count| count.to_string(),
            ),
            or_text(
                times.all_time.map(|present_times| present_times.rejoins),
                UNKNOWN,
                |count| count.to_string(),
            ),
        ],
        vec![
            "First seen".to_owned(),
            or_text(
                times
                    .last_session
                    .map(|present_times| present_times.first_seen),
                UNKNOWN,
                date_time,
            ),
            or_text(
                times.all_time.map(|present_times| present_times.first_seen),
                UNKNOWN,
                date_time,
            ),
        ],
        vec![
            "Last seen".to_owned(),
            or_text(
                times
                    .last_session
                    .map(|present_times| present_times.last_seen),
                UNKNOWN,
                date_time,
            ),
            or_text(
                times.all_time.map(|present_times| present_times.last_seen),
                UNKNOWN,
                date_time,
            ),
        ],
        vec![
            "Last rejoin".to_owned(),
            or_text(
                times
                    .last_session
                    .and_then(|present_times| present_times.last_rejoin),
                NEVER,
                date_time,
            ),
            or_text(
                times
                    .all_time
                    .and_then(|present_times| present_times.last_rejoin),
                NEVER,
                date_time,
            ),
        ],
        vec![
            "Time stayed".to_owned(),
            or_text(
                times.last_session.map(|present_times| present_times.stayed),
                UNKNOWN,
                duration,
            ),
            or_text(
                times.all_time.map(|present_times| present_times.stayed),
                UNKNOWN,
                duration,
            ),
        ],
    ]
}

fn or_text<Value>(
    value: Option<Value>,
    absent: &str,
    show: impl FnOnce(Value) -> String,
) -> String {
    value.map_or_else(|| absent.to_owned(), show)
}

pub(crate) fn join_lines(join: &StoredJoin) -> [String; 8] {
    [
        format!(
            "  Sniff {}, from {} to {}, sent {}, received {}",
            join.sniff,
            date_time(join.first),
            date_time(join.last),
            traffic(join.sent),
            traffic(join.received)
        ),
        ports("Peer", join.remote_ports),
        ports("Console", join.local_ports),
        peaks("sent", join.sent_peaks),
        peaks("received", join.received_peaks),
        size_line("Sent", join.sent),
        size_line("Received", join.received),
        gaps_line(join.gaps),
    ]
}

pub(crate) fn port_trail(trail: &PortTrail) -> String {
    let between = if trail.between.count() == 0 {
        NONE.to_owned()
    } else {
        trail
            .between
            .ports()
            .map(|port| port.to_string())
            .collect::<Vec<_>>()
            .join(" ")
    };
    let more = if trail.has_more { ", and more" } else { "" };
    format!(
        "first {}, last {}, between {between}{more}, {}",
        trail.first,
        trail.last,
        counted(trail.changes, "change", "changes")
    )
}

fn ports(side: &str, trail: Option<PortTrail>) -> String {
    match trail {
        Some(present_trail) => format!("  {side} ports: {}", port_trail(&present_trail)),
        None => format!("  {side} ports: {NONE}"),
    }
}

fn peaks(direction: &str, peaks: Peaks) -> String {
    if peaks.packets.is_none() && peaks.bytes.is_none() {
        return format!("  Highest {direction}: {NONE}");
    }
    format!(
        "  Highest {direction}: {}, {}",
        peak(peaks.packets, |peak| format!(
            "{}/s at {}",
            packets_text(peak.rate.packets),
            text::date_time(peak.start)
        )),
        peak(peaks.bytes, |peak| format!(
            "{}/s at {}",
            text::size(peak.rate.bytes),
            text::date_time(peak.start)
        ))
    )
}

fn peak(given: Option<Peak>, written: impl FnOnce(Peak) -> String) -> String {
    given.map_or_else(|| NONE.to_owned(), written)
}

fn size_line(direction: &str, traffic: Traffic) -> String {
    match (traffic.sizes, traffic.average_size()) {
        (Some(sizes), Some(average)) => format!(
            "    {direction} packet sizes: {} smallest, {} average, {} largest",
            text::size(u64::from(sizes.smallest)),
            text::average_size(average),
            text::size(u64::from(sizes.largest))
        ),
        _ if traffic.packets == 0 => format!("    {direction} packet sizes: {NONE}"),
        _ => format!("    {direction} packet sizes: not recorded"),
    }
}

fn gaps_line(gaps: Option<Spread>) -> String {
    let Some(spread) = gaps else {
        return format!("  Time between packets: {NONE}");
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
    let whole = microseconds / MICROSECONDS_PER_MILLISECOND;
    let fraction = microseconds % MICROSECONDS_PER_MILLISECOND;
    if fraction == 0 {
        return whole.to_string();
    }
    format!("{whole}.{fraction:03}")
        .trim_end_matches('0')
        .to_owned()
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::{Duration, SystemTime};

    use sniffer_engine::analysis::Spread;
    use sniffer_engine::peers::Traffic;
    use sniffer_engine::ports::PortTrail;
    use sniffer_engine::rates::{Peak, Rate};
    use sniffer_engine::storage::{PeerSummary, SeenCounts};
    use sniffer_engine::testing::Sizes;

    use super::{
        Peaks, gaps_line, milliseconds, peaks, peer_summary, port_trail, ports, seen, size_line,
    };

    #[test]
    fn words_the_ports_a_peer_used_and_how_often_they_changed() {
        let mut trail = PortTrail::of(50_000);
        assert_eq!(
            port_trail(&trail),
            "first 50000, last 50000, between none, 0 changes"
        );
        trail.add(50_001);
        assert_eq!(
            port_trail(&trail),
            "first 50000, last 50001, between none, 1 change"
        );
        let mut busy = PortTrail::of(1);
        for port in 2..=12 {
            busy.add(port);
        }
        assert_eq!(
            port_trail(&busy),
            "first 1, last 12, between 2 3 4 5 6 7 8 9, and more, 11 changes"
        );
    }

    #[test]
    fn words_the_seen_line_with_sessions_and_each_period() {
        assert_eq!(
            seen(SeenCounts {
                day: 2,
                week: 5,
                month: 9,
                year: 9,
                all_time: 14,
            }),
            "Seen in 2 sessions in the last 24 hours, 5 in 7 days, 9 in 30 days, 9 in 365 days, 14 in all"
        );
        assert_eq!(
            seen(SeenCounts {
                day: 1,
                week: 1,
                month: 1,
                year: 1,
                all_time: 1,
            }),
            "Seen in 1 session in the last 24 hours, 1 in 7 days, 1 in 30 days, 1 in 365 days, 1 in all"
        );
    }

    #[test]
    fn words_a_peer_history_with_its_counts_and_dates() {
        let first = SystemTime::UNIX_EPOCH + Duration::from_secs(1_762_527_385);
        let last = first + Duration::from_secs(3_600);
        let found = PeerSummary {
            address: IpAddr::V4(Ipv4Addr::new(74, 125, 250, 129)),
            first_seen: first,
            last_seen: last,
            sniffs: 1,
            join_count: 3,
            seen: SeenCounts::default(),
        };
        assert_eq!(
            peer_summary(&found),
            "Seen in 1 sniff, 3 joins, 2 rejoins, first 2025-11-07 14:56, last 2025-11-07 15:56"
        );
    }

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
            "  Highest sent: 1 packet/s at 1970-01-01 00:00, none"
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
