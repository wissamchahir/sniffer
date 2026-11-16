use std::net::IpAddr;
use std::time::SystemTime;

use sniffer_engine::analysis::Spread;
use sniffer_engine::export::json_row;
use sniffer_engine::local_time::PeerTime;
use sniffer_engine::peers::Traffic;
use sniffer_engine::ports::PortTrail;
use sniffer_engine::rates::{Peak, Peaks};
use sniffer_engine::sightings::Sighting;
use sniffer_engine::storage::{PeerHistory, PeerNotes, StoredJoin};
use sniffer_engine::times::PeerTimes;

use crate::json::Json;
use crate::table;
use crate::wording;

pub(super) fn peer(
    peer: IpAddr,
    notes: &PeerNotes,
    found: Option<&PeerHistory>,
    details: &[String],
) -> String {
    let mut lines = vec![peer.to_string()];
    lines.extend(wording::peer_notes(notes));
    lines.extend(details.iter().cloned());
    lines.extend(history_of(found));
    format!("{}\n", lines.join("\n"))
}

fn history_of(found: Option<&PeerHistory>) -> Vec<String> {
    match found {
        None => vec![wording::NEVER_SEEN.to_owned()],
        Some(found) => {
            let mut lines = vec![wording::peer_summary(found), wording::seen(found.seen)];
            lines.extend(table::lines(
                wording::times_rows(PeerTimes::of_history(found)).into_iter(),
            ));
            lines.extend(found.joins.iter().flat_map(wording::join_lines));
            lines
        }
    }
}

pub(super) fn history(found: &[PeerHistory]) -> String {
    let lines = if found.is_empty() {
        vec![wording::EMPTY_HISTORY.to_owned()]
    } else {
        found
            .iter()
            .enumerate()
            .map(|(index, found)| {
                format!(
                    "{}. {} {}",
                    index.saturating_add(1),
                    found.address,
                    wording::peer_summary(found)
                )
            })
            .collect()
    };
    format!("{}\n", lines.join("\n"))
}

pub(super) struct Found<'found> {
    pub(super) notes: &'found PeerNotes,
    pub(super) history: Option<&'found PeerHistory>,
    pub(super) sighting: Option<&'found Sighting>,
    pub(super) peer_time: Option<&'found PeerTime>,
    pub(super) now: SystemTime,
}

pub(super) fn peer_json(peer: IpAddr, found: &Found<'_>) -> Json {
    let zone = found.peer_time.map(|peer_time| &peer_time.zone);
    Json::Object(vec![
        ("address", Json::address(peer)),
        (
            "label",
            Json::optional(found.notes.label.as_ref(), Json::text),
        ),
        (
            "note",
            Json::optional(found.notes.note.as_ref(), Json::text),
        ),
        ("lists", Json::list(&found.notes.lists, Json::text)),
        (
            "time_zone",
            Json::optional(zone, |zone| Json::text(zone.value.as_str())),
        ),
        (
            "time_zone_source",
            Json::optional(zone, |zone| Json::text(zone.source.origin.to_string())),
        ),
        (
            "time_zone_source_date",
            Json::optional(zone, |zone| Json::Time(zone.source.as_of)),
        ),
        (
            "sighting",
            Json::optional(found.sighting, |sighting| {
                Json::Written(json_row(sighting, found.now))
            }),
        ),
        ("history", Json::optional(found.history, history_json)),
    ])
}

pub(super) fn history_list_json(found: &[PeerHistory]) -> Json {
    Json::Object(vec![(
        "peers",
        Json::list(found.iter().enumerate(), |(index, found)| {
            let mut members = vec![
                ("row", Json::count(index.saturating_add(1))),
                ("address", Json::address(found.address)),
            ];
            members.extend(summary(found));
            Json::Object(members)
        }),
    )])
}

fn summary(found: &PeerHistory) -> Vec<(&'static str, Json)> {
    vec![
        ("first_seen", Json::Time(found.first_seen)),
        ("last_seen", Json::Time(found.last_seen)),
        ("sniffs", Json::count(found.sniffs)),
        ("joins", Json::count(found.join_count)),
        ("rejoins", Json::count(found.rejoins())),
    ]
}

fn history_json(found: &PeerHistory) -> Json {
    let mut members = summary(found);
    members.extend([
        ("seen_day", Json::count(found.seen.day)),
        ("seen_week", Json::count(found.seen.week)),
        ("seen_month", Json::count(found.seen.month)),
        ("seen_year", Json::count(found.seen.year)),
        ("seen_all_time", Json::count(found.seen.all_time)),
        ("sessions", Json::list(&found.joins, join_json)),
    ]);
    Json::Object(members)
}

struct TrafficKeys {
    bytes: &'static str,
    packets: &'static str,
    smallest_packet: &'static str,
    largest_packet: &'static str,
    packets_peak: &'static str,
    packets_peak_bytes: &'static str,
    packets_peak_at: &'static str,
    bytes_peak_packets: &'static str,
    bytes_peak: &'static str,
    bytes_peak_at: &'static str,
}

const SENT_KEYS: TrafficKeys = TrafficKeys {
    bytes: "sent_bytes",
    packets: "sent_packets",
    smallest_packet: "sent_smallest_packet",
    largest_packet: "sent_largest_packet",
    packets_peak: "sent_packets_peak",
    packets_peak_bytes: "sent_packets_peak_bytes",
    packets_peak_at: "sent_packets_peak_at",
    bytes_peak_packets: "sent_bytes_peak_packets",
    bytes_peak: "sent_bytes_peak",
    bytes_peak_at: "sent_bytes_peak_at",
};

const RECEIVED_KEYS: TrafficKeys = TrafficKeys {
    bytes: "received_bytes",
    packets: "received_packets",
    smallest_packet: "received_smallest_packet",
    largest_packet: "received_largest_packet",
    packets_peak: "received_packets_peak",
    packets_peak_bytes: "received_packets_peak_bytes",
    packets_peak_at: "received_packets_peak_at",
    bytes_peak_packets: "received_bytes_peak_packets",
    bytes_peak: "received_bytes_peak",
    bytes_peak_at: "received_bytes_peak_at",
};

struct PortKeys {
    first: &'static str,
    last: &'static str,
    between: &'static str,
    has_more: &'static str,
    changes: &'static str,
}

const REMOTE_PORT_KEYS: PortKeys = PortKeys {
    first: "remote_ports_first",
    last: "remote_ports_last",
    between: "remote_ports_between",
    has_more: "remote_ports_has_more",
    changes: "remote_ports_changes",
};

const LOCAL_PORT_KEYS: PortKeys = PortKeys {
    first: "local_ports_first",
    last: "local_ports_last",
    between: "local_ports_between",
    has_more: "local_ports_has_more",
    changes: "local_ports_changes",
};

fn join_json(join: &StoredJoin) -> Json {
    let mut members = vec![
        ("sniff", Json::Written(join.sniff.to_string())),
        ("session_first_seen", Json::Time(join.first)),
        ("session_last_seen", Json::Time(join.last)),
    ];
    members.extend(traffic_json(&SENT_KEYS, join.sent, join.sent_peaks));
    members.extend(traffic_json(
        &RECEIVED_KEYS,
        join.received,
        join.received_peaks,
    ));
    members.extend(ports_json(&REMOTE_PORT_KEYS, join.remote_ports));
    members.extend(ports_json(&LOCAL_PORT_KEYS, join.local_ports));
    members.extend(gaps_json(join.gaps));
    Json::Object(members)
}

fn traffic_json(keys: &TrafficKeys, traffic: Traffic, peaks: Peaks) -> [(&'static str, Json); 10] {
    let rate = |peak: Option<Peak>, read: fn(Peak) -> u64| {
        Json::optional(peak, |peak| Json::Number(read(peak)))
    };
    let start = |peak: Option<Peak>| Json::optional(peak, |peak| Json::Time(peak.start));
    [
        (keys.bytes, Json::count(traffic.bytes)),
        (keys.packets, Json::count(traffic.packets)),
        (
            keys.smallest_packet,
            Json::optional(traffic.sizes, |sizes| Json::count(sizes.smallest)),
        ),
        (
            keys.largest_packet,
            Json::optional(traffic.sizes, |sizes| Json::count(sizes.largest)),
        ),
        (
            keys.packets_peak,
            rate(peaks.packets, |peak| u64::from(peak.rate.packets)),
        ),
        (
            keys.packets_peak_bytes,
            rate(peaks.packets, |peak| peak.rate.bytes),
        ),
        (keys.packets_peak_at, start(peaks.packets)),
        (
            keys.bytes_peak_packets,
            rate(peaks.bytes, |peak| u64::from(peak.rate.packets)),
        ),
        (keys.bytes_peak, rate(peaks.bytes, |peak| peak.rate.bytes)),
        (keys.bytes_peak_at, start(peaks.bytes)),
    ]
}

fn ports_json(keys: &PortKeys, trail: Option<PortTrail>) -> [(&'static str, Json); 5] {
    let between = trail.map(|trail| {
        trail
            .between
            .ports()
            .map(|port| port.to_string())
            .collect::<Vec<_>>()
            .join(" ")
    });
    [
        (
            keys.first,
            Json::optional(trail, |trail| Json::count(trail.first)),
        ),
        (
            keys.last,
            Json::optional(trail, |trail| Json::count(trail.last)),
        ),
        (keys.between, Json::optional(between, Json::text)),
        (
            keys.has_more,
            Json::optional(trail, |trail| Json::Flag(trail.has_more)),
        ),
        (
            keys.changes,
            Json::optional(trail, |trail| Json::count(trail.changes)),
        ),
    ]
}

fn gaps_json(gaps: Option<Spread>) -> [(&'static str, Json); 6] {
    [
        (
            "received_gap_count",
            Json::optional(gaps, |gaps| Json::count(gaps.count)),
        ),
        (
            "received_gap_smallest",
            Json::optional(gaps, |gaps| Json::Number(gaps.minimum)),
        ),
        (
            "received_gap_lower_quartile",
            Json::optional(gaps, |gaps| Json::Number(gaps.lower_quartile)),
        ),
        (
            "received_gap_median",
            Json::optional(gaps, |gaps| Json::Number(gaps.median)),
        ),
        (
            "received_gap_upper_quartile",
            Json::optional(gaps, |gaps| Json::Number(gaps.upper_quartile)),
        ),
        (
            "received_gap_largest",
            Json::optional(gaps, |gaps| Json::Number(gaps.maximum)),
        ),
    ]
}
