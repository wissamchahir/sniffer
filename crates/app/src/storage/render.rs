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
            .enumerate()
            .map(|(index, found)| {
                format!(
                    "{}. {} {}",
                    index.saturating_add(1),
                    found.address,
                    wording::peer_summary(found)
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    }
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
            Json::optional(found.notes.label.as_ref(), |label| Json::text(&label.text)),
        ),
        (
            "note",
            Json::optional(found.notes.note.as_ref(), |note| Json::text(&note.text)),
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

const SENT_KEYS: [&str; 10] = [
    "sent_bytes",
    "sent_packets",
    "sent_smallest_packet",
    "sent_largest_packet",
    "sent_packets_peak",
    "sent_packets_peak_bytes",
    "sent_packets_peak_at",
    "sent_bytes_peak_packets",
    "sent_bytes_peak",
    "sent_bytes_peak_at",
];
const RECEIVED_KEYS: [&str; 10] = [
    "received_bytes",
    "received_packets",
    "received_smallest_packet",
    "received_largest_packet",
    "received_packets_peak",
    "received_packets_peak_bytes",
    "received_packets_peak_at",
    "received_bytes_peak_packets",
    "received_bytes_peak",
    "received_bytes_peak_at",
];
const REMOTE_PORT_KEYS: [&str; 5] = [
    "remote_ports_first",
    "remote_ports_last",
    "remote_ports_between",
    "remote_ports_has_more",
    "remote_ports_changes",
];
const LOCAL_PORT_KEYS: [&str; 5] = [
    "local_ports_first",
    "local_ports_last",
    "local_ports_between",
    "local_ports_has_more",
    "local_ports_changes",
];
const GAP_KEYS: [&str; 6] = [
    "received_gap_count",
    "received_gap_smallest",
    "received_gap_lower_quartile",
    "received_gap_median",
    "received_gap_upper_quartile",
    "received_gap_largest",
];

fn join_json(join: &StoredJoin) -> Json {
    let mut members = vec![
        ("sniff", Json::Written(join.sniff.to_string())),
        ("session_first_seen", Json::Time(join.first)),
        ("session_last_seen", Json::Time(join.last)),
    ];
    members.extend(
        SENT_KEYS
            .into_iter()
            .zip(traffic_json(join.sent, join.sent_peaks)),
    );
    members.extend(
        RECEIVED_KEYS
            .into_iter()
            .zip(traffic_json(join.received, join.received_peaks)),
    );
    members.extend(
        REMOTE_PORT_KEYS
            .into_iter()
            .zip(ports_json(join.remote_ports)),
    );
    members.extend(
        LOCAL_PORT_KEYS
            .into_iter()
            .zip(ports_json(join.local_ports)),
    );
    members.extend(GAP_KEYS.into_iter().zip(gaps_json(join.gaps)));
    Json::Object(members)
}

fn traffic_json(traffic: Traffic, peaks: Peaks) -> [Json; 10] {
    let rate = |peak: Option<Peak>, read: fn(Peak) -> u64| {
        Json::optional(peak, |peak| Json::Number(read(peak)))
    };
    let start = |peak: Option<Peak>| Json::optional(peak, |peak| Json::Time(peak.start));
    [
        Json::count(traffic.bytes),
        Json::count(traffic.packets),
        Json::optional(traffic.sizes, |sizes| Json::count(sizes.smallest)),
        Json::optional(traffic.sizes, |sizes| Json::count(sizes.largest)),
        rate(peaks.packets, |peak| u64::from(peak.rate.packets)),
        rate(peaks.packets, |peak| peak.rate.bytes),
        start(peaks.packets),
        rate(peaks.bytes, |peak| u64::from(peak.rate.packets)),
        rate(peaks.bytes, |peak| peak.rate.bytes),
        start(peaks.bytes),
    ]
}

fn ports_json(trail: Option<PortTrail>) -> [Json; 5] {
    let Some(trail) = trail else {
        return [Json::Null, Json::Null, Json::Null, Json::Null, Json::Null];
    };
    let between: Vec<String> = trail.between.ports().map(|port| port.to_string()).collect();
    [
        Json::count(trail.first),
        Json::count(trail.last),
        Json::text(between.join(" ")),
        Json::Flag(trail.has_more),
        Json::count(trail.changes),
    ]
}

fn gaps_json(gaps: Option<Spread>) -> [Json; 6] {
    let Some(gaps) = gaps else {
        return [
            Json::Null,
            Json::Null,
            Json::Null,
            Json::Null,
            Json::Null,
            Json::Null,
        ];
    };
    [
        Json::count(gaps.count),
        Json::Number(gaps.minimum),
        Json::Number(gaps.lower_quartile),
        Json::Number(gaps.median),
        Json::Number(gaps.upper_quartile),
        Json::Number(gaps.maximum),
    ]
}
