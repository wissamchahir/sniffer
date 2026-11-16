use std::net::IpAddr;
use std::time::SystemTime;

use sniffer_engine::export::{join_json, json_row};
use sniffer_engine::local_time::PeerTime;
use sniffer_engine::sightings::Sighting;
use sniffer_engine::storage::{PeerHistory, PeerNotes, PeerSummary};
use sniffer_engine::times::Overview;

use crate::json::Json;
use crate::table;
use crate::wording;

pub(super) struct Found<'found> {
    pub(super) notes: &'found PeerNotes,
    pub(super) history: Option<&'found PeerHistory>,
    pub(super) sighting: Option<&'found Sighting>,
    pub(super) peer_time: Option<&'found PeerTime>,
    pub(super) now: SystemTime,
}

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
    table::text(&lines)
}

fn history_of(found: Option<&PeerHistory>) -> Vec<String> {
    match found {
        None => vec![wording::NEVER_SEEN.to_owned()],
        Some(present_found) => {
            let mut lines = vec![
                wording::peer_summary(&present_found.summary),
                wording::seen(present_found.summary.seen),
            ];
            lines.extend(table::lines(
                wording::times_rows(Overview::of_history(present_found)).into_iter(),
            ));
            lines.extend(present_found.joins.iter().flat_map(wording::join_lines));
            lines
        }
    }
}

pub(super) fn history(found: &[PeerSummary]) -> String {
    let lines = if found.is_empty() {
        vec![wording::EMPTY_HISTORY.to_owned()]
    } else {
        found
            .iter()
            .enumerate()
            .map(|(index, found_summary)| {
                format!(
                    "{}. {} {}",
                    index.saturating_add(1),
                    found_summary.address,
                    wording::peer_summary(found_summary)
                )
            })
            .collect()
    };
    table::text(&lines)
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
            Json::optional(zone, |present_zone| Json::text(present_zone.value.as_str())),
        ),
        (
            "time_zone_source",
            Json::optional(zone, |present_zone| {
                Json::text(present_zone.source.origin.to_string())
            }),
        ),
        (
            "time_zone_source_date",
            Json::optional(zone, |present_zone| Json::Time(present_zone.source.as_of)),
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

pub(super) fn history_list_json(found: &[PeerSummary]) -> Json {
    Json::Object(vec![(
        "peers",
        Json::list(found.iter().enumerate(), |(index, found_summary)| {
            let mut members = vec![
                ("row", Json::count(index.saturating_add(1))),
                ("address", Json::address(found_summary.address)),
            ];
            members.extend(summary(found_summary));
            Json::Object(members)
        }),
    )])
}

fn summary(found: &PeerSummary) -> Vec<(&'static str, Json)> {
    vec![
        ("first_seen", Json::Time(found.first_seen)),
        ("last_seen", Json::Time(found.last_seen)),
        ("sniffs", Json::count(found.sniffs)),
        ("joins", Json::count(found.join_count)),
        ("rejoins", Json::count(found.rejoins())),
    ]
}

fn history_json(found: &PeerHistory) -> Json {
    let mut members = summary(&found.summary);
    let seen = found.summary.seen;
    members.extend([
        ("seen_day", Json::count(seen.day)),
        ("seen_week", Json::count(seen.week)),
        ("seen_month", Json::count(seen.month)),
        ("seen_year", Json::count(seen.year)),
        ("seen_all_time", Json::count(seen.all_time)),
        (
            "sessions",
            Json::list(&found.joins, |join| Json::Written(join_json(join))),
        ),
    ]);
    Json::Object(members)
}
