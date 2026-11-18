mod players;

use std::iter;
use std::time::SystemTime;

use sniffer_engine::capturing::Snapshot;
use sniffer_engine::hiding::Rule;
use sniffer_engine::line::Quality;
use sniffer_engine::local_time::PeerTime;
use sniffer_engine::peers::Traffic;
use sniffer_engine::processes::ProcessName;
use sniffer_engine::rates::Rates;
use sniffer_engine::session::{Kind, State};
use sniffer_engine::sightings::{Sighting, Sightings};
use sniffer_engine::source::Source;

use crate::display;
use crate::table;
use crate::wording::{self, UNKNOWN};

pub(crate) use self::players::{ColumnSet, Shown, WatchTable};

const ADDRESS_WIDTH: usize = 15;

#[derive(Clone, Copy)]
pub(crate) enum SightingsLayout<'view> {
    Watch {
        line: Option<&'view Quality>,
        watching: Option<&'view str>,
        table: WatchTable<'view>,
    },
    Types,
}

impl<'view> SightingsLayout<'view> {
    fn is_watch(self) -> bool {
        matches!(self, Self::Watch { .. })
    }

    fn line(self) -> Option<&'view Quality> {
        match self {
            Self::Watch { line, .. } => line,
            Self::Types => None,
        }
    }

    fn watching(self) -> Option<&'view str> {
        match self {
            Self::Watch { watching, .. } => watching,
            Self::Types => None,
        }
    }
}

struct Context {
    now: SystemTime,
    is_measured: bool,
}

struct Column {
    heading: &'static str,
    is_watch_only: bool,
    cell: fn(&Sighting, &Context) -> String,
}

pub(crate) fn render(
    capture: &Snapshot,
    sightings: &Sightings,
    now: SystemTime,
    layout: SightingsLayout<'_>,
) -> String {
    let mut lines = header_lines(capture, sightings, layout);
    if !capture.is_npcap_ready() {
        return table::text(&lines);
    }
    if layout.is_watch() {
        lines.extend(sightings.lobby.map(wording::lobby));
    }
    lines.extend(layout.line().map(wording::line));
    lines.extend(
        sightings
            .devices
            .iter()
            .map(|device| wording::device(device.device.address, device.maker.as_ref())),
    );
    let shown: Vec<&Sighting> = sightings
        .rows
        .iter()
        .filter(|sighting| sighting.is_shown())
        .collect();
    match layout {
        SightingsLayout::Watch { table, .. } if table.columns == ColumnSet::Players => {
            lines.extend(players::table(&shown, now, sightings.is_measured, table));
            lines.extend(hidden_lines(sightings, ADDRESS_WIDTH));
            lines.extend(problems(sightings));
        }
        SightingsLayout::Watch { .. } => {
            if !shown.is_empty() {
                lines.extend(peer_table(&shown, now, layout, sightings.is_measured));
            }
            lines.extend(hidden_lines(sightings, ADDRESS_WIDTH));
            lines.extend(problems(sightings));
            lines.extend(lookups(sightings));
        }
        SightingsLayout::Types => {
            if !shown.is_empty() {
                lines.extend(peer_table(&shown, now, layout, sightings.is_measured));
            }
            let width = widest_address(sightings.rows.iter());
            lines.extend(
                shown
                    .iter()
                    .map(|sighting| classification_row(sighting, width)),
            );
            lines.extend(hidden_lines(sightings, width));
        }
    }
    table::text(&lines)
}

fn header_lines(
    capture: &Snapshot,
    sightings: &Sightings,
    layout: SightingsLayout<'_>,
) -> Vec<String> {
    let mut lines = display::capture_lines(capture, sightings.rows.len());
    lines.extend(
        layout
            .watching()
            .into_iter()
            .flat_map(str::lines)
            .map(str::to_owned),
    );
    lines
}

fn peer_table(
    shown: &[&Sighting],
    now: SystemTime,
    layout: SightingsLayout<'_>,
    is_measured: bool,
) -> Vec<String> {
    let columns = columns_for(layout, shown);
    let context = Context { now, is_measured };
    table::lines(
        iter::once(
            columns
                .iter()
                .map(|column| column.heading.to_owned())
                .collect(),
        )
        .chain(shown.iter().map(|sighting| {
            columns
                .iter()
                .map(|column| (column.cell)(sighting, &context))
                .collect()
        })),
    )
}

pub(crate) fn classification_rows(sightings: &Sightings) -> String {
    if sightings.rows.is_empty() {
        return String::new();
    }
    let width = widest_address(sightings.rows.iter());
    let rows: Vec<String> = sightings
        .rows
        .iter()
        .map(|sighting| classification_row(sighting, width))
        .collect();
    table::text(&rows)
}

fn process(sighting: &Sighting) -> Option<&str> {
    sighting.process.as_ref().map(ProcessName::as_str)
}

pub(crate) fn peer_details(sighting: &Sighting, peer_time: Option<&PeerTime>) -> Vec<String> {
    let [country_label, place, network, kind, organization, hostname] = wording::PEER_DETAIL_LABELS;
    [
        detail(
            country_label,
            sighting
                .country
                .as_ref()
                .map(|located_country| wording::shown(&located_country.code)),
            sighting.country_source,
        ),
        detail(
            place,
            sighting.place.as_ref().map(wording::place),
            sighting.place_source,
        ),
        peer_time.and_then(|present_peer_time| {
            detail(
                wording::ZONE_LABEL,
                Some(wording::zone(present_peer_time.zone.value)),
                Some(present_peer_time.zone.source),
            )
        }),
        peer_time
            .and_then(|present_peer_time| present_peer_time.time)
            .map(wording::local_time_detail),
        detail(
            network,
            sighting.network.as_ref().map(wording::network_name),
            sighting.network_source,
        ),
        detail(
            kind,
            Some(wording::classification(
                &sighting.classification,
                sighting.is_tunnel,
            )),
            sighting.classification_source,
        ),
        sighting.classification_source.map(|_| {
            sourced(
                wording::OWNER_LABEL,
                wording::owner(sighting.owner),
                wording::OWNER_SOURCE,
            )
        }),
        detail(
            organization,
            sighting.organization.as_deref().map(wording::shown),
            sighting.organization_source,
        ),
        detail(
            hostname,
            sighting.hostname.as_ref().map(wording::hostname),
            sighting.hostname_source,
        ),
        sighting
            .rate_factors
            .and_then(wording::rate_factor)
            .map(|shown| {
                sourced(
                    wording::RATE_FACTOR_LABEL,
                    &shown,
                    wording::RATE_FACTOR_SOURCE,
                )
            }),
        sighting
            .traffic
            .and_then(|traffic| traffic.hops)
            .map(|trail| {
                sourced(
                    wording::HOPS_LABEL,
                    &wording::hops_detail(trail),
                    wording::HOPS_SOURCE,
                )
            }),
        players(sighting)
            .map(|shown| sourced(wording::PLAYERS_LABEL, &shown, wording::PLAYERS_SOURCE)),
        process(sighting).map(|process| {
            sourced(
                wording::PROCESS_HEADING,
                &wording::shown(process),
                wording::PROCESS_SOURCE,
            )
        }),
    ]
    .into_iter()
    .flatten()
    .collect()
}

fn detail(label: &str, shown: Option<String>, source: Option<Source>) -> Option<String> {
    Some(sourced(label, &shown?, &wording::source(source?)))
}

fn shown_or_empty(text: Option<&str>) -> String {
    text.map_or_else(String::new, wording::shown)
}

fn sourced(label: &str, shown: &str, source: &str) -> String {
    format!("{label}: {shown}, {source}")
}

fn columns_for(layout: SightingsLayout<'_>, shown: &[&Sighting]) -> Vec<Column> {
    let is_watch = layout.is_watch();
    let mut columns: Vec<Column> = all_columns()
        .into_iter()
        .filter(|column| is_watch || !column.is_watch_only)
        .collect();
    if is_watch && shown.iter().any(|sighting| process(sighting).is_some()) {
        columns.push(Column {
            heading: wording::PROCESS_HEADING,
            is_watch_only: true,
            cell: |sighting, _| shown_or_empty(process(sighting)),
        });
    }
    columns
}

fn all_columns() -> [Column; 19] {
    let [
        country,
        city,
        address,
        network,
        sent,
        sent_rate,
        received,
        received_rate,
        rate_factor,
        last_packet,
        hops,
        kind,
        owner,
        organization,
        label,
        seen_before,
        note,
        session,
        stayed_heading,
    ] = wording::SIGHTINGS_HEADINGS;
    [
        Column {
            heading: country,
            is_watch_only: false,
            cell: |sighting, _| {
                sighting
                    .country
                    .as_ref()
                    .map_or_else(|| UNKNOWN.to_owned(), |known| wording::shown(&known.code))
            },
        },
        Column {
            heading: city,
            is_watch_only: true,
            cell: |sighting, _| wording::place_text(sighting.place.as_ref()),
        },
        Column {
            heading: address,
            is_watch_only: false,
            cell: |sighting, _| sighting.address.to_string(),
        },
        Column {
            heading: network,
            is_watch_only: false,
            cell: |sighting, _| {
                sighting
                    .network
                    .as_ref()
                    .map_or_else(|| UNKNOWN.to_owned(), wording::network_name)
            },
        },
        Column {
            heading: sent,
            is_watch_only: false,
            cell: |sighting, _| traffic(sighting.traffic.map(|traffic| traffic.sent)),
        },
        Column {
            heading: sent_rate,
            is_watch_only: true,
            cell: |sighting, context| {
                rate(
                    sighting.traffic.map(|traffic| traffic.sent_rates),
                    context.now,
                )
            },
        },
        Column {
            heading: received,
            is_watch_only: false,
            cell: |sighting, _| traffic(sighting.traffic.map(|traffic| traffic.received)),
        },
        Column {
            heading: received_rate,
            is_watch_only: true,
            cell: |sighting, context| {
                rate(
                    sighting.traffic.map(|traffic| traffic.received_rates),
                    context.now,
                )
            },
        },
        Column {
            heading: rate_factor,
            is_watch_only: true,
            cell: |sighting, _| factor(sighting),
        },
        Column {
            heading: last_packet,
            is_watch_only: false,
            cell: |sighting, context| {
                since(
                    sighting.traffic.map(|traffic| traffic.last_packet),
                    context.now,
                )
            },
        },
        Column {
            heading: hops,
            is_watch_only: true,
            cell: |sighting, _| hops_column(sighting),
        },
        Column {
            heading: kind,
            is_watch_only: true,
            cell: |sighting, _| {
                wording::classification(&sighting.classification, sighting.is_tunnel)
            },
        },
        Column {
            heading: owner,
            is_watch_only: true,
            cell: |sighting, _| wording::owner(sighting.owner).to_owned(),
        },
        Column {
            heading: organization,
            is_watch_only: true,
            cell: |sighting, _| {
                sighting
                    .organization
                    .as_deref()
                    .map_or_else(|| UNKNOWN.to_owned(), wording::shown)
            },
        },
        Column {
            heading: label,
            is_watch_only: true,
            cell: |sighting, _| shown_or_empty(sighting.label.as_deref()),
        },
        Column {
            heading: seen_before,
            is_watch_only: true,
            cell: |sighting, _| wording::seen_before(sighting.seen_before),
        },
        Column {
            heading: note,
            is_watch_only: true,
            cell: |sighting, _| shown_or_empty(sighting.note.as_deref()),
        },
        Column {
            heading: session,
            is_watch_only: false,
            cell: |sighting, context| session_column(sighting, context.is_measured),
        },
        Column {
            heading: stayed_heading,
            is_watch_only: true,
            cell: |sighting, context| stayed(sighting, context.is_measured),
        },
    ]
}

fn hidden_lines(sightings: &Sightings, width: usize) -> Vec<String> {
    let hidden: Vec<(&Sighting, &Rule)> = sightings
        .rows
        .iter()
        .filter_map(|sighting| sighting.hidden_by.as_ref().map(|rule| (sighting, rule)))
        .collect();
    if hidden.is_empty() {
        return Vec::new();
    }
    let mut lines = vec![wording::hidden_count(hidden.len())];
    lines.extend(hidden.into_iter().map(|(sighting, rule)| {
        wording::hidden_by(
            &classification_row(sighting, width),
            rule.id,
            &wording::shown(&wording::rule_target(&rule.target)),
        )
    }));
    lines
}

fn problems(sightings: &Sightings) -> Vec<String> {
    sightings
        .problems
        .iter()
        .map(|problem| wording::sighting_storage_problem(&wording::storage_problem(problem)))
        .collect()
}

fn lookups(sightings: &Sightings) -> Vec<String> {
    let found: Vec<String> = sightings
        .rows
        .iter()
        .filter(|sighting| sighting.is_shown())
        .filter_map(|sighting| {
            let hostname = sighting.hostname.as_ref().map(wording::hostname);
            (sighting.organization.is_some() || hostname.is_some()).then(|| {
                let parts: Vec<String> = [
                    Some(sighting.address.to_string()),
                    sighting.organization.as_deref().map(wording::shown),
                    hostname,
                ]
                .into_iter()
                .flatten()
                .collect();
                format!("  {}", parts.join("  "))
            })
        })
        .collect();
    if found.is_empty() {
        return Vec::new();
    }
    let mut lines = vec![wording::LOOKUPS_HEADING.to_owned()];
    lines.extend(found);
    lines
}

fn widest_address<'row>(rows: impl Iterator<Item = &'row Sighting>) -> usize {
    rows.map(|sighting| sighting.address.to_string().chars().count())
        .max()
        .unwrap_or(0)
}

fn classification_row(sighting: &Sighting, width: usize) -> String {
    format!(
        "{:<width$}  {}",
        sighting.address.to_string(),
        wording::classification(&sighting.classification, sighting.is_tunnel)
    )
}

fn session_column(sighting: &Sighting, is_measured: bool) -> String {
    if !is_measured {
        return wording::UNMEASURED.to_owned();
    }
    match sighting.session {
        Some(session) => session_text(session.kind, session.state, session.rejoins),
        None => wording::NEW_SESSION.to_owned(),
    }
}

fn stayed(sighting: &Sighting, is_measured: bool) -> String {
    if !is_measured {
        return UNKNOWN.to_owned();
    }
    sighting.session.map_or_else(
        || UNKNOWN.to_owned(),
        |session| wording::duration(session.stayed),
    )
}

fn session_text(kind: Kind, state: State, rejoins: u32) -> String {
    format!(
        "{}, {}{}",
        wording::peer_kind(kind),
        wording::peer_state(state),
        wording::rejoins(rejoins)
    )
}

fn traffic(traffic: Option<Traffic>) -> String {
    traffic.map_or_else(|| UNKNOWN.to_owned(), wording::traffic)
}

fn rate(rates: Option<Rates>, now: SystemTime) -> String {
    rates.map_or_else(
        || UNKNOWN.to_owned(),
        |present_rates| wording::rate(present_rates.at(now)),
    )
}

fn players(sighting: &Sighting) -> Option<String> {
    wording::players(sighting.traffic?.remote_players)
}

fn factor(sighting: &Sighting) -> String {
    let factors = sighting.rate_factors.and_then(wording::rate_factor);
    match (factors, players(sighting)) {
        (Some(shown_factors), Some(shown_players)) => format!("{shown_factors}, {shown_players}"),
        (Some(shown_factors), None) => shown_factors,
        (None, Some(shown_players)) => shown_players,
        (None, None) => UNKNOWN.to_owned(),
    }
}

fn hops_column(sighting: &Sighting) -> String {
    sighting
        .traffic
        .and_then(|traffic| traffic.hops)
        .map_or_else(|| UNKNOWN.to_owned(), wording::hops)
}

fn since(last_packet: Option<SystemTime>, now: SystemTime) -> String {
    last_packet.map_or_else(
        || UNKNOWN.to_owned(),
        |present_last_packet| wording::ago(now, present_last_packet),
    )
}

#[cfg(test)]
mod tests;
