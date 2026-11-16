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

const ADDRESS_WIDTH: usize = 15;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SightingsLayout {
    Watch,
    Types,
}

pub(crate) fn render(
    capture: &Snapshot,
    sightings: &Sightings,
    now: SystemTime,
    layout: SightingsLayout,
    line: Option<&Quality>,
    watching: Option<&str>,
) -> String {
    let mut lines = display::capture_lines(capture, sightings.rows.len());
    if let Some(present_watching) = watching {
        lines.extend(present_watching.lines().map(str::to_owned));
    }
    if !capture.is_npcap_ready() {
        return table::text(&lines);
    }
    if let Some(present_line) = line {
        lines.push(wording::line(present_line));
    }
    lines.extend(
        sightings
            .devices
            .iter()
            .map(|device| wording::device(device.device.address, device.maker.as_ref())),
    );
    let shown: Vec<&Sighting> = sightings
        .rows
        .iter()
        .filter(|sighting| sighting.hidden_by.is_none())
        .collect();
    if !shown.is_empty() {
        let has_processes = layout == SightingsLayout::Watch
            && shown.iter().any(|sighting| process(sighting).is_some());
        lines.extend(table::lines(
            iter::once(header(layout))
                .chain(
                    shown
                        .iter()
                        .map(|sighting| row(sighting, now, layout, sightings.is_measured)),
                )
                .zip(
                    iter::once(wording::PROCESS_HEADING.to_owned()).chain(shown.iter().map(
                        |sighting| process(sighting).map_or_else(String::new, wording::shown),
                    )),
                )
                .map(|(mut cells, process)| {
                    if has_processes {
                        cells.push(process);
                    }
                    cells
                }),
        ));
    }
    match layout {
        SightingsLayout::Watch => {
            lines.extend(hidden_lines(sightings));
            lines.extend(problems(sightings));
            lines.extend(lookups(sightings));
        }
        SightingsLayout::Types => {
            lines.extend(shown.iter().map(|sighting| classification_row(sighting)));
            lines.extend(hidden_lines(sightings));
        }
    }
    table::text(&lines)
}

pub(crate) fn classification_rows(sightings: &Sightings) -> String {
    if sightings.rows.is_empty() {
        return String::new();
    }
    let rows: Vec<String> = sightings.rows.iter().map(classification_row).collect();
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
                format!(
                    "{}: {shown}, {}",
                    wording::RATE_FACTOR_LABEL,
                    wording::RATE_FACTOR_SOURCE
                )
            }),
        process(sighting).map(|process| {
            format!(
                "{}: {}, {}",
                wording::PROCESS_HEADING,
                wording::shown(process),
                wording::PROCESS_SOURCE
            )
        }),
    ]
    .into_iter()
    .flatten()
    .collect()
}

fn detail(label: &str, shown: Option<String>, source: Option<Source>) -> Option<String> {
    Some(format!("{label}: {}, {}", shown?, wording::source(source?)))
}

fn header(layout: SightingsLayout) -> Vec<String> {
    let is_watch = layout == SightingsLayout::Watch;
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
        kind,
        owner,
        organization,
        label,
        seen_before,
        note,
        session,
        stayed,
    ] = wording::SIGHTINGS_HEADINGS;
    let mut header = vec![country];
    if is_watch {
        header.push(city);
    }
    header.extend([address, network, sent]);
    if is_watch {
        header.push(sent_rate);
    }
    header.push(received);
    if is_watch {
        header.extend([received_rate, rate_factor]);
    }
    header.push(last_packet);
    if is_watch {
        header.extend([kind, owner, organization, label, seen_before, note]);
    }
    header.push(session);
    if is_watch {
        header.push(stayed);
    }
    header.into_iter().map(str::to_owned).collect()
}

fn row(
    sighting: &Sighting,
    now: SystemTime,
    layout: SightingsLayout,
    is_measured: bool,
) -> Vec<String> {
    let mut cells = vec![sighting.country.as_ref().map_or_else(
        || UNKNOWN.to_owned(),
        |country| wording::shown(&country.code),
    )];
    if layout == SightingsLayout::Watch {
        cells.push(wording::place_text(sighting.place.as_ref()));
    }
    cells.extend([
        sighting.address.to_string(),
        sighting
            .network
            .as_ref()
            .map_or_else(|| UNKNOWN.to_owned(), wording::network_name),
        traffic(sighting.traffic.map(|traffic| traffic.sent)),
    ]);
    if layout == SightingsLayout::Watch {
        cells.push(rate(
            sighting.traffic.map(|traffic| traffic.sent_rates),
            now,
        ));
    }
    cells.push(traffic(sighting.traffic.map(|traffic| traffic.received)));
    if layout == SightingsLayout::Watch {
        cells.push(rate(
            sighting.traffic.map(|traffic| traffic.received_rates),
            now,
        ));
        cells.push(factor(sighting));
    }
    cells.push(since(
        sighting.traffic.map(|traffic| traffic.last_packet),
        now,
    ));
    if layout == SightingsLayout::Watch {
        cells.push(wording::classification(
            &sighting.classification,
            sighting.is_tunnel,
        ));
        cells.push(wording::owner(sighting.owner).to_owned());
        cells.push(
            sighting
                .organization
                .as_deref()
                .map_or_else(|| UNKNOWN.to_owned(), wording::shown),
        );
        cells.push(
            sighting
                .label
                .as_deref()
                .map_or_else(String::new, wording::shown),
        );
        cells.push(wording::seen_before(sighting.seen_before));
        cells.push(
            sighting
                .note
                .as_deref()
                .map_or_else(String::new, wording::shown),
        );
    }
    cells.push(session_column(sighting, is_measured));
    if layout == SightingsLayout::Watch {
        cells.push(stayed(sighting, is_measured));
    }
    cells
}

fn hidden_lines(sightings: &Sightings) -> Vec<String> {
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
            &classification_row(sighting),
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
        .filter(|sighting| sighting.hidden_by.is_none())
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

fn classification_row(sighting: &Sighting) -> String {
    format!(
        "{:<ADDRESS_WIDTH$}  {}",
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

fn factor(sighting: &Sighting) -> String {
    sighting
        .rate_factors
        .and_then(wording::rate_factor)
        .unwrap_or_else(|| UNKNOWN.to_owned())
}

fn since(last_packet: Option<SystemTime>, now: SystemTime) -> String {
    last_packet.map_or_else(
        || UNKNOWN.to_owned(),
        |present_last_packet| wording::ago(now, present_last_packet),
    )
}

#[cfg(test)]
mod tests;
