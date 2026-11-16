use std::fmt::Write as _;
use std::net::IpAddr;
use std::time::{Duration, SystemTime};

use crate::StaticText;
use crate::analysis::Spread;
use crate::json;
use crate::lists::ip_types::{Classification, Matched};
use crate::location::NetworkName;
use crate::lookups::ResolvedHostname;
use crate::ports::PortTrail;
use crate::rates::{Peak, Peaks};
use crate::session::{Kind, Owner, State};
use crate::sightings::{Sighting, Sightings, TrafficSighting};
use crate::source::Source;
use crate::text;

struct Column {
    name: StaticText<'static>,
    cell: fn(&Sighting, SystemTime) -> Cell,
}

#[derive(Debug, PartialEq, Eq)]
enum Cell {
    Unknown,
    Number(u64),
    Seconds(Duration),
    Text(String),
    Time(SystemTime),
    Flag(bool),
}

const COLUMNS: &[Column] = &[
    Column {
        name: "address",
        cell: |sighting, _| Cell::Text(sighting.address.to_string()),
    },
    Column {
        name: "country",
        cell: |sighting, _| {
            sighting
                .country
                .as_ref()
                .map_or(Cell::Unknown, |country| Cell::Text(country.code.clone()))
        },
    },
    Column {
        name: "country_source",
        cell: |sighting, _| source_origin(sighting.country_source),
    },
    Column {
        name: "country_source_date",
        cell: |sighting, _| source_date(sighting.country_source),
    },
    Column {
        name: "sent_bytes",
        cell: |sighting, _| traffic_number(sighting, |traffic| traffic.sent.bytes),
    },
    Column {
        name: "sent_packets",
        cell: |sighting, _| traffic_number(sighting, |traffic| traffic.sent.packets),
    },
    Column {
        name: "sent_smallest_packet",
        cell: |sighting, _| {
            sighting
                .traffic
                .and_then(|traffic| traffic.sent.sizes)
                .map_or(Cell::Unknown, |sizes| {
                    Cell::Number(u64::from(sizes.smallest))
                })
        },
    },
    Column {
        name: "sent_largest_packet",
        cell: |sighting, _| {
            sighting
                .traffic
                .and_then(|traffic| traffic.sent.sizes)
                .map_or(Cell::Unknown, |sizes| {
                    Cell::Number(u64::from(sizes.largest))
                })
        },
    },
    Column {
        name: "sent_rate_packets",
        cell: |sighting, now| {
            sighting.traffic.map_or(Cell::Unknown, |traffic| {
                Cell::Number(u64::from(traffic.sent_rates.at(now).packets))
            })
        },
    },
    Column {
        name: "sent_rate_bytes",
        cell: |sighting, now| {
            sighting.traffic.map_or(Cell::Unknown, |traffic| {
                Cell::Number(traffic.sent_rates.at(now).bytes)
            })
        },
    },
    Column {
        name: "sent_packets_peak",
        cell: |sighting, now| {
            peak_number(
                sent_peaks(sighting, now),
                |peaks| peaks.packets,
                |peak| u64::from(peak.rate.packets),
            )
        },
    },
    Column {
        name: "sent_packets_peak_bytes",
        cell: |sighting, now| {
            peak_number(
                sent_peaks(sighting, now),
                |peaks| peaks.packets,
                |peak| peak.rate.bytes,
            )
        },
    },
    Column {
        name: "sent_packets_peak_at",
        cell: |sighting, now| peak_time(sent_peaks(sighting, now), |peaks| peaks.packets),
    },
    Column {
        name: "sent_bytes_peak_packets",
        cell: |sighting, now| {
            peak_number(
                sent_peaks(sighting, now),
                |peaks| peaks.bytes,
                |peak| u64::from(peak.rate.packets),
            )
        },
    },
    Column {
        name: "sent_bytes_peak",
        cell: |sighting, now| {
            peak_number(
                sent_peaks(sighting, now),
                |peaks| peaks.bytes,
                |peak| peak.rate.bytes,
            )
        },
    },
    Column {
        name: "sent_bytes_peak_at",
        cell: |sighting, now| peak_time(sent_peaks(sighting, now), |peaks| peaks.bytes),
    },
    Column {
        name: "received_bytes",
        cell: |sighting, _| traffic_number(sighting, |traffic| traffic.received.bytes),
    },
    Column {
        name: "received_packets",
        cell: |sighting, _| traffic_number(sighting, |traffic| traffic.received.packets),
    },
    Column {
        name: "received_smallest_packet",
        cell: |sighting, _| {
            sighting
                .traffic
                .and_then(|traffic| traffic.received.sizes)
                .map_or(Cell::Unknown, |sizes| {
                    Cell::Number(u64::from(sizes.smallest))
                })
        },
    },
    Column {
        name: "received_largest_packet",
        cell: |sighting, _| {
            sighting
                .traffic
                .and_then(|traffic| traffic.received.sizes)
                .map_or(Cell::Unknown, |sizes| {
                    Cell::Number(u64::from(sizes.largest))
                })
        },
    },
    Column {
        name: "received_rate_packets",
        cell: |sighting, now| {
            sighting.traffic.map_or(Cell::Unknown, |traffic| {
                Cell::Number(u64::from(traffic.received_rates.at(now).packets))
            })
        },
    },
    Column {
        name: "received_rate_bytes",
        cell: |sighting, now| {
            sighting.traffic.map_or(Cell::Unknown, |traffic| {
                Cell::Number(traffic.received_rates.at(now).bytes)
            })
        },
    },
    Column {
        name: "received_packets_peak",
        cell: |sighting, now| {
            peak_number(
                received_peaks(sighting, now),
                |peaks| peaks.packets,
                |peak| u64::from(peak.rate.packets),
            )
        },
    },
    Column {
        name: "received_packets_peak_bytes",
        cell: |sighting, now| {
            peak_number(
                received_peaks(sighting, now),
                |peaks| peaks.packets,
                |peak| peak.rate.bytes,
            )
        },
    },
    Column {
        name: "received_packets_peak_at",
        cell: |sighting, now| peak_time(received_peaks(sighting, now), |peaks| peaks.packets),
    },
    Column {
        name: "received_bytes_peak_packets",
        cell: |sighting, now| {
            peak_number(
                received_peaks(sighting, now),
                |peaks| peaks.bytes,
                |peak| u64::from(peak.rate.packets),
            )
        },
    },
    Column {
        name: "received_bytes_peak",
        cell: |sighting, now| {
            peak_number(
                received_peaks(sighting, now),
                |peaks| peaks.bytes,
                |peak| peak.rate.bytes,
            )
        },
    },
    Column {
        name: "received_bytes_peak_at",
        cell: |sighting, now| peak_time(received_peaks(sighting, now), |peaks| peaks.bytes),
    },
    Column {
        name: "remote_ports_first",
        cell: |sighting, _| {
            traffic_number(sighting, |traffic| u64::from(traffic.remote_ports.first))
        },
    },
    Column {
        name: "remote_ports_last",
        cell: |sighting, _| {
            traffic_number(sighting, |traffic| u64::from(traffic.remote_ports.last))
        },
    },
    Column {
        name: "remote_ports_between",
        cell: |sighting, _| traffic_between(sighting, |traffic| traffic.remote_ports),
    },
    Column {
        name: "remote_ports_has_more",
        cell: |sighting, _| traffic_flag(sighting, |traffic| traffic.remote_ports.has_more),
    },
    Column {
        name: "remote_ports_changes",
        cell: |sighting, _| {
            traffic_number(sighting, |traffic| u64::from(traffic.remote_ports.changes))
        },
    },
    Column {
        name: "local_ports_first",
        cell: |sighting, _| {
            traffic_number(sighting, |traffic| u64::from(traffic.local_ports.first))
        },
    },
    Column {
        name: "local_ports_last",
        cell: |sighting, _| traffic_number(sighting, |traffic| u64::from(traffic.local_ports.last)),
    },
    Column {
        name: "local_ports_between",
        cell: |sighting, _| traffic_between(sighting, |traffic| traffic.local_ports),
    },
    Column {
        name: "local_ports_has_more",
        cell: |sighting, _| traffic_flag(sighting, |traffic| traffic.local_ports.has_more),
    },
    Column {
        name: "local_ports_changes",
        cell: |sighting, _| {
            traffic_number(sighting, |traffic| u64::from(traffic.local_ports.changes))
        },
    },
    Column {
        name: "received_gap_count",
        cell: |sighting, _| {
            gap_number(sighting, |spread| {
                u64::try_from(spread.count).unwrap_or(u64::MAX)
            })
        },
    },
    Column {
        name: "received_gap_smallest",
        cell: |sighting, _| gap_number(sighting, |spread| spread.minimum),
    },
    Column {
        name: "received_gap_lower_quartile",
        cell: |sighting, _| gap_number(sighting, |spread| spread.lower_quartile),
    },
    Column {
        name: "received_gap_median",
        cell: |sighting, _| gap_number(sighting, |spread| spread.median),
    },
    Column {
        name: "received_gap_upper_quartile",
        cell: |sighting, _| gap_number(sighting, |spread| spread.upper_quartile),
    },
    Column {
        name: "received_gap_largest",
        cell: |sighting, _| gap_number(sighting, |spread| spread.maximum),
    },
    Column {
        name: "last_packet",
        cell: |sighting, _| {
            sighting
                .traffic
                .map_or(Cell::Unknown, |traffic| Cell::Time(traffic.last_packet))
        },
    },
    Column {
        name: "region",
        cell: |sighting, _| place_text(sighting, |place| place.region.as_deref()),
    },
    Column {
        name: "city",
        cell: |sighting, _| place_text(sighting, |place| place.city.as_deref()),
    },
    Column {
        name: "place_source",
        cell: |sighting, _| source_origin(sighting.place_source),
    },
    Column {
        name: "place_source_date",
        cell: |sighting, _| source_date(sighting.place_source),
    },
    Column {
        name: "network_number",
        cell: |sighting, _| network_number(sighting.network.as_ref()),
    },
    Column {
        name: "network_name",
        cell: |sighting, _| {
            sighting
                .network
                .as_ref()
                .map_or(Cell::Unknown, |network| Cell::Text(network.name.clone()))
        },
    },
    Column {
        name: "network_source",
        cell: |sighting, _| source_origin(sighting.network_source),
    },
    Column {
        name: "network_source_date",
        cell: |sighting, _| source_date(sighting.network_source),
    },
    Column {
        name: "type",
        cell: |sighting, _| Cell::Text(sighting.classification.typing().ip_type.key().to_owned()),
    },
    Column {
        name: "matched_kind",
        cell: |sighting, _| {
            Cell::Text(matched_kind(&sighting.classification.typing().matched).to_owned())
        },
    },
    Column {
        name: "matched_name",
        cell: |sighting, _| {
            matched_name(&sighting.classification.typing().matched)
                .map_or(Cell::Unknown, |name| Cell::Text(name.to_owned()))
        },
    },
    Column {
        name: "matched_network",
        cell: |sighting, _| {
            matched_network(&sighting.classification.typing().matched)
                .map_or(Cell::Unknown, |network| Cell::Number(u64::from(network)))
        },
    },
    Column {
        name: "is_type_stale",
        cell: |sighting, _| Cell::Flag(sighting.classification.typing().is_stale),
    },
    Column {
        name: "is_provisional",
        cell: |sighting, _| {
            Cell::Flag(matches!(
                sighting.classification,
                Classification::Provisional(_)
            ))
        },
    },
    Column {
        name: "classification_source",
        cell: |sighting, _| source_origin(sighting.classification_source),
    },
    Column {
        name: "classification_source_date",
        cell: |sighting, _| source_date(sighting.classification_source),
    },
    Column {
        name: "organization",
        cell: |sighting, _| optional_text(sighting.organization.as_deref()),
    },
    Column {
        name: "organization_source",
        cell: |sighting, _| source_origin(sighting.organization_source),
    },
    Column {
        name: "organization_source_date",
        cell: |sighting, _| source_date(sighting.organization_source),
    },
    Column {
        name: "hostname",
        cell: |sighting, _| {
            sighting
                .hostname
                .as_ref()
                .map_or(Cell::Unknown, |hostname| {
                    Cell::Text(hostname_name(hostname).to_owned())
                })
        },
    },
    Column {
        name: "is_hostname_verified",
        cell: |sighting, _| {
            sighting
                .hostname
                .as_ref()
                .map_or(Cell::Unknown, |hostname| {
                    Cell::Flag(matches!(hostname, ResolvedHostname::Verified(_)))
                })
        },
    },
    Column {
        name: "hostname_source",
        cell: |sighting, _| source_origin(sighting.hostname_source),
    },
    Column {
        name: "hostname_source_date",
        cell: |sighting, _| source_date(sighting.hostname_source),
    },
    Column {
        name: "label",
        cell: |sighting, _| optional_text(sighting.label.as_deref()),
    },
    Column {
        name: "owner",
        cell: |sighting, _| Cell::Text(owner_key(sighting.owner).to_owned()),
    },
    Column {
        name: "session_kind",
        cell: |sighting, _| {
            sighting.session.map_or(Cell::Unknown, |session| {
                Cell::Text(kind_key(session.kind).to_owned())
            })
        },
    },
    Column {
        name: "session_state",
        cell: |sighting, _| {
            sighting.session.map_or(Cell::Unknown, |session| {
                Cell::Text(state_key(session.state).to_owned())
            })
        },
    },
    Column {
        name: "session_relay",
        cell: |sighting, _| {
            sighting
                .session
                .and_then(|session| relay(session.state))
                .map_or(Cell::Unknown, |relay| Cell::Text(relay.to_string()))
        },
    },
    Column {
        name: "session_rejoins",
        cell: |sighting, _| {
            sighting.session.map_or(Cell::Unknown, |session| {
                Cell::Number(u64::from(session.rejoins))
            })
        },
    },
    Column {
        name: "session_first_seen",
        cell: |sighting, _| {
            sighting
                .session
                .map_or(Cell::Unknown, |session| Cell::Time(session.first_seen))
        },
    },
    Column {
        name: "session_last_seen",
        cell: |sighting, _| {
            sighting
                .session
                .map_or(Cell::Unknown, |session| Cell::Time(session.last_seen))
        },
    },
    Column {
        name: "session_last_rejoin",
        cell: |sighting, _| {
            sighting.session.map_or(Cell::Unknown, |session| {
                session.last_rejoin.map_or(Cell::Unknown, Cell::Time)
            })
        },
    },
    Column {
        name: "session_stayed_seconds",
        cell: |sighting, _| {
            sighting
                .session
                .map_or(Cell::Unknown, |session| Cell::Seconds(session.stayed))
        },
    },
];

#[must_use]
pub fn csv(sightings: &Sightings, now: SystemTime) -> String {
    let mut text = String::new();
    write_record(
        &mut text,
        COLUMNS
            .iter()
            .map(|column| Cell::Text(column.name.to_owned())),
    );
    for sighting in shown(sightings) {
        write_record(
            &mut text,
            COLUMNS.iter().map(|column| (column.cell)(sighting, now)),
        );
    }
    text
}

#[must_use]
pub fn json(sightings: &Sightings, now: SystemTime) -> String {
    let mut text = String::from("[");
    for (position, sighting) in shown(sightings).enumerate() {
        if position > 0 {
            text.push(',');
        }
        text.push_str(&json_row(sighting, now));
    }
    text.push(']');
    text
}

#[must_use]
pub fn json_row(sighting: &Sighting, now: SystemTime) -> String {
    let mut text = String::from("{");
    for (index, column) in COLUMNS.iter().enumerate() {
        if index > 0 {
            text.push(',');
        }
        json::write_text(column.name, &mut text);
        text.push(':');
        write_json_cell(&(column.cell)(sighting, now), &mut text);
    }
    text.push('}');
    text
}

#[must_use]
pub fn json_text(content: &str) -> String {
    let mut text = String::new();
    json::write_text(content, &mut text);
    text
}

fn shown(sightings: &Sightings) -> impl Iterator<Item = &Sighting> {
    sightings
        .rows
        .iter()
        .filter(|sighting| sighting.hidden_by.is_none())
}

fn write_record(text: &mut String, cells: impl Iterator<Item = Cell>) {
    for (position, cell) in cells.enumerate() {
        if position > 0 {
            text.push(',');
        }
        text.push_str(&csv_field(&cell));
    }
    text.push_str("\r\n");
}

fn csv_field(cell: &Cell) -> String {
    let raw = match cell {
        Cell::Unknown => String::new(),
        Cell::Number(number) => number.to_string(),
        Cell::Seconds(duration) => seconds_text(*duration),
        Cell::Text(content) => content.clone(),
        Cell::Time(time) => text::rfc3339(*time),
        Cell::Flag(is_true) => is_true.to_string(),
    };
    let guards = raw
        .chars()
        .next()
        .is_some_and(|first| matches!(first, '=' | '+' | '-' | '@'));
    let guarded = if guards { format!("'{raw}") } else { raw };
    let needs_quotes = guarded
        .chars()
        .any(|character| matches!(character, ',' | '"' | '\r' | '\n'));
    if needs_quotes {
        format!("\"{}\"", guarded.replace('"', "\"\""))
    } else {
        guarded
    }
}

fn write_json_cell(cell: &Cell, text: &mut String) {
    match cell {
        Cell::Unknown => text.push_str("null"),
        Cell::Number(number) => {
            let _ = write!(text, "{number}");
        }
        Cell::Seconds(duration) => text.push_str(&seconds_text(*duration)),
        Cell::Text(content) => json::write_text(content, text),
        Cell::Time(time) => json::write_text(&text::rfc3339(*time), text),
        Cell::Flag(is_true) => text.push_str(if *is_true { "true" } else { "false" }),
    }
}

#[must_use]
pub fn seconds_text(duration: Duration) -> String {
    let nanos = duration.subsec_nanos();
    if nanos == 0 {
        return duration.as_secs().to_string();
    }
    let digits = format!("{nanos:09}");
    format!("{}.{}", duration.as_secs(), digits.trim_end_matches('0'))
}

fn traffic_number(sighting: &Sighting, read: impl FnOnce(TrafficSighting) -> u64) -> Cell {
    sighting
        .traffic
        .map_or(Cell::Unknown, |traffic| Cell::Number(read(traffic)))
}

fn traffic_between(sighting: &Sighting, read: impl FnOnce(TrafficSighting) -> PortTrail) -> Cell {
    sighting.traffic.map_or(Cell::Unknown, |traffic| {
        let between = read(traffic)
            .between
            .ports()
            .map(|port| port.to_string())
            .collect::<Vec<_>>()
            .join(" ");
        Cell::Text(between)
    })
}

fn traffic_flag(sighting: &Sighting, read: impl FnOnce(TrafficSighting) -> bool) -> Cell {
    sighting
        .traffic
        .map_or(Cell::Unknown, |traffic| Cell::Flag(read(traffic)))
}

fn gap_number(sighting: &Sighting, read: impl FnOnce(Spread) -> u64) -> Cell {
    sighting
        .traffic
        .and_then(|traffic| traffic.received_gaps)
        .map_or(Cell::Unknown, |spread| Cell::Number(read(spread)))
}

fn sent_peaks(sighting: &Sighting, now: SystemTime) -> Option<Peaks> {
    sighting
        .traffic
        .map(|traffic| traffic.sent_rates.peaks(now))
}

fn received_peaks(sighting: &Sighting, now: SystemTime) -> Option<Peaks> {
    sighting
        .traffic
        .map(|traffic| traffic.received_rates.peaks(now))
}

fn peak_number(
    peaks: Option<Peaks>,
    choose: impl FnOnce(Peaks) -> Option<Peak>,
    read: impl FnOnce(Peak) -> u64,
) -> Cell {
    peaks
        .and_then(choose)
        .map_or(Cell::Unknown, |peak| Cell::Number(read(peak)))
}

fn peak_time(peaks: Option<Peaks>, choose: impl FnOnce(Peaks) -> Option<Peak>) -> Cell {
    peaks
        .and_then(choose)
        .map_or(Cell::Unknown, |peak| Cell::Time(peak.start))
}

fn optional_text(content: Option<&str>) -> Cell {
    content.map_or(Cell::Unknown, |content| Cell::Text(content.to_owned()))
}

fn network_number(network: Option<&NetworkName>) -> Cell {
    network.map_or(Cell::Unknown, |network| {
        Cell::Number(u64::from(network.number.number()))
    })
}

fn source_origin(source: Option<Source>) -> Cell {
    source.map_or(Cell::Unknown, |source| {
        Cell::Text(source.origin.to_string())
    })
}

fn source_date(source: Option<Source>) -> Cell {
    source.map_or(Cell::Unknown, |source| Cell::Time(source.as_of))
}

fn place_text(
    sighting: &Sighting,
    read: impl FnOnce(&crate::location::Place) -> Option<&str>,
) -> Cell {
    sighting
        .place
        .as_ref()
        .and_then(read)
        .map_or(Cell::Unknown, |content| Cell::Text(content.to_owned()))
}

fn matched_kind(matched: &Matched<'_>) -> StaticText<'static> {
    match matched {
        Matched::List(_) => "list",
        Matched::Company { .. } => "company",
        Matched::Network { .. } => "network",
        Matched::Hostname => "hostname",
        Matched::Registration => "registration",
        Matched::Nothing => "nothing",
    }
}

fn matched_name<'matched>(matched: &'matched Matched<'_>) -> Option<&'matched str> {
    match matched {
        Matched::Company { name, .. } => Some(name),
        Matched::List(owner) | Matched::Network { owner, .. } => Some(owner),
        Matched::Hostname | Matched::Registration | Matched::Nothing => None,
    }
}

fn matched_network(matched: &Matched<'_>) -> Option<u32> {
    match matched {
        Matched::Company { network, .. } | Matched::Network { network, .. } => {
            Some(network.number())
        }
        Matched::List(_) | Matched::Hostname | Matched::Registration | Matched::Nothing => None,
    }
}

fn hostname_name(hostname: &ResolvedHostname) -> &str {
    match hostname {
        ResolvedHostname::Verified(name) | ResolvedHostname::Unverified(name) => name,
    }
}

fn kind_key(kind: Kind) -> StaticText<'static> {
    match kind {
        Kind::Unconfirmed => "unconfirmed",
        Kind::Player => "player",
        Kind::Relay => "relay",
        Kind::Service => "service",
    }
}

#[must_use]
pub fn owner_key(owner: Owner) -> StaticText<'static> {
    match owner {
        Owner::Unlisted => "unlisted",
        Owner::Company => "company",
        Owner::PartyHost => "party-host",
    }
}

fn state_key(state: State) -> StaticText<'static> {
    match state {
        State::Active => "active",
        State::Quiet => "quiet",
        State::BehindRelay(_) => "behind-relay",
        State::Left => "left",
        State::Paused => "paused",
    }
}

fn relay(state: State) -> Option<IpAddr> {
    match state {
        State::BehindRelay(relay) => Some(relay),
        State::Active | State::Quiet | State::Left | State::Paused => None,
    }
}

#[cfg(test)]
mod tests;
