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
            Cell::Text(matched_kind(sighting.classification.typing().matched).to_owned())
        },
    },
    Column {
        name: "matched_name",
        cell: |sighting, _| {
            matched_name(sighting.classification.typing().matched)
                .map_or(Cell::Unknown, |name| Cell::Text(name.to_owned()))
        },
    },
    Column {
        name: "matched_network",
        cell: |sighting, _| {
            matched_network(sighting.classification.typing().matched)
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
        text.push('{');
        for (index, column) in COLUMNS.iter().enumerate() {
            if index > 0 {
                text.push(',');
            }
            json::write_text(column.name, &mut text);
            text.push(':');
            write_json_cell(&(column.cell)(sighting, now), &mut text);
        }
        text.push('}');
    }
    text.push(']');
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

fn seconds_text(duration: Duration) -> String {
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

fn matched_kind(matched: Matched<'_>) -> StaticText<'static> {
    match matched {
        Matched::List(_) => "list",
        Matched::Company { .. } => "company",
        Matched::Network { .. } => "network",
        Matched::Hostname => "hostname",
        Matched::Registration => "registration",
        Matched::Nothing => "nothing",
    }
}

fn matched_name(matched: Matched<'_>) -> Option<&str> {
    match matched {
        Matched::Company { name, .. } => Some(name),
        Matched::List(owner) | Matched::Network { owner, .. } => Some(owner),
        Matched::Hostname | Matched::Registration | Matched::Nothing => None,
    }
}

fn matched_network(matched: Matched<'_>) -> Option<u32> {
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

fn owner_key(owner: Owner) -> StaticText<'static> {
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
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::{Duration, SystemTime};

    use super::{
        COLUMNS, Cell, csv, csv_field, json as json_text, kind_key, matched_kind, matched_name,
        matched_network, state_key,
    };
    use crate::VariantArray;
    use crate::analysis::Spread;
    use crate::hiding::{Rule, RuleId, Target};
    use crate::json;
    use crate::json::Json;
    use crate::lists::ip_types::{Classification, IpType, Matched, Typing};
    use crate::location::{AsNumber, Country, NetworkName, Place};
    use crate::lookups::ResolvedHostname;
    use crate::peers::Traffic;
    use crate::ports::PortTrail;
    use crate::rates::Rates;
    use crate::session::{Kind, Owner, State};
    use crate::sightings::{SessionSighting, Sighting, Sightings, TrafficSighting};
    use crate::sizes::Sizes;
    use crate::source::Source;
    use crate::text;

    fn at(seconds: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(seconds)
    }

    fn address(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, last))
    }

    fn source() -> Source {
        Source::rdap(at(1_762_527_385))
    }

    fn sighting(address: IpAddr) -> Sighting {
        let mut sent_rates = Rates::default();
        sent_rates.add(at(1_762_527_385), 48);
        sent_rates.add(at(1_762_527_385), 48);
        let mut received_rates = Rates::default();
        received_rates.add(at(1_762_527_385), 60);
        let mut remote_ports = PortTrail::of(3074);
        remote_ports.add(50_000);
        remote_ports.add(50_001);
        remote_ports.add(61_234);
        let local_ports = PortTrail::of(50_000);
        let received_gaps = Some(Spread {
            count: 4,
            minimum: 0,
            lower_quartile: 0,
            median: 10_000,
            upper_quartile: 10_000,
            maximum: 10_000,
        });
        Sighting {
            address,
            traffic: Some(TrafficSighting {
                sent: Traffic {
                    packets: 2,
                    bytes: 96,
                    sizes: Some(Sizes {
                        smallest: 48,
                        largest: 48,
                    }),
                },
                received: Traffic {
                    packets: 5,
                    bytes: 300,
                    sizes: Some(Sizes {
                        smallest: 60,
                        largest: 60,
                    }),
                },
                sent_rates,
                received_rates,
                remote_ports,
                local_ports,
                received_gaps,
                last_packet: at(1_762_527_385),
            }),
            country: Some(Country {
                code: "US".to_owned(),
            }),
            country_source: Some(source()),
            place: Some(Place {
                region: Some("Uusimaa".to_owned()),
                city: Some("Helsinki".to_owned()),
            }),
            place_source: Some(source()),
            network: Some(NetworkName {
                number: AsNumber(15_169),
                name: "Google LLC".to_owned(),
            }),
            network_source: Some(source()),
            classification: Classification::Known(Typing {
                ip_type: IpType::Hosting,
                matched: Matched::List("Cloudflare"),
                is_stale: false,
            }),
            classification_source: Some(source()),
            owner: Owner::Unlisted,
            is_tunnel: false,
            organization: Some("Cloudflare".to_owned()),
            organization_source: Some(source()),
            hostname: Some(ResolvedHostname::Verified("one.one.one.one".to_owned())),
            hostname_source: Some(source()),
            label: Some("Friend".to_owned()),
            note: None,
            seen_before: None,
            hidden_by: None,
            session: Some(SessionSighting {
                kind: Kind::Player,
                state: State::Active,
                rejoins: 2,
                first_seen: at(1_762_527_200),
                last_seen: at(1_762_527_385),
                last_rejoin: Some(at(1_762_527_300)),
                stayed: Duration::from_secs(90),
            }),
            process: None,
            rate_factors: None,
        }
    }

    fn with(rows: Vec<Sighting>) -> Sightings {
        Sightings {
            rows,
            ..Sightings::default()
        }
    }

    fn records(text: &str) -> Vec<Vec<String>> {
        crate::lists::csv::records(text)
            .map(|record| record.fields)
            .collect()
    }

    fn column(name: &str) -> usize {
        COLUMNS
            .iter()
            .position(|column| column.name == name)
            .expect("a known column")
    }

    fn cell(text: &str, row: usize, name: &str) -> String {
        records(text)
            .get(row)
            .and_then(|record| record.get(column(name)))
            .cloned()
            .expect("a saved cell")
    }

    fn values(text: &str) -> Vec<Json> {
        json::parse(text.as_bytes())
            .expect("the saved JSON parses")
            .items()
            .to_vec()
    }

    #[test]
    fn writes_the_header_and_every_row_from_the_one_column_list() {
        let saved = csv(&with(vec![sighting(address(7))]), at(1_762_527_386));
        let header: Vec<&str> = COLUMNS.iter().map(|column| column.name).collect();
        assert_eq!(
            records(&saved)
                .first()
                .map(|record| record.iter().map(String::as_str).collect::<Vec<_>>()),
            Some(header.clone())
        );
        assert_eq!(cell(&saved, 1, "address"), "203.0.113.7");
        assert_eq!(cell(&saved, 1, "country"), "US");
        assert_eq!(cell(&saved, 1, "country_source"), "RDAP");
        assert_eq!(
            cell(&saved, 1, "country_source_date"),
            text::rfc3339(at(1_762_527_385))
        );
        assert_eq!(cell(&saved, 1, "region"), "Uusimaa");
        assert_eq!(cell(&saved, 1, "city"), "Helsinki");
        assert_eq!(cell(&saved, 1, "place_source"), "RDAP");
        assert_eq!(cell(&saved, 1, "network_number"), "15169");
        assert_eq!(cell(&saved, 1, "network_name"), "Google LLC");
        assert_eq!(cell(&saved, 1, "network_source"), "RDAP");
        assert_eq!(cell(&saved, 1, "sent_bytes"), "96");
        assert_eq!(cell(&saved, 1, "sent_packets"), "2");
        assert_eq!(cell(&saved, 1, "sent_smallest_packet"), "48");
        assert_eq!(cell(&saved, 1, "sent_largest_packet"), "48");
        assert_eq!(cell(&saved, 1, "received_bytes"), "300");
        assert_eq!(cell(&saved, 1, "received_packets"), "5");
        assert_eq!(cell(&saved, 1, "sent_packets_peak"), "2");
        assert_eq!(cell(&saved, 1, "sent_packets_peak_bytes"), "96");
        assert_eq!(
            cell(&saved, 1, "sent_packets_peak_at"),
            text::rfc3339(at(1_762_527_385))
        );
        assert_eq!(cell(&saved, 1, "sent_bytes_peak_packets"), "2");
        assert_eq!(cell(&saved, 1, "sent_bytes_peak"), "96");
        assert_eq!(
            cell(&saved, 1, "sent_bytes_peak_at"),
            text::rfc3339(at(1_762_527_385))
        );
        assert_eq!(cell(&saved, 1, "received_packets_peak"), "1");
        assert_eq!(cell(&saved, 1, "received_packets_peak_bytes"), "60");
        assert_eq!(
            cell(&saved, 1, "received_packets_peak_at"),
            text::rfc3339(at(1_762_527_385))
        );
        assert_eq!(cell(&saved, 1, "received_bytes_peak_packets"), "1");
        assert_eq!(cell(&saved, 1, "received_bytes_peak"), "60");
        assert_eq!(
            cell(&saved, 1, "received_bytes_peak_at"),
            text::rfc3339(at(1_762_527_385))
        );
        assert_eq!(cell(&saved, 1, "remote_ports_first"), "3074");
        assert_eq!(cell(&saved, 1, "remote_ports_last"), "61234");
        assert_eq!(cell(&saved, 1, "remote_ports_between"), "50000 50001");
        assert_eq!(cell(&saved, 1, "remote_ports_has_more"), "false");
        assert_eq!(cell(&saved, 1, "remote_ports_changes"), "3");
        assert_eq!(cell(&saved, 1, "local_ports_first"), "50000");
        assert_eq!(cell(&saved, 1, "local_ports_last"), "50000");
        assert_eq!(cell(&saved, 1, "local_ports_between"), "");
        assert_eq!(cell(&saved, 1, "local_ports_has_more"), "false");
        assert_eq!(cell(&saved, 1, "local_ports_changes"), "0");
        assert_eq!(cell(&saved, 1, "received_gap_count"), "4");
        assert_eq!(cell(&saved, 1, "received_gap_smallest"), "0");
        assert_eq!(cell(&saved, 1, "received_gap_lower_quartile"), "0");
        assert_eq!(cell(&saved, 1, "received_gap_median"), "10000");
        assert_eq!(cell(&saved, 1, "received_gap_upper_quartile"), "10000");
        assert_eq!(cell(&saved, 1, "received_gap_largest"), "10000");
        assert_eq!(
            cell(&saved, 1, "last_packet"),
            text::rfc3339(at(1_762_527_385))
        );
        assert_eq!(cell(&saved, 1, "type"), "hosting");
        assert_eq!(cell(&saved, 1, "matched_kind"), "list");
        assert_eq!(cell(&saved, 1, "matched_name"), "Cloudflare");
        assert_eq!(cell(&saved, 1, "matched_network"), "");
        assert_eq!(cell(&saved, 1, "classification_source"), "RDAP");
        assert_eq!(
            cell(&saved, 1, "classification_source_date"),
            text::rfc3339(at(1_762_527_385))
        );
        assert_eq!(cell(&saved, 1, "organization"), "Cloudflare");
        assert_eq!(cell(&saved, 1, "organization_source"), "RDAP");
        assert_eq!(cell(&saved, 1, "hostname"), "one.one.one.one");
        assert_eq!(cell(&saved, 1, "is_hostname_verified"), "true");
        assert_eq!(cell(&saved, 1, "hostname_source"), "RDAP");
        assert_eq!(cell(&saved, 1, "label"), "Friend");
        assert_eq!(cell(&saved, 1, "session_kind"), "player");
        assert_eq!(cell(&saved, 1, "session_state"), "active");
        assert_eq!(cell(&saved, 1, "session_rejoins"), "2");
        assert_eq!(cell(&saved, 1, "session_stayed_seconds"), "90");
        assert_eq!(
            cell(&saved, 1, "session_first_seen"),
            text::rfc3339(at(1_762_527_200))
        );
        assert_eq!(
            cell(&saved, 1, "session_last_rejoin"),
            text::rfc3339(at(1_762_527_300))
        );

        let saved = json_text(&with(vec![sighting(address(7))]), at(1_762_527_386));
        let row = values(&saved).into_iter().next().expect("a saved row");
        let members: Vec<&str> = row
            .members()
            .iter()
            .map(|(name, _)| name.as_str())
            .collect();
        assert_eq!(members, header);
        assert_eq!(
            row.member("last_packet").and_then(Json::text),
            Some(text::rfc3339(at(1_762_527_385)).as_str())
        );
        assert_eq!(row.member("sent_bytes"), Some(&Json::Number(96.0)));
        assert_eq!(row.member("sent_packets_peak"), Some(&Json::Number(2.0)));
        assert_eq!(
            row.member("received_gap_median"),
            Some(&Json::Number(10_000.0))
        );
        assert_eq!(
            row.member("remote_ports_has_more"),
            Some(&Json::Bool(false))
        );
        assert_eq!(
            row.member("sent_packets_peak_at").and_then(Json::text),
            Some(text::rfc3339(at(1_762_527_385)).as_str())
        );
        assert_eq!(row.member("network_number"), Some(&Json::Number(15_169.0)));
        assert_eq!(row.member("is_hostname_verified"), Some(&Json::Bool(true)));
    }

    #[test]
    fn writes_the_sent_peaks_before_the_received_totals_as_the_reference_shows() {
        let names: Vec<&str> = COLUMNS.iter().map(|column| column.name).collect();
        let after = |name: &str| {
            names
                .iter()
                .position(|column| *column == name)
                .and_then(|position| names.get(position + 1).copied())
        };
        assert_eq!(after("sent_rate_bytes"), Some("sent_packets_peak"));
        assert_eq!(after("sent_bytes_peak_at"), Some("received_bytes"));

        let reference = include_str!("../../../docs/reference/command-line.md");
        let documented = reference
            .lines()
            .find(|line| line.starts_with("address,country,"))
            .expect("the sample header in command-line.md");
        let saved = csv(&Sightings::default(), at(1_762_527_386));
        let written = records(&saved)
            .into_iter()
            .next()
            .expect("the saved header");
        assert_eq!(
            written,
            records(documented)
                .into_iter()
                .next()
                .expect("the documented header")
        );
    }

    #[test]
    fn quotes_each_character_rfc_4180_names() {
        assert_eq!(csv_field(&Cell::Text("a,b".to_owned())), "\"a,b\"");
        assert_eq!(csv_field(&Cell::Text("a\"b".to_owned())), "\"a\"\"b\"");
        assert_eq!(csv_field(&Cell::Text("a\nb".to_owned())), "\"a\nb\"");
        assert_eq!(csv_field(&Cell::Text("a\rb".to_owned())), "\"a\rb\"");
        assert_eq!(
            csv_field(&Cell::Text("a,\"b\"\r\nc".to_owned())),
            "\"a,\"\"b\"\"\r\nc\""
        );

        let mut row = sighting(address(7));
        row.label = Some("a,b".to_owned());
        let saved = csv(&with(vec![row]), at(1_762_527_386));
        assert!(saved.contains("\"a,b\""), "{saved}");
        assert!(saved.ends_with("\r\n"), "{saved}");
    }

    #[test]
    fn guards_a_cell_that_a_spreadsheet_would_run_as_a_formula() {
        for guard in ['=', '+', '-', '@'] {
            let text = format!("{guard}1+1");
            assert_eq!(csv_field(&Cell::Text(text.clone())), format!("'{text}"));
        }
        assert_eq!(
            csv_field(&Cell::Text("=1,2".to_owned())),
            "\"'=1,2\"",
            "the guard comes before the quoting"
        );
        assert_eq!(csv_field(&Cell::Number(6)), "6");
        assert_eq!(csv_field(&Cell::Unknown), "");

        let mut row = sighting(address(7));
        row.label = Some("=1+1".to_owned());
        let saved = csv(&with(vec![row]), at(1_762_527_386));
        assert_eq!(cell(&saved, 1, "label"), "'=1+1");
    }

    #[test]
    fn escapes_text_for_json() {
        let mut row = sighting(address(7));
        row.label = Some("a\"b\\c\n\u{7}".to_owned());
        let saved = json_text(&with(vec![row]), at(1_762_527_386));
        let row = values(&saved).into_iter().next().expect("a saved row");
        assert_eq!(
            row.member("label").and_then(Json::text),
            Some("a\"b\\c\n\u{7}")
        );
        assert!(saved.contains("\\u000a"), "{saved}");
        assert!(saved.contains("\\u0007"), "{saved}");
        assert!(saved.contains("a\\\"b\\\\c"), "{saved}");
    }

    #[test]
    fn writes_an_unknown_value_as_an_empty_cell_and_null() {
        let mut row = sighting(address(7));
        row.traffic = None;
        row.country = None;
        row.country_source = None;
        row.place = None;
        row.place_source = None;
        row.network = None;
        row.network_source = None;
        row.classification = Classification::unknown();
        row.classification_source = None;
        row.organization = None;
        row.organization_source = None;
        row.hostname = None;
        row.hostname_source = None;
        row.label = None;
        row.session = None;
        let sightings = with(vec![row]);
        let saved = csv(&sightings, at(1_762_527_386));
        for name in [
            "country",
            "country_source",
            "country_source_date",
            "sent_bytes",
            "sent_packets",
            "sent_smallest_packet",
            "sent_rate_packets",
            "sent_packets_peak",
            "sent_packets_peak_bytes",
            "sent_packets_peak_at",
            "sent_bytes_peak_packets",
            "sent_bytes_peak",
            "sent_bytes_peak_at",
            "received_packets_peak",
            "received_packets_peak_bytes",
            "received_packets_peak_at",
            "received_bytes_peak_packets",
            "received_bytes_peak",
            "received_bytes_peak_at",
            "remote_ports_first",
            "remote_ports_last",
            "remote_ports_between",
            "remote_ports_has_more",
            "remote_ports_changes",
            "local_ports_first",
            "local_ports_last",
            "local_ports_between",
            "local_ports_has_more",
            "local_ports_changes",
            "received_gap_count",
            "received_gap_smallest",
            "received_gap_lower_quartile",
            "received_gap_median",
            "received_gap_upper_quartile",
            "received_gap_largest",
            "received_bytes",
            "received_largest_packet",
            "last_packet",
            "region",
            "city",
            "place_source",
            "place_source_date",
            "network_number",
            "network_name",
            "network_source",
            "network_source_date",
            "matched_name",
            "matched_network",
            "classification_source",
            "classification_source_date",
            "organization",
            "organization_source",
            "organization_source_date",
            "hostname",
            "is_hostname_verified",
            "hostname_source",
            "hostname_source_date",
            "label",
            "session_kind",
            "session_state",
            "session_relay",
            "session_rejoins",
            "session_first_seen",
            "session_last_seen",
            "session_last_rejoin",
            "session_stayed_seconds",
        ] {
            assert_eq!(cell(&saved, 1, name), "", "{name}");
        }
        assert_eq!(cell(&saved, 1, "type"), "unknown");
        assert_eq!(cell(&saved, 1, "matched_kind"), "nothing");
        assert_eq!(cell(&saved, 1, "is_type_stale"), "false");
        assert_eq!(cell(&saved, 1, "is_provisional"), "false");

        let saved = json_text(&sightings, at(1_762_527_386));
        let row = values(&saved).into_iter().next().expect("a saved row");
        assert_eq!(row.member("country"), Some(&Json::Null));
        assert_eq!(row.member("sent_packets_peak"), Some(&Json::Null));
        assert_eq!(row.member("remote_ports_has_more"), Some(&Json::Null));
        assert_eq!(row.member("received_gap_median"), Some(&Json::Null));
        assert_eq!(row.member("network_number"), Some(&Json::Null));
        assert_eq!(row.member("label"), Some(&Json::Null));
        assert_eq!(
            row.member("session_last_rejoin").map(Json::text),
            Some(None)
        );
    }

    #[test]
    fn writes_the_owner_of_each_peer_as_the_class_analyse_names() {
        let rows: Vec<Sighting> = Owner::VARIANTS
            .iter()
            .copied()
            .zip(1..)
            .map(|(owner, last)| Sighting {
                owner,
                ..sighting(address(last))
            })
            .collect();
        let saved = csv(&with(rows.clone()), at(1_762_527_386));
        assert_eq!(
            (1..=3)
                .map(|row| cell(&saved, row, "owner"))
                .collect::<Vec<_>>(),
            ["unlisted", "company", "party-host"]
        );
        let saved = json_text(&with(rows), at(1_762_527_386));
        assert_eq!(
            values(&saved)
                .iter()
                .map(|row| row.member("owner").and_then(Json::text))
                .collect::<Vec<_>>(),
            [Some("unlisted"), Some("company"), Some("party-host")]
        );
    }

    #[test]
    fn writes_an_unknown_session_as_null_in_json() {
        let mut row = sighting(address(7));
        row.session = None;
        let saved = json_text(&with(vec![row]), at(1_762_527_386));
        let row = values(&saved).into_iter().next().expect("a saved row");
        for name in [
            "session_kind",
            "session_state",
            "session_relay",
            "session_rejoins",
            "session_first_seen",
            "session_last_seen",
            "session_last_rejoin",
            "session_stayed_seconds",
        ] {
            assert_eq!(row.member(name), Some(&Json::Null), "{name}");
        }
    }

    #[test]
    fn writes_an_ipv6_peer() {
        let peer = IpAddr::V6("2606:4700:4700::1111".parse().expect("an IPv6 address"));
        let saved = csv(&with(vec![sighting(peer)]), at(1_762_527_386));
        assert_eq!(cell(&saved, 1, "address"), "2606:4700:4700::1111");
        let saved = json_text(&with(vec![sighting(peer)]), at(1_762_527_386));
        assert_eq!(
            values(&saved)
                .first()
                .and_then(|row| row.member("address"))
                .and_then(Json::text),
            Some("2606:4700:4700::1111")
        );
    }

    #[test]
    fn leaves_out_hidden_peers_and_keeps_the_frame_order() {
        let first = sighting(address(1));
        let mut hidden = sighting(address(2));
        hidden.hidden_by = Some(Rule {
            id: RuleId(1),
            target: Target::Address(hidden.address),
            is_on: true,
        });
        let third = sighting(address(3));
        let sightings = with(vec![first, hidden, third]);
        let saved = csv(&sightings, at(1_762_527_386));
        assert_eq!(
            [cell(&saved, 1, "address"), cell(&saved, 2, "address")],
            ["203.0.113.1".to_owned(), "203.0.113.3".to_owned()]
        );
        assert_eq!(records(&saved).len(), 3);
        let saved = json_text(&sightings, at(1_762_527_386));
        let saved_rows = values(&saved);
        let addresses: Vec<&str> = saved_rows
            .iter()
            .filter_map(|row| row.member("address").and_then(Json::text))
            .collect();
        assert_eq!(addresses, ["203.0.113.1", "203.0.113.3"]);
    }

    #[test]
    fn writes_an_empty_table_as_a_header_and_no_rows() {
        let saved = csv(&Sightings::default(), at(1_762_527_386));
        let header: Vec<&str> = COLUMNS.iter().map(|column| column.name).collect();
        assert_eq!(records(&saved).len(), 1);
        assert_eq!(
            records(&saved)
                .first()
                .map(|record| record.iter().map(String::as_str).collect::<Vec<_>>()),
            Some(header)
        );
        assert_eq!(json_text(&Sightings::default(), at(1_762_527_386)), "[]");
    }

    #[test]
    fn writes_the_rate_of_the_last_whole_second_before_now() {
        let mut row = sighting(address(7));
        let mut sent_rates = Rates::default();
        sent_rates.add(at(100), 100);
        row.traffic.as_mut().expect("traffic").sent_rates = sent_rates;
        let sightings = with(vec![row]);
        let saved = csv(&sightings, at(101));
        assert_eq!(cell(&saved, 1, "sent_rate_packets"), "1");
        assert_eq!(cell(&saved, 1, "sent_rate_bytes"), "100");
        let saved = csv(&sightings, at(102));
        assert_eq!(cell(&saved, 1, "sent_rate_packets"), "0");
        assert_eq!(cell(&saved, 1, "sent_rate_bytes"), "0");
    }

    #[test]
    fn names_each_match_and_its_network() {
        let mut row = sighting(address(7));
        row.classification = Classification::Known(Typing {
            ip_type: IpType::Hosting,
            matched: Matched::Company {
                name: "Rockstar",
                network: AsNumber(46_555),
            },
            is_stale: true,
        });
        let saved = csv(&with(vec![row]), at(1_762_527_386));
        assert_eq!(cell(&saved, 1, "type"), "hosting");
        assert_eq!(cell(&saved, 1, "matched_kind"), "company");
        assert_eq!(cell(&saved, 1, "matched_name"), "Rockstar");
        assert_eq!(cell(&saved, 1, "matched_network"), "46555");
        assert_eq!(cell(&saved, 1, "is_type_stale"), "true");
        assert_eq!(cell(&saved, 1, "is_provisional"), "false");

        let mut row = sighting(address(8));
        row.classification = Classification::Provisional(Typing {
            ip_type: IpType::Mobile,
            matched: Matched::Hostname,
            is_stale: false,
        });
        let saved = csv(&with(vec![row]), at(1_762_527_386));
        assert_eq!(cell(&saved, 1, "type"), "mobile");
        assert_eq!(cell(&saved, 1, "matched_kind"), "hostname");
        assert_eq!(cell(&saved, 1, "matched_name"), "");
        assert_eq!(cell(&saved, 1, "matched_network"), "");
        assert_eq!(cell(&saved, 1, "is_provisional"), "true");
    }

    #[test]
    fn names_every_match_kind_and_every_session_word() {
        let matches = [
            (Matched::List("Valve"), "list", Some("Valve"), None),
            (
                Matched::Company {
                    name: "Rockstar",
                    network: AsNumber(46_555),
                },
                "company",
                Some("Rockstar"),
                Some(46_555),
            ),
            (
                Matched::Network {
                    owner: "APNIC",
                    network: AsNumber(3_320),
                },
                "network",
                Some("APNIC"),
                Some(3_320),
            ),
            (Matched::Hostname, "hostname", None, None),
            (Matched::Registration, "registration", None, None),
            (Matched::Nothing, "nothing", None, None),
        ];
        for (matched, kind, name, network) in matches {
            assert_eq!(matched_kind(matched), kind);
            assert_eq!(matched_name(matched), name, "{kind}");
            assert_eq!(matched_network(matched), network, "{kind}");
        }
        assert_eq!(
            Kind::VARIANTS
                .iter()
                .copied()
                .map(kind_key)
                .collect::<Vec<_>>(),
            ["unconfirmed", "player", "relay", "service"]
        );
        let relay = Ipv4Addr::new(1, 2, 3, 4);
        assert_eq!(
            [
                State::Active,
                State::Quiet,
                State::BehindRelay(relay.into()),
                State::Left,
                State::Paused
            ]
            .map(state_key),
            ["active", "quiet", "behind-relay", "left", "paused"]
        );
    }

    #[test]
    fn keeps_the_fraction_of_a_stayed_time() {
        let mut row = sighting(address(7));
        row.session.as_mut().expect("a session").stayed = Duration::from_millis(90_500);
        let sightings = with(vec![row]);
        let saved = csv(&sightings, at(1_762_527_386));
        assert_eq!(cell(&saved, 1, "session_stayed_seconds"), "90.5");
        let saved = json_text(&sightings, at(1_762_527_386));
        let row = values(&saved).into_iter().next().expect("a saved row");
        assert_eq!(
            row.member("session_stayed_seconds"),
            Some(&Json::Number(90.5))
        );
    }

    #[test]
    fn names_a_session_behind_a_relay() {
        let mut row = sighting(address(7));
        let relay = Ipv4Addr::new(185, 56, 65, 10);
        row.session = Some(SessionSighting {
            kind: Kind::Relay,
            state: State::BehindRelay(relay.into()),
            rejoins: 0,
            first_seen: at(1_762_527_200),
            last_seen: at(1_762_527_385),
            last_rejoin: None,
            stayed: Duration::ZERO,
        });
        let saved = csv(&with(vec![row]), at(1_762_527_386));
        assert_eq!(cell(&saved, 1, "session_kind"), "relay");
        assert_eq!(cell(&saved, 1, "session_state"), "behind-relay");
        assert_eq!(cell(&saved, 1, "session_relay"), "185.56.65.10");
        assert_eq!(cell(&saved, 1, "session_last_rejoin"), "");
    }
}
