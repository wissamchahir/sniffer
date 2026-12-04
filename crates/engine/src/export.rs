#[cfg(test)]
mod tests;

use std::borrow::Cow;
use std::fmt::Write as _;
use std::iter;
use std::net::IpAddr;
use std::time::{Duration, SystemTime};

use crate::analysis::Spread;
use crate::hops::HopTrail;
use crate::json;
use crate::lists::ip_types::{Classification, Matched};
use crate::location::{AsNumber, NetworkName, Place};
use crate::peers::Traffic;
use crate::ports::PortTrail;
use crate::rates::{Peak, Peaks, Rate};
use crate::session::{Kind, Owner, State};
use crate::sightings::{SessionSighting, Sighting, Sightings, TrafficSighting};
use crate::source::Source;
use crate::storage::StoredJoin;
use crate::text;
use crate::{StaticText, time};

const SESSION_FIRST_SEEN: &str = "session_first_seen";
const SESSION_LAST_SEEN: &str = "session_last_seen";

const ADDRESS: StaticText<'static> = "address";

const LEADING_COLUMNS: &[Column] = &[
    Column {
        name: "country",
        cell: |sighting| {
            sighting
                .country
                .as_ref()
                .map_or(Cell::Unknown, |country| Cell::Text(country.code.clone()))
        },
    },
    Column {
        name: "country_source",
        cell: |sighting| source_origin(sighting.country_source),
    },
    Column {
        name: "country_source_date",
        cell: |sighting| source_date(sighting.country_source),
    },
];

const TRAILING_COLUMNS: &[Column] = &[
    Column {
        name: "last_packet",
        cell: |sighting| {
            sighting
                .traffic
                .map_or(Cell::Unknown, |traffic| Cell::Time(traffic.last_packet))
        },
    },
    Column {
        name: "region",
        cell: |sighting| place_text(sighting, |place| place.region.as_deref()),
    },
    Column {
        name: "city",
        cell: |sighting| place_text(sighting, |place| place.city.as_deref()),
    },
    Column {
        name: "place_source",
        cell: |sighting| source_origin(sighting.place_source),
    },
    Column {
        name: "place_source_date",
        cell: |sighting| source_date(sighting.place_source),
    },
    Column {
        name: "network_number",
        cell: |sighting| network_number(sighting.network.as_ref()),
    },
    Column {
        name: "network_name",
        cell: |sighting| {
            sighting
                .network
                .as_ref()
                .map_or(Cell::Unknown, |network| Cell::Text(network.name.clone()))
        },
    },
    Column {
        name: "network_source",
        cell: |sighting| source_origin(sighting.network_source),
    },
    Column {
        name: "network_source_date",
        cell: |sighting| source_date(sighting.network_source),
    },
    Column {
        name: "type",
        cell: |sighting| Cell::Text(sighting.classification.ip_type().key().to_owned()),
    },
    Column {
        name: "matched_kind",
        cell: |sighting| Cell::Text(matched_kind(sighting.classification.matched()).to_owned()),
    },
    Column {
        name: "matched_name",
        cell: |sighting| {
            matched_name(sighting.classification.matched())
                .map_or(Cell::Unknown, |name| Cell::Text(name.to_owned()))
        },
    },
    Column {
        name: "matched_network",
        cell: |sighting| {
            matched_network(sighting.classification.matched()).map_or(Cell::Unknown, |network| {
                Cell::Number(u64::from(network.number()))
            })
        },
    },
    Column {
        name: "is_type_stale",
        cell: |sighting| Cell::Flag(sighting.classification.typing().is_stale),
    },
    Column {
        name: "is_provisional",
        cell: |sighting| {
            Cell::Flag(matches!(
                sighting.classification,
                Classification::Provisional(_)
            ))
        },
    },
    Column {
        name: "classification_source",
        cell: |sighting| source_origin(sighting.classification_source),
    },
    Column {
        name: "classification_source_date",
        cell: |sighting| source_date(sighting.classification_source),
    },
    Column {
        name: "organization",
        cell: |sighting| optional_text(sighting.organization.as_deref()),
    },
    Column {
        name: "organization_source",
        cell: |sighting| source_origin(sighting.organization_source),
    },
    Column {
        name: "organization_source_date",
        cell: |sighting| source_date(sighting.organization_source),
    },
    Column {
        name: "hostname",
        cell: |sighting| {
            sighting
                .hostname
                .as_ref()
                .map_or(Cell::Unknown, |hostname| {
                    Cell::Text(hostname.name().to_owned())
                })
        },
    },
    Column {
        name: "is_hostname_verified",
        cell: |sighting| {
            sighting
                .hostname
                .as_ref()
                .map_or(Cell::Unknown, |hostname| Cell::Flag(hostname.is_verified()))
        },
    },
    Column {
        name: "hostname_source",
        cell: |sighting| source_origin(sighting.hostname_source),
    },
    Column {
        name: "hostname_source_date",
        cell: |sighting| source_date(sighting.hostname_source),
    },
    Column {
        name: "label",
        cell: |sighting| optional_text(sighting.label.as_deref()),
    },
    Column {
        name: "owner",
        cell: |sighting| Cell::Text(owner_key(sighting.owner).to_owned()),
    },
    Column {
        name: "process",
        cell: |sighting| {
            sighting.process.as_ref().map_or(Cell::Unknown, |process| {
                Cell::Text(process.as_str().to_owned())
            })
        },
    },
    Column {
        name: "session_kind",
        cell: |sighting| {
            session_cell(sighting, |session| {
                Cell::Text(kind_key(session.kind).to_owned())
            })
        },
    },
    Column {
        name: "session_state",
        cell: |sighting| {
            session_cell(sighting, |session| {
                Cell::Text(state_key(session.state).to_owned())
            })
        },
    },
    Column {
        name: "session_rejoins",
        cell: |sighting| session_cell(sighting, |session| Cell::Number(u64::from(session.rejoins))),
    },
    Column {
        name: SESSION_FIRST_SEEN,
        cell: |sighting| session_cell(sighting, |session| Cell::Time(session.first_seen)),
    },
    Column {
        name: SESSION_LAST_SEEN,
        cell: |sighting| session_cell(sighting, |session| Cell::Time(session.last_seen)),
    },
    Column {
        name: "session_last_rejoin",
        cell: |sighting| {
            session_cell(sighting, |session| {
                session.last_rejoin.map_or(Cell::Unknown, Cell::Time)
            })
        },
    },
    Column {
        name: "session_stayed_seconds",
        cell: |sighting| session_cell(sighting, |session| Cell::Seconds(session.stayed)),
    },
    Column {
        name: "note",
        cell: |sighting| optional_text(sighting.note.as_deref()),
    },
    Column {
        name: "seen_before",
        cell: |sighting| number(sighting.seen_before),
    },
];

const SENT: DirectionNames = DirectionNames {
    bytes: "sent_bytes",
    packets: "sent_packets",
    smallest_packet: "sent_smallest_packet",
    largest_packet: "sent_largest_packet",
    rate_packets: "sent_rate_packets",
    rate_bytes: "sent_rate_bytes",
    packets_peak: "sent_packets_peak",
    packets_peak_bytes: "sent_packets_peak_bytes",
    packets_peak_at: "sent_packets_peak_at",
    bytes_peak_packets: "sent_bytes_peak_packets",
    bytes_peak: "sent_bytes_peak",
    bytes_peak_at: "sent_bytes_peak_at",
};

const RECEIVED: DirectionNames = DirectionNames {
    bytes: "received_bytes",
    packets: "received_packets",
    smallest_packet: "received_smallest_packet",
    largest_packet: "received_largest_packet",
    rate_packets: "received_rate_packets",
    rate_bytes: "received_rate_bytes",
    packets_peak: "received_packets_peak",
    packets_peak_bytes: "received_packets_peak_bytes",
    packets_peak_at: "received_packets_peak_at",
    bytes_peak_packets: "received_bytes_peak_packets",
    bytes_peak: "received_bytes_peak",
    bytes_peak_at: "received_bytes_peak_at",
};

const REMOTE_PORTS: PortNames = PortNames {
    first: "remote_ports_first",
    last: "remote_ports_last",
    between: "remote_ports_between",
    has_more: "remote_ports_has_more",
    changes: "remote_ports_changes",
};

const LOCAL_PORTS: PortNames = PortNames {
    first: "local_ports_first",
    last: "local_ports_last",
    between: "local_ports_between",
    has_more: "local_ports_has_more",
    changes: "local_ports_changes",
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fields(Vec<usize>);

struct Column {
    name: StaticText<'static>,
    cell: fn(&Sighting) -> Cell,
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

#[derive(Debug)]
enum Rendered<'cell> {
    Null,
    Bare(String),
    Quoted(Cow<'cell, str>),
}

impl Cell {
    fn rendered(&self) -> Rendered<'_> {
        match self {
            Self::Unknown => Rendered::Null,
            Self::Number(number) => Rendered::Bare(number.to_string()),
            Self::Seconds(duration) => Rendered::Bare(seconds_text(*duration)),
            Self::Text(content) => Rendered::Quoted(Cow::Borrowed(content)),
            Self::Time(time) => Rendered::Quoted(Cow::Owned(text::rfc3339(*time))),
            Self::Flag(is_true) => Rendered::Bare(is_true.to_string()),
        }
    }

    fn write_json(&self, text: &mut String) {
        match self {
            Self::Unknown => text.push_str("null"),
            Self::Number(number) => write!(text, "{number}").unwrap_or_default(),
            Self::Seconds(duration) => write_seconds(*duration, text),
            Self::Text(content) => json::write_text(content, text),
            Self::Time(time) => {
                text.push('"');
                text::write_rfc3339(*time, text);
                text.push('"');
            }
            Self::Flag(is_true) => text.push_str(if *is_true { "true" } else { "false" }),
        }
    }
}

impl Fields {
    #[must_use]
    pub fn all() -> Self {
        Self((0..column_names().count()).collect())
    }

    #[must_use]
    pub fn named<'name>(names: impl IntoIterator<Item = &'name str>) -> Self {
        let mut places = Vec::new();
        for name in names {
            if let Some(place) = column_names().position(|known| known == name)
                && !places.contains(&place)
            {
                places.push(place);
            }
        }
        Self(places)
    }

    pub fn names(&self) -> impl Iterator<Item = StaticText<'static>> {
        let names: Vec<StaticText<'static>> = column_names().collect();
        self.0
            .iter()
            .filter_map(move |place| names.get(*place).copied())
    }

    fn picked(
        &self,
        sighting: &Sighting,
        now: SystemTime,
        address: &dyn Fn(IpAddr) -> String,
    ) -> impl Iterator<Item = Named> {
        let mut cells: Vec<Option<Named>> = row(sighting, now, address).map(Some).collect();
        self.0
            .iter()
            .filter_map(move |place| cells.get_mut(*place).and_then(Option::take))
    }
}

type Named = (StaticText<'static>, Cell);

struct DirectionNames {
    bytes: StaticText<'static>,
    packets: StaticText<'static>,
    smallest_packet: StaticText<'static>,
    largest_packet: StaticText<'static>,
    rate_packets: StaticText<'static>,
    rate_bytes: StaticText<'static>,
    packets_peak: StaticText<'static>,
    packets_peak_bytes: StaticText<'static>,
    packets_peak_at: StaticText<'static>,
    bytes_peak_packets: StaticText<'static>,
    bytes_peak: StaticText<'static>,
    bytes_peak_at: StaticText<'static>,
}

struct PortNames {
    first: StaticText<'static>,
    last: StaticText<'static>,
    between: StaticText<'static>,
    has_more: StaticText<'static>,
    changes: StaticText<'static>,
}

fn row<'row>(
    sighting: &'row Sighting,
    now: SystemTime,
    address: &dyn Fn(IpAddr) -> String,
) -> impl Iterator<Item = Named> + 'row {
    let cell = move |column: &Column| (column.name, (column.cell)(sighting));
    iter::once((ADDRESS, Cell::Text(address(sighting.address))))
        .chain(LEADING_COLUMNS.iter().map(cell))
        .chain(traffic_cells(sighting.traffic.as_ref(), now))
        .chain(TRAILING_COLUMNS.iter().map(cell))
}

fn column_names() -> impl Iterator<Item = StaticText<'static>> {
    iter::once(ADDRESS)
        .chain(LEADING_COLUMNS.iter().map(|column| column.name))
        .chain(traffic_column_names())
        .chain(TRAILING_COLUMNS.iter().map(|column| column.name))
}

fn traffic_column_names() -> impl Iterator<Item = StaticText<'static>> {
    traffic_cells(None, SystemTime::UNIX_EPOCH).map(|(name, _)| name)
}

fn traffic_cells(
    traffic: Option<&TrafficSighting>,
    now: SystemTime,
) -> impl Iterator<Item = Named> {
    let sent_rates = traffic.map(|traffic_sighting| &traffic_sighting.sent_rates);
    let received_rates = traffic.map(|traffic_sighting| &traffic_sighting.received_rates);
    amount_cells(&SENT, traffic.map(|traffic_sighting| traffic_sighting.sent))
        .into_iter()
        .chain(rate_cells(&SENT, sent_rates.map(|rates| rates.at(now))))
        .chain(peak_cells(&SENT, sent_rates.map(|rates| rates.peaks(now))))
        .chain(amount_cells(
            &RECEIVED,
            traffic.map(|traffic_sighting| traffic_sighting.received),
        ))
        .chain(rate_cells(
            &RECEIVED,
            received_rates.map(|rates| rates.at(now)),
        ))
        .chain(peak_cells(
            &RECEIVED,
            received_rates.map(|rates| rates.peaks(now)),
        ))
        .chain(port_cells(
            &REMOTE_PORTS,
            traffic.map(|traffic_sighting| traffic_sighting.remote_ports),
        ))
        .chain(port_cells(
            &LOCAL_PORTS,
            traffic.map(|traffic_sighting| traffic_sighting.local_ports),
        ))
        .chain(gap_cells(
            traffic.and_then(|traffic_sighting| traffic_sighting.received_gaps),
        ))
        .chain(hop_cells(
            traffic.and_then(|traffic_sighting| traffic_sighting.hops),
        ))
}

fn hop_cells(trail: Option<HopTrail>) -> [Named; 3] {
    [
        (
            "hop_limit",
            number(trail.map(|present_trail| u64::from(present_trail.last))),
        ),
        (
            "hops",
            number(trail.map(|present_trail| u64::from(present_trail.hops()))),
        ),
        (
            "hops_changes",
            number(trail.map(|present_trail| u64::from(present_trail.changes))),
        ),
    ]
}

fn join_cells(join: &StoredJoin) -> impl Iterator<Item = Named> {
    [
        (SESSION_FIRST_SEEN, Cell::Time(join.first)),
        (SESSION_LAST_SEEN, Cell::Time(join.last)),
    ]
    .into_iter()
    .chain(amount_cells(&SENT, Some(join.sent)))
    .chain(peak_cells(&SENT, Some(join.sent_peaks)))
    .chain(amount_cells(&RECEIVED, Some(join.received)))
    .chain(peak_cells(&RECEIVED, Some(join.received_peaks)))
    .chain(port_cells(&REMOTE_PORTS, join.remote_ports))
    .chain(port_cells(&LOCAL_PORTS, join.local_ports))
    .chain(gap_cells(join.gaps))
}

fn amount_cells(names: &DirectionNames, traffic: Option<Traffic>) -> [Named; 4] {
    let sizes = traffic.and_then(|present_traffic| present_traffic.sizes);
    [
        (
            names.bytes,
            number(traffic.map(|present_traffic| present_traffic.bytes)),
        ),
        (
            names.packets,
            number(traffic.map(|present_traffic| present_traffic.packets)),
        ),
        (
            names.smallest_packet,
            number(sizes.map(|present_sizes| u64::from(present_sizes.smallest))),
        ),
        (
            names.largest_packet,
            number(sizes.map(|present_sizes| u64::from(present_sizes.largest))),
        ),
    ]
}

fn rate_cells(names: &DirectionNames, rate: Option<Rate>) -> [Named; 2] {
    [
        (
            names.rate_packets,
            number(rate.map(|present_rate| u64::from(present_rate.packets))),
        ),
        (
            names.rate_bytes,
            number(rate.map(|present_rate| present_rate.bytes)),
        ),
    ]
}

fn peak_cells(names: &DirectionNames, peaks: Option<Peaks>) -> [Named; 6] {
    let packets = peaks.and_then(|present_peaks| present_peaks.packets);
    let bytes = peaks.and_then(|present_peaks| present_peaks.bytes);
    [
        (
            names.packets_peak,
            number(packets.map(|peak| u64::from(peak.rate.packets))),
        ),
        (
            names.packets_peak_bytes,
            number(packets.map(|peak| peak.rate.bytes)),
        ),
        (names.packets_peak_at, peak_start(packets)),
        (
            names.bytes_peak_packets,
            number(bytes.map(|peak| u64::from(peak.rate.packets))),
        ),
        (names.bytes_peak, number(bytes.map(|peak| peak.rate.bytes))),
        (names.bytes_peak_at, peak_start(bytes)),
    ]
}

fn port_cells(names: &PortNames, trail: Option<PortTrail>) -> [Named; 5] {
    [
        (
            names.first,
            number(trail.map(|present_trail| u64::from(present_trail.first))),
        ),
        (
            names.last,
            number(trail.map(|present_trail| u64::from(present_trail.last))),
        ),
        (
            names.between,
            trail.map_or(Cell::Unknown, |present_trail| {
                Cell::Text(between_text(present_trail))
            }),
        ),
        (
            names.has_more,
            trail.map_or(Cell::Unknown, |present_trail| {
                Cell::Flag(present_trail.has_more)
            }),
        ),
        (
            names.changes,
            number(trail.map(|present_trail| u64::from(present_trail.changes))),
        ),
    ]
}

fn between_text(trail: PortTrail) -> String {
    let mut text = String::new();
    for (position, port) in trail.between.ports().enumerate() {
        if position > 0 {
            text.push(' ');
        }
        write!(text, "{port}").unwrap_or_default();
    }
    text
}

fn gap_cells(gaps: Option<Spread>) -> [Named; 6] {
    [
        (
            "received_gap_count",
            number(gaps.map(|present_gaps| u64::try_from(present_gaps.count).unwrap_or(u64::MAX))),
        ),
        (
            "received_gap_smallest",
            number(gaps.map(|present_gaps| present_gaps.minimum)),
        ),
        (
            "received_gap_lower_quartile",
            number(gaps.map(|present_gaps| present_gaps.lower_quartile)),
        ),
        (
            "received_gap_median",
            number(gaps.map(|present_gaps| present_gaps.median)),
        ),
        (
            "received_gap_upper_quartile",
            number(gaps.map(|present_gaps| present_gaps.upper_quartile)),
        ),
        (
            "received_gap_largest",
            number(gaps.map(|present_gaps| present_gaps.maximum)),
        ),
    ]
}

fn number(value: Option<u64>) -> Cell {
    value.map_or(Cell::Unknown, Cell::Number)
}

fn peak_start(peak: Option<Peak>) -> Cell {
    peak.map_or(Cell::Unknown, |present_peak| Cell::Time(present_peak.start))
}

fn real(address: IpAddr) -> String {
    address.to_string()
}

#[must_use]
pub fn csv(sightings: &Sightings, now: SystemTime) -> String {
    csv_with(sightings, now, &Fields::all(), &real)
}

#[must_use]
pub fn csv_with(
    sightings: &Sightings,
    now: SystemTime,
    fields: &Fields,
    address: &dyn Fn(IpAddr) -> String,
) -> String {
    let mut text = String::new();
    write_record(
        &mut text,
        fields.names().map(|name| Cell::Text(name.to_owned())),
    );
    for sighting in shown(sightings) {
        write_record(
            &mut text,
            fields.picked(sighting, now, address).map(|(_, cell)| cell),
        );
    }
    text
}

#[must_use]
pub fn json(sightings: &Sightings, now: SystemTime) -> String {
    json_with(sightings, now, &Fields::all(), &real)
}

#[must_use]
pub fn json_with(
    sightings: &Sightings,
    now: SystemTime,
    fields: &Fields,
    address: &dyn Fn(IpAddr) -> String,
) -> String {
    let mut text = String::from("[");
    write_separated(&mut text, shown(sightings), |output, sighting| {
        write_json_row(sighting, (now, fields, address), output);
    });
    text.push(']');
    text
}

#[must_use]
pub fn json_row(sighting: &Sighting, now: SystemTime) -> String {
    let mut text = String::new();
    write_json_row(sighting, (now, &Fields::all(), &real), &mut text);
    text
}

fn write_json_row(
    sighting: &Sighting,
    (now, fields, address): (SystemTime, &Fields, &dyn Fn(IpAddr) -> String),
    text: &mut String,
) {
    text.push('{');
    write_members(fields.picked(sighting, now, address), text);
    text.push('}');
}

#[must_use]
pub fn join_json(join: &StoredJoin) -> String {
    let mut text = format!("{{\"sniff\":{},", join.sniff);
    write_members(join_cells(join), &mut text);
    text.push('}');
    text
}

fn write_members(members: impl Iterator<Item = Named>, text: &mut String) {
    write_separated(text, members, |output, (name, cell)| {
        json::write_text(name, output);
        output.push(':');
        cell.write_json(output);
    });
}

#[must_use]
pub fn json_text(content: &str) -> String {
    let mut text = String::new();
    json::write_text(content, &mut text);
    text
}

fn shown(sightings: &Sightings) -> impl Iterator<Item = &Sighting> {
    sightings.rows.iter().filter(|sighting| sighting.is_shown())
}

fn write_record(text: &mut String, cells: impl Iterator<Item = Cell>) {
    write_separated(text, cells, |output, cell| {
        write_csv_field(&cell, output);
    });
    text.push_str("\r\n");
}

fn write_separated<Item>(
    text: &mut String,
    items: impl Iterator<Item = Item>,
    mut write: impl FnMut(&mut String, Item),
) {
    for (position, item) in items.enumerate() {
        if position > 0 {
            text.push(',');
        }
        write(text, item);
    }
}

fn write_csv_field(cell: &Cell, output: &mut String) {
    let raw = match cell.rendered() {
        Rendered::Null => Cow::Borrowed(""),
        Rendered::Bare(text) => Cow::Owned(text),
        Rendered::Quoted(text) => text,
    };
    let should_guard = raw
        .chars()
        .next()
        .is_some_and(|first| matches!(first, '=' | '+' | '-' | '@'));
    let should_quote = raw
        .chars()
        .any(|character| matches!(character, ',' | '"' | '\r' | '\n'));
    if should_quote {
        output.push('"');
    }
    if should_guard {
        output.push('\'');
    }
    if should_quote {
        for character in raw.chars() {
            if character == '"' {
                output.push('"');
            }
            output.push(character);
        }
        output.push('"');
    } else {
        output.push_str(&raw);
    }
}

fn write_seconds(duration: Duration, text: &mut String) {
    write!(text, "{}", duration.as_secs()).unwrap_or_default();
    time::write_decimals(duration.subsec_nanos(), text);
}

#[must_use]
pub fn seconds_text(duration: Duration) -> String {
    let mut text = String::new();
    write_seconds(duration, &mut text);
    text
}

fn optional_text(content: Option<&str>) -> Cell {
    content.map_or(Cell::Unknown, |present_content| {
        Cell::Text(present_content.to_owned())
    })
}

fn network_number(network: Option<&NetworkName>) -> Cell {
    network.map_or(Cell::Unknown, |present_network| {
        Cell::Number(u64::from(present_network.number.number()))
    })
}

fn source_origin(source: Option<Source>) -> Cell {
    source.map_or(Cell::Unknown, |present_source| {
        Cell::Text(present_source.origin.to_string())
    })
}

fn session_cell(sighting: &Sighting, cell: impl FnOnce(SessionSighting) -> Cell) -> Cell {
    sighting.session.map_or(Cell::Unknown, cell)
}

fn source_date(source: Option<Source>) -> Cell {
    source.map_or(Cell::Unknown, |present_source| {
        Cell::Time(present_source.as_of)
    })
}

fn place_text(sighting: &Sighting, read: impl FnOnce(&Place) -> Option<&str>) -> Cell {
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

fn matched_network(matched: &Matched<'_>) -> Option<AsNumber> {
    match matched {
        Matched::Company { network, .. } | Matched::Network { network, .. } => Some(*network),
        Matched::List(_) | Matched::Hostname | Matched::Registration | Matched::Nothing => None,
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
        State::Joined => "joined",
        State::Left => "left",
        State::Paused => "paused",
        State::NoDirectLink => "no-direct-link",
    }
}
