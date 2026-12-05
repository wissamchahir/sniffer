use crate::sidebar::Place;
use crate::wording;
use sniffer_engine::lists::ip_types::IpType;
use sniffer_engine::location::Country;
use sniffer_engine::session::{Kind, State};
use sniffer_engine::setting::{PlaceColumn, PlaceColumns};
use sniffer_engine::sightings::{Sighting, Sightings};
use sniffer_engine::text;
use std::cmp::Reverse;
use std::collections::BTreeSet;
use std::net::IpAddr;
use std::time::{Duration, SystemTime};
use strum::VariantArray;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Status {
    Unmeasured,
    Joined,
    Left,
    NoDirectLink,
    Service,
}

impl Status {
    pub(crate) fn of(sighting: &Sighting, sightings: &Sightings) -> Self {
        if !sightings.is_measured() {
            return Self::Unmeasured;
        }
        match sighting.session {
            None => Self::Unmeasured,
            Some(session) if matches!(session.kind, Kind::Service | Kind::Relay) => Self::Service,
            Some(session) => match session.state {
                State::Joined | State::Paused => Self::Joined,
                State::Left => Self::Left,
                State::NoDirectLink => Self::NoDirectLink,
            },
        }
    }

    fn rank(self) -> u8 {
        match self {
            Self::Unmeasured | Self::Joined => 0,
            Self::Left => 1,
            Self::NoDirectLink => 2,
            Self::Service => 3,
        }
    }

    pub(crate) fn is_quiet(self) -> bool {
        matches!(self, Self::Left | Self::Service)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, VariantArray)]
pub(crate) enum Column {
    Address,
    Traffic,
    Label,
    Country,
    City,
    Network,
    Type,
    ReceivedRate,
    SentRate,
    Received,
    Sent,
    Stayed,
    LastPacket,
    SeenBefore,
    Note,
}

impl Column {
    pub(crate) fn shown(
        order: &[Self],
        places: PlaceColumns,
        hidden: &BTreeSet<Self>,
    ) -> Vec<Self> {
        order
            .iter()
            .copied()
            .filter(|column| column.is_shown(places, hidden))
            .collect()
    }

    pub(crate) fn is_shown(self, places: PlaceColumns, hidden: &BTreeSet<Self>) -> bool {
        match self {
            Self::Address => true,
            Self::City => {
                places.is_shown(PlaceColumn::City) || places.is_shown(PlaceColumn::Region)
            }
            Self::Traffic
            | Self::Label
            | Self::Country
            | Self::Network
            | Self::Type
            | Self::ReceivedRate
            | Self::SentRate
            | Self::Received
            | Self::Sent
            | Self::Stayed
            | Self::LastPacket
            | Self::SeenBefore
            | Self::Note => !hidden.contains(&self),
        }
    }

    pub(crate) fn is_hidden_at_first(self) -> bool {
        matches!(self, Self::Type | Self::Received | Self::Sent | Self::Note)
    }

    pub(crate) fn word(self) -> &'static str {
        match self {
            Self::Address => "address",
            Self::Traffic => "traffic",
            Self::Label => "label",
            Self::Country => "country",
            Self::City => "city",
            Self::Network => "network",
            Self::Type => "type",
            Self::ReceivedRate => "received-rate",
            Self::SentRate => "sent-rate",
            Self::Received => "received",
            Self::Sent => "sent",
            Self::Stayed => "stayed",
            Self::LastPacket => "last-packet",
            Self::SeenBefore => "seen-before",
            Self::Note => "note",
        }
    }

    pub(crate) fn fields(self) -> &'static [&'static str] {
        match self {
            Self::Address => &["address"],
            Self::Traffic => &[],
            Self::Label => &["label"],
            Self::Country => &["country"],
            Self::City => &["region", "city"],
            Self::Network => &["network_number", "network_name"],
            Self::Type => &["type"],
            Self::ReceivedRate => &["received_rate_packets"],
            Self::SentRate => &["sent_rate_packets"],
            Self::Received => &["received_bytes"],
            Self::Sent => &["sent_bytes"],
            Self::Stayed => &["session_stayed_seconds"],
            Self::LastPacket => &["last_packet"],
            Self::SeenBefore => &["seen_before"],
            Self::Note => &["note"],
        }
    }

    pub(crate) fn is_figures(self) -> bool {
        self == Self::Address || self.is_number()
    }

    pub(crate) fn is_muted(self) -> bool {
        matches!(
            self,
            Self::City
                | Self::Network
                | Self::Type
                | Self::LastPacket
                | Self::SeenBefore
                | Self::Note
        )
    }

    pub(crate) fn is_number(self) -> bool {
        matches!(
            self,
            Self::ReceivedRate
                | Self::SentRate
                | Self::Received
                | Self::Sent
                | Self::Stayed
                | Self::LastPacket
                | Self::SeenBefore
        )
    }

    pub(crate) fn is_sortable(self) -> bool {
        self != Self::Traffic
    }

    pub(crate) fn value(
        self,
        sighting: &Sighting,
        status: Status,
        (now, places): (SystemTime, PlaceColumns),
    ) -> Value {
        let traffic = sighting.traffic;
        let session = sighting.session;
        match self {
            Self::Address => Value::Address(sighting.address),
            Self::Traffic => Value::Blank,
            Self::Label => Value::written(sighting.label.as_deref()),
            Self::Country => Value::text(sighting.country.as_ref().map(Country::shown_name)),
            Self::City => Value::Text(
                sighting
                    .place
                    .as_ref()
                    .and_then(|place| wording::city_and_region(&place.within(places))),
            ),
            Self::Network => Value::Text(sighting.network.as_ref().map(|network| {
                if network.name.is_empty() {
                    network.number.to_string()
                } else {
                    text::shown(&network.name)
                }
            })),
            Self::Type => Value::Type(sighting.classification.ip_type()),
            Self::ReceivedRate | Self::SentRate
                if matches!(status, Status::Left | Status::NoDirectLink) =>
            {
                Value::Blank
            }
            Self::ReceivedRate => {
                Value::Rate(traffic.map(|known| u64::from(known.received_rates.at(now).packets)))
            }
            Self::SentRate => {
                Value::Rate(traffic.map(|known| u64::from(known.sent_rates.at(now).packets)))
            }
            Self::Received => Value::Bytes(traffic.map(|known| known.received.bytes)),
            Self::Sent => Value::Bytes(traffic.map(|known| known.sent.bytes)),
            Self::Stayed if status == Status::NoDirectLink => Value::Blank,
            Self::Stayed => Value::Stayed(session.map(|known| known.stayed)),
            Self::LastPacket => Value::Since(
                traffic.map(|known| now.duration_since(known.last_packet).unwrap_or_default()),
            ),
            Self::SeenBefore => Value::SeenBefore(sighting.seen_before),
            Self::Note => Value::written(sighting.note.as_deref()),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Value {
    Blank,
    Address(IpAddr),
    Text(Option<String>),
    Written(Option<String>),
    Type(IpType),
    Rate(Option<u64>),
    Bytes(Option<u64>),
    Stayed(Option<Duration>),
    Since(Option<Duration>),
    SeenBefore(Option<u64>),
}

impl Value {
    fn text(text: Option<&str>) -> Self {
        Self::Text(text.map(text::shown))
    }

    fn written(text: Option<&str>) -> Self {
        Self::Written(text.map(text::shown))
    }

    pub(crate) const fn is_unknown(&self) -> bool {
        matches!(
            self,
            Self::Text(None)
                | Self::Rate(None)
                | Self::Bytes(None)
                | Self::Stayed(None)
                | Self::Since(None)
                | Self::SeenBefore(None)
        )
    }

    fn key(&self) -> Key {
        let number = |amount: Option<u64>| {
            amount.map_or(Key::Missing, |known| Key::Number(u128::from(known)))
        };
        let duration = |span: Option<Duration>| {
            span.map_or(Key::Missing, |known| Key::Number(known.as_millis()))
        };
        match self {
            Self::Blank => Key::Missing,
            Self::Address(address) => Key::Address(*address),
            Self::Text(text) | Self::Written(text) => text
                .as_ref()
                .filter(|known| !known.is_empty())
                .map_or(Key::Missing, |known| Key::Text(known.to_lowercase())),
            Self::Type(ip_type) => Key::Text(wording::ip_type(*ip_type).to_lowercase()),
            Self::Rate(amount) | Self::Bytes(amount) | Self::SeenBefore(amount) => number(*amount),
            Self::Stayed(span) | Self::Since(span) => duration(*span),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Key {
    Missing,
    Number(u128),
    Text(String),
    Address(IpAddr),
}

impl Key {
    fn is_missing(&self) -> bool {
        *self == Self::Missing
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Sort {
    pub(crate) column: Column,
    pub(crate) is_descending: bool,
}

impl Sort {
    pub(crate) fn after_click(current: Option<Self>, column: Column) -> Option<Self> {
        let first = column.is_number();
        match current {
            Some(sorted) if sorted.column == column && sorted.is_descending == first => {
                Some(Self {
                    column,
                    is_descending: !first,
                })
            }
            Some(sorted) if sorted.column == column => None,
            Some(_) | None => Some(Self {
                column,
                is_descending: first,
            }),
        }
    }
}

pub(crate) fn count(sightings: &Sightings, place: &Place) -> usize {
    sightings
        .rows
        .iter()
        .filter(|sighting| place.holds(sighting, Status::of(sighting, sightings)))
        .count()
}

pub(crate) fn rows(
    sightings: &Sightings,
    place: &Place,
    sort: Option<Sort>,
    (now, places): (SystemTime, PlaceColumns),
) -> Vec<usize> {
    let mut rows: Vec<(usize, Status)> = sightings
        .rows
        .iter()
        .enumerate()
        .map(|(index, sighting)| (index, Status::of(sighting, sightings)))
        .filter(|(index, status)| {
            sightings
                .rows
                .get(*index)
                .is_some_and(|sighting| place.holds(sighting, *status))
        })
        .collect();
    rows.sort_by_key(|(index, status)| {
        let left_at = match status {
            Status::Left => sightings
                .rows
                .get(*index)
                .and_then(|sighting| sighting.traffic)
                .map(|traffic| traffic.last_packet),
            Status::Unmeasured | Status::Joined | Status::NoDirectLink | Status::Service => None,
        };
        (status.rank(), Reverse(left_at))
    });
    if let Some(chosen) = sort {
        let key = |(index, status): &(usize, Status)| {
            sightings
                .rows
                .get(*index)
                .map(|sighting| chosen.column.value(sighting, *status, (now, places)).key())
        };
        rows.sort_by(|first, second| {
            let (first_key, second_key) = (key(first), key(second));
            let is_missing = |found: &Option<Key>| found.as_ref().is_none_or(Key::is_missing);
            is_missing(&first_key)
                .cmp(&is_missing(&second_key))
                .then_with(|| {
                    let order = first_key.cmp(&second_key);
                    if chosen.is_descending {
                        order.reverse()
                    } else {
                        order
                    }
                })
        });
    }
    rows.into_iter().map(|(index, _)| index).collect()
}
