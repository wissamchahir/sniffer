use crate::sidebar::Place;
use sniffer_engine::lists::ip_types::IpType;
use sniffer_engine::session::{Kind, State};
use sniffer_engine::setting::{PlaceColumn, PlaceColumns};
use sniffer_engine::sightings::{Sighting, Sightings};
use sniffer_engine::text;
use std::cmp::Reverse;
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

#[derive(Clone, Copy, Debug, PartialEq, Eq, VariantArray)]
pub(crate) enum Column {
    Address,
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
    pub(crate) fn shown(places: PlaceColumns) -> Vec<Self> {
        let is_place_shown =
            places.is_shown(PlaceColumn::City) || places.is_shown(PlaceColumn::Region);
        Self::VARIANTS
            .iter()
            .copied()
            .filter(|column| *column != Self::City || is_place_shown)
            .collect()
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

    pub(crate) fn value(self, sighting: &Sighting, status: Status, now: SystemTime) -> Value {
        let traffic = sighting.traffic;
        let session = sighting.session;
        match self {
            Self::Address => Value::Address(sighting.address),
            Self::Label => Value::text(sighting.label.as_deref()),
            Self::Country => Value::text(
                sighting
                    .country
                    .as_ref()
                    .map(|country| country.code.as_str()),
            ),
            Self::City => Value::text(
                sighting
                    .place
                    .as_ref()
                    .and_then(|place| place.city.as_deref().or(place.region.as_deref())),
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
            Self::Note => Value::text(sighting.note.as_deref()),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Value {
    Blank,
    Address(IpAddr),
    Text(Option<String>),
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
}

pub(crate) fn count(sightings: &Sightings, place: &Place) -> usize {
    sightings
        .rows
        .iter()
        .filter(|sighting| place.holds(sighting, Status::of(sighting, sightings)))
        .count()
}

pub(crate) fn rows(sightings: &Sightings, place: &Place) -> Vec<usize> {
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
    rows.into_iter().map(|(index, _)| index).collect()
}
