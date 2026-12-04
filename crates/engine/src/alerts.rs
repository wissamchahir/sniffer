#[cfg(test)]
mod tests;

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::time::{Duration, SystemTime};

use crate::VariantArray;
use crate::devices::{Neighbour, Neighbourhood};
use crate::line::Quality;
use crate::sightings::Sighting;

pub const ON_WORD: &str = "on";
pub const OFF_WORD: &str = "off";
pub const SHORTEST_LEAVING_SILENCE: Duration = Duration::from_millis(13_680);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, VariantArray)]
pub enum AlertKind {
    NewPeer,
    ListedPeer,
    ListedRejoin,
    NewDevice,
    LineLoss,
}

impl AlertKind {
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::NewPeer => "new-peer",
            Self::ListedPeer => "listed-peer",
            Self::ListedRejoin => "listed-rejoin",
            Self::NewDevice => "new-device",
            Self::LineLoss => "line-loss",
        }
    }

    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        Self::VARIANTS
            .iter()
            .find(|kind| kind.word() == text)
            .copied()
    }

    #[expect(
        clippy::as_conversions,
        reason = "a const fn cannot call From, and a fieldless enum casts to its number only with as"
    )]
    const fn bit(self) -> u8 {
        1 << self as u8
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, VariantArray)]
pub enum Delivery {
    Mark,
    System,
    Badge,
    Sound,
}

impl Delivery {
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Mark => "mark",
            Self::System => "system",
            Self::Badge => "badge",
            Self::Sound => "sound",
        }
    }

    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        Self::VARIANTS
            .iter()
            .find(|delivery| delivery.word() == text)
            .copied()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Volume(u8);

impl Volume {
    pub const LOUDEST: Self = Self(100);

    #[must_use]
    pub fn new(percent: u8) -> Option<Self> {
        (percent <= Self::LOUDEST.0).then_some(Self(percent))
    }

    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        text.trim().parse().ok().and_then(Self::new)
    }

    #[must_use]
    pub const fn percent(self) -> u8 {
        self.0
    }
}

impl Default for Volume {
    fn default() -> Self {
        Self::LOUDEST
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AlertSettings {
    enabled: u8,
    muted: Muted,
    volume: Volume,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Muted {
    mark: u8,
    system: u8,
    badge: u8,
    sound: u8,
}

impl Muted {
    const fn kinds(self, delivery: Delivery) -> u8 {
        match delivery {
            Delivery::Mark => self.mark,
            Delivery::System => self.system,
            Delivery::Badge => self.badge,
            Delivery::Sound => self.sound,
        }
    }

    const fn with(self, delivery: Delivery, kinds: u8) -> Self {
        match delivery {
            Delivery::Mark => Self {
                mark: kinds,
                ..self
            },
            Delivery::System => Self {
                system: kinds,
                ..self
            },
            Delivery::Badge => Self {
                badge: kinds,
                ..self
            },
            Delivery::Sound => Self {
                sound: kinds,
                ..self
            },
        }
    }
}

impl AlertSettings {
    #[must_use]
    pub const fn is_enabled(self, kind: AlertKind) -> bool {
        self.enabled & kind.bit() != 0
    }

    #[must_use]
    pub const fn delivers(self, kind: AlertKind, delivery: Delivery) -> bool {
        self.is_enabled(kind) && self.is_delivery_on(kind, delivery)
    }

    #[must_use]
    pub const fn is_delivery_on(self, kind: AlertKind, delivery: Delivery) -> bool {
        self.muted.kinds(delivery) & kind.bit() == 0
    }

    #[must_use]
    pub const fn with_delivery(self, kind: AlertKind, delivery: Delivery, is_on: bool) -> Self {
        let kinds = self.muted.kinds(delivery);
        let muted = if is_on {
            kinds & !kind.bit()
        } else {
            kinds | kind.bit()
        };
        Self {
            muted: self.muted.with(delivery, muted),
            ..self
        }
    }

    #[must_use]
    pub const fn volume(self) -> Volume {
        self.volume
    }

    #[must_use]
    pub const fn with_volume(self, volume: Volume) -> Self {
        Self { volume, ..self }
    }

    #[must_use]
    pub const fn has_any(self) -> bool {
        self.enabled != 0
    }

    #[must_use]
    pub const fn with(self, kind: AlertKind, is_enabled: bool) -> Self {
        let enabled = if is_enabled {
            self.enabled | kind.bit()
        } else {
            self.enabled & !kind.bit()
        };
        Self { enabled, ..self }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Alert {
    NewPeer {
        address: IpAddr,
    },
    ListedPeer {
        address: IpAddr,
        lists: Vec<String>,
    },
    ListedRejoin {
        address: IpAddr,
        lists: Vec<String>,
        away: Duration,
    },
    NewDevice {
        hardware: [u8; 6],
        addresses: Vec<IpAddr>,
        maker: Option<String>,
    },
    LineLoss {
        target: IpAddr,
        at: SystemTime,
        lost: u64,
        sent: u64,
    },
}

impl Alert {
    #[must_use]
    pub const fn kind(&self) -> AlertKind {
        match self {
            Self::NewPeer { .. } => AlertKind::NewPeer,
            Self::ListedPeer { .. } => AlertKind::ListedPeer,
            Self::ListedRejoin { .. } => AlertKind::ListedRejoin,
            Self::NewDevice { .. } => AlertKind::NewDevice,
            Self::LineLoss { .. } => AlertKind::LineLoss,
        }
    }
}

#[derive(Debug, Default)]
pub(crate) struct Tracker {
    peers: HashSet<IpAddr>,
    rejoins: HashMap<IpAddr, u32>,
    devices: Option<HashSet<[u8; 6]>>,
    echoes: u64,
    is_answering: bool,
}

impl Tracker {
    pub(crate) fn new_peers(&mut self, rows: &[Sighting]) -> Vec<IpAddr> {
        rows.iter()
            .filter(|row| row.is_shown())
            .filter(|row| self.peers.insert(row.address))
            .map(|row| row.address)
            .collect()
    }

    pub(crate) fn rejoined(&mut self, rows: &[Sighting]) -> Vec<IpAddr> {
        let mut rejoined = Vec::new();
        for row in rows.iter().filter(|row| row.is_shown()) {
            let Some(session) = row.session else {
                continue;
            };
            match self.rejoins.entry(row.address) {
                Entry::Vacant(vacant) => {
                    vacant.insert(session.rejoins);
                }
                Entry::Occupied(mut occupied) => {
                    if session.rejoins > *occupied.get() {
                        rejoined.push(row.address);
                    }
                    occupied.insert(session.rejoins);
                }
            }
        }
        rejoined
    }

    pub(crate) fn new_devices<'found>(
        &mut self,
        neighbourhood: &'found Neighbourhood,
    ) -> Vec<&'found Neighbour> {
        let Some(known) = &mut self.devices else {
            self.devices = Some(
                neighbourhood
                    .neighbours
                    .iter()
                    .map(|neighbour| neighbour.hardware)
                    .collect(),
            );
            return Vec::new();
        };
        neighbourhood
            .neighbours
            .iter()
            .filter(|neighbour| known.insert(neighbour.hardware))
            .collect()
    }

    pub(crate) fn line_losses(&mut self, line: &Quality) -> Vec<SystemTime> {
        let fresh = usize::try_from(line.sent.saturating_sub(self.echoes)).unwrap_or(usize::MAX);
        self.echoes = line.sent;
        let skipped = line.log.len().saturating_sub(fresh);
        let mut starts = Vec::new();
        for echo in line.log.iter().skip(skipped) {
            if echo.delay.is_some() {
                self.is_answering = true;
            } else {
                if self.is_answering {
                    starts.push(echo.at);
                }
                self.is_answering = false;
            }
        }
        starts
    }
}

#[must_use]
pub fn grouped(alerts: &[Alert]) -> Vec<(AlertKind, Vec<&Alert>)> {
    AlertKind::VARIANTS
        .iter()
        .filter_map(|&kind| {
            let group: Vec<&Alert> = alerts.iter().filter(|alert| alert.kind() == kind).collect();
            (!group.is_empty()).then_some((kind, group))
        })
        .collect()
}

#[must_use]
pub fn switch_of(text: &str) -> Option<bool> {
    let trimmed_text = text.trim();
    if trimmed_text.eq_ignore_ascii_case(ON_WORD) {
        Some(true)
    } else if trimmed_text.eq_ignore_ascii_case(OFF_WORD) {
        Some(false)
    } else {
        None
    }
}

#[must_use]
pub const fn switch_word(is_on: bool) -> &'static str {
    if is_on { ON_WORD } else { OFF_WORD }
}
