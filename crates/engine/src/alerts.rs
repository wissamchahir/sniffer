use std::collections::HashSet;
use std::net::IpAddr;
use std::time::SystemTime;

use crate::VariantArray;
use crate::devices::{Neighbour, Neighbourhood};
use crate::line::Quality;
use crate::sightings::Sighting;

pub const ON_WORD: &str = "on";
pub const OFF_WORD: &str = "off";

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

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, VariantArray)]
pub enum AlertKind {
    NewPeer,
    ListedPeer,
    NewDevice,
    LineLoss,
}

impl AlertKind {
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::NewPeer => "new-peer",
            Self::ListedPeer => "listed-peer",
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

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AlertSettings {
    enabled: u8,
}

impl AlertSettings {
    #[must_use]
    pub const fn is_enabled(self, kind: AlertKind) -> bool {
        self.enabled & kind.bit() != 0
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
        Self { enabled }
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
            Self::NewDevice { .. } => AlertKind::NewDevice,
            Self::LineLoss { .. } => AlertKind::LineLoss,
        }
    }
}

#[derive(Debug, Default)]
pub(crate) struct Tracker {
    peers: HashSet<IpAddr>,
    devices: Option<HashSet<[u8; 6]>>,
    echoes: u64,
    is_answering: bool,
}

impl Tracker {
    pub(crate) fn new_peers(&mut self, rows: &[Sighting]) -> Vec<IpAddr> {
        rows.iter()
            .filter(|row| row.hidden_by.is_none())
            .filter(|row| self.peers.insert(row.address))
            .map(|row| row.address)
            .collect()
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

#[cfg(test)]
mod tests;
