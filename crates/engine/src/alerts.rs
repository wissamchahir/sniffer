use std::collections::HashSet;
use std::net::IpAddr;
use std::time::SystemTime;

use crate::adapter::Origin;
use crate::devices::{Neighbour, Neighbourhood};
use crate::line::LineState;
use crate::lock::Recovered;
use crate::sightings::{Sighting, Sightings};
use crate::sniffer::Sniffer;
use crate::storage::Stored;

pub const ON_WORD: &str = "on";
pub const OFF_WORD: &str = "off";

#[must_use]
pub fn switch_of(text: &str) -> Option<bool> {
    let text = text.trim();
    if text.eq_ignore_ascii_case(ON_WORD) {
        Some(true)
    } else if text.eq_ignore_ascii_case(OFF_WORD) {
        Some(false)
    } else {
        None
    }
}

#[must_use]
pub const fn switch_word(is_on: bool) -> &'static str {
    if is_on { ON_WORD } else { OFF_WORD }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AlertKind {
    NewPeer,
    ListedPeer,
    NewDevice,
    LineLoss,
}

impl AlertKind {
    pub const ALL: [Self; 4] = [
        Self::NewPeer,
        Self::ListedPeer,
        Self::NewDevice,
        Self::LineLoss,
    ];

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
        Self::ALL.into_iter().find(|kind| kind.word() == text)
    }

    const fn bit(self) -> u8 {
        match self {
            Self::NewPeer => 1,
            Self::ListedPeer => 2,
            Self::NewDevice => 4,
            Self::LineLoss => 8,
        }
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

#[derive(Default)]
pub(crate) struct Tracker {
    peers: HashSet<IpAddr>,
    devices: Option<HashSet<[u8; 6]>>,
    echoes: u64,
    is_answering: bool,
}

impl Tracker {
    fn new_peers(&mut self, rows: &[Sighting]) -> Vec<IpAddr> {
        rows.iter()
            .filter(|row| self.peers.insert(row.address))
            .filter(|row| row.hidden_by.is_none())
            .map(|row| row.address)
            .collect()
    }

    fn new_devices<'found>(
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

    fn line_losses(&mut self, line: &LineState) -> Vec<SystemTime> {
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

impl Sniffer {
    #[must_use]
    pub fn alerts(&self, sightings: &Sightings) -> Vec<Alert> {
        let settings = self.storage_handle().read(Stored::alerts);
        if !settings.has_any() {
            return Vec::new();
        }
        let mut tracker = self.alert_tracker().lock().recovered();
        let mut alerts = Vec::new();
        if settings.is_enabled(AlertKind::NewPeer) || settings.is_enabled(AlertKind::ListedPeer) {
            for address in tracker.new_peers(&sightings.rows) {
                if settings.is_enabled(AlertKind::NewPeer) {
                    alerts.push(Alert::NewPeer { address });
                }
                if settings.is_enabled(AlertKind::ListedPeer) {
                    let lists = self
                        .storage_handle()
                        .read(|stored| stored.lists.of(address));
                    if !lists.is_empty() {
                        alerts.push(Alert::ListedPeer {
                            address,
                            lists: lists.into_iter().collect(),
                        });
                    }
                }
            }
        }
        if settings.is_enabled(AlertKind::NewDevice) {
            alerts.extend(self.device_alerts(&mut tracker));
        }
        if settings.is_enabled(AlertKind::LineLoss) {
            alerts.extend(self.line_alerts(&mut tracker));
        }
        alerts
    }

    fn device_alerts(&self, tracker: &mut Tracker) -> Vec<Alert> {
        let adapter = self.capture_handle().read(|capturing| {
            capturing
                .state()
                .run()
                .map(|run| run.adapter.clone())
                .filter(|adapter| adapter.origin != Origin::ThisComputer)
        });
        let Some(adapter) = adapter else {
            return Vec::new();
        };
        let neighbourhood = self.neighbours(&adapter);
        tracker
            .new_devices(&neighbourhood)
            .into_iter()
            .map(|neighbour| Alert::NewDevice {
                hardware: neighbour.hardware,
                addresses: neighbour.addresses.clone(),
                maker: neighbour.maker.as_ref().map(|maker| maker.value.clone()),
            })
            .collect()
    }

    fn line_alerts(&self, tracker: &mut Tracker) -> Vec<Alert> {
        self.line_handle().read(|line| {
            tracker
                .line_losses(line)
                .into_iter()
                .map(|at| Alert::LineLoss {
                    target: line.target,
                    at,
                    lost: line.lost,
                    sent: line.sent,
                })
                .collect()
        })
    }
}

#[cfg(test)]
mod tests;
