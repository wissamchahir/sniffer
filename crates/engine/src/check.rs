use crate::VariantArray as _;
use crate::adapter::{Absence, AdapterId, CaptureAdapter, ListFailure, Origin};
use crate::capture::Fault;
use crate::capturing::{Adapters, CaptureState, PauseReason, Snapshot, Source};
use crate::devices::{Neighbour, NeighbourProblem, Neighbourhood};
use crate::hiding::Rule;
use crate::lists::ip_types::{Classification, IpType};
use crate::npcap::Defect;
use crate::sightings::{Sighting, Sightings};
use crate::uplink::{Signal, Tethering, Uplink};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WrongAdapter {
    Unknown(AdapterId),
    NoAddress(AdapterId),
    NotConsole {
        chosen: CaptureAdapter,
        console: CaptureAdapter,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoConsole {
    pub adapter: CaptureAdapter,
    pub has_captured: bool,
    pub connected: Vec<Neighbour>,
    pub problems: Vec<NeighbourProblem>,
    pub packets_before_console_sent: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnreadTraffic {
    pub teredo: u64,
    pub ipv6: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceFilter {
    pub hardware: [u8; 6],
    pub other_packets: u64,
    pub can_tell_devices_apart: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HidingRule {
    pub rule: Rule,
    pub peers: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Servers {
    pub types: Vec<(IpType, usize)>,
    pub hidden: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Finding {
    Npcap(Defect),
    AdaptersUnlisted(ListFailure),
    SharingOff {
        has_internet: bool,
        hotspot: Tethering,
    },
    WrongAdapter(WrongAdapter),
    AdapterWentAway(CaptureAdapter),
    CaptureFailed(Fault),
    NoConsoleSeen(NoConsole),
    UnreadTraffic(UnreadTraffic),
    DeviceFilter(DeviceFilter),
    EveryPeerHidden(Vec<HidingRule>),
    OnlyServers(Servers),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Players {
    #[default]
    NotCaptured,
    Shown(usize),
    NoneShown,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Check {
    pub findings: Vec<Finding>,
    pub players: Players,
    pub signal: Signal,
}

pub(crate) struct Evidence {
    pub(crate) capture: Snapshot,
    pub(crate) adapters: Adapters,
    pub(crate) neighbourhood: Option<Neighbourhood>,
    pub(crate) sightings: Option<Sightings>,
    pub(crate) uplink: Uplink,
}

pub(crate) fn in_use(capture: &Snapshot) -> Option<&CaptureAdapter> {
    capture
        .state
        .run()
        .map(|run| &run.adapter)
        .or_else(|| capture.source.found())
}

pub(crate) fn assess(evidence: &Evidence) -> Check {
    let players = evidence
        .sightings
        .as_ref()
        .map_or(Players::NotCaptured, players_in);
    let findings = match &evidence.capture.state {
        CaptureState::Paused {
            run,
            reason: PauseReason::Adapter,
        } => vec![Finding::AdapterWentAway(run.adapter.clone())],
        CaptureState::Failed { reason, .. } => {
            let mut findings = setup(evidence);
            findings.push(Finding::CaptureFailed(reason.clone()));
            findings
        }
        CaptureState::Stopped
        | CaptureState::Capturing { .. }
        | CaptureState::Paused {
            reason: PauseReason::You | PauseReason::Process,
            ..
        } => observed(evidence, players),
    };
    Check {
        findings,
        players,
        signal: evidence.uplink.signal.clone(),
    }
}

fn observed(evidence: &Evidence, players: Players) -> Vec<Finding> {
    let mut findings = setup(evidence);
    findings.extend(no_console(evidence));
    if let (Players::NoneShown, Some(sightings)) = (players, &evidence.sightings) {
        findings.extend(unread(&evidence.capture));
        findings.extend(device_filter(&evidence.capture));
        findings.extend(every_peer_hidden(sightings));
        findings.extend(only_servers(sightings));
    }
    findings
}

fn setup(evidence: &Evidence) -> Vec<Finding> {
    if let Some(Err(problem)) = &evidence.capture.npcap {
        return vec![Finding::Npcap(*problem)];
    }
    match &evidence.capture.source {
        Source::Unchecked => Vec::new(),
        Source::Unlisted(reason) => vec![Finding::AdaptersUnlisted(reason.clone())],
        Source::Absent(absence) => vec![absent(absence, &evidence.uplink)],
        Source::Found(adapter) => found(adapter, &evidence.adapters, &evidence.uplink)
            .into_iter()
            .collect(),
    }
}

fn absent(absence: &Absence, uplink: &Uplink) -> Finding {
    match absence {
        Absence::NoAdapter => Finding::SharingOff {
            has_internet: false,
            hotspot: uplink.hotspot.clone(),
        },
        Absence::UnknownAdapter(id) => Finding::WrongAdapter(WrongAdapter::Unknown(id.clone())),
        Absence::NoAddress(id) => Finding::WrongAdapter(WrongAdapter::NoAddress(id.clone())),
    }
}

fn found(capture: &CaptureAdapter, adapters: &Adapters, uplink: &Uplink) -> Option<Finding> {
    match capture.origin {
        Origin::ThisComputer => Some(Finding::SharingOff {
            has_internet: true,
            hotspot: uplink.hotspot.clone(),
        }),
        Origin::Console(_) => None,
        Origin::Chosen => {
            let console = adapters
                .automatic
                .clone()
                .filter(|automatic| matches!(automatic.origin, Origin::Console(_)))?;
            (console.id() != capture.id()).then(|| {
                Finding::WrongAdapter(WrongAdapter::NotConsole {
                    chosen: capture.clone(),
                    console,
                })
            })
        }
    }
}

fn no_console(evidence: &Evidence) -> Option<Finding> {
    let adapter = in_use(&evidence.capture)?;
    let neighbourhood = evidence.neighbourhood.as_ref()?;
    let capture = &evidence.capture;
    let has_captured = evidence.sightings.is_some();
    let is_missing = if has_captured {
        capture.peer_count == 0
            && !capture.has_other_traffic()
            && !neighbourhood
                .neighbours
                .iter()
                .any(|neighbour| neighbour.seen_by.is_captured)
    } else {
        matches!(adapter.origin, Origin::Console(_)) && neighbourhood.neighbours.is_empty()
    };
    is_missing.then(|| {
        Finding::NoConsoleSeen(NoConsole {
            adapter: adapter.clone(),
            has_captured,
            connected: neighbourhood.neighbours.clone(),
            problems: neighbourhood.problems.clone(),
            packets_before_console_sent: capture.packets_before_console_sent,
        })
    })
}

fn unread(capture: &Snapshot) -> Option<Finding> {
    (capture.unread_teredo > 0 || capture.unread_ipv6 > 0).then_some(Finding::UnreadTraffic(
        UnreadTraffic {
            teredo: capture.unread_teredo,
            ipv6: capture.unread_ipv6,
        },
    ))
}

fn device_filter(capture: &Snapshot) -> Option<Finding> {
    let hardware = capture.device_choice.hardware()?;
    (capture.other_devices > 0 || !capture.can_tell_devices_apart).then_some(Finding::DeviceFilter(
        DeviceFilter {
            hardware,
            other_packets: capture.other_devices,
            can_tell_devices_apart: capture.can_tell_devices_apart,
        },
    ))
}

fn is_known_server(row: &Sighting) -> bool {
    match &row.classification {
        Classification::Known(typing) => matches!(
            typing.ip_type,
            IpType::GameServer | IpType::Relay | IpType::Hosting
        ),
        Classification::Provisional(_) => false,
    }
}

fn players_in(sightings: &Sightings) -> Players {
    let count = sightings
        .rows
        .iter()
        .filter(|row| row.is_shown() && !is_known_server(row))
        .count();
    if count > 0 {
        Players::Shown(count)
    } else {
        Players::NoneShown
    }
}

fn every_peer_hidden(sightings: &Sightings) -> Option<Finding> {
    if sightings.rows.is_empty()
        || sightings.rows.iter().filter(|row| row.is_hidden()).count() < sightings.rows.len()
    {
        return None;
    }
    let mut rules: Vec<HidingRule> = Vec::new();
    for rule in sightings
        .rows
        .iter()
        .filter_map(|row| row.hidden_by.as_ref())
    {
        match rules.iter_mut().find(|found| found.rule.id == rule.id) {
            Some(found) => found.peers = found.peers.saturating_add(1),
            None => rules.push(HidingRule {
                rule: rule.clone(),
                peers: 1,
            }),
        }
    }
    Some(Finding::EveryPeerHidden(rules))
}

fn only_servers(sightings: &Sightings) -> Option<Finding> {
    let shown: Vec<&Sighting> = sightings.rows.iter().filter(|row| row.is_shown()).collect();
    if shown.is_empty() || !shown.iter().all(|row| is_known_server(row)) {
        return None;
    }
    let types = IpType::VARIANTS
        .iter()
        .copied()
        .filter_map(|ip_type| {
            let count = shown
                .iter()
                .filter(|row| row.classification.ip_type() == ip_type)
                .count();
            (count > 0).then_some((ip_type, count))
        })
        .collect();
    Some(Finding::OnlyServers(Servers {
        types,
        hidden: sightings.rows.len().saturating_sub(shown.len()),
    }))
}

#[cfg(test)]
mod tests;
