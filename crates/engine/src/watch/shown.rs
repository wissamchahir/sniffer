use std::net::IpAddr;
use std::time::{Duration, SystemTime};

use super::View;
use crate::adapter::Choice;
use crate::capture::Statistics;
use crate::capturing::{CaptureState, Snapshot, Source};
use crate::hiding::{RuleId, Target};
use crate::hops::HopTrail;
use crate::line::{self, Quality};
use crate::lists::ip_types::Classification;
use crate::location::{Country, NetworkName, Place};
use crate::lookups::ResolvedHostname;
use crate::npcap::{Defect, Npcap};
use crate::peers::Traffic;
use crate::processes::ProcessName;
use crate::rates::{Factors, Rate};
use crate::recorder::RecordingFailure;
use crate::session::{Kind, Lobby, Owner, State};
use crate::sightings::{SessionSighting, Sighting};
use crate::source::Sourced;
use crate::storage::Problem;
use crate::watching::DeviceChoice;

#[derive(Debug, PartialEq)]
pub(super) struct Shown {
    watched: Option<Watched>,
    capture: ShownCapture,
    recording: Option<ShownRecording>,
    arp_told: usize,
    alerts_told: u64,
}

#[derive(Debug, PartialEq)]
struct Watched {
    hardware: [u8; 6],
    maker: Option<String>,
    can_tell_devices_apart: bool,
}

#[derive(Debug, PartialEq)]
enum ShownCapture {
    Checking(Option<Result<Npcap, Defect>>),
    Ready(Box<Snapshot>, Box<Table>),
}

#[derive(Debug, PartialEq)]
struct Table {
    line: Option<ShownLine>,
    devices: Vec<(IpAddr, Option<Sourced<String>>)>,
    rows: Vec<Row>,
    is_measured: bool,
    lobby: Option<Lobby>,
    problems: Vec<Problem>,
}

#[derive(Debug, PartialEq)]
enum ShownLine {
    Unanswered {
        target: IpAddr,
        lost: u64,
        sent: u64,
    },
    Answered {
        target: IpAddr,
        delay: u128,
        jitter: Option<u128>,
        loss: Option<(u64, u64)>,
    },
}

#[derive(Debug, PartialEq)]
enum Row {
    Listed(Box<Listed>),
    Hidden {
        address: IpAddr,
        classification: Classification<'static>,
        is_tunnel: bool,
        rule: RuleId,
        target: Target,
    },
}

#[derive(Debug, PartialEq)]
struct Listed {
    address: IpAddr,
    country: Option<Country>,
    place: Option<Place>,
    network: Option<NetworkName>,
    sent: Option<(Traffic, Rate)>,
    received: Option<(Traffic, Rate)>,
    last_packet: Option<SystemTime>,
    classification: Classification<'static>,
    is_tunnel: bool,
    owner: Owner,
    organization: Option<String>,
    hostname: Option<ResolvedHostname>,
    label: Option<String>,
    note: Option<String>,
    seen_before: Option<u64>,
    session: Option<ShownSession>,
    process: Option<ProcessName>,
    rate_factors: Option<Factors>,
    hops: Option<HopTrail>,
}

#[derive(Debug, PartialEq)]
struct ShownSession {
    kind: Kind,
    state: State,
    rejoins: u32,
    stayed: Duration,
}

#[derive(Debug, PartialEq)]
struct ShownRecording {
    datagrams: u64,
    notes: u64,
    left_behind: u64,
    failure: Option<RecordingFailure>,
}

impl Shown {
    pub(super) fn of(view: &View, arp_told: usize, alerts_told: u64) -> Self {
        let capture = &view.capture;
        let watched = capture.device_choice.hardware().map(|hardware| Watched {
            hardware,
            maker: view.maker.clone(),
            can_tell_devices_apart: capture.can_tell_devices_apart,
        });
        let capture_view = if capture.is_npcap_ready() {
            ShownCapture::Ready(Box::new(shown_capture(capture)), Box::new(Table::of(view)))
        } else {
            ShownCapture::Checking(capture.npcap)
        };
        Self {
            watched,
            capture: capture_view,
            recording: view.recording.as_ref().map(|recording| ShownRecording {
                datagrams: recording.progress.datagrams,
                notes: recording.progress.notes,
                left_behind: recording.left_behind,
                failure: recording.progress.failure.clone(),
            }),
            arp_told,
            alerts_told,
        }
    }
}

impl Table {
    fn of(view: &View) -> Self {
        let sightings = &view.sightings;
        Self {
            line: view.line.as_ref().map(ShownLine::of),
            devices: sightings
                .devices
                .iter()
                .map(|device| (device.device.address, device.maker.clone()))
                .collect(),
            rows: sightings
                .rows
                .iter()
                .map(|sighting| Row::of(sighting, view))
                .collect(),
            is_measured: sightings.is_measured,
            lobby: sightings.lobby,
            problems: sightings.problems.clone(),
        }
    }
}

impl ShownLine {
    fn of(line: &Quality) -> Self {
        match line.delay {
            None => Self::Unanswered {
                target: line.target,
                lost: line.lost,
                sent: line.sent,
            },
            Some(delay) => Self::Answered {
                target: line.target,
                delay: delay.last.as_millis(),
                jitter: line.jitter.map(line::tenths_of_a_millisecond),
                loss: (line.lost > 0).then_some((line.lost, line.sent)),
            },
        }
    }
}

impl Row {
    fn of(sighting: &Sighting, view: &View) -> Self {
        let Sighting {
            address,
            traffic,
            country,
            country_source: _,
            place,
            place_source: _,
            network,
            network_source: _,
            classification,
            classification_source: _,
            owner,
            is_tunnel,
            organization,
            organization_source: _,
            hostname,
            hostname_source: _,
            label,
            note,
            seen_before,
            hidden_by,
            session,
            process,
            rate_factors,
        } = sighting;
        if let Some(rule) = hidden_by {
            return Self::Hidden {
                address: *address,
                classification: classification.clone(),
                is_tunnel: *is_tunnel,
                rule: rule.id,
                target: rule.target.clone(),
            };
        }
        Self::Listed(Box::new(Listed {
            address: *address,
            country: country.clone(),
            place: place.clone(),
            network: network.clone(),
            sent: traffic.map(|present_traffic| {
                (
                    present_traffic.sent,
                    present_traffic.sent_rates.at(view.now),
                )
            }),
            received: traffic.map(|present_traffic| {
                (
                    present_traffic.received,
                    present_traffic.received_rates.at(view.now),
                )
            }),
            last_packet: traffic.map(|present_traffic| present_traffic.last_packet),
            classification: classification.clone(),
            is_tunnel: *is_tunnel,
            owner: *owner,
            organization: organization.clone(),
            hostname: hostname.clone(),
            label: label.clone(),
            note: note.clone(),
            seen_before: *seen_before,
            session: session.map(|present_session| ShownSession::of(&present_session)),
            process: process.clone(),
            rate_factors: *rate_factors,
            hops: traffic.and_then(|present_traffic| present_traffic.hops),
        }))
    }
}

impl ShownSession {
    fn of(session: &SessionSighting) -> Self {
        let SessionSighting {
            kind,
            state,
            rejoins,
            first_seen: _,
            last_seen: _,
            last_rejoin: _,
            stayed,
        } = *session;
        Self {
            kind,
            state,
            rejoins,
            stayed,
        }
    }
}

fn shown_capture(capture: &Snapshot) -> Snapshot {
    let state = match &capture.state {
        CaptureState::Capturing { run, statistics } => CaptureState::Capturing {
            run: run.clone(),
            statistics: statistics.map(|present_statistics| Statistics {
                received: 0,
                dropped: present_statistics.dropped,
            }),
        },
        state @ (CaptureState::Stopped
        | CaptureState::Paused { .. }
        | CaptureState::Failed { .. }) => state.clone(),
    };
    let source = if state.run().is_some() {
        Source::Unchecked
    } else {
        capture.source.clone()
    };
    Snapshot {
        source,
        state,
        peer_count: 0,
        device_choice: DeviceChoice::AllDevices,
        can_tell_devices_apart: true,
        choice: Choice::Automatic,
        start_refusal: None,
        ..capture.clone()
    }
}
