use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::time::{Duration, SystemTime};

use crate::adapter::Choice;
use crate::alerts::Alert;
use crate::arp;
use crate::capture::Statistics;
use crate::capturing::{CaptureState, Snapshot, Source};
use crate::hiding::{RuleId, Target};
use crate::line::{self, LineState};
use crate::lists::ip_types::Classification;
use crate::location::{Location, Locations, Place};
use crate::lookups::ResolvedHostname;
use crate::npcap::{Npcap, NpcapProblem};
use crate::peers::Traffic;
use crate::processes::ProcessName;
use crate::rates::{Factors, Rate};
use crate::recorder::{Progress, Recording, RecordingFailure};
use crate::session::{Kind, State};
use crate::sightings::{Sighting, Sightings};
use crate::sniffer::Sniffer;
use crate::source::Sourced;
use crate::storage::Problem;
use crate::watching::DeviceChoice;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Revision(u64);

#[derive(Clone)]
pub struct WatchView {
    pub revision: Revision,
    pub now: SystemTime,
    pub capture: Snapshot,
    pub sightings: Sightings,
    pub locations: Locations,
    pub line: Option<LineState>,
    pub maker: Option<String>,
    pub recording: Option<RecordingProgress>,
    pub arp_warnings: Vec<arp::Warning>,
    pub alerts: Vec<Alert>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecordingProgress {
    pub progress: Progress,
    pub left_behind: u64,
}

#[derive(Default)]
pub struct Watcher {
    shown: Option<Shown>,
    told: HashSet<arp::Warning>,
    alerts_told: u64,
    revision: Revision,
    seen: HashMap<IpAddr, Option<u64>>,
}

impl Watcher {
    pub fn look(&mut self, sniffer: &Sniffer, recording: Option<&Recording>) -> WatchView {
        let capture = sniffer.capture();
        let mut sightings = sniffer.sightings();
        self.remember_seen(&mut sightings, sniffer);
        let locations = sniffer.locations();
        let line = Some(sniffer.line()).filter(|line| line.sent > 0);
        let maker = match capture.device_choice {
            DeviceChoice::Device(hardware) => sniffer.maker(hardware),
            DeviceChoice::AllDevices => None,
        };
        let recording = recording.map(|recording| RecordingProgress {
            progress: recording.progress(),
            left_behind: recording
                .left_behind()
                .saturating_add(sniffer.left_behind()),
        });
        let arp_warnings = sniffer
            .arp_warnings()
            .into_iter()
            .filter(|warning| self.told.insert(*warning))
            .collect();
        let alerts = sniffer.alerts(&sightings);
        self.alerts_told = self
            .alerts_told
            .saturating_add(u64::try_from(alerts.len()).unwrap_or(u64::MAX));
        self.revise(WatchView {
            revision: self.revision,
            now: sniffer.now().wall,
            capture,
            sightings,
            locations,
            line,
            maker,
            recording,
            arp_warnings,
            alerts,
        })
    }

    fn remember_seen(&mut self, sightings: &mut Sightings, sniffer: &Sniffer) {
        for sighting in sightings
            .rows
            .iter_mut()
            .filter(|sighting| sighting.hidden_by.is_none())
        {
            let address = sighting.address;
            sighting.seen_before = *self
                .seen
                .entry(address)
                .or_insert_with(|| sniffer.sessions_before(address).ok());
        }
    }

    fn revise(&mut self, mut view: WatchView) -> WatchView {
        let shown = Shown::of(&view, self.told.len(), self.alerts_told);
        if self.shown.as_ref() != Some(&shown) {
            self.revision = Revision(self.revision.0.wrapping_add(1));
            self.shown = Some(shown);
        }
        view.revision = self.revision;
        view
    }
}

#[derive(PartialEq)]
struct Shown {
    watched: Option<Watched>,
    capture: ShownCapture,
    recording: Option<ShownRecording>,
    arp_told: usize,
    alerts_told: u64,
}

#[derive(PartialEq)]
struct Watched {
    hardware: [u8; 6],
    maker: Option<String>,
    can_tell_devices_apart: bool,
}

#[derive(PartialEq)]
enum ShownCapture {
    Checking(Option<Result<Npcap, NpcapProblem>>),
    Ready(Box<Snapshot>, Table),
}

#[derive(PartialEq)]
struct Table {
    line: Option<ShownLine>,
    devices: Vec<(IpAddr, Option<Sourced<String>>)>,
    rows: Vec<Row>,
    is_measured: bool,
    problems: Vec<Problem>,
}

#[derive(PartialEq)]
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

#[derive(PartialEq)]
enum Row {
    Listed(Box<Listed>),
    Hidden {
        address: IpAddr,
        classification: Classification<'static>,
        rule: RuleId,
        target: Target,
    },
}

#[derive(PartialEq)]
struct Listed {
    address: IpAddr,
    location: Location,
    place: Option<Place>,
    sent: Option<(Traffic, Rate)>,
    received: Option<(Traffic, Rate)>,
    last_packet: Option<SystemTime>,
    classification: Classification<'static>,
    organization: Option<String>,
    hostname: Option<ResolvedHostname>,
    label: Option<String>,
    note: Option<String>,
    seen_before: Option<u64>,
    session: Option<(Kind, State, u32, Duration)>,
    process: Option<ProcessName>,
    rate_factors: Option<Factors>,
}

#[derive(PartialEq)]
struct ShownRecording {
    datagrams: u64,
    notes: u64,
    left_behind: u64,
    failure: Option<RecordingFailure>,
}

impl Shown {
    fn of(view: &WatchView, arp_told: usize, alerts_told: u64) -> Self {
        let capture = &view.capture;
        let watched = match capture.device_choice {
            DeviceChoice::Device(hardware) => Some(Watched {
                hardware,
                maker: view.maker.clone(),
                can_tell_devices_apart: capture.can_tell_devices_apart,
            }),
            DeviceChoice::AllDevices => None,
        };
        let capture = if capture.is_npcap_ready() {
            ShownCapture::Ready(Box::new(shown_capture(capture)), Table::of(view))
        } else {
            ShownCapture::Checking(capture.npcap)
        };
        Self {
            watched,
            capture,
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

fn shown_capture(capture: &Snapshot) -> Snapshot {
    let state = match &capture.state {
        CaptureState::Capturing { run, statistics } => CaptureState::Capturing {
            run: run.clone(),
            statistics: statistics.map(|statistics| Statistics {
                received: 0,
                dropped: statistics.dropped,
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

impl Table {
    fn of(view: &WatchView) -> Self {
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
            problems: sightings.problems.clone(),
        }
    }
}

impl ShownLine {
    fn of(line: &LineState) -> Self {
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
    fn of(sighting: &Sighting, view: &WatchView) -> Self {
        if let Some(rule) = &sighting.hidden_by {
            return Self::Hidden {
                address: sighting.address,
                classification: sighting.classification,
                rule: rule.id,
                target: rule.target.clone(),
            };
        }
        let traffic = sighting.traffic;
        Self::Listed(Box::new(Listed {
            address: sighting.address,
            location: view.locations.locate(sighting.address),
            place: sighting.place.clone(),
            sent: traffic.map(|traffic| (traffic.sent, traffic.sent_rates.at(view.now))),
            received: traffic
                .map(|traffic| (traffic.received, traffic.received_rates.at(view.now))),
            last_packet: traffic.map(|traffic| traffic.last_packet),
            classification: sighting.classification,
            organization: sighting.organization.clone(),
            hostname: sighting.hostname.clone(),
            label: sighting.label.clone(),
            note: sighting.note.clone(),
            seen_before: sighting.seen_before,
            session: sighting
                .session
                .map(|session| (session.kind, session.state, session.rejoins, session.stayed)),
            process: sighting.process.clone(),
            rate_factors: sighting.rate_factors,
        }))
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::mpsc;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, SystemTime};

    use super::{RecordingProgress, Revision, WatchView, Watcher};
    use crate::adapter::{CaptureAdapter, Origin};
    use crate::block::AddressBlock;
    use crate::capture::{CaptureEvent, Statistics};
    use crate::capturing::{CaptureState, Capturing, Run, RunNumber, Snapshot, Source};
    use crate::datagram::Datagram;
    use crate::hiding::{Rule, RuleId, Target};
    use crate::line::{DEFAULT_TARGET, LineState};
    use crate::lists::ip_types::{Classification, IpType, Matched, Typing};
    use crate::location::Locations;
    use crate::message::Message;
    use crate::peers::Traffic;
    use crate::ports::PortTrail;
    use crate::rates::Rates;
    use crate::recorder::{Progress, RecordingFailure};
    use crate::session::Owner;
    use crate::sightings::{Sighting, Sightings, TrafficSighting};
    use crate::sniffer::{Need, Readiness};
    use crate::test_support::{
        GOOGLE, ManualClock, Opening, STEADY_DELAY, Scratch, TestCapture, TestEngine, clock,
        standard, until, wi_fi,
    };
    use crate::watching::DeviceChoice;

    fn capturing(statistics: Option<Statistics>) -> Snapshot {
        let mut snapshot = Capturing::default().snapshot();
        snapshot.npcap = Some(Ok(standard()));
        snapshot.state = CaptureState::Capturing {
            run: Run {
                number: RunNumber::of(1),
                adapter: CaptureAdapter {
                    name: "\\Device\\NPF_{D2C4A6E8-1B3D-4F5A-9C7E-0A2B4C6D8E1F}".to_owned(),
                    description: "Intel(R) Wi-Fi 6 AX201 160MHz".to_owned(),
                    network: AddressBlock::new(Ipv4Addr::new(192, 168, 1, 0), 24).expect("a block"),
                    origin: Origin::ThisComputer,
                },
            },
            statistics,
        };
        snapshot
    }

    fn view(capture: Snapshot) -> WatchView {
        WatchView {
            revision: Revision::default(),
            now: clock(),
            capture,
            sightings: Sightings::default(),
            locations: Locations::default(),
            line: None,
            maker: None,
            recording: None,
            arp_warnings: Vec::new(),
            alerts: Vec::new(),
        }
    }

    fn peer(address: IpAddr, packets: u64) -> Sighting {
        let mut rates = Rates::default();
        for _ in 0..packets {
            rates.add(clock(), 100);
        }
        Sighting {
            address,
            traffic: Some(TrafficSighting {
                sent: Traffic {
                    packets,
                    bytes: packets * 100,
                    sizes: None,
                },
                received: Traffic::default(),
                sent_rates: rates,
                received_rates: Rates::default(),
                remote_ports: PortTrail::of(3074),
                local_ports: PortTrail::of(3074),
                received_gaps: None,
                last_packet: clock(),
            }),
            country: None,
            country_source: None,
            place: None,
            place_source: None,
            network: None,
            network_source: None,
            classification: Classification::Provisional(Typing {
                ip_type: IpType::Unknown,
                matched: Matched::Nothing,
                is_stale: false,
            }),
            classification_source: None,
            owner: Owner::Unlisted,
            is_tunnel: false,
            organization: None,
            organization_source: None,
            hostname: None,
            hostname_source: None,
            label: None,
            note: None,
            seen_before: None,
            hidden_by: None,
            session: None,
            process: None,
            rate_factors: None,
        }
    }

    fn with_peers(peers: Vec<Sighting>, now: SystemTime) -> WatchView {
        WatchView {
            sightings: Sightings {
                rows: peers,
                ..Sightings::default()
            },
            now,
            ..view(capturing(None))
        }
    }

    #[test]
    fn starts_at_a_revision_and_keeps_it_while_nothing_changes() {
        let mut watcher = Watcher::default();
        let first = watcher.revise(view(capturing(None))).revision;
        assert_ne!(first, Revision::default());
        assert_eq!(watcher.revise(view(capturing(None))).revision, first);
        let moved = watcher
            .revise(view(Capturing::default().snapshot()))
            .revision;
        assert_ne!(moved, first);
        assert_eq!(
            watcher
                .revise(view(Capturing::default().snapshot()))
                .revision,
            moved
        );
    }

    #[test]
    fn moves_for_kernel_drops_but_not_for_the_packets_the_kernel_received() {
        let mut watcher = Watcher::default();
        let counted = |received, dropped| view(capturing(Some(Statistics { received, dropped })));
        let first = watcher.revise(counted(9, 0)).revision;
        assert_eq!(watcher.revise(counted(12, 0)).revision, first);
        let mut counted_again = counted(12, 0);
        counted_again.capture.peer_count = 4;
        counted_again.capture.source = Source::Unchecked;
        assert_eq!(watcher.revise(counted_again).revision, first);
        assert_ne!(watcher.revise(counted(12, 1)).revision, first);
    }

    #[test]
    fn moves_for_the_line_only_when_its_delay_jitter_or_loss_as_shown_changes() {
        let mut watcher = Watcher::default();
        let mut line = LineState::new(DEFAULT_TARGET);
        let mut at = clock();
        let mut echo = |line: &mut LineState, delay: Option<Duration>| {
            line.record(at, delay);
            at += Duration::from_secs(1);
            WatchView {
                line: Some(line.clone()),
                ..view(capturing(None))
            }
        };
        let first = watcher.revise(echo(&mut line, Some(STEADY_DELAY))).revision;
        assert_eq!(
            watcher.revise(echo(&mut line, Some(STEADY_DELAY))).revision,
            first,
            "a second echo with nothing lost shows the same line"
        );
        let finer = STEADY_DELAY + Duration::from_micros(40);
        assert_eq!(
            watcher.revise(echo(&mut line, Some(finer))).revision,
            first,
            "a delay and a jitter below what the line shows"
        );
        let slower = watcher
            .revise(echo(&mut line, Some(Duration::from_millis(30))))
            .revision;
        assert_ne!(slower, first);
        let lost = watcher.revise(echo(&mut line, None)).revision;
        assert_ne!(lost, slower);
    }

    #[test]
    fn moves_for_a_listed_peers_packets_and_rate_but_not_as_its_last_packet_ages() {
        let mut watcher = Watcher::default();
        let address = IpAddr::V4(GOOGLE);
        let during = clock();
        let first = watcher
            .revise(with_peers(vec![peer(address, 1)], during))
            .revision;
        let more = watcher
            .revise(with_peers(vec![peer(address, 2)], during))
            .revision;
        assert_ne!(more, first);
        let counted = watcher
            .revise(with_peers(
                vec![peer(address, 2)],
                during + Duration::from_secs(1),
            ))
            .revision;
        assert_ne!(counted, more, "the second that ended now has a rate");
        let fallen = watcher
            .revise(with_peers(
                vec![peer(address, 2)],
                during + Duration::from_secs(2),
            ))
            .revision;
        assert_ne!(fallen, counted, "the rate fell to zero");
        assert_eq!(
            watcher
                .revise(with_peers(
                    vec![peer(address, 2)],
                    during + Duration::from_secs(90),
                ))
                .revision,
            fallen,
            "only the time since the last packet changed"
        );
    }

    #[test]
    fn moves_for_a_hidden_peers_rule_but_not_for_its_traffic() {
        let mut watcher = Watcher::default();
        let address = IpAddr::V4(GOOGLE);
        let hidden = |packets, id| Sighting {
            hidden_by: Some(Rule {
                id: RuleId(id),
                target: Target::Address(address),
                is_on: true,
            }),
            ..peer(address, packets)
        };
        let first = watcher
            .revise(with_peers(vec![hidden(1, 1)], clock()))
            .revision;
        assert_eq!(
            watcher
                .revise(with_peers(vec![hidden(5, 1)], clock()))
                .revision,
            first
        );
        assert_ne!(
            watcher
                .revise(with_peers(vec![hidden(5, 2)], clock()))
                .revision,
            first
        );
    }

    #[test]
    fn moves_for_the_recordings_counts_and_failure_but_not_its_closed_run() {
        let mut watcher = Watcher::default();
        let recording = |datagrams, closed, failure| WatchView {
            recording: Some(RecordingProgress {
                progress: Progress {
                    datagrams,
                    notes: 0,
                    closed,
                    failure,
                },
                left_behind: 0,
            }),
            ..view(capturing(None))
        };
        let first = watcher.revise(recording(3, None, None)).revision;
        assert_eq!(
            watcher
                .revise(recording(3, Some(RunNumber::of(1)), None))
                .revision,
            first
        );
        let more = watcher
            .revise(recording(4, Some(RunNumber::of(1)), None))
            .revision;
        assert_ne!(more, first);
        let failed = RecordingFailure::Write(Message::new("the disk is full"));
        assert_ne!(
            watcher
                .revise(recording(4, Some(RunNumber::of(1)), Some(failed)))
                .revision,
            more
        );
    }

    #[test]
    fn moves_for_the_watched_devices_maker_but_not_for_devices_it_does_not_watch() {
        let mut watcher = Watcher::default();
        let every_device = |can_tell_devices_apart| {
            let mut capture = capturing(None);
            capture.can_tell_devices_apart = can_tell_devices_apart;
            view(capture)
        };
        let first = watcher.revise(every_device(true)).revision;
        assert_eq!(watcher.revise(every_device(false)).revision, first);
        let device = |maker: Option<&str>| {
            let mut capture = capturing(None);
            capture.device_choice = DeviceChoice::Device([2, 0, 0, 0, 0, 1]);
            WatchView {
                maker: maker.map(str::to_owned),
                ..view(capture)
            }
        };
        let on_device = watcher.revise(device(None)).revision;
        assert_ne!(on_device, first);
        assert_ne!(watcher.revise(device(Some("Sony"))).revision, on_device);
    }

    #[test]
    fn shows_only_npcap_until_npcap_is_ready() {
        let mut watcher = Watcher::default();
        let checking = |packets| {
            let mut view = with_peers(vec![peer(IpAddr::V4(GOOGLE), packets)], clock());
            view.capture.npcap = None;
            view
        };
        let first = watcher.revise(checking(1)).revision;
        assert_eq!(watcher.revise(checking(2)).revision, first);
    }

    #[test]
    fn looks_at_the_engine_and_moves_when_a_packet_arrives() {
        let clock = ManualClock::default();
        let (release, released) = mpsc::channel();
        let packet = Datagram {
            time: clock.start(),
            ..Datagram::sample(GOOGLE.into())
        };
        let scratch = Scratch::new();
        let sniffer = TestEngine::default()
            .on(&clock)
            .keeping(&scratch)
            .capturing(TestCapture::with(
                vec![wi_fi()],
                Opening::DeliversWhen(
                    Arc::new(Mutex::new(released)),
                    vec![CaptureEvent::Datagram(packet)],
                ),
            ))
            .build()
            .expect("the Sniffer starts");
        assert_eq!(
            sniffer.ready(
                &[Need::Started(None), Need::Notebook, Need::Lists],
                None,
                &|| false
            ),
            Readiness::Ready
        );
        assert!(until(&sniffer, || sniffer.line().sent > 0));
        let mut watcher = Watcher::default();
        let empty = watcher.look(&sniffer, None);
        assert!(empty.sightings.rows.is_empty());
        assert_eq!(empty.line.map(|line| line.sent), Some(1));
        assert_eq!(empty.now, clock.start());
        assert_eq!(watcher.look(&sniffer, None).revision, empty.revision);
        release.send(()).expect("the capture delivers");
        assert!(until(&sniffer, || sniffer.capture().peer_count == 1));
        let heard = watcher.look(&sniffer, None);
        assert_eq!(heard.sightings.rows.len(), 1);
        assert_ne!(heard.revision, empty.revision);
        assert_eq!(sniffer.stop(), Ok(()));
    }

    #[test]
    fn hands_over_each_alert_once_and_moves_when_one_comes_with_nothing_else_changed() {
        use crate::alerts::{Alert, AlertKind};
        use crate::devices::{NeighbourRow, NeighbourState};
        use crate::sniffer::StorageOnly;
        use crate::storage::Edit;
        use crate::test_support::{CONSOLE, ScriptedNeighbours, hotspot};

        const CONSOLE_HARDWARE: [u8; 6] = [0x28, 0x6f, 0xb9, 0x01, 0x02, 0x03];
        const PHONE_HARDWARE: [u8; 6] = [0xb2, 0xe8, 0x59, 0x76, 0x0c, 0x90];
        let phone = Ipv4Addr::new(192, 168, 137, 31);
        let row = |hardware, address: Ipv4Addr| NeighbourRow {
            hardware,
            addresses: vec![address.into()],
            state: NeighbourState::Usable,
        };
        let scratch = Scratch::new();
        let storage = StorageOnly::open(Ok(scratch.folders())).expect("the storage starts");
        assert_eq!(
            storage.edit(Edit::SetAlert {
                kind: AlertKind::NewDevice,
                is_enabled: true
            }),
            Ok(())
        );
        assert_eq!(storage.stop(), Ok(()));
        let neighbours = ScriptedNeighbours::showing(vec![row(CONSOLE_HARDWARE, CONSOLE)]);
        let sniffer = TestEngine::default()
            .on(&ManualClock::default())
            .keeping(&scratch)
            .capturing(TestCapture::with(vec![hotspot()], Opening::Holds))
            .naming(neighbours.clone())
            .build()
            .expect("the Sniffer starts");
        assert_eq!(
            sniffer.ready(
                &[Need::Started(None), Need::Notebook, Need::Lists],
                None,
                &|| false
            ),
            Readiness::Ready
        );
        let mut watcher = Watcher::default();
        let quiet = watcher.look(&sniffer, None);
        assert_eq!(quiet.alerts, []);
        neighbours.show(vec![
            row(CONSOLE_HARDWARE, CONSOLE),
            row(PHONE_HARDWARE, phone),
        ]);
        let joined = watcher.look(&sniffer, None);
        assert_eq!(
            joined.alerts,
            [Alert::NewDevice {
                hardware: PHONE_HARDWARE,
                addresses: vec![phone.into()],
                maker: None,
            }]
        );
        assert_ne!(joined.revision, quiet.revision);
        let again = watcher.look(&sniffer, None);
        assert_eq!(again.alerts, []);
        assert_eq!(again.revision, joined.revision);
        assert_eq!(sniffer.stop(), Ok(()));
    }

    #[test]
    fn hands_over_each_arp_warning_once_and_moves_when_it_comes() {
        use crate::arp::Warning;
        use crate::arp::tests::{
            CONSOLE, CONSOLE_HARDWARE, PHONE_HARDWARE, ROUTER, ROUTER_HARDWARE, claim,
        };

        let clock = ManualClock::default();
        let (release, released) = mpsc::channel();
        let scratch = Scratch::new();
        let sniffer = TestEngine::default()
            .on(&clock)
            .keeping(&scratch)
            .capturing(TestCapture::with(
                vec![wi_fi()],
                Opening::DeliversWhen(
                    Arc::new(Mutex::new(released)),
                    vec![
                        CaptureEvent::Arp(claim(ROUTER, ROUTER_HARDWARE)),
                        CaptureEvent::Arp(claim(CONSOLE, CONSOLE_HARDWARE)),
                        CaptureEvent::Arp(claim(ROUTER, PHONE_HARDWARE)),
                    ],
                ),
            ))
            .build()
            .expect("the Sniffer starts");
        assert_eq!(
            sniffer.ready(
                &[Need::Started(None), Need::Notebook, Need::Lists],
                None,
                &|| false
            ),
            Readiness::Ready
        );
        let mut watcher = Watcher::default();
        let quiet = watcher.look(&sniffer, None);
        assert_eq!(quiet.arp_warnings, []);
        release.send(()).expect("the capture delivers");
        assert!(until(&sniffer, || sniffer.arp_warnings().len() == 1));
        let warned = watcher.look(&sniffer, None);
        assert_eq!(
            warned.arp_warnings,
            [Warning::AddressMoved {
                address: ROUTER,
                was: ROUTER_HARDWARE,
                now: PHONE_HARDWARE,
            }]
        );
        assert_ne!(warned.revision, quiet.revision);
        let again = watcher.look(&sniffer, None);
        assert_eq!(again.arp_warnings, []);
        assert_eq!(again.revision, warned.revision);
        assert_eq!(sniffer.stop(), Ok(()));
    }
}
