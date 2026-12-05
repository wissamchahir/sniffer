use std::cell::Cell;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use super::{NEW_PEER_WAIT, RecordingProgress, Revision, View, Watcher};
use crate::adapter::{CaptureAdapter, Origin};
use crate::block::Subnet;
use crate::capture::{Observation, Statistics};
use crate::capturing::{
    CaptureState, Capturing, PauseAnswer, ResumeAnswer, Run, RunNumber, Snapshot, Source,
};
use crate::charts::Second;
use crate::datagram::Datagram;
use crate::devices::DeviceChoice;
use crate::hiding::{Rule, RuleId, Target};
use crate::hops::HopTrail;
use crate::line::{DEFAULT_TARGET, Quality};
use crate::lists::ip_types::{Classification, IpType, Matched, Typing};
use crate::message::Message;
use crate::peers::Traffic;
use crate::ports::PortTrail;
use crate::rates::Rates;
use crate::recorder::{Progress, RecordingFailure};
use crate::service::Waited;
use crate::session::Owner;
use crate::setting::PlaceColumns;
use crate::sightings::{Sighting, Sightings, TrafficSighting};
use crate::sniffer::{Need, Readiness};
use crate::storage::Problem;
use crate::testing::{
    self, GOOGLE, ManualClock, Opening, STEADY_DELAY, Scratch, TestCapture, TestEngine, clock,
    standard, until, wi_fi,
};

fn capturing(statistics: Option<Statistics>) -> Snapshot {
    let mut snapshot = Capturing::default().snapshot();
    snapshot.npcap = Some(Ok(standard()));
    snapshot.state = CaptureState::Capturing {
        run: Run {
            number: RunNumber::of(1),
            adapter: CaptureAdapter {
                name: "\\Device\\NPF_{D2C4A6E8-1B3D-4F5A-9C7E-0A2B4C6D8E1F}".to_owned(),
                description: "Intel(R) Wi-Fi 6 AX201 160MHz".to_owned(),
                network: Subnet::new(Ipv4Addr::new(192, 168, 1, 0), 24).expect("a block"),
                origin: Origin::ThisComputer,
            },
        },
        statistics,
    };
    snapshot
}

fn view(capture: Snapshot) -> View {
    View {
        revision: Revision::default(),
        now: clock(),
        capture,
        sightings: Sightings::default(),
        places: PlaceColumns::default(),
        line: None,
        maker: None,
        recording: None,
        arp_warnings: Vec::new(),
        alerts: Vec::new(),
    }
}

fn peer(packets: u64) -> Sighting {
    let mut rates = Rates::default();
    for _ in 0..packets {
        rates.add(clock(), 100);
    }
    Sighting {
        address: IpAddr::V4(GOOGLE),
        traffic: Some(TrafficSighting {
            sent: Traffic {
                packets,
                bytes: packets.saturating_mul(100),
                sizes: None,
            },
            received: Traffic::default(),
            sent_rates: rates,
            received_rates: Rates::default(),
            remote_ports: PortTrail::of(3074),
            local_ports: PortTrail::of(3074),
            remote_players: 1,
            received_gaps: None,
            hops: None,
            first_packet: clock(),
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

fn with_peers(peers: Vec<Sighting>, now: SystemTime) -> View {
    View {
        places: PlaceColumns::default(),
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
    let mut line = Quality::new(DEFAULT_TARGET);
    let mut at = clock();
    let mut echo = |state: &mut Quality, delay: Option<Duration>| {
        state.record((at, Second::default()), delay);
        at += Duration::from_secs(1);
        View {
            line: Some(state.clone()),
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
    let during = clock();
    let first = watcher.revise(with_peers(vec![peer(1)], during)).revision;
    let more = watcher.revise(with_peers(vec![peer(2)], during)).revision;
    assert_ne!(more, first);
    let counted = watcher
        .revise(with_peers(vec![peer(2)], during + Duration::from_secs(1)))
        .revision;
    assert_ne!(counted, more, "the second that ended now has a rate");
    let fallen = watcher
        .revise(with_peers(vec![peer(2)], during + Duration::from_secs(2)))
        .revision;
    assert_ne!(fallen, counted, "the rate fell to zero");
    assert_eq!(
        watcher
            .revise(with_peers(vec![peer(2)], during + Duration::from_secs(90)))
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
        ..peer(packets)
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
fn moves_when_a_peers_hop_count_or_its_changes_change() {
    let mut watcher = Watcher::default();
    let with_hops = |last, changes| {
        let mut row = peer(1);
        if let Some(traffic) = &mut row.traffic {
            traffic.hops = Some(HopTrail { last, changes });
        }
        row
    };
    let first = watcher
        .revise(with_peers(vec![with_hops(50, 0)], clock()))
        .revision;
    let same = watcher
        .revise(with_peers(vec![with_hops(50, 0)], clock()))
        .revision;
    assert_eq!(same, first);
    let moved = watcher
        .revise(with_peers(vec![with_hops(52, 1)], clock()))
        .revision;
    assert_ne!(moved, first, "the hops column changed");
}

#[test]
fn moves_when_a_peers_tunnel_flag_or_owner_changes_alone() {
    let mut watcher = Watcher::default();
    let address = IpAddr::V4(GOOGLE);
    let listed = |is_tunnel, owner| Sighting {
        owner,
        is_tunnel,
        ..peer(1)
    };
    let hidden = |is_tunnel| Sighting {
        hidden_by: Some(Rule {
            id: RuleId(1),
            target: Target::Address(address),
            is_on: true,
        }),
        ..listed(is_tunnel, Owner::Unlisted)
    };
    let first = watcher
        .revise(with_peers(vec![listed(false, Owner::Unlisted)], clock()))
        .revision;
    let tunnel = watcher
        .revise(with_peers(vec![listed(true, Owner::Unlisted)], clock()))
        .revision;
    assert_ne!(tunnel, first, "the type column now reads as a tunnel");
    let owned = watcher
        .revise(with_peers(vec![listed(true, Owner::Company)], clock()))
        .revision;
    assert_ne!(owned, tunnel, "the owner column changed");
    let hidden_plain = watcher
        .revise(with_peers(vec![hidden(false)], clock()))
        .revision;
    assert_ne!(
        watcher
            .revise(with_peers(vec![hidden(true)], clock()))
            .revision,
        hidden_plain,
        "the hidden line's type now reads as a tunnel"
    );
}

#[test]
fn asks_again_for_a_peers_earlier_sessions_after_the_notebook_failed_to_answer() {
    let mut watcher = Watcher::default();
    let asked = Cell::new(0_i32);
    let seen = |subject: &mut Watcher, answer: Result<u64, Problem>| {
        let mut sightings = Sightings {
            rows: vec![peer(1)],
            ..Sightings::default()
        };
        subject.remember_seen(&mut sightings, |_| {
            asked.set(asked.get() + 1_i32);
            answer.clone()
        });
        sightings
            .rows
            .iter()
            .map(|row| row.seen_before)
            .collect::<Vec<_>>()
    };
    assert_eq!(seen(&mut watcher, Err(Problem::Held)), [None]);
    assert_eq!(
        seen(&mut watcher, Ok(3)),
        [Some(3)],
        "the notebook answered on the next look"
    );
    assert_eq!(
        seen(&mut watcher, Err(Problem::Held)),
        [Some(3)],
        "a count once read is kept"
    );
    assert_eq!(asked.get(), 2_i32);
}

#[test]
fn asks_the_notebook_once_for_a_look_when_it_failed_for_the_first_peer() {
    let mut watcher = Watcher::default();
    let asked = Cell::new(0_i32);
    let look = |subject: &mut Watcher, answer: Result<u64, Problem>| {
        let mut sightings = Sightings {
            rows: (1..=3_u8)
                .map(|last| Sighting {
                    address: IpAddr::V4(Ipv4Addr::new(203, 0, 113, last)),
                    ..peer(1)
                })
                .collect(),
            ..Sightings::default()
        };
        subject.remember_seen(&mut sightings, |_| {
            asked.set(asked.get() + 1_i32);
            answer.clone()
        });
        sightings
            .rows
            .iter()
            .map(|row| row.seen_before)
            .collect::<Vec<_>>()
    };
    assert_eq!(look(&mut watcher, Err(Problem::Held)), [None, None, None]);
    assert_eq!(
        asked.get(),
        1_i32,
        "one failed answer ends the look's asking"
    );
    assert_eq!(look(&mut watcher, Err(Problem::Held)), [None, None, None]);
    assert_eq!(asked.get(), 2_i32, "the next look asks once more");
    assert_eq!(
        look(&mut watcher, Ok(4)),
        [Some(4), Some(4), Some(4)],
        "the notebook answered on the next look"
    );
    assert_eq!(asked.get(), 5_i32);
}

#[test]
fn moves_for_the_recordings_counts_and_failure_but_not_its_closed_run() {
    let mut watcher = Watcher::default();
    let recording = |datagrams, closed, failure| View {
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
    let failed = RecordingFailure {
        reason: Message::new("the disk is full"),
    };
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
        View {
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
        let mut view = with_peers(vec![peer(packets)], clock());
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
                vec![Observation::Datagram(packet)],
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
    use crate::storage::{Edit, SettingValue};
    use crate::testing::{CONSOLE, ScriptedNeighbours, hotspot};

    const CONSOLE_HARDWARE: [u8; 6] = [0x28, 0x6F, 0xB9, 0x01, 0x02, 0x03];
    const PHONE_HARDWARE: [u8; 6] = [0xB2, 0xE8, 0x59, 0x76, 0x0C, 0x90];
    let phone = Ipv4Addr::new(192, 168, 137, 31);
    let row = |hardware, address: Ipv4Addr| NeighbourRow {
        hardware,
        addresses: vec![address.into()],
        state: NeighbourState::Usable,
    };
    let scratch = Scratch::new();
    let storage = StorageOnly::open(Ok(scratch.folders())).expect("the storage starts");
    assert_eq!(
        storage.edit(Edit::from(SettingValue::Alert {
            kind: AlertKind::NewDevice,
            is_enabled: true
        })),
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
                    Observation::Arp(claim(ROUTER, ROUTER_HARDWARE)),
                    Observation::Arp(claim(CONSOLE, CONSOLE_HARDWARE)),
                    Observation::Arp(claim(ROUTER, PHONE_HARDWARE)),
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

#[test]
fn stands_still_while_paused_and_counts_nothing_captured_then() {
    let clock = ManualClock::default();
    let capture = TestCapture::with(vec![wi_fi()], Opening::Holds);
    let scratch = Scratch::new();
    let sniffer = TestEngine::default()
        .on(&clock)
        .keeping(&scratch)
        .capturing(capture.clone())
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
    let heard = |at: Duration| {
        Observation::Datagram(Datagram {
            time: clock.start() + at,
            ..Datagram::sample(GOOGLE.into())
        })
    };
    assert!(capture.has_delivered(0, heard(Duration::ZERO)));
    assert!(until(&sniffer, || sniffer.capture().peer_count == 1));
    let kept = || {
        sniffer
            .capture_handle()
            .read(|capturing| capturing.handled().kept)
    };
    assert_eq!(kept(), 1);
    let mut watcher = Watcher::default();
    clock.advance(Duration::from_secs(5));
    let live = watcher.look(&sniffer, None);
    assert_eq!(live.now, clock.start() + Duration::from_secs(5));
    assert!(matches!(
        sniffer.pause(),
        Waited::Ready(PauseAnswer::Paused(_))
    ));
    let paused_at = clock.start() + Duration::from_secs(5);
    let paused = watcher.look(&sniffer, None);
    assert_eq!(paused.now, paused_at);
    clock.advance(Duration::from_secs(30));
    assert!(
        !capture.has_delivered(0, heard(Duration::from_secs(20))),
        "a paused capture takes no more packets"
    );
    assert_eq!(
        sniffer.ready(&[Need::Settled(None)], None, &|| false),
        Readiness::Ready
    );
    let later = watcher.look(&sniffer, None);
    assert_eq!(later.now, paused_at);
    assert_eq!(later.revision, paused.revision);
    assert_eq!(kept(), 1);
    assert!(matches!(
        sniffer.resume(),
        Waited::Ready(ResumeAnswer::Resumed(_))
    ));
    assert!(until(&sniffer, || matches!(
        sniffer.capture().state,
        CaptureState::Capturing { .. }
    )));
    let resumed = watcher.look(&sniffer, None);
    assert_eq!(resumed.now, clock.start() + Duration::from_secs(35));
    assert_eq!(sniffer.stop(), Ok(()));
}

#[test]
fn measurements_names_how_soon_a_new_peer_is_shown() {
    assert_eq!(
        testing::measurement("How soon `watch` and the window show a new peer"),
        u64::try_from(NEW_PEER_WAIT.as_millis()).ok()
    );
}
