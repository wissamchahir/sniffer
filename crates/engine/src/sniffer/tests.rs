mod charts;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, SystemTime};

use super::{Sniffer, StopError, StorageOnly, Wiring, stop_error, wait_for_answer};
use crate::adapter::{AdapterId, CaptureAdapter, Choice, Origin};
use crate::alerts::AlertKind;
use crate::block::Subnet;
use crate::capture::{Observation, STATISTICS_INTERVAL};
use crate::capturing::{
    CaptureService, CaptureState, Capturing, Command, Feed, PauseAnswer, PauseReason, ResumeAnswer,
    Subscription,
};
use crate::connectivity::Reach;
use crate::datagram::Datagram;
use crate::devices::{DeviceChoice, NeighbourRow, NeighbourState};
use crate::hiding::{Outcome, Protocol, RuleId, Target, Warning};
use crate::lists::Lists;
use crate::lists::ip_types::{Classification, CompanyNetwork, IpType, Matched, Typing};
use crate::local_time::{ScriptedZoneClock, ZoneClock as _};
use crate::location::{AsNumber, Zone};
use crate::lock::Recovered as _;
use crate::log::LOG_FILE;
use crate::lookups::Command as LookupCommand;
use crate::lookups::{LookUpAnswer, LookUpRefusal, Lookup, ResolvedHostname, ScriptedSystem};
use crate::message::Message;
use crate::mirroring::Mirroring;
use crate::network::ScriptedNetwork;
use crate::peers::Traffic;
use crate::service::{
    self, Cause, Changes, FinishError, Sink, StartError, StartFailure, Step, Stopped, Waited, start,
};
use crate::session::Owner;
use crate::setting::{Setting, WindowWord};
use crate::sizes::Sizes;
use crate::special::Registry;
use crate::storage::{
    Command as StorageCommand, Contents, Counts, DatabaseFailure, Edit, ImportMode, NonEmptyText,
    NotebookFile, Problem, ProblemFailure, SettingValue, ask,
};
use crate::testing::fixtures::{self, CITIES_ZONES};
use crate::testing::{
    self, Computer, FRIEND, GOOGLE, ManualClock, Opening, TestCapture, TestEngine,
};
use crate::testing::{PATIENCE, has_started, refuse_joins, settle, until};
use crate::testing::{Page, Scratch, ScriptedNeighbours, ScriptedPinger, ServedPages};
use flate2::Compression;
use flate2::write::GzEncoder;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write as _;
use std::iter;
use std::thread;

const CLOUDFLARE: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);

const PLAYER_V6: &str = "2606:4700:4700::1111";

const DALLAS: IpAddr = IpAddr::V4(Ipv4Addr::new(5, 6, 7, 8));
const DENVER: IpAddr = IpAddr::V4(Ipv4Addr::new(9, 10, 11, 12));
const HELSINKI: IpAddr = IpAddr::V4(Ipv4Addr::new(13, 14, 15, 16));

fn datagram(remote: Ipv4Addr) -> Datagram {
    Datagram::sample(remote.into())
}

fn has_found_hostname(sniffer: &Sniffer) -> bool {
    let found = ResolvedHostname::Verified("dns.google".to_owned());
    until(&sniffer.changes, || {
        sniffer.lookups.read(|lookups| {
            lookups
                .answers(GOOGLE)
                .is_some_and(|answers| answers.hostname == Lookup::Found(found.clone()))
        })
    })
}

fn one_pc() -> TestCapture {
    TestCapture::with(
        vec![testing::wi_fi()],
        Opening::Delivers(vec![Observation::Datagram(datagram(GOOGLE))]),
    )
}

fn ipv6_datagram(remote: &str) -> Datagram {
    Datagram::sample(remote.parse::<Ipv6Addr>().expect("an address").into())
}

fn two_pcs() -> TestCapture {
    TestCapture::with(
        vec![testing::wi_fi()],
        Opening::Delivers(vec![
            Observation::Datagram(datagram(GOOGLE)),
            Observation::Datagram(datagram(CLOUDFLARE)),
            Observation::Datagram(ipv6_datagram(PLAYER_V6)),
        ]),
    )
}

fn panicking_pc() -> TestCapture {
    TestCapture {
        opening: Opening::Panics,
        ..TestCapture::opened()
    }
}

fn only_cloudflare() -> ScriptedNetwork {
    let pages = ServedPages::default();
    pages.failing_missing("this test downloads only the Cloudflare list");
    pages.serve_containing("client/v4/ips", Page::answering(200, fixtures::CLOUDFLARE));
    ScriptedNetwork::serving(pages)
}

fn only_zoned_cities() -> ScriptedNetwork {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(CITIES_ZONES)
        .expect("the fixture compresses");
    let packed = encoder.finish().expect("the encoder finishes");
    let pages = ServedPages::default();
    pages.failing_missing("this test downloads only the City Lite list");
    pages.serve_containing("dbip-city-lite", Page::answering(200, packed));
    ScriptedNetwork::serving(pages)
}

fn showing_zones(scratch: &Scratch) {
    let storage = StorageOnly::open(Ok(scratch.folders())).expect("the storage opens");
    let shown = Setting::ZoneColumn.edit("on").expect("a switch");
    assert_eq!(storage.edit(shown), Ok(()));
    assert_eq!(storage.stop(), Ok(()));
}

#[test]
fn reads_the_local_time_of_two_peers_in_two_zones_and_none_for_a_city_without_a_point() {
    let scratch = Scratch::new();
    showing_zones(&scratch);
    let zones = ScriptedZoneClock::default()
        .keeping("America/Chicago", -360)
        .keeping("America/Denver", -420);
    let sniffer = TestEngine::default()
        .capturing(one_pc())
        .keeping(&scratch)
        .watching(only_zoned_cities())
        .zoning(zones.clone())
        .build()
        .expect("the services start");
    assert!(until(&sniffer.changes, || {
        sniffer.lists.read(|lists| lists.zone(DALLAS).is_some())
    }));
    let now = sniffer.now().wall;
    let dallas = sniffer.local_time(DALLAS).expect("Dallas has a zone");
    let denver = sniffer.local_time(DENVER).expect("Denver has a zone");
    let (chicago, mountain) = (
        Zone::named("America/Chicago"),
        Zone::named("America/Denver"),
    );
    assert_eq!(dallas.zone.value, chicago);
    assert_eq!(dallas.time, zones.read(chicago, now));
    assert_eq!(denver.zone.value, mountain);
    assert_eq!(denver.time, zones.read(mountain, now));
    assert_eq!(
        [dallas.time, denver.time]
            .map(|time| time.map(|present_time| present_time.utc_offset_minutes)),
        [Some(-360_i32), Some(-420_i32)]
    );
    assert_eq!(sniffer.local_time(HELSINKI), None);
    assert_eq!(
        sniffer.local_time(IpAddr::V4(Ipv4Addr::new(99, 99, 99, 99))),
        None
    );
    assert_eq!(sniffer.stop(), Ok(()));
}

#[test]
fn names_a_zone_the_clock_cannot_read_without_a_time() {
    let scratch = Scratch::new();
    showing_zones(&scratch);
    let sniffer = TestEngine::default()
        .capturing(one_pc())
        .keeping(&scratch)
        .watching(only_zoned_cities())
        .zoning(ScriptedZoneClock::default().keeping("America/Chicago", -360))
        .build()
        .expect("the services start");
    assert!(until(&sniffer.changes, || {
        sniffer.lists.read(|lists| lists.zone(DENVER).is_some())
    }));
    let denver = sniffer.local_time(DENVER).expect("Denver has a zone");
    assert_eq!(denver.zone.value, Zone::named("America/Denver"));
    assert_eq!(denver.time, None);
    assert_eq!(sniffer.stop(), Ok(()));
}

#[test]
fn logs_each_service_once_as_started_and_once_as_stopped_with_the_start_first() {
    let scratch = Scratch::new();
    let sniffer = TestEngine::default()
        .capturing(one_pc())
        .keeping(&scratch)
        .build()
        .expect("the services start");
    assert_eq!(sniffer.stop(), Ok(()));
    let log =
        fs::read_to_string(scratch.folders().local().join(LOG_FILE)).expect("the log is written");
    let entries: Vec<&str> = log
        .lines()
        .filter_map(|line| line.split_once(' ').map(|(_, entry)| entry))
        .filter(|entry| entry.starts_with("service "))
        .collect();
    let mut started: Vec<&str> = entries
        .iter()
        .filter_map(|entry| entry.strip_suffix(" started"))
        .collect();
    let mut stopped: Vec<&str> = entries
        .iter()
        .filter_map(|entry| entry.strip_suffix(" stopped"))
        .collect();
    started.sort_unstable();
    stopped.sort_unstable();
    assert_eq!(started, stopped, "{log}");
    let mut distinct = started.clone();
    distinct.dedup();
    assert_eq!(started, distinct, "{log}");
    assert!(started.len() >= 5, "{log}");
    for service in &started {
        let first_start = entries
            .iter()
            .position(|entry| *entry == format!("{service} started"));
        let first_stop = entries
            .iter()
            .position(|entry| *entry == format!("{service} stopped"));
        assert!(first_start < first_stop, "{service}: {log}");
    }
}

#[test]
fn a_stop_reports_a_failed_save_before_a_running_thread_before_a_stopped_service() {
    fn problem() -> Problem {
        Problem::Failed(ProblemFailure::Refused(DatabaseFailure::Said(
            Message::new("disk I/O error"),
        )))
    }

    fn save() -> StopError {
        StopError::Save(problem())
    }

    fn running() -> String {
        "capturing".to_owned()
    }

    fn stopped() -> Stopped {
        Stopped {
            thread: "storage".to_owned(),
            cause: Cause::Said(Message::new("the disk gave up")),
            order: 0,
        }
    }

    assert_eq!(stop_error(None, vec![Ok(())]), Ok(()));
    assert_eq!(
        stop_error(None, vec![Ok(()), Err(FinishError::Stopped(stopped()))]),
        Err(StopError::Service(stopped()))
    );
    assert_eq!(
        stop_error(
            None,
            vec![Ok(()), Err(FinishError::StillRunning(running()))]
        ),
        Err(StopError::StillRunning(running()))
    );
    assert_eq!(stop_error(Some(problem()), vec![Ok(())]), Err(save()));
    assert_eq!(
        stop_error(
            Some(problem()),
            vec![Ok(()), Err(FinishError::StillRunning(running()))]
        ),
        Err(save())
    );
    assert_eq!(
        stop_error(
            None,
            vec![
                Ok(()),
                Err(FinishError::StillRunning(running())),
                Err(FinishError::Stopped(stopped()))
            ]
        ),
        Err(StopError::StillRunning(running()))
    );
    assert_eq!(
        stop_error(
            Some(problem()),
            vec![Ok(()), Err(FinishError::Stopped(stopped()))]
        ),
        Err(save())
    );
    assert_eq!(
        stop_error(
            Some(problem()),
            vec![
                Ok(()),
                Err(FinishError::StillRunning(running())),
                Err(FinishError::Stopped(stopped()))
            ]
        ),
        Err(save())
    );
    let later = Stopped {
        order: 1,
        ..stopped()
    };
    assert_eq!(
        stop_error(
            None,
            vec![
                Err(FinishError::Stopped(later)),
                Err(FinishError::Stopped(stopped()))
            ]
        ),
        Err(StopError::Service(stopped())),
        "the service that stopped first is the one named"
    );
}

#[test]
fn a_wait_for_an_answer_says_ready_with_the_answer_sent() {
    let (sender, answers) = mpsc::channel();
    sender.send(7_i32).expect("an answer");
    assert_eq!(
        wait_for_answer(&answers, &ManualClock::default().clock(), None, &|| false),
        Waited::Ready(7_i32)
    );
}

#[test]
fn a_wait_for_an_answer_says_stopped_when_the_sender_is_gone() {
    let (closed_sender, closed_answers) = mpsc::channel::<u32>();
    drop(closed_sender);
    assert_eq!(
        wait_for_answer(
            &closed_answers,
            &ManualClock::default().clock(),
            None,
            &|| false
        ),
        Waited::Stopped(None)
    );
}

#[test]
fn a_wait_for_an_answer_says_late_when_its_deadline_has_passed() {
    let (_late_sender, late_answers) = mpsc::channel::<u32>();
    let clock = ManualClock::default();
    assert_eq!(
        wait_for_answer(
            &late_answers,
            &clock.clock(),
            Some(clock.now().instant),
            &|| false
        ),
        Waited::Late
    );
}

#[test]
fn a_wait_for_an_answer_says_interrupted_when_asked_to_stop() {
    let (_interrupted_sender, interrupted_answers) = mpsc::channel::<u32>();
    assert_eq!(
        wait_for_answer(
            &interrupted_answers,
            &ManualClock::default().clock(),
            None,
            &|| true
        ),
        Waited::Interrupted
    );
}

#[test]
fn a_wait_for_an_answer_keeps_waiting_until_its_deadline() {
    let clock = ManualClock::default();
    let (sender, answers) = mpsc::channel();
    let patience = STATISTICS_INTERVAL * 2;
    let deadline = clock.now().instant.checked_add(patience);
    let looks = AtomicUsize::new(0);
    let step = || match looks.fetch_add(1, Ordering::SeqCst) {
        0 => {
            clock.advance(patience.checked_sub(Duration::from_nanos(1)).unwrap());
            false
        }
        1 => sender.send(7_i32).is_err(),
        _ => true,
    };
    assert_eq!(
        wait_for_answer(&answers, &clock.clock(), deadline, &step),
        Waited::Ready(7_i32)
    );
    assert_eq!(looks.load(Ordering::SeqCst), 2);
}

#[test]
fn starts_every_service_on_the_shared_doorbell() {
    let sniffer = TestEngine::default()
        .capturing(two_pcs())
        .build()
        .expect("the services start");
    assert!(settle(&sniffer.changes, &sniffer.capture, |capturing| {
        capturing.npcap().is_some()
    }));
    assert!(sniffer.capture.has_sent(Command::start()));
    assert!(settle(
        &sniffer.changes,
        &sniffer.capture,
        |capturing| matches!(capturing.state(), CaptureState::Capturing { .. })
    ));
    assert!(until(&sniffer.changes, || {
        sniffer.lookups.read(|lookups| {
            [GOOGLE, CLOUDFLARE].into_iter().all(|address| {
                lookups
                    .answers(address)
                    .is_some_and(|answers| answers.hostname == Lookup::Offline)
            })
        })
    }));
    assert!(until(&sniffer.changes, || sniffer
        .lists
        .read(Lists::is_idle)));
}

#[test]
fn pauses_and_resumes_the_capture_through_the_sniffer() {
    let sniffer = TestEngine::default()
        .capturing(one_pc())
        .build()
        .expect("the services start");
    assert!(settle(&sniffer.changes, &sniffer.capture, |capturing| {
        capturing.npcap().is_some()
    }));
    assert!(sniffer.capture.has_sent(Command::start()));
    assert!(until(&sniffer.changes, || sniffer.capture.read(
        |capturing| matches!(capturing.state(), CaptureState::Capturing { .. })
    )));
    assert!(matches!(
        sniffer.pause(),
        Waited::Ready(PauseAnswer::Paused(_))
    ));
    assert_eq!(
        sniffer
            .capture
            .read(|capturing| capturing.state().pause_reason()),
        Some(PauseReason::You)
    );
    assert!(matches!(
        sniffer.resume(),
        Waited::Ready(ResumeAnswer::Resumed(_))
    ));
    assert!(until(&sniffer.changes, || sniffer.capture.read(
        |capturing| matches!(capturing.state(), CaptureState::Capturing { .. })
    )));
    assert_eq!(sniffer.stop(), Ok(()));
}

#[test]
fn says_which_service_died_first_and_why() {
    let sniffer = TestEngine::default()
        .capturing(panicking_pc())
        .build()
        .expect("the services start");
    assert!(settle(&sniffer.changes, &sniffer.capture, |capturing| {
        capturing.npcap().is_some()
    }));
    assert!(sniffer.capture.has_sent(Command::start()));
    assert!(until(&sniffer.changes, || { sniffer.died().is_some() }));
    let died = sniffer.died().expect("the capture service died");
    assert_eq!(died.thread, "capturing");
    assert_eq!(
        died.cause,
        Cause::Said(Message::new("the capture can't open"))
    );
    let stopped = sniffer.stop().expect_err("a service died");
    assert!(matches!(
        stopped,
        StopError::Service(Stopped {
            thread,
            cause: Cause::Said(message),
            ..
        }) if thread == "capturing" && message == Message::new("the capture can't open")
    ));
}

#[test]
fn one_sightings_read_joins_the_peer_with_its_capture() {
    let sniffer = TestEngine::default()
        .capturing(one_pc())
        .build()
        .expect("the services start");
    assert!(settle(&sniffer.changes, &sniffer.capture, |capturing| {
        capturing.npcap().is_some()
    }));
    assert!(sniffer.capture.has_sent(Command::start()));
    assert!(until(&sniffer.changes, || {
        sniffer
            .capture
            .read(|capturing| capturing.peers().count() == 1)
    }));
    let sightings = sniffer.sightings();
    assert_eq!(sightings.rows.len(), 1);
    let row = &sightings.rows[0];
    assert_eq!(row.address, GOOGLE);
    assert_eq!(
        row.traffic.map(|traffic| traffic.sent),
        Some(Traffic {
            packets: 1,
            bytes: 100,
            sizes: Some(Sizes {
                smallest: 100,
                largest: 100
            })
        })
    );
    assert_eq!(row.hidden_by, None);
    assert!(!sightings.is_measured());
    assert!(matches!(
        sightings.problems.first(),
        Some(Problem::NoFolders(_))
    ));
    assert_eq!(sniffer.stop(), Ok(()));
}

#[test]
fn sightings_of_names_the_addresses_it_is_given_without_the_capture() {
    let sniffer = TestEngine::default()
        .capturing(one_pc())
        .build()
        .expect("the services start");
    let sightings = sniffer.sightings_of(&[IpAddr::V4(GOOGLE)]);
    assert_eq!(sightings.rows.len(), 1);
    assert_eq!(sightings.rows[0].address, GOOGLE);
    assert_eq!(sightings.rows[0].traffic, None);
    assert!(sightings.devices.is_empty());
    assert_eq!(sniffer.stop(), Ok(()));
}

#[test]
fn reads_a_saved_mirroring_choice_and_sends_a_new_one_to_the_capture() {
    let scratch = Scratch::new();
    let storage = StorageOnly::open(Ok(scratch.folders())).expect("the storage starts");
    assert_eq!(
        storage.edit(Edit::from(SettingValue::Mirroring(Mirroring::On))),
        Ok(())
    );
    assert_eq!(storage.stop(), Ok(()));
    let sniffer = TestEngine::default()
        .capturing(one_pc())
        .with_folders(Ok(scratch.folders()))
        .build()
        .expect("the services start");
    assert_eq!(sniffer.mirroring(), Mirroring::On);
    assert!(until(&sniffer.changes, || {
        sniffer
            .capture
            .read(|capturing| capturing.mirroring() == Mirroring::On)
    }));
    assert!(sniffer.choose_mirroring(Mirroring::Off));
    assert!(until(&sniffer.changes, || {
        sniffer
            .capture
            .read(|capturing| capturing.mirroring() == Mirroring::Off)
    }));
    assert_eq!(sniffer.stop(), Ok(()));
}

#[test]
fn reads_a_saved_device_choice_and_sends_a_new_one_to_the_capture() {
    let scratch = Scratch::new();
    let saved = DeviceChoice::Device([0x28, 0x6F, 0xB9, 0x01, 0x02, 0x03]);
    let storage = StorageOnly::open(Ok(scratch.folders())).expect("the storage starts");
    assert_eq!(
        storage.edit(Edit::from(SettingValue::Device(saved))),
        Ok(())
    );
    assert_eq!(storage.stop(), Ok(()));
    let sniffer = TestEngine::default()
        .capturing(one_pc())
        .with_folders(Ok(scratch.folders()))
        .build()
        .expect("the services start");
    assert_eq!(sniffer.device_choice(), saved);
    assert!(until(&sniffer.changes, || {
        sniffer
            .capture
            .read(|capturing| capturing.device_choice() == saved)
    }));
    let chosen = DeviceChoice::Device([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    assert!(sniffer.choose_device(chosen));
    assert!(until(&sniffer.changes, || {
        sniffer
            .capture
            .read(|capturing| capturing.device_choice() == chosen)
    }));
    assert_eq!(sniffer.stop(), Ok(()));
}

#[test]
fn reads_a_saved_adapter_choice_and_sends_a_new_one_to_the_capture() {
    let scratch = Scratch::new();
    let saved = Choice::Chosen(AdapterId::of("{D2C4A6E8-1B3D-4F5A-9C7E-0A2B4C6D8E1F}"));
    let storage = StorageOnly::open(Ok(scratch.folders())).expect("the storage starts");
    assert_eq!(
        storage.edit(Edit::from(SettingValue::Adapter(saved.clone()))),
        Ok(())
    );
    assert_eq!(storage.stop(), Ok(()));
    let sniffer = TestEngine::default()
        .capturing(one_pc())
        .with_folders(Ok(scratch.folders()))
        .build()
        .expect("the services start");
    assert!(until(&sniffer.changes, || {
        sniffer
            .capture
            .read(|capturing| capturing.choice() == &saved)
    }));
    let chosen = Choice::Chosen(AdapterId::of("{A1B2C3D4-E5F6-7890-ABCD-EF1234567890}"));
    assert!(sniffer.choose(chosen.clone()));
    assert!(until(&sniffer.changes, || {
        sniffer
            .capture
            .read(|capturing| capturing.choice() == &chosen)
    }));
    assert_eq!(sniffer.stop(), Ok(()));
}

#[test]
fn neighbours_joins_a_system_row_with_the_device_the_capture_saw() {
    let console = [0x28, 0x6F, 0xB9, 0x01, 0x02, 0x03];
    let captured_address = Ipv4Addr::new(192, 168, 1, 17);
    let table_address = Ipv4Addr::new(192, 168, 1, 18);
    let datagram = Datagram {
        sender_hardware: Some(console),
        local: captured_address.into(),
        ..Datagram::sample(GOOGLE.into())
    };
    let sniffer = TestEngine::default()
        .capturing(TestCapture::with(
            vec![testing::wi_fi()],
            Opening::Delivers(vec![Observation::Datagram(datagram)]),
        ))
        .naming(ScriptedNeighbours::showing(vec![NeighbourRow {
            hardware: console,
            addresses: vec![table_address.into()],
            state: NeighbourState::Usable,
        }]))
        .build()
        .expect("the services start");
    assert!(settle(&sniffer.changes, &sniffer.capture, |capturing| {
        capturing.npcap().is_some()
    }));
    assert!(sniffer.capture.has_sent(Command::start()));
    assert!(until(&sniffer.changes, || {
        sniffer
            .capture
            .read(|capturing| capturing.devices().count() == 1)
    }));
    let adapter = CaptureAdapter {
        name: "\\Device\\NPF_{D2C4A6E8-1B3D-4F5A-9C7E-0A2B4C6D8E1F}".to_owned(),
        description: "Intel(R) Wi-Fi 6 AX201 160MHz".to_owned(),
        network: Subnet::try_from("192.168.1.0/24").expect("a block"),
        origin: Origin::ThisComputer,
    };
    let neighbourhood = sniffer.neighbours(&adapter);
    let neighbour = neighbourhood.neighbours.first().expect("one device");
    assert_eq!(neighbour.hardware, console);
    assert_eq!(
        neighbour.addresses,
        [IpAddr::from(table_address), IpAddr::from(captured_address)]
    );
    assert!(neighbour.seen_by.is_neighbour_table);
    assert!(neighbour.seen_by.is_captured);
    assert!(!neighbour.seen_by.is_mobile_hotspot);
    assert_eq!(sniffer.stop(), Ok(()));
}

#[test]
fn a_sighting_holds_a_public_ipv6_peer_without_details_of_the_ipv4_lists() {
    let scratch = Scratch::new();
    let sniffer = TestEngine::default()
        .capturing(two_pcs())
        .keeping(&scratch)
        .build()
        .expect("the services start");
    assert!(settle(&sniffer.changes, &sniffer.capture, |capturing| {
        capturing.npcap().is_some()
    }));
    assert!(sniffer.capture.has_sent(Command::start()));
    assert!(until(&sniffer.changes, || {
        sniffer
            .capture
            .read(|capturing| capturing.peers().count() == 3)
    }));
    let sightings = sniffer.sightings();
    let player = IpAddr::V6(PLAYER_V6.parse().expect("an address"));
    let row = sightings
        .rows
        .iter()
        .find(|row| row.address == player)
        .expect("the IPv6 peer");
    assert_eq!(
        row.classification,
        Classification::Provisional(Typing {
            ip_type: IpType::Unknown,
            matched: Matched::Nothing,
            is_stale: false,
        })
    );
    assert_eq!(row.place, None);
    assert_eq!(row.hostname, None);
    assert_eq!(row.label, None);
    assert_eq!(row.session, None);
    assert_eq!(row.traffic.map(|traffic| traffic.sent.packets), Some(1));
    assert_eq!(
        sniffer.hide(vec![Target::Address(player)], &[]),
        Ok(vec![Outcome::Added(RuleId(1))])
    );
    let hidden_sightings = sniffer.sightings();
    assert_eq!(
        hidden_sightings
            .rows
            .iter()
            .filter(|sighted| sighted.address == player)
            .map(|sighted| sighted.hidden_by.as_ref().map(|rule| rule.id))
            .collect::<Vec<_>>(),
        [Some(RuleId(1))]
    );
    assert_eq!(sniffer.stop(), Ok(()));
}

#[test]
fn a_sighting_names_the_owner_of_each_peer_by_its_company_network() {
    let valve = Ipv4Addr::new(155, 133, 224, 10);
    let microsoft = Ipv4Addr::new(51, 137, 137, 111);
    let scratch = Scratch::new();
    let sniffer = TestEngine::default()
        .capturing(TestCapture::with(
            vec![testing::wi_fi()],
            Opening::Delivers(
                [valve, microsoft, GOOGLE]
                    .map(|address| Observation::Datagram(datagram(address)))
                    .to_vec(),
            ),
        ))
        .keeping(&scratch)
        .build()
        .expect("the services start");
    assert!(settle(&sniffer.changes, &sniffer.capture, |capturing| {
        capturing.npcap().is_some()
    }));
    assert!(sniffer.capture.has_sent(Command::start()));
    assert!(until(&sniffer.changes, || {
        sniffer
            .capture
            .read(|capturing| capturing.peers().count() == 3)
    }));
    let owners: Vec<(IpAddr, Owner)> = sniffer
        .sightings()
        .rows
        .iter()
        .map(|row| (row.address, row.owner))
        .collect();
    for (address, owner) in [
        (valve, Owner::Company),
        (microsoft, Owner::PartyHost),
        (GOOGLE, Owner::Unlisted),
    ] {
        assert!(
            owners.contains(&(IpAddr::V4(address), owner)),
            "{address}: {owners:?}"
        );
    }
    assert_eq!(sniffer.stop(), Ok(()));
}

#[test]
fn a_session_with_one_fast_peer_gives_it_a_factor_over_the_average_of_the_peers_that_spoke() {
    let scratch = Scratch::new();
    let clock = ManualClock::default();
    let started = clock.start();
    let since_epoch = started
        .duration_since(SystemTime::UNIX_EPOCH)
        .expect("a time after the epoch");
    let earlier_second = SystemTime::UNIX_EPOCH + Duration::from_secs(since_epoch.as_secs())
        - Duration::from_millis(500);
    let slow = [
        Ipv4Addr::new(4, 4, 4, 4),
        Ipv4Addr::new(8, 8, 4, 4),
        Ipv4Addr::new(9, 9, 9, 9),
        CLOUDFLARE,
    ];
    let events: Vec<Observation> = slow
        .iter()
        .flat_map(|remote| iter::repeat_n(*remote, 10))
        .chain(iter::repeat_n(GOOGLE, 160))
        .map(|remote| {
            Observation::Datagram(Datagram {
                time: earlier_second,
                ..datagram(remote)
            })
        })
        .collect();
    let sniffer = TestEngine::default()
        .on(&clock)
        .capturing(TestCapture::with(
            vec![testing::wi_fi()],
            Opening::Delivers(events),
        ))
        .keeping(&scratch)
        .build()
        .expect("the services start");
    assert!(settle(&sniffer.changes, &sniffer.capture, |capturing| {
        capturing.npcap().is_some()
    }));
    assert!(sniffer.capture.has_sent(Command::start()));
    assert!(until(&sniffer.changes, || {
        sniffer
            .capture
            .read(|capturing| capturing.peers().count() == 5)
    }));
    assert!(until(&sniffer.changes, || {
        sniffer.capture.read(|capturing| {
            capturing
                .peers()
                .get(GOOGLE.into())
                .is_some_and(|peer| peer.flow.sent.packets == 160)
        })
    }));
    let factor_of = |remote: Ipv4Addr| {
        sniffer
            .sightings()
            .rows
            .into_iter()
            .find(|row| row.address == IpAddr::V4(remote))
            .and_then(|row| row.rate_factors)
            .map(|factors| {
                (
                    factors
                        .packets
                        .map(|factor| format!("{}.{}", factor.whole, factor.tenths)),
                    factors
                        .bytes
                        .map(|factor| format!("{}.{}", factor.whole, factor.tenths)),
                )
            })
    };
    assert_eq!(
        factor_of(GOOGLE),
        Some((Some("4.0".to_owned()), Some("4.0".to_owned())))
    );
    for remote in slow {
        assert_eq!(
            factor_of(remote),
            Some((Some("0.2".to_owned()), Some("0.2".to_owned()))),
            "{remote}"
        );
    }
    assert_eq!(
        sniffer.hide(vec![Target::Address(GOOGLE.into())], &[]),
        Ok(vec![Outcome::Added(RuleId(1))])
    );
    let sightings = sniffer.sightings();
    assert_eq!(
        sightings
            .rows
            .iter()
            .find(|row| row.address == IpAddr::V4(GOOGLE))
            .map(|row| row.rate_factors),
        Some(None),
        "a hidden peer gets no factor"
    );
    assert_eq!(
        sightings
            .rows
            .iter()
            .find(|row| row.address == IpAddr::V4(CLOUDFLARE))
            .and_then(|row| row.rate_factors)
            .and_then(|factors| factors.packets)
            .map(|factor| (factor.whole, factor.tenths)),
        Some((1, 0)),
        "the four slow peers are the whole average once the fast one is hidden"
    );
    assert_eq!(sniffer.stop(), Ok(()));
}

#[test]
fn warns_of_a_game_server_address_without_saving_a_rule() {
    let scratch = Scratch::new();
    let sniffer = TestEngine::default()
        .keeping(&scratch)
        .build()
        .expect("the services start");
    let relay = Target::Address(Ipv4Addr::new(155, 133, 224, 10).into());
    let quiet = Target::Address(GOOGLE.into());
    assert_eq!(
        sniffer.warnings(&[quiet, relay.clone()]),
        [Warning {
            target: relay,
            networks: vec![CompanyNetwork {
                company: "Valve".to_owned(),
                network: AsNumber(32_590),
            }],
        }]
    );
    assert_eq!(sniffer.rules(), Ok(Vec::new()));
    assert_eq!(sniffer.stop(), Ok(()));
}

#[test]
fn a_port_rule_hides_the_peer_that_used_that_port_and_a_protocol_rule_it_never_saw_hides_none() {
    let scratch = Scratch::new();
    let sniffer = TestEngine::default()
        .capturing(one_pc())
        .keeping(&scratch)
        .build()
        .expect("the services start");
    assert!(settle(&sniffer.changes, &sniffer.capture, |capturing| {
        capturing.npcap().is_some()
    }));
    assert!(sniffer.capture.has_sent(Command::start()));
    assert!(until(&sniffer.changes, || {
        sniffer
            .capture
            .read(|capturing| capturing.peers().count() == 1)
    }));
    let port = |port, protocol| Target::Port { port, protocol };
    assert_eq!(
        sniffer.hide(vec![port(3075, None), port(3074, Some(Protocol::Tcp))], &[]),
        Ok(vec![Outcome::Added(RuleId(1)), Outcome::Added(RuleId(2))])
    );
    let hidden = |subject: &Sniffer| {
        subject
            .sightings()
            .rows
            .iter()
            .map(|row| row.hidden_by.as_ref().map(|rule| rule.id))
            .collect::<Vec<_>>()
    };
    assert_eq!(hidden(&sniffer), [None]);
    assert_eq!(
        sniffer.hide(vec![port(3074, None)], &[]),
        Ok(vec![Outcome::Added(RuleId(3))])
    );
    assert_eq!(hidden(&sniffer), [Some(RuleId(3))]);
    assert_eq!(sniffer.stop(), Ok(()));
}

#[test]
fn a_wiring_send_that_a_stopped_capture_refuses_names_it() {
    let changes = Changes::default();
    let capture = start(Capturing::default(), &changes, |publisher, mailbox| {
        CaptureService::new(
            publisher,
            Box::new(one_pc()),
            mailbox,
            Arc::new(Registry::built_in()),
        )
    })
    .expect("the capture service starts");
    let commands = capture.commands();
    let wiring = Wiring::default();
    wiring.join(
        commands.has_sent(Command::Choose(Choice::Automatic)),
        Step::SavedAdapterChoice,
    );
    assert_eq!(wiring.check(), Ok(()));
    assert_eq!(capture.stop(), Ok(()));
    wiring.join(
        commands.has_sent(Command::Choose(Choice::Automatic)),
        Step::SavedAdapterChoice,
    );
    assert_eq!(
        wiring.check(),
        Err(StartError {
            thread: "capturing".to_owned(),
            failure: StartFailure::StoppedBefore(Step::SavedAdapterChoice),
        })
    );
}

#[test]
fn a_storage_only_start_saves_the_notebook_without_the_other_services() {
    let scratch = Scratch::new();
    let folders = scratch.folders();
    let friend = Ipv4Addr::new(203, 0, 113, 7);
    let label = |storage: &StorageOnly| {
        storage
            .storage
            .read(|stored| stored.label(friend.into()).map(str::to_owned))
    };
    let storage = StorageOnly::open(Ok(folders.clone())).expect("the storage starts");
    let edit = Edit::Label {
        peer: friend.into(),
        text: NonEmptyText::parse("Friend"),
    };
    assert_eq!(
        ask(&storage.storage, |reply| StorageCommand::Edit(edit, reply)),
        Ok(())
    );
    assert_eq!(label(&storage), Some("Friend".to_owned()));
    assert_eq!(storage.stop(), Ok(()));
    let again = StorageOnly::open(Ok(folders)).expect("the storage starts again");
    assert_eq!(label(&again), Some("Friend".to_owned()));
    assert_eq!(again.stop(), Ok(()));
}

#[test]
fn a_storage_only_start_lists_every_label_with_its_peer() {
    let scratch = Scratch::new();
    let first = Ipv4Addr::new(203, 0, 113, 7);
    let second = Ipv4Addr::new(203, 0, 113, 8);
    let unlabelled = Ipv4Addr::new(203, 0, 113, 9);
    let storage = StorageOnly::open(Ok(scratch.folders())).expect("the storage starts");
    for (peer, text) in [
        (first, Some("Friend")),
        (second, Some("Rival")),
        (unlabelled, None),
    ] {
        let edit = Edit::Label {
            peer: peer.into(),
            text: text.and_then(NonEmptyText::parse),
        };
        assert_eq!(storage.edit(edit), Ok(()), "{peer}");
    }
    assert_eq!(
        storage.labels(),
        Ok(vec![
            (first.into(), "Friend".to_owned()),
            (second.into(), "Rival".to_owned())
        ])
    );
    assert_eq!(storage.stop(), Ok(()));
}

#[test]
fn a_stop_names_a_service_thread_still_running_at_its_deadline() {
    let (started, is_started) = mpsc::channel();
    let (gate, is_open) = mpsc::channel();
    let sniffer = TestEngine::default()
        .pinging(ScriptedPinger::default().held_telling(started, is_open))
        .build()
        .expect("the services start");
    assert!(sniffer.capture.has_sent(Command::start()));
    is_started
        .recv_timeout(PATIENCE)
        .expect("the line pings once the capture starts");
    assert_eq!(
        sniffer.stop_within(STATISTICS_INTERVAL),
        Err(StopError::StillRunning("line".to_owned()))
    );
    drop(gate);
}

#[test]
fn a_storage_only_stop_says_when_the_last_save_failed() {
    let scratch = Scratch::new();
    refuse_joins(&scratch.folders());
    let sniffer = TestEngine::default()
        .capturing(one_pc())
        .keeping(&scratch)
        .build()
        .expect("the services start");
    assert!(sniffer.capture.has_sent(Command::start()));
    assert!(until(&sniffer.changes, || {
        sniffer
            .capture
            .read(|capturing| capturing.peers().count() == 1)
    }));
    let Sniffer {
        capture, storage, ..
    } = sniffer;
    assert_eq!(capture.finish(), Ok(()));
    assert!(matches!(
        StorageOnly { storage }.stop(),
        Err(StopError::Save(Problem::Failed(_)))
    ));
}

#[test]
fn both_services_watch_the_one_network_parts_built() {
    let computer = Computer::new();
    let network = computer.network();
    let sniffer = TestEngine::default()
        .capturing(one_pc())
        .watching(network.clone())
        .resolving(ScriptedSystem::default())
        .build()
        .expect("the services start");
    assert!(until(&sniffer.changes, || network.watch_count() == 2));
    let (reply, _) = service::Reply::channel(LookUpAnswer::Refused(LookUpRefusal::Stopped));
    assert!(
        sniffer
            .lookups
            .has_sent(LookupCommand::LookUp(GOOGLE.into(), reply))
    );
    assert!(until(&sniffer.changes, || {
        sniffer
            .lookups
            .read(|lookups| lookups.answers(GOOGLE).is_some())
    }));
    assert!(network.has_delivered(Reach::Offline));
    assert!(until(&sniffer.changes, || {
        sniffer.lookups.read(|lookups| {
            lookups
                .answers(GOOGLE)
                .is_some_and(|answers| answers.hostname == Lookup::Offline)
        })
    }));
    assert_eq!(sniffer.stop(), Ok(()));
}

#[test]
fn downloads_the_due_lists_as_soon_as_the_network_watch_registers() {
    let scratch = Scratch::new();
    let folders = scratch.folders();
    let computer = Computer::new();
    let network = computer.network();
    let sniffer = TestEngine::default()
        .capturing(one_pc())
        .with_folders(Ok(folders))
        .watching(network)
        .resolving(ScriptedSystem::default())
        .build()
        .expect("the services start");
    assert!(until(&sniffer.changes, || sniffer.lists.read(|lists| {
        lists
            .statuses()
            .iter()
            .any(|status| status.key == "cloudflare" && status.records == Some(4))
    })));
    assert_eq!(sniffer.stop(), Ok(()));
}

#[test]
fn keeps_every_kind_of_data_in_the_one_scratch_root_across_a_restart() {
    let scratch = Scratch::new();
    let folders = scratch.folders();
    let lookups = ScriptedSystem::default()
        .pointing(GOOGLE.into(), &["dns.google"])
        .addressing("dns.google", &[GOOGLE.into()]);
    let parts = || {
        TestEngine::default()
            .capturing(one_pc())
            .with_folders(Ok(folders.clone()))
            .watching(only_cloudflare())
            .resolving(lookups.clone())
            .build()
            .expect("the services start")
    };
    let friend = |sniffer: &Sniffer| {
        sniffer
            .storage
            .read(|stored| stored.label(GOOGLE.into()).map(str::to_owned))
    };
    let sniffer = parts();
    let edit = Edit::Label {
        peer: GOOGLE.into(),
        text: NonEmptyText::parse("Friend"),
    };
    assert_eq!(
        ask(&sniffer.storage, |reply| StorageCommand::Edit(edit, reply)),
        Ok(())
    );
    assert!(sniffer.capture.has_sent(Command::start()));
    let (reply, _) = service::Reply::channel(LookUpAnswer::Refused(LookUpRefusal::Stopped));
    assert!(
        sniffer
            .lookups
            .has_sent(LookupCommand::LookUp(GOOGLE.into(), reply))
    );
    assert!(has_found_hostname(&sniffer));
    assert!(until(&sniffer.changes, || sniffer
        .lists
        .read(Lists::is_idle)));
    assert_eq!(sniffer.stop(), Ok(()));
    for file in [
        "Sniffer.sqlite",
        "History.sqlite",
        "Cache/lists/cloudflare",
        "Cache/lookups/hostname-8.8.8.8",
    ] {
        let path = scratch.path().join("Local").join("Sniffer").join(file);
        assert!(path.is_file(), "{}", path.display());
    }
    let asked = lookups.asked().len();
    let storage = StorageOnly::open(Ok(folders.clone())).expect("the storage starts");
    assert!(
        storage
            .history(GOOGLE.into())
            .expect("the history reads")
            .is_some_and(|peer| peer.summary.address == IpAddr::from(GOOGLE))
    );
    assert!(
        storage
            .everyone()
            .expect("everyone reads")
            .iter()
            .any(|peer| peer.address == IpAddr::from(GOOGLE))
    );
    assert_eq!(storage.stop(), Ok(()));
    let again = parts();
    assert_eq!(friend(&again), Some("Friend".to_owned()));
    let history = again.history(GOOGLE.into()).expect("the history reads");
    assert!(history.is_some_and(|peer| peer.summary.address == IpAddr::from(GOOGLE)));
    assert!(
        again
            .everyone()
            .wait()
            .expect("everyone reads")
            .iter()
            .any(|peer| peer.address == IpAddr::from(GOOGLE))
    );
    assert!(until(&again.changes, || {
        again.lists.read(|lists| {
            lists
                .statuses()
                .iter()
                .any(|status| status.key == "cloudflare" && status.records.is_some())
        })
    }));
    let (refused_reply, _) = service::Reply::channel(LookUpAnswer::Refused(LookUpRefusal::Stopped));
    assert!(
        again
            .lookups
            .has_sent(LookupCommand::LookUp(GOOGLE.into(), refused_reply))
    );
    assert!(has_found_hostname(&again));
    assert_eq!(lookups.asked().len(), asked);
    assert_eq!(again.stop(), Ok(()));
}

#[test]
fn stopping_ends_the_capture_service() {
    let scratch = Scratch::new();
    let sniffer = TestEngine::default()
        .capturing(TestCapture::delivering(Vec::new()))
        .keeping(&scratch)
        .build()
        .expect("the services start");
    let (feeds, receiver) = mpsc::channel();
    assert!(
        sniffer
            .capture
            .has_subscribed(Subscription::Feed(Sink::new(move |feed| feeds
                .send(feed)
                .is_ok())))
    );
    assert!(has_started(&sniffer));
    assert!(until(&sniffer, || matches!(
        sniffer.capture().state,
        CaptureState::Capturing { .. }
    )));
    let capture = sniffer.capture.view();
    assert_eq!(sniffer.stop(), Ok(()));
    assert!(capture.read(|capturing| matches!(capturing.state(), CaptureState::Stopped)));
    assert!(
        receiver
            .try_iter()
            .any(|feed| matches!(feed, Feed::Closed(_)))
    );
}

#[test]
fn reads_the_same_sightings_again_without_placing_or_classifying_the_peer_again() {
    let sniffer = TestEngine::default()
        .capturing(one_pc())
        .build()
        .expect("the services start");
    assert!(sniffer.capture.has_sent(Command::start()));
    assert!(until(&sniffer.changes, || {
        sniffer
            .capture
            .read(|capturing| capturing.peers().count() == 1)
    }));
    assert!(sniffer.lists.has_gone_idle());
    assert!(sniffer.lookups.has_gone_idle());
    let counts = || {
        let remembered = sniffer.remembered.lock().recovered();
        (remembered.fresh, remembered.classified)
    };
    let first = sniffer.sightings();
    assert_eq!(counts(), (1, 1));
    let second = sniffer.sightings();
    assert_eq!(
        counts(),
        (1, 1),
        "the second read placed and classified no one"
    );
    assert_eq!(second, first);
    let placed = sniffer.lists.read(|lists| lists.located(GOOGLE));
    let [row] = second.rows.as_slice() else {
        panic!("one row for the one peer");
    };
    assert_eq!(
        (
            row.country.clone(),
            row.place.clone(),
            row.network.clone(),
            row.is_tunnel
        ),
        (
            placed.country.map(|country| country.value),
            placed.place.map(|place| place.value),
            placed.network.map(|network| network.value),
            placed.is_tunnel
        )
    );
    assert_eq!(sniffer.stop(), Ok(()));
}

#[test]
fn saves_an_edit_that_another_thread_waits_for() {
    let scratch = Scratch::new();
    let sniffer = TestEngine::default()
        .keeping(&scratch)
        .build()
        .expect("the engine starts");
    let pending = sniffer.edit(Edit::Label {
        peer: FRIEND.into(),
        text: NonEmptyText::parse("Rival"),
    });
    let saved = thread::spawn(move || pending.wait())
        .join()
        .expect("the waiting thread ends");
    assert_eq!(saved, Ok(()));
    assert_eq!(
        sniffer.notes(FRIEND.into()).map(|notes| notes.label),
        Ok(Some("Rival".to_owned()))
    );
    assert_eq!(
        sniffer.notebook_file().map(|notebook| notebook.labels),
        Ok(BTreeMap::from([(IpAddr::V4(FRIEND), "Rival".to_owned())]))
    );
    drop(sniffer.stop());
}

#[test]
fn reads_the_switches_and_window_choices_its_edits_saved() {
    let scratch = Scratch::new();
    let sniffer = TestEngine::default()
        .keeping(&scratch)
        .build()
        .expect("the engine starts");
    assert!(sniffer.is_lookups_enabled());
    assert!(!sniffer.alert_settings().has_any());
    assert_eq!(sniffer.window_choices(), BTreeMap::new());
    let theme = WindowWord::parse("theme").expect("a word");
    let dark = WindowWord::parse("dark").expect("a word");
    let saved = sniffer.edit(Edit::Set(vec![
        SettingValue::Lookups(false),
        SettingValue::Alert {
            kind: AlertKind::LineLoss,
            is_enabled: true,
        },
        SettingValue::Window {
            name: theme.clone(),
            value: dark.clone(),
        },
    ]));
    assert_eq!(saved.wait(), Ok(()));
    assert!(!sniffer.is_lookups_enabled());
    assert!(sniffer.alert_settings().is_enabled(AlertKind::LineLoss));
    assert!(!sniffer.alert_settings().is_enabled(AlertKind::NewPeer));
    assert_eq!(sniffer.window_choices(), BTreeMap::from([(theme, dark)]));
    drop(sniffer.stop());
}

#[test]
fn checks_an_import_then_imports_it_into_a_notebook_that_exports_it_again() {
    let scratch = Scratch::new();
    let sniffer = TestEngine::default()
        .keeping(&scratch)
        .build()
        .expect("the engine starts");
    let rival = Edit::Label {
        peer: FRIEND.into(),
        text: NonEmptyText::parse("Rival"),
    };
    assert_eq!(sniffer.edit(rival).wait(), Ok(()));
    let file = NotebookFile {
        labels: BTreeMap::from([
            (IpAddr::V4(FRIEND), "Teammate".to_owned()),
            (IpAddr::V4(GOOGLE), "Resolver".to_owned()),
        ]),
        notes: BTreeMap::new(),
        lists: BTreeMap::from([(IpAddr::V4(GOOGLE), BTreeSet::from(["Servers".to_owned()]))]),
        saved_lists: Vec::new(),
    };
    let checked = sniffer
        .check_import(&file, ImportMode::KeepExisting)
        .expect("the notebook reads");
    assert_eq!(
        (checked.labels, checked.lists),
        (
            Counts {
                added: 1,
                kept: 1,
                replaced: 0
            },
            Counts {
                added: 1,
                kept: 0,
                replaced: 0
            }
        )
    );
    assert_eq!(
        sniffer.notes(GOOGLE.into()).map(|notes| notes.label),
        Ok(None),
        "a check changes nothing"
    );
    let imported = sniffer
        .import(file, ImportMode::Replace)
        .wait()
        .expect("the import saves");
    assert_eq!(
        imported.labels,
        Counts {
            added: 1,
            kept: 0,
            replaced: 1
        }
    );
    let export = sniffer.export().expect("the notebook exports");
    assert_eq!(
        export.contents(),
        Contents {
            labels: 2,
            notes: 0,
            lists: 1,
            saved_lists: 1
        }
    );
    assert_eq!(
        NotebookFile::read_limited(export.text().as_bytes()).ok(),
        sniffer.notebook_file().ok()
    );
    drop(sniffer.stop());
}
