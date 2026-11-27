use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::Ordering;

use crate::capture::{Observation, STATISTICS_INTERVAL};
use crate::capturing::fixture::{HOME, IDLE, SHARED, computer_adapters, datagram, ready};
use crate::capturing::{CaptureState, PauseAnswer, PauseReason, RunNumber};
use crate::datagram::{Datagram, Direction, Ports};
use crate::lock::Recovered as _;
use crate::message::Message;
use crate::peers::Admission;
use crate::service::Waited;
use crate::sniffer::Sniffer;
use crate::testing::{ManualClock, TestCapture, TestEngine, has_started, until};

use crate::processes::{Endpoint, Process, ProcessName, Reading};

const GOOGLE: Ipv4Addr = Ipv4Addr::new(74, 125, 250, 129);
const CLOUDFLARE: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);
const GAME: u32 = 7_120;
const CHAT: u32 = 9_300;
const GAME_PORT: u16 = 3_074;
const CHAT_PORT: u16 = 50_000;

fn name(text: &str) -> ProcessName {
    ProcessName::new(text).expect("a process name")
}

fn reading(is_game_running: bool) -> Reading {
    let mut processes = vec![Process {
        id: CHAT,
        name: name("Discord.exe"),
    }];
    let mut endpoints = vec![Endpoint {
        address: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        port: CHAT_PORT,
        process: CHAT,
    }];
    if is_game_running {
        processes.push(Process {
            id: GAME,
            name: name("cs2.exe"),
        });
        endpoints.push(Endpoint {
            address: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            port: GAME_PORT,
            process: GAME,
        });
    }
    Reading {
        processes,
        endpoints,
    }
}

fn script(capture: &TestCapture, answer: Result<Reading, Message>) {
    *capture.shared.processes.lock().recovered() = answer;
}

fn reads(capture: &TestCapture) -> u32 {
    capture.shared.process_reads.load(Ordering::Acquire)
}

fn sent(remote: Ipv4Addr, local: u16, direction: Direction) -> Observation {
    Observation::Datagram(Datagram {
        ports: Ports {
            local,
            remote: 27_015,
        },
        direction,
        ..Datagram::sample(remote.into())
    })
}

fn process_of(sniffer: &Sniffer, remote: Ipv4Addr) -> Option<ProcessName> {
    let row = sniffer
        .sightings()
        .rows
        .into_iter()
        .find(|row| row.address == IpAddr::V4(remote))?;
    row.process
}

fn pause_reason(sniffer: &Sniffer) -> Option<PauseReason> {
    sniffer.capture().state.pause_reason()
}

#[test]
fn names_the_process_that_owns_a_peers_port_and_reads_again_only_for_a_new_sent_port() {
    let capture = TestCapture::opened();
    script(&capture, Ok(reading(true)));
    let clock = ManualClock::default();
    let sniffer = TestEngine::default()
        .on(&clock)
        .capturing(capture.clone())
        .build()
        .expect("the services start");
    assert!(has_started(&sniffer));
    assert!(until(&sniffer, || reads(&capture) == 1));
    assert!(capture.has_delivered_to_latest(sent(GOOGLE, GAME_PORT, Direction::Sent)));
    assert!(until(&sniffer, || process_of(&sniffer, GOOGLE)
        == Some(name("cs2.exe"))));
    assert_eq!(
        sniffer
            .sightings()
            .rows
            .first()
            .and_then(|row| row.process.clone()),
        Some(name("cs2.exe"))
    );
    assert_eq!(reads(&capture), 1);

    assert!(capture.has_delivered_to_latest(sent(CLOUDFLARE, 40_000, Direction::Received)));
    assert!(until(&sniffer, || sniffer.handled().before_console_sent == 1));
    assert_eq!(reads(&capture), 1);

    assert!(capture.has_delivered_to_latest(sent(CLOUDFLARE, 40_001, Direction::Sent)));
    assert!(until(&sniffer, || sniffer.handled().kept == 2));
    assert_eq!(reads(&capture), 2);
    assert_eq!(process_of(&sniffer, CLOUDFLARE), None);
    assert!(capture.has_delivered_to_latest(sent(CLOUDFLARE, 40_001, Direction::Sent)));
    assert!(until(&sniffer, || sniffer.handled().kept == 3));
    assert_eq!(reads(&capture), 2);

    assert!(capture.has_delivered_to_latest(sent(CLOUDFLARE, CHAT_PORT, Direction::Sent)));
    assert!(until(&sniffer, || {
        process_of(&sniffer, CLOUDFLARE) == Some(name("Discord.exe"))
    }));
    assert_eq!(reads(&capture), 2);
    assert_eq!(sniffer.stop(), Ok(()));
}

#[test]
fn reads_once_for_each_sent_port_no_process_owns_while_they_take_turns() {
    let capture = TestCapture::opened();
    script(&capture, Ok(reading(true)));
    let clock = ManualClock::default();
    let sniffer = TestEngine::default()
        .on(&clock)
        .capturing(capture.clone())
        .build()
        .expect("the services start");
    assert!(has_started(&sniffer));
    assert!(until(&sniffer, || reads(&capture) == 1));
    for (kept, port, reads_by_then) in [
        (1, 40_001, 2),
        (2, 40_002, 3),
        (3, 40_001, 3),
        (4, 40_002, 3),
    ] {
        assert!(capture.has_delivered_to_latest(sent(CLOUDFLARE, port, Direction::Sent)));
        assert!(until(&sniffer, || sniffer.handled().kept == kept));
        assert_eq!(reads(&capture), reads_by_then, "{port}");
    }
    assert_eq!(process_of(&sniffer, CLOUDFLARE), None);
    assert_eq!(sniffer.stop(), Ok(()));
}

#[test]
fn says_why_it_could_not_read_the_processes_and_keeps_capturing() {
    let capture = TestCapture::opened();
    script(&capture, Err(Message::new("Access is denied.")));
    let clock = ManualClock::default();
    let sniffer = TestEngine::default()
        .on(&clock)
        .capturing(capture.clone())
        .build()
        .expect("the services start");
    assert!(sniffer.choose_process(Some(name("cs2"))));
    assert!(has_started(&sniffer));
    assert!(until(&sniffer, || {
        sniffer.capture().process_failure == Some(Message::new("Access is denied."))
    }));
    assert!(sniffer.capture().state.live_run().is_some());
    script(&capture, Ok(reading(true)));
    clock.advance(STATISTICS_INTERVAL);
    assert!(until(&sniffer, || sniffer
        .capture()
        .process_failure
        .is_none()));
    assert_eq!(sniffer.stop(), Ok(()));
}

#[test]
fn captures_only_the_chosen_process_and_follows_it_stopping_and_starting() {
    let capture = TestCapture::opened();
    script(&capture, Ok(reading(false)));
    let clock = ManualClock::default();
    let sniffer = TestEngine::default()
        .on(&clock)
        .capturing(capture.clone())
        .build()
        .expect("the services start");
    assert!(sniffer.choose_process(Some(name("CS2"))));
    assert!(has_started(&sniffer));
    assert!(until(&sniffer, || pause_reason(&sniffer)
        == Some(PauseReason::Process)));
    assert_eq!(sniffer.capture().process_choice, Some(name("CS2")));

    script(&capture, Ok(reading(true)));
    clock.advance(STATISTICS_INTERVAL);
    assert!(until(&sniffer, || capture.open_count() == 2));
    assert!(matches!(
        &sniffer.capture().state,
        CaptureState::Capturing { run, .. } if run.number == RunNumber::of(2)
    ));
    assert!(capture.has_delivered_to_latest(sent(GOOGLE, GAME_PORT, Direction::Sent)));
    assert!(capture.has_delivered_to_latest(sent(CLOUDFLARE, CHAT_PORT, Direction::Sent)));
    assert!(until(&sniffer, || sniffer.capture().other_processes == 1));
    assert!(until(&sniffer, || sniffer.capture().peer_count == 1));
    assert_eq!(process_of(&sniffer, GOOGLE), Some(name("cs2.exe")));

    script(&capture, Ok(reading(false)));
    clock.advance(STATISTICS_INTERVAL);
    assert!(until(&sniffer, || pause_reason(&sniffer)
        == Some(PauseReason::Process)));

    assert!(matches!(
        sniffer.pause(),
        Waited::Ready(PauseAnswer::Paused(_))
    ));
    assert_eq!(pause_reason(&sniffer), Some(PauseReason::You));
    script(&capture, Ok(reading(true)));
    clock.advance(STATISTICS_INTERVAL);
    let reads_after = reads(&capture);
    clock.advance(STATISTICS_INTERVAL);
    assert!(until(&sniffer, || reads(&capture) > reads_after));
    assert_eq!(pause_reason(&sniffer), Some(PauseReason::You));
    assert_eq!(capture.open_count(), 2);
    assert_eq!(sniffer.stop(), Ok(()));
}

#[test]
fn a_console_capture_counts_every_packet_whatever_process_is_chosen() {
    let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
    capturing.choose_process(Some(name("cs2")));
    capturing.start();
    assert!(!capturing.is_on_this_computer());
    assert!(capturing.follow_process(false).is_empty());
    let run = capturing.state().run().expect("a run").number;
    assert!(matches!(
        capturing.captured_from(run, &datagram(Direction::Sent), None),
        Some(Admission::Kept { is_new: true })
    ));
    assert_eq!(capturing.snapshot().other_processes, 0);
    assert!(capturing.state().live_run().is_some());
}
