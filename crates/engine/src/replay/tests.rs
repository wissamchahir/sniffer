use std::io;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use crate::adapter::{CaptureAdapter, ListFailure, Origin};
use crate::block::Subnet;
use crate::capture::{NpcapError, Observation};
use crate::capturing::LoadedCapture as _;
use crate::datagram::{AddressReading, Datagram, Direction, Ports};
use crate::message::Message;
use crate::mirroring::Mirroring;
use crate::service::{Changes, DATAGRAM_CEILING, Handle, Moment, Publisher, Service, Sink, start};
use crate::special::Registry;

use super::{COMPUTER, Replay, WINDOW, adapter, adapters, deliver};

const DESCRIPTION: &str = "replayed.recording";

const PATIENCE: Duration = Duration::from_secs(5);

struct Held {
    release: Receiver<()>,
    handled: Publisher<u64>,
}

impl Service for Held {
    type Command = ();
    type Event = Observation;
    type State = u64;

    const THREAD: &str = "held-capture";

    fn command(&mut self, (): (), _now: Moment) {}

    fn event(&mut self, _event: Observation, _now: Moment) {
        if self.handled.read(|count| *count) == 0 {
            self.release.recv().unwrap_or_default();
        }
        self.handled
            .update(|count| *count = count.saturating_add(1));
    }
}

fn held(changes: &Changes, release: Receiver<()>) -> (Handle<Held>, Sink<Observation>) {
    let mut events = None;
    let handle = start(0, changes, |handled, mailbox| {
        events = Some(mailbox.sink(|observation| observation));
        Held { release, handled }
    })
    .expect("the held service starts");
    (handle, events.expect("the held service gave its mailbox"))
}

fn until(deadline: Instant, condition: impl Fn() -> bool) -> bool {
    while !condition() {
        if Instant::now() >= deadline {
            return false;
        }
        thread::yield_now();
    }
    true
}

fn datagram() -> Datagram {
    Datagram {
        remote: Ipv4Addr::new(203, 0, 113, 7).into(),
        reading: AddressReading::Ipv4Header,
        local: COMPUTER.into(),
        sender_hardware: None,
        local_hardware: None,
        ports: Ports {
            local: 3074,
            remote: 3478,
        },
        direction: Direction::Sent,
        bytes: 48,
        header: None,
        time: SystemTime::UNIX_EPOCH,
    }
}

#[test]
fn waits_for_room_in_a_full_mailbox_instead_of_leaving_datagrams_behind() {
    let changes = Changes::default();
    let (release, released) = mpsc::channel();
    let (handle, events) = held(&changes, released);
    let total = DATAGRAM_CEILING.saturating_add(1_000);
    let datagrams: Arc<[Datagram]> = (0..total).map(|_| datagram()).collect();
    let settled = Arc::new(AtomicU64::new(0));
    let stopping = Arc::new(AtomicBool::new(false));
    let replay = {
        let offered = Arc::clone(&datagrams);
        let reached = Arc::clone(&settled);
        let stopped = Arc::clone(&stopping);
        thread::spawn(move || deliver(&offered, &events, &stopped, &reached))
    };
    let deadline = Instant::now().checked_add(PATIENCE).expect("a deadline");
    let is_full = until(deadline, || handle.backlog() == WINDOW.saturating_sub(1));
    let left_while_full = handle.left_behind();
    let is_waiting = !replay.is_finished();
    release
        .send(())
        .expect("the held service waits for its release");
    let is_drained = until(deadline, || {
        let reached = handle
            .read(|count| *count)
            .saturating_add(handle.left_behind());
        settled.store(reached, Ordering::Release);
        reached >= total
    });
    stopping.store(true, Ordering::Release);
    replay.join().expect("the replay ends");
    assert!(is_full, "the backlog reached {}", handle.backlog());
    assert_eq!(left_while_full, 0);
    assert!(is_waiting);
    assert!(is_drained);
    assert_eq!(handle.left_behind(), 0);
    assert_eq!(handle.read(|count| *count), total);
    handle.stop().expect("the held service stops");
}

#[test]
fn stops_offering_once_the_service_takes_no_more_letters() {
    let offered = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&offered);
    let events = Sink::new(move |_| {
        counted.fetch_add(1, Ordering::Relaxed);
        false
    });
    let stopping = AtomicBool::new(false);
    deliver(
        &[datagram(), datagram()],
        &events,
        &stopping,
        &AtomicU64::new(0),
    );
    assert_eq!(offered.load(Ordering::Relaxed), 1);
}

#[test]
fn stops_offering_when_the_benchmark_stops_the_replay() {
    let offered = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&offered);
    let events = Sink::new(move |_| {
        counted.fetch_add(1, Ordering::Relaxed);
        false
    });
    let stopping = AtomicBool::new(true);
    deliver(&[datagram()], &events, &stopping, &AtomicU64::new(0));
    assert_eq!(offered.load(Ordering::Relaxed), 0);
}

#[test]
fn describes_one_adapter_that_reaches_the_replay() {
    let listed = adapters(DESCRIPTION).expect("the replay lists an adapter");
    let only = listed.first().expect("one adapter");
    assert_eq!(only.name, super::ADAPTER_NAME);
    assert_eq!(only.description, DESCRIPTION);
    assert_eq!(only.addresses.len(), 1);
    assert_eq!(
        only.addresses.first().map(|address| address.address),
        Some(COMPUTER)
    );
}

#[test]
fn refuses_an_adapter_whose_prefix_is_not_a_network() {
    assert!(matches!(
        adapter(DESCRIPTION, COMPUTER, 33),
        Err(ListFailure::Npcap(NpcapError::Said(Message::Kind(
            io::ErrorKind::InvalidInput
        ))))
    ));
}

fn recorded_at(milliseconds: u64) -> Datagram {
    Datagram {
        time: SystemTime::UNIX_EPOCH
            .checked_add(Duration::from_millis(
                1_794_987_949_000_u64.saturating_add(milliseconds),
            ))
            .expect("a time"),
        ..datagram()
    }
}

fn replay_adapter() -> CaptureAdapter {
    CaptureAdapter {
        name: "replay".to_owned(),
        description: DESCRIPTION.to_owned(),
        network: Subnet::new(COMPUTER, 24).expect("a network"),
        origin: Origin::ThisComputer,
    }
}

fn opened(replay: &Replay, accepted: usize) -> Receiver<SystemTime> {
    let (sender, times) = mpsc::channel();
    let taken = AtomicUsize::new(0);
    let batches = Sink::new(move |observations: Vec<Observation>| {
        if taken.fetch_add(1, Ordering::AcqRel) >= accepted {
            return false;
        }
        observations.into_iter().all(|observation| {
            if let Observation::Datagram(datagram) = observation {
                sender.send(datagram.time).is_ok()
            } else {
                true
            }
        })
    });
    replay
        .open(
            &replay_adapter(),
            Mirroring::default(),
            batches,
            Arc::new(Registry::built_in()),
        )
        .expect("the replay opens");
    times
}

#[test]
fn plays_each_datagram_at_its_recorded_pace_and_dates_it_from_the_start() {
    let replay = Replay::as_recorded(
        DESCRIPTION.to_owned(),
        vec![recorded_at(0), recorded_at(100), recorded_at(200)],
    );
    let before = SystemTime::now();
    let started = Instant::now();
    let times = opened(&replay, usize::MAX);
    let received: Vec<SystemTime> = (0_u8..3)
        .map(|_| times.recv_timeout(PATIENCE).expect("a datagram plays"))
        .collect();
    let took = started.elapsed();
    let first = *received.first().expect("a first datagram");
    let offsets: Vec<Duration> = received
        .iter()
        .map(|time| time.duration_since(first).expect("a later time"))
        .collect();
    assert_eq!(
        offsets,
        [
            Duration::ZERO,
            Duration::from_millis(100),
            Duration::from_millis(200)
        ]
    );
    assert!(first >= before, "the replay dates its datagrams from now");
    assert!(
        took >= Duration::from_millis(200),
        "the replay took {took:?}"
    );
}

#[test]
fn a_run_opened_later_skips_what_it_missed_and_keeps_the_first_runs_clock() {
    let replay = Replay::as_recorded(
        DESCRIPTION.to_owned(),
        vec![recorded_at(0), recorded_at(300)],
    );
    let first_run = opened(&replay, 1);
    let first = first_run
        .recv_timeout(PATIENCE)
        .expect("the first datagram plays");
    thread::sleep(Duration::from_millis(150));
    let second_run = opened(&replay, usize::MAX);
    let next = second_run
        .recv_timeout(PATIENCE)
        .expect("the second datagram plays");
    assert_eq!(
        next.duration_since(first).ok(),
        Some(Duration::from_millis(300))
    );
}
