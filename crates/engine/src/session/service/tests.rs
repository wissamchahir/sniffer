use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant, SystemTime};

use super::super::clock::TICK;
use super::{EveryAddressUnlisted, SessionService};
use crate::VariantArray as _;
use crate::adapter::{CaptureAdapter, Origin};
use crate::block::Subnet;
use crate::capture::Observation;
use crate::capturing::{Closing, Feed, PauseAnswer, ResumeAnswer, Run, RunNumber};
use crate::datagram::{AddressReading, Datagram, Direction, Ports, Unread};
use crate::lock::Recovered as _;
use crate::service::Sink;
use crate::service::{Changes, Handle, MAILBOX_CEILING, Waited, start};
use crate::session::numbers::tests::{REPORT, report_with};
use crate::session::{Kind, Numbers, Owner, Owners, Phase, Session, State};
use crate::sniffer::Sniffer;
use crate::storage::Event as StorageEvent;
use crate::test_support::{ManualClock, Opening, TestCapture, wi_fi};
use crate::test_support::{Scratch, THIS_COMPUTER, TestEngine, WI_FI_DESCRIPTION, WI_FI_ID};
use crate::test_support::{after, after_epoch};
use crate::test_support::{has_started, until};

const PLAYER: Ipv4Addr = Ipv4Addr::new(81, 12, 40, 7);
const OTHER: Ipv4Addr = Ipv4Addr::new(86, 4, 11, 200);

#[derive(Debug)]
struct Companies;

impl Owners for Companies {
    fn owner(&self, _address: IpAddr) -> Owner {
        Owner::Company
    }
}

struct Running {
    handle: Handle<SessionService>,
    feed: Sink<Feed>,
    clock: ManualClock,
}

impl Running {
    fn new(numbers: Numbers) -> Self {
        let clock = ManualClock::default();
        let changes = Changes::with_clock(clock.clock());
        let (sinks, sink) = mpsc::channel();
        let handle = start(
            Session::new(numbers),
            &changes,
            move |publisher, mailbox| {
                drop(sinks.send(mailbox.sink(|feed| vec![feed])));
                SessionService::new(
                    publisher,
                    Arc::new(EveryAddressUnlisted),
                    Sink::new(|_: StorageEvent| true),
                )
            },
        )
        .expect("the session service starts");
        let feed = sink.recv().expect("a feed sink");
        Self {
            handle,
            feed,
            clock,
        }
    }

    fn send(&self, feed: Feed) {
        assert!(self.feed.has_delivered(feed));
        assert!(self.handle.has_flushed());
    }

    fn packet(&self, remote: Ipv4Addr, time: SystemTime) {
        for &direction in Direction::VARIANTS {
            self.send(Feed::Datagram(Datagram {
                ports: Ports {
                    local: 3072,
                    remote: 3072,
                },
                direction,
                bytes: 60,
                time,
                ..Datagram::sample(remote.into())
            }));
        }
    }

    fn wall(&self) -> SystemTime {
        self.clock.clock().now().wall
    }

    fn instant(&self) -> Instant {
        self.clock.clock().now().instant
    }

    fn phase(&self) -> Phase {
        self.handle.read(Session::phase)
    }

    fn state(&self, address: Ipv4Addr) -> Option<State> {
        self.handle.read(|session| state_of(session, address))
    }

    fn received(&self, address: Ipv4Addr) -> u64 {
        self.handle.read(|session| {
            session
                .peer(address.into())
                .map_or(0, |peer| peer.latest.received.packets)
        })
    }

    fn next_change(&self) -> Option<SystemTime> {
        self.handle.read(Session::next_change)
    }

    fn next_wake(&self) -> Option<Instant> {
        self.handle.read(Session::next_wake)
    }
}

#[derive(Debug)]
struct Gate {
    visits: AtomicUsize,
    held_at: usize,
    release: Mutex<Option<mpsc::Receiver<()>>>,
}

impl Gate {
    fn new(held_at: usize) -> (Self, mpsc::Sender<()>) {
        let (sender, receiver) = mpsc::channel();
        (
            Self {
                visits: AtomicUsize::new(0),
                held_at,
                release: Mutex::new(Some(receiver)),
            },
            sender,
        )
    }
}

impl Owners for Gate {
    fn owner(&self, _address: IpAddr) -> Owner {
        let visit = self.visits.fetch_add(1, Ordering::AcqRel).saturating_add(1);
        if visit == self.held_at
            && let Some(release) = self.release.lock().recovered().take()
        {
            release.recv().unwrap_or_default();
        }
        Owner::Unlisted
    }
}

fn computer() -> TestCapture {
    let time = SystemTime::now();
    let packets = move |remote: Ipv4Addr| {
        Direction::VARIANTS
            .iter()
            .map(|&direction| {
                Observation::Datagram(Datagram {
                    remote: IpAddr::V4(remote),
                    reading: AddressReading::Ipv4Header,
                    local: THIS_COMPUTER.into(),
                    sender_hardware: None,
                    local_hardware: None,
                    ports: Ports {
                        local: 6672,
                        remote: 61_456,
                    },
                    direction,
                    bytes: 60,
                    header: None,
                    time,
                })
            })
            .collect::<Vec<_>>()
    };
    TestCapture::with(
        vec![wi_fi()],
        Opening::Replays {
            first: packets(PLAYER).into_iter().chain(packets(OTHER)).collect(),
            later: packets(PLAYER),
        },
    )
}

fn on_demand() -> TestCapture {
    TestCapture {
        is_watching: false,
        ..TestCapture::opened()
    }
}

fn packet(remote: Ipv4Addr, direction: Direction, bytes: u16) -> Observation {
    Observation::Datagram(heard(remote, direction, bytes))
}

fn heard(remote: Ipv4Addr, direction: Direction, bytes: u16) -> Datagram {
    Datagram {
        ports: Ports {
            local: 3072,
            remote: 3072,
        },
        direction,
        bytes,
        time: SystemTime::now(),
        ..Datagram::sample(remote.into())
    }
}

fn milliseconds(time: SystemTime) -> SystemTime {
    let since = time
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default();
    after_epoch(Duration::from_millis(
        u64::try_from(since.as_millis()).unwrap_or(u64::MAX),
    ))
}

fn report(changes: &[(&str, &str)]) -> Numbers {
    let mut report = report_with(changes[0].0, Some(changes[0].1));
    for (number, line) in &changes[1..] {
        let prefix = format!("- {number}: ");
        report = report
            .lines()
            .map(|text| {
                if text.starts_with(&prefix) {
                    format!("{prefix}{line}")
                } else {
                    text.to_owned()
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
    }
    Numbers::read(&report).expect("the report reads")
}

fn quick() -> Numbers {
    report(&[
        ("Quiet after", "0.05 s, from 3 gaps, of a test, quick"),
        ("Left after", "0.3 s, from 3 gaps, of a test, quick"),
        (
            "Packets to show",
            "1 packets, from 3 peers, of a test, quick",
        ),
        ("Stream gap", "0.02 s, from 3 gaps, of a test, quick"),
        ("Stream lasts", "0.05 s, from 3 gaps, of a test, quick"),
        ("Together within", "0.05 s, from 3 gaps, of a test, quick"),
        ("Together count", "2 peers, from 3 gaps, of a test, quick"),
    ])
}

fn slow() -> Numbers {
    let quick = quick();
    let slow = report(&[
        ("Quiet after", "0.05 s, from 3 gaps, of a test, quick"),
        (
            "Left after",
            "3 s, from 3 gaps, of a test, slow enough to time a wake",
        ),
        (
            "Packets to show",
            "1 packets, from 3 peers, of a test, quick",
        ),
        ("Stream gap", "0.02 s, from 3 gaps, of a test, quick"),
        ("Stream lasts", "0.05 s, from 3 gaps, of a test, quick"),
        ("Together within", "0.05 s, from 3 gaps, of a test, quick"),
        ("Together count", "2 peers, from 3 gaps, of a test, quick"),
        ("Voice smallest", "not measured, a test"),
        ("Voice largest", "not measured, a test"),
        ("Relaying above", "not measured, a test"),
    ]);
    assert_eq!(slow.quiet_after(), quick.quiet_after());
    slow
}

fn has_seen(sniffer: &Sniffer, is_done: impl Fn(&Session) -> bool) -> bool {
    let session = sniffer.session_handle().expect("a session service");
    until(&sniffer, || session.read(&is_done))
}

fn peer(session: &Session) -> Option<(Kind, State)> {
    session
        .peer(PLAYER.into())
        .map(|peer| (peer.kind, peer.state))
}

fn assembled(computer: &TestCapture, numbers: Numbers, clock: &ManualClock) -> Sniffer {
    let sniffer = TestEngine::default()
        .capturing(computer.clone())
        .with_session(numbers, EveryAddressUnlisted)
        .on(clock)
        .build()
        .expect("the services start");
    assert!(has_started(&sniffer));
    sniffer
}

fn has_woken(handle: &Handle<SessionService>, clock: &ManualClock) -> bool {
    let Some(wake) = handle.read(Session::next_wake) else {
        return false;
    };
    clock.advance(wake.saturating_duration_since(clock.now().instant));
    assert!(handle.has_flushed() && handle.has_flushed());
    assert_ne!(
        handle.read(Session::next_wake),
        Some(wake),
        "a wake changed nothing"
    );
    true
}

fn has_woken_until(
    sniffer: &Sniffer,
    clock: &ManualClock,
    is_done: impl Fn(&Session) -> bool,
) -> bool {
    let session = sniffer.session_handle().expect("a session service");
    assert!(session.has_flushed());
    while !session.read(&is_done) {
        if !has_woken(session, clock) {
            return false;
        }
    }
    true
}

fn states_woken_through(
    handle: &Handle<SessionService>,
    clock: &ManualClock,
    address: Ipv4Addr,
) -> Vec<State> {
    let mut states = Vec::new();
    assert!(handle.has_flushed());
    loop {
        if let Some(state) = handle.read(|session| state_of(session, address))
            && states.last() != Some(&state)
        {
            states.push(state);
        }
        if !has_woken(handle, clock) {
            return states;
        }
    }
}

#[test]
fn starts_with_the_capture_and_sees_its_first_run() {
    let computer = computer();
    let sniffer = TestEngine::default()
        .capturing(computer)
        .with_session(quick(), EveryAddressUnlisted)
        .build()
        .expect("the services start");
    let session = sniffer
        .session_handle()
        .expect("the session starts with the others");
    assert_eq!(session.read(Session::phase), Phase::Idle);
    assert!(has_started(&sniffer));
    assert!(has_seen(&sniffer, |current| current.phase() == Phase::Live));
    assert!(has_seen(&sniffer, |current| current
        .peer(PLAYER.into())
        .is_some()));
}

fn state_of(session: &Session, address: Ipv4Addr) -> Option<State> {
    session.peer(address.into()).map(|peer| peer.state)
}

#[test]
fn follows_the_capture_feed_and_wakes_for_each_timer() {
    let clock = ManualClock::default();
    let computer = computer();
    let sniffer = assembled(&computer, quick(), &clock);
    let session = sniffer.session_handle().expect("a session service");
    assert!(has_seen(&sniffer, |current| peer(current)
        == Some((Kind::Player, State::Active))
        && state_of(current, OTHER).is_some()));
    assert_eq!(
        states_woken_through(session, &clock, PLAYER),
        [State::Active, State::Quiet, State::Left]
    );
    assert_eq!(
        session.read(|read_session| state_of(read_session, OTHER)),
        Some(State::Left)
    );
    computer.unplug();
    assert!(has_seen(&sniffer, |current| current.phase() == Phase::Paused));
    assert_eq!(
        session.read(|read_session| state_of(read_session, OTHER)),
        Some(State::Left)
    );
    computer.plug();
    assert!(has_seen(&sniffer, |current| current.phase() == Phase::Live
        && state_of(current, PLAYER) == Some(State::Active)));
    assert_eq!(
        session.read(|read_session| state_of(read_session, OTHER)),
        Some(State::Left)
    );
    assert!(sniffer.stop_capture());
    assert!(has_seen(&sniffer, |current| current.phase() == Phase::Closed));
}

#[test]
fn never_mixes_the_packet_clock_with_the_wall_clock() {
    let numbers = Numbers::read(REPORT).expect("the report reads");
    let quiet = numbers.quiet_after().amount();
    let running = Running::new(numbers);
    let ahead = running.wall() + Duration::from_secs(60);
    running.send(Feed::Started(run(1)));
    running.packet(PLAYER, ahead);
    running.packet(OTHER, ahead);
    assert_eq!(running.state(OTHER), Some(State::Active));
    assert_eq!(running.next_change(), Some(ahead + quiet + TICK));
    running.send(Feed::Paused(Closing {
        run: RunNumber::of(1),
        statistics: None,
    }));
    assert_eq!(running.phase(), Phase::Paused);
    running.send(Feed::Resumed(run(2)));
    running.packet(PLAYER, ahead);
    assert_eq!(running.phase(), Phase::Live);
    assert_eq!(running.received(PLAYER), 2);
    assert_eq!(running.state(OTHER), Some(State::Active));
    let quick_numbers = quick();
    let quick_quiet = quick_numbers.quiet_after().amount();
    let behind = Running::new(quick_numbers);
    let at = behind.wall() - Duration::from_secs(2);
    behind.send(Feed::Started(run(1)));
    behind.packet(PLAYER, at);
    behind.packet(OTHER, at);
    assert_eq!(behind.state(OTHER), Some(State::Active));
    assert_eq!(behind.next_change(), Some(at + quick_quiet + TICK));
}

#[test]
fn starts_each_run_on_its_own_packet_clock() {
    let numbers = Numbers::read(REPORT).expect("the report reads");
    let quiet = numbers.quiet_after().amount();
    let running = Running::new(numbers);
    let first = running.wall() + Duration::from_secs(60);
    running.send(Feed::Started(run(1)));
    running.packet(PLAYER, first);
    running.packet(OTHER, first);
    assert_eq!(running.state(OTHER), Some(State::Active));
    running.send(Feed::Paused(Closing {
        run: RunNumber::of(1),
        statistics: None,
    }));
    assert_eq!(running.phase(), Phase::Paused);
    running.send(Feed::Resumed(run(2)));
    running.packet(PLAYER, running.wall());
    assert_eq!(running.phase(), Phase::Live);
    assert_eq!(running.received(PLAYER), 2);
    assert_eq!(running.state(OTHER), Some(State::Active));
    assert_eq!(running.next_change(), Some(first + quiet + TICK));
}

fn run(number: u64) -> Run {
    Run {
        number: RunNumber::of(number),
        adapter: CaptureAdapter {
            name: WI_FI_ID.to_owned(),
            description: WI_FI_DESCRIPTION.to_owned(),
            network: Subnet::new(THIS_COMPUTER, 24).expect("a network"),
            origin: Origin::ThisComputer,
        },
    }
}

#[test]
fn a_resume_with_no_packet_ages_a_peer_to_left() {
    let running = Running::new(quick());
    running.send(Feed::Started(run(1)));
    assert_eq!(running.phase(), Phase::Live);
    running.send(Feed::Datagram(Datagram {
        time: running.wall(),
        ..heard(PLAYER, Direction::Received, 60)
    }));
    assert_eq!(running.state(PLAYER), Some(State::Active));
    running.send(Feed::Paused(Closing {
        run: RunNumber::of(1),
        statistics: None,
    }));
    assert_eq!(running.phase(), Phase::Paused);
    running.send(Feed::Resumed(run(2)));
    running
        .next_change()
        .expect("a live session has a next change");
    assert_eq!(
        states_woken_through(&running.handle, &running.clock, PLAYER).last(),
        Some(&State::Left)
    );
    assert_eq!(running.handle.stop(), Ok(()));
}

#[test]
fn keeps_time_by_the_newest_packet_of_the_run() {
    let numbers = slow();
    let quiet = numbers.quiet_after().amount();
    let running = Running::new(numbers);
    let first = running.wall();
    running.send(Feed::Started(run(1)));
    running.packet(PLAYER, first);
    assert_eq!(running.next_change(), Some(first + quiet + TICK));
    let newest = first + Duration::from_secs(2);
    running.packet(OTHER, newest);
    assert_eq!(running.state(PLAYER), Some(State::Quiet));
    assert_eq!(running.next_change(), Some(newest + quiet + TICK));
    assert_eq!(running.next_wake(), Some(running.instant() + quiet + TICK));
}

#[test]
fn keeps_time_by_when_a_packet_time_first_arrived() {
    let numbers = Numbers::read(REPORT).expect("the report reads");
    let quiet = numbers.quiet_after().amount();
    let running = Running::new(numbers);
    let first = running.wall();
    running.send(Feed::Started(run(1)));
    running.packet(PLAYER, first);
    let newest = first + Duration::from_secs(2);
    running.packet(OTHER, newest);
    running.packet(OTHER, first);
    let deadline = first + quiet + TICK;
    assert_eq!(running.next_change(), Some(deadline));
    assert_eq!(
        running.next_wake(),
        Some(running.instant() + deadline.duration_since(newest).unwrap_or_default())
    );
}

#[test]
fn wakes_on_time_after_a_packet_stamped_out_of_order() {
    let numbers = quick();
    let quiet = numbers.quiet_after().amount();
    let running = Running::new(numbers);
    let first = running.wall();
    running.send(Feed::Started(run(1)));
    running.packet(PLAYER, first);
    let earlier = running.next_wake().expect("a peer is ageing");
    running.packet(OTHER, first - Duration::from_secs(2));
    assert_eq!(running.next_change(), Some(first + quiet + TICK));
    assert_eq!(running.next_wake(), Some(earlier));
}

#[test]
fn gives_the_session_and_each_sighting_the_owner_it_was_given() {
    let computer = computer();
    let sniffer = TestEngine::default()
        .capturing(computer)
        .with_session(quick(), Companies)
        .build()
        .expect("the services start");
    assert!(has_started(&sniffer));
    assert!(has_seen(&sniffer, |session| peer(session)
        .is_some_and(|(kind, _)| kind == Kind::Service)));
    let owners: Vec<Owner> = sniffer
        .sightings_of(&[PLAYER.into()])
        .rows
        .iter()
        .map(|sighting| sighting.owner)
        .collect();
    assert_eq!(owners, [Owner::Company]);
}

#[test]
fn a_pause_by_you_keeps_a_peer_in_one_join_and_history() {
    let scratch = Scratch::new();
    let computer = on_demand();
    let sniffer = TestEngine::default()
        .capturing(computer.clone())
        .keeping(&scratch)
        .with_session(slow(), EveryAddressUnlisted)
        .build()
        .expect("the services start");
    assert!(has_started(&sniffer));
    assert!(until(&sniffer, || computer.open_count() > 0));
    for &direction in Direction::VARIANTS {
        assert!(computer.has_delivered_to_latest(packet(PLAYER, direction, 60)));
    }
    assert!(has_seen(&sniffer, |session| peer(session)
        == Some((Kind::Player, State::Active))));
    assert!(matches!(
        sniffer.pause(),
        Waited::Ready(PauseAnswer::Paused(_))
    ));
    assert!(has_seen(&sniffer, |session| session.phase()
        == Phase::Paused
        && state_of(session, PLAYER) == Some(State::Paused)));
    assert!(matches!(
        sniffer.resume(),
        Waited::Ready(ResumeAnswer::Resumed(_))
    ));
    assert!(has_seen(&sniffer, |session| session.phase() == Phase::Live
        && state_of(session, PLAYER) == Some(State::Active)));
    assert!(computer.has_delivered_to_latest(packet(PLAYER, Direction::Received, 60)));
    assert!(has_seen(&sniffer, |session| session
        .peer(PLAYER.into())
        .is_some_and(
            |peer| peer.times.rejoins == 0 && peer.earlier.is_empty()
        )));
    let found = Mutex::new(None);
    assert!(until(&sniffer, || {
        let mut locked_found = found.lock().recovered();
        *locked_found = sniffer.history(PLAYER.into()).expect("history answers");
        locked_found.as_ref().is_some_and(|present_found| {
            present_found.summary.join_count == 1 && present_found.joins.len() == 1
        })
    }));
    assert_eq!(sniffer.stop(), Ok(()));
}

#[test]
fn a_peer_that_leaves_and_comes_back_is_one_rejoin_in_history() {
    let scratch = Scratch::new();
    let clock = ManualClock::default();
    let computer = on_demand();
    let sniffer = TestEngine::default()
        .capturing(computer.clone())
        .keeping(&scratch)
        .on(&clock)
        .with_session(quick(), EveryAddressUnlisted)
        .build()
        .expect("the services start");
    assert!(has_started(&sniffer));
    assert!(until(&sniffer, || computer.open_count() > 0));
    assert!(computer.has_delivered_to_latest(packet(PLAYER, Direction::Sent, 60)));
    assert!(computer.has_delivered_to_latest(packet(PLAYER, Direction::Received, 60)));
    assert!(has_seen(&sniffer, |session| peer(session)
        == Some((Kind::Player, State::Active))));
    assert!(has_woken_until(&sniffer, &clock, |session| peer(session)
        == Some((Kind::Player, State::Left))));
    assert!(computer.has_delivered_to_latest(packet(PLAYER, Direction::Received, 60)));
    assert!(has_seen(&sniffer, |session| session
        .peer(PLAYER.into())
        .is_some_and(|peer| peer.times.rejoins == 1)));
    let found = Mutex::new(None);
    assert!(until(&sniffer, || {
        let mut locked_found = found.lock().recovered();
        *locked_found = sniffer.history(PLAYER.into()).expect("history answers");
        locked_found
            .as_ref()
            .is_some_and(|present_found| present_found.summary.join_count == 2)
    }));
    let final_found = found
        .into_inner()
        .recovered()
        .expect("the peer is in history");
    assert_eq!(
        (
            final_found.summary.sniffs,
            final_found.summary.join_count,
            final_found.summary.rejoins()
        ),
        (1, 2, 1)
    );
    assert_eq!(sniffer.stop(), Ok(()));
}

#[test]
fn a_rejoin_reaches_history_before_the_packets_after_it() {
    let scratch = Scratch::new();
    let clock = ManualClock::default();
    let computer = on_demand();
    let (owners, release) = Gate::new(3);
    let sniffer = TestEngine::default()
        .capturing(computer.clone())
        .keeping(&scratch)
        .on(&clock)
        .with_session(quick(), owners)
        .build()
        .expect("the services start");
    assert!(has_started(&sniffer));
    assert!(until(&sniffer, || computer.open_count() > 0));
    let opening = [
        heard(PLAYER, Direction::Sent, 60),
        heard(PLAYER, Direction::Received, 60),
    ];
    for datagram in opening {
        assert!(computer.has_delivered_to_latest(Observation::Datagram(datagram)));
    }
    assert!(has_seen(&sniffer, |session| peer(session)
        == Some((Kind::Player, State::Active))));
    assert!(has_woken_until(&sniffer, &clock, |session| peer(session)
        == Some((Kind::Player, State::Left))));
    let returning = heard(PLAYER, Direction::Received, 60);
    let later = heard(PLAYER, Direction::Received, 60);
    assert!(computer.has_delivered_to_latest(Observation::Datagram(returning)));
    assert!(computer.has_delivered_to_latest(Observation::Datagram(later)));
    assert!(computer.has_delivered_to_latest(Observation::Unread(Unread::Ipv6)));
    assert!(until(&sniffer, || sniffer.capture().unread_ipv6 == 1));
    assert_eq!(release.send(()), Ok(()));
    assert!(has_seen(&sniffer, |session| session
        .peer(PLAYER.into())
        .is_some_and(|peer| peer.times.rejoins == 1)));
    let found = Mutex::new(None);
    assert!(until(&sniffer, || {
        let mut locked_found = found.lock().recovered();
        *locked_found = sniffer.history(PLAYER.into()).expect("history answers");
        locked_found.as_ref().is_some_and(|present_found| {
            present_found.summary.join_count == 2
                && present_found
                    .joins
                    .last()
                    .is_some_and(|join| join.received.packets == 2)
        })
    }));
    let final_found = found
        .into_inner()
        .recovered()
        .expect("the peer is in history");
    assert_eq!(
        (
            final_found.summary.sniffs,
            final_found.summary.join_count,
            final_found.summary.rejoins()
        ),
        (1, 2, 1)
    );
    let joins: Vec<(SystemTime, SystemTime, u64, u64)> = final_found
        .joins
        .iter()
        .map(|join| {
            (
                join.first,
                join.last,
                join.sent.packets,
                join.received.packets,
            )
        })
        .collect();
    assert_eq!(
        joins,
        [
            (
                milliseconds(opening[0].time),
                milliseconds(opening[1].time),
                1,
                1,
            ),
            (milliseconds(returning.time), milliseconds(later.time), 0, 2,),
        ]
    );
    assert!(joins[0].1 <= joins[1].0);
    assert_eq!(sniffer.stop(), Ok(()));
}

#[test]
fn keeps_up_with_a_burst_while_many_peers_are_known() {
    const PEERS: u32 = 20_000;
    const FIRST_HOST: u32 = 0x5100_0000;
    let burst =
        u32::try_from(MAILBOX_CEILING - 1).expect("the mailbox ceiling fits a packet count");
    let numbers = REPORT;
    let mut initial = Session::new(Numbers::read(numbers).expect("the report reads"));
    initial.start();
    for host in 0..PEERS {
        initial.has_rejoined(
            Datagram {
                ports: Ports {
                    local: 6672,
                    remote: 6672,
                },
                direction: Direction::Sent,
                bytes: 60,
                time: after_epoch(Duration::from_secs(1)),
                ..Datagram::sample(Ipv4Addr::from(FIRST_HOST.wrapping_add(host)).into())
            },
            Owner::Unlisted,
            Instant::now(),
        );
    }
    let changes = Changes::default();
    let (sinks, sink) = mpsc::channel();
    let handle = start(initial, &changes, move |publisher, mailbox| {
        drop(sinks.send(mailbox.sink(|datagram| vec![Feed::Datagram(datagram)])));
        SessionService::new(
            publisher,
            Arc::new(EveryAddressUnlisted),
            Sink::new(|_: StorageEvent| true),
        )
    })
    .expect("the service starts");
    let received_sink = sink.recv().expect("a sink");
    let last = Ipv4Addr::from(FIRST_HOST.wrapping_add((burst - 1) % PEERS));
    let expected = burst.div_ceil(PEERS);
    for count in 0..burst {
        let datagram = Datagram {
            ports: Ports {
                local: 6672,
                remote: 6672,
            },
            direction: Direction::Received,
            bytes: 60,
            time: after(
                after_epoch(Duration::from_secs(1)),
                Duration::from_millis(u64::from(count / 1_000)),
            ),
            ..Datagram::sample(Ipv4Addr::from(FIRST_HOST.wrapping_add(count % PEERS)).into())
        };
        assert!(received_sink.has_delivered(datagram));
    }
    assert!(
        until(&changes, || handle.backlog() == 0
            && handle.left_behind() == 0
            && handle.read(|session| session
                .peer(last.into())
                .is_some_and(
                    |peer| peer.latest.received.packets == u64::from(expected)
                ))),
        "the session did not drain its burst"
    );
    assert_eq!(handle.stop(), Ok(()));
}
