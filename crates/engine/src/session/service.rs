use std::convert::Infallible;
use std::net::IpAddr;
use std::time::{Instant, SystemTime};

use super::{Owner, Owners, Session};
use crate::capturing::Feed;
use crate::service::{Moment, Publisher, Service, Sink};
use crate::storage::Event as StorageEvent;

pub struct EveryAddressUnlisted;

impl Owners for EveryAddressUnlisted {
    fn owner(&self, _address: IpAddr) -> Owner {
        Owner::Unlisted
    }
}

pub struct SessionService {
    session: Publisher<Session>,
    owners: Box<dyn Owners>,
    history: Sink<StorageEvent>,
}

impl SessionService {
    #[must_use]
    pub fn new(
        session: Publisher<Session>,
        owners: Box<dyn Owners>,
        history: Sink<StorageEvent>,
    ) -> Self {
        Self {
            session,
            owners,
            history,
        }
    }

    fn moment(&self, now: Moment) -> Option<SystemTime> {
        self.session.read(|session| session.time_at(now.instant))
    }
}

impl Service for SessionService {
    type Command = Infallible;
    type Event = Feed;
    type State = Session;

    const THREAD: &str = "session";

    fn command(&mut self, command: Infallible, _now: Moment) {
        match command {}
    }

    fn event(&mut self, feed: Feed, now: Moment) {
        let at = self.moment(now).unwrap_or(now.wall);
        if let Some(lifecycle) = feed.run_lifecycle() {
            self.session.update(|session| {
                session.apply(lifecycle, at, now.instant);
                session.saw_feed();
            });
        }
        match feed {
            Feed::Started(run) => {
                self.history
                    .has_delivered(StorageEvent::Feed(Feed::Started(run)));
            }
            Feed::Resumed(run) => {
                self.history
                    .has_delivered(StorageEvent::Feed(Feed::Resumed(run)));
            }
            Feed::Datagram(datagram) => {
                let owner = self.owners.owner(datagram.remote);
                let is_join_start = self.session.update(|session| {
                    let is_join_start = session.has_rejoined(datagram, owner, now.instant);
                    session.saw_feed();
                    is_join_start
                });
                self.history.has_delivered(StorageEvent::Datagram {
                    datagram,
                    is_join_start,
                });
            }
            Feed::Paused(run) => {
                self.history
                    .has_delivered(StorageEvent::Feed(Feed::Paused(run)));
            }
            Feed::Closed(run) => {
                self.history
                    .has_delivered(StorageEvent::Feed(Feed::Closed(run)));
            }
        }
    }

    fn due(&self, _now: Moment) -> Option<Instant> {
        self.session.read(Session::next_wake)
    }

    fn wake(&mut self, now: Moment) {
        let moment = self.moment(now);
        self.session
            .update(|session| moment.into_iter().for_each(|at| session.advance(at)));
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, PoisonError, mpsc};
    use std::time::{Duration, Instant, SystemTime};

    use super::super::clock::TICK;
    use super::{EveryAddressUnlisted, SessionService};
    use crate::adapter::{Adapter, CaptureAdapter, ListFailure, Origin};
    use crate::block::AddressBlock;
    use crate::capture::{CaptureEvent, Unopened};
    use crate::capturing::{CaptureSystem, Closing, Command, Feed, Run, RunNumber};
    use crate::datagram::{AddressReading, Datagram, Direction, Ports, Unread};
    use crate::lookups::service::tests::ManualClock;
    use crate::message::Message;
    use crate::npcap::{Npcap, NpcapProblem};
    use crate::service::Sink;
    use crate::service::{Changes, Handle, MAILBOX_CEILING, start};
    use crate::session::numbers::tests::report_with;
    use crate::session::{Kind, Numbers, Owner, Owners, Phase, Session, State};
    use crate::sniffer::Sniffer;
    use crate::special::Registry;
    use crate::storage::{Command as StorageCommand, Event as StorageEvent, Query, ask};
    use crate::test_support::until;
    use crate::test_support::{Scratch, THIS_COMPUTER, TestEngine, WI_FI_DESCRIPTION, WI_FI_ID};

    const PLAYER: Ipv4Addr = Ipv4Addr::new(81, 12, 40, 7);
    const OTHER: Ipv4Addr = Ipv4Addr::new(86, 4, 11, 200);
    const PATIENCE: Duration = crate::test_support::PATIENCE;

    #[derive(Clone, Default)]
    struct Computer {
        is_present: Arc<AtomicBool>,
        changes: Arc<Mutex<Option<Sink<()>>>>,
        opened: Arc<AtomicUsize>,
    }

    impl Computer {
        fn plug(&self) {
            self.set_presence(true);
        }

        fn unplug(&self) {
            self.set_presence(false);
        }

        fn set_presence(&self, is_present: bool) {
            self.is_present.store(is_present, Ordering::Release);
            if let Some(changes) = self
                .changes
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .as_ref()
            {
                changes.has_delivered(());
            }
        }
    }

    impl CaptureSystem for Computer {
        fn detect_npcap(&self) -> Result<Npcap, NpcapProblem> {
            Ok(crate::test_support::standard())
        }

        fn list_adapters(&self) -> Result<Vec<Adapter>, ListFailure> {
            let adapter = crate::test_support::wi_fi();
            Ok(self
                .is_present
                .load(Ordering::Acquire)
                .then_some(adapter)
                .into_iter()
                .collect())
        }

        fn internet_address(&self) -> Option<IpAddr> {
            Some(IpAddr::V4(THIS_COMPUTER))
        }

        fn watch_addresses(
            &self,
            changes: Sink<()>,
            _failures: Sink<Message>,
        ) -> Option<Box<dyn Send>> {
            *self.changes.lock().unwrap_or_else(PoisonError::into_inner) = Some(changes);
            Some(Box::new(()))
        }

        fn open(
            &self,
            _adapter: &CaptureAdapter,
            events: Sink<CaptureEvent>,
            _special: Arc<Registry>,
        ) -> Result<(), Unopened> {
            let is_first = self.opened.fetch_add(1, Ordering::AcqRel) == 0;
            let time = SystemTime::now();
            let packets = move |remote: Ipv4Addr, time: SystemTime| {
                [Direction::Sent, Direction::Received].map(|direction| {
                    CaptureEvent::Datagram(Datagram {
                        remote: IpAddr::V4(remote),
                        reading: AddressReading::Ipv4Header,
                        local: THIS_COMPUTER.into(),
                        hardware: None,
                        local_hardware: None,
                        ports: Ports {
                            local: 6672,
                            remote: 6672,
                        },
                        direction,
                        bytes: 60,
                        time,
                    })
                })
            };
            for packet in packets(PLAYER, time) {
                events.has_delivered(packet);
            }
            if is_first {
                for packet in packets(OTHER, time) {
                    events.has_delivered(packet);
                }
            }
            Ok(())
        }
    }

    #[derive(Clone, Default)]
    struct OnDemand {
        events: Arc<Mutex<Option<Sink<CaptureEvent>>>>,
    }

    impl OnDemand {
        fn is_open(&self) -> bool {
            self.events
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_some()
        }

        fn has_delivered(&self, event: CaptureEvent) -> bool {
            self.events
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .as_ref()
                .is_some_and(|events| events.has_delivered(event))
        }
    }

    impl CaptureSystem for OnDemand {
        fn detect_npcap(&self) -> Result<Npcap, NpcapProblem> {
            Ok(crate::test_support::standard())
        }

        fn list_adapters(&self) -> Result<Vec<Adapter>, ListFailure> {
            Ok(vec![crate::test_support::wi_fi()])
        }

        fn internet_address(&self) -> Option<IpAddr> {
            Some(IpAddr::V4(THIS_COMPUTER))
        }

        fn watch_addresses(
            &self,
            _changes: Sink<()>,
            _failures: Sink<Message>,
        ) -> Option<Box<dyn Send>> {
            None
        }

        fn open(
            &self,
            _adapter: &CaptureAdapter,
            events: Sink<CaptureEvent>,
            _special: Arc<Registry>,
        ) -> Result<(), Unopened> {
            *self.events.lock().unwrap_or_else(PoisonError::into_inner) = Some(events);
            Ok(())
        }
    }

    fn packet(remote: Ipv4Addr, direction: Direction, bytes: u16) -> CaptureEvent {
        CaptureEvent::Datagram(heard(remote, direction, bytes))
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
        SystemTime::UNIX_EPOCH
            + Duration::from_millis(u64::try_from(since.as_millis()).unwrap_or(u64::MAX))
    }

    struct Companies;

    impl Owners for Companies {
        fn owner(&self, _address: IpAddr) -> Owner {
            Owner::Company
        }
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
        until(sniffer.changes_handle(), PATIENCE, || {
            session.read(&is_done)
        })
    }

    fn peer(session: &Session) -> Option<(Kind, State)> {
        session
            .peer(PLAYER.into())
            .map(|peer| (peer.kind, peer.state))
    }

    fn assembled(computer: &Computer, numbers: Numbers) -> Sniffer {
        computer.is_present.store(true, Ordering::Release);
        let sniffer = TestEngine::new(Arc::new(crate::lists::tests::Computer::offline()))
            .capturing(computer.clone())
            .with_session(numbers, EveryAddressUnlisted)
            .build()
            .expect("the services start");
        assert!(sniffer.capture_handle().has_sent(Command::start()));
        sniffer
    }

    #[test]
    fn starts_with_the_capture_and_sees_its_first_run() {
        let computer = Computer::default();
        computer.is_present.store(true, Ordering::Release);
        let sniffer = TestEngine::new(Arc::new(crate::lists::tests::Computer::offline()))
            .capturing(computer)
            .with_session(quick(), EveryAddressUnlisted)
            .build()
            .expect("the services start");
        let session = sniffer
            .session_handle()
            .expect("the session starts with the others");
        assert_eq!(session.read(Session::phase), Phase::Idle);
        assert!(sniffer.capture_handle().has_sent(Command::start()));
        assert!(has_seen(&sniffer, |session| session.phase() == Phase::Live));
        assert!(has_seen(&sniffer, |session| session
            .peer(PLAYER.into())
            .is_some()));
    }

    fn state_of(session: &Session, address: Ipv4Addr) -> Option<State> {
        session.peer(address.into()).map(|peer| peer.state)
    }

    #[test]
    fn follows_the_capture_feed_and_wakes_for_each_timer() {
        let computer = Computer::default();
        let sniffer = assembled(&computer, quick());
        assert!(has_seen(&sniffer, |session| peer(session)
            == Some((Kind::Player, State::Active))));
        assert!(has_seen(&sniffer, |session| peer(session)
            == Some((Kind::Player, State::Quiet))));
        assert!(has_seen(&sniffer, |session| peer(session)
            == Some((Kind::Player, State::Left))));
        computer.unplug();
        assert!(has_seen(&sniffer, |session| session.phase()
            == Phase::Paused
            && state_of(session, OTHER) == Some(State::Left)));
        computer.plug();
        assert!(has_seen(&sniffer, |session| session.phase() == Phase::Live
            && state_of(session, PLAYER) == Some(State::Active)));
        assert!(has_seen(&sniffer, |session| state_of(session, OTHER)
            == Some(State::Left)));
        assert!(sniffer.capture_handle().has_sent(Command::Stop));
        assert!(has_seen(&sniffer, |session| session.phase() == Phase::Closed));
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
                    let _ = sinks.send(mailbox.sink(|feed| feed));
                    super::SessionService::new(
                        publisher,
                        Box::new(EveryAddressUnlisted),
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
            for direction in [Direction::Sent, Direction::Received] {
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

    #[test]
    fn never_mixes_the_packet_clock_with_the_wall_clock() {
        let numbers =
            Numbers::read(crate::session::numbers::tests::REPORT).expect("the report reads");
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
        let numbers = quick();
        let quiet = numbers.quiet_after().amount();
        let behind = Running::new(numbers);
        let at = behind.wall() - Duration::from_secs(2);
        behind.send(Feed::Started(run(1)));
        behind.packet(PLAYER, at);
        behind.packet(OTHER, at);
        assert_eq!(behind.state(OTHER), Some(State::Active));
        assert_eq!(behind.next_change(), Some(at + quiet + TICK));
    }

    #[test]
    fn starts_each_run_on_its_own_packet_clock() {
        let numbers =
            Numbers::read(crate::session::numbers::tests::REPORT).expect("the report reads");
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
                network: AddressBlock::new(THIS_COMPUTER, 24).expect("a network"),
                origin: Origin::ThisComputer,
            },
        }
    }

    #[test]
    fn a_resume_with_no_packet_ages_a_peer_to_left() {
        let initial = Session::new(quick());
        let changes = Changes::default();
        let (sinks, sink) = mpsc::channel();
        let handle = start(initial, &changes, move |publisher, mailbox| {
            let _ = sinks.send(mailbox.sink(|feed| feed));
            super::SessionService::new(
                publisher,
                Box::new(EveryAddressUnlisted),
                Sink::new(|_: StorageEvent| true),
            )
        })
        .expect("the service starts");
        let feed = sink.recv().expect("a feed sink");
        assert!(feed.has_delivered(Feed::Started(run(1))));
        assert!(until(&changes, PATIENCE, || {
            handle.read(|session| session.phase() == Phase::Live)
        }));
        assert!(feed.has_delivered(Feed::Datagram(heard(PLAYER, Direction::Received, 60))));
        assert!(until(&changes, PATIENCE, || {
            handle.read(|session| state_of(session, PLAYER) == Some(State::Active))
        }));
        assert!(feed.has_delivered(Feed::Paused(Closing {
            run: RunNumber::of(1),
            statistics: None,
        })));
        assert!(until(&changes, PATIENCE, || {
            handle.read(|session| session.phase() == Phase::Paused)
        }));
        assert!(feed.has_delivered(Feed::Resumed(run(2))));
        assert!(until(&changes, PATIENCE, || {
            handle.read(|session| session.next_change().is_some())
        }));
        assert!(until(&changes, PATIENCE, || {
            handle.read(|session| state_of(session, PLAYER) == Some(State::Left))
        }));
        assert!(handle.stop().is_ok());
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
        let numbers =
            Numbers::read(crate::session::numbers::tests::REPORT).expect("the report reads");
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
    fn the_clock_tests_never_read_the_wall_clock_or_sleep() {
        let source = include_str!("service.rs");
        let mut mistakes = Vec::new();
        for name in [
            "never_mixes_the_packet_clock_with_the_wall_clock",
            "starts_each_run_on_its_own_packet_clock",
            "keeps_time_by_the_newest_packet_of_the_run",
            "keeps_time_by_when_a_packet_time_first_arrived",
            "wakes_on_time_after_a_packet_stamped_out_of_order",
        ] {
            let declaration = format!("fn {name}(");
            let (_, rest) = source
                .split_once(&declaration)
                .expect("the clock test is declared");
            let (body, _) = rest
                .split_once("\n    }\n")
                .expect("the clock test has an end");
            if body.contains("Instant::now") {
                mistakes.push(format!("{name} reads the wall clock"));
            }
            if body.contains("sleep(") {
                mistakes.push(format!("{name} sleeps"));
            }
            if body.contains("until(") {
                mistakes.push(format!("{name} waits on real time"));
            }
        }
        assert!(mistakes.is_empty(), "{mistakes:?}");
    }

    #[test]
    fn takes_each_address_owner_from_the_lists() {
        let computer = Computer::default();
        computer.is_present.store(true, Ordering::Release);
        let sniffer = TestEngine::new(Arc::new(crate::lists::tests::Computer::offline()))
            .capturing(computer)
            .with_session(quick(), Companies)
            .build()
            .expect("the services start");
        assert!(sniffer.capture_handle().has_sent(Command::start()));
        assert!(has_seen(&sniffer, |session| peer(session)
            .is_some_and(|(kind, _)| kind == Kind::Service)));
    }

    #[test]
    fn a_pause_by_you_keeps_a_peer_in_one_join_and_history() {
        let scratch = Scratch::new();
        let computer = OnDemand::default();
        let sniffer = TestEngine::new(Arc::new(crate::lists::tests::Computer::offline()))
            .capturing(computer.clone())
            .keeping(&scratch)
            .with_session(slow(), EveryAddressUnlisted)
            .build()
            .expect("the services start");
        assert!(sniffer.capture_handle().has_sent(Command::start()));
        assert!(until(sniffer.changes_handle(), PATIENCE, || computer.is_open()));
        for direction in [Direction::Sent, Direction::Received] {
            assert!(computer.has_delivered(packet(PLAYER, direction, 60)));
        }
        assert!(has_seen(&sniffer, |session| peer(session)
            == Some((Kind::Player, State::Active))));
        assert!(sniffer.capture_handle().has_sent(Command::pause()));
        assert!(has_seen(&sniffer, |session| session.phase()
            == Phase::Paused
            && state_of(session, PLAYER) == Some(State::Paused)));
        assert!(sniffer.capture_handle().has_sent(Command::resume()));
        assert!(has_seen(&sniffer, |session| session.phase() == Phase::Live
            && state_of(session, PLAYER) == Some(State::Active)));
        assert!(computer.has_delivered(packet(PLAYER, Direction::Received, 60)));
        assert!(has_seen(&sniffer, |session| session
            .peer(PLAYER.into())
            .is_some_and(
                |peer| peer.rejoins == 0 && peer.earlier.is_empty()
            )));
        let found = Mutex::new(None);
        assert!(until(sniffer.changes_handle(), PATIENCE, || {
            let mut found = found.lock().unwrap_or_else(PoisonError::into_inner);
            *found = ask(sniffer.storage_handle(), |reply| {
                StorageCommand::History(Query::Peer(PLAYER.into()), reply)
            })
            .expect("history answers")
            .pop();
            found
                .as_ref()
                .is_some_and(|found| found.join_count == 1 && found.joins.len() == 1)
        }));
        assert!(sniffer.stop().is_ok());
    }

    #[test]
    fn a_peer_that_leaves_and_comes_back_is_one_rejoin_in_history() {
        let scratch = Scratch::new();
        let computer = OnDemand::default();
        let sniffer = TestEngine::new(Arc::new(crate::lists::tests::Computer::offline()))
            .capturing(computer.clone())
            .keeping(&scratch)
            .with_session(quick(), EveryAddressUnlisted)
            .build()
            .expect("the services start");
        assert!(sniffer.capture_handle().has_sent(Command::start()));
        assert!(until(sniffer.changes_handle(), PATIENCE, || computer.is_open()));
        assert!(computer.has_delivered(packet(PLAYER, Direction::Sent, 60)));
        assert!(computer.has_delivered(packet(PLAYER, Direction::Received, 60)));
        assert!(has_seen(&sniffer, |session| peer(session)
            == Some((Kind::Player, State::Active))));
        assert!(has_seen(&sniffer, |session| peer(session)
            == Some((Kind::Player, State::Left))));
        assert!(computer.has_delivered(packet(PLAYER, Direction::Received, 60)));
        assert!(has_seen(&sniffer, |session| session
            .peer(PLAYER.into())
            .is_some_and(|peer| peer.rejoins == 1)));
        let found = Mutex::new(None);
        assert!(until(sniffer.changes_handle(), PATIENCE, || {
            let mut found = found.lock().unwrap_or_else(PoisonError::into_inner);
            *found = ask(sniffer.storage_handle(), |reply| {
                StorageCommand::History(Query::Peer(PLAYER.into()), reply)
            })
            .expect("history answers")
            .pop();
            found.as_ref().is_some_and(|found| found.join_count == 2)
        }));
        let found = found
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner)
            .expect("the peer is in history");
        assert_eq!((found.sniffs, found.join_count, found.rejoins()), (1, 2, 1));
        assert!(sniffer.stop().is_ok());
    }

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
            let visit = self.visits.fetch_add(1, Ordering::AcqRel) + 1;
            if visit == self.held_at
                && let Some(release) = self
                    .release
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .take()
            {
                let _ = release.recv();
            }
            Owner::Unlisted
        }
    }

    #[test]
    fn a_rejoin_reaches_history_before_the_packets_after_it() {
        let scratch = Scratch::new();
        let computer = OnDemand::default();
        let (owners, release) = Gate::new(3);
        let sniffer = TestEngine::new(Arc::new(crate::lists::tests::Computer::offline()))
            .capturing(computer.clone())
            .keeping(&scratch)
            .with_session(quick(), owners)
            .build()
            .expect("the services start");
        assert!(sniffer.capture_handle().has_sent(Command::start()));
        assert!(until(sniffer.changes_handle(), PATIENCE, || computer.is_open()));
        let opening = [
            heard(PLAYER, Direction::Sent, 60),
            heard(PLAYER, Direction::Received, 60),
        ];
        for datagram in opening {
            assert!(computer.has_delivered(CaptureEvent::Datagram(datagram)));
        }
        assert!(has_seen(&sniffer, |session| peer(session)
            == Some((Kind::Player, State::Left))));
        let returning = heard(PLAYER, Direction::Received, 60);
        let later = heard(PLAYER, Direction::Received, 60);
        assert!(computer.has_delivered(CaptureEvent::Datagram(returning)));
        assert!(computer.has_delivered(CaptureEvent::Datagram(later)));
        assert!(computer.has_delivered(CaptureEvent::Unread(Unread::Ipv6)));
        assert!(until(sniffer.changes_handle(), PATIENCE, || sniffer
            .capture_handle()
            .read(|capturing| capturing.unread_ipv6() == 1)));
        assert!(release.send(()).is_ok());
        assert!(has_seen(&sniffer, |session| session
            .peer(PLAYER.into())
            .is_some_and(|peer| peer.rejoins == 1)));
        let found = Mutex::new(None);
        assert!(until(sniffer.changes_handle(), PATIENCE, || {
            let mut found = found.lock().unwrap_or_else(PoisonError::into_inner);
            *found = ask(sniffer.storage_handle(), |reply| {
                StorageCommand::History(Query::Peer(PLAYER.into()), reply)
            })
            .expect("history answers")
            .pop();
            found.as_ref().is_some_and(|found| {
                found.join_count == 2
                    && found
                        .joins
                        .last()
                        .is_some_and(|join| join.received.packets == 2)
            })
        }));
        let found = found
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner)
            .expect("the peer is in history");
        assert_eq!((found.sniffs, found.join_count, found.rejoins()), (1, 2, 1));
        let joins: Vec<(SystemTime, SystemTime, u64, u64)> = found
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
        assert!(sniffer.stop().is_ok());
    }

    #[test]
    fn keeps_up_with_a_burst_while_many_peers_are_known() {
        const PEERS: u32 = 20_000;
        const FIRST_HOST: u32 = 0x5100_0000;
        let burst =
            u32::try_from(MAILBOX_CEILING - 1).expect("the mailbox ceiling fits a packet count");
        let numbers = crate::session::numbers::tests::REPORT;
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
                    time: SystemTime::UNIX_EPOCH + Duration::from_secs(1),
                    ..Datagram::sample(Ipv4Addr::from(FIRST_HOST.wrapping_add(host)).into())
                },
                Owner::Unlisted,
                Instant::now(),
            );
        }
        let changes = Changes::default();
        let (sinks, sink) = mpsc::channel();
        let handle = start(initial, &changes, move |publisher, mailbox| {
            let _ = sinks.send(mailbox.sink(Feed::Datagram));
            super::SessionService::new(
                publisher,
                Box::new(EveryAddressUnlisted),
                Sink::new(|_: StorageEvent| true),
            )
        })
        .expect("the service starts");
        let sink = sink.recv().expect("a sink");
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
                time: SystemTime::UNIX_EPOCH
                    + Duration::from_secs(1)
                    + Duration::from_millis(u64::from(count / 1_000)),
                ..Datagram::sample(Ipv4Addr::from(FIRST_HOST.wrapping_add(count % PEERS)).into())
            };
            assert!(sink.has_delivered(datagram));
        }
        assert!(
            until(&changes, PATIENCE, || handle.backlog() == 0
                && handle.left_behind() == 0
                && handle.read(|session| session
                    .peer(last.into())
                    .is_some_and(
                        |peer| peer.latest.received.packets == u64::from(expected)
                    ))),
            "the session did not drain its burst"
        );
        assert!(handle.stop().is_ok());
    }
}
