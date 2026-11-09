use std::convert::Infallible;
use std::net::Ipv4Addr;
use std::time::{Instant, SystemTime};

use super::{Owner, Owners, Session};
use crate::capturing::Feed;
use crate::service::{Moment, Publisher, Service, Sink};
use crate::storage::Event as StorageEvent;

pub struct EveryAddressUnlisted;

impl Owners for EveryAddressUnlisted {
    fn owner(&self, _address: Ipv4Addr) -> Owner {
        Owner::Unlisted
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Anchor {
    time: SystemTime,
    instant: Instant,
}

impl Anchor {
    fn moment(self, instant: Instant) -> SystemTime {
        self.time
            .checked_add(instant.saturating_duration_since(self.instant))
            .unwrap_or(self.time)
    }

    fn instant(self, moment: SystemTime) -> Instant {
        let ahead = moment.duration_since(self.time).unwrap_or_default();
        self.instant.checked_add(ahead).unwrap_or(self.instant)
    }
}

pub struct SessionService {
    session: Publisher<Session>,
    owners: Box<dyn Owners>,
    anchor: Option<Anchor>,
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
            anchor: None,
            history,
        }
    }

    fn moment(&self, now: Moment) -> Option<SystemTime> {
        self.anchor.map(|anchor| anchor.moment(now.instant))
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
        if let Some(lifecycle) = feed.run_lifecycle() {
            self.session.update(|session| session.apply(lifecycle));
        }
        match feed {
            Feed::Started(run) => {
                self.anchor = None;
                self.history.deliver(StorageEvent::Feed(Feed::Started(run)));
            }
            Feed::Resumed(run) => {
                self.anchor = None;
                self.history.deliver(StorageEvent::Feed(Feed::Resumed(run)));
            }
            Feed::Datagram(datagram) => {
                if self.anchor.is_none_or(|anchor| datagram.time > anchor.time) {
                    self.anchor = Some(Anchor {
                        time: datagram.time,
                        instant: now.instant,
                    });
                }
                let owner = self.owners.owner(datagram.remote);
                let is_join_start = self
                    .session
                    .update(|session| session.record(datagram, owner));
                self.history.deliver(StorageEvent::Datagram {
                    datagram,
                    is_join_start,
                });
            }
            Feed::Paused(run) => {
                self.history.deliver(StorageEvent::Feed(Feed::Paused(run)));
            }
            Feed::Closed(run) => {
                self.history.deliver(StorageEvent::Feed(Feed::Closed(run)));
            }
        }
    }

    fn due(&self, _now: Moment) -> Option<Instant> {
        let anchor = self.anchor?;
        self.session
            .read(Session::next_change)
            .map(|moment| anchor.instant(moment))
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
    use std::thread;
    use std::time::{Duration, Instant, SystemTime};

    use super::{Anchor, EveryAddressUnlisted};
    use crate::adapter::{Adapter, CaptureAdapter, InterfaceAddress};
    use crate::block::AddressBlock;
    use crate::capture::CaptureEvent;
    use crate::capturing::{CaptureSystem, Command, Feed};
    use crate::database::tests::Scratch;
    use crate::datagram::{AddressReading, Datagram, Direction, Ports, Unread};
    use crate::folders::Folders;
    use crate::npcap::{CaptureAccess, Npcap, NpcapProblem, NpcapVersion};
    use crate::service::Sink;
    use crate::service::tests::until;
    use crate::service::{Changes, MAILBOX_CEILING, start};
    use crate::session::numbers::tests::report_with;
    use crate::session::{Kind, Numbers, Owner, Owners, Phase, Session, State};
    use crate::sniffer::{Parts, SessionParts, Sniffer};
    use crate::special::Registry;
    use crate::storage::{Command as StorageCommand, Event as StorageEvent, Query, ask};

    const THIS_PC: Ipv4Addr = Ipv4Addr::new(192, 168, 18, 17);
    const PLAYER: Ipv4Addr = Ipv4Addr::new(81, 12, 40, 7);
    const OTHER: Ipv4Addr = Ipv4Addr::new(86, 4, 11, 200);
    const PATIENCE: Duration = Duration::from_secs(5);

    #[derive(Clone, Default)]
    struct Pc {
        is_present: Arc<AtomicBool>,
        changes: Arc<Mutex<Option<Sink<()>>>>,
        opened: Arc<AtomicUsize>,
        ahead: Duration,
        behind: Duration,
        reorder: Duration,
        later: Duration,
        held: Duration,
        first_ahead: Duration,
    }

    impl Pc {
        fn plug(&self, is_present: bool) {
            self.is_present.store(is_present, Ordering::Release);
            if let Some(changes) = self
                .changes
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .as_ref()
            {
                changes.deliver(());
            }
        }
    }

    impl CaptureSystem for Pc {
        fn detect_npcap(&self) -> Result<Npcap, NpcapProblem> {
            Ok(Npcap {
                version: NpcapVersion::MINIMUM,
                access: CaptureAccess::StandardUser,
            })
        }

        fn list_adapters(&self) -> Result<Vec<Adapter>, String> {
            let adapter = Adapter {
                name: "\\Device\\NPF_{8EAF1B11-C398-4664-A300-6F4B82485CE5}".to_owned(),
                description: "Intel(R) Wi-Fi 6 AX201 160MHz".to_owned(),
                addresses: vec![InterfaceAddress {
                    address: THIS_PC,
                    network: AddressBlock::new(THIS_PC, 24).expect("a block"),
                }],
            };
            Ok(self
                .is_present
                .load(Ordering::Acquire)
                .then_some(adapter)
                .into_iter()
                .collect())
        }

        fn internet_address(&self) -> Option<IpAddr> {
            Some(IpAddr::V4(THIS_PC))
        }

        fn watch_addresses(&self, changes: Sink<()>) -> Option<Box<dyn Send>> {
            *self.changes.lock().unwrap_or_else(PoisonError::into_inner) = Some(changes);
            Some(Box::new(()))
        }

        fn open(
            &self,
            _adapter: &CaptureAdapter,
            events: Sink<CaptureEvent>,
            _special: Arc<Registry>,
        ) -> Result<(), String> {
            let is_first = self.opened.fetch_add(1, Ordering::AcqRel) == 0;
            let first_ahead = if is_first {
                self.first_ahead
            } else {
                Duration::ZERO
            };
            let time = SystemTime::now() + self.ahead + first_ahead - self.behind;
            let packets = move |remote: Ipv4Addr, time: SystemTime| {
                [Direction::Sent, Direction::Received].map(|direction| {
                    CaptureEvent::Datagram(Datagram {
                        remote,
                        reading: AddressReading::Ipv4Header,
                        local: THIS_PC,
                        hardware: None,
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
                events.deliver(packet);
            }
            if is_first {
                let other = packets(OTHER, time + self.later - self.reorder);
                if self.held.is_zero() {
                    for packet in other {
                        events.deliver(packet);
                    }
                } else {
                    let held = self.held;
                    thread::spawn(move || {
                        thread::sleep(held);
                        for packet in other {
                            events.deliver(packet);
                        }
                    });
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

        fn deliver(&self, event: CaptureEvent) -> bool {
            self.events
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .as_ref()
                .is_some_and(|events| events.deliver(event))
        }
    }

    impl CaptureSystem for OnDemand {
        fn detect_npcap(&self) -> Result<Npcap, NpcapProblem> {
            Ok(Npcap {
                version: NpcapVersion::MINIMUM,
                access: CaptureAccess::StandardUser,
            })
        }

        fn list_adapters(&self) -> Result<Vec<Adapter>, String> {
            Ok(vec![Adapter {
                name: "\\Device\\NPF_{8EAF1B11-C398-4664-A300-6F4B82485CE5}".to_owned(),
                description: "Intel(R) Wi-Fi 6 AX201 160MHz".to_owned(),
                addresses: vec![InterfaceAddress {
                    address: THIS_PC,
                    network: AddressBlock::new(THIS_PC, 24).expect("a block"),
                }],
            }])
        }

        fn internet_address(&self) -> Option<IpAddr> {
            Some(IpAddr::V4(THIS_PC))
        }

        fn watch_addresses(&self, _changes: Sink<()>) -> Option<Box<dyn Send>> {
            None
        }

        fn open(
            &self,
            _adapter: &CaptureAdapter,
            events: Sink<CaptureEvent>,
            _special: Arc<Registry>,
        ) -> Result<(), String> {
            *self.events.lock().unwrap_or_else(PoisonError::into_inner) = Some(events);
            Ok(())
        }
    }

    fn packet(remote: Ipv4Addr, direction: Direction, bytes: u16) -> CaptureEvent {
        CaptureEvent::Datagram(heard(remote, direction, bytes))
    }

    fn heard(remote: Ipv4Addr, direction: Direction, bytes: u16) -> Datagram {
        Datagram {
            remote,
            reading: AddressReading::Ipv4Header,
            local: THIS_PC,
            ports: Ports {
                local: 3072,
                remote: 3072,
            },
            direction,
            bytes,
            time: SystemTime::now(),
            hardware: None,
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
        fn owner(&self, _address: Ipv4Addr) -> Owner {
            Owner::Company
        }
    }

    fn quick() -> Numbers {
        let mut report = report_with("Quiet after", Some("0.05 s, from 3 gaps, of a test, quick"));
        for (number, line) in [
            ("Left after", "0.3 s, from 3 gaps, of a test, quick"),
            (
                "Packets to show",
                "1 packets, from 3 peers, of a test, quick",
            ),
            ("Stream gap", "0.02 s, from 3 gaps, of a test, quick"),
            ("Stream lasts", "0.05 s, from 3 gaps, of a test, quick"),
            ("Together within", "0.05 s, from 3 gaps, of a test, quick"),
            ("Together count", "2 peers, from 3 gaps, of a test, quick"),
        ] {
            report = report
                .lines()
                .map(|text| {
                    if text.starts_with(&format!("- {number}: ")) {
                        format!("- {number}: {line}")
                    } else {
                        text.to_owned()
                    }
                })
                .collect::<Vec<_>>()
                .join("\n");
        }
        Numbers::read(&report).expect("the report reads")
    }

    fn slow() -> Numbers {
        let quick = quick();
        let mut report =
            String::from("## Session numbers\n\n- Recording: test.recording, 60 s, 900 packets\n");
        for line in [
            "Quiet after: 0.05 s, from 3 gaps, of a test, quick",
            "Left after: 3 s, from 3 gaps, of a test, slow enough to time a wake",
            "Packets to show: 1 packets, from 3 peers, of a test, quick",
            "Stream gap: 0.02 s, from 3 gaps, of a test, quick",
            "Stream lasts: 0.05 s, from 3 gaps, of a test, quick",
            "Together within: 0.05 s, from 3 gaps, of a test, quick",
            "Together count: 2 peers, from 3 gaps, of a test, quick",
            "Voice smallest: not measured, a test",
            "Voice largest: not measured, a test",
            "Relaying above: not measured, a test",
        ] {
            report.push_str("- ");
            report.push_str(line);
            report.push('\n');
        }
        let slow = Numbers::read(&report).expect("the report reads");
        assert_eq!(slow.quiet_after(), quick.quiet_after());
        slow
    }

    fn seen(sniffer: &Sniffer, is_done: impl Fn(&Session) -> bool) -> bool {
        let session = sniffer.session().expect("a session service");
        until(&sniffer.changes, PATIENCE, || session.read(&is_done))
    }

    fn peer(session: &Session) -> Option<(Kind, State)> {
        session.peer(PLAYER).map(|peer| (peer.kind, peer.state))
    }

    fn assembled(pc: &Pc, numbers: Numbers) -> Sniffer {
        pc.is_present.store(true, Ordering::Release);
        let sniffer = Sniffer::assemble(
            Parts {
                network: Arc::new(crate::network::Unplugged),
                lists: Arc::new(crate::lists::tests::Pc::offline("session-one")),
                lookups: Box::new(crate::lookups::Unplugged),
                folders: Err(crate::folders::FolderError(
                    "this test keeps no history".to_owned(),
                )),
                capture: Box::new(pc.clone()),
            },
            Some(SessionParts {
                numbers,
                owners: Box::new(EveryAddressUnlisted),
            }),
        )
        .expect("the services start");
        assert!(sniffer.capture.send(Command::start()));
        sniffer
    }

    #[test]
    fn starts_with_the_capture_and_sees_its_first_run() {
        let pc = Pc::default();
        pc.is_present.store(true, Ordering::Release);
        let sniffer = Sniffer::assemble(
            Parts {
                network: Arc::new(crate::network::Unplugged),
                lists: Arc::new(crate::lists::tests::Pc::offline("session-start")),
                lookups: Box::new(crate::lookups::Unplugged),
                folders: Err(crate::folders::FolderError(
                    "this test keeps no history".to_owned(),
                )),
                capture: Box::new(pc),
            },
            Some(SessionParts {
                numbers: quick(),
                owners: Box::new(EveryAddressUnlisted),
            }),
        )
        .expect("the services start");
        let session = sniffer
            .session()
            .expect("the session starts with the others");
        assert_eq!(session.read(Session::phase), Phase::Idle);
        assert!(sniffer.capture.send(Command::start()));
        assert!(seen(&sniffer, |session| session.phase() == Phase::Live));
        assert!(seen(&sniffer, |session| session.peer(PLAYER).is_some()));
    }

    fn state_of(session: &Session, address: Ipv4Addr) -> Option<State> {
        session.peer(address).map(|peer| peer.state)
    }

    #[test]
    fn follows_the_capture_feed_and_wakes_for_each_timer() {
        let pc = Pc::default();
        let sniffer = assembled(&pc, quick());
        assert!(seen(&sniffer, |session| peer(session)
            == Some((Kind::Player, State::Active))));
        assert!(seen(&sniffer, |session| peer(session)
            == Some((Kind::Player, State::Quiet))));
        assert!(seen(&sniffer, |session| peer(session)
            == Some((Kind::Player, State::Left))));
        pc.plug(false);
        assert!(seen(&sniffer, |session| session.phase() == Phase::Paused
            && state_of(session, OTHER) == Some(State::Left)));
        pc.plug(true);
        assert!(seen(&sniffer, |session| session.phase() == Phase::Live
            && state_of(session, PLAYER) == Some(State::Active)));
        assert!(seen(&sniffer, |session| state_of(session, OTHER)
            == Some(State::Left)));
        assert!(sniffer.capture.send(Command::Stop));
        assert!(seen(&sniffer, |session| session.phase() == Phase::Closed));
    }

    #[test]
    fn never_mixes_the_packet_clock_with_the_wall_clock() {
        let ahead = Pc {
            ahead: Duration::from_secs(60),
            ..Pc::default()
        };
        let report = crate::session::numbers::tests::REPORT;
        let sniffer = assembled(&ahead, Numbers::read(report).expect("the report reads"));
        assert!(seen(&sniffer, |session| state_of(session, OTHER)
            == Some(State::Active)));
        ahead.plug(false);
        assert!(seen(&sniffer, |session| session.phase() == Phase::Paused));
        ahead.plug(true);
        assert!(seen(&sniffer, |session| session.phase() == Phase::Live
            && session.peer(PLAYER).is_some_and(|peer| peer
                .latest
                .received
                .packets
                == 2)));
        let other = sniffer
            .session()
            .map(|session| session.read(|session| state_of(session, OTHER)));
        assert_eq!(other, Some(Some(State::Active)));
        let behind = Pc {
            behind: Duration::from_secs(2),
            ..Pc::default()
        };
        let sniffer = assembled(&behind, quick());
        let started = Instant::now();
        assert!(seen(&sniffer, |session| state_of(session, OTHER)
            == Some(State::Left)));
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    fn left_within(pc: &Pc) -> Duration {
        let sniffer = assembled(pc, slow());
        let started = Instant::now();
        assert!(seen(&sniffer, |session| state_of(session, PLAYER)
            == Some(State::Left)));
        started.elapsed()
    }

    #[test]
    fn starts_each_run_on_its_own_packet_clock() {
        let resynced = Pc {
            first_ahead: Duration::from_secs(60),
            ..Pc::default()
        };
        let report = crate::session::numbers::tests::REPORT;
        let sniffer = assembled(&resynced, Numbers::read(report).expect("the report reads"));
        assert!(seen(&sniffer, |session| state_of(session, OTHER)
            == Some(State::Active)));
        resynced.plug(false);
        assert!(seen(&sniffer, |session| session.phase() == Phase::Paused));
        resynced.plug(true);
        assert!(seen(&sniffer, |session| session.phase() == Phase::Live
            && session.peer(PLAYER).is_some_and(|peer| peer
                .latest
                .received
                .packets
                == 2)));
        let session = sniffer.session().expect("a session service");
        let is_left = || session.read(|session| state_of(session, OTHER) == Some(State::Left));
        assert!(!until(&sniffer.changes, Duration::from_secs(1), is_left));
    }

    #[test]
    fn keeps_time_by_the_newest_packet_of_the_run() {
        let ahead = Pc {
            later: Duration::from_secs(2),
            ..Pc::default()
        };
        assert!(left_within(&ahead) < Duration::from_secs(2));
    }

    #[test]
    fn keeps_time_by_when_a_packet_time_first_arrived() {
        let late = Pc {
            held: Duration::from_secs(2),
            ..Pc::default()
        };
        assert!(left_within(&late) < Duration::from_secs(4));
    }

    #[test]
    fn wakes_on_time_after_a_packet_stamped_out_of_order() {
        let reordered = Pc {
            reorder: Duration::from_secs(2),
            ..Pc::default()
        };
        let sniffer = assembled(&reordered, quick());
        let started = Instant::now();
        assert!(seen(&sniffer, |session| state_of(session, PLAYER)
            == Some(State::Left)));
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn takes_each_address_owner_from_the_lists() {
        let pc = Pc::default();
        pc.is_present.store(true, Ordering::Release);
        let sniffer = Sniffer::assemble(
            Parts {
                network: Arc::new(crate::network::Unplugged),
                lists: Arc::new(crate::lists::tests::Pc::offline("session-two")),
                lookups: Box::new(crate::lookups::Unplugged),
                folders: Err(crate::folders::FolderError(
                    "this test keeps no history".to_owned(),
                )),
                capture: Box::new(pc),
            },
            Some(SessionParts {
                numbers: quick(),
                owners: Box::new(Companies),
            }),
        )
        .expect("the services start");
        assert!(sniffer.capture.send(Command::start()));
        assert!(seen(&sniffer, |session| peer(session)
            .is_some_and(|(kind, _)| kind == Kind::Service)));
    }

    #[test]
    fn a_peer_that_leaves_and_comes_back_is_one_rejoin_in_history() {
        let scratch = Scratch::new("session-rejoin");
        let pc = OnDemand::default();
        let sniffer = Sniffer::assemble(
            Parts {
                network: Arc::new(crate::network::Unplugged),
                lists: Arc::new(crate::lists::tests::Pc::offline("session-rejoin")),
                lookups: Box::new(crate::lookups::Unplugged),
                folders: Ok(Folders::under(
                    &scratch.path().join("Roaming"),
                    &scratch.path().join("Local"),
                )),
                capture: Box::new(pc.clone()),
            },
            Some(SessionParts {
                numbers: quick(),
                owners: Box::new(EveryAddressUnlisted),
            }),
        )
        .expect("the services start");
        assert!(sniffer.capture.send(Command::start()));
        assert!(until(&sniffer.changes, PATIENCE, || pc.is_open()));
        assert!(pc.deliver(packet(PLAYER, Direction::Sent, 60)));
        assert!(pc.deliver(packet(PLAYER, Direction::Received, 60)));
        assert!(seen(&sniffer, |session| peer(session)
            == Some((Kind::Player, State::Active))));
        assert!(seen(&sniffer, |session| peer(session)
            == Some((Kind::Player, State::Left))));
        assert!(pc.deliver(packet(PLAYER, Direction::Received, 60)));
        assert!(seen(&sniffer, |session| session
            .peer(PLAYER)
            .is_some_and(|peer| peer.rejoins == 1)));
        let found = Mutex::new(None);
        assert!(until(&sniffer.changes, PATIENCE, || {
            let mut found = found.lock().unwrap_or_else(PoisonError::into_inner);
            *found = ask(&sniffer.storage, |reply| {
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
        fn owner(&self, _address: Ipv4Addr) -> Owner {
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
        let scratch = Scratch::new("session-rejoin-order");
        let pc = OnDemand::default();
        let (owners, release) = Gate::new(3);
        let sniffer = Sniffer::assemble(
            Parts {
                network: Arc::new(crate::network::Unplugged),
                lists: Arc::new(crate::lists::tests::Pc::offline("session-rejoin-order")),
                lookups: Box::new(crate::lookups::Unplugged),
                folders: Ok(Folders::under(
                    &scratch.path().join("Roaming"),
                    &scratch.path().join("Local"),
                )),
                capture: Box::new(pc.clone()),
            },
            Some(SessionParts {
                numbers: quick(),
                owners: Box::new(owners),
            }),
        )
        .expect("the services start");
        assert!(sniffer.capture.send(Command::start()));
        assert!(until(&sniffer.changes, PATIENCE, || pc.is_open()));
        let opening = [
            heard(PLAYER, Direction::Sent, 60),
            heard(PLAYER, Direction::Received, 60),
        ];
        for datagram in opening {
            assert!(pc.deliver(CaptureEvent::Datagram(datagram)));
        }
        assert!(seen(&sniffer, |session| peer(session)
            == Some((Kind::Player, State::Left))));
        let returning = heard(PLAYER, Direction::Received, 60);
        let later = heard(PLAYER, Direction::Received, 60);
        assert!(pc.deliver(CaptureEvent::Datagram(returning)));
        assert!(pc.deliver(CaptureEvent::Datagram(later)));
        assert!(pc.deliver(CaptureEvent::Unread(Unread::Ipv6)));
        assert!(until(&sniffer.changes, PATIENCE, || sniffer
            .capture
            .read(|capturing| capturing.unread_ipv6() == 1)));
        assert!(release.send(()).is_ok());
        assert!(seen(&sniffer, |session| session
            .peer(PLAYER)
            .is_some_and(|peer| peer.rejoins == 1)));
        let found = Mutex::new(None);
        assert!(until(&sniffer.changes, PATIENCE, || {
            let mut found = found.lock().unwrap_or_else(PoisonError::into_inner);
            *found = ask(&sniffer.storage, |reply| {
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
            initial.record(
                Datagram {
                    remote: Ipv4Addr::from(FIRST_HOST.wrapping_add(host)),
                    reading: AddressReading::Ipv4Header,
                    local: THIS_PC,
                    hardware: None,
                    ports: Ports {
                        local: 6672,
                        remote: 6672,
                    },
                    direction: Direction::Sent,
                    bytes: 60,
                    time: SystemTime::UNIX_EPOCH + Duration::from_secs(1),
                },
                Owner::Unlisted,
            );
        }
        let changes = Changes::default();
        let (sinks, sink) = mpsc::channel();
        let handle = start(initial, &changes.doorbell(), move |publisher, mailbox| {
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
                remote: Ipv4Addr::from(FIRST_HOST.wrapping_add(count % PEERS)),
                reading: AddressReading::Ipv4Header,
                local: THIS_PC,
                hardware: None,
                ports: Ports {
                    local: 6672,
                    remote: 6672,
                },
                direction: Direction::Received,
                bytes: 60,
                time: SystemTime::UNIX_EPOCH
                    + Duration::from_secs(1)
                    + Duration::from_millis(u64::from(count / 1_000)),
            };
            assert!(sink.deliver(datagram));
        }
        assert!(
            until(&changes, PATIENCE, || handle.backlog() == 0
                && handle.left_behind() == 0
                && handle.read(|session| session.peer(last).is_some_and(
                    |peer| peer.latest.received.packets == u64::from(expected)
                ))),
            "the session did not drain its burst"
        );
        assert!(handle.stop().is_ok());
    }

    #[test]
    fn maps_moments_onto_the_run_timeline_by_the_monotonic_clock() {
        let instant = Instant::now();
        let anchor = Anchor {
            time: SystemTime::UNIX_EPOCH + Duration::from_secs(1_793_999_534),
            instant,
        };
        let later = instant + Duration::from_millis(1_500);
        assert_eq!(
            anchor.moment(later),
            anchor.time + Duration::from_millis(1_500)
        );
        assert_eq!(
            anchor.moment(
                instant
                    .checked_sub(Duration::from_secs(1))
                    .unwrap_or(instant)
            ),
            anchor.time
        );
        assert_eq!(
            anchor.instant(anchor.time + Duration::from_millis(1_500)),
            later
        );
        assert_eq!(
            anchor.instant(anchor.time - Duration::from_secs(1)),
            instant
        );
    }
}
