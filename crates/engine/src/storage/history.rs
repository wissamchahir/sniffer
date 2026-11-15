use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::iter;
use std::net::IpAddr;
use std::time::{Duration, Instant, SystemTime};

use crate::capturing::Feed;
use crate::database::{Database, DatabaseError, DatabaseRefusal};
use crate::datagram::Datagram;
use crate::gaps::Gaps;
use crate::peers::Traffic;
use crate::ports::PortTrail;
use crate::rates::Rates;
use crate::service::Moment;

mod query;
mod seen;
mod table;

use self::query::{JoinNumber, SniffNumber};
use self::table::write_run;
pub use query::{PeerHistory, StoredJoin};
pub(crate) use query::{everyone, peer, sessions_before};
pub use seen::SeenCounts;
#[cfg(test)]
use table::{LAYOUT_1, LAYOUT_2, LAYOUT_3, LAYOUT_4, LAYOUT_5, LAYOUT_6};
pub(crate) use table::{LAYOUTS, TABLES, add_missing_gap_columns};

pub(super) const SAVE_INTERVAL: Duration = Duration::from_secs(5);

pub(super) fn counted(count: i64) -> Result<u64, DatabaseError> {
    u64::try_from(count).map_err(|_| DatabaseError::refused(DatabaseRefusal::CountBelowZero))
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) enum Health {
    #[default]
    Clean,
    Unsaved {
        since: Instant,
    },
    Failing {
        since: Instant,
        error: DatabaseError,
    },
}

impl Health {
    pub(crate) fn error(&self) -> Option<&DatabaseError> {
        match self {
            Self::Failing { error, .. } => Some(error),
            Self::Clean | Self::Unsaved { .. } => None,
        }
    }

    fn due(&self) -> Option<Instant> {
        match self {
            Self::Clean => None,
            Self::Unsaved { since } | Self::Failing { since, .. } => {
                since.checked_add(SAVE_INTERVAL)
            }
        }
    }

    fn mark_unsaved(&mut self, now: Moment) {
        if matches!(self, Self::Clean) {
            *self = Self::Unsaved { since: now.instant };
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum JoinKind {
    First,
    Rejoin,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum JoinState {
    Unsaved,
    Saved(JoinNumber),
    Changed(JoinNumber),
}

impl JoinState {
    fn is_dirty(self) -> bool {
        !matches!(self, Self::Saved(_))
    }

    fn number(self) -> Option<JoinNumber> {
        match self {
            Self::Unsaved => None,
            Self::Saved(number) | Self::Changed(number) => Some(number),
        }
    }

    fn changed(self) -> Self {
        match self {
            Self::Unsaved => Self::Unsaved,
            Self::Saved(number) | Self::Changed(number) => Self::Changed(number),
        }
    }
}

struct OpenJoin {
    state: JoinState,
    kind: JoinKind,
    first: SystemTime,
    last: SystemTime,
    sent: Traffic,
    received: Traffic,
    sent_rates: Rates,
    received_rates: Rates,
    gaps: Gaps,
    remote_ports: PortTrail,
    local_ports: PortTrail,
}

impl OpenJoin {
    fn starting(datagram: &Datagram) -> Self {
        Self {
            state: JoinState::Unsaved,
            kind: JoinKind::First,
            first: datagram.time,
            last: datagram.time,
            sent: Traffic::default(),
            received: Traffic::default(),
            sent_rates: Rates::default(),
            received_rates: Rates::default(),
            gaps: Gaps::default(),
            remote_ports: PortTrail::of(datagram.ports.remote),
            local_ports: PortTrail::of(datagram.ports.local),
        }
    }

    fn rejoining(datagram: &Datagram) -> Self {
        Self {
            kind: JoinKind::Rejoin,
            ..Self::starting(datagram)
        }
    }

    fn finish_rates(&mut self, now: SystemTime) {
        let is_finished = self.sent_rates.finish(now) | self.received_rates.finish(now);
        if is_finished {
            self.state = self.state.changed();
        }
    }
}

struct Joins {
    latest: OpenJoin,
    earlier: Vec<OpenJoin>,
}

impl Joins {
    fn starting(datagram: &Datagram) -> Self {
        Self {
            latest: OpenJoin::starting(datagram),
            earlier: Vec::new(),
        }
    }

    fn is_dirty(&self) -> bool {
        self.latest.state.is_dirty() || self.earlier.iter().any(|open| open.state.is_dirty())
    }

    fn each(&self) -> impl Iterator<Item = &OpenJoin> {
        self.earlier.iter().chain(iter::once(&self.latest))
    }

    fn each_mut(&mut self) -> impl Iterator<Item = &mut OpenJoin> {
        self.earlier.iter_mut().chain(iter::once(&mut self.latest))
    }

    fn at_mut(&mut self, index: usize) -> Option<&mut OpenJoin> {
        if index == self.earlier.len() {
            Some(&mut self.latest)
        } else {
            self.earlier.get_mut(index)
        }
    }
}

struct StoredRun {
    number: Option<SniffNumber>,
    joins: BTreeMap<IpAddr, Joins>,
}

impl StoredRun {
    fn new() -> Self {
        Self {
            number: None,
            joins: BTreeMap::new(),
        }
    }

    fn is_dirty(&self) -> bool {
        self.joins.values().any(Joins::is_dirty)
    }
}

enum Pending {
    Open(StoredRun),
    Closed(StoredRun),
}

impl Pending {
    fn is_dirty(&self) -> bool {
        match self {
            Self::Open(run) | Self::Closed(run) => run.is_dirty(),
        }
    }
}

#[derive(Default)]
pub(crate) struct HistoryRecorder {
    pending: Vec<Pending>,
    health: Health,
}

impl HistoryRecorder {
    pub(crate) fn health(&self) -> &Health {
        &self.health
    }

    pub(crate) fn current_number(&self) -> Option<SniffNumber> {
        match self.pending.last() {
            Some(Pending::Open(run)) => run.number,
            Some(Pending::Closed(_)) | None => None,
        }
    }

    pub(crate) fn due(&self) -> Option<Instant> {
        self.health.due()
    }

    pub(crate) fn feed(&mut self, feed: &Feed, history: &Database, now: Moment) {
        match feed {
            Feed::Started(_) => {
                self.end_run(now);
                self.pending.push(Pending::Open(StoredRun::new()));
                let _ = self.save(history, now);
            }
            Feed::Resumed(_) => {
                if !matches!(self.pending.last(), Some(Pending::Open(_))) {
                    self.pending.push(Pending::Open(StoredRun::new()));
                }
            }
            Feed::Datagram(datagram) => self.heard(*datagram, false, now),
            Feed::Paused(_) => {
                let _ = self.save(history, now);
            }
            Feed::Closed(_) => {
                self.end_run(now);
                let _ = self.save(history, now);
            }
        }
    }

    fn open_mut(&mut self) -> Option<&mut StoredRun> {
        match self.pending.last_mut() {
            Some(Pending::Open(run)) => Some(run),
            Some(Pending::Closed(_)) | None => None,
        }
    }

    fn end_run(&mut self, now: Moment) {
        self.finish_rates(now.wall);
        match self.pending.pop() {
            Some(Pending::Open(run)) if run.is_dirty() => {
                self.pending.push(Pending::Closed(run));
            }
            Some(Pending::Open(_)) | None => {}
            Some(closed @ Pending::Closed(_)) => self.pending.push(closed),
        }
    }

    fn finish_rates(&mut self, now: SystemTime) {
        for pending in &mut self.pending {
            let run = match pending {
                Pending::Open(run) | Pending::Closed(run) => run,
            };
            for joins in run.joins.values_mut() {
                for open in joins.each_mut() {
                    open.finish_rates(now);
                }
            }
        }
    }

    pub(crate) fn heard(&mut self, datagram: Datagram, is_join_start: bool, now: Moment) {
        self.heard_at(datagram.remote, datagram, is_join_start, now);
    }

    fn heard_at(&mut self, remote: IpAddr, datagram: Datagram, is_join_start: bool, now: Moment) {
        let Some(run) = self.open_mut() else {
            return;
        };
        let (joins, is_join_start) = match run.joins.entry(remote) {
            Entry::Occupied(occupied) => (occupied.into_mut(), is_join_start),
            Entry::Vacant(vacant) => (vacant.insert(Joins::starting(&datagram)), false),
        };
        if is_join_start {
            let started = OpenJoin::rejoining(&datagram);
            joins
                .earlier
                .push(std::mem::replace(&mut joins.latest, started));
        }
        let open = &mut joins.latest;
        let traffic = datagram.direction.pick(&mut open.sent, &mut open.received);
        traffic.add(datagram.bytes);
        let rates = datagram
            .direction
            .pick(&mut open.sent_rates, &mut open.received_rates);
        rates.add(datagram.time, datagram.bytes);
        if datagram.direction.is_received() {
            open.gaps.add(datagram.time);
        }
        open.remote_ports.add(datagram.ports.remote);
        open.local_ports.add(datagram.ports.local);
        open.first = open.first.min(datagram.time);
        open.last = open.last.max(datagram.time);
        open.state = open.state.changed();
        self.health.mark_unsaved(now);
    }

    pub(crate) fn save(&mut self, history: &Database, now: Moment) -> Result<(), DatabaseError> {
        self.finish_rates(now.wall);
        if !self.pending.iter().any(Pending::is_dirty) {
            self.health = Health::Clean;
            return Ok(());
        }
        let mut failure = None;
        let mut kept = Vec::with_capacity(self.pending.len());
        for mut pending in self.pending.drain(..) {
            if !pending.is_dirty() {
                kept.push(pending);
                continue;
            }
            let is_open = matches!(pending, Pending::Open(_));
            let run = match &mut pending {
                Pending::Open(run) | Pending::Closed(run) => run,
            };
            match history.transaction(|history| write_run(history, run, now.wall)) {
                Ok(written) => {
                    run.number = Some(written.number);
                    for saved in &written.joins {
                        if let Some(open) = run
                            .joins
                            .get_mut(&saved.peer)
                            .and_then(|joins| joins.at_mut(saved.index))
                        {
                            open.state = JoinState::Saved(saved.number);
                        }
                    }
                    if is_open {
                        kept.push(pending);
                    }
                }
                Err(error) => {
                    failure.get_or_insert(error);
                    kept.push(pending);
                }
            }
        }
        self.pending = kept;
        if let Some(error) = failure {
            self.health = Health::Failing {
                since: now.instant,
                error: error.clone(),
            };
            Err(error)
        } else {
            self.health = Health::Clean;
            Ok(())
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use crate::database::DatabaseFailure;
    use crate::database::DatabaseRefusal;
    use crate::ports::tests::trail_parts;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;
    use std::time::{Duration, Instant, SystemTime};

    use super::{
        Health, HistoryRecorder, SAVE_INTERVAL, SeenCounts, SniffNumber, StoredJoin, everyone,
        peer, sessions_before,
    };
    use crate::analysis::Spread;
    use crate::capturing::{CaptureService, CaptureState, Capturing, Closing, Command, Feed, Run};
    use crate::database::Database;
    use crate::datagram::{Datagram, Direction, Ports};
    use crate::peers::Traffic;
    use crate::ports::PortTrail;
    use crate::rates::{Peak, Peaks, Rate};
    use crate::service::{Changes, Moment, start};
    use crate::sizes::Sizes;
    use crate::special::Registry;
    use crate::storage::files::{File, read_integer};
    use crate::test_support::Scratch;
    use crate::test_support::until;
    use crate::test_support::{FRIEND, TestCapture};
    use crate::times::{PeerTimes, Times};

    const SERVER: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 20);

    pub(crate) fn datagram_at(remote: Ipv4Addr, direction: Direction, bytes: u16) -> Datagram {
        Datagram {
            direction,
            bytes,
            time: SystemTime::now(),
            ..Datagram::sample(remote.into())
        }
    }

    pub(crate) fn real_run() -> Run {
        let changes = Changes::default();
        let capture = start(Capturing::default(), &changes, |publisher, mailbox| {
            CaptureService::new(
                publisher,
                Box::new(TestCapture::opened()),
                mailbox,
                Arc::new(Registry::built_in()),
            )
        })
        .expect("the capture starts");
        assert!(until(&changes, || capture
            .read(|capturing| capturing.npcap().is_some())));
        assert!(capture.has_sent(Command::start()));
        let live = |capturing: &Capturing| match capturing.state() {
            CaptureState::Capturing { run, .. } => Some(run.clone()),
            _ => None,
        };
        assert!(until(&changes, || capture
            .read(|capturing| live(capturing).is_some())));
        assert_eq!(live(&Capturing::default()), None);
        capture.read(live).expect("a live run")
    }

    pub(crate) struct Clock(Instant);

    impl Clock {
        pub(crate) fn new() -> Self {
            Self(Instant::now())
        }

        pub(crate) fn at(&self, seconds: u64) -> Moment {
            Moment {
                instant: self.0 + Duration::from_secs(seconds),
                wall: wall(seconds),
            }
        }
    }

    pub(crate) fn wall(seconds: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000 + seconds)
    }

    pub(crate) fn datagram(
        remote: Ipv4Addr,
        direction: Direction,
        bytes: u16,
        seconds: u64,
    ) -> Feed {
        Feed::Datagram(datagram_of(remote, direction, bytes, seconds))
    }

    fn datagram_of(remote: Ipv4Addr, direction: Direction, bytes: u16, seconds: u64) -> Datagram {
        Datagram {
            direction,
            bytes,
            time: wall(seconds),
            ..Datagram::sample(remote.into())
        }
    }

    fn joins(history: &Database) -> i64 {
        read_integer(history, "SELECT count(*) FROM joins").expect("a count")
    }

    fn feed(recorder: &mut HistoryRecorder, history: &Database, heard: &Feed, moment: Moment) {
        recorder.feed(heard, history, moment);
    }

    fn is_failing(recorder: &HistoryRecorder) -> bool {
        matches!(recorder.health(), Health::Failing { .. })
    }

    struct Opened {
        scratch: Scratch,
        history: Database,
        clock: Clock,
        run: Run,
        recorder: HistoryRecorder,
    }

    fn opened() -> Opened {
        let scratch = Scratch::new();
        let history = File::History.open(scratch.path()).expect("it opens");
        Opened {
            scratch,
            history,
            clock: Clock::new(),
            run: real_run(),
            recorder: HistoryRecorder::default(),
        }
    }

    fn at_now() -> SystemTime {
        wall(60)
    }

    fn seen_from(first: usize) -> SeenCounts {
        SeenCounts {
            day: u64::from(first == 0),
            week: u64::from(first <= 1),
            month: u64::from(first <= 2),
            year: u64::from(first <= 3),
            all_time: 1,
        }
    }

    fn saved_session(
        recorder: &mut HistoryRecorder,
        history: &Database,
        clock: &Clock,
        run: &Run,
        peer: IpAddr,
        last: SystemTime,
    ) {
        feed(recorder, history, &Feed::Started(run.clone()), clock.at(0));
        recorder.heard_at(
            peer,
            Datagram {
                time: last,
                ..Datagram::sample(peer)
            },
            false,
            clock.at(0),
        );
        recorder.save(history, clock.at(0)).expect("it saves");
    }

    #[test]
    fn counts_each_rolling_period_at_the_edge_of_its_last_packet() {
        let Opened {
            scratch: _scratch,
            history,
            clock,
            run,
            mut recorder,
        } = opened();
        let periods = [
            Duration::from_hours(24),
            Duration::from_hours(168),
            Duration::from_hours(720),
            Duration::from_hours(8_760),
        ];
        let now = wall(1_000_000);
        for (index, period) in periods.iter().enumerate() {
            let offset = u8::try_from(index).expect("a small index");
            let inside: IpAddr = Ipv4Addr::new(198, 51, 100, 10 + offset).into();
            let outside: IpAddr = Ipv4Addr::new(198, 51, 100, 20 + offset).into();
            let exact: IpAddr = Ipv4Addr::new(198, 51, 100, 30 + offset).into();
            for (address, last, expected) in [
                (
                    inside,
                    now - *period + Duration::from_millis(1),
                    seen_from(index),
                ),
                (
                    outside,
                    now - *period - Duration::from_millis(1),
                    seen_from(index + 1),
                ),
                (exact, now - *period, seen_from(index)),
            ] {
                saved_session(&mut recorder, &history, &clock, &run, address, last);
                assert_eq!(
                    peer(&history, address, now)
                        .expect("a query")
                        .expect("the peer")
                        .seen,
                    expected
                );
            }
        }
    }

    #[test]
    fn everyone_carries_each_peers_seen_counts() {
        let Opened {
            scratch: _scratch,
            history,
            clock,
            run,
            mut recorder,
        } = opened();
        saved_session(
            &mut recorder,
            &history,
            &clock,
            &run,
            FRIEND.into(),
            wall(1),
        );
        let found = everyone(&history, at_now()).expect("a query");
        assert_eq!(found.len(), 1);
        assert_eq!(
            found[0].seen,
            SeenCounts {
                day: 1,
                week: 1,
                month: 1,
                year: 1,
                all_time: 1,
            }
        );
    }

    #[test]
    fn counts_only_the_sessions_before_the_current_run() {
        let Opened {
            scratch: _scratch,
            history,
            clock,
            run,
            mut recorder,
        } = opened();
        let peer: IpAddr = FRIEND.into();
        saved_session(&mut recorder, &history, &clock, &run, peer, wall(1));
        let mut current = HistoryRecorder::default();
        saved_session(&mut current, &history, &clock, &run, peer, wall(2));
        assert_eq!(current.current_number(), Some(SniffNumber::of(2)));
        assert_eq!(
            sessions_before(&history, peer, current.current_number()),
            Ok(1)
        );
        assert_eq!(sessions_before(&history, peer, None), Ok(2));
    }

    #[test]
    fn two_joins_in_one_session_count_once() {
        let Opened {
            scratch: _scratch,
            history,
            clock,
            run,
            mut recorder,
        } = opened();
        let now = wall(1_000_000);
        let friend: IpAddr = FRIEND.into();
        feed(
            &mut recorder,
            &history,
            &Feed::Started(run.clone()),
            clock.at(0),
        );
        recorder.heard_at(
            friend,
            Datagram {
                time: now - Duration::from_hours(1),
                ..Datagram::sample(friend)
            },
            false,
            clock.at(0),
        );
        recorder.heard_at(
            friend,
            Datagram {
                time: now - Duration::from_mins(30),
                ..Datagram::sample(friend)
            },
            true,
            clock.at(0),
        );
        recorder.save(&history, clock.at(0)).expect("it saves");
        let found = peer(&history, friend, now)
            .expect("a query")
            .expect("the friend");
        assert_eq!((found.sniffs, found.join_count), (1, 2));
        assert_eq!(
            found.seen,
            SeenCounts {
                day: 1,
                week: 1,
                month: 1,
                year: 1,
                all_time: 1,
            }
        );
    }

    #[test]
    fn counts_an_ipv6_peer_the_same_way_as_an_ipv4_peer() {
        let Opened {
            scratch: _scratch,
            history,
            clock,
            run,
            mut recorder,
        } = opened();
        let now = wall(1_000_000);
        let peers: [IpAddr; 2] = [
            Ipv4Addr::new(198, 51, 100, 40).into(),
            "2001:4860:4860::8888".parse().expect("an address"),
        ];
        for address in peers {
            saved_session(
                &mut recorder,
                &history,
                &clock,
                &run,
                address,
                now - Duration::from_hours(1),
            );
            saved_session(
                &mut recorder,
                &history,
                &clock,
                &run,
                address,
                now - Duration::from_hours(960),
            );
        }
        let ipv4 = peer(&history, peers[0], now)
            .expect("a query")
            .expect("the IPv4 peer");
        let ipv6 = peer(&history, peers[1], now)
            .expect("a query")
            .expect("the IPv6 peer");
        assert_eq!(ipv4.seen, ipv6.seen);
        assert_eq!(
            ipv6.seen,
            SeenCounts {
                day: 1,
                week: 1,
                month: 1,
                year: 2,
                all_time: 2,
            }
        );
    }

    #[test]
    fn a_rejoining_datagram_starts_a_new_join_so_the_later_packet_is_not_in_the_old_one() {
        let Opened {
            scratch: _scratch,
            history,
            clock,
            run,
            mut recorder,
        } = opened();
        feed(&mut recorder, &history, &Feed::Started(run), clock.at(0));
        recorder.heard(
            datagram_of(FRIEND, Direction::Sent, 10, 1),
            false,
            clock.at(1),
        );
        recorder.heard(
            datagram_of(FRIEND, Direction::Sent, 20, 2),
            false,
            clock.at(2),
        );
        recorder.heard(
            datagram_of(FRIEND, Direction::Received, 30, 3),
            true,
            clock.at(3),
        );
        recorder.heard(
            datagram_of(FRIEND, Direction::Received, 40, 4),
            false,
            clock.at(4),
        );
        recorder.save(&history, clock.at(5)).expect("it saves");
        let found = peer(&history, FRIEND.into(), at_now())
            .expect("a query")
            .expect("the friend");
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
        assert_eq!(joins, [(wall(1), wall(2), 2, 0), (wall(3), wall(4), 0, 2)]);
    }

    #[test]
    fn a_join_whose_first_moves_onto_another_join_is_still_saved() {
        let Opened {
            scratch: _scratch,
            history,
            clock,
            run,
            mut recorder,
        } = opened();
        feed(
            &mut recorder,
            &history,
            &Feed::Started(run.clone()),
            clock.at(0),
        );
        feed(
            &mut recorder,
            &history,
            &datagram(FRIEND, Direction::Sent, 10, 5),
            clock.at(1),
        );
        recorder.save(&history, clock.at(6)).expect("it saves");
        recorder.heard(
            datagram_of(FRIEND, Direction::Received, 20, 9),
            true,
            clock.at(7),
        );
        recorder
            .save(&history, clock.at(8))
            .expect("it saves the rejoin");
        feed(
            &mut recorder,
            &history,
            &datagram(FRIEND, Direction::Sent, 30, 5),
            clock.at(9),
        );
        feed(
            &mut recorder,
            &history,
            &datagram(FRIEND, Direction::Received, 40, 10),
            clock.at(10),
        );
        recorder
            .save(&history, clock.at(11))
            .expect("it saves the join whose first moved");
        let found = peer(&history, FRIEND.into(), at_now())
            .expect("a query")
            .expect("the friend");
        assert_eq!((found.sniffs, found.join_count, found.rejoins()), (1, 2, 1));
        assert_eq!((found.first_seen, found.last_seen), (wall(5), wall(10)));
        let joins: Vec<(SystemTime, SystemTime, u64, u64, u64, u64)> = found
            .joins
            .iter()
            .map(|join| {
                (
                    join.first,
                    join.last,
                    join.sent.packets,
                    join.sent.bytes,
                    join.received.packets,
                    join.received.bytes,
                )
            })
            .collect();
        assert_eq!(
            joins,
            [
                (wall(5), wall(5), 1, 10, 0, 0),
                (wall(5), wall(10), 1, 30, 2, 60),
            ]
        );
    }

    fn counted_join() -> StoredJoin {
        StoredJoin {
            sniff: SniffNumber::of(1),
            first: wall(1),
            last: wall(9),
            sent: Traffic {
                packets: 2,
                bytes: 140,
                sizes: Some(Sizes {
                    smallest: 40,
                    largest: 100,
                }),
            },
            received: Traffic {
                packets: 1,
                bytes: 60,
                sizes: Some(Sizes {
                    smallest: 60,
                    largest: 60,
                }),
            },
            sent_peaks: Peaks {
                packets: Some(Peak {
                    rate: Rate {
                        packets: 1,
                        bytes: 100,
                    },
                    start: wall(1),
                }),
                bytes: Some(Peak {
                    rate: Rate {
                        packets: 1,
                        bytes: 100,
                    },
                    start: wall(1),
                }),
            },
            received_peaks: Peaks {
                packets: Some(Peak {
                    rate: Rate {
                        packets: 1,
                        bytes: 60,
                    },
                    start: wall(2),
                }),
                bytes: Some(Peak {
                    rate: Rate {
                        packets: 1,
                        bytes: 60,
                    },
                    start: wall(2),
                }),
            },
            gaps: None,
            remote_ports: Some(PortTrail::of(3074)),
            local_ports: Some(PortTrail::of(3074)),
        }
    }

    #[test]
    fn counts_in_memory_and_saves_five_seconds_after_the_first_unsaved_packet() {
        let Opened {
            scratch: _scratch,
            history,
            clock,
            run,
            mut recorder,
        } = opened();
        assert_eq!(recorder.due(), None);
        feed(
            &mut recorder,
            &history,
            &Feed::Started(run.clone()),
            clock.at(0),
        );
        feed(
            &mut recorder,
            &history,
            &datagram(FRIEND, Direction::Sent, 100, 1),
            clock.at(1),
        );
        feed(
            &mut recorder,
            &history,
            &datagram(FRIEND, Direction::Received, 60, 2),
            clock.at(2),
        );
        assert_eq!(recorder.due(), Some(clock.at(1).instant + SAVE_INTERVAL));
        assert_eq!(joins(&history), 0);
        recorder.save(&history, clock.at(6)).expect("it saves");
        assert_eq!(recorder.due(), None);
        assert_eq!(joins(&history), 1);
        feed(
            &mut recorder,
            &history,
            &datagram(FRIEND, Direction::Sent, 40, 9),
            clock.at(9),
        );
        feed(
            &mut recorder,
            &history,
            &Feed::Paused(Closing {
                run: run.number,
                statistics: None,
            }),
            clock.at(10),
        );
        assert_eq!(recorder.due(), None);
        feed(
            &mut recorder,
            &history,
            &Feed::Resumed(run.clone()),
            clock.at(11),
        );
        feed(
            &mut recorder,
            &history,
            &datagram(SERVER, Direction::Received, 1200, 12),
            clock.at(12),
        );
        feed(
            &mut recorder,
            &history,
            &Feed::Closed(Closing {
                run: run.number,
                statistics: None,
            }),
            clock.at(13),
        );
        assert_eq!(recorder.due(), None);
        let found = peer(&history, FRIEND.into(), at_now())
            .expect("a query")
            .expect("the friend is in history");
        assert_eq!((found.sniffs, found.join_count, found.rejoins()), (1, 1, 0));
        assert_eq!((found.first_seen, found.last_seen), (wall(1), wall(9)));
        assert_eq!(found.joins, [counted_join()]);
        let addresses: Vec<IpAddr> = everyone(&history, at_now())
            .expect("a query")
            .iter()
            .map(|found| found.address)
            .collect();
        assert_eq!(addresses, [IpAddr::from(SERVER), IpAddr::from(FRIEND)]);
        assert_eq!(
            peer(&history, Ipv4Addr::new(192, 0, 2, 1).into(), at_now()),
            Ok(None)
        );
    }

    #[test]
    fn a_new_run_closes_the_last_and_counts_the_peer_again() {
        let Opened {
            scratch: _scratch,
            history,
            clock,
            run,
            mut recorder,
        } = opened();
        feed(
            &mut recorder,
            &history,
            &datagram(FRIEND, Direction::Sent, 10, 0),
            clock.at(0),
        );
        assert_eq!(recorder.due(), None);
        feed(
            &mut recorder,
            &history,
            &Feed::Resumed(run.clone()),
            clock.at(1),
        );
        feed(
            &mut recorder,
            &history,
            &Feed::Resumed(run.clone()),
            clock.at(1),
        );
        feed(
            &mut recorder,
            &history,
            &datagram(FRIEND, Direction::Sent, 10, 2),
            clock.at(2),
        );
        feed(
            &mut recorder,
            &history,
            &Feed::Started(run.clone()),
            clock.at(3),
        );
        feed(
            &mut recorder,
            &history,
            &datagram(FRIEND, Direction::Received, 20, 4),
            clock.at(4),
        );
        feed(
            &mut recorder,
            &history,
            &datagram(FRIEND, Direction::Received, 20, 3),
            clock.at(5),
        );
        recorder.save(&history, clock.at(9)).expect("it saves");
        feed(
            &mut recorder,
            &history,
            &datagram(FRIEND, Direction::Received, 20, 1),
            clock.at(10),
        );
        recorder.save(&history, clock.at(15)).expect("it saves");
        let found = peer(&history, FRIEND.into(), at_now())
            .expect("a query")
            .expect("the friend");
        assert_eq!((found.sniffs, found.join_count), (2, 2));
        assert_eq!((found.first_seen, found.last_seen), (wall(1), wall(4)));
        let spans: Vec<(SniffNumber, SystemTime, SystemTime)> = found
            .joins
            .iter()
            .map(|join| (join.sniff, join.first, join.last))
            .collect();
        assert_eq!(
            spans,
            [
                (SniffNumber::of(2), wall(1), wall(4)),
                (SniffNumber::of(1), wall(2), wall(2))
            ]
        );
    }

    #[test]
    fn adds_up_each_stay_across_two_sessions_without_the_time_away() {
        let Opened {
            scratch: _scratch,
            history,
            clock,
            run,
            mut recorder,
        } = opened();
        feed(
            &mut recorder,
            &history,
            &Feed::Started(run.clone()),
            clock.at(0),
        );
        recorder.heard(
            datagram_of(FRIEND, Direction::Sent, 10, 10),
            false,
            clock.at(10),
        );
        recorder.heard(
            datagram_of(FRIEND, Direction::Received, 20, 20),
            false,
            clock.at(20),
        );
        recorder.heard(
            datagram_of(FRIEND, Direction::Sent, 10, 60),
            true,
            clock.at(60),
        );
        recorder.heard(
            datagram_of(FRIEND, Direction::Received, 20, 70),
            false,
            clock.at(70),
        );
        feed(
            &mut recorder,
            &history,
            &Feed::Started(run.clone()),
            clock.at(40),
        );
        recorder.heard(
            datagram_of(FRIEND, Direction::Sent, 10, 100),
            false,
            clock.at(100),
        );
        recorder.heard(
            datagram_of(FRIEND, Direction::Received, 20, 110),
            false,
            clock.at(110),
        );
        recorder.save(&history, clock.at(120)).expect("it saves");
        let found = peer(&history, FRIEND.into(), at_now())
            .expect("a query")
            .expect("the friend");
        assert_eq!((found.sniffs, found.join_count, found.rejoins()), (2, 3, 1));
        assert_eq!(
            (found.last_rejoin(), found.stayed()),
            (Some(wall(60)), Duration::from_secs(30))
        );
        assert_eq!(
            PeerTimes::of_history(&found),
            PeerTimes {
                last_session: Some(Times {
                    rejoins: 0,
                    first_seen: wall(100),
                    last_seen: wall(110),
                    last_rejoin: None,
                    stayed: Duration::from_secs(10),
                }),
                all_time: Some(Times {
                    rejoins: 1,
                    first_seen: wall(10),
                    last_seen: wall(110),
                    last_rejoin: Some(wall(60)),
                    stayed: Duration::from_secs(30),
                }),
            }
        );
    }

    #[test]
    fn keeps_unsaved_counts_after_a_failed_save_and_tries_again_later() {
        let scratch = Scratch::new();
        let history = File::History.open(scratch.path()).expect("it opens");
        let clock = Clock::new();
        let mut recorder = HistoryRecorder::default();
        feed(
            &mut recorder,
            &history,
            &Feed::Started(real_run()),
            clock.at(0),
        );
        feed(
            &mut recorder,
            &history,
            &datagram(FRIEND, Direction::Sent, 10, 1),
            clock.at(1),
        );
        refuse_joins(&history);
        recorder
            .save(&history, clock.at(6))
            .expect_err("the refused save fails");
        assert_eq!(recorder.due(), Some(clock.at(6).instant + SAVE_INTERVAL));
        feed(
            &mut recorder,
            &history,
            &Feed::Closed(Closing {
                run: real_run().number,
                statistics: None,
            }),
            clock.at(7),
        );
        assert!(is_failing(&recorder));
        make_room(&history);
        recorder.save(&history, clock.at(12)).expect("it saves now");
        assert_eq!(joins(&history), 1);
        history.execute("DROP TABLE peers;").expect("a broken file");
        peer(&history, FRIEND.into(), at_now())
            .expect_err("a file without its peer table cannot answer");
        everyone(&history, at_now()).expect_err("a file without its tables cannot answer");
    }

    #[test]
    fn keeps_unsaved_counts_after_the_peer_count_cannot_be_saved() {
        let scratch = Scratch::new();
        let history = File::History.open(scratch.path()).expect("it opens");
        let clock = Clock::new();
        let mut recorder = HistoryRecorder::default();
        feed(
            &mut recorder,
            &history,
            &Feed::Started(real_run()),
            clock.at(0),
        );
        feed(
            &mut recorder,
            &history,
            &datagram(FRIEND, Direction::Sent, 10, 1),
            clock.at(1),
        );
        recorder
            .save(&history, clock.at(6))
            .expect("the first save");
        feed(
            &mut recorder,
            &history,
            &datagram(FRIEND, Direction::Received, 20, 7),
            clock.at(7),
        );
        refuse_counts(&history);
        recorder
            .save(&history, clock.at(12))
            .expect_err("the refused save fails");
        assert!(is_failing(&recorder));
        make_room(&history);
        recorder.save(&history, clock.at(18)).expect("it saves now");
        assert_eq!(joins(&history), 1);
    }

    #[test]
    fn keeps_the_join_when_the_peer_count_cannot_be_saved() {
        let scratch = Scratch::new();
        let history = File::History.open(scratch.path()).expect("it opens");
        let clock = Clock::new();
        let mut recorder = HistoryRecorder::default();
        feed(
            &mut recorder,
            &history,
            &Feed::Started(real_run()),
            clock.at(0),
        );
        feed(
            &mut recorder,
            &history,
            &datagram(FRIEND, Direction::Sent, 10, 1),
            clock.at(1),
        );
        refuse_counts(&history);
        recorder
            .save(&history, clock.at(6))
            .expect_err("the refused save fails");
        assert_eq!(recorder.due(), Some(clock.at(6).instant + SAVE_INTERVAL));
        make_room(&history);
        recorder.save(&history, clock.at(12)).expect("it saves now");
        assert_eq!(joins(&history), 1);
        assert_eq!(
            peer(&history, FRIEND.into(), at_now())
                .expect("a query")
                .expect("the friend")
                .join_count,
            1
        );
    }

    #[test]
    fn a_peer_summary_that_cannot_be_written_saves_no_join() {
        let scratch = Scratch::new();
        let history = File::History.open(scratch.path()).expect("it opens");
        let clock = Clock::new();
        let mut recorder = HistoryRecorder::default();
        feed(
            &mut recorder,
            &history,
            &Feed::Started(real_run()),
            clock.at(0),
        );
        feed(
            &mut recorder,
            &history,
            &datagram(FRIEND, Direction::Sent, 10, 1),
            clock.at(1),
        );
        history
            .execute(
                "CREATE TRIGGER refuse_peers BEFORE INSERT ON peers BEGIN SELECT RAISE(ABORT, 'disk full'); END;",
            )
            .expect("a full disk");
        recorder
            .save(&history, clock.at(6))
            .expect_err("the refused save fails");
        assert_eq!(joins(&history), 0);
        assert!(is_failing(&recorder));
    }

    fn refuse_joins(history: &Database) {
        history
            .execute("CREATE TRIGGER refuse BEFORE INSERT ON joins BEGIN SELECT RAISE(ABORT, 'disk full'); END;")
            .expect("a full disk");
    }

    fn refuse_counts(history: &Database) {
        history
            .execute("CREATE TRIGGER refuse BEFORE INSERT ON peers BEGIN SELECT RAISE(ABORT, 'disk full'); END;")
            .expect("a full disk");
    }

    fn make_room(history: &Database) {
        history.execute("DROP TRIGGER refuse;").expect("room again");
    }

    fn refuse_joins_for(history: &Database, peer: Ipv4Addr) {
        history
            .execute(&format!(
                "CREATE TRIGGER refuse BEFORE INSERT ON joins WHEN NEW.address = '{peer}' BEGIN SELECT RAISE(ABORT, 'disk full'); END;",
            ))
            .expect("a full disk");
    }

    fn join_spans(history: &Database, address: IpAddr) -> Vec<(SystemTime, SystemTime, u64, u64)> {
        peer(history, address, at_now())
            .expect("a query")
            .map_or_default(|found| {
                found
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
                    .collect()
            })
    }

    fn spans(history: &Database) -> Vec<(SniffNumber, SystemTime, SystemTime)> {
        peer(history, FRIEND.into(), at_now())
            .expect("a query")
            .map_or_default(|found| {
                found
                    .joins
                    .iter()
                    .map(|join| (join.sniff, join.first, join.last))
                    .collect()
            })
    }

    #[test]
    fn a_failure_survives_a_resume_and_a_later_packet_until_a_save_succeeds() {
        let Opened {
            scratch: _scratch,
            history,
            clock,
            run,
            mut recorder,
        } = opened();
        feed(
            &mut recorder,
            &history,
            &Feed::Started(run.clone()),
            clock.at(0),
        );
        feed(
            &mut recorder,
            &history,
            &datagram(FRIEND, Direction::Sent, 10, 1),
            clock.at(1),
        );
        refuse_joins(&history);
        feed(
            &mut recorder,
            &history,
            &Feed::Paused(Closing {
                run: run.number,
                statistics: None,
            }),
            clock.at(2),
        );
        assert!(is_failing(&recorder));
        assert_eq!(recorder.due(), Some(clock.at(2).instant + SAVE_INTERVAL));
        feed(
            &mut recorder,
            &history,
            &Feed::Resumed(run.clone()),
            clock.at(3),
        );
        assert!(is_failing(&recorder));
        assert_eq!(recorder.due(), Some(clock.at(2).instant + SAVE_INTERVAL));
        feed(
            &mut recorder,
            &history,
            &datagram(FRIEND, Direction::Received, 20, 4),
            clock.at(4),
        );
        assert!(is_failing(&recorder));
        assert_eq!(recorder.due(), Some(clock.at(2).instant + SAVE_INTERVAL));
        make_room(&history);
        recorder.save(&history, clock.at(7)).expect("it saves now");
        assert_eq!(recorder.health(), &Health::Clean);
        assert_eq!(recorder.due(), None);
    }

    #[test]
    fn a_failed_save_at_the_end_of_a_run_keeps_the_next_run_apart() {
        let Opened {
            scratch: _scratch,
            history,
            clock,
            run,
            mut recorder,
        } = opened();
        feed(
            &mut recorder,
            &history,
            &Feed::Started(run.clone()),
            clock.at(0),
        );
        feed(
            &mut recorder,
            &history,
            &datagram(FRIEND, Direction::Sent, 10, 1),
            clock.at(1),
        );
        refuse_joins(&history);
        feed(
            &mut recorder,
            &history,
            &Feed::Closed(Closing {
                run: run.number,
                statistics: None,
            }),
            clock.at(2),
        );
        assert!(is_failing(&recorder));
        feed(
            &mut recorder,
            &history,
            &Feed::Started(run.clone()),
            clock.at(3),
        );
        assert!(is_failing(&recorder));
        feed(
            &mut recorder,
            &history,
            &datagram(FRIEND, Direction::Sent, 10, 11),
            clock.at(11),
        );
        make_room(&history);
        feed(
            &mut recorder,
            &history,
            &Feed::Closed(Closing {
                run: run.number,
                statistics: None,
            }),
            clock.at(12),
        );
        assert_eq!(recorder.due(), None);
        assert_eq!(
            spans(&history),
            [
                (SniffNumber::of(1), wall(1), wall(1)),
                (SniffNumber::of(2), wall(11), wall(11))
            ]
        );
        let found = peer(&history, FRIEND.into(), at_now())
            .expect("a query")
            .expect("the friend");
        assert_eq!((found.sniffs, found.join_count), (2, 2));
    }

    #[test]
    fn packets_heard_while_the_disk_refuses_wait_for_the_next_save() {
        let Opened {
            scratch: _scratch,
            history,
            clock,
            run,
            mut recorder,
        } = opened();
        refuse_joins(&history);
        feed(
            &mut recorder,
            &history,
            &Feed::Started(run.clone()),
            clock.at(0),
        );
        feed(
            &mut recorder,
            &history,
            &datagram(FRIEND, Direction::Sent, 10, 1),
            clock.at(1),
        );
        feed(
            &mut recorder,
            &history,
            &Feed::Paused(Closing {
                run: run.number,
                statistics: None,
            }),
            clock.at(2),
        );
        assert!(is_failing(&recorder));
        assert_eq!(recorder.due(), Some(clock.at(2).instant + SAVE_INTERVAL));
        make_room(&history);
        feed(
            &mut recorder,
            &history,
            &Feed::Closed(Closing {
                run: run.number,
                statistics: None,
            }),
            clock.at(7),
        );
        assert_eq!(spans(&history), [(SniffNumber::of(1), wall(1), wall(1))]);
    }

    #[test]
    fn a_run_that_cannot_be_written_does_not_hold_back_a_later_one() {
        let Opened {
            scratch: _scratch,
            history,
            clock,
            run,
            mut recorder,
        } = opened();
        refuse_joins_for(&history, FRIEND);
        feed(
            &mut recorder,
            &history,
            &Feed::Started(run.clone()),
            clock.at(0),
        );
        feed(
            &mut recorder,
            &history,
            &datagram(FRIEND, Direction::Sent, 10, 1),
            clock.at(1),
        );
        feed(
            &mut recorder,
            &history,
            &Feed::Started(run.clone()),
            clock.at(2),
        );
        assert!(is_failing(&recorder));
        feed(
            &mut recorder,
            &history,
            &datagram(SERVER, Direction::Received, 20, 3),
            clock.at(3),
        );
        feed(
            &mut recorder,
            &history,
            &Feed::Paused(Closing {
                run: run.number,
                statistics: None,
            }),
            clock.at(4),
        );
        assert!(is_failing(&recorder));
        assert_eq!(join_spans(&history, FRIEND.into()), []);
        assert_eq!(
            join_spans(&history, SERVER.into()),
            [(wall(3), wall(3), 0, 1)]
        );
        make_room(&history);
        recorder.save(&history, clock.at(9)).expect("it saves now");
        assert_eq!(
            join_spans(&history, FRIEND.into()),
            [(wall(1), wall(1), 1, 0)]
        );
        assert_eq!(recorder.due(), None);
    }

    #[test]
    fn a_join_row_gone_from_the_file_is_inserted_again() {
        let Opened {
            scratch: _scratch,
            history,
            clock,
            run,
            mut recorder,
        } = opened();
        feed(
            &mut recorder,
            &history,
            &Feed::Started(run.clone()),
            clock.at(0),
        );
        feed(
            &mut recorder,
            &history,
            &datagram(FRIEND, Direction::Sent, 10, 1),
            clock.at(1),
        );
        recorder.save(&history, clock.at(2)).expect("it saves");
        history.execute("DELETE FROM joins;").expect("a lost row");
        feed(
            &mut recorder,
            &history,
            &datagram(FRIEND, Direction::Received, 20, 4),
            clock.at(4),
        );
        recorder
            .save(&history, clock.at(5))
            .expect("it saves again");
        let found = peer(&history, FRIEND.into(), at_now())
            .expect("a query")
            .expect("the friend");
        assert_eq!((found.sniffs, found.join_count), (1, 1));
        assert_eq!(
            join_spans(&history, FRIEND.into()),
            [(wall(1), wall(4), 1, 1)]
        );
        assert_eq!(
            (
                found.first_seen,
                found.last_seen,
                found.joins[0].sent.bytes,
                found.joins[0].received.bytes
            ),
            (wall(1), wall(4), 10, 20)
        );
    }

    #[test]
    fn an_ipv6_peers_history_survives_a_reopened_file() {
        let Opened {
            scratch,
            history,
            clock,
            run,
            mut recorder,
        } = opened();
        let folder = scratch.path();
        let friend: IpAddr = "2001:4860:4860::8888".parse().expect("an address");
        feed(
            &mut recorder,
            &history,
            &Feed::Started(run.clone()),
            clock.at(0),
        );
        recorder.heard_at(
            friend,
            datagram_of(FRIEND, Direction::Sent, 100, 1),
            false,
            clock.at(1),
        );
        recorder.heard_at(
            friend,
            datagram_of(FRIEND, Direction::Received, 60, 2),
            false,
            clock.at(2),
        );
        recorder.save(&history, clock.at(6)).expect("it saves");
        drop(history);
        let history = File::History.open(folder).expect("it reopens");
        let found = peer(&history, friend, at_now())
            .expect("a query")
            .expect("the friend");
        assert_eq!(
            (
                found.address,
                found.first_seen,
                found.last_seen,
                found.sniffs
            ),
            (friend, wall(1), wall(2), 1)
        );
        assert_eq!(
            (
                found.joins[0].sent.packets,
                found.joins[0].sent.bytes,
                found.joins[0].received.packets,
                found.joins[0].received.bytes,
            ),
            (1, 100, 1, 60)
        );
        assert_eq!(
            everyone(&history, at_now())
                .expect("a query")
                .iter()
                .map(|found| found.address)
                .collect::<Vec<_>>(),
            [friend]
        );
    }

    #[test]
    fn moves_a_saved_layout_three_address_to_text_and_keeps_its_history() {
        let scratch = Scratch::new();
        let history = Database::open(&scratch.path().join("History.sqlite")).expect("a file");
        for layout in [super::LAYOUT_1, super::LAYOUT_2, super::LAYOUT_3] {
            history.execute(layout).expect("an older layout");
        }
        history
            .execute(
                "PRAGMA user_version = 3; \
                 INSERT INTO sniffs(number) VALUES (1); \
                 INSERT INTO joins(sniff, address, first, last, packets_sent, bytes_sent, packets_received, bytes_received) \
                 VALUES (1, 3405803783, 2000, 3000, 4, 400, 5, 500); \
                 INSERT INTO peers(address, first_seen, last_seen, sniffs, joins) \
                 VALUES (3405803783, 2000, 3000, 1, 1);",
            )
            .expect("a layout three history");
        drop(history);
        let history = File::History.open(scratch.path()).expect("it upgrades");
        assert_eq!(read_integer(&history, "PRAGMA user_version"), Ok(7));
        let found = peer(&history, Ipv4Addr::new(203, 0, 113, 7).into(), at_now())
            .expect("a query")
            .expect("the peer");
        assert_eq!(
            (found.address.to_string(), found.first_seen, found.last_seen),
            (
                "203.0.113.7".to_owned(),
                SystemTime::UNIX_EPOCH + Duration::from_millis(2000),
                SystemTime::UNIX_EPOCH + Duration::from_millis(3000)
            )
        );
        assert_eq!(
            (
                found.joins[0].sent.packets,
                found.joins[0].sent.bytes,
                found.joins[0].received.packets,
                found.joins[0].received.bytes,
            ),
            (4, 400, 5, 500)
        );
        assert_eq!(found.joins[0].sent_peaks, Peaks::default());
        assert_eq!(found.joins[0].received_peaks, Peaks::default());
    }

    #[test]
    fn moves_a_saved_layout_four_join_to_peaks_with_none_saved() {
        let scratch = Scratch::new();
        let history = Database::open(&scratch.path().join("History.sqlite")).expect("a file");
        for layout in [
            super::LAYOUT_1,
            super::LAYOUT_2,
            super::LAYOUT_3,
            super::LAYOUT_4,
        ] {
            history.execute(layout).expect("an older layout");
        }
        history
            .execute(
                "PRAGMA user_version = 4; \
                 INSERT INTO sniffs(number) VALUES (1); \
                 INSERT INTO joins(sniff, address, first, last, packets_sent, bytes_sent, packets_received, bytes_received) \
                 VALUES (1, '203.0.113.7', 2000, 3000, 4, 400, 5, 500); \
                 INSERT INTO peers(address, first_seen, last_seen, sniffs, joins) \
                 VALUES ('203.0.113.7', 2000, 3000, 1, 1);",
            )
            .expect("a layout four history");
        drop(history);
        let history = File::History.open(scratch.path()).expect("it upgrades");
        assert_eq!(read_integer(&history, "PRAGMA user_version"), Ok(7));
        let found = peer(&history, Ipv4Addr::new(203, 0, 113, 7).into(), at_now())
            .expect("a query")
            .expect("the peer");
        assert_eq!(
            (found.first_seen, found.last_seen),
            (
                SystemTime::UNIX_EPOCH + Duration::from_millis(2000),
                SystemTime::UNIX_EPOCH + Duration::from_millis(3000)
            )
        );
        assert_eq!(
            (found.joins[0].sent.packets, found.joins[0].sent.bytes),
            (4, 400)
        );
        assert_eq!(found.joins[0].sent_peaks, Peaks::default());
        assert_eq!(found.joins[0].received_peaks, Peaks::default());
        assert_eq!(found.joins[0].remote_ports, None);
        assert_eq!(found.joins[0].local_ports, None);
    }

    #[test]
    fn moves_a_saved_layout_six_join_to_ports_with_none_saved() {
        let scratch = Scratch::new();
        let history = Database::open(&scratch.path().join("History.sqlite")).expect("a file");
        for layout in [
            super::LAYOUT_1,
            super::LAYOUT_2,
            super::LAYOUT_3,
            super::LAYOUT_4,
            super::LAYOUT_5,
            super::LAYOUT_6,
        ] {
            history.execute(layout).expect("an older layout");
        }
        history
            .execute(
                "PRAGMA user_version = 6; \
                 INSERT INTO sniffs(number) VALUES (1); \
                 INSERT INTO joins(sniff, address, first, last, packets_sent, bytes_sent, packets_received, bytes_received) \
                 VALUES (1, '203.0.113.7', 2000, 3000, 4, 400, 5, 500); \
                 INSERT INTO peers(address, first_seen, last_seen, sniffs, joins) \
                 VALUES ('203.0.113.7', 2000, 3000, 1, 1);",
            )
            .expect("a layout six history");
        drop(history);
        let history = File::History.open(scratch.path()).expect("it upgrades");
        assert_eq!(read_integer(&history, "PRAGMA user_version"), Ok(7));
        let found = peer(&history, Ipv4Addr::new(203, 0, 113, 7).into(), at_now())
            .expect("a query")
            .expect("the peer");
        assert_eq!(
            (found.first_seen, found.last_seen),
            (
                SystemTime::UNIX_EPOCH + Duration::from_millis(2000),
                SystemTime::UNIX_EPOCH + Duration::from_millis(3000)
            )
        );
        assert_eq!(
            (found.joins[0].sent.packets, found.joins[0].sent.bytes),
            (4, 400)
        );
        assert_eq!(found.joins[0].remote_ports, None);
        assert_eq!(found.joins[0].local_ports, None);
    }

    #[test]
    fn saves_the_ports_each_side_used_and_how_often_they_changed() {
        let Opened {
            scratch: _scratch,
            history,
            clock,
            run,
            mut recorder,
        } = opened();
        feed(
            &mut recorder,
            &history,
            &Feed::Started(run.clone()),
            clock.at(0),
        );
        for (seconds, direction, ports) in [
            (
                1,
                Direction::Sent,
                Ports {
                    local: 50_000,
                    remote: 30_740,
                },
            ),
            (
                2,
                Direction::Sent,
                Ports {
                    local: 50_001,
                    remote: 30_741,
                },
            ),
            (
                3,
                Direction::Received,
                Ports {
                    local: 50_002,
                    remote: 30_740,
                },
            ),
        ] {
            recorder.heard(
                Datagram {
                    ports,
                    direction,
                    bytes: 10,
                    time: wall(seconds),
                    ..Datagram::sample(FRIEND.into())
                },
                false,
                clock.at(seconds),
            );
        }
        recorder.save(&history, clock.at(4)).expect("it saves");
        let found = peer(&history, FRIEND.into(), at_now())
            .expect("a query")
            .expect("the friend");
        assert_eq!(
            found.joins[0].remote_ports.map(|ports| trail_parts(&ports)),
            Some((30740, 30740, vec![30741], false, 2))
        );
        assert_eq!(
            found.joins[0].local_ports.map(|ports| trail_parts(&ports)),
            Some((50000, 50002, vec![50001], false, 2))
        );
    }

    #[test]
    fn moves_a_saved_layout_five_join_to_gaps_with_none_saved() {
        let scratch = Scratch::new();
        let history = Database::open(&scratch.path().join("History.sqlite")).expect("a file");
        for layout in [
            super::LAYOUT_1,
            super::LAYOUT_2,
            super::LAYOUT_3,
            super::LAYOUT_4,
            super::LAYOUT_5,
        ] {
            history.execute(layout).expect("an older layout");
        }
        history
            .execute(
                "PRAGMA user_version = 5; \
                 INSERT INTO sniffs(number) VALUES (1); \
                 INSERT INTO joins(sniff, address, first, last, packets_sent, bytes_sent, packets_received, bytes_received) \
                 VALUES (1, '203.0.113.7', 2000, 3000, 4, 400, 5, 500); \
                 INSERT INTO peers(address, first_seen, last_seen, sniffs, joins) \
                 VALUES ('203.0.113.7', 2000, 3000, 1, 1);",
            )
            .expect("a layout five history");
        drop(history);
        let history = File::History.open(scratch.path()).expect("it upgrades");
        assert_eq!(read_integer(&history, "PRAGMA user_version"), Ok(7));
        let found = peer(&history, Ipv4Addr::new(203, 0, 113, 7).into(), at_now())
            .expect("a query")
            .expect("the peer");
        assert_eq!(
            (found.joins[0].sent.packets, found.joins[0].received.packets),
            (4, 5)
        );
        assert_eq!(found.joins[0].gaps, None);
    }

    #[test]
    fn saves_the_gaps_between_the_packets_the_peer_sent() {
        let Opened {
            scratch: _scratch,
            history,
            clock,
            run,
            mut recorder,
        } = opened();
        feed(
            &mut recorder,
            &history,
            &Feed::Started(run.clone()),
            clock.at(0),
        );
        let received_at = |millis: u64| Datagram {
            direction: Direction::Received,
            bytes: 48,
            time: wall(1) + Duration::from_millis(millis),
            ..Datagram::sample(FRIEND.into())
        };
        for millis in [1_000, 1_010, 1_020, 1_015, 1_025] {
            recorder.heard(received_at(millis), false, clock.at(1));
        }
        recorder.heard(
            Datagram {
                direction: Direction::Sent,
                bytes: 48,
                time: wall(1) + Duration::from_millis(1_030),
                ..Datagram::sample(FRIEND.into())
            },
            false,
            clock.at(1),
        );
        recorder.save(&history, clock.at(5)).expect("it saves");
        let found = peer(&history, FRIEND.into(), at_now())
            .expect("a query")
            .expect("the friend");
        assert_eq!(
            found.joins[0].gaps,
            Some(Spread {
                count: 4,
                minimum: 0,
                lower_quartile: 0,
                median: 10_000,
                upper_quartile: 10_000,
                maximum: 10_000,
            })
        );
    }

    #[test]
    fn saves_the_highest_packet_and_byte_seconds_with_their_times() {
        let Opened {
            scratch: _scratch,
            history,
            clock,
            run,
            mut recorder,
        } = opened();
        feed(
            &mut recorder,
            &history,
            &Feed::Started(run.clone()),
            clock.at(0),
        );
        for (millis, bytes) in [(0, 100), (200, 200), (500, 300)] {
            recorder.heard(
                Datagram {
                    direction: Direction::Sent,
                    bytes,
                    time: wall(1) + Duration::from_millis(millis),
                    ..Datagram::sample(FRIEND.into())
                },
                false,
                clock.at(1),
            );
        }
        recorder.heard(
            Datagram {
                direction: Direction::Sent,
                bytes: 1_000,
                time: wall(2) + Duration::from_millis(100),
                ..Datagram::sample(FRIEND.into())
            },
            false,
            clock.at(2),
        );
        recorder.save(&history, clock.at(5)).expect("it saves");
        let found = peer(&history, FRIEND.into(), at_now())
            .expect("a query")
            .expect("the friend");
        assert_eq!(
            found.joins[0].sent_peaks.packets,
            Some(Peak {
                rate: Rate {
                    packets: 3,
                    bytes: 600
                },
                start: wall(1)
            })
        );
        assert_eq!(
            found.joins[0].sent_peaks.bytes,
            Some(Peak {
                rate: Rate {
                    packets: 1,
                    bytes: 1_000
                },
                start: wall(2)
            })
        );
        assert_eq!(found.joins[0].received_peaks, Peaks::default());
    }

    #[test]
    fn saves_a_peak_only_once_its_whole_second_has_ended() {
        let Opened {
            scratch: _scratch,
            history,
            clock,
            run,
            mut recorder,
        } = opened();
        feed(
            &mut recorder,
            &history,
            &Feed::Started(run.clone()),
            clock.at(0),
        );
        recorder.heard(
            Datagram {
                direction: Direction::Sent,
                bytes: 100,
                time: wall(1) + Duration::from_millis(100),
                ..Datagram::sample(FRIEND.into())
            },
            false,
            clock.at(1),
        );
        recorder.save(&history, clock.at(1)).expect("it saves");
        let found = peer(&history, FRIEND.into(), at_now())
            .expect("a query")
            .expect("the friend");
        assert_eq!(found.joins[0].sent_peaks, Peaks::default());
        recorder.save(&history, clock.at(2)).expect("it saves");
        let found = peer(&history, FRIEND.into(), at_now())
            .expect("a query")
            .expect("the friend");
        assert_eq!(
            found.joins[0].sent_peaks.packets,
            Some(Peak {
                rate: Rate {
                    packets: 1,
                    bytes: 100
                },
                start: wall(1)
            })
        );
    }

    #[test]
    fn keeps_a_saved_layout_five_join_without_packet_sizes() {
        let scratch = Scratch::new();
        let history = Database::open(&scratch.path().join("History.sqlite")).expect("a file");
        for layout in [
            super::LAYOUT_1,
            super::LAYOUT_2,
            super::LAYOUT_3,
            super::LAYOUT_4,
            super::LAYOUT_5,
        ] {
            history.execute(layout).expect("an older layout");
        }
        history
            .execute(
                "PRAGMA user_version = 5; \
                 INSERT INTO sniffs(number) VALUES (1); \
                 INSERT INTO joins(sniff, address, first, last, packets_sent, bytes_sent, packets_received, bytes_received) \
                 VALUES (1, '203.0.113.7', 2000, 3000, 4, 400, 5, 500); \
                 INSERT INTO peers(address, first_seen, last_seen, sniffs, joins) \
                 VALUES ('203.0.113.7', 2000, 3000, 1, 1);",
            )
            .expect("a layout five history");
        drop(history);
        let history = File::History.open(scratch.path()).expect("it upgrades");
        assert_eq!(read_integer(&history, "PRAGMA user_version"), Ok(7));
        let found = peer(&history, Ipv4Addr::new(203, 0, 113, 7).into(), at_now())
            .expect("a query")
            .expect("the peer");
        let join = &found.joins[0];
        assert_eq!(
            (
                join.sent.packets,
                join.sent.bytes,
                join.sent.sizes,
                join.received.packets,
                join.received.bytes,
                join.received.sizes,
            ),
            (4, 400, None, 5, 500, None)
        );
        assert_eq!(
            join.sent.average_size().map(|average| average.to_string()),
            Some("100.0 B".to_owned())
        );
    }

    fn refused_size(packets: u64, smallest: &str, largest: &str) -> Option<DatabaseFailure> {
        let scratch = Scratch::new();
        let history = File::History.open(scratch.path()).expect("it opens");
        history
            .execute(&format!(
                "INSERT INTO sniffs(number) VALUES (1); \
                 INSERT INTO joins(sniff, address, first, last, packets_sent, bytes_sent, packets_received, bytes_received, smallest_bytes_sent, largest_bytes_sent) \
                 VALUES (1, '203.0.113.7', 0, 0, {packets}, 60, 0, 0, {smallest}, {largest}); \
                 INSERT INTO peers(address, first_seen, last_seen, sniffs, joins) \
                 VALUES ('203.0.113.7', 0, 0, 1, 1);"
            ))
            .expect("a saved join");
        peer(&history, Ipv4Addr::new(203, 0, 113, 7).into(), at_now())
            .err()
            .map(|error| error.failure().clone())
    }

    #[test]
    fn refuses_a_saved_packet_size_it_cannot_read() {
        assert_eq!(
            refused_size(1, "70000", "70000"),
            Some(DatabaseFailure::Refused(DatabaseRefusal::NotAPacketSize))
        );
        assert_eq!(
            refused_size(1, "60", "48"),
            Some(DatabaseFailure::Refused(
                DatabaseRefusal::SmallestAboveLargest
            ))
        );
        assert_eq!(
            refused_size(1, "60", "NULL"),
            Some(DatabaseFailure::Refused(DatabaseRefusal::OneSizeEnd))
        );
        assert_eq!(
            refused_size(1, "NULL", "60"),
            Some(DatabaseFailure::Refused(DatabaseRefusal::OneSizeEnd))
        );
        assert_eq!(
            refused_size(0, "60", "60"),
            Some(DatabaseFailure::Refused(
                DatabaseRefusal::SizesWithoutPacket
            ))
        );
    }

    #[test]
    fn refuses_a_saved_received_packet_size_it_cannot_read() {
        let scratch = Scratch::new();
        let history = File::History.open(scratch.path()).expect("it opens");
        history
            .execute(
                "INSERT INTO sniffs(number) VALUES (1); \
                 INSERT INTO joins(sniff, address, first, last, packets_sent, bytes_sent, packets_received, bytes_received, smallest_bytes_received, largest_bytes_received) \
                 VALUES (1, '203.0.113.7', 0, 0, 1, 60, 1, 60, 60, 48); \
                 INSERT INTO peers(address, first_seen, last_seen, sniffs, joins) \
                 VALUES ('203.0.113.7', 0, 0, 1, 1);",
            )
            .expect("a saved join");
        assert_eq!(
            peer(&history, Ipv4Addr::new(203, 0, 113, 7).into(), at_now())
                .err()
                .map(|error| error.failure().clone()),
            Some(DatabaseFailure::Refused(
                DatabaseRefusal::SmallestAboveLargest
            ))
        );
    }

    #[test]
    fn gives_each_saved_join_a_number_and_keeps_the_old_rows() {
        let scratch = Scratch::new();
        let history = Database::open(&scratch.path().join("History.sqlite")).expect("a file");
        history.execute(super::LAYOUT_1).expect("the first layout");
        history
            .execute("PRAGMA user_version = 1;")
            .expect("an older version");
        history
            .execute(
                "INSERT INTO sniffs(number, started) VALUES (1, 1000); \
                 INSERT INTO joins(sniff, address, first, last, packets_sent, bytes_sent, packets_received, bytes_received) \
                 VALUES (1, 3405803783, 2000, 3000, 4, 400, 5, 500);",
            )
            .expect("an old join");
        drop(history);
        let history = File::History.open(scratch.path()).expect("it upgrades");
        assert_eq!(read_integer(&history, "PRAGMA user_version"), Ok(7));
        assert_eq!(
            read_integer(&history, "PRAGMA application_id"),
            Ok(File::History.application())
        );
        assert_eq!(
            read_integer(
                &history,
                "SELECT count(*) FROM pragma_table_info('sniffs') WHERE name = 'started'"
            ),
            Ok(0)
        );
        let mut rows = Vec::new();
        history
            .prepare("SELECT number, sniff, address, first, last, packets_sent, bytes_sent, packets_received, bytes_received FROM joins")
            .expect("a query")
            .rows(&[], |row| {
                rows.push((
                    row.required_integer(0)?,
                    row.required_integer(1)?,
                    row.required_text(2)?,
                    row.required_integer(3)?,
                    row.required_integer(4)?,
                    row.required_integer(5)?,
                    row.required_integer(6)?,
                    row.required_integer(7)?,
                    row.required_integer(8)?,
                ));
                Ok(())
            })
            .expect("the old join");
        assert_eq!(
            rows,
            [(1, 1, "203.0.113.7".to_owned(), 2000, 3000, 4, 400, 5, 500)]
        );
        history
            .execute(
                "INSERT INTO joins(sniff, address, first, last, packets_sent, bytes_sent, packets_received, bytes_received) \
                 VALUES (1, '203.0.113.7', 2000, 4000, 1, 10, 1, 10);",
            )
            .expect("a second join at the same first");
        assert_eq!(read_integer(&history, "SELECT count(*) FROM joins"), Ok(2));
    }

    #[test]
    fn drops_the_sniff_start_time_from_a_saved_layout_two() {
        let scratch = Scratch::new();
        let history = Database::open(&scratch.path().join("History.sqlite")).expect("a file");
        history.execute(super::LAYOUT_1).expect("the first layout");
        history.execute(super::LAYOUT_2).expect("the second layout");
        history
            .execute(
                "PRAGMA user_version = 2; \
                 INSERT INTO sniffs(number, started) VALUES (7, 1000);",
            )
            .expect("a layout two sniff");
        drop(history);
        let history = File::History.open(scratch.path()).expect("it upgrades");
        assert_eq!(read_integer(&history, "PRAGMA user_version"), Ok(7));
        assert_eq!(
            read_integer(
                &history,
                "SELECT count(*) FROM pragma_table_info('sniffs') WHERE name = 'started'"
            ),
            Ok(0)
        );
        assert_eq!(read_integer(&history, "SELECT number FROM sniffs"), Ok(7));
    }

    #[test]
    fn refuses_a_saved_peer_whose_number_is_not_an_address() {
        let scratch = Scratch::new();
        let history = File::History.open(scratch.path()).expect("it opens");
        history
            .execute("INSERT INTO peers VALUES ('8589934592', 0, 0, 1, 1)")
            .expect("SQLite stores any text");
        assert_eq!(
            everyone(&history, at_now())
                .err()
                .map(|error| error.failure().clone()),
            Some(DatabaseFailure::Refused(DatabaseRefusal::NotAnAddress))
        );
    }

    #[test]
    fn refuses_a_saved_count_below_zero() {
        let scratch = Scratch::new();
        let history = File::History.open(scratch.path()).expect("it opens");
        history
            .execute("INSERT INTO peers VALUES ('203.0.113.7', 0, 0, -1, 1)")
            .expect("SQLite stores any number");
        assert_eq!(
            everyone(&history, at_now())
                .err()
                .map(|error| error.failure().clone()),
            Some(DatabaseFailure::Refused(DatabaseRefusal::CountBelowZero))
        );
    }

    #[test]
    fn refuses_a_saved_time_before_1970() {
        let scratch = Scratch::new();
        let history = File::History.open(scratch.path()).expect("it opens");
        history
            .execute("INSERT INTO peers VALUES ('203.0.113.7', 0, -1, 1, 1)")
            .expect("SQLite stores any number");
        assert_eq!(
            everyone(&history, at_now())
                .err()
                .map(|error| error.failure().clone()),
            Some(DatabaseFailure::Refused(DatabaseRefusal::UnsavedTime))
        );
    }

    #[cfg(windows)]
    #[test]
    fn refuses_a_saved_time_past_windows_range() {
        let scratch = Scratch::new();
        let history = File::History.open(scratch.path()).expect("it opens");
        history
            .execute("INSERT INTO peers VALUES ('203.0.113.7', 0, 9223372036854775807, 1, 1)")
            .expect("SQLite stores any number");
        assert_eq!(
            everyone(&history, at_now())
                .err()
                .map(|error| error.failure().clone()),
            Some(DatabaseFailure::Refused(DatabaseRefusal::UnsavedTime))
        );
    }

    #[test]
    fn refuses_a_saved_join_with_half_a_peak_or_too_many_packets() {
        let scratch = Scratch::new();
        let history = File::History.open(scratch.path()).expect("it opens");
        history
            .execute(
                "INSERT INTO sniffs(number) VALUES (1); \
                 INSERT INTO joins(sniff, address, first, last, packets_sent, bytes_sent, packets_received, bytes_received, most_packets_sent) \
                 VALUES (1, '203.0.113.7', 0, 0, 1, 48, 0, 0, 1); \
                 INSERT INTO peers(address, first_seen, last_seen, sniffs, joins) \
                 VALUES ('203.0.113.7', 0, 0, 1, 1);",
            )
            .expect("half a peak");
        assert_eq!(
            peer(&history, Ipv4Addr::new(203, 0, 113, 7).into(), at_now())
                .err()
                .map(|error| error.failure().clone()),
            Some(DatabaseFailure::Refused(DatabaseRefusal::HalfPeak))
        );
        history
            .execute(
                "DELETE FROM joins; DELETE FROM peers; \
                 INSERT INTO joins(sniff, address, first, last, packets_sent, bytes_sent, packets_received, bytes_received, most_packets_sent, most_packets_sent_bytes, most_packets_sent_at) \
                 VALUES (1, '203.0.113.7', 0, 0, 1, 48, 0, 0, 4294967296, 48, 0); \
                 INSERT INTO peers(address, first_seen, last_seen, sniffs, joins) \
                 VALUES ('203.0.113.7', 0, 0, 1, 1);",
            )
            .expect("a rate above its count");
        assert_eq!(
            peer(&history, Ipv4Addr::new(203, 0, 113, 7).into(), at_now())
                .err()
                .map(|error| error.failure().clone()),
            Some(DatabaseFailure::Refused(DatabaseRefusal::RateAboveCount))
        );
    }

    #[test]
    fn refuses_saved_gaps_that_are_not_a_spread() {
        let scratch = Scratch::new();
        let history = File::History.open(scratch.path()).expect("it opens");
        for (gaps, values, expected) in [
            ("gap_count", "1", DatabaseRefusal::HalfGapSpread),
            (
                "gap_count, gap_smallest, gap_lower_quartile, gap_median, gap_upper_quartile, gap_largest",
                "0, 0, 0, 0, 0, 0",
                DatabaseRefusal::GapCountOutsideRing,
            ),
            (
                "gap_count, gap_smallest, gap_lower_quartile, gap_median, gap_upper_quartile, gap_largest",
                "1, -1, 0, 0, 0, 0",
                DatabaseRefusal::GapNotACount,
            ),
            (
                "gap_count, gap_smallest, gap_lower_quartile, gap_median, gap_upper_quartile, gap_largest",
                "2, 20, 10, 10, 10, 10",
                DatabaseRefusal::GapsOutOfOrder,
            ),
        ] {
            history
                .execute("DELETE FROM joins; DELETE FROM peers; DELETE FROM sniffs;")
                .expect("a clear history");
            history
                .execute(&format!(
                    "INSERT INTO sniffs(number) VALUES (1); \
                     INSERT INTO joins(sniff, address, first, last, packets_sent, bytes_sent, packets_received, bytes_received, {gaps}) \
                     VALUES (1, '203.0.113.7', 0, 0, 1, 48, 2, 96, {values}); \
                     INSERT INTO peers(address, first_seen, last_seen, sniffs, joins) \
                     VALUES ('203.0.113.7', 0, 0, 1, 1);"
                ))
                .expect("a saved row");
            assert_eq!(
                peer(&history, Ipv4Addr::new(203, 0, 113, 7).into(), at_now())
                    .err()
                    .map(|error| error.failure().clone()),
                Some(DatabaseFailure::Refused(expected))
            );
        }
    }

    #[test]
    fn refuses_a_saved_join_whose_ports_do_not_fit_a_trail() {
        let scratch = Scratch::new();
        let history = File::History.open(scratch.path()).expect("it opens");
        let address = Ipv4Addr::new(203, 0, 113, 7);
        for (ports, message) in [
            (
                "3074, NULL, NULL, NULL, NULL",
                DatabaseRefusal::HalfPortTrail,
            ),
            ("70000, 61234, '', 0, 0", DatabaseRefusal::PortAboveRange),
            ("3074, 61234, 'one', 0, 3", DatabaseRefusal::NotAPort),
            (
                "3074, 61234, '2 3 4 5 6 7 8 9 10', 2, 11",
                DatabaseRefusal::PortsOffTrail,
            ),
            ("3074, 61234, '2 2', 0, 2", DatabaseRefusal::PortsOffTrail),
            ("3074, 4, '3074 2', 0, 2", DatabaseRefusal::PortsOffTrail),
            (
                "3074, 61234, '50000', 4294967296, 3",
                DatabaseRefusal::CountAboveRange,
            ),
        ] {
            history
                .execute(&format!(
                    "DELETE FROM joins; DELETE FROM peers; DELETE FROM sniffs; \
                     INSERT INTO sniffs(number) VALUES (1); \
                     INSERT INTO joins(sniff, address, first, last, packets_sent, bytes_sent, packets_received, bytes_received, remote_first, remote_last, remote_between, remote_more, remote_changes) \
                     VALUES (1, '203.0.113.7', 0, 0, 1, 48, 0, 0, {ports}); \
                     INSERT INTO peers(address, first_seen, last_seen, sniffs, joins) \
                     VALUES ('203.0.113.7', 0, 0, 1, 1);"
                ))
                .expect("a saved join");
            assert_eq!(
                peer(&history, address.into(), at_now())
                    .err()
                    .map(|error| error.failure().clone()),
                Some(DatabaseFailure::Refused(message)),
                "{ports}"
            );
        }
    }

    #[test]
    fn nothing_unsaved_means_nothing_due_even_when_the_file_breaks() {
        let Opened {
            scratch: _scratch,
            history,
            clock,
            run,
            mut recorder,
        } = opened();
        feed(
            &mut recorder,
            &history,
            &Feed::Started(run.clone()),
            clock.at(0),
        );
        feed(
            &mut recorder,
            &history,
            &datagram(FRIEND, Direction::Sent, 10, 1),
            clock.at(1),
        );
        recorder.save(&history, clock.at(6)).expect("it saves");
        history.execute("DROP TABLE joins;").expect("a broken file");
        feed(
            &mut recorder,
            &history,
            &Feed::Paused(Closing {
                run: run.number,
                statistics: None,
            }),
            clock.at(7),
        );
        assert_eq!(recorder.due(), None);
    }
}
