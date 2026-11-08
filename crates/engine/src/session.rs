mod clock;
pub(crate) mod numbers;
mod replay;
mod service;

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::{Duration, SystemTime};

use crate::datagram::{Datagram, Direction};
use crate::peers::Traffic;
use clock::{Clock, TICK};

pub use numbers::{Contradiction, Measured, Number, Numbers, Ratio, Recording, Refusal, Voice};
pub use service::{EveryAddressUnlisted, SessionService};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Owner {
    Unlisted,
    Company,
    PartyHost,
}

pub trait Owners: Send + 'static {
    fn owner(&self, address: Ipv4Addr) -> Owner;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Unconfirmed,
    Player,
    Relay,
    Service,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Active,
    Quiet,
    BehindRelay(Ipv4Addr),
    Left,
    Paused,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Join {
    pub first_packet: SystemTime,
    pub last_packet: SystemTime,
    pub sent: Traffic,
    pub received: Traffic,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rejoin {
    pub datagram: Datagram,
    pub previous_last: SystemTime,
}

impl Join {
    fn starting(datagram: &Datagram) -> Self {
        Self {
            first_packet: datagram.time,
            last_packet: datagram.time,
            sent: Traffic::default(),
            received: Traffic::default(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Idle,
    Live,
    Paused,
    Closed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Presence {
    Active,
    Quiet,
    BehindRelay(Ipv4Addr),
    Left,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Stream {
    start: Duration,
    last: Duration,
    has_sent: bool,
    has_received: bool,
    is_steady: bool,
}

impl Stream {
    fn starting(now: Duration) -> Self {
        Self {
            start: now,
            last: now,
            has_sent: false,
            has_received: false,
            is_steady: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Track {
    owner: Owner,
    sent: u64,
    received: u64,
    stream: Stream,
    has_streamed: bool,
    last_heard: Duration,
    presence: Presence,
    rejoins: u32,
    latest: Join,
    earlier: Vec<Join>,
}

impl Track {
    fn deadline(&self, numbers: &Numbers) -> Option<Duration> {
        let after = match self.presence {
            Presence::Active => numbers.quiet_after(),
            Presence::Quiet => numbers.left_after(),
            Presence::BehindRelay(_) | Presence::Left => return None,
        };
        Some(self.last_heard.saturating_add(after.amount()))
    }

    fn kind(&self, numbers: &Numbers) -> Kind {
        let enough = u64::from(numbers.packets_to_show().amount());
        match (self.owner, self.has_streamed) {
            (Owner::Unlisted, _) if self.sent >= enough && self.received >= enough => Kind::Player,
            (Owner::Unlisted, _) => Kind::Unconfirmed,
            (Owner::Company | Owner::PartyHost, true) => Kind::Relay,
            (Owner::Company | Owner::PartyHost, false) => Kind::Service,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RelayStart {
    relay: Ipv4Addr,
    at: Duration,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerSession<'session> {
    pub address: Ipv4Addr,
    pub kind: Kind,
    pub state: State,
    pub rejoins: u32,
    pub latest: Join,
    pub earlier: &'session [Join],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Session {
    numbers: Numbers,
    clock: Clock,
    phase: Phase,
    tracks: HashMap<Ipv4Addr, Track>,
    arrival_order: Vec<Ipv4Addr>,
    relay_starts: Vec<RelayStart>,
    seen: Duration,
    calm_until: Duration,
}

impl Session {
    #[must_use]
    pub fn new(numbers: Numbers) -> Self {
        Self {
            numbers,
            clock: Clock::default(),
            phase: Phase::Idle,
            tracks: HashMap::new(),
            arrival_order: Vec::new(),
            relay_starts: Vec::new(),
            seen: Duration::ZERO,
            calm_until: Duration::ZERO,
        }
    }

    #[must_use]
    pub fn numbers(&self) -> &Numbers {
        &self.numbers
    }

    #[must_use]
    pub fn phase(&self) -> Phase {
        self.phase
    }

    pub fn start(&mut self) {
        *self = Self::new(self.numbers.clone());
        self.phase = Phase::Live;
    }

    pub fn resume(&mut self) {
        match self.phase {
            Phase::Idle | Phase::Closed => self.start(),
            Phase::Paused => self.phase = Phase::Live,
            Phase::Live => {}
        }
    }

    pub fn pause(&mut self) {
        if self.phase == Phase::Live {
            self.seen = self.clock.freeze();
            self.phase = Phase::Paused;
        }
    }

    pub fn close(&mut self) {
        if self.phase != Phase::Idle {
            self.phase = Phase::Closed;
        }
    }

    pub fn advance(&mut self, at: SystemTime) {
        if self.phase == Phase::Live {
            self.seen = self.seen.max(self.clock.reading(at));
        }
    }

    pub fn record(&mut self, datagram: Datagram, owner: Owner) -> Option<Rejoin> {
        if self.phase != Phase::Live {
            return None;
        }
        self.clock.heard(datagram.time);
        let now = self.clock.reading(datagram.time);
        self.settle(now);
        let mut rejoin = None;
        let stream_gap = self.numbers.stream_gap().amount();
        let stream_lasts = self.numbers.stream_lasts().amount();
        let track = self.tracks.entry(datagram.remote).or_insert_with(|| {
            self.arrival_order.push(datagram.remote);
            Track {
                owner,
                sent: 0,
                received: 0,
                stream: Stream::starting(now),
                has_streamed: false,
                last_heard: now,
                presence: Presence::Active,
                rejoins: 0,
                latest: Join::starting(&datagram),
                earlier: Vec::new(),
            }
        });
        track.owner = owner;
        if now.saturating_sub(track.stream.last) > stream_gap {
            track.stream = Stream::starting(now);
        }
        track.stream.last = track.stream.last.max(now);
        match datagram.direction {
            Direction::Sent => track.stream.has_sent = true,
            Direction::Received => track.stream.has_received = true,
        }
        let started = (!track.stream.is_steady
            && track.stream.has_sent
            && track.stream.has_received
            && track.stream.last.saturating_sub(track.stream.start) >= stream_lasts)
            .then(|| {
                track.stream.is_steady = true;
                track.has_streamed = true;
                track.stream.start
            });
        if datagram.direction == Direction::Received {
            let was_heard = track.received > 0;
            track.received = track.received.saturating_add(1);
            track.last_heard = track.last_heard.max(now);
            match track.presence {
                Presence::Left if was_heard => {
                    track.rejoins = track.rejoins.saturating_add(1);
                    let ended = std::mem::replace(&mut track.latest, Join::starting(&datagram));
                    track.earlier.push(ended);
                    rejoin = Some(Rejoin {
                        datagram,
                        previous_last: ended.last_packet,
                    });
                }
                Presence::Left | Presence::Quiet | Presence::BehindRelay(_) | Presence::Active => {}
            }
            track.presence = Presence::Active;
        } else {
            track.sent = track.sent.saturating_add(1);
        }
        let join = &mut track.latest;
        join.last_packet = join.last_packet.max(datagram.time);
        match datagram.direction {
            Direction::Sent => join.sent.add(datagram.bytes),
            Direction::Received => join.received.add(datagram.bytes),
        }
        if let Some(deadline) = track.deadline(&self.numbers) {
            self.calm_until = self.calm_until.min(deadline);
        }
        let is_relay = track.kind(&self.numbers) == Kind::Relay;
        if let Some(at) = started.filter(|_| is_relay) {
            let start = RelayStart {
                relay: datagram.remote,
                at,
            };
            self.relay_starts.push(start);
            self.gather(start);
        }
        rejoin
    }

    #[must_use]
    pub fn next_change(&self) -> Option<SystemTime> {
        if self.phase != Phase::Live {
            return None;
        }
        let quiet_after = self.numbers.quiet_after().amount();
        let left_after = self.numbers.left_after().amount();
        self.tracks
            .values()
            .flat_map(|track| {
                let afters = match track.presence {
                    Presence::Active => [Some(quiet_after), Some(left_after)],
                    Presence::Quiet => [Some(left_after), None],
                    Presence::BehindRelay(_) | Presence::Left => [None, None],
                };
                afters
                    .into_iter()
                    .flatten()
                    .map(|after| track.last_heard.saturating_add(after).saturating_add(TICK))
            })
            .filter(|due| *due > self.seen)
            .min()
            .and_then(|due| self.clock.moment(due))
    }

    pub fn peers(&self) -> impl Iterator<Item = PeerSession<'_>> {
        self.arrival_order
            .iter()
            .filter_map(|address| self.peer(*address))
    }

    #[must_use]
    pub fn peer(&self, address: Ipv4Addr) -> Option<PeerSession<'_>> {
        let track = self.tracks.get(&address)?;
        let mut latest = track.latest;
        let presence = match self.timed(track) {
            Presence::BehindRelay(relay) => {
                match self
                    .tracks
                    .get(&relay)
                    .filter(|relay| self.timed(relay) == Presence::Left)
                {
                    Some(relay) => {
                        latest.last_packet = latest.last_packet.max(relay.latest.last_packet);
                        Presence::Left
                    }
                    None => Presence::BehindRelay(relay),
                }
            }
            presence => presence,
        };
        let state = match (presence, self.phase) {
            (Presence::Left, _) => State::Left,
            (_, Phase::Paused) => State::Paused,
            (Presence::Active, _) => State::Active,
            (Presence::Quiet, _) => State::Quiet,
            (Presence::BehindRelay(relay), _) => State::BehindRelay(relay),
        };
        Some(PeerSession {
            address,
            kind: track.kind(&self.numbers),
            state,
            rejoins: track.rejoins,
            latest,
            earlier: &track.earlier,
        })
    }

    fn timed(&self, track: &Track) -> Presence {
        let silence = self.seen.saturating_sub(track.last_heard);
        match track.presence {
            Presence::Active | Presence::Quiet if silence > self.numbers.left_after().amount() => {
                Presence::Left
            }
            Presence::Active if silence > self.numbers.quiet_after().amount() => Presence::Quiet,
            presence => presence,
        }
    }

    fn settle(&mut self, now: Duration) {
        self.seen = self.seen.max(now);
        let turned_quiet = if now > self.calm_until {
            self.walk(now)
        } else {
            Vec::new()
        };
        let within = self.numbers.together_within().amount();
        let left_after = self.numbers.left_after().amount();
        self.relay_starts
            .retain(|start| start.at.saturating_add(within).saturating_add(left_after) >= now);
        for address in turned_quiet {
            let heard = self.tracks.get(&address).map(|track| track.last_heard);
            let starts: Vec<RelayStart> = self
                .relay_starts
                .iter()
                .filter(|start| heard.is_some_and(|heard| distance(heard, start.at) <= within))
                .copied()
                .collect();
            for start in starts {
                self.gather(start);
            }
        }
    }

    fn walk(&mut self, now: Duration) -> Vec<Ipv4Addr> {
        let quiet_after = self.numbers.quiet_after().amount();
        let left_after = self.numbers.left_after().amount();
        let mut turned_quiet = Vec::new();
        for (address, track) in &mut self.tracks {
            let silence = now.saturating_sub(track.last_heard);
            if track.presence == Presence::Active && silence > quiet_after {
                track.presence = Presence::Quiet;
                turned_quiet.push(*address);
            }
            if track.presence == Presence::Quiet && silence > left_after {
                track.presence = Presence::Left;
            }
        }
        let left: HashMap<Ipv4Addr, SystemTime> = self
            .tracks
            .iter()
            .filter(|(_, track)| track.presence == Presence::Left)
            .map(|(address, track)| (*address, track.latest.last_packet))
            .collect();
        let leaving = self.tracks.values_mut().filter_map(|track| {
            let presence = track.presence;
            match presence {
                Presence::BehindRelay(relay) => left.get(&relay).map(|at| (track, *at)),
                Presence::Active | Presence::Quiet | Presence::Left => None,
            }
        });
        for (track, relay_left) in leaving {
            track.presence = Presence::Left;
            track.latest.last_packet = track.latest.last_packet.max(relay_left);
        }
        let numbers = &self.numbers;
        self.calm_until = self
            .tracks
            .values()
            .filter_map(|track| track.deadline(numbers))
            .min()
            .unwrap_or(Duration::MAX);
        turned_quiet
    }

    fn gather(&mut self, start: RelayStart) {
        let within = self.numbers.together_within().amount();
        let count = u64::from(self.numbers.together_count().amount());
        let numbers = &self.numbers;
        let wave: Vec<Ipv4Addr> = self
            .tracks
            .iter()
            .filter(|(_, track)| {
                matches!(track.presence, Presence::Quiet)
                    || track.presence == Presence::BehindRelay(start.relay)
            })
            .filter(|(_, track)| track.kind(numbers) == Kind::Player)
            .filter(|(_, track)| distance(track.last_heard, start.at) <= within)
            .map(|(address, _)| *address)
            .collect();
        let is_relay_here = self
            .tracks
            .get(&start.relay)
            .is_some_and(|relay| relay.presence != Presence::Left);
        if is_relay_here && u64::try_from(wave.len()).unwrap_or(u64::MAX) >= count {
            for address in wave {
                if let Some(track) = self.tracks.get_mut(&address) {
                    track.presence = Presence::BehindRelay(start.relay);
                }
            }
        }
    }
}

fn distance(first: Duration, second: Duration) -> Duration {
    first.abs_diff(second)
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::time::{Duration, SystemTime};

    use super::numbers::tests::report_with;
    use super::{Kind, Numbers, Owner, Phase, Session, State};
    use crate::datagram::{Datagram, Direction, Ports};

    const PLAYERS: [[u8; 4]; 3] = [[81, 12, 40, 7], [86, 4, 11, 200], [92, 170, 3, 9]];
    const RELAY: [u8; 4] = [185, 56, 65, 10];

    fn at(milliseconds: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH
            + Duration::from_secs(1_793_999_534)
            + Duration::from_millis(milliseconds)
    }

    fn session() -> Session {
        let report = report_with(
            "Together count",
            Some("3 peers, from 1 relay switch, the fewest seen"),
        );
        let mut session = Session::new(Numbers::read(&report).expect("the report reads"));
        session.start();
        session
    }

    fn packet(
        session: &mut Session,
        remote: [u8; 4],
        direction: Direction,
        milliseconds: u64,
        owner: Owner,
    ) {
        session.record(
            Datagram {
                remote: Ipv4Addr::from(remote),
                local: Ipv4Addr::new(192, 168, 137, 23),
                hardware: None,
                ports: Ports {
                    local: 6672,
                    remote: 6672,
                },
                direction,
                bytes: 120,
                time: at(milliseconds),
            },
            owner,
        );
    }

    fn play(
        session: &mut Session,
        remote: [u8; 4],
        milliseconds: std::ops::Range<u64>,
        owner: Owner,
    ) {
        for moment in milliseconds.step_by(100) {
            packet(session, remote, Direction::Sent, moment, owner);
            packet(session, remote, Direction::Received, moment, owner);
        }
    }

    fn state(session: &Session, remote: [u8; 4]) -> Option<(Kind, State, u32, usize)> {
        session
            .peer(Ipv4Addr::from(remote))
            .map(|peer| (peer.kind, peer.state, peer.rejoins, peer.earlier.len() + 1))
    }

    #[test]
    fn a_player_turns_quiet_then_left_and_only_a_packet_after_left_is_a_rejoin() {
        let mut session = session();
        play(&mut session, PLAYERS[0], 0..10_000, Owner::Unlisted);
        assert_eq!(
            state(&session, PLAYERS[0]),
            Some((Kind::Player, State::Active, 0, 1))
        );
        let quiet_at = at(9_900) + Duration::from_millis(4_218) + Duration::from_micros(1);
        assert_eq!(session.next_change(), Some(quiet_at));
        session.advance(quiet_at - Duration::from_micros(1));
        assert_eq!(
            state(&session, PLAYERS[0]),
            Some((Kind::Player, State::Active, 0, 1))
        );
        session.advance(quiet_at);
        assert_eq!(
            state(&session, PLAYERS[0]),
            Some((Kind::Player, State::Quiet, 0, 1))
        );
        assert_eq!(
            session.next_change(),
            Some(at(9_900) + Duration::from_millis(31_500) + Duration::from_micros(1))
        );
        packet(
            &mut session,
            PLAYERS[1],
            Direction::Sent,
            15_000,
            Owner::Unlisted,
        );
        assert_eq!(
            session.next_change(),
            Some(at(15_000) + Duration::from_millis(4_218) + Duration::from_micros(1))
        );
        packet(
            &mut session,
            PLAYERS[0],
            Direction::Received,
            20_000,
            Owner::Unlisted,
        );
        assert_eq!(
            state(&session, PLAYERS[0]),
            Some((Kind::Player, State::Active, 0, 1))
        );
        packet(
            &mut session,
            PLAYERS[0],
            Direction::Sent,
            60_000,
            Owner::Unlisted,
        );
        assert_eq!(
            state(&session, PLAYERS[0]),
            Some((Kind::Player, State::Left, 0, 1))
        );
        assert_eq!(session.next_change(), None);
        packet(
            &mut session,
            PLAYERS[0],
            Direction::Received,
            61_000,
            Owner::Unlisted,
        );
        let peer = session.peer(Ipv4Addr::from(PLAYERS[0])).expect("a peer");
        assert_eq!(
            (peer.state, peer.rejoins, peer.earlier.len() + 1),
            (State::Active, 1, 2)
        );
        assert_eq!(
            (peer.earlier[0].first_packet, peer.earlier[0].last_packet),
            (at(0), at(60_000))
        );
        assert_eq!(
            (
                peer.earlier[0].sent.packets,
                peer.earlier[0].received.packets
            ),
            (101, 101)
        );
        assert_eq!(
            (peer.latest.first_packet, peer.latest.received.bytes),
            (at(61_000), 120)
        );
    }

    #[test]
    fn a_pause_stops_every_timer_and_shows_peers_as_paused() {
        let mut session = session();
        assert_eq!(session.next_change(), None);
        play(&mut session, PLAYERS[0], 0..1_000, Owner::Unlisted);
        play(&mut session, PLAYERS[1], 0..1_000, Owner::Unlisted);
        play(&mut session, PLAYERS[1], 40_000..40_500, Owner::Unlisted);
        assert_eq!(
            state(&session, PLAYERS[0]).map(|peer| peer.1),
            Some(State::Left)
        );
        session.advance(at(46_000));
        assert_eq!(
            state(&session, PLAYERS[1]).map(|peer| peer.1),
            Some(State::Quiet)
        );
        session.pause();
        session.pause();
        assert_eq!(session.phase(), Phase::Paused);
        assert_eq!(
            state(&session, PLAYERS[0]).map(|peer| peer.1),
            Some(State::Left)
        );
        assert_eq!(
            state(&session, PLAYERS[1]).map(|peer| peer.1),
            Some(State::Paused)
        );
        assert_eq!(session.next_change(), None);
        session.advance(at(500_000));
        packet(
            &mut session,
            PLAYERS[2],
            Direction::Received,
            500_000,
            Owner::Unlisted,
        );
        assert_eq!(state(&session, PLAYERS[2]), None);
        session.resume();
        session.resume();
        assert_eq!(session.next_change(), None);
        assert_eq!(
            state(&session, PLAYERS[1]).map(|peer| peer.1),
            Some(State::Active)
        );
        packet(
            &mut session,
            PLAYERS[2],
            Direction::Received,
            900_000,
            Owner::Unlisted,
        );
        let left_at = at(900_000) + Duration::from_millis(31_500) + Duration::from_micros(1);
        assert_eq!(
            session.next_change(),
            Some(at(900_000) + Duration::from_millis(4_218) + Duration::from_micros(1))
        );
        session.advance(left_at - Duration::from_micros(1));
        assert_eq!(
            state(&session, PLAYERS[1]).map(|peer| peer.1),
            Some(State::Quiet)
        );
        session.advance(left_at);
        assert_eq!(
            state(&session, PLAYERS[1]).map(|peer| peer.1),
            Some(State::Left)
        );
        session.close();
        assert_eq!(session.phase(), Phase::Closed);
        assert_eq!(session.numbers().together_count().amount(), 3);
        assert_eq!(session.next_change(), None);
        assert_eq!(
            state(&session, PLAYERS[1]).map(|peer| peer.1),
            Some(State::Left)
        );
        packet(
            &mut session,
            PLAYERS[1],
            Direction::Received,
            927_000,
            Owner::Unlisted,
        );
        assert_eq!(
            state(&session, PLAYERS[1]).map(|peer| peer.1),
            Some(State::Left)
        );
        session.resume();
        assert_eq!((session.phase(), session.peers().count()), (Phase::Live, 0));
    }

    #[test]
    fn a_player_talks_both_ways_and_a_relay_streams() {
        let mut session = session();
        for moment in [0, 10, 20] {
            packet(
                &mut session,
                PLAYERS[0],
                Direction::Sent,
                moment,
                Owner::Unlisted,
            );
            packet(
                &mut session,
                PLAYERS[0],
                Direction::Received,
                moment,
                Owner::Unlisted,
            );
        }
        assert_eq!(
            state(&session, PLAYERS[0]).map(|peer| peer.0),
            Some(Kind::Player)
        );
        for moment in 0..100 {
            packet(
                &mut session,
                PLAYERS[1],
                Direction::Sent,
                moment * 10,
                Owner::Unlisted,
            );
        }
        packet(
            &mut session,
            PLAYERS[1],
            Direction::Received,
            1_000,
            Owner::Unlisted,
        );
        packet(
            &mut session,
            PLAYERS[1],
            Direction::Received,
            1_010,
            Owner::Unlisted,
        );
        assert_eq!(
            state(&session, PLAYERS[1]).map(|peer| peer.0),
            Some(Kind::Unconfirmed)
        );
        for moment in (0..20_000).step_by(1_000) {
            packet(
                &mut session,
                RELAY,
                Direction::Received,
                moment,
                Owner::Company,
            );
        }
        assert_eq!(
            state(&session, RELAY).map(|peer| peer.0),
            Some(Kind::Service)
        );
        play(&mut session, RELAY, 20_000..25_000, Owner::PartyHost);
        assert_eq!(
            state(&session, RELAY).map(|peer| peer.0),
            Some(Kind::Service)
        );
        play(&mut session, RELAY, 25_000..25_200, Owner::PartyHost);
        assert_eq!(state(&session, RELAY).map(|peer| peer.0), Some(Kind::Relay));
        packet(
            &mut session,
            RELAY,
            Direction::Received,
            60_000,
            Owner::Company,
        );
        assert_eq!(state(&session, RELAY).map(|peer| peer.0), Some(Kind::Relay));
        packet(
            &mut session,
            PLAYERS[0],
            Direction::Received,
            60_000,
            Owner::Company,
        );
        assert_eq!(
            state(&session, PLAYERS[0]).map(|peer| peer.0),
            Some(Kind::Service)
        );
        let order: Vec<Ipv4Addr> = session.peers().map(|peer| peer.address).collect();
        assert_eq!(order, [PLAYERS[0], PLAYERS[1], RELAY].map(Ipv4Addr::from));
    }

    #[test]
    fn a_one_way_stream_never_makes_a_relay() {
        for direction in [Direction::Sent, Direction::Received] {
            let mut session = session();
            for moment in (0..6_000).step_by(100) {
                packet(&mut session, RELAY, direction, moment, Owner::Company);
            }
            assert_eq!(
                state(&session, RELAY).map(|peer| peer.0),
                Some(Kind::Service)
            );
        }
    }

    #[test]
    fn a_threshold_reached_exactly_is_not_yet_passed() {
        let mut session = session();
        for moment in (0..6_000).step_by(412) {
            packet(&mut session, RELAY, Direction::Sent, moment, Owner::Company);
            packet(
                &mut session,
                RELAY,
                Direction::Received,
                moment,
                Owner::Company,
            );
        }
        assert_eq!(state(&session, RELAY).map(|peer| peer.0), Some(Kind::Relay));
        let mut session = self::session();
        play(&mut session, PLAYERS[0], 0..1_000, Owner::Unlisted);
        packet(
            &mut session,
            PLAYERS[1],
            Direction::Sent,
            900 + 4_218,
            Owner::Unlisted,
        );
        assert_eq!(
            state(&session, PLAYERS[0]).map(|peer| peer.1),
            Some(State::Active)
        );
        packet(
            &mut session,
            PLAYERS[1],
            Direction::Sent,
            900 + 31_500,
            Owner::Unlisted,
        );
        assert_eq!(
            state(&session, PLAYERS[0]).map(|peer| peer.1),
            Some(State::Quiet)
        );
    }

    #[test]
    fn a_late_packet_never_moves_the_last_one_back() {
        let mut session = session();
        play(&mut session, PLAYERS[0], 0..10_000, Owner::Unlisted);
        packet(
            &mut session,
            PLAYERS[0],
            Direction::Received,
            5_000,
            Owner::Unlisted,
        );
        assert_eq!(
            session.next_change(),
            Some(at(9_900) + Duration::from_millis(4_218) + Duration::from_micros(1))
        );
        session.advance(at(10_000));
        assert_eq!(
            state(&session, PLAYERS[0]).map(|peer| peer.1),
            Some(State::Active)
        );
    }

    #[test]
    fn a_first_answer_after_a_long_wait_is_a_join_not_a_rejoin() {
        let mut session = session();
        for moment in (0..40_000).step_by(100) {
            packet(
                &mut session,
                PLAYERS[0],
                Direction::Sent,
                moment,
                Owner::Unlisted,
            );
        }
        for moment in [40_000, 40_100, 40_200] {
            packet(
                &mut session,
                PLAYERS[0],
                Direction::Received,
                moment,
                Owner::Unlisted,
            );
        }
        assert_eq!(
            state(&session, PLAYERS[0]),
            Some((Kind::Player, State::Active, 0, 1))
        );
    }

    fn wave(players: &[[u8; 4]], relay_from: u64) -> Session {
        let mut session = session();
        for player in players {
            play(&mut session, *player, 0..10_000, Owner::Unlisted);
        }
        play(&mut session, RELAY, relay_from..120_000, Owner::Company);
        session
    }

    #[test]
    fn players_going_quiet_together_as_a_relay_starts_are_behind_it_until_it_leaves() {
        for relay_from in [8_500, 9_500] {
            let mut session = wave(&PLAYERS, relay_from);
            for player in PLAYERS {
                assert_eq!(
                    state(&session, player).map(|peer| peer.1),
                    Some(State::BehindRelay(Ipv4Addr::from(RELAY))),
                    "{relay_from}"
                );
            }
            session.advance(at(120_000 + 4_218));
            assert_eq!(
                state(&session, RELAY).map(|peer| peer.1),
                Some(State::Quiet)
            );
            assert_eq!(
                state(&session, PLAYERS[0]).map(|peer| peer.1),
                Some(State::BehindRelay(Ipv4Addr::from(RELAY)))
            );
            session.advance(at(120_000 + 31_500));
            assert_eq!(
                state(&session, PLAYERS[0]).map(|peer| peer.1),
                Some(State::Left)
            );
            let joins = session
                .peer(Ipv4Addr::from(PLAYERS[1]))
                .map(|peer| peer.latest.last_packet);
            assert_eq!(joins, Some(at(119_900)));
            packet(
                &mut session,
                PLAYERS[1],
                Direction::Received,
                160_000,
                Owner::Unlisted,
            );
            let peer = session.peer(Ipv4Addr::from(PLAYERS[1])).expect("a peer");
            assert_eq!(
                (peer.state, peer.rejoins, peer.earlier[0].last_packet),
                (State::Active, 1, at(119_900))
            );
        }
        let mut session = wave(&PLAYERS, 9_500);
        packet(
            &mut session,
            PLAYERS[2],
            Direction::Received,
            120_000,
            Owner::Unlisted,
        );
        assert_eq!(
            state(&session, PLAYERS[2]),
            Some((Kind::Player, State::Active, 0, 1))
        );
    }

    #[test]
    fn players_back_after_leaving_still_go_quiet_together_behind_a_relay() {
        let mut session = session();
        for player in PLAYERS {
            play(&mut session, player, 0..1_000, Owner::Unlisted);
        }
        packet(&mut session, RELAY, Direction::Sent, 33_000, Owner::Company);
        assert_eq!(
            state(&session, PLAYERS[0]).map(|peer| peer.1),
            Some(State::Left)
        );
        for player in PLAYERS {
            play(&mut session, player, 40_000..50_000, Owner::Unlisted);
        }
        play(&mut session, RELAY, 49_500..60_000, Owner::Company);
        for player in PLAYERS {
            assert_eq!(
                state(&session, player),
                Some((
                    Kind::Player,
                    State::BehindRelay(Ipv4Addr::from(RELAY)),
                    1,
                    2
                ))
            );
        }
    }

    #[test]
    fn a_player_going_quiet_just_after_the_wave_still_joins_it() {
        let late = [95, 42, 18, 3];
        let mut session = session();
        for player in PLAYERS {
            play(&mut session, player, 0..10_000, Owner::Unlisted);
        }
        play(&mut session, late, 0..11_300, Owner::Unlisted);
        play(&mut session, RELAY, 9_500..15_000, Owner::Company);
        let behind = Some(State::BehindRelay(Ipv4Addr::from(RELAY)));
        assert_eq!(state(&session, PLAYERS[0]).map(|peer| peer.1), behind);
        assert_eq!(
            state(&session, late).map(|peer| peer.1),
            Some(State::Active)
        );
        play(&mut session, RELAY, 15_000..30_000, Owner::Company);
        assert_eq!(state(&session, late).map(|peer| peer.1), behind);
    }

    #[test]
    fn players_behind_one_relay_never_count_toward_another() {
        let lone = [95, 42, 18, 4];
        let other_relay = [185, 56, 66, 20];
        let mut session = session();
        for player in PLAYERS {
            play(&mut session, player, 0..10_000, Owner::Unlisted);
        }
        play(&mut session, lone, 0..11_600, Owner::Unlisted);
        play(&mut session, RELAY, 9_500..30_000, Owner::Company);
        play(&mut session, other_relay, 11_700..30_000, Owner::Company);
        assert_eq!(
            state(&session, other_relay).map(|peer| peer.0),
            Some(Kind::Relay)
        );
        assert_eq!(state(&session, lone).map(|peer| peer.1), Some(State::Quiet));
        assert_eq!(
            state(&session, PLAYERS[0]).map(|peer| peer.1),
            Some(State::BehindRelay(Ipv4Addr::from(RELAY)))
        );
    }

    #[test]
    fn too_few_players_or_a_relay_far_from_them_mean_nobody_is_behind_a_relay() {
        for (players, relay_from) in [
            (&PLAYERS[..2], 9_500),
            (&PLAYERS[..], 4_000),
            (&PLAYERS[..], 12_500),
        ] {
            let mut session = wave(players, relay_from);
            assert_eq!(
                state(&session, PLAYERS[0]).map(|peer| peer.1),
                Some(State::Left),
                "{relay_from}"
            );
            session.advance(at(119_000));
            assert_eq!(
                state(&session, PLAYERS[1]).map(|peer| peer.1),
                Some(State::Left)
            );
        }
    }
}
