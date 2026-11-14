mod clock;
pub(crate) mod numbers;
mod replay;
mod service;

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::net::IpAddr;
use std::time::{Duration, Instant, SystemTime};

use crate::datagram::{Datagram, Direction};
use crate::peers::Traffic;
use crate::recording::RunLifecycle;
use crate::times::Times;
use clock::{Clock, TICK};

pub use numbers::{Contradiction, HEADING, Measured, Measurement, Numbers, Ratio, Refusal, Voice};
pub use service::{EveryAddressUnlisted, SessionService};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Owner {
    Unlisted,
    Company,
    PartyHost,
}

pub trait Owners: Send + 'static {
    fn owner(&self, address: IpAddr) -> Owner;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Unconfirmed,
    Player,
    Relay,
    Service,
}

impl fmt::Display for Kind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Unconfirmed => "Unconfirmed",
            Self::Player => "Player",
            Self::Relay => "Relay",
            Self::Service => "Service",
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Active,
    Quiet,
    BehindRelay(IpAddr),
    Left,
    Paused,
}

impl fmt::Display for State {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Active => formatter.write_str("active"),
            Self::Quiet => formatter.write_str("quiet"),
            Self::BehindRelay(relay) => write!(formatter, "behind relay {relay}"),
            Self::Left => formatter.write_str("left"),
            Self::Paused => formatter.write_str("paused"),
        }
    }
}

impl State {
    fn is_left(self) -> bool {
        matches!(self, Self::Left)
    }

    fn deadline(self, since: Duration, numbers: &Numbers) -> Option<Duration> {
        self.next(since, numbers).map(|(at, _)| at)
    }

    fn next(self, since: Duration, numbers: &Numbers) -> Option<(Duration, Self)> {
        match self {
            Self::Active => Some((
                since.saturating_add(numbers.quiet_after().amount()),
                Self::Quiet,
            )),
            Self::Quiet => Some((
                since.saturating_add(numbers.left_after().amount()),
                Self::Left,
            )),
            Self::BehindRelay(_) | Self::Left | Self::Paused => None,
        }
    }

    fn settle_to(&mut self, since: Duration, now: Duration, numbers: &Numbers) {
        while let Some((at, next)) = self.next(since, numbers) {
            if now <= at {
                break;
            }
            *self = next;
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Join {
    pub first_packet: SystemTime,
    pub last_packet: SystemTime,
    pub sent: Traffic,
    pub received: Traffic,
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
enum Stream {
    Building {
        start: Duration,
        last: Duration,
        has_sent: bool,
        has_received: bool,
    },
    Steady {
        since: Duration,
        last: Duration,
        is_recognised: bool,
    },
}

impl Stream {
    fn starting(now: Duration) -> Self {
        Self::Building {
            start: now,
            last: now,
            has_sent: false,
            has_received: false,
        }
    }

    fn last(self) -> Duration {
        match self {
            Self::Building { last, .. } | Self::Steady { last, .. } => last,
        }
    }

    fn has_steadied(&mut self, now: Duration, direction: Direction, lasts: Duration) -> bool {
        match self {
            Self::Steady { last, .. } => {
                *last = (*last).max(now);
                false
            }
            Self::Building {
                start,
                last,
                has_sent,
                has_received,
            } => {
                let start = *start;
                let last = (*last).max(now);
                *direction.pick(&mut *has_sent, &mut *has_received) = true;
                let has_sent = *has_sent;
                let has_received = *has_received;
                let is_steady = has_sent && has_received && last.saturating_sub(start) > lasts;
                *self = if is_steady {
                    Self::Steady {
                        since: start,
                        last,
                        is_recognised: false,
                    }
                } else {
                    Self::Building {
                        start,
                        last,
                        has_sent,
                        has_received,
                    }
                };
                is_steady
            }
        }
    }

    fn recognise(&mut self) -> Option<Duration> {
        match self {
            Self::Steady {
                since,
                is_recognised,
                ..
            } if !*is_recognised => {
                *is_recognised = true;
                Some(*since)
            }
            Self::Building { .. } | Self::Steady { .. } => None,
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
    presence: State,
    since: Duration,
    latest: Join,
    earlier: Vec<Join>,
}

impl Track {
    fn starting(owner: Owner, datagram: &Datagram, now: Duration) -> Self {
        Self {
            owner,
            sent: 0,
            received: 0,
            stream: Stream::starting(now),
            has_streamed: false,
            presence: State::Active,
            since: now,
            latest: Join::starting(datagram),
            earlier: Vec::new(),
        }
    }

    fn has_heard(&mut self, datagram: &Datagram, now: Duration, numbers: &Numbers) -> bool {
        let stream_gap = numbers.stream_gap().amount();
        let stream_lasts = numbers.stream_lasts().amount();
        if now.saturating_sub(self.stream.last()) > stream_gap {
            self.stream = Stream::starting(now);
        }
        if self
            .stream
            .has_steadied(now, datagram.direction, stream_lasts)
        {
            self.has_streamed = true;
        }
        match datagram.direction {
            Direction::Sent => self.sent = self.sent.saturating_add(1),
            Direction::Received => self.received = self.received.saturating_add(1),
        }
        let is_after_last = now > self.since;
        let is_join_start = self.presence.is_left() && is_after_last;
        if is_join_start {
            let ended = std::mem::replace(&mut self.latest, Join::starting(datagram));
            self.earlier.push(ended);
        }
        self.since = self.since.max(now);
        if is_after_last {
            self.presence = State::Active;
        }
        if !self.presence.is_left() {
            let join = &mut self.latest;
            join.last_packet = join.last_packet.max(datagram.time);
            match datagram.direction {
                Direction::Sent => join.sent.add(datagram.bytes),
                Direction::Received => join.received.add(datagram.bytes),
            }
        }
        is_join_start
    }

    fn deadline(&self, numbers: &Numbers) -> Option<Duration> {
        self.presence.deadline(self.since, numbers)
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
    relay: IpAddr,
    at: Duration,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerSession<'session> {
    pub address: IpAddr,
    pub kind: Kind,
    pub state: State,
    pub rejoins: u32,
    pub times: Times,
    pub latest: Join,
    pub earlier: &'session [Join],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Session {
    numbers: Numbers,
    clock: Clock,
    phase: Phase,
    tracks: HashMap<IpAddr, Track>,
    arrival_order: Vec<IpAddr>,
    relay_starts: Vec<RelayStart>,
    seen: Duration,
    deadlines: BTreeMap<Duration, usize>,
    feeds_seen: u64,
}

impl Session {
    #[must_use]
    pub(crate) fn new(numbers: Numbers) -> Self {
        Self {
            numbers,
            clock: Clock::default(),
            phase: Phase::Idle,
            tracks: HashMap::new(),
            arrival_order: Vec::new(),
            relay_starts: Vec::new(),
            seen: Duration::ZERO,
            deadlines: BTreeMap::new(),
            feeds_seen: 0,
        }
    }

    #[cfg(test)]
    #[must_use]
    fn numbers(&self) -> &Numbers {
        &self.numbers
    }

    #[cfg(test)]
    #[must_use]
    fn phase(&self) -> Phase {
        self.phase
    }

    #[must_use]
    pub fn feeds_seen(&self) -> u64 {
        self.feeds_seen
    }

    pub(crate) fn saw_feed(&mut self) {
        self.feeds_seen = self.feeds_seen.saturating_add(1);
    }

    fn apply(&mut self, lifecycle: RunLifecycle, at: SystemTime, instant: Instant) {
        match lifecycle {
            RunLifecycle::Started => self.start(),
            RunLifecycle::Resumed => self.resume(at, instant),
            RunLifecycle::Paused => self.pause(at),
            RunLifecycle::Closed => self.close(),
        }
    }

    fn start(&mut self) {
        let feeds_seen = self.feeds_seen;
        *self = Self::new(self.numbers.clone());
        self.phase = Phase::Live;
        self.feeds_seen = feeds_seen;
    }

    fn resume(&mut self, at: SystemTime, instant: Instant) {
        match self.phase {
            Phase::Idle | Phase::Closed => self.start(),
            Phase::Paused => self.phase = Phase::Live,
            Phase::Live => return,
        }
        self.clock.heard(at, instant);
    }

    fn pause(&mut self, at: SystemTime) {
        if self.phase == Phase::Live {
            let reading = self.clock.reading(at).max(self.seen);
            let frozen = self.clock.freeze(reading);
            self.settle(frozen);
            self.phase = Phase::Paused;
        }
    }

    fn close(&mut self) {
        if self.phase != Phase::Idle {
            self.phase = Phase::Closed;
        }
    }

    fn advance(&mut self, at: SystemTime) {
        if self.phase == Phase::Live {
            self.settle(self.clock.reading(at));
        }
    }

    fn has_rejoined(&mut self, datagram: Datagram, owner: Owner, instant: Instant) -> bool {
        if self.phase == Phase::Idle {
            self.start();
        }
        if self.phase != Phase::Live {
            return false;
        }
        let now = self.clock.heard(datagram.time, instant);
        self.settle(now);
        let remote = datagram.remote;
        let before = self
            .tracks
            .get(&remote)
            .and_then(|track| track.deadline(&self.numbers));
        let track = self.tracks.entry(remote).or_insert_with(|| {
            self.arrival_order.push(remote);
            Track::starting(owner, &datagram, now)
        });
        track.owner = owner;
        let is_join_start = track.has_heard(&datagram, now, &self.numbers);
        let after = track.deadline(&self.numbers);
        let recognised = if track.kind(&self.numbers) == Kind::Relay {
            track.stream.recognise()
        } else {
            None
        };
        self.move_deadline(before, after);
        if let Some(at) = recognised {
            let start = RelayStart { relay: remote, at };
            self.relay_starts.push(start);
            self.gather(start);
        }
        is_join_start
    }

    fn move_deadline(&mut self, before: Option<Duration>, after: Option<Duration>) {
        if before == after {
            return;
        }
        if let Some(before) = before
            && let Some(count) = self.deadlines.get_mut(&before)
        {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.deadlines.remove(&before);
            }
        }
        if let Some(after) = after {
            let count = self.deadlines.entry(after).or_insert(0);
            *count = count.saturating_add(1);
        }
    }

    #[must_use]
    fn next_change(&self) -> Option<SystemTime> {
        if self.phase != Phase::Live {
            return None;
        }
        let next = self.deadlines.keys().next()?.saturating_add(TICK);
        self.clock.moment(next.max(self.seen.saturating_add(TICK)))
    }

    #[must_use]
    fn next_wake(&self) -> Option<Instant> {
        let next = self.next_change()?;
        self.clock.instant_at(next)
    }

    #[must_use]
    fn time_at(&self, instant: Instant) -> Option<SystemTime> {
        self.clock.time_at(instant)
    }

    #[cfg(test)]
    fn peers(&self) -> impl Iterator<Item = PeerSession<'_>> {
        self.arrival_order
            .iter()
            .filter_map(|address| self.peer(*address))
    }

    #[must_use]
    pub(crate) fn peer(&self, address: IpAddr) -> Option<PeerSession<'_>> {
        let track = self.tracks.get(&address)?;
        let state = match (track.presence, self.phase) {
            (State::Left, _) => State::Left,
            (_, Phase::Paused) => State::Paused,
            (state, _) => state,
        };
        let rejoins = u32::try_from(track.earlier.len()).unwrap_or(u32::MAX);
        let mut times = Times {
            rejoins: u64::from(rejoins),
            first_seen: track.latest.first_packet,
            last_seen: track.latest.last_packet,
            last_rejoin: None,
            stayed: Duration::ZERO,
        };
        for join in track.earlier.iter().chain(std::iter::once(&track.latest)) {
            times.first_seen = times.first_seen.min(join.first_packet);
            times.last_seen = times.last_seen.max(join.last_packet);
            times.stayed = times.stayed.saturating_add(
                join.last_packet
                    .duration_since(join.first_packet)
                    .unwrap_or_default(),
            );
        }
        if !track.earlier.is_empty() {
            times.last_rejoin = Some(track.latest.first_packet);
        }
        Some(PeerSession {
            address,
            kind: track.kind(&self.numbers),
            state,
            rejoins,
            times,
            latest: track.latest,
            earlier: &track.earlier,
        })
    }

    fn settle(&mut self, now: Duration) {
        self.seen = self.seen.max(now);
        let is_due = self
            .deadlines
            .first_key_value()
            .is_some_and(|(deadline, _)| now > *deadline);
        let turned_quiet = if is_due { self.walk(now) } else { Vec::new() };
        let within = self.numbers.together_within().amount();
        let left_after = self.numbers.left_after().amount();
        self.relay_starts
            .retain(|start| start.at.saturating_add(within).saturating_add(left_after) >= now);
        for address in turned_quiet {
            let heard = self.tracks.get(&address).map(|track| track.since);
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

    fn walk(&mut self, now: Duration) -> Vec<IpAddr> {
        let numbers = &self.numbers;
        let mut turned_quiet = Vec::new();
        for (address, track) in &mut self.tracks {
            let is_active_before = matches!(track.presence, State::Active);
            track.presence.settle_to(track.since, now, numbers);
            if is_active_before && !matches!(track.presence, State::Active) {
                turned_quiet.push(*address);
            }
        }
        let left: HashMap<IpAddr, SystemTime> = self
            .tracks
            .iter()
            .filter(|(_, track)| track.presence.is_left())
            .map(|(address, track)| (*address, track.latest.last_packet))
            .collect();
        let leaving = self
            .tracks
            .values_mut()
            .filter_map(|track| match track.presence {
                State::BehindRelay(relay) => left.get(&relay).map(|at| (track, *at)),
                State::Active | State::Quiet | State::Left | State::Paused => None,
            });
        for (track, relay_left) in leaving {
            track.presence = State::Left;
            track.latest.last_packet = track.latest.last_packet.max(relay_left);
        }
        self.deadlines = self
            .tracks
            .values()
            .filter_map(|track| track.deadline(numbers))
            .fold(BTreeMap::new(), |mut deadlines, deadline| {
                let count = deadlines.entry(deadline).or_insert(0);
                *count = count.saturating_add(1);
                deadlines
            });
        turned_quiet
    }

    fn gather(&mut self, start: RelayStart) {
        let within = self.numbers.together_within().amount();
        let count = u64::from(self.numbers.together_count().amount());
        let numbers = &self.numbers;
        let wave: Vec<IpAddr> = self
            .tracks
            .iter()
            .filter(|(_, track)| match track.presence {
                State::Quiet => true,
                State::BehindRelay(relay) => relay == start.relay,
                State::Active | State::Left | State::Paused => false,
            })
            .filter(|(_, track)| track.kind(numbers) == Kind::Player)
            .filter(|(_, track)| distance(track.since, start.at) <= within)
            .map(|(address, _)| *address)
            .collect();
        let is_relay_here = self
            .tracks
            .get(&start.relay)
            .is_some_and(|relay| !relay.presence.is_left());
        if is_relay_here && u64::try_from(wave.len()).unwrap_or(u64::MAX) >= count {
            let mut moved = Vec::new();
            for address in wave {
                if let Some(track) = self.tracks.get_mut(&address)
                    && matches!(track.presence, State::Quiet | State::BehindRelay(_))
                {
                    moved.push(track.deadline(numbers));
                    track.presence = State::BehindRelay(start.relay);
                }
            }
            for before in moved {
                self.move_deadline(before, None);
            }
        }
    }
}

fn distance(first: Duration, second: Duration) -> Duration {
    first.abs_diff(second)
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::time::{Duration, Instant, SystemTime};

    use super::clock::TICK;
    use super::numbers::tests::report_with;
    use super::{Kind, Numbers, Owner, Phase, Session, State};
    use crate::datagram::{Datagram, Direction, Ports};

    const PLAYERS: [[u8; 4]; 3] = [[81, 12, 40, 7], [86, 4, 11, 200], [92, 170, 3, 9]];
    const RELAY: [u8; 4] = [185, 56, 65, 10];

    pub(crate) fn at(milliseconds: u64) -> SystemTime {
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
        session.has_rejoined(
            Datagram {
                local: Ipv4Addr::new(192, 168, 137, 23).into(),
                ports: Ports {
                    local: 6672,
                    remote: 6672,
                },
                direction,
                bytes: 120,
                time: at(milliseconds),
                ..Datagram::sample(Ipv4Addr::from(remote).into())
            },
            owner,
            Instant::now(),
        );
    }

    fn ipv6_packet(session: &mut Session, address: &str, milliseconds: u64) {
        session.has_rejoined(
            Datagram {
                local: Ipv4Addr::new(192, 168, 137, 23).into(),
                ports: Ports {
                    local: 6672,
                    remote: 6672,
                },
                bytes: 120,
                time: at(milliseconds),
                ..Datagram::sample(address.parse::<Ipv6Addr>().expect("an address").into())
            },
            Owner::Unlisted,
            Instant::now(),
        );
    }

    #[test]
    fn keeps_a_peer_by_an_address_of_either_family() {
        let mut session = session();
        let address = "2606:4700:4700::1111";
        ipv6_packet(&mut session, address, 1_000);
        let peer = session
            .peer(address.parse::<Ipv6Addr>().expect("an address").into())
            .expect("a peer");
        assert_eq!(
            (peer.address, peer.latest.sent.packets),
            (
                IpAddr::V6(address.parse::<Ipv6Addr>().expect("an address")),
                1
            )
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
            .peer(Ipv4Addr::from(remote).into())
            .map(|peer| (peer.kind, peer.state, peer.rejoins, peer.earlier.len() + 1))
    }

    #[test]
    fn a_packet_either_way_after_left_counts_a_rejoin() {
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
            Some((Kind::Player, State::Active, 1, 2))
        );
        assert_eq!(
            session.next_change(),
            Some(at(60_000) + Duration::from_millis(4_218) + Duration::from_micros(1))
        );
        packet(
            &mut session,
            PLAYERS[0],
            Direction::Received,
            61_000,
            Owner::Unlisted,
        );
        let peer = session
            .peer(Ipv4Addr::from(PLAYERS[0]).into())
            .expect("a peer");
        assert_eq!(
            (peer.state, peer.rejoins, peer.earlier.len() + 1),
            (State::Active, 1, 2)
        );
        assert_eq!(
            (peer.earlier[0].first_packet, peer.earlier[0].last_packet),
            (at(0), at(20_000))
        );
        assert_eq!(
            (
                peer.earlier[0].sent.packets,
                peer.earlier[0].received.packets
            ),
            (100, 101)
        );
        assert_eq!(
            (peer.latest.first_packet, peer.latest.received.bytes),
            (at(60_000), 120)
        );
    }

    #[test]
    fn a_peer_the_console_keeps_sending_to_stays_active_until_both_directions_go_quiet() {
        let mut session = session();
        for moment in (0..60_000).step_by(1_000) {
            packet(
                &mut session,
                PLAYERS[0],
                Direction::Sent,
                moment,
                Owner::Unlisted,
            );
        }
        assert_eq!(
            state(&session, PLAYERS[0]),
            Some((Kind::Unconfirmed, State::Active, 0, 1))
        );
        let quiet_at = at(59_000) + Duration::from_millis(4_218) + Duration::from_micros(1);
        assert_eq!(session.next_change(), Some(quiet_at));
        session.advance(quiet_at);
        assert_eq!(
            state(&session, PLAYERS[0]),
            Some((Kind::Unconfirmed, State::Quiet, 0, 1))
        );
        let left_at = at(59_000) + Duration::from_millis(31_500) + Duration::from_micros(1);
        session.advance(left_at);
        assert_eq!(
            state(&session, PLAYERS[0]),
            Some((Kind::Unconfirmed, State::Left, 0, 1))
        );
        packet(
            &mut session,
            PLAYERS[0],
            Direction::Sent,
            100_000,
            Owner::Unlisted,
        );
        assert_eq!(
            state(&session, PLAYERS[0]),
            Some((Kind::Unconfirmed, State::Active, 1, 2))
        );
    }

    #[test]
    fn a_datagram_before_the_run_starts_opens_the_run() {
        let report = report_with(
            "Together count",
            Some("3 peers, from 1 relay switch, the fewest seen"),
        );
        let mut session = Session::new(Numbers::read(&report).expect("the report reads"));
        assert_eq!(session.phase(), Phase::Idle);
        packet(
            &mut session,
            PLAYERS[0],
            Direction::Sent,
            1_000,
            Owner::Unlisted,
        );
        assert_eq!(session.phase(), Phase::Live);
        assert_eq!(
            state(&session, PLAYERS[0]),
            Some((Kind::Unconfirmed, State::Active, 0, 1))
        );
    }

    #[test]
    fn a_resume_before_a_start_opens_the_run() {
        let report = report_with(
            "Together count",
            Some("3 peers, from 1 relay switch, the fewest seen"),
        );
        let mut session = Session::new(Numbers::read(&report).expect("the report reads"));
        assert_eq!(session.phase(), Phase::Idle);
        session.apply(
            crate::recording::RunLifecycle::Resumed,
            at(1_000),
            Instant::now(),
        );
        assert_eq!((session.phase(), session.peers().count()), (Phase::Live, 0));
    }

    #[test]
    fn a_resume_of_a_live_run_leaves_its_wake_alone() {
        let mut session = session();
        packet(
            &mut session,
            PLAYERS[0],
            Direction::Sent,
            1_000,
            Owner::Unlisted,
        );
        let wake = session.next_wake().expect("a live run wakes");
        let change = session.next_change();
        session.apply(
            crate::recording::RunLifecycle::Resumed,
            at(500_000),
            Instant::now(),
        );
        assert_eq!(session.next_change(), change);
        assert_eq!(session.next_wake(), Some(wake));
    }

    #[test]
    fn a_close_before_a_start_leaves_the_run_idle() {
        let report = report_with(
            "Together count",
            Some("3 peers, from 1 relay switch, the fewest seen"),
        );
        let mut session = Session::new(Numbers::read(&report).expect("the report reads"));
        assert_eq!(session.phase(), Phase::Idle);
        session.apply(
            crate::recording::RunLifecycle::Closed,
            at(1_000),
            Instant::now(),
        );
        assert_eq!(session.phase(), Phase::Idle);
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
        session.pause(at(46_000));
        session.pause(at(46_000));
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
        session.resume(at(900_000), Instant::now());
        session.resume(at(900_000), Instant::now());
        assert_eq!(
            session.next_change(),
            Some(at(925_900) + Duration::from_micros(1))
        );
        assert_eq!(
            state(&session, PLAYERS[1]).map(|peer| peer.1),
            Some(State::Quiet)
        );
        packet(
            &mut session,
            PLAYERS[2],
            Direction::Received,
            900_000,
            Owner::Unlisted,
        );
        let left_at = at(900_000) + Duration::from_millis(25_900) + Duration::from_micros(1);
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
        session.resume(at(1_000_000), Instant::now());
        assert_eq!((session.phase(), session.peers().count()), (Phase::Live, 0));
    }

    #[test]
    fn a_packet_delivered_after_the_timer_counts_the_rejoin_the_timer_showed() {
        let mut session = session();
        play(&mut session, PLAYERS[0], 0..10_000, Owner::Unlisted);
        let quiet_at = at(9_900) + Duration::from_millis(4_218) + Duration::from_micros(1);
        let left_at = at(9_900) + Duration::from_millis(31_500) + Duration::from_micros(1);
        assert_eq!(session.next_change(), Some(quiet_at));
        session.advance(quiet_at);
        assert_eq!(
            state(&session, PLAYERS[0]).map(|peer| peer.1),
            Some(State::Quiet)
        );
        assert_eq!(session.next_change(), Some(left_at));
        session.advance(left_at);
        assert_eq!(
            state(&session, PLAYERS[0]),
            Some((Kind::Player, State::Left, 0, 1))
        );
        packet(
            &mut session,
            PLAYERS[0],
            Direction::Received,
            41_000,
            Owner::Unlisted,
        );
        let peer = session
            .peer(Ipv4Addr::from(PLAYERS[0]).into())
            .expect("a peer");
        assert_eq!(
            (peer.state, peer.rejoins, peer.earlier.len() + 1),
            (State::Active, 1, 2)
        );
        assert_eq!(peer.earlier[0].last_packet, at(9_900));
        assert_eq!(peer.latest.first_packet, at(41_000));
    }

    #[test]
    fn a_packet_captured_before_the_timer_still_ages_after_it_arrives() {
        let mut session = session();
        play(&mut session, PLAYERS[0], 0..10_000, Owner::Unlisted);
        let quiet_at = at(9_900) + Duration::from_millis(4_218) + Duration::from_micros(1);
        let left_at = at(9_900) + Duration::from_millis(31_500) + Duration::from_micros(1);
        assert_eq!(session.next_change(), Some(quiet_at));
        session.advance(quiet_at);
        assert_eq!(session.next_change(), Some(left_at));
        session.advance(left_at);
        assert_eq!(
            state(&session, PLAYERS[0]).map(|peer| peer.1),
            Some(State::Left)
        );
        packet(
            &mut session,
            PLAYERS[0],
            Direction::Received,
            20_000,
            Owner::Unlisted,
        );
        let peer = session
            .peer(Ipv4Addr::from(PLAYERS[0]).into())
            .expect("a peer");
        assert_eq!((peer.state, peer.rejoins), (State::Active, 1));
        let wake = session
            .next_change()
            .expect("the peer the timer left must age again");
        session.advance(wake);
        assert_eq!(
            state(&session, PLAYERS[0]).map(|peer| peer.1),
            Some(State::Quiet)
        );
    }

    #[test]
    fn a_packet_stamped_before_the_last_one_does_not_rewind_the_silence_clock() {
        let mut session = session();
        play(&mut session, PLAYERS[0], 0..10_000, Owner::Unlisted);
        let quiet_at = at(9_900) + Duration::from_millis(4_218) + Duration::from_micros(1);
        packet(
            &mut session,
            PLAYERS[0],
            Direction::Received,
            9_000,
            Owner::Unlisted,
        );
        assert_eq!(session.next_change(), Some(quiet_at));
    }

    #[test]
    fn a_peer_the_timer_showed_as_left_stays_left_across_a_pause() {
        let mut session = session();
        play(&mut session, PLAYERS[0], 0..1_000, Owner::Unlisted);
        let quiet_at = at(900) + Duration::from_millis(4_218) + Duration::from_micros(1);
        let left_at = at(900) + Duration::from_millis(31_500) + Duration::from_micros(1);
        assert_eq!(session.next_change(), Some(quiet_at));
        session.advance(quiet_at);
        assert_eq!(
            state(&session, PLAYERS[0]).map(|peer| peer.1),
            Some(State::Quiet)
        );
        assert_eq!(session.next_change(), Some(left_at));
        session.advance(left_at);
        assert_eq!(
            state(&session, PLAYERS[0]).map(|peer| peer.1),
            Some(State::Left)
        );
        session.pause(left_at);
        assert_eq!(
            state(&session, PLAYERS[0]).map(|peer| peer.1),
            Some(State::Left)
        );
        session.resume(at(500_000), Instant::now());
        assert_eq!(
            state(&session, PLAYERS[0]).map(|peer| peer.1),
            Some(State::Left)
        );
        packet(
            &mut session,
            PLAYERS[0],
            Direction::Received,
            900_000,
            Owner::Unlisted,
        );
        let peer = session
            .peer(Ipv4Addr::from(PLAYERS[0]).into())
            .expect("a peer");
        assert_eq!(
            (peer.state, peer.rejoins, peer.earlier.len() + 1),
            (State::Active, 1, 2)
        );
        assert_eq!(peer.earlier[0].last_packet, at(900));
        assert_eq!(peer.latest.first_packet, at(900_000));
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
        let order: Vec<IpAddr> = session.peers().map(|peer| peer.address).collect();
        assert_eq!(
            order,
            [PLAYERS[0], PLAYERS[1], RELAY].map(|address| IpAddr::V4(Ipv4Addr::from(address)))
        );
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
        for moment in (0..5_000).step_by(412).chain(std::iter::once(5_000)) {
            packet(&mut session, RELAY, Direction::Sent, moment, Owner::Company);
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
        packet(&mut session, RELAY, Direction::Sent, 5_120, Owner::Company);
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
    fn names_the_earliest_deadline_after_each_kind_of_change() {
        let mut session = session();
        let quiet = session.numbers().quiet_after().amount();
        let left = session.numbers().left_after().amount();
        assert_eq!(session.next_change(), None);
        play(&mut session, PLAYERS[0], 0..1_000, Owner::Unlisted);
        play(&mut session, PLAYERS[1], 0..3_000, Owner::Unlisted);
        assert_eq!(session.next_change(), Some(at(900) + quiet + TICK));
        packet(
            &mut session,
            PLAYERS[0],
            Direction::Sent,
            5_000,
            Owner::Unlisted,
        );
        assert_eq!(session.next_change(), Some(at(2_900) + quiet + TICK));
        session.advance(at(2_900) + quiet + TICK);
        assert_eq!(
            state(&session, PLAYERS[1]).map(|peer| peer.1),
            Some(State::Quiet)
        );
        assert_eq!(session.next_change(), Some(at(5_000) + quiet + TICK));
        session.advance(at(5_000) + quiet + TICK);
        assert_eq!(
            state(&session, PLAYERS[0]).map(|peer| peer.1),
            Some(State::Quiet)
        );
        assert_eq!(session.next_change(), Some(at(2_900) + left + TICK));
        session.advance(at(2_900) + left + TICK);
        assert_eq!(
            state(&session, PLAYERS[1]).map(|peer| peer.1),
            Some(State::Left)
        );
        assert_eq!(session.next_change(), Some(at(5_000) + left + TICK));
        session.advance(at(5_000) + left + TICK);
        assert_eq!(
            state(&session, PLAYERS[0]).map(|peer| peer.1),
            Some(State::Left)
        );
        session.pause(at(5_000) + left + TICK);
        assert_eq!(session.next_change(), None);
        session.resume(at(500_000), Instant::now());
        assert_eq!(session.next_change(), None);
        session.close();
        assert_eq!(session.next_change(), None);
        session.resume(at(1_000_000), Instant::now());
        assert_eq!(
            (session.phase(), session.next_change()),
            (Phase::Live, None)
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
    fn a_peer_that_leaves_and_returns_twice_shows_its_stays_without_the_time_away() {
        let mut session = session();
        play(&mut session, PLAYERS[0], 0..1_000, Owner::Unlisted);
        session.advance(at(900) + Duration::from_millis(31_500) + Duration::from_micros(1));
        assert_eq!(
            state(&session, PLAYERS[0]).map(|peer| peer.1),
            Some(State::Left)
        );
        play(&mut session, PLAYERS[0], 40_000..41_000, Owner::Unlisted);
        session.advance(at(40_900) + Duration::from_millis(31_500) + Duration::from_micros(1));
        assert_eq!(
            state(&session, PLAYERS[0]).map(|peer| peer.1),
            Some(State::Left)
        );
        play(&mut session, PLAYERS[0], 80_000..80_500, Owner::Unlisted);
        let peer = session
            .peer(Ipv4Addr::from(PLAYERS[0]).into())
            .expect("a peer");
        assert_eq!(peer.rejoins, 2);
        assert_eq!(peer.times.first_seen, at(0));
        assert_eq!(peer.times.last_seen, at(80_400));
        assert_eq!(peer.times.last_rejoin, Some(at(80_000)));
        assert_eq!(peer.times.stayed, Duration::from_millis(2_200));
    }

    #[test]
    fn a_peer_that_never_rejoined_has_no_last_rejoin_time() {
        let mut session = session();
        play(&mut session, PLAYERS[0], 0..1_000, Owner::Unlisted);
        let peer = session
            .peer(Ipv4Addr::from(PLAYERS[0]).into())
            .expect("a peer");
        assert_eq!((peer.rejoins, peer.times.last_rejoin), (0, None));
        assert_eq!(peer.times.stayed, Duration::from_millis(900));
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

    #[test]
    fn a_clock_set_back_during_a_pause_never_shows_a_talking_peer_as_left() {
        let mut session = session();
        play(&mut session, PLAYERS[0], 0..10_000, Owner::Unlisted);
        session.pause(at(10_000));
        let resumed = 3_610_000;
        session.resume(at(resumed), Instant::now());
        for moment in (10_000..60_000).step_by(100) {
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
            session.advance(at(resumed + moment - 10_000 + 50));
        }
        let peer = session
            .peer(Ipv4Addr::from(PLAYERS[0]).into())
            .expect("a peer");
        assert_eq!((peer.state, peer.rejoins), (State::Active, 0));
    }

    #[test]
    fn a_clock_set_back_during_a_pause_keeps_a_talking_peer_active_past_the_step() {
        let mut session = session();
        play(&mut session, PLAYERS[0], 0..10_000, Owner::Unlisted);
        session.pause(at(10_000));
        let resumed = 70_000;
        session.resume(at(resumed), Instant::now());
        for moment in (10_000..190_000).step_by(100) {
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
            session.advance(at(resumed + moment - 10_000 + 50));
        }
        let peer = session
            .peer(Ipv4Addr::from(PLAYERS[0]).into())
            .expect("a peer");
        assert_eq!((peer.state, peer.rejoins), (State::Active, 0));
        assert!(peer.earlier.is_empty());
        assert_eq!(
            (peer.latest.sent.packets, peer.latest.received.packets),
            (1_900, 1_900)
        );
    }

    #[test]
    fn a_packet_stamped_before_the_resume_revives_a_peer_left_before_the_clock_set_back() {
        let mut session = session();
        play(
            &mut session,
            PLAYERS[0],
            3_600_000..3_610_000,
            Owner::Unlisted,
        );
        session.advance(at(3_609_900) + Duration::from_millis(31_500) + TICK);
        assert_eq!(
            state(&session, PLAYERS[0]),
            Some((Kind::Player, State::Left, 0, 1))
        );
        session.pause(at(3_609_900) + Duration::from_millis(31_500) + TICK);
        session.resume(at(70_000), Instant::now());
        packet(
            &mut session,
            PLAYERS[0],
            Direction::Sent,
            70_100,
            Owner::Unlisted,
        );
        assert_eq!(
            state(&session, PLAYERS[0]),
            Some((Kind::Player, State::Active, 1, 2))
        );
    }

    #[test]
    fn a_packet_stamped_before_the_resume_revives_a_peer_quiet_before_the_clock_set_back() {
        let mut session = session();
        play(
            &mut session,
            PLAYERS[0],
            3_600_000..3_610_000,
            Owner::Unlisted,
        );
        session.advance(at(3_609_900) + Duration::from_millis(4_218) + TICK);
        assert_eq!(
            state(&session, PLAYERS[0]),
            Some((Kind::Player, State::Quiet, 0, 1))
        );
        session.pause(at(3_609_900) + Duration::from_millis(4_218) + TICK);
        session.resume(at(70_000), Instant::now());
        packet(
            &mut session,
            PLAYERS[0],
            Direction::Sent,
            70_100,
            Owner::Unlisted,
        );
        assert_eq!(
            state(&session, PLAYERS[0]),
            Some((Kind::Player, State::Active, 0, 1))
        );
    }

    #[test]
    fn a_packet_stamped_at_or_before_a_left_peer_last_packet_leaves_it_left() {
        let mut session = session();
        play(&mut session, PLAYERS[0], 0..10_000, Owner::Unlisted);
        session.advance(at(9_900) + Duration::from_millis(31_500) + TICK);
        assert_eq!(
            state(&session, PLAYERS[0]),
            Some((Kind::Player, State::Left, 0, 1))
        );
        for moment in [9_900, 5_000] {
            packet(
                &mut session,
                PLAYERS[0],
                Direction::Received,
                moment,
                Owner::Unlisted,
            );
            assert_eq!(
                state(&session, PLAYERS[0]),
                Some((Kind::Player, State::Left, 0, 1)),
                "{moment}"
            );
        }
    }

    #[test]
    fn a_packet_stamped_before_the_resume_of_its_run_revives_a_left_peer() {
        let mut session = session();
        play(&mut session, PLAYERS[0], 0..10_000, Owner::Unlisted);
        session.advance(at(9_900) + Duration::from_millis(31_500) + TICK);
        assert_eq!(
            state(&session, PLAYERS[0]),
            Some((Kind::Player, State::Left, 0, 1))
        );
        session.pause(at(9_900) + Duration::from_millis(31_500) + TICK);
        session.resume(at(10_200), Instant::now());
        packet(
            &mut session,
            PLAYERS[0],
            Direction::Sent,
            10_100,
            Owner::Unlisted,
        );
        assert_eq!(
            state(&session, PLAYERS[0]),
            Some((Kind::Player, State::Active, 1, 2))
        );
    }

    #[test]
    fn a_pause_keeps_the_silence_a_peer_had_before_it() {
        let mut session = session();
        play(&mut session, PLAYERS[0], 0..1_000, Owner::Unlisted);
        session.advance(at(30_900));
        assert_eq!(
            state(&session, PLAYERS[0]).map(|peer| peer.1),
            Some(State::Quiet)
        );
        session.pause(at(30_900));
        session.resume(at(30_900), Instant::now());
        session.advance(at(32_400) + Duration::from_micros(1));
        assert_eq!(
            state(&session, PLAYERS[0]).map(|peer| peer.1),
            Some(State::Left)
        );
    }

    #[test]
    fn a_relay_switch_the_numbers_allow_is_seen_before_its_players_leave() {
        let report = report_with(
            "Together count",
            Some("3 peers, from 1 relay switch, the fewest seen"),
        )
        .replace("- Stream lasts: 5 s, ", "- Stream lasts: 29.22 s, ");
        assert!(report.contains("- Stream lasts: 29.22 s, "));
        let mut session = Session::new(Numbers::read(&report).expect("the report reads"));
        session.start();
        for player in PLAYERS {
            play(&mut session, player, 0..10_000, Owner::Unlisted);
        }
        for moment in (11_750..60_000).step_by(412) {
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
        for player in PLAYERS {
            assert_eq!(
                state(&session, player).map(|peer| peer.1),
                Some(State::BehindRelay(Ipv4Addr::from(RELAY).into()))
            );
        }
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
    fn recognises_a_relay_stream_once_however_long_it_runs() {
        let mut session = session();
        play(&mut session, RELAY, 0..20_000, Owner::Company);
        assert_eq!(session.relay_starts.len(), 1);
    }

    #[test]
    fn players_going_quiet_together_as_a_relay_starts_are_behind_it_until_it_leaves() {
        for relay_from in [8_500, 9_500] {
            let mut session = wave(&PLAYERS, relay_from);
            for player in PLAYERS {
                assert_eq!(
                    state(&session, player).map(|peer| peer.1),
                    Some(State::BehindRelay(Ipv4Addr::from(RELAY).into())),
                    "{relay_from}"
                );
            }
            let quiet = session.numbers().quiet_after().amount();
            assert_eq!(session.next_change(), Some(at(119_900) + quiet + TICK));
            session.advance(at(120_000 + 4_218));
            assert_eq!(
                state(&session, RELAY).map(|peer| peer.1),
                Some(State::Quiet)
            );
            assert_eq!(
                state(&session, PLAYERS[0]).map(|peer| peer.1),
                Some(State::BehindRelay(Ipv4Addr::from(RELAY).into()))
            );
            session.advance(at(120_000 + 31_500));
            assert_eq!(
                state(&session, PLAYERS[0]).map(|peer| peer.1),
                Some(State::Left)
            );
            let joins = session
                .peer(Ipv4Addr::from(PLAYERS[1]).into())
                .map(|peer| peer.latest.last_packet);
            assert_eq!(joins, Some(at(119_900)));
            packet(
                &mut session,
                PLAYERS[1],
                Direction::Received,
                160_000,
                Owner::Unlisted,
            );
            let peer = session
                .peer(Ipv4Addr::from(PLAYERS[1]).into())
                .expect("a peer");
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
                    State::BehindRelay(Ipv4Addr::from(RELAY).into()),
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
        let behind = Some(State::BehindRelay(Ipv4Addr::from(RELAY).into()));
        assert_eq!(state(&session, PLAYERS[0]).map(|peer| peer.1), behind);
        assert_eq!(
            state(&session, late).map(|peer| peer.1),
            Some(State::Active)
        );
        play(&mut session, RELAY, 15_000..30_000, Owner::Company);
        assert_eq!(state(&session, late).map(|peer| peer.1), behind);
    }

    #[test]
    fn a_relay_recognised_after_its_stream_turned_steady_groups_its_players() {
        let mut session = session();
        for player in PLAYERS {
            play(&mut session, player, 0..10_000, Owner::Unlisted);
        }
        play(&mut session, RELAY, 9_500..16_000, Owner::Unlisted);
        assert_eq!(
            state(&session, RELAY).map(|peer| peer.0),
            Some(Kind::Player)
        );
        play(&mut session, RELAY, 16_000..20_000, Owner::Company);
        assert_eq!(state(&session, RELAY).map(|peer| peer.0), Some(Kind::Relay));
        for player in PLAYERS {
            assert_eq!(
                state(&session, player).map(|peer| peer.1),
                Some(State::BehindRelay(Ipv4Addr::from(RELAY).into()))
            );
        }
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
            Some(State::BehindRelay(Ipv4Addr::from(RELAY).into()))
        );
    }

    #[test]
    fn an_unrelated_deadline_does_not_gather_a_wave_that_was_short() {
        let stranger = [95, 42, 18, 5];
        let mut session = session();
        play(&mut session, PLAYERS[0], 0..10_000, Owner::Unlisted);
        play(&mut session, PLAYERS[1], 0..10_000, Owner::Unlisted);
        packet(
            &mut session,
            PLAYERS[2],
            Direction::Sent,
            9_000,
            Owner::Unlisted,
        );
        packet(
            &mut session,
            PLAYERS[2],
            Direction::Received,
            9_100,
            Owner::Unlisted,
        );
        packet(
            &mut session,
            PLAYERS[2],
            Direction::Received,
            9_500,
            Owner::Unlisted,
        );
        packet(
            &mut session,
            PLAYERS[2],
            Direction::Sent,
            9_800,
            Owner::Unlisted,
        );
        packet(
            &mut session,
            PLAYERS[2],
            Direction::Received,
            9_900,
            Owner::Unlisted,
        );
        play(&mut session, RELAY, 8_500..30_000, Owner::Company);
        assert_eq!(
            state(&session, PLAYERS[2]),
            Some((Kind::Unconfirmed, State::Quiet, 0, 1))
        );
        assert_eq!(session.relay_starts.len(), 1);
        packet(
            &mut session,
            PLAYERS[2],
            Direction::Sent,
            9_850,
            Owner::Unlisted,
        );
        assert_eq!(
            state(&session, PLAYERS[2]),
            Some((Kind::Player, State::Quiet, 0, 1))
        );
        play(&mut session, stranger, 20_000..29_000, Owner::Unlisted);
        assert_eq!(
            state(&session, RELAY).map(|peer| peer.1),
            Some(State::Active)
        );
        assert_eq!(
            state(&session, stranger).map(|peer| peer.1),
            Some(State::Active)
        );
        session.advance(at(33_118) + Duration::from_micros(1));
        assert_eq!(
            state(&session, stranger).map(|peer| peer.1),
            Some(State::Quiet)
        );
        for player in PLAYERS {
            assert_eq!(
                state(&session, player).map(|peer| peer.1),
                Some(State::Quiet)
            );
        }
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
