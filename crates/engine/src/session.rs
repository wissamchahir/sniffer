mod clock;
pub(crate) mod numbers;
mod replay;
mod service;

use std::collections::{BTreeMap, HashMap};
use std::fmt::Debug;
use std::iter;
use std::mem;
use std::net::IpAddr;
use std::time::{Duration, Instant, SystemTime};

use crate::VariantArray;
use crate::datagram::{Datagram, Direction};
use crate::peers::Traffic;
use crate::recording::RunLifecycle;
#[cfg(test)]
use crate::recording::{Entry, ReadError, Runs};
use crate::times::Times;
use clock::{Clock, TICK};

pub use numbers::{Contradiction, HEADING, Measured, Measurement, Numbers, Ratio, Refusal, Voice};
pub use service::{EveryAddressUnlisted, SessionService};

#[derive(Clone, Copy, Debug, PartialEq, Eq, VariantArray)]
pub enum Owner {
    Unlisted,
    Company,
    PartyHost,
}

pub trait Owners: Debug + Send + Sync + 'static {
    fn owner(&self, address: IpAddr) -> Owner;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, VariantArray)]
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
    BehindRelay(IpAddr),
    Left,
    Paused,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Presence {
    Active,
    Quiet,
    BehindRelay(IpAddr),
    Left,
}

impl Presence {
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
            Self::BehindRelay(_) | Self::Left => None,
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

impl From<Presence> for State {
    fn from(presence: Presence) -> Self {
        match presence {
            Presence::Active => Self::Active,
            Presence::Quiet => Self::Quiet,
            Presence::BehindRelay(relay) => Self::BehindRelay(relay),
            Presence::Left => Self::Left,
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
enum Heard {
    Only(Direction),
    Both,
}

impl Heard {
    fn and(self, direction: Direction) -> Self {
        match self {
            Self::Only(heard) if heard == direction => self,
            Self::Only(_) | Self::Both => Self::Both,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stream {
    Building {
        start: Duration,
        last: Duration,
        heard: Heard,
        has_streamed: bool,
    },
    Steady {
        since: Duration,
        last: Duration,
        is_recognised: bool,
    },
}

impl Stream {
    fn starting(now: Duration, direction: Direction, has_streamed: bool) -> Self {
        Self::Building {
            start: now,
            last: now,
            heard: Heard::Only(direction),
            has_streamed,
        }
    }

    fn last(self) -> Duration {
        match self {
            Self::Building { last, .. } | Self::Steady { last, .. } => last,
        }
    }

    fn has_streamed(self) -> bool {
        match self {
            Self::Building { has_streamed, .. } => has_streamed,
            Self::Steady { .. } => true,
        }
    }

    fn hear(&mut self, now: Duration, direction: Direction, lasts: Duration) {
        match self {
            Self::Steady { last, .. } => *last = (*last).max(now),
            Self::Building {
                start, last, heard, ..
            } => {
                *last = (*last).max(now);
                *heard = heard.and(direction);
                if *heard == Heard::Both && last.saturating_sub(*start) > lasts {
                    *self = Self::Steady {
                        since: *start,
                        last: *last,
                        is_recognised: false,
                    };
                }
            }
        }
    }

    fn hear_after(&mut self, now: Duration, direction: Direction, gap: Duration, lasts: Duration) {
        if now.saturating_sub(self.last()) > gap {
            *self = Self::starting(now, direction, self.has_streamed());
        }
        self.hear(now, direction, lasts);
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
    has_game_port: bool,
    sent: u64,
    received: u64,
    stream: Stream,
    presence: Presence,
    since: Duration,
    latest: Join,
    earlier: Vec<Join>,
}

impl Track {
    fn starting(owner: Owner, datagram: &Datagram, now: Duration) -> Self {
        Self {
            owner,
            has_game_port: false,
            sent: 0,
            received: 0,
            stream: Stream::starting(now, datagram.direction, false),
            presence: Presence::Active,
            since: now,
            latest: Join::starting(datagram),
            earlier: Vec::new(),
        }
    }

    fn hear(&mut self, datagram: &Datagram, now: Duration, numbers: &Numbers) {
        let stream_gap = numbers.stream_gap().amount();
        let stream_lasts = numbers.stream_lasts().amount();
        self.has_game_port |= datagram.ports.remote == datagram.ports.local;
        self.stream
            .hear_after(now, datagram.direction, stream_gap, stream_lasts);
        match datagram.direction {
            Direction::Sent => self.sent = self.sent.saturating_add(1),
            Direction::Received => self.received = self.received.saturating_add(1),
        }
        let is_after_last = now > self.since;
        if self.is_join_start(now) {
            let ended = mem::replace(&mut self.latest, Join::starting(datagram));
            self.earlier.push(ended);
        }
        self.since = self.since.max(now);
        if is_after_last {
            self.presence = Presence::Active;
        }
        if !self.presence.is_left() {
            let join = &mut self.latest;
            join.last_packet = join.last_packet.max(datagram.time);
            match datagram.direction {
                Direction::Sent => join.sent.add(datagram.bytes),
                Direction::Received => join.received.add(datagram.bytes),
            }
        }
    }

    fn is_join_start(&self, now: Duration) -> bool {
        self.presence.is_left() && now > self.since
    }

    fn deadline(&self, numbers: &Numbers) -> Option<Duration> {
        self.presence.deadline(self.since, numbers)
    }

    fn last_packet(&self) -> SystemTime {
        self.latest.last_packet
    }

    fn leave_with(&mut self, relay_left: SystemTime) {
        self.presence = Presence::Left;
        self.latest.last_packet = self.latest.last_packet.max(relay_left);
    }

    fn settle(&mut self, now: Duration, numbers: &Numbers) -> bool {
        let is_active_before = matches!(self.presence, Presence::Active);
        self.presence.settle_to(self.since, now, numbers);
        is_active_before && !matches!(self.presence, Presence::Active)
    }

    fn follow_relay(&mut self, relay: IpAddr, numbers: &Numbers) -> Option<Duration> {
        let before = self.deadline(numbers);
        self.presence = Presence::BehindRelay(relay);
        before
    }

    fn kind(&self, numbers: &Numbers) -> Kind {
        let enough = u64::from(numbers.packets_to_show().amount());
        let is_listed = self.owner != Owner::Unlisted && !self.has_game_port;
        match (is_listed, self.stream.has_streamed()) {
            (false, _) if self.sent >= enough && self.received >= enough => Kind::Player,
            (false, _) => Kind::Unconfirmed,
            (true, true) => Kind::Relay,
            (true, false) => Kind::Service,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RelayStart {
    relay: IpAddr,
    at: Duration,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Member<'session> {
    pub address: IpAddr,
    pub kind: Kind,
    pub state: State,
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
    fn relay_starts_recognised(&self) -> usize {
        self.relay_starts.len()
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
            self.clock.freeze(reading);
            self.settle(self.clock.reading(at));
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
        let is_join_start = track.is_join_start(now);
        track.hear(&datagram, now, &self.numbers);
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
        if let Some(present_before) = before
            && let Some(count) = self.deadlines.get_mut(&present_before)
        {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.deadlines.remove(&present_before);
            }
        }
        if let Some(present_after) = after {
            count_deadline(&mut self.deadlines, present_after);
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
    fn peers(&self) -> impl Iterator<Item = Member<'_>> {
        self.arrival_order
            .iter()
            .filter_map(|address| self.peer(*address))
    }

    #[must_use]
    pub(crate) fn peer(&self, address: IpAddr) -> Option<Member<'_>> {
        let track = self.tracks.get(&address)?;
        let state = match (track.presence, self.phase) {
            (Presence::Left, _) => State::Left,
            (_, Phase::Paused) => State::Paused,
            (presence, _) => State::from(presence),
        };
        let times = Times::of_joins(
            track
                .earlier
                .iter()
                .chain(iter::once(&track.latest))
                .map(|join| (join.first_packet, join.last_packet)),
        )?;
        Some(Member {
            address,
            kind: track.kind(&self.numbers),
            state,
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
                .filter(|start| {
                    heard.is_some_and(|present_heard| distance(present_heard, start.at) <= within)
                })
                .copied()
                .collect();
            for start in starts {
                self.gather(start);
            }
        }
    }

    fn walk(&mut self, now: Duration) -> Vec<IpAddr> {
        let numbers = &self.numbers;
        let mut turned_quiet: Vec<IpAddr> = self
            .tracks
            .iter_mut()
            .filter_map(|(address, track)| track.settle(now, numbers).then_some(*address))
            .collect();
        turned_quiet.sort_unstable();
        let left: HashMap<IpAddr, SystemTime> = self
            .tracks
            .iter()
            .filter(|(_, track)| track.presence.is_left())
            .map(|(address, track)| (*address, track.last_packet()))
            .collect();
        let leaving = self
            .tracks
            .values_mut()
            .filter_map(|track| match track.presence {
                Presence::BehindRelay(relay) => left.get(&relay).map(|at| (track, *at)),
                Presence::Active | Presence::Quiet | Presence::Left => None,
            });
        for (track, relay_left) in leaving {
            track.leave_with(relay_left);
        }
        self.deadlines = self
            .tracks
            .values()
            .filter_map(|track| track.deadline(numbers))
            .fold(BTreeMap::new(), |mut deadlines, deadline| {
                count_deadline(&mut deadlines, deadline);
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
                Presence::Quiet => true,
                Presence::BehindRelay(relay) => relay == start.relay,
                Presence::Active | Presence::Left => false,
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
            let moved: Vec<Option<Duration>> = wave
                .iter()
                .filter_map(|address| {
                    let track = self.tracks.get_mut(address)?;
                    Some(track.follow_relay(start.relay, numbers))
                })
                .collect();
            for before in moved {
                self.move_deadline(before, None);
            }
        }
    }

    #[cfg(test)]
    fn replay(
        numbers: Numbers,
        entries: impl IntoIterator<Item = Entry>,
        owners: &dyn Owners,
    ) -> Result<Self, ReadError> {
        let mut session = Self::new(numbers);
        let mut runs = Runs::new();
        for entry in entries {
            if let Some(lifecycle) = runs.track(&entry)? {
                session.apply(lifecycle, entry.time(), Instant::now());
            }
            if let Entry::Datagram(datagram) = entry {
                session.has_rejoined(datagram, owners.owner(datagram.remote), Instant::now());
            }
        }
        Ok(session)
    }
}

fn count_deadline(deadlines: &mut BTreeMap<Duration, usize>, deadline: Duration) {
    let count = deadlines.entry(deadline).or_insert(0);
    *count = count.saturating_add(1);
}

fn distance(first: Duration, second: Duration) -> Duration {
    first.abs_diff(second)
}

#[cfg(test)]
mod tests;
