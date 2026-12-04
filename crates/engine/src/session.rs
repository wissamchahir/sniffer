mod game_ports;
pub(crate) mod numbers;
mod replay;
mod service;

use std::collections::HashMap;
use std::fmt::Debug;
use std::iter;
use std::mem;
use std::net::IpAddr;
use std::time::{Duration, Instant, SystemTime};

use crate::VariantArray;
use crate::charts::{SESSION_SECONDS, Second, Series, Timeline};
use crate::clock::Clock;
use crate::datagram::{Datagram, Direction};
use crate::peers::Traffic;
use crate::recording::RunLifecycle;
#[cfg(test)]
use crate::recording::{Entry, ReadError, Runs};
use crate::times::Times;
pub(crate) use game_ports::{GamePorts, is_company};

pub use numbers::{
    Contradiction, HEADING, Measured, Measurement, Numbers, Ratio, Refusal, RelayStream, Voice,
};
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
    Joined,
    Left,
    Paused,
    NoDirectLink,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Presence {
    Joined,
    Left,
}

impl Presence {
    fn is_left(self) -> bool {
        matches!(self, Self::Left)
    }
}

impl From<Presence> for State {
    fn from(presence: Presence) -> Self {
        match presence {
            Presence::Joined => Self::Joined,
            Presence::Left => Self::Left,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stay {
    Kept,
    Started,
    Outside,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Join {
    pub first_packet: SystemTime,
    pub first_second: Second,
    pub last_packet: SystemTime,
    pub sent: Traffic,
    pub received: Traffic,
}

impl Join {
    fn starting(datagram: &Datagram, now: Duration) -> Self {
        Self {
            first_packet: datagram.time,
            first_second: Second::of(now),
            last_packet: datagram.time,
            sent: Traffic::default(),
            received: Traffic::default(),
        }
    }

    fn hear(&mut self, datagram: &Datagram) {
        match datagram.direction {
            Direction::Sent => self.sent.add(datagram.bytes),
            Direction::Received => self.received.add(datagram.bytes),
        }
        self.last_packet = self.last_packet.max(datagram.time);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lobby {
    pub since: SystemTime,
    pub players: usize,
    pub no_direct_link: usize,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct LobbyStart {
    after: Option<SystemTime>,
    since: Option<SystemTime>,
}

impl LobbyStart {
    fn holds(self, stay: &Join) -> bool {
        self.after.is_none_or(|after| stay.first_packet > after)
    }

    fn joined(&mut self, stay: &Join) {
        if self.holds(stay) {
            self.since = Some(
                self.since
                    .map_or(stay.first_packet, |since| since.min(stay.first_packet)),
            );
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
        last: Duration,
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
                    *self = Self::Steady { last: *last };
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
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Track {
    owner: Owner,
    has_game_port: bool,
    sent: u64,
    received: u64,
    first_sent_at: Option<u64>,
    last_sent_at: u64,
    longest_wait: u64,
    stream: Stream,
    presence: Presence,
    latest: Join,
    earlier: Vec<Join>,
    returning: Option<Direction>,
}

impl Track {
    fn starting(owner: Owner, datagram: &Datagram, now: Duration) -> Self {
        Self {
            owner,
            has_game_port: false,
            sent: 0,
            received: 0,
            first_sent_at: None,
            last_sent_at: 0,
            longest_wait: 0,
            stream: Stream::starting(now, datagram.direction, false),
            presence: Presence::Joined,
            latest: Join::starting(datagram, now),
            earlier: Vec::new(),
            returning: None,
        }
    }

    fn hear(&mut self, datagram: &Datagram, now: Duration, order: u64, numbers: &Numbers) -> Stay {
        if let Some(relay_stream) = numbers.relay_stream() {
            self.stream.hear_after(
                now,
                datagram.direction,
                relay_stream.gap.amount(),
                relay_stream.lasts.amount(),
            );
        }
        match datagram.direction {
            Direction::Sent => {
                self.sent = self.sent.saturating_add(1);
                if self.first_sent_at.is_none() {
                    self.first_sent_at = Some(order);
                } else {
                    self.longest_wait = self
                        .longest_wait
                        .max(order.saturating_sub(self.last_sent_at));
                }
                self.last_sent_at = order;
            }
            Direction::Received => self.received = self.received.saturating_add(1),
        }
        let is_goodbye =
            datagram.bytes == numbers.goodbye_size().amount() && self.kind() == Kind::Player;
        if is_goodbye {
            self.presence = Presence::Left;
            return Stay::Outside;
        }
        if self.presence.is_left() {
            return self.returned(datagram, now);
        }
        self.latest.hear(datagram);
        Stay::Kept
    }

    fn returned(&mut self, datagram: &Datagram, now: Duration) -> Stay {
        let heard = self
            .returning
            .map_or(Heard::Only(datagram.direction), |returning| {
                Heard::Only(returning).and(datagram.direction)
            });
        if let Heard::Only(direction) = heard {
            self.returning = Some(direction);
            return Stay::Outside;
        }
        self.returning = None;
        let ended = mem::replace(&mut self.latest, Join::starting(datagram, now));
        self.earlier.push(ended);
        self.latest.hear(datagram);
        self.presence = Presence::Joined;
        Stay::Started
    }

    fn is_present_player(&self) -> bool {
        self.kind() == Kind::Player && !self.presence.is_left()
    }

    fn is_two_way(&self) -> bool {
        self.sent > 0 && self.received > 0
    }

    fn kind(&self) -> Kind {
        match (
            is_company(self.owner, self.has_game_port),
            self.stream.has_streamed(),
        ) {
            (false, _) if self.is_two_way() => Kind::Player,
            (false, _) => Kind::Unconfirmed,
            (true, true) => Kind::Relay,
            (true, false) => Kind::Service,
        }
    }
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

impl Member<'_> {
    #[must_use]
    pub fn away(&self) -> Option<Duration> {
        let before = self.earlier.last()?;
        self.latest
            .first_packet
            .duration_since(before.last_packet)
            .ok()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Session {
    numbers: Numbers,
    clock: Clock,
    phase: Phase,
    tracks: HashMap<IpAddr, Track>,
    arrival_order: Vec<IpAddr>,
    seen: Duration,
    feeds_seen: u64,
    lobby: LobbyStart,
    heard: u64,
    game_ports: GamePorts,
    players: usize,
    player_seconds: Series<usize, SESSION_SECONDS>,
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
            seen: Duration::ZERO,
            feeds_seen: 0,
            lobby: LobbyStart::default(),
            heard: 0,
            game_ports: GamePorts::default(),
            players: 0,
            player_seconds: Series::default(),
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
    pub(crate) fn is_live(&self) -> bool {
        self.phase == Phase::Live
    }

    #[must_use]
    pub fn feeds_seen(&self) -> u64 {
        self.feeds_seen
    }

    pub(crate) fn saw_feed(&mut self) {
        self.feeds_seen = self.feeds_seen.saturating_add(1);
    }

    pub(crate) fn apply(&mut self, lifecycle: RunLifecycle, at: SystemTime, instant: Instant) {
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
            self.phase = Phase::Paused;
        }
    }

    fn close(&mut self) {
        if self.phase != Phase::Idle {
            self.phase = Phase::Closed;
        }
    }

    pub(crate) fn hear(&mut self, datagram: Datagram, owner: Owner, instant: Instant) -> Stay {
        if self.phase == Phase::Idle {
            self.start();
        }
        if self.phase != Phase::Live {
            return Stay::Kept;
        }
        let now = self.clock.heard(datagram.time, instant);
        self.seen = self.seen.max(now);
        self.heard = self.heard.saturating_add(1);
        let order = self.heard;
        let remote = datagram.remote;
        let track = self.tracks.entry(remote).or_insert_with(|| {
            self.arrival_order.push(remote);
            Track::starting(owner, &datagram, now)
        });
        let was_present = track.is_present_player();
        track.owner = owner;
        track.has_game_port |=
            self.game_ports
                .is_heard_on(owner, datagram.direction, datagram.ports);
        let has_left_before = track.presence.is_left();
        let stay = track.hear(&datagram, now, order, &self.numbers);
        let is_present = track.is_present_player();
        let is_left = track.presence.is_left();
        let is_player = track.kind() == Kind::Player;
        let latest = track.latest;
        self.game_ports
            .learn(owner, track.is_two_way(), datagram.ports);
        self.count_players(Second::of(now), was_present, is_present);
        match (has_left_before, is_left) {
            (false, true) => self.left(&latest),
            (_, false) if is_player => self.lobby.joined(&latest),
            _ => {}
        }
        stay
    }

    fn count_players(&mut self, second: Second, was_present: bool, is_present: bool) {
        let before = self.players;
        self.players = before
            .saturating_add(usize::from(is_present))
            .saturating_sub(usize::from(was_present));
        let players = self.players;
        self.player_seconds.change(second, before, |count| {
            *count = players;
        });
    }

    #[must_use]
    pub(crate) fn player_seconds(&self, now: Instant) -> Timeline<usize> {
        let second = Second::of(self.clock.reading_at(now));
        self.player_seconds.until(second, self.players)
    }

    fn players(&self) -> impl Iterator<Item = &Track> {
        self.tracks
            .values()
            .filter(|track| track.kind() == Kind::Player)
    }

    fn left(&mut self, leaver: &Join) {
        let end = leaver.last_packet;
        let (present, gone) = self
            .players()
            .filter(|track| {
                track.latest.first_packet <= end
                    && (!track.presence.is_left() || track.latest.last_packet >= end)
            })
            .fold((0_usize, 0_usize), |(present, gone), track| {
                (
                    present.saturating_add(1),
                    gone.saturating_add(usize::from(track.presence.is_left())),
                )
            });
        if gone.saturating_mul(2) > present {
            self.lobby = LobbyStart {
                after: Some(end),
                since: self
                    .players()
                    .filter(|track| !track.presence.is_left() && track.latest.first_packet > end)
                    .map(|track| track.latest.first_packet)
                    .min(),
            };
        }
    }

    fn has_no_direct_link(&self, track: &Track) -> bool {
        let has_never_answered = track.received == 0
            && self
                .numbers
                .sends_before_answer()
                .is_some_and(|most| track.sent > u64::from(most.amount()));
        let has_outwaited = self.heard.saturating_sub(track.last_sent_at) > track.longest_wait;
        has_never_answered
            && has_outwaited
            && track.kind() == Kind::Unconfirmed
            && self
                .players()
                .filter(|player| !player.presence.is_left())
                .map(|player| player.last_sent_at)
                .filter(|sent_at| track.first_sent_at.is_none_or(|first| *sent_at > first))
                .min()
                .is_some_and(|oldest| oldest > track.last_sent_at)
    }

    #[must_use]
    pub fn lobby(&self) -> Option<Lobby> {
        let since = self.lobby.since?;
        let players = self
            .players()
            .filter(|track| !track.presence.is_left())
            .count();
        let no_direct_link = self
            .tracks
            .values()
            .filter(|track| self.lobby.holds(&track.latest) && self.has_no_direct_link(track))
            .count();
        Some(Lobby {
            since,
            players,
            no_direct_link,
        })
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
            _ if self.has_no_direct_link(track) => State::NoDirectLink,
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
            kind: track.kind(),
            state,
            times,
            latest: track.latest,
            earlier: &track.earlier,
        })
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
                session.hear(datagram, owners.owner(datagram.remote), Instant::now());
            }
        }
        Ok(session)
    }
}

#[cfg(test)]
mod tests;
