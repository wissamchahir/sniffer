#[cfg(windows)]
mod windows;

#[cfg(test)]
mod tests;

use std::fmt::Debug;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant, SystemTime};

use crate::capture::STATISTICS_INTERVAL;
use crate::capturing::{Capturing, Feed};
use crate::charts::Second;
use crate::service::{Moment, Publisher, Service, View};

#[cfg(windows)]
pub use windows::WindowsPinger;

pub const DEFAULT_TARGET: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
pub const ECHO_INTERVAL: Duration = STATISTICS_INTERVAL;
pub const ECHO_TIMEOUT: Duration = Duration::from_millis(4_000);
pub const LOG_LIMIT: usize = 3_600;
const NANOSECONDS_PER_TENTH_OF_A_MILLISECOND: u128 = 100_000;
const HALF_A_TENTH_OF_A_MILLISECOND_IN_NANOSECONDS: u128 =
    NANOSECONDS_PER_TENTH_OF_A_MILLISECOND / 2;
const RFC_3550_JITTER_GAIN_SHIFT: u32 = 4;
const RFC_3550_JITTER_ROUNDING_HALF: u64 = 1 << (RFC_3550_JITTER_GAIN_SHIFT - 1);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unreachable {
    Network,
    Host,
    Protocol,
    Port,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reply {
    Answered {
        from: IpAddr,
        delay: Duration,
    },
    HopLimitExceeded {
        from: IpAddr,
        delay: Duration,
    },
    Unreachable {
        from: IpAddr,
        delay: Duration,
        kind: Unreachable,
    },
    TimedOut,
    Failed {
        code: u32,
    },
}

impl Reply {
    fn echoed(&self) -> Option<(IpAddr, Duration)> {
        match self {
            Self::Answered { from, delay }
            | Self::HopLimitExceeded { from, delay }
            | Self::Unreachable { from, delay, .. } => Some((*from, *delay)),
            Self::TimedOut | Self::Failed { .. } => None,
        }
    }

    #[must_use]
    pub fn responder(&self) -> Option<IpAddr> {
        self.echoed().map(|(from, _)| from)
    }

    #[must_use]
    pub fn delay(&self) -> Option<Duration> {
        self.echoed().map(|(_, delay)| delay)
    }

    #[must_use]
    pub fn failure_code(&self) -> Option<u32> {
        match self {
            Self::Failed { code } => Some(*code),
            Self::Answered { .. }
            | Self::HopLimitExceeded { .. }
            | Self::Unreachable { .. }
            | Self::TimedOut => None,
        }
    }

    #[must_use]
    pub fn refusal(&self) -> Option<(IpAddr, Unreachable)> {
        match self {
            Self::Unreachable { from, kind, .. } => Some((*from, *kind)),
            Self::Answered { .. }
            | Self::HopLimitExceeded { .. }
            | Self::TimedOut
            | Self::Failed { .. } => None,
        }
    }
}

pub trait Pinger: Debug + Send + 'static {
    fn echo(&self, target: IpAddr, timeout: Duration, hop_limit: Option<u8>) -> Reply;

    fn ping(&self, target: IpAddr, timeout: Duration) -> Option<Duration> {
        match self.echo(target, timeout, None) {
            Reply::Answered { delay, .. } => Some(delay),
            Reply::HopLimitExceeded { .. }
            | Reply::Unreachable { .. }
            | Reply::TimedOut
            | Reply::Failed { .. } => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Delay {
    pub last: Duration,
    pub smallest: Duration,
    pub largest: Duration,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Echo {
    pub at: SystemTime,
    pub second: Second,
    pub delay: Option<Duration>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Quality {
    pub target: IpAddr,
    pub sent: u64,
    pub lost: u64,
    pub delay: Option<Delay>,
    pub jitter: Option<Duration>,
    pub log: Vec<Echo>,
    pub bookkeeping: Bookkeeping,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Bookkeeping {
    previous: Option<Duration>,
    scaled_jitter: u64,
    runs_seen: u64,
    sent_before_capture: u64,
}

impl Default for Quality {
    fn default() -> Self {
        Self::new(DEFAULT_TARGET)
    }
}

impl Quality {
    #[must_use]
    pub fn new(target: IpAddr) -> Self {
        Self {
            target,
            sent: 0,
            lost: 0,
            delay: None,
            jitter: None,
            log: Vec::new(),
            bookkeeping: Bookkeeping::default(),
        }
    }

    pub(crate) fn runs_seen(&self) -> u64 {
        self.bookkeeping.runs_seen
    }

    #[must_use]
    pub fn capture_echoes(&self) -> &[Echo] {
        let count = self
            .sent
            .saturating_sub(self.bookkeeping.sent_before_capture);
        let kept = self
            .log
            .len()
            .saturating_sub(usize::try_from(count).unwrap_or(usize::MAX));
        self.log.get(kept..).unwrap_or_default()
    }

    fn begin_capture(&mut self) {
        self.bookkeeping.sent_before_capture = self.sent;
    }

    fn see_run(&mut self) {
        self.bookkeeping.runs_seen = self.bookkeeping.runs_seen.saturating_add(1);
    }

    pub(crate) fn record(&mut self, (at, second): (SystemTime, Second), answer: Option<Duration>) {
        self.sent = self.sent.saturating_add(1);
        if let Some(delay) = answer {
            let kept = self.delay.get_or_insert(Delay {
                last: delay,
                smallest: delay,
                largest: delay,
            });
            kept.last = delay;
            kept.smallest = kept.smallest.min(delay);
            kept.largest = kept.largest.max(delay);
            if let Some(previous) = self.bookkeeping.previous {
                let difference = delay
                    .saturating_sub(previous)
                    .max(previous.saturating_sub(delay));
                let nanoseconds = u64::try_from(difference.as_nanos()).unwrap_or(u64::MAX);
                let correction = self
                    .bookkeeping
                    .scaled_jitter
                    .saturating_add(RFC_3550_JITTER_ROUNDING_HALF)
                    >> RFC_3550_JITTER_GAIN_SHIFT;
                self.bookkeeping.scaled_jitter = self
                    .bookkeeping
                    .scaled_jitter
                    .saturating_add(nanoseconds)
                    .saturating_sub(correction);
            }
            self.jitter = Some(Duration::from_nanos(
                self.bookkeeping.scaled_jitter >> RFC_3550_JITTER_GAIN_SHIFT,
            ));
            self.bookkeeping.previous = Some(delay);
        } else {
            self.lost = self.lost.saturating_add(1);
        }
        if self.log.len() == LOG_LIMIT {
            self.log.remove(0);
        }
        self.log.push(Echo {
            at,
            second,
            delay: answer,
        });
    }
}

#[derive(Debug)]
enum Pinging {
    Stopped,
    Due(Instant),
}

#[derive(Debug)]
pub enum Event {
    Feed(Feed),
    Peer,
}

#[derive(Debug)]
pub struct Monitor {
    state: Publisher<Quality>,
    pinger: Box<dyn Pinger>,
    capture: View<Capturing>,
    pinging: Pinging,
    last_echo: Option<Instant>,
    has_met_peer: bool,
}

impl Monitor {
    #[must_use]
    pub fn new(
        state: Publisher<Quality>,
        pinger: Box<dyn Pinger>,
        capture: View<Capturing>,
    ) -> Self {
        Self {
            state,
            pinger,
            capture,
            pinging: Pinging::Stopped,
            last_echo: None,
            has_met_peer: false,
        }
    }

    fn interval(&self) -> Duration {
        if self.has_met_peer {
            ECHO_INTERVAL
        } else {
            ECHO_TIMEOUT
        }
    }

    fn echo(&mut self, now: Moment) {
        let target = self.state.read(|state| state.target);
        let second = self.capture.read(|capture| capture.second_at(now.instant));
        let answer = self.pinger.ping(target, ECHO_TIMEOUT);
        self.state
            .update(|state| state.record((now.wall, second), answer));
        self.last_echo = Some(now.instant);
        self.pinging = now
            .instant
            .checked_add(self.interval())
            .map_or(Pinging::Stopped, Pinging::Due);
    }

    fn meet_peer(&mut self) {
        if self.has_met_peer {
            return;
        }
        self.has_met_peer = true;
        let sooner = self
            .last_echo
            .and_then(|last| last.checked_add(ECHO_INTERVAL));
        if let (Pinging::Due(next), Some(present_sooner)) = (&self.pinging, sooner) {
            self.pinging = Pinging::Due((*next).min(present_sooner));
        }
    }
}

impl Service for Monitor {
    type Command = !;
    type Event = Event;
    type State = Quality;

    const THREAD: &str = "line";

    fn command(&mut self, command: !, _now: Moment) {
        match command {}
    }

    fn event(&mut self, event: Event, now: Moment) {
        let feed = match event {
            Event::Feed(feed) => feed,
            Event::Peer => {
                self.meet_peer();
                return;
            }
        };
        match feed {
            Feed::Started(_) => {
                self.state.update(Quality::begin_capture);
                self.echo(now);
            }
            Feed::Resumed(_) => self.echo(now),
            Feed::Paused(_) | Feed::Closed(_) => self.pinging = Pinging::Stopped,
            Feed::Datagram(_) => return,
        }
        self.state.update(Quality::see_run);
    }

    fn due(&self, _now: Moment) -> Option<Instant> {
        match self.pinging {
            Pinging::Stopped => None,
            Pinging::Due(next) => Some(next),
        }
    }

    fn wake(&mut self, now: Moment) {
        self.echo(now);
    }
}

#[must_use]
pub fn tenths_of_a_millisecond(duration: Duration) -> u128 {
    duration
        .as_nanos()
        .saturating_add(HALF_A_TENTH_OF_A_MILLISECOND_IN_NANOSECONDS)
        / NANOSECONDS_PER_TENTH_OF_A_MILLISECOND
}
