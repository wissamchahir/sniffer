use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant, SystemTime};

use crate::capture::STATISTICS_INTERVAL;
use crate::capturing::Feed;
use crate::service::{Moment, Publisher, Service};

#[cfg(windows)]
mod windows;

#[cfg(windows)]
pub use windows::WindowsPinger;

pub const DEFAULT_TARGET: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
pub const ECHO_INTERVAL: Duration = STATISTICS_INTERVAL;
pub const ECHO_TIMEOUT: Duration = ECHO_INTERVAL;
pub const LOG_LIMIT: usize = 3_600;

#[must_use]
pub fn tenths_of_a_millisecond(duration: Duration) -> u128 {
    duration.as_nanos().saturating_add(50_000) / 100_000
}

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
    #[must_use]
    pub fn responder(&self) -> Option<IpAddr> {
        match self {
            Self::Answered { from, .. }
            | Self::HopLimitExceeded { from, .. }
            | Self::Unreachable { from, .. } => Some(*from),
            Self::TimedOut | Self::Failed { .. } => None,
        }
    }

    #[must_use]
    pub fn delay(&self) -> Option<Duration> {
        match self {
            Self::Answered { delay, .. }
            | Self::HopLimitExceeded { delay, .. }
            | Self::Unreachable { delay, .. } => Some(*delay),
            Self::TimedOut | Self::Failed { .. } => None,
        }
    }
}

pub trait Pinger: Send + 'static {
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
    pub delay: Option<Duration>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LineState {
    pub target: IpAddr,
    pub sent: u64,
    pub lost: u64,
    pub delay: Option<Delay>,
    pub jitter: Option<Duration>,
    pub log: Vec<Echo>,
    previous: Option<Duration>,
    scaled_jitter: u64,
    runs_seen: u64,
}

impl Default for LineState {
    fn default() -> Self {
        Self::new(DEFAULT_TARGET)
    }
}

impl LineState {
    #[must_use]
    pub fn new(target: IpAddr) -> Self {
        Self {
            target,
            sent: 0,
            lost: 0,
            delay: None,
            jitter: None,
            log: Vec::new(),
            previous: None,
            scaled_jitter: 0,
            runs_seen: 0,
        }
    }

    pub(crate) fn runs_seen(&self) -> u64 {
        self.runs_seen
    }

    pub(crate) fn record(&mut self, at: SystemTime, answer: Option<Duration>) {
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
            if let Some(previous) = self.previous {
                let difference = delay
                    .saturating_sub(previous)
                    .max(previous.saturating_sub(delay));
                let nanoseconds = u64::try_from(difference.as_nanos()).unwrap_or(u64::MAX);
                let correction = self.scaled_jitter.saturating_add(8) >> 4;
                self.scaled_jitter = self
                    .scaled_jitter
                    .saturating_add(nanoseconds)
                    .saturating_sub(correction);
            }
            self.jitter = Some(Duration::from_nanos(self.scaled_jitter >> 4));
            self.previous = Some(delay);
        } else {
            self.lost = self.lost.saturating_add(1);
        }
        if self.log.len() == LOG_LIMIT {
            self.log.remove(0);
        }
        self.log.push(Echo { at, delay: answer });
    }
}

enum Pinging {
    Stopped,
    Due(Instant),
}

pub struct LineService {
    state: Publisher<LineState>,
    pinger: Box<dyn Pinger>,
    pinging: Pinging,
}

impl LineService {
    #[must_use]
    pub fn new(state: Publisher<LineState>, pinger: Box<dyn Pinger>) -> Self {
        Self {
            state,
            pinger,
            pinging: Pinging::Stopped,
        }
    }

    fn echo(&mut self, now: Moment) {
        let target = self.state.read(|state| state.target);
        let answer = self.pinger.ping(target, ECHO_TIMEOUT);
        self.state.update(|state| state.record(now.wall, answer));
        self.pinging = now
            .instant
            .checked_add(ECHO_INTERVAL)
            .map_or(Pinging::Stopped, Pinging::Due);
    }
}

impl Service for LineService {
    type Command = !;
    type Event = Feed;
    type State = LineState;

    const THREAD: &str = "line";

    fn command(&mut self, command: !, _now: Moment) {
        match command {}
    }

    fn event(&mut self, event: Feed, now: Moment) {
        match event {
            Feed::Started(_) | Feed::Resumed(_) => self.echo(now),
            Feed::Paused(_) | Feed::Closed(_) => self.pinging = Pinging::Stopped,
            Feed::Datagram(_) => return,
        }
        self.state
            .update(|state| state.runs_seen = state.runs_seen.saturating_add(1));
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

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::{Arc, Mutex, PoisonError, mpsc};
    use std::thread;
    use std::time::{Duration, Instant, SystemTime};

    use super::{
        DEFAULT_TARGET, Delay, ECHO_INTERVAL, ECHO_TIMEOUT, LOG_LIMIT, LineService, LineState,
        Pinger, Reply, Unreachable,
    };
    use crate::adapter::{CaptureAdapter, Origin};
    use crate::block::AddressBlock;
    use crate::capturing::{Closing, Feed, Run, RunNumber};
    use crate::datagram::Datagram;
    use crate::service::{Changes, Handle, Service, Sink, start};
    use crate::test_support::{GOOGLE, ManualClock, PATIENCE, THIS_COMPUTER, reply_after, until};

    const FRIEND: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 7);
    const CLOUDFLARE: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);
    const CLOCK_READS_BEFORE_THE_FIRST_WAIT: u64 = 4;

    #[derive(Clone, Default)]
    struct FakePinger {
        answers: Arc<Mutex<VecDeque<Option<Duration>>>>,
        asked: Arc<Mutex<Vec<(IpAddr, Duration)>>>,
        hop_limits: Arc<Mutex<Vec<Option<u8>>>>,
    }

    impl FakePinger {
        fn answering(answers: Vec<Option<Duration>>) -> Self {
            Self {
                answers: Arc::new(Mutex::new(answers.into())),
                asked: Arc::default(),
                hop_limits: Arc::default(),
            }
        }

        fn hop_limits(&self) -> Vec<Option<u8>> {
            self.hop_limits
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        }

        fn asked(&self) -> Vec<(IpAddr, Duration)> {
            self.asked
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        }
    }

    impl Pinger for FakePinger {
        fn echo(&self, target: IpAddr, timeout: Duration, hop_limit: Option<u8>) -> Reply {
            self.asked
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push((target, timeout));
            self.hop_limits
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(hop_limit);
            reply_after(
                target,
                self.answers
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .pop_front()
                    .flatten(),
            )
        }
    }

    struct Fixed(Reply);

    impl Pinger for Fixed {
        fn echo(&self, _target: IpAddr, _timeout: Duration, _hop_limit: Option<u8>) -> Reply {
            self.0
        }
    }

    struct Started {
        changes: Changes,
        handle: Handle<LineService>,
        feed: Sink<Feed>,
        pinger: FakePinger,
        clock: ManualClock,
    }

    impl Started {
        fn new(target: IpAddr, pinger: FakePinger) -> Self {
            let clock = ManualClock::default();
            let changes = Changes::with_clock(clock.clock());
            let (sinks, sink) = mpsc::channel();
            let given = pinger.clone();
            let handle = start(LineState::new(target), &changes, move |state, mailbox| {
                let _ = sinks.send(mailbox.sink(|feed| feed));
                LineService::new(state, Box::new(given))
            })
            .expect("the line service starts");
            let feed = sink.recv().expect("a feed sink");
            Self {
                changes,
                handle,
                feed,
                pinger,
                clock,
            }
        }

        fn run(&self) {
            assert!(self.feed.has_delivered(Feed::Started(run(1))));
            assert!(self.until(|state| state.sent == 1));
        }

        fn pause(&self) {
            assert!(self.feed.has_delivered(Feed::Paused(Closing {
                run: RunNumber::of(1),
                statistics: None,
            })));
            assert!(self.handle.has_flushed());
        }

        fn resume(&self) {
            assert!(self.feed.has_delivered(Feed::Resumed(run(2))));
        }

        fn close(&self) {
            assert!(self.feed.has_delivered(Feed::Closed(Closing {
                run: RunNumber::of(2),
                statistics: None,
            })));
            assert!(self.handle.has_flushed());
        }

        fn until(&self, is_done: impl Fn(&LineState) -> bool) -> bool {
            until(&self.changes, || self.handle.read(|state| is_done(state)))
        }

        fn advance(&self, by: Duration) {
            self.clock.advance(by);
            assert!(self.handle.has_flushed());
        }

        fn state(&self) -> LineState {
            self.handle.read(Clone::clone)
        }
    }

    fn run(number: u64) -> Run {
        Run {
            number: RunNumber::of(number),
            adapter: CaptureAdapter {
                name: "{D2C4A6E8-1B3D-4F5A-9C7E-0A2B4C6D8E1F}".to_owned(),
                description: "Intel(R) Wi-Fi 6 AX201 160MHz".to_owned(),
                network: AddressBlock::new(THIS_COMPUTER, 24).expect("a network"),
                origin: Origin::ThisComputer,
            },
        }
    }

    fn milliseconds(milliseconds: u64) -> Duration {
        Duration::from_millis(milliseconds)
    }

    #[test]
    fn nothing_is_measured_before_the_capture_starts() {
        let started = Started::new(CLOUDFLARE.into(), FakePinger::default());
        started.advance(Duration::from_secs(10));
        let state = started.state();
        assert_eq!(state.target, IpAddr::V4(CLOUDFLARE));
        assert_eq!((state.sent, state.lost), (0, 0));
        assert_eq!(state.delay, None);
        assert_eq!(state.jitter, None);
        assert_eq!(state.log.len(), 0);
        assert_eq!(started.handle.stop(), Ok(()));
    }

    #[test]
    fn an_answer_sets_the_last_smallest_and_largest_delay() {
        let answers = [20_u64, 40, 30].map(|value| Some(milliseconds(value)));
        let started = Started::new(CLOUDFLARE.into(), FakePinger::answering(answers.into()));
        started.run();
        assert_eq!(
            started.state().delay,
            Some(Delay {
                last: milliseconds(20),
                smallest: milliseconds(20),
                largest: milliseconds(20),
            })
        );
        started.advance(ECHO_INTERVAL);
        assert!(started.until(|state| state.sent == 2));
        started.advance(ECHO_INTERVAL);
        assert!(started.until(|state| state.sent == 3));
        let state = started.state();
        assert_eq!(
            state.delay,
            Some(Delay {
                last: milliseconds(30),
                smallest: milliseconds(20),
                largest: milliseconds(40),
            })
        );
        assert_eq!(started.handle.stop(), Ok(()));
    }

    #[test]
    fn jitter_follows_the_rfc_3550_sequence() {
        let answers = [20_u64, 20, 30, 30].map(|value| Some(milliseconds(value)));
        let started = Started::new(CLOUDFLARE.into(), FakePinger::answering(answers.into()));
        started.run();
        assert_eq!(started.state().jitter, Some(Duration::ZERO));
        for (position, expected) in [0_u64, 625_000, 585_937].into_iter().enumerate() {
            started.advance(ECHO_INTERVAL);
            let sent = u64::try_from(position).map_or(0, |position| position + 2);
            assert!(started.until(|state| {
                state.sent == sent && state.jitter == Some(Duration::from_nanos(expected))
            }));
        }
        assert_eq!(started.handle.stop(), Ok(()));
    }

    #[test]
    fn a_timeout_is_lost_and_keeps_the_last_answer() {
        let answers = vec![Some(milliseconds(20)), None];
        let started = Started::new(CLOUDFLARE.into(), FakePinger::answering(answers));
        started.run();
        started.advance(ECHO_INTERVAL);
        assert!(started.until(|state| state.lost == 1));
        let state = started.state();
        assert_eq!(state.sent, 2);
        assert_eq!(
            state.delay,
            Some(Delay {
                last: milliseconds(20),
                smallest: milliseconds(20),
                largest: milliseconds(20),
            })
        );
        assert_eq!(state.jitter, Some(Duration::ZERO));
        assert_eq!(state.log.last().map(|echo| echo.delay), Some(None));
        assert_eq!(started.handle.stop(), Ok(()));
    }

    #[test]
    fn a_resume_after_a_pause_records_one_echo_at_the_resume() {
        let started = Started::new(CLOUDFLARE.into(), FakePinger::default());
        started.run();
        started.pause();
        started.clock.advance(Duration::from_secs(3));
        started.resume();
        assert!(started.until(|state| state.sent == 2));
        assert_eq!(
            started.state().log.last().map(|echo| echo.at),
            Some(started.clock.now().wall)
        );
        started.close();
        assert_eq!(started.state().sent, 2);
        assert_eq!(started.handle.stop(), Ok(()));
    }

    #[test]
    fn no_echo_runs_while_paused_or_after_the_capture_closes() {
        let started = Started::new(CLOUDFLARE.into(), FakePinger::default());
        started.run();
        started.pause();
        started.advance(Duration::from_secs(3));
        assert_eq!(started.state().sent, 1);
        started.resume();
        assert!(started.until(|state| state.sent == 2));
        started.close();
        started.advance(Duration::from_secs(3));
        assert_eq!(started.state().sent, 2);
        assert_eq!(started.handle.stop(), Ok(()));
    }

    #[test]
    fn sends_one_echo_each_second_with_a_one_second_timeout() {
        let started = Started::new(CLOUDFLARE.into(), FakePinger::default());
        started.run();
        assert_eq!(
            started.pinger.asked(),
            [(IpAddr::V4(CLOUDFLARE), ECHO_TIMEOUT)]
        );
        started.advance(ECHO_INTERVAL.saturating_sub(Duration::from_millis(1)));
        assert_eq!(started.state().sent, 1);
        started.advance(Duration::from_millis(1));
        assert!(started.until(|state| state.sent == 2));
        started.advance(ECHO_INTERVAL);
        assert!(started.until(|state| state.sent == 3));
        assert_eq!(started.pinger.asked().len(), 3);
        assert!(
            started
                .pinger
                .asked()
                .iter()
                .all(|(_, timeout)| *timeout == ECHO_TIMEOUT)
        );
        assert_eq!(started.handle.stop(), Ok(()));
    }

    #[test]
    fn a_wake_after_a_full_interval_records_one_echo() {
        let started = Started::new(CLOUDFLARE.into(), FakePinger::default());
        started.run();
        let deadline = Instant::now() + PATIENCE;
        while started.clock.reads() < CLOCK_READS_BEFORE_THE_FIRST_WAIT && Instant::now() < deadline
        {
            thread::yield_now();
        }
        assert_eq!(started.clock.reads(), CLOCK_READS_BEFORE_THE_FIRST_WAIT);
        started.clock.advance(ECHO_INTERVAL);
        assert!(started.until(|state| state.sent >= 2));
        started.close();
        let state = started.state();
        assert_eq!(
            state
                .log
                .windows(2)
                .map(|pair| pair[1].at.duration_since(pair[0].at).ok())
                .collect::<Vec<_>>(),
            [Some(ECHO_INTERVAL)]
        );
        assert_eq!(state.sent, 2);
        assert_eq!(started.pinger.asked().len(), 2);
        assert_eq!(started.handle.stop(), Ok(()));
    }

    #[test]
    fn the_only_address_it_pings_is_the_configured_one() {
        let started = Started::new(FRIEND.into(), FakePinger::default());
        started.run();
        assert!(
            started
                .feed
                .has_delivered(Feed::Datagram(Datagram::sample(GOOGLE.into())))
        );
        started.advance(ECHO_INTERVAL);
        assert!(started.until(|state| state.sent == 2));
        assert_eq!(
            started
                .pinger
                .asked()
                .into_iter()
                .map(|(target, _)| target)
                .collect::<Vec<_>>(),
            [IpAddr::V4(FRIEND), IpAddr::V4(FRIEND)]
        );
        assert_eq!(started.handle.stop(), Ok(()));
    }

    #[test]
    fn the_log_keeps_only_the_latest_3600_results() {
        let mut state = LineState::new(DEFAULT_TARGET);
        for second in 0..=u64::try_from(LOG_LIMIT).expect("the bound fits a u64") {
            let at = SystemTime::UNIX_EPOCH + Duration::from_secs(second);
            state.record(at, (second % 2 == 0).then_some(milliseconds(second)));
        }
        assert_eq!(state.log.len(), LOG_LIMIT);
        assert_eq!(
            state.log.first().map(|echo| echo.at),
            Some(SystemTime::UNIX_EPOCH + Duration::from_secs(1))
        );
        assert_eq!(
            state.log.last().map(|echo| echo.at),
            Some(
                SystemTime::UNIX_EPOCH
                    + Duration::from_secs(u64::try_from(LOG_LIMIT).expect("the bound fits a u64"))
            )
        );
    }

    #[test]
    fn the_state_before_the_first_echo_is_all_none() {
        let state = LineState::default();
        assert_eq!(state.target, DEFAULT_TARGET);
        assert_eq!(state.delay, None);
        assert_eq!(state.jitter, None);
        assert_eq!((state.sent, state.lost), (0, 0));
        assert_eq!(state.log.len(), 0);
    }

    #[test]
    fn a_datagram_does_not_start_an_echo() {
        let started = Started::new(CLOUDFLARE.into(), FakePinger::default());
        assert!(
            started
                .feed
                .has_delivered(Feed::Datagram(Datagram::sample(FRIEND.into())))
        );
        started.advance(Duration::from_secs(2));
        assert_eq!(started.state().sent, 0);
        assert_eq!(started.pinger.asked().len(), 0);
        assert_eq!(started.handle.stop(), Ok(()));
    }

    #[test]
    fn an_echo_is_answered_by_the_configured_target_only() {
        let started = Started::new(
            CLOUDFLARE.into(),
            FakePinger::answering(vec![Some(milliseconds(14))]),
        );
        started.run();
        let state = started.state();
        assert_eq!(state.target, IpAddr::V4(CLOUDFLARE));
        assert_eq!(state.delay.map(|delay| delay.last), Some(milliseconds(14)));
        assert_eq!(state.log.len(), 1);
        assert_eq!(
            state.log.first().map(|echo| echo.delay),
            Some(Some(milliseconds(14)))
        );
        assert_eq!(started.handle.stop(), Ok(()));
    }

    #[test]
    fn a_lost_echo_has_no_delay() {
        let started = Started::new(CLOUDFLARE.into(), FakePinger::default());
        started.run();
        let state = started.state();
        assert_eq!(state.sent, 1);
        assert_eq!(state.lost, 1);
        assert_eq!(state.delay, None);
        assert_eq!(state.jitter, None);
        assert_eq!(state.log.first().map(|echo| echo.delay), Some(None));
        assert_eq!(started.handle.stop(), Ok(()));
    }

    #[test]
    fn a_resumed_run_pings_at_once_after_a_pause() {
        let started = Started::new(CLOUDFLARE.into(), FakePinger::default());
        started.run();
        started.pause();
        started.advance(Duration::from_secs(2));
        started.resume();
        assert!(started.until(|state| state.sent == 2));
        assert_eq!(started.handle.stop(), Ok(()));
    }

    #[test]
    fn a_run_that_starts_and_stops_at_once_still_records_its_first_echo() {
        let changes = Changes::default();
        let pinger = FakePinger::default();
        let publisher = crate::service::publishing(LineState::new(CLOUDFLARE.into()), &changes);
        let mut service = LineService::new(publisher, Box::new(pinger.clone()));
        let now = changes.clock().now();
        service.event(Feed::Started(run(1)), now);
        service.event(
            Feed::Closed(Closing {
                run: RunNumber::of(1),
                statistics: None,
            }),
            now,
        );
        assert_eq!(service.state.read(|state| state.sent), 1);
        assert_eq!(pinger.asked().len(), 1);
    }

    #[test]
    fn the_first_echo_waits_for_the_captures_start() {
        let started = Started::new(CLOUDFLARE.into(), FakePinger::default());
        assert_eq!(started.state().sent, 0);
        started.advance(Duration::from_secs(3));
        assert_eq!(started.state().sent, 0);
        assert_eq!(started.pinger.asked().len(), 0);
        assert_eq!(started.handle.stop(), Ok(()));
    }

    #[test]
    fn a_datagram_from_a_peer_never_becomes_the_target() {
        let started = Started::new(CLOUDFLARE.into(), FakePinger::default());
        started.run();
        for remote in [GOOGLE, FRIEND] {
            assert!(
                started
                    .feed
                    .has_delivered(Feed::Datagram(Datagram::sample(remote.into())))
            );
        }
        assert_eq!(
            started
                .pinger
                .asked()
                .into_iter()
                .map(|(target, _)| target)
                .collect::<Vec<_>>(),
            [IpAddr::V4(CLOUDFLARE)]
        );
        assert_eq!(started.handle.stop(), Ok(()));
    }

    #[test]
    fn the_line_sets_no_hop_limit_on_any_echo() {
        let started = Started::new(CLOUDFLARE.into(), FakePinger::default());
        started.run();
        started.advance(ECHO_INTERVAL);
        assert!(started.until(|state| state.sent == 2));
        assert_eq!(started.pinger.hop_limits(), [None, None]);
        assert_eq!(started.handle.stop(), Ok(()));
    }

    #[test]
    fn only_an_answer_from_the_target_counts_as_a_delay() {
        let from = IpAddr::V4(CLOUDFLARE);
        let delay = milliseconds(9);
        let replies = [
            (Reply::Answered { from, delay }, Some(delay)),
            (Reply::HopLimitExceeded { from, delay }, None),
            (
                Reply::Unreachable {
                    from,
                    delay,
                    kind: Unreachable::Host,
                },
                None,
            ),
            (Reply::TimedOut, None),
            (Reply::Failed { code: 11_050 }, None),
        ];
        for (reply, counted) in replies {
            assert_eq!(Fixed(reply).ping(from, ECHO_TIMEOUT), counted, "{reply:?}");
        }
    }

    #[test]
    fn a_reply_names_its_responder_and_delay_only_when_a_host_answered() {
        let from = IpAddr::V4(FRIEND);
        let delay = milliseconds(9);
        let heard = [
            Reply::Answered { from, delay },
            Reply::HopLimitExceeded { from, delay },
            Reply::Unreachable {
                from,
                delay,
                kind: Unreachable::Port,
            },
        ];
        for reply in heard {
            assert_eq!(reply.responder(), Some(from), "{reply:?}");
            assert_eq!(reply.delay(), Some(delay), "{reply:?}");
        }
        for reply in [Reply::TimedOut, Reply::Failed { code: 1 }] {
            assert_eq!(reply.responder(), None, "{reply:?}");
            assert_eq!(reply.delay(), None, "{reply:?}");
        }
    }
}
