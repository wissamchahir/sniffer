use std::net::{IpAddr, Ipv4Addr};
use std::sync::mpsc;
use std::time::{Duration, SystemTime};

use super::{
    DEFAULT_TARGET, Delay, ECHO_INTERVAL, ECHO_TIMEOUT, Event, LOG_LIMIT, Monitor, Pinger as _,
    Quality, Reply, Unreachable,
};
use crate::adapter::{CaptureAdapter, Origin};
use crate::block::Subnet;
use crate::capturing::{Capturing, Closing, Feed, Run, RunNumber};
use crate::charts::Second;
use crate::datagram::Datagram;
use crate::service;
use crate::service::{Changes, Handle, Service as _, Sink, View, start};
use crate::testing;
use crate::testing::{
    Asked, FRIEND, GOOGLE, ManualClock, ScriptedPinger, THIS_COMPUTER, reply_after, until,
};

const CLOUDFLARE: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);

struct Started {
    changes: Changes,
    handle: Handle<Monitor>,
    feed: Sink<Event>,
    pinger: ScriptedPinger,
    clock: ManualClock,
}

impl Started {
    fn new(target: IpAddr, pinger: ScriptedPinger) -> Self {
        let clock = ManualClock::default();
        let changes = Changes::with_clock(clock.clock());
        let (sinks, sink) = mpsc::channel();
        let given = pinger.clone();
        let capture = stopped_capture(&changes);
        let handle = start(Quality::new(target), &changes, move |state, mailbox| {
            drop(sinks.send(mailbox.sink(|event| event)));
            Monitor::new(state, Box::new(given), capture)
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

    fn deliver(&self, feed: Feed) -> bool {
        self.feed.has_delivered(Event::Feed(feed))
    }

    fn run(&self) {
        assert!(self.feed.has_delivered(Event::Peer));
        self.run_without_peers();
    }

    fn run_without_peers(&self) {
        assert!(self.deliver(Feed::Started(run(1))));
        assert!(self.until(|state| state.sent == 1));
    }

    fn pause(&self) {
        assert!(self.deliver(Feed::Paused(Closing {
            run: RunNumber::of(1),
            statistics: None,
        })));
        assert!(self.handle.has_flushed());
    }

    fn resume(&self) {
        assert!(self.deliver(Feed::Resumed(run(2))));
    }

    fn close(&self) {
        assert!(self.deliver(Feed::Closed(Closing {
            run: RunNumber::of(2),
            statistics: None,
        })));
        assert!(self.handle.has_flushed());
    }

    fn until(&self, is_done: impl Fn(&Quality) -> bool) -> bool {
        until(&self.changes, || self.handle.read(|state| is_done(state)))
    }

    fn advance(&self, by: Duration) {
        self.clock.advance(by);
        assert!(self.handle.has_flushed());
    }

    fn state(&self) -> Quality {
        self.handle.read(Clone::clone)
    }
}

fn answering(answers: impl IntoIterator<Item = Option<Duration>>) -> ScriptedPinger {
    ScriptedPinger::replying(
        answers
            .into_iter()
            .map(|answer| reply_after(CLOUDFLARE.into(), answer)),
    )
}

fn run(number: u64) -> Run {
    Run {
        number: RunNumber::of(number),
        adapter: CaptureAdapter {
            name: "{D2C4A6E8-1B3D-4F5A-9C7E-0A2B4C6D8E1F}".to_owned(),
            description: "Intel(R) Wi-Fi 6 AX201 160MHz".to_owned(),
            network: Subnet::new(THIS_COMPUTER, 24).expect("a network"),
            origin: Origin::ThisComputer,
        },
    }
}

fn stopped_capture(changes: &Changes) -> View<Capturing> {
    service::publishing(Capturing::default(), changes).view()
}

fn milliseconds(milliseconds: u64) -> Duration {
    Duration::from_millis(milliseconds)
}

#[test]
fn nothing_is_measured_before_the_capture_starts() {
    let started = Started::new(CLOUDFLARE.into(), ScriptedPinger::default());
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
    let started = Started::new(CLOUDFLARE.into(), answering(answers));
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
    let started = Started::new(CLOUDFLARE.into(), answering(answers));
    started.run();
    assert_eq!(started.state().jitter, Some(Duration::ZERO));
    for (position, expected) in [0_u64, 625_000, 585_937].into_iter().enumerate() {
        started.advance(ECHO_INTERVAL);
        let sent = u64::try_from(position).map_or(0, |converted_position| converted_position + 2);
        assert!(started.until(|state| {
            state.sent == sent && state.jitter == Some(Duration::from_nanos(expected))
        }));
    }
    assert_eq!(started.handle.stop(), Ok(()));
}

#[test]
fn a_timeout_is_lost_and_keeps_the_last_answer() {
    let answers = vec![Some(milliseconds(20)), None];
    let started = Started::new(CLOUDFLARE.into(), answering(answers));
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
    let started = Started::new(CLOUDFLARE.into(), ScriptedPinger::default());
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
    let started = Started::new(CLOUDFLARE.into(), ScriptedPinger::default());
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
fn sends_one_echo_each_second_with_the_four_second_timeout_of_microsofts_ping() {
    let started = Started::new(CLOUDFLARE.into(), ScriptedPinger::default());
    started.run();
    assert_eq!(
        started.pinger.asked(),
        [Asked {
            target: IpAddr::V4(CLOUDFLARE),
            timeout: ECHO_TIMEOUT,
            hop_limit: None,
        }]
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
            .all(|asked| asked.timeout == ECHO_TIMEOUT)
    );
    assert_eq!(started.handle.stop(), Ok(()));
}

#[test]
fn echoes_once_each_timeout_until_the_capture_meets_a_peer() {
    let started = Started::new(CLOUDFLARE.into(), ScriptedPinger::default());
    started.run_without_peers();
    started.advance(ECHO_INTERVAL);
    assert_eq!(started.state().sent, 1);
    started.advance(ECHO_TIMEOUT.saturating_sub(ECHO_INTERVAL + Duration::from_millis(1)));
    assert_eq!(started.state().sent, 1);
    started.advance(Duration::from_millis(1));
    assert!(started.until(|state| state.sent == 2));
    assert_eq!(started.handle.stop(), Ok(()));
}

#[test]
fn the_first_peer_brings_the_next_echo_to_one_interval_after_the_last() {
    let started = Started::new(CLOUDFLARE.into(), ScriptedPinger::default());
    started.run_without_peers();
    let half = ECHO_INTERVAL / 2;
    started.advance(half);
    assert!(started.feed.has_delivered(Event::Peer));
    assert!(started.handle.has_flushed());
    started.advance(half.saturating_sub(Duration::from_millis(1)));
    assert_eq!(started.state().sent, 1);
    started.advance(Duration::from_millis(1));
    assert!(started.until(|state| state.sent == 2));
    assert!(started.feed.has_delivered(Event::Peer));
    started.advance(ECHO_INTERVAL);
    assert!(started.until(|state| state.sent == 3));
    assert_eq!(started.handle.stop(), Ok(()));
}

#[test]
fn a_peer_long_after_the_last_echo_brings_the_next_echo_to_now() {
    let started = Started::new(CLOUDFLARE.into(), ScriptedPinger::default());
    started.run_without_peers();
    started.advance(ECHO_INTERVAL * 2);
    assert_eq!(started.state().sent, 1);
    assert!(started.feed.has_delivered(Event::Peer));
    assert!(started.until(|state| state.sent == 2));
    assert_eq!(started.handle.stop(), Ok(()));
}

#[test]
fn the_echo_timeout_is_the_one_measurements_names() {
    assert_eq!(
        testing::measurement("How long one echo waits for its answer"),
        u64::try_from(ECHO_TIMEOUT.as_millis()).ok()
    );
    assert_eq!(
        testing::measurement("How often the line echoes before the capture meets a peer"),
        u64::try_from(ECHO_TIMEOUT.as_millis()).ok()
    );
    assert_eq!(
        testing::measurement("Time between `sniffer ping` echoes"),
        Some(ECHO_INTERVAL.as_secs())
    );
}

#[test]
fn a_wake_after_a_full_interval_records_one_echo() {
    let started = Started::new(CLOUDFLARE.into(), ScriptedPinger::default());
    started.run();
    assert!(started.handle.has_gone_idle());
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
    let started = Started::new(FRIEND.into(), ScriptedPinger::default());
    started.run();
    assert!(started.deliver(Feed::Datagram(Datagram::sample(GOOGLE.into()))));
    started.advance(ECHO_INTERVAL);
    assert!(started.until(|state| state.sent == 2));
    assert_eq!(
        started
            .pinger
            .asked()
            .into_iter()
            .map(|asked| asked.target)
            .collect::<Vec<_>>(),
        [IpAddr::V4(FRIEND), IpAddr::V4(FRIEND)]
    );
    assert_eq!(started.handle.stop(), Ok(()));
}

#[test]
fn the_log_keeps_only_the_latest_3600_results() {
    let mut state = Quality::new(DEFAULT_TARGET);
    for second in 0..=u64::try_from(LOG_LIMIT).expect("the bound fits a u64") {
        let at = SystemTime::UNIX_EPOCH + Duration::from_secs(second);
        state.record(
            (at, Second(second)),
            (second % 2 == 0).then_some(milliseconds(second)),
        );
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
    let state = Quality::default();
    assert_eq!(state.target, DEFAULT_TARGET);
    assert_eq!(state.delay, None);
    assert_eq!(state.jitter, None);
    assert_eq!((state.sent, state.lost), (0, 0));
    assert_eq!(state.log.len(), 0);
}

#[test]
fn a_datagram_does_not_start_an_echo() {
    let started = Started::new(CLOUDFLARE.into(), ScriptedPinger::default());
    assert!(started.deliver(Feed::Datagram(Datagram::sample(FRIEND.into()))));
    started.advance(Duration::from_secs(2));
    assert_eq!(started.state().sent, 0);
    assert_eq!(started.pinger.asked().len(), 0);
    assert_eq!(started.handle.stop(), Ok(()));
}

#[test]
fn an_echo_is_answered_by_the_configured_target_only() {
    let started = Started::new(CLOUDFLARE.into(), answering(vec![Some(milliseconds(14))]));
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
    let started = Started::new(CLOUDFLARE.into(), ScriptedPinger::default());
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
    let started = Started::new(CLOUDFLARE.into(), ScriptedPinger::default());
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
    let pinger = ScriptedPinger::default();
    let publisher = service::publishing(Quality::new(CLOUDFLARE.into()), &changes);
    let mut service = Monitor::new(
        publisher,
        Box::new(pinger.clone()),
        stopped_capture(&changes),
    );
    let now = changes.clock().now();
    service.event(Event::Feed(Feed::Started(run(1))), now);
    service.event(
        Event::Feed(Feed::Closed(Closing {
            run: RunNumber::of(1),
            statistics: None,
        })),
        now,
    );
    assert_eq!(service.state.read(|state| state.sent), 1);
    assert_eq!(pinger.asked().len(), 1);
}

#[test]
fn the_first_echo_waits_for_the_captures_start() {
    let started = Started::new(CLOUDFLARE.into(), ScriptedPinger::default());
    assert_eq!(started.state().sent, 0);
    started.advance(Duration::from_secs(3));
    assert_eq!(started.state().sent, 0);
    assert_eq!(started.pinger.asked().len(), 0);
    assert_eq!(started.handle.stop(), Ok(()));
}

#[test]
fn a_datagram_from_a_peer_never_becomes_the_target() {
    let started = Started::new(CLOUDFLARE.into(), ScriptedPinger::default());
    started.run();
    for remote in [GOOGLE, FRIEND] {
        assert!(started.deliver(Feed::Datagram(Datagram::sample(remote.into()))));
    }
    assert_eq!(
        started
            .pinger
            .asked()
            .into_iter()
            .map(|asked| asked.target)
            .collect::<Vec<_>>(),
        [IpAddr::V4(CLOUDFLARE)]
    );
    assert_eq!(started.handle.stop(), Ok(()));
}

#[test]
fn the_line_sets_no_hop_limit_on_any_echo() {
    let started = Started::new(CLOUDFLARE.into(), ScriptedPinger::default());
    started.run();
    started.advance(ECHO_INTERVAL);
    assert!(started.until(|state| state.sent == 2));
    assert_eq!(
        started
            .pinger
            .asked()
            .iter()
            .map(|asked| asked.hop_limit)
            .collect::<Vec<_>>(),
        [None, None]
    );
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
        assert_eq!(
            ScriptedPinger::replying([reply]).ping(from, ECHO_TIMEOUT),
            counted,
            "{reply:?}"
        );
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

#[test]
fn a_new_capture_counts_only_its_own_echoes() {
    let changes = Changes::default();
    let publisher = service::publishing(Quality::new(CLOUDFLARE.into()), &changes);
    let mut service = Monitor::new(
        publisher,
        Box::new(answering(
            [12, 20, 30].map(|delay| Some(milliseconds(delay))),
        )),
        stopped_capture(&changes),
    );
    let now = changes.clock().now();
    let closing = |number| Closing {
        run: RunNumber::of(number),
        statistics: None,
    };
    let delays = |monitor: &Monitor| {
        monitor.state.read(|state| {
            state
                .capture_echoes()
                .iter()
                .map(|echo| echo.delay)
                .collect::<Vec<_>>()
        })
    };
    service.event(Event::Feed(Feed::Started(run(1))), now);
    service.event(Event::Feed(Feed::Paused(closing(1))), now);
    service.event(Event::Feed(Feed::Resumed(run(2))), now);
    assert_eq!(
        delays(&service),
        [Some(milliseconds(12)), Some(milliseconds(20))]
    );
    service.event(Event::Feed(Feed::Closed(closing(2))), now);
    service.event(Event::Feed(Feed::Started(run(3))), now);
    assert_eq!(delays(&service), [Some(milliseconds(30))]);
    assert_eq!(service.state.read(|state| state.log.len()), 3);
}
