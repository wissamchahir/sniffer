use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

use crate::line::{ECHO_INTERVAL, Pinger, Reply, Unreachable};
use crate::service::{Changes, Clock, Doorbell};

pub const DEFAULT_COUNT: u32 = 4;
pub const DEFAULT_TIMEOUT: Duration = Duration::from_millis(4_000);
pub const INTERVAL: Duration = ECHO_INTERVAL;
pub const DEFAULT_MAXIMUM_HOPS: u8 = 30;
pub const PROBES_PER_HOP: usize = 3;

pub struct PingOnly {
    changes: Changes,
    pinger: Box<dyn Pinger>,
}

impl PingOnly {
    #[must_use]
    pub fn open(pinger: Box<dyn Pinger>, clock: Clock) -> Self {
        Self {
            changes: Changes::with_clock(clock),
            pinger,
        }
    }

    #[must_use]
    pub fn doorbell(&self) -> Doorbell {
        self.changes.doorbell()
    }

    pub fn ping(&self, request: PingRequest) -> Result<Ping<'_>, NotOneHost> {
        if !is_one_host(request.target) {
            return Err(NotOneHost(request.target));
        }
        Ok(Ping {
            engine: self,
            request,
            next_at: None,
            tally: Tally::default(),
        })
    }

    pub fn trace(&self, request: TraceRequest) -> Result<Trace<'_>, NotOneHost> {
        if !is_one_host(request.target) {
            return Err(NotOneHost(request.target));
        }
        Ok(Trace {
            engine: self,
            request,
            next_hop: 1,
            ending: (request.maximum_hops == 0).then_some(Ending::OutOfHops),
        })
    }

    fn is_reaching(&self, due: Option<Instant>, is_interrupted: &dyn Fn() -> bool) -> bool {
        loop {
            if is_interrupted() {
                return false;
            }
            let Some(due) = due else {
                return true;
            };
            let now = self.changes.clock().now().instant;
            if now >= due {
                return true;
            }
            self.changes.wait(due.saturating_duration_since(now));
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotOneHost(pub IpAddr);

fn is_one_host(address: IpAddr) -> bool {
    !(address.is_unspecified()
        || address.is_multicast()
        || address == IpAddr::V4(Ipv4Addr::BROADCAST))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PingRequest {
    pub target: IpAddr,
    pub count: u32,
    pub timeout: Duration,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Tally {
    pub sent: u32,
    pub answered: u32,
    pub smallest: Option<Duration>,
    pub largest: Option<Duration>,
    pub is_interrupted: bool,
    total: Duration,
}

impl Tally {
    #[must_use]
    pub fn lost(&self) -> u32 {
        self.sent.saturating_sub(self.answered)
    }

    #[must_use]
    pub fn average(&self) -> Option<Duration> {
        self.total.checked_div(self.answered)
    }

    fn record(&mut self, reply: &Reply) {
        self.sent = self.sent.saturating_add(1);
        if let Reply::Answered { delay, .. } = reply {
            self.answered = self.answered.saturating_add(1);
            self.total = self.total.saturating_add(*delay);
            self.smallest = Some(self.smallest.map_or(*delay, |least| least.min(*delay)));
            self.largest = Some(self.largest.map_or(*delay, |most| most.max(*delay)));
        }
    }
}

pub struct Ping<'engine> {
    engine: &'engine PingOnly,
    request: PingRequest,
    next_at: Option<Instant>,
    tally: Tally,
}

impl Ping<'_> {
    pub fn next(&mut self, is_interrupted: &dyn Fn() -> bool) -> Option<Reply> {
        if self.tally.sent >= self.request.count || self.tally.is_interrupted {
            return None;
        }
        if !self.engine.is_reaching(self.next_at, is_interrupted) {
            self.tally.is_interrupted = true;
            return None;
        }
        let sent_at = self.engine.changes.clock().now().instant;
        let reply = self
            .engine
            .pinger
            .echo(self.request.target, self.request.timeout, None);
        self.next_at = sent_at.checked_add(INTERVAL);
        self.tally.record(&reply);
        Some(reply)
    }

    #[must_use]
    pub fn tally(&self) -> Tally {
        self.tally
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TraceRequest {
    pub target: IpAddr,
    pub maximum_hops: u8,
    pub timeout: Duration,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hop {
    pub number: u8,
    pub replies: Vec<Reply>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ending {
    Reached,
    Unreachable { from: IpAddr, kind: Unreachable },
    Failed { code: u32 },
    OutOfHops,
    Interrupted,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    Hop(Hop),
    Ended(Ending),
}

pub struct Trace<'engine> {
    engine: &'engine PingOnly,
    request: TraceRequest,
    next_hop: u8,
    ending: Option<Ending>,
}

impl Trace<'_> {
    pub fn next(&mut self, is_interrupted: &dyn Fn() -> bool) -> Step {
        if let Some(ending) = self.ending {
            return Step::Ended(ending);
        }
        let number = self.next_hop;
        let mut replies = Vec::with_capacity(PROBES_PER_HOP);
        let mut is_stopped = false;
        for _ in 0..PROBES_PER_HOP {
            if is_interrupted() {
                is_stopped = true;
                break;
            }
            replies.push(self.engine.pinger.echo(
                self.request.target,
                self.request.timeout,
                Some(number),
            ));
        }
        self.next_hop = number.saturating_add(1);
        let ending = ending_of(&replies)
            .or_else(|| is_stopped.then_some(Ending::Interrupted))
            .or_else(|| (number >= self.request.maximum_hops).then_some(Ending::OutOfHops));
        self.ending = ending;
        if replies.is_empty() {
            return Step::Ended(Ending::Interrupted);
        }
        Step::Hop(Hop { number, replies })
    }
}

fn ending_of(replies: &[Reply]) -> Option<Ending> {
    if replies
        .iter()
        .any(|reply| matches!(reply, Reply::Answered { .. }))
    {
        return Some(Ending::Reached);
    }
    if let Some((from, kind)) = replies.iter().find_map(|reply| match reply {
        Reply::Unreachable { from, kind, .. } => Some((*from, *kind)),
        Reply::Answered { .. }
        | Reply::HopLimitExceeded { .. }
        | Reply::TimedOut
        | Reply::Failed { .. } => None,
    }) {
        return Some(Ending::Unreachable { from, kind });
    }
    let codes: Vec<u32> = replies
        .iter()
        .filter_map(|reply| match reply {
            Reply::Failed { code } => Some(*code),
            Reply::Answered { .. }
            | Reply::HopLimitExceeded { .. }
            | Reply::Unreachable { .. }
            | Reply::TimedOut => None,
        })
        .collect();
    match codes.first() {
        Some(&code) if codes.len() == replies.len() => Some(Ending::Failed { code }),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::Duration;

    use super::{
        DEFAULT_COUNT, DEFAULT_MAXIMUM_HOPS, DEFAULT_TIMEOUT, Ending, Hop, INTERVAL, NotOneHost,
        PROBES_PER_HOP, PingOnly, PingRequest, Step, Tally, TraceRequest,
    };
    use crate::line::{Reply, Unreachable};
    use crate::test_support::{Asked, ManualClock, ScriptedPinger};

    const TARGET: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
    const ROUTER: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));

    fn milliseconds(milliseconds: u64) -> Duration {
        Duration::from_millis(milliseconds)
    }

    fn answered(milliseconds: u64) -> Reply {
        Reply::Answered {
            from: TARGET,
            delay: Duration::from_millis(milliseconds),
        }
    }

    fn engine(pinger: &ScriptedPinger, clock: &ManualClock) -> PingOnly {
        PingOnly::open(Box::new(pinger.clone()), clock.clock())
    }

    fn request(count: u32) -> PingRequest {
        PingRequest {
            target: TARGET,
            count,
            timeout: DEFAULT_TIMEOUT,
        }
    }

    fn never() -> bool {
        false
    }

    fn all(engine: &PingOnly, request: PingRequest) -> (Vec<Reply>, Tally) {
        let mut ping = engine.ping(request).expect("one host");
        let mut replies = Vec::new();
        while let Some(reply) = ping.next(&never) {
            replies.push(reply);
        }
        (replies, ping.tally())
    }

    #[test]
    fn sends_each_echo_to_the_target_with_the_given_timeout_and_no_hop_limit() {
        let pinger = ScriptedPinger::replying([answered(10), answered(20), answered(30)]);
        let clock = ManualClock::stepped_by_waits();
        let (replies, _) = all(&engine(&pinger, &clock), request(3));
        assert_eq!(replies, [answered(10), answered(20), answered(30)]);
        assert_eq!(
            pinger.asked(),
            [Asked {
                target: TARGET,
                timeout: DEFAULT_TIMEOUT,
                hop_limit: None,
            }; 3]
        );
    }

    #[test]
    fn waits_one_interval_between_echoes_and_none_after_the_last() {
        let pinger = ScriptedPinger::replying([answered(1), answered(1), answered(1)]);
        let clock = ManualClock::stepped_by_waits();
        let started = clock.now().instant;
        let (replies, _) = all(&engine(&pinger, &clock), request(3));
        assert_eq!(replies.len(), 3);
        assert_eq!(clock.now().instant.duration_since(started), INTERVAL * 2);
    }

    #[test]
    fn stops_after_the_count_and_sends_no_more() {
        let pinger = ScriptedPinger::replying([answered(1), answered(1), answered(1)]);
        let clock = ManualClock::stepped_by_waits();
        let engine = engine(&pinger, &clock);
        let mut ping = engine.ping(request(2)).expect("one host");
        assert!(ping.next(&never).is_some());
        assert!(ping.next(&never).is_some());
        assert_eq!(ping.next(&never), None);
        assert_eq!(ping.next(&never), None);
        assert_eq!(pinger.asked().len(), 2);
    }

    #[test]
    fn counts_what_was_sent_answered_and_lost_with_the_times_of_the_answers() {
        let pinger = ScriptedPinger::replying([
            answered(10),
            Reply::TimedOut,
            answered(30),
            Reply::HopLimitExceeded {
                from: ROUTER,
                delay: milliseconds(2),
            },
            Reply::Unreachable {
                from: ROUTER,
                delay: milliseconds(3),
                kind: Unreachable::Host,
            },
        ]);
        let clock = ManualClock::stepped_by_waits();
        let (_, tally) = all(&engine(&pinger, &clock), request(5));
        assert_eq!((tally.sent, tally.answered, tally.lost()), (5, 2, 3));
        assert_eq!(tally.smallest, Some(milliseconds(10)));
        assert_eq!(tally.largest, Some(milliseconds(30)));
        assert_eq!(tally.average(), Some(milliseconds(20)));
        assert!(!tally.is_interrupted);
    }

    #[test]
    fn a_run_with_no_answer_has_no_times() {
        let pinger = ScriptedPinger::replying([Reply::TimedOut, Reply::Failed { code: 11_050 }]);
        let clock = ManualClock::stepped_by_waits();
        let (_, tally) = all(&engine(&pinger, &clock), request(2));
        assert_eq!((tally.sent, tally.answered, tally.lost()), (2, 0, 2));
        assert_eq!(tally.smallest, None);
        assert_eq!(tally.largest, None);
        assert_eq!(tally.average(), None);
    }

    #[test]
    fn an_interrupt_before_the_first_echo_sends_nothing() {
        let pinger = ScriptedPinger::replying([answered(1)]);
        let clock = ManualClock::stepped_by_waits();
        let engine = engine(&pinger, &clock);
        let mut ping = engine.ping(request(4)).expect("one host");
        assert_eq!(ping.next(&|| true), None);
        assert_eq!(ping.next(&never), None);
        assert_eq!(pinger.asked().len(), 0);
        assert_eq!(ping.tally().sent, 0);
        assert!(ping.tally().is_interrupted);
    }

    #[test]
    fn an_interrupt_during_the_wait_stops_before_the_next_echo() {
        let pinger = ScriptedPinger::replying([answered(1), answered(1), answered(1)]);
        let clock = ManualClock::stepped_by_waits();
        let engine = engine(&pinger, &clock);
        let started = clock.now().instant;
        let doorbell = engine.doorbell();
        let calls = AtomicU32::new(0);
        let is_interrupted = || {
            let call = calls.fetch_add(1, Ordering::SeqCst) + 1;
            if call == 2 {
                doorbell.ring();
            }
            call >= 3
        };
        let mut ping = engine.ping(request(3)).expect("one host");
        assert!(ping.next(&is_interrupted).is_some());
        assert_eq!(ping.next(&is_interrupted), None);
        assert_eq!(pinger.asked().len(), 1);
        assert_eq!(clock.now().instant.duration_since(started), Duration::ZERO);
        assert!(ping.tally().is_interrupted);
        assert_eq!(ping.next(&never), None);
    }

    #[test]
    fn a_wait_that_ends_early_without_an_interrupt_keeps_waiting_for_the_interval() {
        let pinger = ScriptedPinger::replying([answered(1), answered(1)]);
        let clock = ManualClock::stepped_by_waits();
        let engine = engine(&pinger, &clock);
        let started = clock.now().instant;
        let doorbell = engine.doorbell();
        let calls = AtomicU32::new(0);
        let is_interrupted = || {
            if calls.fetch_add(1, Ordering::SeqCst) == 1 {
                doorbell.ring();
            }
            false
        };
        let mut ping = engine.ping(request(2)).expect("one host");
        assert!(ping.next(&is_interrupted).is_some());
        assert!(ping.next(&is_interrupted).is_some());
        assert_eq!(clock.now().instant.duration_since(started), INTERVAL);
        assert_eq!(pinger.asked().len(), 2);
    }

    #[test]
    fn sends_nothing_to_an_address_that_is_not_one_host() {
        let pinger = ScriptedPinger::replying([answered(1)]);
        let clock = ManualClock::stepped_by_waits();
        let engine = engine(&pinger, &clock);
        for refused in [
            "0.0.0.0",
            "::",
            "224.0.0.1",
            "239.255.255.250",
            "ff02::1",
            "255.255.255.255",
        ] {
            let target: IpAddr = refused.parse().expect("an address");
            assert_eq!(
                engine
                    .ping(PingRequest {
                        target,
                        ..request(1)
                    })
                    .err(),
                Some(NotOneHost(target)),
                "{refused}"
            );
        }
        assert_eq!(pinger.asked().len(), 0);
    }

    #[test]
    fn pings_the_address_of_one_host_wherever_it_is() {
        let pinger = ScriptedPinger::replying([]);
        let clock = ManualClock::stepped_by_waits();
        let engine = engine(&pinger, &clock);
        for accepted in [
            "127.0.0.1",
            "::1",
            "192.168.1.1",
            "203.0.113.7",
            "2001:db8::1",
        ] {
            let target: IpAddr = accepted.parse().expect("an address");
            assert!(
                engine
                    .ping(PingRequest {
                        target,
                        ..request(1)
                    })
                    .is_ok(),
                "{accepted}"
            );
        }
    }

    const MIDDLE: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9));

    fn expired(from: IpAddr, milliseconds: u64) -> Reply {
        Reply::HopLimitExceeded {
            from,
            delay: Duration::from_millis(milliseconds),
        }
    }

    fn trace_request(maximum_hops: u8) -> TraceRequest {
        TraceRequest {
            target: TARGET,
            maximum_hops,
            timeout: DEFAULT_TIMEOUT,
        }
    }

    fn walk(engine: &PingOnly, request: TraceRequest) -> (Vec<Hop>, Ending) {
        let mut trace = engine.trace(request).expect("one host");
        let mut hops = Vec::new();
        loop {
            match trace.next(&never) {
                Step::Hop(hop) => hops.push(hop),
                Step::Ended(ending) => break (hops, ending),
            }
        }
    }

    fn hop_limits(pinger: &ScriptedPinger) -> Vec<Option<u8>> {
        pinger.asked().iter().map(|asked| asked.hop_limit).collect()
    }

    #[test]
    fn probes_each_hop_three_times_with_the_hop_number_as_the_hop_limit() {
        let pinger = ScriptedPinger::replying([
            expired(ROUTER, 1),
            expired(ROUTER, 2),
            expired(ROUTER, 1),
            expired(MIDDLE, 8),
            expired(MIDDLE, 9),
            expired(MIDDLE, 7),
            answered(12),
            answered(11),
            answered(13),
        ]);
        let clock = ManualClock::stepped_by_waits();
        let (hops, ending) = walk(&engine(&pinger, &clock), trace_request(30));
        assert_eq!(
            hops,
            [
                Hop {
                    number: 1,
                    replies: vec![expired(ROUTER, 1), expired(ROUTER, 2), expired(ROUTER, 1)],
                },
                Hop {
                    number: 2,
                    replies: vec![expired(MIDDLE, 8), expired(MIDDLE, 9), expired(MIDDLE, 7)],
                },
                Hop {
                    number: 3,
                    replies: vec![answered(12), answered(11), answered(13)],
                },
            ]
        );
        assert_eq!(ending, Ending::Reached);
        assert_eq!(hop_limits(&pinger), [1, 1, 1, 2, 2, 2, 3, 3, 3].map(Some));
        assert!(
            pinger
                .asked()
                .iter()
                .all(|asked| { asked.target == TARGET && asked.timeout == DEFAULT_TIMEOUT })
        );
    }

    #[test]
    fn sends_every_probe_of_the_hop_that_reaches_the_target() {
        let pinger = ScriptedPinger::replying([Reply::TimedOut, answered(5), Reply::TimedOut]);
        let clock = ManualClock::stepped_by_waits();
        let (hops, ending) = walk(&engine(&pinger, &clock), trace_request(30));
        assert_eq!(hops.len(), 1);
        assert_eq!(
            hops.first().map(|hop| hop.replies.len()),
            Some(PROBES_PER_HOP)
        );
        assert_eq!(ending, Ending::Reached);
        assert_eq!(pinger.asked().len(), PROBES_PER_HOP);
    }

    #[test]
    fn stops_at_the_router_that_says_the_destination_is_unreachable() {
        let refusal = Reply::Unreachable {
            from: MIDDLE,
            delay: milliseconds(6),
            kind: Unreachable::Network,
        };
        let pinger = ScriptedPinger::replying([
            expired(ROUTER, 1),
            expired(ROUTER, 1),
            expired(ROUTER, 1),
            refusal,
            refusal,
            Reply::TimedOut,
        ]);
        let clock = ManualClock::stepped_by_waits();
        let (hops, ending) = walk(&engine(&pinger, &clock), trace_request(30));
        assert_eq!(hops.len(), 2);
        assert_eq!(
            ending,
            Ending::Unreachable {
                from: MIDDLE,
                kind: Unreachable::Network
            }
        );
        assert_eq!(pinger.asked().len(), 6);
    }

    #[test]
    fn stops_at_a_hop_where_windows_can_send_nothing() {
        let failure = Reply::Failed { code: 50 };
        let pinger = ScriptedPinger::replying([failure, failure, failure]);
        let clock = ManualClock::stepped_by_waits();
        let (hops, ending) = walk(&engine(&pinger, &clock), trace_request(30));
        assert_eq!(hops.len(), 1);
        assert_eq!(ending, Ending::Failed { code: 50 });
        assert_eq!(pinger.asked().len(), PROBES_PER_HOP);
    }

    #[test]
    fn goes_on_past_a_hop_where_only_some_probes_failed() {
        let pinger = ScriptedPinger::replying([
            Reply::Failed { code: 50 },
            Reply::TimedOut,
            Reply::Failed { code: 50 },
        ]);
        let clock = ManualClock::stepped_by_waits();
        let (hops, ending) = walk(&engine(&pinger, &clock), trace_request(1));
        assert_eq!(hops.len(), 1);
        assert_eq!(ending, Ending::OutOfHops);
    }

    #[test]
    fn gives_up_after_the_maximum_hops_when_nothing_answers() {
        let pinger = ScriptedPinger::replying([]);
        let clock = ManualClock::stepped_by_waits();
        let engine = engine(&pinger, &clock);
        let mut trace = engine.trace(trace_request(4)).expect("one host");
        let mut numbers = Vec::new();
        let ending = loop {
            match trace.next(&never) {
                Step::Hop(hop) => numbers.push(hop.number),
                Step::Ended(ending) => break ending,
            }
        };
        assert_eq!(numbers, [1, 2, 3, 4]);
        assert_eq!(ending, Ending::OutOfHops);
        assert_eq!(pinger.asked().len(), 4 * PROBES_PER_HOP);
        assert_eq!(trace.next(&never), Step::Ended(Ending::OutOfHops));
        assert_eq!(pinger.asked().len(), 4 * PROBES_PER_HOP);
    }

    #[test]
    fn counts_hops_up_to_the_largest_a_hop_limit_can_be() {
        let pinger = ScriptedPinger::replying([]);
        let clock = ManualClock::stepped_by_waits();
        let (hops, ending) = walk(&engine(&pinger, &clock), trace_request(u8::MAX));
        assert_eq!(hops.len(), usize::from(u8::MAX));
        assert_eq!(hops.last().map(|hop| hop.number), Some(u8::MAX));
        assert_eq!(ending, Ending::OutOfHops);
        assert_eq!(hop_limits(&pinger).last(), Some(&Some(u8::MAX)));
        assert_eq!(pinger.asked().len(), usize::from(u8::MAX) * PROBES_PER_HOP);
    }

    #[test]
    fn traces_no_hop_when_it_may_try_none() {
        let pinger = ScriptedPinger::replying([answered(1)]);
        let clock = ManualClock::stepped_by_waits();
        let (hops, ending) = walk(&engine(&pinger, &clock), trace_request(0));
        assert_eq!(hops, []);
        assert_eq!(ending, Ending::OutOfHops);
        assert_eq!(pinger.asked().len(), 0);
    }

    #[test]
    fn an_interrupt_before_the_first_probe_sends_nothing() {
        let pinger = ScriptedPinger::replying([answered(1)]);
        let clock = ManualClock::stepped_by_waits();
        let engine = engine(&pinger, &clock);
        let mut trace = engine.trace(trace_request(30)).expect("one host");
        assert_eq!(trace.next(&|| true), Step::Ended(Ending::Interrupted));
        assert_eq!(trace.next(&never), Step::Ended(Ending::Interrupted));
        assert_eq!(pinger.asked().len(), 0);
    }

    #[test]
    fn an_interrupt_in_the_middle_of_a_hop_keeps_the_probes_already_sent() {
        let pinger =
            ScriptedPinger::replying([expired(ROUTER, 1), Reply::TimedOut, expired(ROUTER, 2)]);
        let clock = ManualClock::stepped_by_waits();
        let engine = engine(&pinger, &clock);
        let calls = AtomicU32::new(0);
        let is_interrupted = || calls.fetch_add(1, Ordering::SeqCst) >= 2;
        let mut trace = engine.trace(trace_request(30)).expect("one host");
        assert_eq!(
            trace.next(&is_interrupted),
            Step::Hop(Hop {
                number: 1,
                replies: vec![expired(ROUTER, 1), Reply::TimedOut],
            })
        );
        assert_eq!(trace.next(&never), Step::Ended(Ending::Interrupted));
        assert_eq!(pinger.asked().len(), 2);
    }

    #[test]
    fn an_answer_that_came_before_an_interrupt_still_means_the_target_was_reached() {
        let pinger = ScriptedPinger::replying([answered(4)]);
        let clock = ManualClock::stepped_by_waits();
        let engine = engine(&pinger, &clock);
        let calls = AtomicU32::new(0);
        let is_interrupted = || calls.fetch_add(1, Ordering::SeqCst) >= 1;
        let mut trace = engine.trace(trace_request(30)).expect("one host");
        assert_eq!(
            trace.next(&is_interrupted),
            Step::Hop(Hop {
                number: 1,
                replies: vec![answered(4)],
            })
        );
        assert_eq!(trace.next(&never), Step::Ended(Ending::Reached));
    }

    #[test]
    fn sends_no_probe_toward_an_address_that_is_not_one_host() {
        let pinger = ScriptedPinger::replying([answered(1)]);
        let clock = ManualClock::stepped_by_waits();
        let engine = engine(&pinger, &clock);
        for refused in ["0.0.0.0", "::", "224.0.0.1", "ff02::1", "255.255.255.255"] {
            let target: IpAddr = refused.parse().expect("an address");
            assert_eq!(
                engine
                    .trace(TraceRequest {
                        target,
                        ..trace_request(30)
                    })
                    .err(),
                Some(NotOneHost(target)),
                "{refused}"
            );
        }
        assert_eq!(pinger.asked().len(), 0);
    }

    #[test]
    fn measurements_names_the_hops_the_probes_and_the_timeout_of_a_trace() {
        assert_eq!(
            crate::test_support::measurement("Hops `sniffer traceroute` tries"),
            Some(u64::from(DEFAULT_MAXIMUM_HOPS))
        );
        assert_eq!(
            crate::test_support::measurement("Probes `sniffer traceroute` sends for each hop"),
            u64::try_from(PROBES_PER_HOP).ok()
        );
        assert_eq!(
            crate::test_support::measurement("How long `sniffer traceroute` waits for an answer"),
            u64::try_from(DEFAULT_TIMEOUT.as_millis()).ok()
        );
    }

    #[test]
    fn measurements_names_the_count_the_timeout_and_the_interval() {
        assert_eq!(
            crate::test_support::measurement("Echoes `sniffer ping` sends"),
            Some(u64::from(DEFAULT_COUNT))
        );
        assert_eq!(
            crate::test_support::measurement("How long `sniffer ping` waits for an answer"),
            u64::try_from(DEFAULT_TIMEOUT.as_millis()).ok()
        );
        assert_eq!(
            crate::test_support::measurement("Time between `sniffer ping` echoes"),
            Some(INTERVAL.as_secs())
        );
    }
}
