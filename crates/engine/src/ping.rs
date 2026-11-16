use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

use crate::line::{ECHO_INTERVAL, Pinger, Reply, Unreachable};
use crate::service::{Changes, Clock, Doorbell};

pub const DEFAULT_COUNT: u32 = 4;
pub const DEFAULT_TIMEOUT: Duration = Duration::from_millis(4_000);
pub const INTERVAL: Duration = ECHO_INTERVAL;
pub const DEFAULT_MAXIMUM_HOPS: u8 = 30;
pub const PROBES_PER_HOP: usize = 3;

#[derive(Debug)]
pub struct Prober {
    changes: Changes,
    pinger: Box<dyn Pinger>,
}

impl Prober {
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

    pub fn ping(&self, request: Request) -> Result<Ping<'_>, NotOneHost> {
        let target = OneHost::parse(request.target)?;
        Ok(Ping {
            engine: self,
            request,
            target,
            next_at: None,
            tally: Tally::default(),
        })
    }

    pub fn trace(&self, request: TraceRequest) -> Result<Trace<'_>, NotOneHost> {
        let target = OneHost::parse(request.target)?;
        Ok(Trace {
            engine: self,
            request,
            target,
            next_hop: 1,
            ending: (request.maximum_hops == 0).then_some(Ending::OutOfHops),
        })
    }

    fn wait_until_due(&self, due: Option<Instant>, is_interrupted: &dyn Fn() -> bool) -> Wait {
        loop {
            if is_interrupted() {
                return Wait::Interrupted;
            }
            let Some(present_due) = due else {
                return Wait::Due;
            };
            let now = self.changes.clock().now().instant;
            if now >= present_due {
                return Wait::Due;
            }
            self.changes
                .wait(present_due.saturating_duration_since(now));
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Wait {
    Due,
    Interrupted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotOneHost(pub IpAddr);

#[derive(Clone, Copy, Debug)]
struct OneHost(IpAddr);

impl OneHost {
    fn parse(address: IpAddr) -> Result<Self, NotOneHost> {
        if address.is_unspecified()
            || address.is_multicast()
            || address == IpAddr::V4(Ipv4Addr::BROADCAST)
        {
            return Err(NotOneHost(address));
        }
        Ok(Self(address))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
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
    pub total: Duration,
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

#[derive(Debug)]
pub struct Ping<'engine> {
    engine: &'engine Prober,
    request: Request,
    target: OneHost,
    next_at: Option<Instant>,
    tally: Tally,
}

impl Ping<'_> {
    pub fn next(&mut self, is_interrupted: &dyn Fn() -> bool) -> Option<Reply> {
        if self.tally.sent >= self.request.count || self.tally.is_interrupted {
            return None;
        }
        if self.engine.wait_until_due(self.next_at, is_interrupted) == Wait::Interrupted {
            self.tally.is_interrupted = true;
            return None;
        }
        let sent_at = self.engine.changes.clock().now().instant;
        let reply = self
            .engine
            .pinger
            .echo(self.target.0, self.request.timeout, None);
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

#[derive(Debug)]
pub struct Trace<'engine> {
    engine: &'engine Prober,
    request: TraceRequest,
    target: OneHost,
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
                self.target.0,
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
mod tests;
