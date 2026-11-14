use std::hint::black_box;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use sniffer_engine::capturing::{Capturing, StartAnswer};
use sniffer_engine::datagram::Datagram;
use sniffer_engine::devices::NoNeighbours;
use sniffer_engine::folders::FolderError;
use sniffer_engine::line::Pinger;
use sniffer_engine::lists::{ListsSystem, SHA_256_BYTES};
use sniffer_engine::lookups::{DnsReply, HostnameFailure, LookupSystem, Question};
use sniffer_engine::network::UnpluggedNetwork;
use sniffer_engine::peers::{PEER_LIMIT, Peers};
use sniffer_engine::recording::{Entry, entries};
use sniffer_engine::service::{Sink, Waited};
use sniffer_engine::sniffer::{Parts, Sniffer};

use super::memory;
use super::replay::Replay;

const WAIT_LIMIT: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_micros(100);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Floor,
    Parse,
    ParseAndTable,
    WholeEngine,
}

impl Mode {
    pub const ALL: [Self; 4] = [
        Self::Floor,
        Self::Parse,
        Self::ParseAndTable,
        Self::WholeEngine,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Floor => "floor",
            Self::Parse => "parse",
            Self::ParseAndTable => "parse and table",
            Self::WholeEngine => "whole engine",
        }
    }

    pub const fn unit(self) -> &'static str {
        match self {
            Self::Floor => "lines",
            Self::Parse | Self::ParseAndTable | Self::WholeEngine => "datagrams",
        }
    }
}

pub struct Measurement {
    pub mode: Mode,
    pub count: u64,
    pub elapsed: Duration,
    pub most_held: usize,
    pub start: Duration,
}

impl Measurement {
    pub fn rate(&self) -> u64 {
        let after_start = self.elapsed.saturating_sub(self.start);
        let after_first = self.count.saturating_sub(1);
        let nanoseconds = after_start.as_nanos();
        if nanoseconds == 0 {
            return 0;
        }
        u64::try_from(u128::from(after_first).saturating_mul(1_000_000_000) / nanoseconds)
            .unwrap_or(u64::MAX)
    }
}

pub fn measure(recording: &str) -> Result<Vec<Measurement>, String> {
    Mode::ALL
        .into_iter()
        .map(|mode| measure_one(mode, recording))
        .collect()
}

fn measure_one(mode: Mode, recording: &str) -> Result<Measurement, String> {
    let held_before = memory::held();
    memory::begin();
    let began = Instant::now();
    let (count, start) = match mode {
        Mode::Floor => floor(recording, began),
        Mode::Parse => parse(recording, began)?,
        Mode::ParseAndTable => parse_and_table(recording, began)?,
        Mode::WholeEngine => whole_engine(recording, began)?,
    };
    Ok(Measurement {
        mode,
        count,
        elapsed: began.elapsed(),
        most_held: memory::most_held().saturating_sub(held_before),
        start,
    })
}

fn floor(recording: &str, began: Instant) -> (u64, Duration) {
    let mut count = 0;
    let mut start = Duration::ZERO;
    for line in recording.lines() {
        count += 1;
        if count == 1 {
            start = began.elapsed();
        }
        black_box(line.len());
    }
    (count, start)
}

fn parse(recording: &str, began: Instant) -> Result<(u64, Duration), String> {
    let mut count = 0;
    let mut start = Duration::ZERO;
    let mut bytes = 0_u64;
    for entry in entries(recording.as_bytes()) {
        if let Entry::Datagram(datagram) = entry.map_err(|error| format!("{error:?}"))? {
            count += 1;
            bytes = bytes.wrapping_add(u64::from(datagram.bytes));
            if count == 1 {
                start = began.elapsed();
            }
        }
    }
    black_box(bytes);
    Ok((count, start))
}

fn parse_and_table(recording: &str, began: Instant) -> Result<(u64, Duration), String> {
    let mut peers = Peers::default();
    let mut count = 0;
    let mut start = Duration::ZERO;
    for entry in entries(recording.as_bytes()) {
        if let Entry::Datagram(datagram) = entry.map_err(|error| format!("{error:?}"))? {
            count += 1;
            if count == 1 {
                start = began.elapsed();
            }
            peers.record(datagram, PEER_LIMIT);
        }
    }
    black_box(peers.count());
    Ok((count, start))
}

fn whole_engine(recording: &str, began: Instant) -> Result<(u64, Duration), String> {
    let datagrams = datagrams(recording)?;
    let total = u64::try_from(datagrams.len())
        .map_err(|_| "the recording holds more datagrams than the benchmark counts".to_owned())?;
    let replay = Replay::new(datagrams);
    let stopping = replay.stopping();
    let sniffer = Sniffer::assemble(
        Parts {
            capture: Box::new(replay),
            folders: Err(FolderError::Unnamed),
            network: Arc::new(UnpluggedNetwork),
            lookups: Box::new(NoLookups),
            lists: Arc::new(NoLists),
            line: Box::new(NoPinger),
            neighbours: Box::new(NoNeighbours),
        },
        None,
    )
    .map_err(|error| {
        format!(
            "the engine did not start: {} {:?}",
            error.thread, error.failure
        )
    })?;
    let outcome = run_replay(&sniffer, total, began);
    stopping.store(true, Ordering::Release);
    let stopped = sniffer
        .stop()
        .map_err(|error| format!("the engine did not stop: {error:?}"));
    stopped.and(outcome)
}

fn datagrams(recording: &str) -> Result<Vec<Datagram>, String> {
    let mut found = Vec::new();
    for entry in entries(recording.as_bytes()) {
        if let Entry::Datagram(datagram) = entry.map_err(|error| format!("{error:?}"))? {
            found.push(datagram);
        }
    }
    Ok(found)
}

fn run_replay(sniffer: &Sniffer, total: u64, began: Instant) -> Result<(u64, Duration), String> {
    let deadline = began
        .checked_add(WAIT_LIMIT)
        .ok_or_else(|| "the benchmark's deadline is too far away".to_owned())?;
    match sniffer.wait_capture(Some(deadline), &|| false, |capturing| {
        capturing.npcap().is_some().then_some(())
    }) {
        Waited::Ready(()) => {}
        Waited::Stopped(stopped) => {
            return Err(format!("a service stopped before the replay: {stopped:?}"));
        }
        Waited::Late | Waited::Interrupted => {
            return Err(format!(
                "the engine did not finish checking the capture in {} seconds",
                WAIT_LIMIT.as_secs()
            ));
        }
    }
    match sniffer.start_capture(None, None, &|| false) {
        Waited::Ready(StartAnswer::Started(_)) => {}
        Waited::Ready(StartAnswer::Refused(refusal)) => {
            return Err(format!("the engine refused the replay: {refusal:?}"));
        }
        Waited::Stopped(stopped) => {
            return Err(format!("a service stopped before the replay: {stopped:?}"));
        }
        Waited::Late | Waited::Interrupted => {
            return Err(format!(
                "the engine did not open the replay in {} seconds",
                WAIT_LIMIT.as_secs()
            ));
        }
    }
    let mut count = sniffer.capture(count_handled);
    let mut start = Duration::ZERO;
    loop {
        if count > 0 && start.is_zero() {
            start = began.elapsed();
        }
        if count >= total {
            break;
        }
        if began.elapsed() >= WAIT_LIMIT {
            return Err(format!(
                "the replay handled {count} of {total} datagrams in {} seconds",
                WAIT_LIMIT.as_secs()
            ));
        }
        if let Some(stopped) = sniffer.died() {
            return Err(format!("a service stopped during the replay: {stopped:?}"));
        }
        sniffer.wait(if count == 0 { Duration::ZERO } else { POLL });
        count = sniffer.capture(count_handled);
    }
    Ok((
        count,
        if start.is_zero() {
            began.elapsed()
        } else {
            start
        },
    ))
}

fn count_handled(capturing: &Capturing) -> u64 {
    let packets = capturing.peers().iter().fold(0_u64, |total, peer| {
        total
            .saturating_add(peer.sent.packets)
            .saturating_add(peer.received.packets)
    });
    packets
        .saturating_add(capturing.packets_before_console_sent().packets())
        .saturating_add(capturing.left_out())
}

struct NoLookups;

impl LookupSystem for NoLookups {
    fn resolve(&self, _question: &Question, reply: Sink<DnsReply>) {
        let _ = reply.has_delivered(DnsReply::Failed(HostnameFailure::NoResult));
    }
}

struct NoLists;

impl ListsSystem for NoLists {
    fn sha256(&self, _bytes: &[u8]) -> Option<[u8; SHA_256_BYTES]> {
        None
    }
}

struct NoPinger;

impl Pinger for NoPinger {
    fn ping(&self, _target: IpAddr, _timeout: Duration) -> Option<Duration> {
        None
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{Measurement, Mode};

    fn measurement(count: u64, seconds: u64, start_seconds: u64) -> Measurement {
        Measurement {
            mode: Mode::Parse,
            count,
            elapsed: Duration::from_secs(seconds),
            most_held: 0,
            start: Duration::from_secs(start_seconds),
        }
    }

    #[test]
    fn counts_the_rate_after_the_first_unit_and_its_start() {
        assert_eq!(measurement(101, 3, 1).rate(), 50);
        assert_eq!(measurement(5, 2, 1).rate(), 4);
    }

    #[test]
    fn has_no_rate_for_one_unit_or_no_time_after_the_start() {
        assert_eq!(measurement(1, 2, 1).rate(), 0);
        assert_eq!(measurement(101, 1, 1).rate(), 0);
        assert_eq!(measurement(0, 0, 0).rate(), 0);
    }
}
