use std::hint::black_box;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use sniffer_engine::VariantArray;
use sniffer_engine::datagram::Datagram;
use sniffer_engine::peers::{PEER_LIMIT, Peers};
use sniffer_engine::recording::{Entry, entries};
use sniffer_engine::replay::Replay;
use sniffer_engine::sniffer::{Need, Parts, Readiness, Sniffer};

use super::failure::BenchmarkFailure;
use super::memory;

pub(crate) const WAIT_LIMIT: Duration = Duration::from_secs(60);
const NANOSECONDS_PER_SECOND: u128 = 1_000_000_000;
const POLL: Duration = Duration::from_micros(100);
const ADAPTER_DESCRIPTION: &str = "The recording the benchmark replays";

#[derive(Clone, Copy, Debug, PartialEq, Eq, VariantArray)]
pub(crate) enum Mode {
    Floor,
    Parse,
    ParseAndTable,
    WholeEngine,
}

impl Mode {
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Floor => "floor",
            Self::Parse => "parse",
            Self::ParseAndTable => "parse and table",
            Self::WholeEngine => "whole engine",
        }
    }

    pub(crate) const fn unit(self) -> &'static str {
        match self {
            Self::Floor => "lines",
            Self::Parse | Self::ParseAndTable | Self::WholeEngine => "datagrams",
        }
    }
}

pub(crate) struct Measurement {
    pub mode: Mode,
    pub count: u64,
    pub elapsed: Duration,
    pub most_held: usize,
    pub start: Duration,
}

impl Measurement {
    pub(crate) fn rate(&self) -> u64 {
        let after_start = self.elapsed.saturating_sub(self.start);
        let after_first = self.count.saturating_sub(1);
        let Some(rate) = u128::from(after_first)
            .saturating_mul(NANOSECONDS_PER_SECOND)
            .checked_div(after_start.as_nanos())
        else {
            return 0;
        };
        u64::try_from(rate).unwrap_or(u64::MAX)
    }
}

pub(crate) fn measure(recording: &str) -> Result<Vec<Measurement>, BenchmarkFailure> {
    Mode::VARIANTS
        .iter()
        .copied()
        .map(|mode| measure_one(mode, recording))
        .collect()
}

fn measure_one(mode: Mode, recording: &str) -> Result<Measurement, BenchmarkFailure> {
    match mode {
        Mode::Floor => measured(mode, || Ok(()), |(), began| Ok(floor(recording, began))),
        Mode::Parse => measured(mode, || Ok(()), |(), began| parse(recording, began)),
        Mode::ParseAndTable => measured(
            mode,
            || Ok(()),
            |(), began| parse_and_table(recording, began),
        ),
        Mode::WholeEngine => measured(mode, || replay_of(recording), whole_engine),
    }
}

fn measured<Prepared>(
    mode: Mode,
    prepare: impl FnOnce() -> Result<Prepared, BenchmarkFailure>,
    run: impl FnOnce(Prepared, Instant) -> Result<(u64, Duration), BenchmarkFailure>,
) -> Result<Measurement, BenchmarkFailure> {
    let (peak, preparing) = memory::Peak::begin_after(prepare);
    let prepared = preparing?;
    let began = Instant::now();
    let (count, start) = run(prepared, began)?;
    Ok(Measurement {
        mode,
        count,
        elapsed: began.elapsed(),
        most_held: peak.most_held(),
        start,
    })
}

fn floor(recording: &str, began: Instant) -> (u64, Duration) {
    let mut count = 0_u64;
    let mut start = Duration::ZERO;
    for line in recording.lines() {
        count = count.saturating_add(1);
        if count == 1 {
            start = began.elapsed();
        }
        black_box(line.len());
    }
    (count, start)
}

fn parse(recording: &str, began: Instant) -> Result<(u64, Duration), BenchmarkFailure> {
    let mut count = 0_u64;
    let mut start = Duration::ZERO;
    let mut bytes = 0_u64;
    each_datagram(recording, |datagram| {
        count = count.saturating_add(1);
        bytes = bytes.wrapping_add(u64::from(datagram.bytes));
        if count == 1 {
            start = began.elapsed();
        }
    })?;
    black_box(bytes);
    Ok((count, start))
}

fn parse_and_table(recording: &str, began: Instant) -> Result<(u64, Duration), BenchmarkFailure> {
    let mut peers = Peers::default();
    let mut count = 0_u64;
    let mut start = Duration::ZERO;
    each_datagram(recording, |datagram| {
        count = count.saturating_add(1);
        if count == 1 {
            start = began.elapsed();
        }
        peers.record(datagram, PEER_LIMIT);
    })?;
    black_box(peers.count());
    Ok((count, start))
}

fn replay_of(recording: &str) -> Result<Replay, BenchmarkFailure> {
    datagrams(recording).map(|found| Replay::new(ADAPTER_DESCRIPTION.to_owned(), found))
}

fn whole_engine(replay: Replay, began: Instant) -> Result<(u64, Duration), BenchmarkFailure> {
    let total = u64::try_from(replay.count())
        .ok()
        .ok_or(BenchmarkFailure::TooManyDatagrams)?;
    let stopping = replay.stopping();
    let settled = replay.settled();
    let sniffer = Sniffer::assemble(Parts::offline(Box::new(replay)), None)
        .map_err(BenchmarkFailure::EngineStart)?;
    let outcome = run_replay(&sniffer, total, began, &settled);
    stopping.store(true, Ordering::Release);
    let stopped = sniffer.stop().map_err(BenchmarkFailure::EngineStop);
    stopped.and(outcome)
}

fn datagrams(recording: &str) -> Result<Vec<Datagram>, BenchmarkFailure> {
    let mut found = Vec::new();
    each_datagram(recording, |datagram| found.push(datagram))?;
    Ok(found)
}

fn each_datagram(recording: &str, mut visit: impl FnMut(Datagram)) -> Result<(), BenchmarkFailure> {
    for entry in entries(recording.as_bytes()) {
        if let Entry::Datagram(datagram) = entry.map_err(BenchmarkFailure::Recording)? {
            visit(datagram);
        }
    }
    Ok(())
}

fn run_replay(
    sniffer: &Sniffer,
    total: u64,
    began: Instant,
    settled: &AtomicU64,
) -> Result<(u64, Duration), BenchmarkFailure> {
    let deadline = began
        .checked_add(WAIT_LIMIT)
        .ok_or(BenchmarkFailure::DeadlineTooFar)?;
    await_ready(sniffer, deadline)?;
    let capture = sniffer.capture();
    if capture.state.live_run().is_none() {
        return Err(BenchmarkFailure::ReplayRefused(capture.start_refusal));
    }
    poll_replay(sniffer, total, began, settled)
}

fn await_ready(sniffer: &Sniffer, deadline: Instant) -> Result<(), BenchmarkFailure> {
    for (need, step) in [
        (Need::Settled(None), "finish checking the capture"),
        (Need::Started(None), "open the replay"),
    ] {
        match sniffer.ready(&[need], Some(deadline), &|| false) {
            Readiness::Ready => {}
            Readiness::Stopped(why) => {
                return Err(BenchmarkFailure::StoppedBeforeReplay(why));
            }
            Readiness::Late(_) | Readiness::Interrupted => {
                return Err(BenchmarkFailure::NotReady { step });
            }
        }
    }
    Ok(())
}

fn poll_replay(
    sniffer: &Sniffer,
    total: u64,
    began: Instant,
    settled: &AtomicU64,
) -> Result<(u64, Duration), BenchmarkFailure> {
    let mut handled = sniffer.handled().total();
    let mut left_behind = sniffer.left_behind();
    let mut start = None;
    loop {
        let reached = handled.saturating_add(left_behind);
        settled.store(reached, Ordering::Release);
        if handled > 0 && start.is_none() {
            start = Some(began.elapsed());
        }
        if reached >= total {
            break;
        }
        if began.elapsed() >= WAIT_LIMIT {
            return Err(BenchmarkFailure::ReplayIncomplete { handled, total });
        }
        if let Some(stopped) = sniffer.died() {
            return Err(BenchmarkFailure::StoppedDuringReplay(stopped));
        }
        sniffer.wait(if handled == 0 { Duration::ZERO } else { POLL });
        handled = sniffer.handled().total();
        left_behind = sniffer.left_behind();
    }
    settle(
        handled,
        left_behind,
        total,
        start.unwrap_or_else(|| began.elapsed()),
    )
}

fn settle(
    handled: u64,
    left_behind: u64,
    total: u64,
    start: Duration,
) -> Result<(u64, Duration), BenchmarkFailure> {
    if left_behind > 0 {
        return Err(BenchmarkFailure::LeftBehind { left_behind, total });
    }
    Ok((handled, start))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use std::hint::black_box;

    use super::super::failure::BenchmarkFailure;
    use super::{Measurement, Mode, measured, settle};

    const BLOCK: usize = 4 * 1024 * 1024;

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

    #[test]
    fn a_replay_that_left_any_datagram_behind_has_no_rate() {
        match settle(8, 1, 9, Duration::from_secs(1)) {
            Err(BenchmarkFailure::LeftBehind {
                left_behind: 1,
                total: 9,
            }) => {}
            Err(other) => panic!("the replay failed for another reason: {other}"),
            Ok(_) => panic!("a replay that left a datagram behind must fail"),
        }
        assert!(matches!(
            settle(9, 0, 9, Duration::from_secs(1)),
            Ok((9, start)) if start == Duration::from_secs(1)
        ));
    }

    #[test]
    fn leaves_what_is_prepared_out_of_the_most_held() {
        let outcome = measured(
            Mode::WholeEngine,
            || Ok(black_box(vec![1_u8; BLOCK])),
            |prepared, _began| {
                black_box(prepared.len());
                Ok((1, Duration::ZERO))
            },
        );
        assert!(
            outcome.is_ok_and(|measurement| measurement.most_held < BLOCK / 2),
            "the prepared block of {BLOCK} bytes was counted as held"
        );
    }

    #[test]
    fn counts_what_the_run_holds_in_the_most_held() {
        let outcome = measured(
            Mode::WholeEngine,
            || Ok(()),
            |(), _began| {
                black_box(vec![1_u8; BLOCK]);
                Ok((1, Duration::ZERO))
            },
        );
        assert!(
            outcome.is_ok_and(|measurement| measurement.most_held >= BLOCK / 2),
            "the block the run held went uncounted"
        );
    }

    #[test]
    fn fails_with_what_preparing_failed_with() {
        let outcome = measured(
            Mode::WholeEngine,
            || Err::<(), _>(BenchmarkFailure::TooManyDatagrams),
            |(), _began| Ok((1, Duration::ZERO)),
        );
        assert!(matches!(outcome, Err(BenchmarkFailure::TooManyDatagrams)));
    }
}
