use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use sniffer_engine::lock::Recovered as _;

use super::arguments::{Cell, Scenario};
use super::failure::RivalsFailure;
use super::generator::Generator;
use super::json::Json;
use super::plan::{IDLE_TRAFFIC, Steady, WARMUP};
use super::report::{self, Counted, NewPeer};
use super::running::{kill_tree, launch, sampler};
use super::seen::Seen;
use super::statistics::{Sample, whole};

const START_RATE: u64 = 1000;
const START_TRAFFIC: f64 = 60.0;
const START_HEAD_START: Duration = Duration::from_secs(2);
const START_RUN_SECONDS: u64 = 40;
const START_LIMIT: f64 = 40.0;
const NEWPEER_RUN_SECONDS: u64 = 45;
const NEWPEER_BACKGROUND_RATE: u64 = 1000;
const NEWPEER_BACKGROUND_TRAFFIC: f64 = 40.0;
const NEWPEER_NEWCOMER_RATE: u64 = 10;
const NEWPEER_NEWCOMER_TRAFFIC: f64 = 20.0;
const NEWPEER_PATIENCE: f64 = 15.0;
const WARMUP_POLL: Duration = Duration::from_millis(20);
const START_POLL: Duration = Duration::from_millis(10);
const NEWPEER_START_POLL: Duration = Duration::from_millis(10);
const NEWPEER_SENT_POLL: Duration = Duration::from_millis(1);
const NEWPEER_LISTED_POLL: Duration = Duration::from_millis(5);

pub(crate) fn run(cell: &Cell) -> Result<Json, RivalsFailure> {
    match Steady::of(cell.scenario) {
        Some(plan) => steady(cell, plan),
        None if cell.scenario == Scenario::Start => start(cell),
        None => new_peer(cell),
    }
}

fn steady(cell: &Cell, plan: Steady) -> Result<Json, RivalsFailure> {
    let running = launch(cell, whole(plan.total), &[cell.address])?;
    let stop = Arc::new(AtomicBool::new(false));
    let sampling = sampler(running.id(), running.start, Arc::clone(&stop));
    wait_until(running.start, WARMUP, WARMUP_POLL);
    let sent = if plan.has_traffic() {
        Generator::start(cell.address, cell.rate, plan.traffic)?.wait()?
    } else {
        thread::sleep(Duration::from_secs_f64(IDLE_TRAFFIC));
        0
    };
    let (seen, elapsed) = running.end(plan.total);
    stop.store(true, Ordering::Relaxed);
    let samples = joined(sampling, "sampler")?;
    let counted = Counted {
        tool: cell.tool,
        scenario: cell.scenario,
        rate: cell.rate,
        address: cell.address,
        sent,
        elapsed,
    };
    Ok(report::steady(&counted, plan, &samples, &locked(&seen)))
}

fn start(cell: &Cell) -> Result<Json, RivalsFailure> {
    let mut generator = Generator::start(cell.address, START_RATE, START_TRAFFIC)?;
    thread::sleep(START_HEAD_START);
    let running = launch(cell, START_RUN_SECONDS, &[cell.address])?;
    while running.start.elapsed().as_secs_f64() < START_LIMIT && !running.has_shown(cell.address) {
        thread::sleep(START_POLL);
    }
    let shown = locked(&running.seen).first_shown(cell.address);
    kill_tree(running.id());
    let (seen, _) = running.end(0.0);
    generator.finish()?;
    Ok(report::start(
        cell.tool,
        cell.address,
        shown,
        &locked(&seen),
    ))
}

fn new_peer(cell: &Cell) -> Result<Json, RivalsFailure> {
    let fresh = cell.second.ok_or(RivalsFailure::MissingSecondAddress)?;
    let running = launch(cell, NEWPEER_RUN_SECONDS, &[cell.address, fresh])?;
    let mut background = Generator::start(
        cell.address,
        NEWPEER_BACKGROUND_RATE,
        NEWPEER_BACKGROUND_TRAFFIC,
    )?;
    wait_until(running.start, WARMUP, NEWPEER_START_POLL);
    let mut newcomer = Generator::start(fresh, NEWPEER_NEWCOMER_RATE, NEWPEER_NEWCOMER_TRAFFIC)?;
    let sent_instant = loop {
        if let Some(instant) = newcomer.first_sent() {
            break instant;
        }
        thread::sleep(NEWPEER_SENT_POLL);
    };
    let sent_at = sent_instant.duration_since(running.start).as_secs_f64();
    while running.start.elapsed().as_secs_f64() < sent_at + NEWPEER_PATIENCE
        && !running.has_shown(fresh)
    {
        thread::sleep(NEWPEER_LISTED_POLL);
    }
    let listed_at = locked(&running.seen).first_shown(fresh);
    newcomer.finish()?;
    background.finish()?;
    kill_tree(running.id());
    let (seen, _) = running.end(0.0);
    let peer = NewPeer {
        tool: cell.tool,
        address: cell.address,
        fresh,
        sent_at,
        listed_at,
    };
    Ok(report::new_peer(&peer, &locked(&seen)))
}

fn wait_until(start: Instant, seconds: f64, poll: Duration) {
    while start.elapsed().as_secs_f64() < seconds {
        thread::sleep(poll);
    }
}

fn locked(seen: &Mutex<Seen>) -> MutexGuard<'_, Seen> {
    seen.lock().recovered()
}

fn joined(
    handle: JoinHandle<Vec<Sample>>,
    name: &'static str,
) -> Result<Vec<Sample>, RivalsFailure> {
    handle
        .join()
        .map_err(|_panic| RivalsFailure::ThreadPanicked(name))
}
