#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::env;
use std::io::BufReader;
use std::net::Ipv4Addr;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};

use sniffer_engine::lock::Recovered as _;

use super::arguments::{Cell, Tool};
use super::failure::RivalsFailure;
use super::invocation;
use super::sampling::sample;
use super::seen::Seen;
use super::session_log;
use super::sniffer_frame;
use super::statistics::Sample;
use super::tshark_output;

const END_LIMIT: Duration = Duration::from_secs(60);
const SAMPLE_EVERY: Duration = Duration::from_millis(500);
const TSHARK_BUFFER: usize = 1 << 20;
const END_POLL: Duration = Duration::from_millis(50);
const SESSION_POLL: Duration = Duration::from_millis(100);

#[derive(Debug)]
pub(crate) struct Running {
    child: Child,
    pub(crate) start: Instant,
    pub(crate) seen: Arc<Mutex<Seen>>,
    readers: Vec<JoinHandle<()>>,
    session_stop: Arc<AtomicBool>,
    tool: Tool,
}

impl Running {
    pub(crate) fn id(&self) -> u32 {
        self.child.id()
    }

    pub(crate) fn has_shown(&self, address: Ipv4Addr) -> bool {
        self.seen.lock().recovered().first.contains_key(&address)
    }

    pub(crate) fn end(mut self, seconds: f64) -> (Arc<Mutex<Seen>>, f64) {
        if self.tool == Tool::Session {
            while self.start.elapsed().as_secs_f64() < seconds {
                thread::sleep(SESSION_POLL);
            }
            kill_tree(self.child.id());
            self.session_stop.store(true, Ordering::Relaxed);
        } else {
            let limit = Instant::now().checked_add(END_LIMIT);
            loop {
                if let Ok(Some(_)) = self.child.try_wait() {
                    break;
                }
                if limit.is_none_or(|deadline| Instant::now() > deadline) {
                    kill_tree(self.child.id());
                    break;
                }
                thread::sleep(END_POLL);
            }
        }
        drop(self.child.wait());
        for reader in self.readers {
            drop(reader.join());
        }
        (self.seen, self.start.elapsed().as_secs_f64())
    }
}

pub(crate) fn kill_tree(process: u32) {
    let status = Command::new("taskkill")
        .args(["/PID", &process.to_string(), "/T", "/F"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    drop(status);
}

pub(crate) fn launch(
    cell: &Cell,
    seconds: u64,
    addresses: &[Ipv4Addr],
) -> Result<Running, RivalsFailure> {
    let session_folder = match cell.tool {
        Tool::Session => Some(session_log::folder_in(
            &env::var_os("LOCALAPPDATA").ok_or(RivalsFailure::NoLocalAppData)?,
        )),
        Tool::Sniffer | Tool::Tshark => None,
    };
    let seen = Arc::new(Mutex::new(Seen::default()));
    let session_stop = Arc::new(AtomicBool::new(false));
    let began = SystemTime::now();
    let start = Instant::now();
    let mut command = Command::new(&cell.program);
    command.args(invocation::arguments(cell, seconds));
    match cell.tool {
        Tool::Sniffer => command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null()),
        Tool::Tshark => command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
        Tool::Session => command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null()),
    };
    let mut child = command.spawn().map_err(|source| RivalsFailure::Launch {
        program: cell.program.clone(),
        source,
    })?;
    let clock = move || start.elapsed().as_secs_f64();
    let wanted = addresses.to_vec();
    let shared = || (Arc::clone(&seen), wanted.clone());
    let readers = match cell.tool {
        Tool::Sniffer => child
            .stdout
            .take()
            .into_iter()
            .map(|stdout| {
                let (seen_here, wanted_here) = shared();
                thread::spawn(move || {
                    sniffer_frame::read(BufReader::new(stdout), &wanted_here, &seen_here, clock);
                })
            })
            .collect(),
        Tool::Tshark => {
            let out = child.stdout.take().into_iter().map(|stdout| {
                let (seen_here, wanted_here) = shared();
                thread::spawn(move || {
                    tshark_output::read_lines(
                        BufReader::with_capacity(TSHARK_BUFFER, stdout),
                        &wanted_here,
                        &seen_here,
                        clock,
                    );
                })
            });
            let err = child.stderr.take().into_iter().map(|stderr| {
                let (seen_here, _) = shared();
                thread::spawn(move || tshark_output::read_errors(stderr, &seen_here))
            });
            out.chain(err).collect()
        }
        Tool::Session => session_folder
            .into_iter()
            .map(|folder| {
                let (seen_here, wanted_here) = shared();
                let stop = Arc::clone(&session_stop);
                thread::spawn(move || {
                    session_log::watch(&folder, began, &wanted_here, &seen_here, &stop, clock);
                })
            })
            .collect(),
    };
    Ok(Running {
        child,
        start,
        seen,
        readers,
        session_stop,
        tool: cell.tool,
    })
}

pub(crate) fn sampler(
    process: u32,
    start: Instant,
    stop: Arc<AtomicBool>,
) -> JoinHandle<Vec<Sample>> {
    thread::spawn(move || {
        let mut cpu = BTreeMap::new();
        let mut samples = Vec::new();
        while !stop.load(Ordering::Relaxed) {
            samples.push(sample(process, start, &mut cpu));
            thread::sleep(SAMPLE_EVERY);
        }
        samples
    })
}
