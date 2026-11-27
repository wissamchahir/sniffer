#[cfg(test)]
mod tests;

use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use sniffer_engine::lock::Recovered as _;

use super::failure::RivalsFailure;
use super::statistics::{exact, whole};

pub(crate) const PORT: u16 = 6672;
const PAYLOAD: [u8; 64] = [0x5A; 64];
const SLOW_RATE_CEILING: u64 = 10_000;
const SLOW_PAUSE: Duration = Duration::from_micros(500);

#[derive(Debug)]
pub(crate) struct Generator {
    sent: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    first: Arc<Mutex<Option<Instant>>>,
    handle: Option<JoinHandle<()>>,
}

impl Generator {
    pub(crate) fn start(address: Ipv4Addr, rate: u64, seconds: f64) -> Result<Self, RivalsFailure> {
        Self::start_to(SocketAddrV4::new(address, PORT), rate, seconds)
    }

    pub(crate) fn start_to(
        target: SocketAddrV4,
        rate: u64,
        seconds: f64,
    ) -> Result<Self, RivalsFailure> {
        let socket = UdpSocket::bind("0.0.0.0:0").map_err(RivalsFailure::Bind)?;
        let sent = Arc::new(AtomicU64::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let first = Arc::new(Mutex::new(None));
        let handle = Some(thread::spawn({
            let (counter, flag, instant) =
                (Arc::clone(&sent), Arc::clone(&stop), Arc::clone(&first));
            move || {
                send(
                    &socket,
                    SocketAddr::V4(target),
                    rate,
                    seconds,
                    &counter,
                    &flag,
                    &instant,
                );
            }
        }));
        Ok(Self {
            sent,
            stop,
            first,
            handle,
        })
    }

    pub(crate) fn first_sent(&self) -> Option<Instant> {
        *self.first.lock().recovered()
    }

    pub(crate) fn finish(&mut self) -> Result<u64, RivalsFailure> {
        self.stop.store(true, Ordering::Relaxed);
        self.wait()
    }

    pub(crate) fn wait(&mut self) -> Result<u64, RivalsFailure> {
        if let Some(handle) = self.handle.take() {
            handle
                .join()
                .map_err(|_panic| RivalsFailure::ThreadPanicked("sender"))?;
        }
        Ok(self.sent.load(Ordering::Relaxed))
    }
}

#[expect(
    clippy::disallowed_methods,
    reason = "the rivals harness is a program of its own that sends the traffic the tools capture, and Sniffer never calls it"
)]
fn send_one(socket: &UdpSocket, target: SocketAddr) -> io::Result<usize> {
    socket.send_to(&PAYLOAD, target)
}

fn send(
    socket: &UdpSocket,
    target: SocketAddr,
    rate: u64,
    seconds: f64,
    sent: &AtomicU64,
    stop: &AtomicBool,
    first: &Mutex<Option<Instant>>,
) {
    let begin = Instant::now();
    let mut count = 0_u64;
    loop {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        let elapsed = begin.elapsed().as_secs_f64();
        if elapsed >= seconds {
            break;
        }
        let due = whole(exact(rate) * elapsed).saturating_add(1);
        while count < due {
            if send_one(socket, target).is_ok() {
                if count == 0 {
                    *first.lock().recovered() = Some(Instant::now());
                }
                count = count.saturating_add(1);
                sent.store(count, Ordering::Relaxed);
            }
        }
        if rate <= SLOW_RATE_CEILING {
            thread::sleep(SLOW_PAUSE);
        } else {
            thread::yield_now();
        }
    }
}
