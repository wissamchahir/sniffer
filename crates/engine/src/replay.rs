#[cfg(test)]
mod tests;

use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use crate::adapter::{Adapter, CaptureAdapter, InterfaceAddress, Link, ListFailure, Medium};
use crate::block::Subnet;
use crate::capture::{NpcapError, Observation, Unopened};
use crate::capturing::{CaptureSystem, LoadedCapture};
use crate::datagram::Datagram;
use crate::message::Message;
use crate::mirroring::Mirroring;
use crate::npcap::{CaptureAccess, Defect, Npcap, Version};
use crate::processes::Reading;
use crate::service::{Cause, DATAGRAM_CEILING, Sink};
use crate::special::Registry;

pub const COMPUTER: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 17);
const PREFIX_LENGTH: u8 = 24;
const ADAPTER_NAME: &str = "\\Device\\NPF_{00000000-0000-0000-0000-000000000000}";
pub const WINDOW: u64 = DATAGRAM_CEILING / 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Began {
    instant: Instant,
    wall: SystemTime,
}

#[derive(Clone, Debug)]
enum Pace {
    AsTaken,
    AsRecorded(Arc<OnceLock<Began>>),
}

#[derive(Clone, Debug)]
pub struct Replay {
    description: String,
    datagrams: Arc<[Datagram]>,
    pace: Pace,
    stopping: Arc<AtomicBool>,
    settled: Arc<AtomicU64>,
}

impl Replay {
    #[must_use]
    pub fn new(description: String, datagrams: Vec<Datagram>) -> Self {
        Self {
            description,
            datagrams: Arc::from(datagrams),
            pace: Pace::AsTaken,
            stopping: Arc::default(),
            settled: Arc::default(),
        }
    }

    #[must_use]
    pub fn as_recorded(description: String, datagrams: Vec<Datagram>) -> Self {
        Self {
            pace: Pace::AsRecorded(Arc::default()),
            ..Self::new(description, datagrams)
        }
    }

    #[must_use]
    pub fn count(&self) -> usize {
        self.datagrams.len()
    }

    #[must_use]
    pub fn stopping(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.stopping)
    }

    #[must_use]
    pub fn settled(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.settled)
    }
}

impl CaptureSystem for Replay {
    fn read_processes(&self) -> Result<Reading, Message> {
        Ok(Reading::default())
    }

    fn detect_npcap(&self) -> Result<(Npcap, Box<dyn LoadedCapture>), Defect> {
        let npcap = Npcap {
            version: Version::MINIMUM,
            access: CaptureAccess::StandardUser,
        };
        Ok((npcap, Box::new(self.clone())))
    }

    fn internet_address(&self) -> Option<IpAddr> {
        Some(COMPUTER.into())
    }

    fn watch_addresses(&self, _changes: Sink<()>, _failures: Sink<Cause>) -> Option<Box<dyn Send>> {
        None
    }
}

impl LoadedCapture for Replay {
    fn list_adapters(&self) -> Result<Vec<Adapter>, ListFailure> {
        adapters(&self.description)
    }

    fn open(
        &self,
        _adapter: &CaptureAdapter,
        _mirroring: Mirroring,
        batches: Sink<Vec<Observation>>,
        _special: Arc<Registry>,
    ) -> Result<(), Unopened> {
        let events = batches.one_at_a_time();
        let datagrams = Arc::clone(&self.datagrams);
        let stopping = Arc::clone(&self.stopping);
        let settled = Arc::clone(&self.settled);
        let pace = self.pace.clone();
        thread::Builder::new()
            .name("replay".to_owned())
            .spawn(move || match pace {
                Pace::AsTaken => deliver(&datagrams, &events, &stopping, &settled),
                Pace::AsRecorded(began) => {
                    let opened = Began {
                        instant: Instant::now(),
                        wall: SystemTime::now(),
                    };
                    let first = *began.get_or_init(|| opened);
                    let missed = opened.instant.saturating_duration_since(first.instant);
                    deliver_as_recorded(&datagrams, &events, &stopping, first, missed);
                }
            })
            .map(|_| ())
            .map_err(|error| Unopened::Thread(Message::of_io(&error)))
    }
}

fn adapter(
    description: &str,
    address: Ipv4Addr,
    prefix_length: u8,
) -> Result<Adapter, ListFailure> {
    let network = Subnet::new(address, prefix_length).ok_or(ListFailure::Npcap(
        NpcapError::Said(Message::Kind(io::ErrorKind::InvalidInput)),
    ))?;
    Ok(Adapter {
        link: Link::Unread,
        medium: Medium::Unread,
        name: ADAPTER_NAME.to_owned(),
        description: description.to_owned(),
        addresses: vec![InterfaceAddress { address, network }],
    })
}

fn adapters(description: &str) -> Result<Vec<Adapter>, ListFailure> {
    Ok(vec![adapter(description, COMPUTER, PREFIX_LENGTH)?])
}

fn deliver(
    datagrams: &[Datagram],
    events: &Sink<Observation>,
    stopping: &AtomicBool,
    settled: &AtomicU64,
) {
    let mut offered = 0_u64;
    for datagram in datagrams {
        while offered.saturating_sub(settled.load(Ordering::Acquire)) >= WINDOW {
            if stopping.load(Ordering::Acquire) {
                return;
            }
            thread::yield_now();
        }
        if stopping.load(Ordering::Acquire)
            || !events.has_delivered(Observation::Datagram(*datagram))
        {
            return;
        }
        offered = offered.saturating_add(1);
    }
}

fn deliver_as_recorded(
    datagrams: &[Datagram],
    events: &Sink<Observation>,
    stopping: &AtomicBool,
    began: Began,
    missed: Duration,
) {
    let Some(first) = datagrams.first().map(|datagram| datagram.time) else {
        return;
    };
    for datagram in datagrams {
        let offset = datagram.time.duration_since(first).unwrap_or_default();
        if offset < missed {
            continue;
        }
        let (Some(due), Some(time)) = (
            began.instant.checked_add(offset),
            began.wall.checked_add(offset),
        ) else {
            return;
        };
        thread::sleep(due.saturating_duration_since(Instant::now()));
        if stopping.load(Ordering::Acquire)
            || !events.has_delivered(Observation::Datagram(Datagram { time, ..*datagram }))
        {
            return;
        }
    }
}
