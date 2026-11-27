#[cfg(test)]
mod tests;

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;

use sniffer_engine::adapter::{Adapter, CaptureAdapter, InterfaceAddress, Link, ListFailure};
use sniffer_engine::block::Subnet;
use sniffer_engine::capture::{NpcapError, Observation, Unopened};
use sniffer_engine::capturing::{CaptureSystem, LoadedCapture};
use sniffer_engine::datagram::Datagram;
use sniffer_engine::message::Message;
use sniffer_engine::mirroring::Mirroring;
use sniffer_engine::npcap::{CaptureAccess, Defect, Npcap, Version};
use sniffer_engine::processes::Reading;
use sniffer_engine::service::{Cause, DATAGRAM_CEILING, Sink};
use sniffer_engine::special::Registry;

pub(crate) const COMPUTER: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 17);
const PREFIX_LENGTH: u8 = 24;
const ADAPTER_NAME: &str = "\\Device\\NPF_{00000000-0000-0000-0000-000000000000}";
const ADAPTER_DESCRIPTION: &str = "The recording the benchmark replays";
pub(crate) const WINDOW: u64 = DATAGRAM_CEILING / 2;

#[derive(Clone, Debug)]
pub(crate) struct Replay {
    datagrams: Arc<[Datagram]>,
    stopping: Arc<AtomicBool>,
    settled: Arc<AtomicU64>,
}

impl Replay {
    pub(crate) fn new(datagrams: Vec<Datagram>) -> Self {
        Self {
            datagrams: Arc::from(datagrams),
            stopping: Arc::default(),
            settled: Arc::default(),
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.datagrams.len()
    }

    pub(crate) fn stopping(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.stopping)
    }

    pub(crate) fn settled(&self) -> Arc<AtomicU64> {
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
        adapters()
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
        thread::Builder::new()
            .name("benchmark-replay".to_owned())
            .spawn(move || deliver(&datagrams, &events, &stopping, &settled))
            .map(|_| ())
            .map_err(|error| Unopened::Thread(Message::new(error.to_string())))
    }
}

fn adapter(address: Ipv4Addr, prefix_length: u8) -> Result<Adapter, ListFailure> {
    let network = Subnet::new(address, prefix_length).ok_or_else(|| {
        ListFailure::Npcap(NpcapError::Said(Message::new(
            "the replay's adapter has no network",
        )))
    })?;
    Ok(Adapter {
        link: Link::Unread,
        name: ADAPTER_NAME.to_owned(),
        description: ADAPTER_DESCRIPTION.to_owned(),
        addresses: vec![InterfaceAddress { address, network }],
    })
}

fn adapters() -> Result<Vec<Adapter>, ListFailure> {
    Ok(vec![adapter(COMPUTER, PREFIX_LENGTH)?])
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
