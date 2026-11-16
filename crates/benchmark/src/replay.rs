#[cfg(test)]
mod tests;

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use sniffer_engine::adapter::{Adapter, CaptureAdapter, InterfaceAddress, ListFailure};
use sniffer_engine::block::Subnet;
use sniffer_engine::capture::{NpcapError, Observation, Unopened};
use sniffer_engine::capturing::CaptureSystem;
use sniffer_engine::datagram::Datagram;
use sniffer_engine::message::Message;
use sniffer_engine::mirroring::Mirroring;
use sniffer_engine::npcap::{CaptureAccess, Defect, Npcap, Version};
use sniffer_engine::processes::Reading;
use sniffer_engine::service::{Cause, Sink};
use sniffer_engine::special::Registry;

pub(crate) const COMPUTER: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 17);
const PREFIX_LENGTH: u8 = 24;
const ADAPTER_NAME: &str = "\\Device\\NPF_{00000000-0000-0000-0000-000000000000}";
const ADAPTER_DESCRIPTION: &str = "The recording the benchmark replays";

#[derive(Debug)]
pub(crate) struct Replay {
    datagrams: Arc<[Datagram]>,
    stopping: Arc<AtomicBool>,
}

impl Replay {
    pub(crate) fn new(datagrams: Vec<Datagram>) -> Self {
        Self {
            datagrams: Arc::from(datagrams),
            stopping: Arc::default(),
        }
    }

    pub(crate) fn stopping(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.stopping)
    }
}

impl CaptureSystem for Replay {
    fn read_processes(&self) -> Result<Reading, Message> {
        Ok(Reading::default())
    }

    fn detect_npcap(&self) -> Result<Npcap, Defect> {
        Ok(Npcap {
            version: Version::MINIMUM,
            access: CaptureAccess::StandardUser,
        })
    }

    fn list_adapters(&self) -> Result<Vec<Adapter>, ListFailure> {
        adapters()
    }

    fn internet_address(&self) -> Option<IpAddr> {
        Some(COMPUTER.into())
    }

    fn watch_addresses(&self, _changes: Sink<()>, _failures: Sink<Cause>) -> Option<Box<dyn Send>> {
        None
    }

    fn open(
        &self,
        _adapter: &CaptureAdapter,
        _mirroring: Mirroring,
        events: Sink<Observation>,
        _special: Arc<Registry>,
    ) -> Result<(), Unopened> {
        let datagrams = Arc::clone(&self.datagrams);
        let stopping = Arc::clone(&self.stopping);
        thread::Builder::new()
            .name("benchmark-replay".to_owned())
            .spawn(move || deliver(&datagrams, &events, &stopping))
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
        name: ADAPTER_NAME.to_owned(),
        description: ADAPTER_DESCRIPTION.to_owned(),
        addresses: vec![InterfaceAddress { address, network }],
    })
}

fn adapters() -> Result<Vec<Adapter>, ListFailure> {
    Ok(vec![adapter(COMPUTER, PREFIX_LENGTH)?])
}

fn deliver(datagrams: &[Datagram], events: &Sink<Observation>, stopping: &AtomicBool) {
    for datagram in datagrams {
        loop {
            if stopping.load(Ordering::Acquire) {
                return;
            }
            if events.has_delivered(Observation::Datagram(*datagram)) {
                break;
            }
            thread::yield_now();
        }
    }
}
