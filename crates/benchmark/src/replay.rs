use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use sniffer_engine::adapter::{Adapter, CaptureAdapter, InterfaceAddress, ListFailure};
use sniffer_engine::block::AddressBlock;
use sniffer_engine::capture::{CaptureEvent, NpcapError, Unopened};
use sniffer_engine::capturing::CaptureSystem;
use sniffer_engine::datagram::Datagram;
use sniffer_engine::message::Message;
use sniffer_engine::mirroring::Mirroring;
use sniffer_engine::npcap::{CaptureAccess, Npcap, NpcapProblem, NpcapVersion};
use sniffer_engine::processes::Reading;
use sniffer_engine::service::{Cause, Sink};
use sniffer_engine::special::Registry;

pub(crate) const COMPUTER: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 17);
const PREFIX_LENGTH: u8 = 24;
const ADAPTER_NAME: &str = "\\Device\\NPF_{00000000-0000-0000-0000-000000000000}";
const ADAPTER_DESCRIPTION: &str = "The recording the benchmark replays";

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

fn adapter(address: Ipv4Addr, prefix_length: u8) -> Result<Adapter, ListFailure> {
    let network = AddressBlock::new(address, prefix_length).ok_or_else(|| {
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

impl CaptureSystem for Replay {
    fn read_processes(&self) -> Result<Reading, Message> {
        Ok(Reading::default())
    }

    fn detect_npcap(&self) -> Result<Npcap, NpcapProblem> {
        Ok(Npcap {
            version: NpcapVersion::MINIMUM,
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
        events: Sink<CaptureEvent>,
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

fn deliver(datagrams: &[Datagram], events: &Sink<CaptureEvent>, stopping: &AtomicBool) {
    for datagram in datagrams {
        loop {
            if stopping.load(Ordering::Acquire) {
                return;
            }
            if events.has_delivered(CaptureEvent::Datagram(*datagram)) {
                break;
            }
            thread::yield_now();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::SystemTime;

    use sniffer_engine::adapter::ListFailure;
    use sniffer_engine::capture::NpcapError;
    use sniffer_engine::datagram::{AddressReading, Datagram, Direction, Ports};
    use sniffer_engine::service::Sink;

    use super::{COMPUTER, adapter, adapters, deliver};

    fn datagram() -> Datagram {
        Datagram {
            remote: Ipv4Addr::new(203, 0, 113, 7).into(),
            reading: AddressReading::Ipv4Header,
            local: COMPUTER.into(),
            sender_hardware: None,
            local_hardware: None,
            ports: Ports {
                local: 3074,
                remote: 3478,
            },
            direction: Direction::Sent,
            bytes: 48,
            header: None,
            time: SystemTime::UNIX_EPOCH,
        }
    }

    #[test]
    fn offers_a_datagram_again_until_the_service_has_room() {
        let offered = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&offered);
        let events = Sink::new(move |_| counted.fetch_add(1, Ordering::Relaxed) > 0);
        let stopping = AtomicBool::new(false);
        deliver(&[datagram()], &events, &stopping);
        assert_eq!(offered.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn stops_offering_when_the_benchmark_stops_the_replay() {
        let offered = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&offered);
        let events = Sink::new(move |_| {
            counted.fetch_add(1, Ordering::Relaxed);
            false
        });
        let stopping = AtomicBool::new(true);
        deliver(&[datagram()], &events, &stopping);
        assert_eq!(offered.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn describes_one_adapter_that_reaches_the_replay() {
        let listed = adapters().expect("the replay lists an adapter");
        let only = listed.first().expect("one adapter");
        assert_eq!(only.name, super::ADAPTER_NAME);
        assert_eq!(only.description, super::ADAPTER_DESCRIPTION);
        assert_eq!(only.addresses.len(), 1);
        assert_eq!(
            only.addresses.first().map(|address| address.address),
            Some(COMPUTER)
        );
    }

    #[test]
    fn refuses_an_adapter_whose_prefix_is_not_a_network() {
        assert!(matches!(
            adapter(COMPUTER, 33),
            Err(ListFailure::Npcap(NpcapError::Said(_)))
        ));
    }
}
