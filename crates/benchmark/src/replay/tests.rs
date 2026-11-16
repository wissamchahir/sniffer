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
