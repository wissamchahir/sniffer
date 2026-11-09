use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use crate::adapter::{Adapter, AdapterId, Choice, InterfaceAddress};
use crate::block::AddressBlock;
use crate::capture::CaptureEvent;
use crate::datagram::{Datagram, Direction, Ports};
use crate::npcap::Npcap;

use super::discovery::Listing;
use super::{Capturing, RunNumber};

pub(crate) const WIFI: &str = "\\Device\\NPF_{8EAF1B11-C398-4664-A300-6F4B82485CE5}";
pub(crate) const HOTSPOT: &str = "\\Device\\NPF_{773F8938-E387-4C49-8973-E7E249562D55}";
pub(crate) const OTHER_HOTSPOT: &str = "\\Device\\NPF_{5F6D7EB5-C054-4B7F-BDE6-06AD4C77DA12}";
pub(crate) const PLAYER: [u8; 4] = [74, 125, 250, 129];
pub(crate) const BLUETOOTH: &str = "\\Device\\NPF_{1F2E3D4C-5B6A-4798-8A9B-0C1D2E3F4A5B}";
pub(crate) const PATIENCE: Duration = crate::test_support::PATIENCE;

pub(crate) fn npcap() -> Npcap {
    crate::test_support::standard()
}

pub(crate) fn adapter(name: &str, description: &str, address: [u8; 4]) -> Adapter {
    let address = Ipv4Addr::from(address);
    Adapter {
        name: name.to_owned(),
        description: description.to_owned(),
        addresses: vec![InterfaceAddress {
            address,
            network: AddressBlock::new(address, 24).expect("a block"),
        }],
    }
}

pub(crate) fn computer_adapters(
    wifi: [u8; 4],
    hotspot: [u8; 4],
    other_hotspot: [u8; 4],
) -> Vec<Adapter> {
    vec![
        adapter(WIFI, "Intel(R) Wi-Fi 6 AX201 160MHz", wifi),
        adapter(
            HOTSPOT,
            "Microsoft Wi-Fi Direct Virtual Adapter #2",
            hotspot,
        ),
        adapter(
            OTHER_HOTSPOT,
            "Microsoft Wi-Fi Direct Virtual Adapter",
            other_hotspot,
        ),
    ]
}

pub(crate) const HOME: [u8; 4] = [192, 168, 18, 17];
pub(crate) const IDLE: [u8; 4] = [169, 254, 105, 10];
pub(crate) const SHARED: [u8; 4] = [192, 168, 137, 1];

pub(crate) fn listing(adapters: Vec<Adapter>, internet: [u8; 4]) -> Listing {
    Listing::new(adapters, Some(IpAddr::V4(Ipv4Addr::from(internet))))
}

pub(crate) fn ready(adapters: Vec<Adapter>) -> Capturing {
    let mut capturing = Capturing::default();
    capturing.detected(Ok(npcap()));
    capturing.listed(Ok(listing(adapters, HOME)));
    capturing
}

pub(crate) fn ipv6_datagram(direction: Direction) -> CaptureEvent {
    CaptureEvent::Datagram(Datagram {
        local: Ipv4Addr::new(192, 168, 137, 23).into(),
        ports: Ports {
            local: 6672,
            remote: 6672,
        },
        direction,
        bytes: 48,
        ..Datagram::sample(
            "2606:4700:4700::1111"
                .parse::<std::net::Ipv6Addr>()
                .expect("an address")
                .into(),
        )
    })
}

pub(crate) fn datagram(direction: Direction) -> CaptureEvent {
    CaptureEvent::Datagram(Datagram {
        local: Ipv4Addr::new(192, 168, 137, 23).into(),
        ports: Ports {
            local: 6672,
            remote: 6672,
        },
        direction,
        bytes: 48,
        ..Datagram::sample(Ipv4Addr::from(PLAYER).into())
    })
}

pub(crate) fn running(capturing: &Capturing) -> Option<(RunNumber, String)> {
    capturing
        .state()
        .live_run()
        .map(|run| (run.number, run.adapter.name.clone()))
}

pub(crate) fn run_of(capturing: &Capturing) -> RunNumber {
    running(capturing).expect("a capture runs").0
}

pub(crate) fn from(remote: Ipv4Addr, direction: Direction) -> CaptureEvent {
    CaptureEvent::Datagram(Datagram {
        local: Ipv4Addr::new(192, 168, 137, 23).into(),
        direction,
        bytes: 48,
        ..Datagram::sample(remote.into())
    })
}

pub(crate) fn named(name: &str) -> Choice {
    Choice::Chosen(AdapterId::of(name))
}
