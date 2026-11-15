#![no_main]

use std::hint::black_box;
use std::sync::OnceLock;
use std::time::SystemTime;

use libfuzzer_sys::fuzz_target;
use sniffer_engine::block::AddressBlock;
use sniffer_engine::datagram::{Datagram, LinkLayer, Syn, Unread};
use sniffer_engine::special::Registry;

fn network() -> AddressBlock {
    match AddressBlock::try_from("192.168.137.0/24") {
        Ok(network) => network,
        Err(_) => AddressBlock::MULTICAST,
    }
}

fn registry() -> &'static Registry {
    static REGISTRY: OnceLock<Registry> = OnceLock::new();
    REGISTRY.get_or_init(Registry::built_in)
}

fuzz_target!(|frame: &[u8]| {
    let network = network();
    let time = SystemTime::UNIX_EPOCH;
    for link in [LinkLayer::Ethernet, LinkLayer::Ip] {
        black_box(Datagram::read(frame, link, network, time, registry()));
        black_box(Syn::read(frame, link, network, time, registry()));
        black_box(Unread::of(frame, link, network));
    }
});
