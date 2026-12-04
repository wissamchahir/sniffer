use std::net::Ipv4Addr;

use super::{Adapter, CaptureAdapter, InterfaceAddress, Link, Medium};
use crate::adapter::Origin;
use crate::block::Subnet;

const ADDRESS: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);

fn adapter(description: &str, addresses: Vec<InterfaceAddress>) -> Adapter {
    Adapter {
        link: Link::Unread,
        medium: Medium::Unread,
        name: "\\DEVICE\\NPF_{ABC}".to_owned(),
        description: description.to_owned(),
        addresses,
    }
}

#[test]
fn words_an_adapters_name_and_addresses() {
    let unnamed = adapter("", Vec::new());
    assert_eq!(unnamed.name(), "{ABC}");
    assert_eq!(unnamed.addresses_text(), "None");
    let named = adapter(
        "Wi-Fi",
        vec![InterfaceAddress {
            address: ADDRESS,
            network: Subnet::new(ADDRESS, 8).expect("a /8 block"),
        }],
    );
    assert_eq!(named.name(), "Wi-Fi");
    assert_eq!(named.addresses_text(), "10.0.0.2/8");
    let capture = CaptureAdapter {
        name: "\\DEVICE\\NPF_{ABC}".to_owned(),
        description: String::new(),
        network: Subnet::new(ADDRESS, 8).expect("a /8 block"),
        origin: Origin::Chosen,
    };
    assert_eq!(capture.name(), "{ABC}");
}
