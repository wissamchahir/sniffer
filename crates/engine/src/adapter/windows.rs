#[cfg(test)]
mod tests;

use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};

use sniffer_bindings::SOCKADDR_INET;
use sniffer_bindings::{GetBestRoute2, MIB_IPFORWARD_ROW2, NET_IFINDEX};

use crate::notification::AddressChanges;
use crate::service::Cause;

const DOCUMENTATION_ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

#[derive(Debug)]
pub struct AddressWatch {
    _changes: AddressChanges,
}

impl AddressWatch {
    pub fn start(
        on_change: impl Fn() + Send + Sync + 'static,
        on_failure: impl Fn(Cause) + Send + Sync + 'static,
    ) -> Option<Self> {
        let changes = AddressChanges::start(on_change, on_failure)?;
        Some(Self { _changes: changes })
    }
}

#[must_use]
pub fn internet_address() -> Option<IpAddr> {
    let destination = SOCKADDR_INET::from(SocketAddrV4::new(DOCUMENTATION_ADDRESS, 0));
    let mut route = MIB_IPFORWARD_ROW2::default();
    let mut source = SOCKADDR_INET::default();
    let found = unsafe {
        GetBestRoute2(
            None,
            NET_IFINDEX(0),
            None,
            &raw const destination,
            0,
            &raw mut route,
            &raw mut source,
        )
    };
    found.is_ok().then(|| {
        let ipv4 = unsafe { source.Ipv4 };
        let bits = unsafe { ipv4.sin_addr.S_un.S_addr };
        IpAddr::V4(Ipv4Addr::from_bits(u32::from_be(bits)))
    })
}
