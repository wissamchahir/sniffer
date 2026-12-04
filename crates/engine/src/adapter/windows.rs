#[cfg(test)]
mod tests;

use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};
use std::{ptr, slice};

use sniffer_bindings::{
    FreeMibTable, GetIfTable2, GetIpInterfaceTable, IfOperStatusUp, MIB_IF_ROW2, MIB_IF_TABLE2,
    MIB_IPINTERFACE_ROW, MIB_IPINTERFACE_TABLE, NDIS_PHYSICAL_MEDIUM, NdisPhysicalMedium802_3,
    NdisPhysicalMediumNative802_11, NdisPhysicalMediumWirelessLan,
};
use sniffer_bindings::{GUID, NO_ERROR, NTSTATUS, SOCKADDR_INET, as_u16};
use sniffer_bindings::{GetBestRoute2, MIB_IPFORWARD_ROW2};

use super::model::{AdapterId, Link, Medium};

const DOCUMENTATION_ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const HARDWARE_INTERFACE: u8 = 1;

struct Table<Row>(*mut Row);

impl<Row> Drop for Table<Row> {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { FreeMibTable(self.0.cast()) };
        }
    }
}

pub(super) struct Interface {
    pub(super) id: AdapterId,
    pub(super) link: Link,
    pub(super) medium: Medium,
}

#[must_use]
pub fn internet_address() -> Option<IpAddr> {
    let destination = SOCKADDR_INET::from(SocketAddrV4::new(DOCUMENTATION_ADDRESS, 0));
    let mut route = MIB_IPFORWARD_ROW2::default();
    let mut source = SOCKADDR_INET::default();
    let found = unsafe {
        GetBestRoute2(
            None,
            0,
            None,
            &raw const destination,
            0,
            &raw mut route,
            &raw mut source,
        )
    };
    succeeded(found).then(|| {
        let ipv4 = unsafe { source.Ipv4 };
        let bits = unsafe { ipv4.sin_addr.S_un.S_addr };
        IpAddr::V4(Ipv4Addr::from_bits(u32::from_be(bits)))
    })
}

pub(super) fn interfaces() -> Vec<Interface> {
    let mut interfaces = Table::<MIB_IF_TABLE2>(ptr::null_mut());
    if !succeeded(unsafe { GetIfTable2(&raw mut interfaces.0) }) {
        return Vec::new();
    }
    let mut ip_interfaces = Table::<MIB_IPINTERFACE_TABLE>(ptr::null_mut());
    let forwarding: Vec<u64> =
        if succeeded(unsafe { GetIpInterfaceTable(as_u16::AF_INET, &raw mut ip_interfaces.0) }) {
            ip_rows(&ip_interfaces)
                .iter()
                .filter(|row| row.ForwardingEnabled != 0)
                .map(|row| unsafe { row.InterfaceLuid.Value })
                .collect()
        } else {
            Vec::new()
        };
    interface_rows(&interfaces)
        .iter()
        .map(|row| {
            let luid = unsafe { row.InterfaceLuid.Value };
            Interface {
                id: AdapterId::of(&braced(row.InterfaceGuid)),
                link: link(row, forwarding.contains(&luid)),
                medium: medium(row.PhysicalMediumType),
            }
        })
        .collect()
}

#[must_use]
pub fn packet_counts() -> Vec<(AdapterId, u64)> {
    let mut interfaces = Table::<MIB_IF_TABLE2>(ptr::null_mut());
    if !succeeded(unsafe { GetIfTable2(&raw mut interfaces.0) }) {
        return Vec::new();
    }
    interface_rows(&interfaces)
        .iter()
        .map(|row| {
            let packets = [
                row.InUcastPkts,
                row.InNUcastPkts,
                row.OutUcastPkts,
                row.OutNUcastPkts,
            ]
            .into_iter()
            .fold(0, u64::saturating_add);
            (AdapterId::of(&braced(row.InterfaceGuid)), packets)
        })
        .collect()
}

fn succeeded(status: NTSTATUS) -> bool {
    status.0 == NO_ERROR
}

fn link(row: &MIB_IF_ROW2, is_forwarding: bool) -> Link {
    if row.OperStatus != IfOperStatusUp {
        return Link::Disconnected;
    }
    let flags = unsafe {
        (&raw const row.InterfaceAndOperStatusFlags)
            .cast::<u8>()
            .read()
    };
    Link::Connected {
        is_hardware: flags & HARDWARE_INTERFACE != 0,
        is_forwarding,
    }
}

fn medium(physical: NDIS_PHYSICAL_MEDIUM) -> Medium {
    if physical == NdisPhysicalMedium802_3 {
        Medium::Ethernet
    } else if [
        NdisPhysicalMediumNative802_11,
        NdisPhysicalMediumWirelessLan,
    ]
    .contains(&physical)
    {
        Medium::WiFi
    } else {
        Medium::Other
    }
}

fn interface_rows(table: &Table<MIB_IF_TABLE2>) -> &[MIB_IF_ROW2] {
    let head = table.0;
    if head.is_null() {
        return &[];
    }
    let length = usize::try_from(unsafe { (*head).NumEntries }).unwrap_or(0);
    let first = unsafe { &raw const (*head).Table }.cast();
    unsafe { slice::from_raw_parts(first, length) }
}

fn ip_rows(table: &Table<MIB_IPINTERFACE_TABLE>) -> &[MIB_IPINTERFACE_ROW] {
    let head = table.0;
    if head.is_null() {
        return &[];
    }
    let length = usize::try_from(unsafe { (*head).NumEntries }).unwrap_or(0);
    let first = unsafe { &raw const (*head).Table }.cast();
    unsafe { slice::from_raw_parts(first, length) }
}

fn braced(guid: GUID) -> String {
    let [first, second, third, fourth, fifth, sixth, seventh, eighth] = guid.data4;
    format!(
        "{{{:08X}-{:04X}-{:04X}-{first:02X}{second:02X}-\
         {third:02X}{fourth:02X}{fifth:02X}{sixth:02X}{seventh:02X}{eighth:02X}}}",
        guid.data1, guid.data2, guid.data3
    )
}
