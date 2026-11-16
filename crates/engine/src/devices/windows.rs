#[cfg(test)]
mod tests;

use std::io;
use std::iter;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr;

use sniffer_bindings::Error;
use sniffer_bindings::NetworkInformation;
use sniffer_bindings::as_u16;
use sniffer_bindings::{
    ADDRESS_FAMILY, ERROR_BUFFER_OVERFLOW, ERROR_NOT_FOUND, NO_ERROR, PSTR, RPC_E_CHANGED_MODE,
};
use sniffer_bindings::{
    AF_INET, AF_INET6, AF_UNSPEC, NL_NEIGHBOR_STATE, NlnsIncomplete, NlnsUnreachable, SOCKADDR_INET,
};
use sniffer_bindings::{
    FreeMibTable, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
    GetAdaptersAddresses, GetIpNetTable2, IP_ADAPTER_ADDRESSES_LH, MIB_IPNET_ROW2,
    MIB_IPNET_TABLE2,
};
use sniffer_bindings::{
    NetworkOperatorTetheringClient, NetworkOperatorTetheringManager, TetheringOperationalState,
};
use sniffer_bindings::{RO_INIT_MULTITHREADED, RoInitialize, RoUninitialize};

use crate::adapter::CaptureAdapter;
use crate::message::Message;
use crate::text::HardwareAddress;

use super::{Hotspot, NeighbourRow, NeighbourState, Neighbours, Reading};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct WindowsNeighbours;

impl Neighbours for WindowsNeighbours {
    fn read(&self, adapter: &CaptureAdapter) -> Reading {
        let (neighbour_table, own_hardware) = match interfaces(adapter) {
            Ok((luid, own_hardware)) => {
                let table = luid.map_or_else(|| Ok(Vec::new()), table);
                (table, own_hardware)
            }
            Err(problem) => (Err(problem), Vec::new()),
        };
        Reading {
            neighbour_table,
            hotspot: hotspot(),
            own_hardware,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct InterfaceLuid(u64);

struct Interface {
    name: Option<String>,
    luid: InterfaceLuid,
    hardware: Option<[u8; 6]>,
}

struct Table(*mut MIB_IPNET_TABLE2);

impl Drop for Table {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { FreeMibTable(self.0.cast_const().cast()) };
        }
    }
}

fn interfaces(adapter: &CaptureAdapter) -> Result<(Option<InterfaceLuid>, Vec<[u8; 6]>), Message> {
    let wanted = adapter.id().to_string();
    let mut luid = None;
    let mut own_hardware = Vec::new();
    for interface in addresses()? {
        if let Some(hardware) = interface.hardware
            && !own_hardware.contains(&hardware)
        {
            own_hardware.push(hardware);
        }
        if interface
            .name
            .is_some_and(|name| name.eq_ignore_ascii_case(&wanted))
        {
            luid = Some(interface.luid);
        }
    }
    Ok((luid, own_hardware))
}

fn addresses() -> Result<Vec<Interface>, Message> {
    let buffer = adapter_list()?;
    Ok(listed(&buffer)
        .map(|adapter| Interface {
            name: unsafe { PSTR(adapter.AdapterName.cast()).to_string() }.ok(),
            luid: InterfaceLuid(unsafe { adapter.Luid.Value }),
            hardware: hardware_of(adapter),
        })
        .collect())
}

fn adapter_list() -> Result<Vec<u64>, Message> {
    let flags = (GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER)
        .cast_unsigned();
    let mut size = 0;
    let first = unsafe {
        GetAdaptersAddresses(AF_UNSPEC.cast_unsigned(), flags, None, None, &raw mut size)
    };
    if first != ERROR_BUFFER_OVERFLOW.cast_unsigned() {
        return Err(Message::of_system_error(first));
    }
    let length = usize::try_from(size)
        .ok()
        .ok_or_else(|| Message::new(io::Error::from(io::ErrorKind::OutOfMemory).to_string()))?;
    let mut buffer = vec![0_u64; length.div_ceil(size_of::<u64>())];
    let mut written = size;
    let status = unsafe {
        GetAdaptersAddresses(
            AF_UNSPEC.cast_unsigned(),
            flags,
            None,
            Some(buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>()),
            &raw mut written,
        )
    };
    if status != NO_ERROR.cast_unsigned() {
        return Err(Message::of_system_error(status));
    }
    Ok(buffer)
}

fn listed(buffer: &[u64]) -> impl Iterator<Item = &IP_ADAPTER_ADDRESSES_LH> {
    let head = buffer.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    iter::successors(unsafe { head.as_ref() }, |adapter| unsafe {
        adapter.Next.cast_const().as_ref()
    })
}

fn hardware_of(adapter: &IP_ADAPTER_ADDRESSES_LH) -> Option<[u8; 6]> {
    (adapter.PhysicalAddressLength == 6)
        .then(|| six(&adapter.PhysicalAddress))
        .flatten()
}

fn six(bytes: &[u8]) -> Option<[u8; 6]> {
    bytes.first_chunk::<6>().copied()
}

fn table(luid: InterfaceLuid) -> Result<Vec<NeighbourRow>, Message> {
    let mut found: *mut MIB_IPNET_TABLE2 = ptr::null_mut();
    neighbour_status(
        unsafe { GetIpNetTable2(ADDRESS_FAMILY(as_u16::AF_UNSPEC), &raw mut found) }.0,
    )?;
    let allocation = Table(found);
    let Some(head) = ptr::NonNull::new(allocation.0) else {
        return Ok(Vec::new());
    };
    let count = unsafe { head.as_ref().NumEntries };
    let first = unsafe { head.as_ref().Table.as_ptr() };
    let mut rows = Vec::new();
    for index in 0..count {
        let Ok(usize_index) = usize::try_from(index) else {
            continue;
        };
        let row_pointer = unsafe { first.add(usize_index) };
        let row: &MIB_IPNET_ROW2 = unsafe { &*row_pointer };
        if InterfaceLuid(unsafe { row.InterfaceLuid.Value }) != luid {
            continue;
        }
        let Some(hardware) = six(&row.PhysicalAddress) else {
            continue;
        };
        let Some(address) = ip_address(row.Address) else {
            continue;
        };
        rows.push(NeighbourRow {
            hardware,
            addresses: vec![address],
            state: state_of(row.State),
        });
    }
    Ok(rows)
}

fn neighbour_status(status: i32) -> Result<(), Message> {
    if status == NO_ERROR || status == ERROR_NOT_FOUND {
        Ok(())
    } else {
        Err(Message::of_system_error(status.cast_unsigned()))
    }
}

fn ip_address(address: SOCKADDR_INET) -> Option<IpAddr> {
    match i32::from(unsafe { address.si_family }.0) {
        AF_INET => {
            let ipv4 = unsafe { address.Ipv4 };
            let bits = unsafe { ipv4.sin_addr.S_un.S_addr };
            Some(IpAddr::V4(Ipv4Addr::from_bits(u32::from_be(bits))))
        }
        AF_INET6 => {
            let ipv6 = unsafe { address.Ipv6 };
            let bytes = unsafe { ipv6.sin6_addr.u.Byte };
            Some(IpAddr::V6(Ipv6Addr::from(bytes)))
        }
        _ => None,
    }
}

fn state_of(state: NL_NEIGHBOR_STATE) -> NeighbourState {
    if state == NlnsUnreachable {
        NeighbourState::Unreachable
    } else if state == NlnsIncomplete {
        NeighbourState::Incomplete
    } else {
        NeighbourState::Usable
    }
}

fn hotspot() -> Hotspot {
    let is_initialized = match unsafe { RoInitialize(RO_INIT_MULTITHREADED) }.ok() {
        Ok(()) => true,
        Err(error) if error.code() == RPC_E_CHANGED_MODE => false,
        Err(error) => return Hotspot::Unreadable(Message::new(error.to_string())),
    };
    let found = clients();
    if is_initialized {
        unsafe { RoUninitialize() };
    }
    found
}

fn hotspot_of_profile_error(error: &Error) -> Hotspot {
    if *error == Error::empty() {
        Hotspot::NotRunning
    } else {
        Hotspot::Unreadable(Message::new(error.to_string()))
    }
}

fn clients() -> Hotspot {
    let profile = match NetworkInformation::GetInternetConnectionProfile() {
        Ok(profile) => profile,
        Err(error) => return hotspot_of_profile_error(&error),
    };
    let manager = match NetworkOperatorTetheringManager::CreateFromConnectionProfile(&profile) {
        Ok(manager) => manager,
        Err(error) => return Hotspot::Unreadable(Message::new(error.to_string())),
    };
    match manager.TetheringOperationalState() {
        Ok(state) if state == TetheringOperationalState::On => {}
        Ok(_) => return Hotspot::NotRunning,
        Err(error) => return Hotspot::Unreadable(Message::new(error.to_string())),
    }
    match manager.GetTetheringClients() {
        Ok(list) => Hotspot::Clients(
            list.into_iter()
                .filter_map(|client| named_client(&client))
                .collect(),
        ),
        Err(error) => Hotspot::Unreadable(Message::new(error.to_string())),
    }
}

fn named_client(client: &NetworkOperatorTetheringClient) -> Option<NeighbourRow> {
    let mac_address = client.MacAddress().ok()?;
    let hardware = HardwareAddress::parse(&mac_address.to_string_lossy())?.0;
    let mut addresses = Vec::new();
    if let Ok(names) = client.HostNames() {
        for name in names {
            for text in [name.DisplayName().ok(), name.CanonicalName().ok()] {
                let Some(found) =
                    text.and_then(|name_text| name_text.to_string_lossy().parse::<IpAddr>().ok())
                else {
                    continue;
                };
                if !addresses.contains(&found) {
                    addresses.push(found);
                }
            }
        }
    }
    Some(NeighbourRow {
        hardware,
        addresses,
        state: NeighbourState::Usable,
    })
}
