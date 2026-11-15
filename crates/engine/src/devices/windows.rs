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

use super::{Hotspot, NeighbourRow, NeighbourState, Neighbours, Reading};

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

struct Interface {
    name: String,
    luid: u64,
    hardware: Option<[u8; 6]>,
}

fn interfaces(adapter: &CaptureAdapter) -> Result<(Option<u64>, Vec<[u8; 6]>), Message> {
    let wanted = adapter.id().to_string();
    let mut luid = None;
    let mut own_hardware = Vec::new();
    for interface in addresses()? {
        if let Some(hardware) = interface.hardware
            && !own_hardware.contains(&hardware)
        {
            own_hardware.push(hardware);
        }
        if interface.name.eq_ignore_ascii_case(&wanted) {
            luid = Some(interface.luid);
        }
    }
    Ok((luid, own_hardware))
}

fn addresses() -> Result<Vec<Interface>, Message> {
    let buffer = adapter_list()?;
    Ok(listed(&buffer)
        .map(|adapter| Interface {
            name: unsafe { PSTR(adapter.AdapterName.cast()).to_string() }.unwrap_or_default(),
            luid: unsafe { adapter.Luid.Value },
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
        return Err(win32(first));
    }
    let length = usize::try_from(size)
        .map_err(|_| Message::new(io::Error::from(io::ErrorKind::OutOfMemory).to_string()))?;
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
        return Err(win32(status));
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

struct Table(*mut MIB_IPNET_TABLE2);

impl Drop for Table {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { FreeMibTable(self.0.cast_const().cast()) };
        }
    }
}

fn table(luid: u64) -> Result<Vec<NeighbourRow>, Message> {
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
        let Ok(index) = usize::try_from(index) else {
            continue;
        };
        let row: &MIB_IPNET_ROW2 = unsafe { &*first.add(index) };
        if unsafe { row.InterfaceLuid.Value } != luid {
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
        Err(win32(status.cast_unsigned()))
    }
}

fn ip_address(address: SOCKADDR_INET) -> Option<IpAddr> {
    match i32::from(unsafe { address.si_family }.0) {
        AF_INET => {
            let bits = unsafe { address.Ipv4.sin_addr.S_un.S_addr };
            Some(IpAddr::V4(Ipv4Addr::from_bits(u32::from_be(bits))))
        }
        AF_INET6 => {
            let bytes = unsafe { address.Ipv6.sin6_addr.u.Byte };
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

fn win32(status: u32) -> Message {
    let code = i32::try_from(status).unwrap_or(i32::MAX);
    Message::new(io::Error::from_raw_os_error(code).to_string())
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
    let hardware = parse_hardware(&mac_address.to_string_lossy())?;
    let mut addresses = Vec::new();
    if let Ok(names) = client.HostNames() {
        for name in names {
            for text in [name.DisplayName().ok(), name.CanonicalName().ok()] {
                let Some(found) =
                    text.and_then(|text| text.to_string_lossy().parse::<IpAddr>().ok())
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

fn parse_hardware(text: &str) -> Option<[u8; 6]> {
    let mut bytes = [0_u8; 6];
    let mut parts = text.split([':', '-']);
    for byte in &mut bytes {
        *byte = u8::from_str_radix(parts.next()?, 16).ok()?;
    }
    parts.next().is_none().then_some(bytes)
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

    use sniffer_bindings::{E_POINTER, ERROR_INVALID_PARAMETER, ERROR_NOT_FOUND, NO_ERROR};
    use sniffer_bindings::{
        NlnsDelay, NlnsIncomplete, NlnsMaximum, NlnsPermanent, NlnsProbe, NlnsReachable, NlnsStale,
        NlnsUnreachable, SOCKADDR_INET,
    };

    use super::{
        adapter_list, hotspot_of_profile_error, ip_address, listed, neighbour_status,
        parse_hardware, state_of,
    };
    use crate::adapter::{choose, internet_address, list};
    use crate::devices::Hotspot;
    use crate::devices::NeighbourState;
    use crate::devices::Neighbours;
    use crate::devices::windows::WindowsNeighbours;
    use crate::npcap::detect;

    #[test]
    fn reads_the_real_neighbour_table_once_with_npcap() {
        let loaded = detect().expect("Npcap loads");
        let adapters = list(&loaded).expect("the system lists its adapters");
        let adapter = choose(&adapters, internet_address()).expect("an adapter to the internet");
        let reading = WindowsNeighbours.read(&adapter);
        let rows = match reading.neighbour_table {
            Ok(rows) => rows,
            Err(problem) => panic!("the neighbour table reads: {}", problem.text()),
        };
        assert_ne!(rows, [], "the adapter has no neighbour");
        assert!(
            rows.iter().any(|row| row
                .addresses
                .first()
                .is_some_and(|address| adapter.network.has_address(*address))),
            "no neighbour is on the adapter's network"
        );
        assert!(
            reading
                .own_hardware
                .iter()
                .all(|hardware| *hardware != [0; 6])
        );
    }

    #[test]
    fn reads_each_neighbour_state_as_windows_defines_it() {
        assert_eq!(state_of(NlnsUnreachable), NeighbourState::Unreachable);
        assert_eq!(state_of(NlnsIncomplete), NeighbourState::Incomplete);
        for state in [
            NlnsProbe,
            NlnsDelay,
            NlnsStale,
            NlnsReachable,
            NlnsPermanent,
            NlnsMaximum,
        ] {
            assert_eq!(state_of(state), NeighbourState::Usable, "{state:?}");
        }
    }

    #[test]
    fn reads_an_ipv4_and_an_ipv6_neighbour_address() {
        let four = Ipv4Addr::new(192, 168, 137, 23);
        let six = "fd00::23".parse::<Ipv6Addr>().expect("an address");
        assert_eq!(
            ip_address(SOCKADDR_INET::from(SocketAddrV4::new(four, 0))),
            Some(IpAddr::V4(four))
        );
        assert_eq!(
            ip_address(SOCKADDR_INET::from(SocketAddrV6::new(six, 0, 0, 0))),
            Some(IpAddr::V6(six))
        );
    }

    #[test]
    fn reads_a_hardware_address_in_each_common_form() {
        assert_eq!(
            parse_hardware("A4:FC:77:01:02:03"),
            Some([0xa4, 0xfc, 0x77, 0x01, 0x02, 0x03])
        );
        assert_eq!(
            parse_hardware("a4-fc-77-01-02-03"),
            Some([0xa4, 0xfc, 0x77, 0x01, 0x02, 0x03])
        );
        for refused in [
            "A4:FC:77:01:02",
            "A4:FC:77:01:02:03:04",
            "A4:FC:77:01:02:GG",
            "A4:FC:77:01:02:03:",
        ] {
            assert_eq!(parse_hardware(refused), None, "{refused}");
        }
    }

    #[test]
    fn reads_a_missing_internet_profile_as_a_hotspot_that_is_not_running() {
        assert_eq!(
            hotspot_of_profile_error(&sniffer_bindings::Error::empty()),
            Hotspot::NotRunning
        );
        assert!(
            matches!(
                hotspot_of_profile_error(&sniffer_bindings::Error::from_hresult(E_POINTER)),
                Hotspot::Unreadable(_)
            ),
            "a real error stays unreadable"
        );
    }

    #[test]
    fn lists_adapters_without_the_address_lists_it_never_reads() {
        let buffer = adapter_list().expect("the system lists its adapters");
        let adapters = listed(&buffer).collect::<Vec<_>>();
        assert_ne!(adapters.len(), 0, "the system has no adapter");
        for adapter in adapters {
            assert!(adapter.FirstAnycastAddress.is_null());
            assert!(adapter.FirstMulticastAddress.is_null());
            assert!(adapter.FirstDnsServerAddress.is_null());
        }
    }

    #[test]
    fn reads_an_empty_neighbour_table_as_success_and_any_other_status_as_a_problem() {
        assert_eq!(neighbour_status(NO_ERROR), Ok(()));
        assert_eq!(neighbour_status(ERROR_NOT_FOUND), Ok(()));
        neighbour_status(ERROR_INVALID_PARAMETER).expect_err("a refused status is a problem");
    }
}
