use std::io;
use std::mem::{offset_of, size_of};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use sniffer_bindings::{
    AF_INET, AF_INET6, CloseHandle, CreateToolhelp32Snapshot, ERROR_INSUFFICIENT_BUFFER,
    GetExtendedUdpTable, HANDLE, INVALID_HANDLE_VALUE, MIB_UDP6ROW_OWNER_PID,
    MIB_UDP6TABLE_OWNER_PID, MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID, NO_ERROR,
    PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS, UDP_TABLE_OWNER_PID,
};

use crate::message::Message;

use super::{Endpoint, Process, ProcessName, Reading};

pub fn read() -> Result<Reading, Message> {
    let processes = processes()?;
    let mut endpoints = rows(
        &udp_table(AF_INET.cast_unsigned())?,
        offset_of!(MIB_UDPTABLE_OWNER_PID, table),
        |row: MIB_UDPROW_OWNER_PID| Endpoint {
            address: IpAddr::V4(Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes())),
            port: port(row.dwLocalPort),
            process: row.dwOwningPid,
        },
    );
    endpoints.extend(rows(
        &udp_table(AF_INET6.cast_unsigned())?,
        offset_of!(MIB_UDP6TABLE_OWNER_PID, table),
        |row: MIB_UDP6ROW_OWNER_PID| Endpoint {
            address: IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr)),
            port: port(row.dwLocalPort),
            process: row.dwOwningPid,
        },
    ));
    Ok(Reading {
        processes,
        endpoints,
    })
}

fn port(local_port: u32) -> u16 {
    let [high, low, ..] = local_port.to_ne_bytes();
    u16::from_be_bytes([high, low])
}

fn udp_table(family: u32) -> Result<Vec<u8>, Message> {
    let mut buffer: Vec<u8> = Vec::new();
    loop {
        let mut size = u32::try_from(buffer.len()).unwrap_or(u32::MAX);
        let table = (!buffer.is_empty()).then(|| buffer.as_mut_ptr().cast());
        let status = unsafe {
            GetExtendedUdpTable(table, &raw mut size, false, family, UDP_TABLE_OWNER_PID, 0)
        };
        if status == NO_ERROR.cast_unsigned() {
            return Ok(buffer);
        }
        if status != ERROR_INSUFFICIENT_BUFFER.cast_unsigned() {
            return Err(Message::of_system_error(status));
        }
        let length = usize::try_from(size)
            .ok()
            .ok_or_else(|| Message::new(io::Error::from(io::ErrorKind::OutOfMemory).to_string()))?;
        buffer = vec![0; length];
    }
}

fn rows<Row>(table: &[u8], first: usize, endpoint: impl Fn(Row) -> Endpoint) -> Vec<Endpoint>
where
    Row: Copy,
{
    let count = table
        .first_chunk::<{ size_of::<u32>() }>()
        .map_or(0, |count| u32::from_ne_bytes(*count));
    let usize_count = usize::try_from(count).unwrap_or(usize::MAX);
    table
        .get(first..)
        .unwrap_or_default()
        .chunks_exact(size_of::<Row>())
        .take(usize_count)
        .map(|bytes| endpoint(unsafe { bytes.as_ptr().cast::<Row>().read_unaligned() }))
        .collect()
}

struct Snapshot(HANDLE);

impl Drop for Snapshot {
    fn drop(&mut self) {
        let _ignored = unsafe { CloseHandle(self.0) };
    }
}

fn processes() -> Result<Vec<Process>, Message> {
    let handle = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS.cast_unsigned(), 0) };
    if handle == INVALID_HANDLE_VALUE {
        return Err(Message::new(io::Error::last_os_error().to_string()));
    }
    let snapshot = Snapshot(handle);
    let mut entry = PROCESSENTRY32W {
        dwSize: u32::try_from(size_of::<PROCESSENTRY32W>()).unwrap_or(u32::MAX),
        ..PROCESSENTRY32W::default()
    };
    let mut processes = Vec::new();
    let mut found = unsafe { Process32FirstW(snapshot.0, &raw mut entry) };
    while found.as_bool() {
        let length = entry
            .szExeFile
            .iter()
            .position(|unit| *unit == 0)
            .unwrap_or(entry.szExeFile.len());
        let name = entry
            .szExeFile
            .get(..length)
            .map(String::from_utf16_lossy)
            .and_then(|name| ProcessName::new(&name));
        if let Some(process_name) = name {
            processes.push(Process {
                id: entry.th32ProcessID,
                name: process_name,
            });
        }
        found = unsafe { Process32NextW(snapshot.0, &raw mut entry) };
    }
    Ok(processes)
}

#[cfg(test)]
mod tests {
    use std::env;
    use std::net::{IpAddr, Ipv4Addr, UdpSocket};
    use std::process;

    use super::{port, read};
    use crate::processes::{PortOwners, ProcessName};

    #[test]
    fn reads_the_port_in_network_order_from_the_low_bytes() {
        assert_eq!(port(u32::from_ne_bytes([0x0b, 0xb8, 0xff, 0xff])), 3_000);
    }

    #[test]
    fn names_this_test_process_as_the_owner_of_a_socket_it_binds() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a socket on loopback");
        let bound = socket.local_addr().expect("the bound address").port();
        let reading = read().expect("Windows lists the UDP endpoints");
        let this = process::id();
        let own = reading
            .processes
            .iter()
            .find(|process| process.id == this)
            .map(|process| process.name.clone())
            .expect("the snapshot lists this process");
        let executable = env::current_exe().expect("the path of this test program");
        let file_name = executable
            .file_name()
            .and_then(|name| name.to_str())
            .expect("the test program has a file name");
        assert!(own.as_str().eq_ignore_ascii_case(file_name), "{own:?}");
        let owners = PortOwners::of(reading);
        assert_eq!(
            owners.owner(IpAddr::V4(Ipv4Addr::LOCALHOST), bound),
            Some(&own)
        );
        assert!(owners.is_running(&own));
        let stem = own.as_str().trim_end_matches(".exe");
        assert!(owners.is_running(&ProcessName::new(stem).expect("a stem")));
    }
}
