use std::fmt::Display;
use std::fs;
use std::path::Path;

use etherparse::{Ipv4HeaderSlice, PacketBuilder, VlanId};

const CONSOLE: [u8; 4] = [192, 168, 137, 23];
const PLAYER: [u8; 4] = [81, 12, 40, 7];
const SERVER: [u8; 4] = [65, 54, 227, 120];
const CONSOLE_V6: [u8; 16] = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x17];
const PLAYER_V6: [u8; 16] = [
    0x20, 0x01, 0x48, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x07,
];
const MULTICAST_V6: [u8; 16] = [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xfb];
const ALL_ROUTERS_V6: [u8; 16] = [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02];
const ETHERNET_BYTES: usize = 14;
const IP_HEADER_BYTES: usize = 20;

fn fail(error: impl Display) -> ! {
    eprintln!("the seed frame could not be built: {error}");
    std::process::exit(1)
}

fn finish(frame: Vec<u8>, written: Result<(), impl Display>) -> Vec<u8> {
    match written {
        Ok(()) => frame,
        Err(error) => fail(error),
    }
}

fn ethernet_udp(
    source: [u8; 4],
    destination: [u8; 4],
    ports: (u16, u16),
    payload: usize,
) -> Vec<u8> {
    let mut frame = Vec::new();
    let written = PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2])
        .ipv4(source, destination, 64)
        .udp(ports.0, ports.1)
        .write(&mut frame, &vec![0; payload]);
    finish(frame, written)
}

fn raw_udp(source: [u8; 4], destination: [u8; 4], ports: (u16, u16), payload: usize) -> Vec<u8> {
    let mut packet = Vec::new();
    let written = PacketBuilder::ipv4(source, destination, 64)
        .udp(ports.0, ports.1)
        .write(&mut packet, &vec![0; payload]);
    finish(packet, written)
}

fn vlan_udp(source: [u8; 4], destination: [u8; 4], ports: (u16, u16), payload: usize) -> Vec<u8> {
    let mut frame = Vec::new();
    let written = match VlanId::try_new(5) {
        Ok(identifier) => PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2])
            .single_vlan(identifier)
            .ipv4(source, destination, 64)
            .udp(ports.0, ports.1)
            .write(&mut frame, &vec![0; payload]),
        Err(error) => fail(error),
    };
    finish(frame, written)
}

fn ethernet_ipv6_udp(
    source: [u8; 16],
    destination: [u8; 16],
    ports: (u16, u16),
    payload: usize,
) -> Vec<u8> {
    let mut frame = Vec::new();
    let written = PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2])
        .ipv6(source, destination, 64)
        .udp(ports.0, ports.1)
        .write(&mut frame, &vec![0; payload]);
    finish(frame, written)
}

fn raw_ipv6_udp(
    source: [u8; 16],
    destination: [u8; 16],
    ports: (u16, u16),
    payload: usize,
) -> Vec<u8> {
    let mut packet = Vec::new();
    let written = PacketBuilder::ipv6(source, destination, 64)
        .udp(ports.0, ports.1)
        .write(&mut packet, &vec![0; payload]);
    finish(packet, written)
}

fn length(value: usize) -> u16 {
    match u16::try_from(value) {
        Ok(length) => length,
        Err(error) => fail(error),
    }
}

fn ipv6_hop_by_hop(
    source: [u8; 16],
    destination: [u8; 16],
    ports: (u16, u16),
    payload: usize,
) -> Vec<u8> {
    let payload_length = 8 + 8 + payload;
    let mut frame = vec![
        2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x86, 0xdd, 0x60, 0, 0, 0,
    ];
    frame.extend_from_slice(&length(payload_length).to_be_bytes());
    frame.extend_from_slice(&[0, 64]);
    frame.extend_from_slice(&source);
    frame.extend_from_slice(&destination);
    frame.extend_from_slice(&[17, 0, 0, 0, 0, 0, 0, 0]);
    frame.extend_from_slice(&ports.0.to_be_bytes());
    frame.extend_from_slice(&ports.1.to_be_bytes());
    frame.extend_from_slice(&length(8 + payload).to_be_bytes());
    frame.extend_from_slice(&[0, 0]);
    frame.resize(frame.len() + payload, 0);
    frame
}

fn tcp(source: [u8; 4], destination: [u8; 4], ports: (u16, u16)) -> Vec<u8> {
    let mut frame = Vec::new();
    let written = PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2])
        .ipv4(source, destination, 64)
        .tcp(ports.0, ports.1, 1, 64_240)
        .write(&mut frame, &[0; 10]);
    finish(frame, written)
}

fn fragment(whole: &[u8], offset_in_eight_bytes: u16, has_more: bool, kept: usize) -> Vec<u8> {
    let ip_bytes = IP_HEADER_BYTES + kept;
    let mut frame = match whole.get(..ETHERNET_BYTES + ip_bytes) {
        Some(frame) => frame.to_vec(),
        None => fail("the fragment is longer than the frame"),
    };
    let flags = if has_more { 0x2000 } else { 0 };
    match frame.get_mut(16..18) {
        Some(total_length) => total_length.copy_from_slice(&length(ip_bytes).to_be_bytes()),
        None => fail("the fragment has no total length"),
    }
    match frame.get_mut(20..22) {
        Some(fragment_offset) => {
            fragment_offset.copy_from_slice(&(flags | offset_in_eight_bytes).to_be_bytes());
        }
        None => fail("the fragment has no offset"),
    }
    let header = match Ipv4HeaderSlice::from_slice(&frame[ETHERNET_BYTES..]) {
        Ok(header) => header.to_header(),
        Err(error) => fail(error),
    };
    match frame.get_mut(24..26) {
        Some(checksum) => checksum.copy_from_slice(&header.calc_header_checksum().to_be_bytes()),
        None => fail("the fragment has no checksum"),
    }
    frame
}

fn teredo_address(server: [u8; 4], client: [u8; 4], port: u16) -> [u8; 16] {
    let mut address = [0; 16];
    address[..4].copy_from_slice(&[0x20, 0x01, 0, 0]);
    address[4..8].copy_from_slice(&server);
    address[8..10].copy_from_slice(&0x8000_u16.to_be_bytes());
    address[10..12].copy_from_slice(&(port ^ u16::MAX).to_be_bytes());
    address[12..].copy_from_slice(&(u32::from_be_bytes(client) ^ u32::MAX).to_be_bytes());
    address
}

fn teredo(source: [u8; 4], destination: [u8; 4], ports: (u16, u16), payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::new();
    let written = PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2])
        .ipv4(source, destination, 64)
        .udp(ports.0, ports.1)
        .write(&mut frame, payload);
    finish(frame, written)
}

fn teredo_tunnel(inner: &[u8]) -> Vec<u8> {
    let mut packet = Vec::new();
    let written = PacketBuilder::ipv6(
        teredo_address(SERVER, CONSOLE, 50_000),
        teredo_address(SERVER, PLAYER, 40_000),
        64,
    )
    .udp(6672, 6672)
    .write(&mut packet, inner);
    finish(packet, written)
}

fn seeds() -> Vec<(&'static str, Vec<u8>)> {
    let whole = ethernet_udp(CONSOLE, PLAYER, (6672, 6672), 3000);
    let inner = teredo_tunnel(&[0; 16]);
    let solicitation = {
        let mut packet = Vec::new();
        let written = PacketBuilder::ipv6(CONSOLE_V6, ALL_ROUTERS_V6, 255)
            .icmpv6_raw(133, 0, [0; 4])
            .write(&mut packet, &[]);
        finish(packet, written)
    };
    vec![
        (
            "ipv4_udp_from_console",
            ethernet_udp(CONSOLE, PLAYER, (6672, 6672), 100),
        ),
        (
            "ipv4_udp_from_player",
            ethernet_udp(PLAYER, CONSOLE, (61_455, 6672), 20),
        ),
        (
            "ipv4_udp_domain_name",
            ethernet_udp(CONSOLE, [1, 1, 1, 1], (60_795, 53), 29),
        ),
        (
            "ipv4_udp_network_time",
            ethernet_udp(CONSOLE, [51, 137, 137, 111], (49_381, 123), 48),
        ),
        ("ipv4_raw_udp", raw_udp(CONSOLE, PLAYER, (6672, 6672), 20)),
        (
            "ipv4_vlan_udp",
            vlan_udp(CONSOLE, PLAYER, (6672, 6672), 100),
        ),
        ("ipv4_first_fragment", fragment(&whole, 0, true, 1480)),
        ("ipv4_middle_fragment", fragment(&whole, 185, true, 1480)),
        ("ipv4_last_fragment", fragment(&whole, 370, false, 48)),
        ("ipv4_tcp", tcp(CONSOLE, PLAYER, (50_000, 443))),
        (
            "ipv6_udp_from_console",
            ethernet_ipv6_udp(CONSOLE_V6, PLAYER_V6, (50_000, 6672), 10),
        ),
        (
            "ipv6_udp_from_player",
            ethernet_ipv6_udp(PLAYER_V6, CONSOLE_V6, (6672, 50_001), 20),
        ),
        (
            "ipv6_udp_multicast",
            ethernet_ipv6_udp(CONSOLE_V6, MULTICAST_V6, (5353, 5353), 10),
        ),
        (
            "ipv6_raw_udp",
            raw_ipv6_udp(CONSOLE_V6, PLAYER_V6, (6672, 6672), 20),
        ),
        (
            "ipv6_hop_by_hop",
            ipv6_hop_by_hop(CONSOLE_V6, PLAYER_V6, (6672, 6672), 20),
        ),
        (
            "teredo_from_console",
            teredo(CONSOLE, SERVER, (50_000, 3544), &inner),
        ),
        (
            "teredo_from_server",
            teredo(SERVER, CONSOLE, (3544, 50_001), &inner),
        ),
        (
            "teredo_opaque",
            teredo(PLAYER, CONSOLE, (3544, 3074), &[0xff; 100]),
        ),
        (
            "teredo_router_solicitation",
            teredo(CONSOLE, SERVER, (50_000, 3544), &solicitation),
        ),
        ("truncated", whole[..20].to_vec()),
        (
            "unknown_ethertype",
            vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x12, 0x34, 0, 0],
        ),
        ("empty", Vec::new()),
    ]
}

fn main() {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("corpus/datagram");
    if let Err(error) = fs::create_dir_all(&directory) {
        fail(error);
    }
    for (name, bytes) in seeds() {
        let path = directory.join(name);
        if let Err(error) = fs::write(&path, &bytes) {
            fail(error);
        }
        println!("{} {} bytes", path.display(), bytes.len());
    }
}
