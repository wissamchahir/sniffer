use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, SystemTime};

use crate::test_support::after_epoch;
use crate::test_support::fixed;
use etherparse::{
    IpDscp, IpEcn, IpHeaders, Ipv4Extensions, Ipv4Header, Ipv6Extensions, Ipv6Header,
    PacketBuilder, PacketBuilderStep, TcpHeader, VlanId,
};
use proptest::option;
use proptest::prelude::*;

use super::{
    AddressReading, Datagram, Direction, Fragmentation, FrameReading, Header, LinkLayer, Ports,
    Syn, Unread,
};
use crate::VariantArray as _;
use crate::block::Subnet;
use crate::libpcap;
use crate::location::Locations;
use crate::special::{self, Registry};

const NOT_GLOBALLY_REACHABLE: [(u32, u32); 8] = [
    (0x0A00_0000, 8),
    (0x6440_0000, 10),
    (0x7F00_0000, 8),
    (0xA9FE_0000, 16),
    (0xAC10_0000, 12),
    (0xC0A8_0000, 16),
    (0xE000_0000, 4),
    (0xF000_0000, 4),
];

const CONSOLE: [u8; 4] = [192, 168, 137, 23];
const PLAYER: [u8; 4] = [81, 12, 40, 7];

pub(crate) const CONSOLE_V6: [u8; 16] = [0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x17];
const THIS_COMPUTER_V6: [u8; 16] = [0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01];
pub(crate) const PLAYER_V6: [u8; 16] = [
    0x20, 0x01, 0x48, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x07,
];

const SERVER: [u8; 4] = [65, 54, 227, 120];

const EXPEDITED_FORWARDING: u8 = 46;

const ETHERNET_BYTES: usize = 14;
const IP_HEADER_BYTES: usize = 20;

#[derive(Clone, Copy, Debug)]
pub(crate) enum Piece {
    Whole,
    First,
    Later,
}

#[derive(Clone, Debug)]
pub(crate) struct DatagramSpecification {
    pub(crate) source: Ipv4Addr,
    pub(crate) destination: Ipv4Addr,
    pub(crate) ports: (u16, u16),
    pub(crate) payload: usize,
    pub(crate) trailing: usize,
    pub(crate) has_tag: bool,
    pub(crate) piece: Piece,
}

fn address(local: Ipv4Addr) -> impl Strategy<Value = Ipv4Addr> {
    let local_network = local.to_bits() & 0xFFFF_FF00;
    prop_oneof![
        3 => any::<u8>().prop_map(move |host| Ipv4Addr::from(local_network | u32::from(host))),
        3 => any::<u32>().prop_map(Ipv4Addr::from),
        1 => any::<u16>().prop_map(|host| Ipv4Addr::from(0x0a00_0000 | u32::from(host))),
        1 => Just(Ipv4Addr::BROADCAST),
    ]
}

pub(crate) fn datagram_specification(
    local: Ipv4Addr,
) -> impl Strategy<Value = DatagramSpecification> {
    (
        (address(local), address(local)),
        prop_oneof![1 => Just(53_u16), 1 => Just(123), 6 => any::<u16>()],
        any::<u16>(),
        0_usize..1600,
        0_usize..16,
        prop::bool::weighted(0.2),
        prop_oneof![
            3 => Just(Piece::Whole),
            2 => Just(Piece::First),
            1 => Just(Piece::Later)
        ],
    )
        .prop_map(
            |((source, destination), port, other_port, payload, trailing, has_tag, piece)| {
                DatagramSpecification {
                    source,
                    destination,
                    ports: if payload % 2 == 0 {
                        (port, other_port)
                    } else {
                        (other_port, port)
                    },
                    payload,
                    trailing,
                    has_tag,
                    piece,
                }
            },
        )
}

pub(crate) fn frame_of(datagram_specification: &DatagramSpecification) -> Vec<u8> {
    let ethernet = PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2]);
    let mut frame = Vec::new();
    let payload = vec![0; datagram_specification.payload];
    let written = if datagram_specification.has_tag {
        ethernet
            .single_vlan(VlanId::try_new(5).expect("a VLAN identifier"))
            .ipv4(
                datagram_specification.source.octets(),
                datagram_specification.destination.octets(),
                64,
            )
            .udp(
                datagram_specification.ports.0,
                datagram_specification.ports.1,
            )
            .write(&mut frame, &payload)
    } else {
        ethernet
            .ipv4(
                datagram_specification.source.octets(),
                datagram_specification.destination.octets(),
                64,
            )
            .udp(
                datagram_specification.ports.0,
                datagram_specification.ports.1,
            )
            .write(&mut frame, &payload)
    };
    written.expect("the frame is built");
    match (datagram_specification.piece, datagram_specification.has_tag) {
        (_, true) => frame,
        (Piece::Whole, false) => with_trailing_bytes(frame, datagram_specification.trailing),
        (Piece::First, false) => fragment(
            &frame,
            0,
            true,
            (datagram_specification.payload / 2).saturating_add(8),
        ),
        (Piece::Later, false) => fragment(&frame, 1, false, datagram_specification.payload / 2),
    }
}

fn with_trailing_bytes(mut frame: Vec<u8>, trailing: usize) -> Vec<u8> {
    frame.resize(frame.len().saturating_add(trailing), 0);
    let ip_bytes = u16::try_from(frame.len().saturating_sub(ETHERNET_BYTES)).expect("a length");
    frame[16..18].copy_from_slice(&ip_bytes.to_be_bytes());
    frame[24..26].fill(0);
    let header_checksum = etherparse::Ipv4HeaderSlice::from_slice(&frame[ETHERNET_BYTES..])
        .expect("a header")
        .to_header()
        .calc_header_checksum();
    frame[24..26].copy_from_slice(&header_checksum.to_be_bytes());
    frame
}

pub(crate) fn expected(
    datagram_specification: &DatagramSpecification,
    network: Subnet,
) -> Option<(IpAddr, Direction, u16)> {
    let bytes = match (datagram_specification.piece, datagram_specification.has_tag) {
        (_, true) | (Piece::Later, false) => return None,
        (Piece::Whole, false) => datagram_specification
            .payload
            .saturating_add(datagram_specification.trailing)
            .saturating_add(28),
        (Piece::First, false) => (datagram_specification.payload / 2).saturating_add(28),
    };
    if [
        datagram_specification.ports.0,
        datagram_specification.ports.1,
    ]
    .iter()
    .any(|port| [53, 123].contains(port))
    {
        return None;
    }
    let (remote, direction) = match (
        network.has_address(datagram_specification.source),
        network.has_address(datagram_specification.destination),
    ) {
        (true, false) => (datagram_specification.destination, Direction::Sent),
        (false, true) => (datagram_specification.source, Direction::Received),
        (true, true) | (false, false) => return None,
    };
    special::is_public(remote).then(|| {
        (
            IpAddr::V4(remote),
            direction,
            u16::try_from(bytes).expect("a frame under 64 KiB"),
        )
    })
}

proptest! {
    #![proptest_config(fixed(256))]

    #[test]
    fn finds_no_public_address_in_a_block_the_rfcs_keep_off_the_internet(
        block in prop::sample::select(NOT_GLOBALLY_REACHABLE.to_vec()),
        host in any::<u32>(),
    ) {
        let (first, prefix_length) = block;
        let address = Ipv4Addr::from(first | (host >> prefix_length));
        prop_assert!(!special::is_public(address));
    }

    #[test]
    fn locates_any_address_with_a_two_letter_country_or_none(address in any::<u32>()) {
        let locations = Locations::built_in();
        let location = locations.locate(Ipv4Addr::from(address));
        prop_assert!(location.country.is_none_or(|country| country.code.len() == 2
            && country.code.bytes().all(|letter| letter.is_ascii_uppercase())));
    }
}

proptest! {
    #![proptest_config(fixed(256))]

    #[test]
    fn reads_every_generated_frame_as_the_model_says(datagram_specification in datagram_specification(Ipv4Addr::from(CONSOLE))) {
        let special = Registry::built_in();
        let read = read_datagram(&frame_of(&datagram_specification), LinkLayer::Ethernet, network(), time(), &special)
            .map(|datagram| (datagram.remote, datagram.direction, datagram.bytes));
        prop_assert_eq!(read, expected(&datagram_specification, network()));
    }

    #[test]
    fn reads_any_change_to_a_frame_without_panicking(
        datagram_specification in datagram_specification(Ipv4Addr::from(CONSOLE)),
        changes in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 0..4),
        kept in option::of(any::<prop::sample::Index>()),
        is_ethernet in any::<bool>(),
        first in any::<u32>(),
        prefix_length in 0_u8..=32,
    ) {
        let mut frame = frame_of(&datagram_specification);
        for (place, byte) in changes {
            let frame_index = place.index(frame.len());
            frame[frame_index] = byte;
        }
        if let Some(present_kept) = kept {
            frame.truncate(present_kept.index(frame.len().saturating_add(1)));
        }
        let link = if is_ethernet { LinkLayer::Ethernet } else { LinkLayer::Ip };
        let network = Subnet::new(Ipv4Addr::from(first), prefix_length).expect("a block");
        let special = Registry::built_in();
        let read = read_datagram(&frame, link, network, time(), &special);
        prop_assert!(read.is_none_or(|datagram| datagram.bytes >= 28 && special::is_public(datagram.remote)));
        let raw = read_datagram(frame.get(14..).unwrap_or_default(), LinkLayer::Ip, network, time(), &special);
        prop_assert!(raw.is_none_or(|datagram| network.has_address(datagram.local)));
    }
}

fn hostile_frame_seeds() -> Vec<Vec<u8>> {
    let console = teredo_address(SERVER, CONSOLE, 50_000);
    let player = teredo_address(SERVER, PLAYER, 40_000);
    vec![
        ipv6_udp(CONSOLE_V6, PLAYER_V6, (50_000, 6672), 24),
        ipv6_udp(PLAYER_V6, CONSOLE_V6, (6672, 50_000), 24),
        teredo(
            CONSOLE,
            SERVER,
            (50_000, 3544),
            &ipv6_packet(console, player, (6672, 6672), 16),
        ),
        teredo(
            PLAYER,
            CONSOLE,
            (3544, 50_000),
            &ipv6_packet(player, console, (6672, 6672), 16),
        ),
    ]
}

proptest! {
    #![proptest_config(fixed(1024))]

    #[test]
    fn reads_arbitrary_bytes_as_either_link_without_panicking(
        frame in prop::collection::vec(any::<u8>(), 0..2048),
    ) {
        let special = Registry::built_in();
        for &link in LinkLayer::VARIANTS {
            let reading = FrameReading::of(&frame, link, network(), time(), &special);
            prop_assert!(names_only_a_public_remote(reading));
        }
    }

    #[test]
    fn reads_a_mangled_ipv6_or_teredo_frame_without_panicking(
        seed in 0_usize..4,
        changes in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 0..8),
        kept in option::of(any::<prop::sample::Index>()),
        is_ethernet in any::<bool>(),
    ) {
        let mut frame = hostile_frame_seeds().swap_remove(seed);
        for (place, byte) in changes {
            let place_index = place.index(frame.len());
            frame[place_index] = byte;
        }
        if let Some(kept_index) = kept {
            frame.truncate(kept_index.index(frame.len().saturating_add(1)));
        }
        let link = if is_ethernet { LinkLayer::Ethernet } else { LinkLayer::Ip };
        let special = Registry::built_in();
        let reading = FrameReading::of(&frame, link, network(), time(), &special);
        prop_assert!(names_only_a_public_remote(reading));
    }
}

fn network() -> Subnet {
    Subnet::try_from("192.168.137.0/24").expect("a block")
}

fn time() -> SystemTime {
    after_epoch(Duration::from_secs(1_793_999_534))
}

pub(crate) fn udp(
    source: [u8; 4],
    destination: [u8; 4],
    ports: (u16, u16),
    payload: usize,
) -> Vec<u8> {
    let builder = PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2])
        .ipv4(source, destination, 64)
        .udp(ports.0, ports.1);
    let mut frame = Vec::new();
    builder
        .write(&mut frame, &vec![0; payload])
        .expect("the frame is built");
    frame
}

pub(crate) fn read_datagram(
    frame: &[u8],
    link: LinkLayer,
    network: Subnet,
    time: SystemTime,
    special: &Registry,
) -> Option<Datagram> {
    match FrameReading::of(frame, link, network, time, special)? {
        FrameReading::Datagram(datagram) => Some(datagram),
        FrameReading::Unread(_) | FrameReading::Arp(_) | FrameReading::Syn(_) => None,
    }
}

fn read_unread(frame: &[u8], link: LinkLayer, network: Subnet) -> Option<Unread> {
    match FrameReading::of(frame, link, network, time(), &Registry::built_in())? {
        FrameReading::Unread(unread) => Some(unread),
        FrameReading::Datagram(_) | FrameReading::Arp(_) | FrameReading::Syn(_) => None,
    }
}

fn names_only_a_public_remote(reading: Option<FrameReading>) -> bool {
    match reading {
        Some(FrameReading::Datagram(datagram)) => special::is_public(datagram.remote),
        Some(FrameReading::Syn(syn)) => special::is_public(syn.remote),
        Some(FrameReading::Unread(_) | FrameReading::Arp(_)) | None => true,
    }
}

fn read(frame: &[u8]) -> Option<Datagram> {
    let special = Registry::built_in();
    read_datagram(frame, LinkLayer::Ethernet, network(), time(), &special)
}

pub(crate) fn ipv6_udp(
    source: [u8; 16],
    destination: [u8; 16],
    ports: (u16, u16),
    payload: usize,
) -> Vec<u8> {
    let builder = PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2])
        .ipv6(source, destination, 64)
        .udp(ports.0, ports.1);
    let mut frame = Vec::new();
    builder
        .write(&mut frame, &vec![0; payload])
        .expect("the frame is built");
    frame
}

#[test]
fn reads_a_public_ipv6_peer_in_either_direction() {
    let sent = read(&ipv6_udp(CONSOLE_V6, PLAYER_V6, (50_000, 6672), 10))
        .expect("a datagram the console sends");
    assert_eq!(
        sent,
        Datagram {
            local: IpAddr::V6(Ipv6Addr::from(CONSOLE_V6)),
            sender_hardware: Some([2, 0, 0, 0, 0, 1]),
            local_hardware: Some([2, 0, 0, 0, 0, 1]),
            ports: Ports {
                local: 50_000,
                remote: 6672
            },
            bytes: 58,
            header: Some(Header {
                hop_limit: 64,
                differentiated_services: 0,
                congestion: 0,
                fragmentation: None,
            }),
            time: time(),
            ..Datagram::sample(IpAddr::V6(Ipv6Addr::from(PLAYER_V6)))
        }
    );
    let received = read(&ipv6_udp(PLAYER_V6, CONSOLE_V6, (6672, 50_001), 20))
        .expect("a datagram the console receives");
    assert_eq!(
        (received.remote, received.local, received.direction),
        (
            IpAddr::V6(Ipv6Addr::from(PLAYER_V6)),
            IpAddr::V6(Ipv6Addr::from(CONSOLE_V6)),
            Direction::Received
        )
    );
    assert_eq!(received.bytes, 68);
    assert_eq!(received.sender_hardware, Some([2, 0, 0, 0, 0, 1]));
    assert_eq!(received.local_hardware, Some([2, 0, 0, 0, 0, 2]));
    let mut packet = Vec::new();
    PacketBuilder::ipv6(CONSOLE_V6, PLAYER_V6, 64)
        .udp(6672, 6672)
        .write(&mut packet, &[0; 20])
        .expect("the packet is built");
    assert_eq!(
        read_datagram(
            &packet,
            LinkLayer::Ip,
            network(),
            time(),
            &Registry::built_in()
        )
        .map(|datagram| datagram.direction),
        Some(Direction::Sent)
    );
    let mut tcp = Vec::new();
    PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2])
        .ipv6(CONSOLE_V6, PLAYER_V6, 64)
        .tcp(50_000, 443, 1, 64_240)
        .write(&mut tcp, &[0; 10])
        .expect("the frame is built");
    assert_eq!(read(&tcp), None);
    let multicast = [0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFB];
    assert_eq!(
        read(&ipv6_udp(CONSOLE_V6, multicast, (5353, 5353), 10)),
        None
    );
    let mut claims_less = ipv6_udp(CONSOLE_V6, PLAYER_V6, (6672, 6672), 10);
    claims_less[58..60].copy_from_slice(&8_u16.to_be_bytes());
    assert_eq!(read(&claims_less), None);
}

#[test]
fn leaves_a_peer_of_a_link_local_or_unique_local_address_out() {
    let mut link_local = [0_u8; 16];
    link_local[0] = 0xFE;
    link_local[1] = 0x80;
    link_local[15] = 2;
    let mut unique_local = [0_u8; 16];
    unique_local[0] = 0xFD;
    unique_local[15] = 2;
    for (peer, direction) in [
        (link_local, true),
        (link_local, false),
        (unique_local, true),
        (unique_local, false),
    ] {
        let frame = if direction {
            ipv6_udp(CONSOLE_V6, peer, (6672, 6672), 10)
        } else {
            ipv6_udp(peer, CONSOLE_V6, (6672, 6672), 10)
        };
        assert_eq!(read(&frame), None, "{peer:?} {direction}");
        assert_eq!(
            read_unread(&frame, LinkLayer::Ethernet, network()),
            None,
            "{peer:?} {direction}"
        );
    }
    let mut packet = Vec::new();
    PacketBuilder::ipv6(CONSOLE_V6, link_local, 64)
        .udp(6672, 6672)
        .write(&mut packet, &[0; 10])
        .expect("the packet is built");
    assert_eq!(read_unread(&packet, LinkLayer::Ip, network()), None);
    let public: [u8; 16] = [
        0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
    ];
    let both_public = ipv6_udp(public, PLAYER_V6, (6672, 6672), 10);
    assert_eq!(read(&both_public), None);
    assert_eq!(
        read_unread(&both_public, LinkLayer::Ethernet, network()),
        Some(Unread::Ipv6)
    );
}

#[test]
fn counts_no_unread_ipv6_peer_for_a_dhcpv6_reply_from_this_computer() {
    let reply = ipv6_udp(THIS_COMPUTER_V6, CONSOLE_V6, (547, 546), 40);
    assert_eq!(read_unread(&reply, LinkLayer::Ethernet, network()), None);
}

#[test]
fn does_not_count_a_readable_ipv6_peer() {
    let frame = ipv6_udp(CONSOLE_V6, PLAYER_V6, (6672, 6672), 10);
    read(&frame).expect("a readable IPv6 peer is counted");
    assert_eq!(read_unread(&frame, LinkLayer::Ethernet, network()), None);
}

#[test]
fn drops_the_ipv6_domain_name_time_and_multicast_traffic_it_should_not_count() {
    for (ports, is_from_console) in [
        ((60_795, 53), true),
        ((53, 60_795), false),
        ((49_381, 123), true),
        ((123, 49_381), false),
    ] {
        let frame = if is_from_console {
            ipv6_udp(CONSOLE_V6, PLAYER_V6, ports, 10)
        } else {
            ipv6_udp(PLAYER_V6, CONSOLE_V6, ports, 10)
        };
        assert_eq!(read_unread(&frame, LinkLayer::Ethernet, network()), None);
    }
    let multicast = [0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFB];
    assert_eq!(
        read_unread(
            &ipv6_udp(CONSOLE_V6, multicast, (5353, 5353), 10),
            LinkLayer::Ethernet,
            network()
        ),
        None
    );
    let mut tcp = Vec::new();
    PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2])
        .ipv6(CONSOLE_V6, PLAYER_V6, 64)
        .tcp(50_000, 443, 1, 64_240)
        .write(&mut tcp, &[0; 10])
        .expect("the frame is built");
    assert_eq!(read_unread(&tcp, LinkLayer::Ethernet, network()), None);
    let mut tagged = Vec::new();
    PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2])
        .single_vlan(VlanId::try_new(5).expect("a VLAN identifier"))
        .ipv6(CONSOLE_V6, PLAYER_V6, 64)
        .udp(6672, 6672)
        .write(&mut tagged, &[0; 10])
        .expect("the frame is built");
    assert_eq!(read_unread(&tagged, LinkLayer::Ethernet, network()), None);
    let mut unknown = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x12, 0x34];
    unknown.extend_from_slice(&[0; 20]);
    assert_eq!(read_unread(&unknown, LinkLayer::Ethernet, network()), None);
    assert_eq!(read_unread(&[], LinkLayer::Ethernet, network()), None);
    let mut tcp4 = Vec::new();
    PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2])
        .ipv4(CONSOLE, PLAYER, 64)
        .tcp(50_000, 443, 1, 64_240)
        .write(&mut tcp4, &[0; 10])
        .expect("the frame is built");
    assert_eq!(read_unread(&tcp4, LinkLayer::Ethernet, network()), None);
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

fn ipv6_packet(
    source: [u8; 16],
    destination: [u8; 16],
    ports: (u16, u16),
    payload: usize,
) -> Vec<u8> {
    let mut packet = Vec::new();
    PacketBuilder::ipv6(source, destination, 64)
        .udp(ports.0, ports.1)
        .write(&mut packet, &vec![0; payload])
        .expect("the packet is built");
    packet
}

fn teredo(source: [u8; 4], destination: [u8; 4], ports: (u16, u16), payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::new();
    PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2])
        .ipv4(source, destination, 64)
        .udp(ports.0, ports.1)
        .write(&mut frame, payload)
        .expect("the frame is built");
    frame
}

#[test]
fn reads_the_peer_a_teredo_packet_carries() {
    let console = teredo_address(SERVER, CONSOLE, 50_000);
    let player = teredo_address(SERVER, PLAYER, 40_000);
    let packet = ipv6_packet(console, player, (6672, 6672), 16);
    let sent = teredo(CONSOLE, SERVER, (50_000, 3544), &packet);
    assert_eq!(
        read(&sent).map(|datagram| (
            datagram.remote,
            datagram.reading,
            datagram.local,
            datagram.ports,
            datagram.direction
        )),
        Some((
            IpAddr::V4(Ipv4Addr::from(PLAYER)),
            AddressReading::TeredoAddress,
            IpAddr::V4(Ipv4Addr::from(CONSOLE)),
            Ports {
                local: 50_000,
                remote: 40_000
            },
            Direction::Sent
        ))
    );
    let reply_packet = ipv6_packet(player, console, (6672, 6672), 16);
    let received = teredo(PLAYER, CONSOLE, (3544, 50_001), &reply_packet);
    assert_eq!(
        read(&received).map(|datagram| (
            datagram.remote,
            datagram.reading,
            datagram.local,
            datagram.ports,
            datagram.direction
        )),
        Some((
            IpAddr::V4(Ipv4Addr::from(PLAYER)),
            AddressReading::TeredoAddress,
            IpAddr::V4(Ipv4Addr::from(CONSOLE)),
            Ports {
                local: 50_001,
                remote: 40_000
            },
            Direction::Received
        ))
    );
}

#[test]
fn names_no_peer_a_stranger_writes_into_a_teredo_packet() {
    let console = teredo_address(SERVER, CONSOLE, 50_000);
    let forged = teredo_address(SERVER, [9, 9, 9, 9], 40_000);
    let inner = ipv6_packet(forged, console, (6672, 6672), 16);
    let from_the_server = teredo(SERVER, CONSOLE, (3544, 50_000), &inner);
    assert_eq!(
        read(&from_the_server).map(|datagram| datagram.remote),
        None,
        "a packet the server relays names no endpoint, since Sniffer can't know the server"
    );
    assert_eq!(
        read_unread(&from_the_server, LinkLayer::Ethernet, network()),
        Some(Unread::Teredo),
        "the server's packet counts as one Sniffer can't read"
    );
    let from_a_stranger = teredo(PLAYER, CONSOLE, (3544, 50_000), &inner);
    assert_eq!(
        read(&from_a_stranger).map(|datagram| datagram.remote),
        None,
        "RFC 4380 5.2.3: 81.12.40.7 is neither the console's server 65.54.227.120 nor the mapped address 9.9.9.9"
    );
}

#[test]
fn names_no_peer_when_a_stranger_writes_its_own_address_as_the_teredo_server() {
    let stranger = teredo_address(PLAYER, CONSOLE, 50_000);
    let victim = teredo_address(SERVER, [9, 9, 9, 9], 40_000);
    let inner = ipv6_packet(victim, stranger, (6672, 6672), 16);
    let frame = teredo(PLAYER, CONSOLE, (3544, 50_000), &inner);
    assert_eq!(
        read(&frame).map(|datagram| datagram.remote),
        None,
        "the inner destination's server bytes are the sender's own address"
    );
    assert_eq!(
        read_unread(&frame, LinkLayer::Ethernet, network()),
        Some(Unread::Teredo),
        "the packet counts as one Sniffer can't read"
    );
}

#[test]
fn counts_no_peer_in_the_router_solicitation_that_keeps_the_tunnel_open() {
    let link_local: [u8; 16] = [
        0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0x80, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
    ];
    let all_routers: [u8; 16] = [0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02];
    let mut solicitation = Vec::new();
    PacketBuilder::ipv6(link_local, all_routers, 255)
        .icmpv6_raw(133, 0, [0; 4])
        .write(&mut solicitation, &[])
        .expect("the packet is built");
    let frame = teredo(CONSOLE, SERVER, (50_000, 3544), &solicitation);
    assert_eq!(read(&frame).map(|datagram| datagram.remote), None);
    assert_eq!(
        read_unread(&frame, LinkLayer::Ethernet, network()),
        None,
        "RFC 4380 5.2.5: a router solicitation to the server carries no peer"
    );
}

#[test]
fn counts_a_received_native_teredo_packet_with_an_origin_as_unread() {
    let console = teredo_address(SERVER, CONSOLE, 50_000);
    let mut payload = vec![0x00, 0x00, 0xFE, 0xAE, 0xFE, 0xFD, 0xFC, 0xFB];
    payload.extend(ipv6_packet(PLAYER_V6, console, (6672, 6672), 16));
    let received = teredo(SERVER, CONSOLE, (3544, 50_001), &payload);
    assert_eq!(read(&received), None);
    assert_eq!(
        read_unread(&received, LinkLayer::Ethernet, network()),
        Some(Unread::Teredo)
    );
}

#[test]
fn counts_only_the_teredo_packets_it_cannot_read() {
    let console = teredo_address(SERVER, CONSOLE, 50_000);
    let player = teredo_address(SERVER, PLAYER, 40_000);
    let packet = ipv6_packet(console, player, (6672, 6672), 3000);
    let envelope = teredo(CONSOLE, SERVER, (50_000, 3544), &packet);
    assert_eq!(
        read(&first_piece(&envelope, 1480)).map(|datagram| datagram.remote),
        Some(IpAddr::V4(Ipv4Addr::from(PLAYER)))
    );
    assert_eq!(read_unread(&envelope, LinkLayer::Ethernet, network()), None);
    let private = teredo_address(SERVER, [192, 168, 1, 5], 40_000);
    let private_packet = ipv6_packet(console, private, (6672, 6672), 16);
    let dropped = teredo(CONSOLE, SERVER, (50_000, 3544), &private_packet);
    assert_eq!(read(&dropped), None);
    assert_eq!(read_unread(&dropped, LinkLayer::Ethernet, network()), None);
    let native_packet = ipv6_packet(PLAYER_V6, console, (6672, 6672), 16);
    let native = teredo(SERVER, CONSOLE, (3544, 50_001), &native_packet);
    assert_eq!(read(&native), None);
    assert_eq!(
        read_unread(&native, LinkLayer::Ethernet, network()),
        Some(Unread::Teredo)
    );
    let victim = teredo_address(SERVER, [9, 9, 9, 9], 40_000);
    let forged_packet = ipv6_packet(victim, console, (6672, 6672), 16);
    let forged = teredo(PLAYER, CONSOLE, (3544, 50_001), &forged_packet);
    assert_eq!(read(&forged), None);
    assert_eq!(
        read_unread(&forged, LinkLayer::Ethernet, network()),
        Some(Unread::Teredo)
    );
    let opaque = udp(CONSOLE, PLAYER, (50_000, 3544), 100);
    assert_eq!(
        read(&opaque).map(|datagram| datagram.remote),
        Some(IpAddr::V4(Ipv4Addr::from(PLAYER)))
    );
    assert_eq!(read_unread(&opaque, LinkLayer::Ethernet, network()), None);
    let answer = udp(PLAYER, CONSOLE, (3544, 50_001), 100);
    assert_eq!(
        read(&answer).map(|datagram| datagram.remote),
        Some(IpAddr::V4(Ipv4Addr::from(PLAYER)))
    );
    assert_eq!(read_unread(&answer, LinkLayer::Ethernet, network()), None);
    let inside = udp(CONSOLE, [192, 168, 137, 1], (3544, 3544), 10);
    assert_eq!(read_unread(&inside, LinkLayer::Ethernet, network()), None);
    let whole = udp(CONSOLE, PLAYER, (50_000, 3544), 3000);
    assert_eq!(
        read(&first_piece(&whole, 1480)).map(|datagram| datagram.remote),
        Some(IpAddr::V4(Ipv4Addr::from(PLAYER)))
    );
    assert_eq!(
        read_unread(&first_piece(&whole, 1480), LinkLayer::Ethernet, network()),
        None
    );
    assert_eq!(
        read_unread(
            &middle_piece(&whole, 185, 1480),
            LinkLayer::Ethernet,
            network()
        ),
        None
    );
}

#[test]
fn reads_a_game_datagram_from_a_peer_whose_port_is_3544() {
    let frame = teredo(PLAYER, CONSOLE, (3544, 3074), &[0xFF; 100]);
    assert_eq!(
        read(&frame).map(|datagram| datagram.remote),
        Some(IpAddr::V4(Ipv4Addr::from(PLAYER))),
        "a payload that holds no IPv6 packet is no Teredo tunnel"
    );
    assert_eq!(read_unread(&frame, LinkLayer::Ethernet, network()), None);
}

#[test]
fn reads_a_datagram_the_console_sends() {
    assert_eq!(
        read(&udp(CONSOLE, PLAYER, (6672, 6672), 100)),
        Some(Datagram {
            local: Ipv4Addr::from(CONSOLE).into(),
            sender_hardware: Some([2, 0, 0, 0, 0, 1]),
            local_hardware: Some([2, 0, 0, 0, 0, 1]),
            ports: Ports {
                local: 6672,
                remote: 6672
            },
            bytes: 128,
            header: Some(Header {
                hop_limit: 64,
                differentiated_services: 0,
                congestion: 0,
                fragmentation: Some(Fragmentation {
                    is_forbidden: true,
                    has_zero_identification: true,
                }),
            }),
            time: time(),
            ..Datagram::sample(Ipv4Addr::from(PLAYER).into())
        })
    );
}

#[test]
fn reads_the_hop_limit_service_bits_and_fragmentation_of_an_ipv4_packet() {
    let mut frame = Vec::new();
    PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2])
        .ip(IpHeaders::Ipv4(
            Ipv4Header {
                dscp: IpDscp::try_new(EXPEDITED_FORWARDING).expect("a code point"),
                ecn: IpEcn::Ect0,
                identification: 4660,
                dont_fragment: false,
                time_to_live: 55,
                source: PLAYER,
                destination: CONSOLE,
                ..Default::default()
            },
            Ipv4Extensions::default(),
        ))
        .udp(6672, 50_000)
        .write(&mut frame, &[0; 10])
        .expect("the frame is built");
    assert_eq!(
        read(&frame).and_then(|datagram| datagram.header),
        Some(Header {
            hop_limit: 55,
            differentiated_services: EXPEDITED_FORWARDING,
            congestion: IpEcn::Ect0.value(),
            fragmentation: Some(Fragmentation {
                is_forbidden: false,
                has_zero_identification: false,
            }),
        })
    );
}

#[test]
fn reads_the_hop_limit_and_service_bits_of_an_ipv6_packet() {
    let mut header = Ipv6Header {
        hop_limit: 55,
        source: PLAYER_V6,
        destination: CONSOLE_V6,
        ..Default::default()
    };
    header.set_dscp(IpDscp::try_new(EXPEDITED_FORWARDING).expect("a code point"));
    header.set_ecn(IpEcn::CongestionExperienced);
    let mut frame = Vec::new();
    PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2])
        .ip(IpHeaders::Ipv6(header, Ipv6Extensions::default()))
        .udp(6672, 50_000)
        .write(&mut frame, &[0; 10])
        .expect("the frame is built");
    assert_eq!(
        read(&frame).and_then(|datagram| datagram.header),
        Some(Header {
            hop_limit: 55,
            differentiated_services: EXPEDITED_FORWARDING,
            congestion: IpEcn::CongestionExperienced.value(),
            fragmentation: None,
        })
    );
}

#[test]
fn reads_the_header_of_the_ipv4_packet_that_carries_a_teredo_packet() {
    let console = teredo_address(SERVER, CONSOLE, 50_000);
    let player = teredo_address(SERVER, PLAYER, 40_000);
    let sent = teredo(
        CONSOLE,
        SERVER,
        (50_000, 3544),
        &ipv6_packet(console, player, (6672, 6672), 16),
    );
    assert_eq!(
        read(&sent).and_then(|datagram| datagram.header),
        Some(Header {
            hop_limit: 64,
            differentiated_services: 0,
            congestion: 0,
            fragmentation: Some(Fragmentation {
                is_forbidden: true,
                has_zero_identification: true,
            }),
        })
    );
}

fn tcp_between(
    source: [u8; 4],
    destination: [u8; 4],
    ports: (u16, u16),
    flags: impl FnOnce(PacketBuilderStep<TcpHeader>) -> PacketBuilderStep<TcpHeader>,
) -> Vec<u8> {
    let mut frame = Vec::new();
    flags(
        PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2])
            .ipv4(source, destination, 64)
            .tcp(ports.0, ports.1, 1, 64_240),
    )
    .write(&mut frame, &[])
    .expect("the frame is built");
    frame
}

fn syn_between(source: [u8; 4], destination: [u8; 4], ports: (u16, u16)) -> Vec<u8> {
    tcp_between(source, destination, ports, PacketBuilderStep::syn)
}

fn read_syn(frame: &[u8]) -> Option<Syn> {
    match FrameReading::of(
        frame,
        LinkLayer::Ethernet,
        network(),
        time(),
        &Registry::built_in(),
    )? {
        FrameReading::Syn(syn) => Some(syn),
        FrameReading::Datagram(_) | FrameReading::Unread(_) | FrameReading::Arp(_) => None,
    }
}

#[test]
fn reads_a_tcp_syn_a_peer_sends_to_the_console() {
    assert_eq!(
        read_syn(&syn_between(PLAYER, CONSOLE, (50_000, 6672))),
        Some(Syn {
            remote: Ipv4Addr::from(PLAYER).into(),
            local: Ipv4Addr::from(CONSOLE).into(),
            sender_hardware: Some([2, 0, 0, 0, 0, 1]),
            local_hardware: Some([2, 0, 0, 0, 0, 2]),
            ports: Ports {
                local: 6672,
                remote: 50_000
            },
            time: time(),
        })
    );
}

#[test]
fn reads_a_tcp_syn_a_public_ipv6_peer_sends_to_the_console() {
    let mut frame = Vec::new();
    PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2])
        .ipv6(PLAYER_V6, CONSOLE_V6, 64)
        .tcp(50_000, 6672, 1, 64_240)
        .syn()
        .write(&mut frame, &[])
        .expect("the frame is built");
    assert_eq!(
        read_syn(&frame),
        Some(Syn {
            remote: IpAddr::V6(Ipv6Addr::from(PLAYER_V6)),
            local: IpAddr::V6(Ipv6Addr::from(CONSOLE_V6)),
            sender_hardware: Some([2, 0, 0, 0, 0, 1]),
            local_hardware: Some([2, 0, 0, 0, 0, 2]),
            ports: Ports {
                local: 6672,
                remote: 50_000
            },
            time: time(),
        })
    );
    let mut console_sends = Vec::new();
    PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2])
        .ipv6(CONSOLE_V6, PLAYER_V6, 64)
        .tcp(6672, 50_000, 1, 64_240)
        .syn()
        .write(&mut console_sends, &[])
        .expect("the frame is built");
    assert_eq!(read_syn(&console_sends), None);
    let mut answer = Vec::new();
    PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2])
        .ipv6(PLAYER_V6, CONSOLE_V6, 64)
        .tcp(50_000, 6672, 1, 64_240)
        .syn()
        .ack(2)
        .write(&mut answer, &[])
        .expect("the frame is built");
    assert_eq!(read_syn(&answer), None);
}

#[test]
fn leaves_out_every_tcp_packet_that_is_no_syn_from_a_peer_to_the_console() {
    let tagged = {
        let mut frame = Vec::new();
        PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2])
            .single_vlan(VlanId::try_new(5).expect("a VLAN identifier"))
            .ipv4(PLAYER, CONSOLE, 64)
            .tcp(50_000, 6672, 1, 64_240)
            .syn()
            .write(&mut frame, &[])
            .expect("the frame is built");
        frame
    };
    for (name, frame) in [
        (
            "a SYN the console sends",
            syn_between(CONSOLE, PLAYER, (6672, 50_000)),
        ),
        (
            "a SYN between two outside addresses",
            syn_between(PLAYER, SERVER, (50_000, 6672)),
        ),
        (
            "a SYN from a private address",
            syn_between([10, 1, 2, 3], CONSOLE, (50_000, 6672)),
        ),
        (
            "a SYN between two devices on the console's network",
            syn_between([192, 168, 137, 5], CONSOLE, (50_000, 6672)),
        ),
        (
            "an answer to a SYN",
            tcp_between(PLAYER, CONSOLE, (50_000, 6672), |tcp| tcp.syn().ack(2)),
        ),
        (
            "an acknowledgement",
            tcp_between(PLAYER, CONSOLE, (50_000, 6672), |tcp| tcp.ack(2)),
        ),
        (
            "a segment with no flag",
            tcp_between(PLAYER, CONSOLE, (50_000, 6672), |tcp| tcp),
        ),
        ("a datagram", udp(PLAYER, CONSOLE, (50_000, 6672), 10)),
        ("a tagged SYN", tagged),
    ] {
        assert_eq!(read_syn(&frame), None, "{name}");
    }
}

#[test]
fn keeps_the_source_hardware_of_an_ethernet_frame_only() {
    assert_eq!(
        read(&udp(CONSOLE, PLAYER, (6672, 6672), 10)).map(|datagram| datagram.sender_hardware),
        Some(Some([2, 0, 0, 0, 0, 1]))
    );
    let mut packet = Vec::new();
    PacketBuilder::ipv4(CONSOLE, PLAYER, 64)
        .udp(6672, 6672)
        .write(&mut packet, &[0; 20])
        .expect("the packet is built");
    let special = Registry::built_in();
    assert_eq!(
        read_datagram(&packet, LinkLayer::Ip, network(), time(), &special)
            .map(|datagram| datagram.sender_hardware),
        Some(None)
    );
}

#[test]
fn keeps_the_hardware_of_the_device_on_this_side_in_either_direction() {
    let sent = read(&udp(CONSOLE, PLAYER, (6672, 6672), 10)).expect("a datagram");
    assert_eq!(sent.local_hardware, Some([2, 0, 0, 0, 0, 1]));
    let received = read(&udp(PLAYER, CONSOLE, (6672, 6672), 10)).expect("a datagram");
    assert_eq!(received.local_hardware, Some([2, 0, 0, 0, 0, 2]));
    let mut packet = Vec::new();
    PacketBuilder::ipv4(CONSOLE, PLAYER, 64)
        .udp(6672, 6672)
        .write(&mut packet, &[0; 20])
        .expect("the packet is built");
    let special = Registry::built_in();
    assert_eq!(
        read_datagram(&packet, LinkLayer::Ip, network(), time(), &special)
            .map(|datagram| datagram.local_hardware),
        Some(None)
    );
}

#[test]
fn keeps_each_port_on_the_side_it_belongs_to() {
    let sent = read(&udp(CONSOLE, PLAYER, (50_123, 6672), 10)).expect("a datagram");
    let received = read(&udp(PLAYER, CONSOLE, (0xF00F, 3074), 10)).expect("a datagram");
    assert_eq!(
        (sent.ports, received.ports),
        (
            Ports {
                local: 50_123,
                remote: 6672
            },
            Ports {
                local: 3074,
                remote: 0xF00F
            }
        )
    );
}

#[test]
fn keeps_two_devices_on_the_console_network_apart() {
    let phone = [192, 168, 137, 50];
    let from_console = read(&udp(CONSOLE, PLAYER, (6672, 6672), 100)).expect("a datagram");
    let from_phone = read(&udp(phone, PLAYER, (6672, 6672), 100)).expect("a datagram");
    assert_eq!(from_console.local, Ipv4Addr::from(CONSOLE));
    assert_eq!(from_phone.local, Ipv4Addr::from(phone));
    assert_ne!(from_console, from_phone);
}

#[test]
fn reads_a_datagram_the_console_receives() {
    let datagram = read(&udp(PLAYER, CONSOLE, (0xF00F, 6672), 20)).expect("a datagram");
    assert_eq!(datagram.remote, Ipv4Addr::from(PLAYER));
    assert_eq!(datagram.local, Ipv4Addr::from(CONSOLE));
    assert_eq!(datagram.direction, Direction::Received);
    assert_eq!(datagram.bytes, 48);
}

#[test]
fn keeps_every_game_port() {
    for port in [3074, 3478, 6672, 49152, 0xFFFF] {
        assert_eq!(
            read(&udp(CONSOLE, PLAYER, (port, port), 10)).map(|datagram| datagram.direction),
            Some(Direction::Sent),
            "{port}"
        );
    }
}

#[test]
fn drops_domain_name_and_network_time_traffic() {
    assert_eq!(read(&udp(CONSOLE, [1, 1, 1, 1], (60795, 53), 29)), None);
    assert_eq!(read(&udp([1, 1, 1, 1], CONSOLE, (53, 60795), 61)), None);
    assert_eq!(
        read(&udp(CONSOLE, [51, 137, 137, 111], (49381, 123), 48)),
        None
    );
    assert_eq!(
        read(&udp([51, 137, 137, 111], CONSOLE, (123, 49381), 48)),
        None
    );
}

#[test]
fn drops_traffic_inside_or_outside_the_console_network() {
    assert_eq!(
        read(&udp(CONSOLE, [192, 168, 137, 1], (5353, 5353), 10)),
        None
    );
    assert_eq!(read(&udp(PLAYER, [8, 8, 4, 4], (6672, 6672), 10)), None);
}

#[test]
fn drops_private_multicast_and_broadcast_destinations() {
    for destination in [
        [192, 168, 1, 17],
        [239, 255, 255, 250],
        [255, 255, 255, 255],
    ] {
        assert_eq!(read(&udp(CONSOLE, destination, (1900, 1900), 10)), None);
    }
}

#[test]
fn drops_tcp() {
    let builder = PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2])
        .ipv4(CONSOLE, PLAYER, 64)
        .tcp(50000, 443, 1, 64240);
    let mut frame = Vec::new();
    builder
        .write(&mut frame, &[0; 10])
        .expect("the frame is built");
    assert_eq!(read(&frame), None);
}

#[test]
fn drops_frames_it_cannot_read() {
    let whole = udp(CONSOLE, PLAYER, (6672, 6672), 10);
    assert_eq!(read(&whole[..20]), None);
    assert_eq!(read(&[]), None);
}

pub(crate) fn first_piece(whole: &[u8], kept: usize) -> Vec<u8> {
    fragment(whole, 0, true, kept)
}

pub(crate) fn middle_piece(whole: &[u8], offset_in_eight_bytes: u16, kept: usize) -> Vec<u8> {
    fragment(whole, offset_in_eight_bytes, true, kept)
}

fn last_piece(whole: &[u8], offset_in_eight_bytes: u16, kept: usize) -> Vec<u8> {
    fragment(whole, offset_in_eight_bytes, false, kept)
}

fn fragment(whole: &[u8], offset_in_eight_bytes: u16, has_more: bool, kept: usize) -> Vec<u8> {
    let ip_bytes = IP_HEADER_BYTES.saturating_add(kept);
    let mut frame = whole[..ETHERNET_BYTES.saturating_add(ip_bytes)].to_vec();
    let flags = if has_more { 0x2000 } else { 0 };
    frame[16..18].copy_from_slice(&u16::try_from(ip_bytes).expect("a length").to_be_bytes());
    frame[20..22].copy_from_slice(&(flags | offset_in_eight_bytes).to_be_bytes());
    let header_checksum = etherparse::Ipv4HeaderSlice::from_slice(&frame[ETHERNET_BYTES..])
        .expect("a header")
        .to_header()
        .calc_header_checksum();
    frame[24..26].copy_from_slice(&header_checksum.to_be_bytes());
    frame
}

#[test]
fn counts_a_fragmented_datagram_once_by_the_bytes_of_its_first_fragment() {
    let whole = udp(CONSOLE, PLAYER, (6672, 6672), 3000);
    let first = read(&first_piece(&whole, 1480)).expect("the first fragment counts");
    assert_eq!((first.direction, first.bytes), (Direction::Sent, 1500));
    assert_eq!(read(&middle_piece(&whole, 185, 1480)), None);
    assert_eq!(read(&last_piece(&whole, 370, 48)), None);
}

#[test]
fn drops_the_first_fragment_of_domain_name_traffic() {
    let answer = udp([1, 1, 1, 1], CONSOLE, (53, 60795), 3000);
    assert_eq!(read(&first_piece(&answer, 1480)), None);
}

#[test]
fn drops_a_first_fragment_too_short_for_its_header_or_its_own_bytes() {
    let whole = udp(CONSOLE, PLAYER, (6672, 6672), 3000);
    assert_eq!(read(&first_piece(&whole, 7)), None);
    let mut claims_less = first_piece(&whole, 1480);
    claims_less[38..40].copy_from_slice(&1000_u16.to_be_bytes());
    assert_eq!(read(&claims_less), None);
}

#[test]
fn counts_a_first_fragment_whose_udp_length_claims_more_than_it_holds_by_the_bytes_it_holds() {
    let whole = udp(CONSOLE, PLAYER, (6672, 6672), 3000);
    let mut claims_most = first_piece(&whole, 8);
    claims_most[38..40].copy_from_slice(&65_515_u16.to_be_bytes());
    assert_eq!(read(&claims_most).map(|datagram| datagram.bytes), Some(28));
}

#[test]
fn drops_a_vlan_tagged_frame_as_the_kernel_filter_does() {
    let mut frame = Vec::new();
    PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2])
        .single_vlan(VlanId::try_new(5).expect("a VLAN identifier"))
        .ipv4(CONSOLE, PLAYER, 64)
        .udp(6672, 6672)
        .write(&mut frame, &[0; 100])
        .expect("the frame is built");
    assert_eq!(read(&frame), None);
}

#[test]
fn reads_raw_ip_from_an_adapter_without_ethernet() {
    let mut packet = Vec::new();
    PacketBuilder::ipv4(CONSOLE, PLAYER, 64)
        .udp(6672, 6672)
        .write(&mut packet, &[0; 20])
        .expect("the packet is built");
    let special = Registry::built_in();
    assert_eq!(
        read_datagram(&packet, LinkLayer::Ip, network(), time(), &special)
            .map(|datagram| datagram.bytes),
        Some(48)
    );
    assert_eq!(
        read_datagram(&packet, LinkLayer::Ethernet, network(), time(), &special),
        None
    );
}

#[test]
fn reads_the_link_types_npcap_gives_ethernet_and_raw_ip_adapters() {
    assert_eq!(
        LinkLayer::of(libpcap::Linktype::ETHERNET),
        Some(LinkLayer::Ethernet)
    );
    assert_eq!(LinkLayer::of(libpcap::Linktype(12)), Some(LinkLayer::Ip));
    assert_eq!(LinkLayer::of(libpcap::Linktype::NULL), None);
}
