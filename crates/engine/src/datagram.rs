use std::net::Ipv4Addr;
use std::time::SystemTime;

use etherparse::{
    IpNumber, Ipv4HeaderSlice, Ipv4Slice, LinkSlice, NetSlice, SlicedPacket, TransportSlice,
    UdpHeader, UdpHeaderSlice,
};

use crate::block::AddressBlock;
use crate::special::Registry;
use crate::teredo;

const DOMAIN_NAME_PORT: u16 = 53;
const NETWORK_TIME_PORT: u16 = 123;
pub(crate) const LEFT_OUT_PORTS: [u16; 2] = [DOMAIN_NAME_PORT, NETWORK_TIME_PORT];
const TEREDO_PORT: u16 = 3544;
const RAW_IP: pcap::Linktype = pcap::Linktype(12);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Link {
    Ethernet,
    Ip,
}

impl Link {
    #[must_use]
    pub fn of(link_type: pcap::Linktype) -> Option<Self> {
        match link_type {
            pcap::Linktype::ETHERNET => Some(Self::Ethernet),
            RAW_IP => Some(Self::Ip),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Sent,
    Received,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddressReading {
    Ipv4Header,
    TeredoAddress,
    OriginIndication,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ports {
    pub local: u16,
    pub remote: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unread {
    Ipv6,
    Teredo,
}

impl Unread {
    #[must_use]
    pub fn of(frame: &[u8], link: Link, network: AddressBlock) -> Option<Self> {
        let packet = match link {
            Link::Ethernet => SlicedPacket::from_ethernet(frame),
            Link::Ip => SlicedPacket::from_ip(frame),
        }
        .ok()?;
        if !packet.link_exts.is_empty() {
            return None;
        }
        match &packet.net {
            Some(NetSlice::Ipv6(ipv6)) => {
                let is_udp = ipv6.header().next_header() == IpNumber::UDP;
                let is_multicast = ipv6.header().destination_addr().is_multicast();
                match &packet.transport {
                    Some(TransportSlice::Udp(udp)) if is_udp && !is_multicast => {
                        is_kept_port(udp.source_port(), udp.destination_port())
                            .then_some(Self::Ipv6)
                    }
                    _ => None,
                }
            }
            Some(NetSlice::Ipv4(ipv4)) => {
                let header = ipv4.header();
                if header.protocol() != IpNumber::UDP {
                    return None;
                }
                let ports = match &packet.transport {
                    Some(TransportSlice::Udp(udp)) => [udp.source_port(), udp.destination_port()],
                    _ => first_fragment(&header, ipv4.payload().payload)?,
                };
                if !ports.contains(&TEREDO_PORT) {
                    return None;
                }
                let (source, destination) = (header.source_addr(), header.destination_addr());
                let direction = match (network.contains(source), network.contains(destination)) {
                    (true, false) => Direction::Sent,
                    (false, true) => Direction::Received,
                    (true, true) | (false, false) => return None,
                };
                teredo::peer(udp_payload(&packet, ipv4)?, direction)
                    .is_none_or(|peer| peer.endpoint.is_none())
                    .then_some(Self::Teredo)
            }
            Some(NetSlice::Arp(_)) | None => None,
        }
    }
}

fn is_kept_port(source: u16, destination: u16) -> bool {
    ![source, destination]
        .iter()
        .any(|port| LEFT_OUT_PORTS.contains(port))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Datagram {
    pub remote: Ipv4Addr,
    pub reading: AddressReading,
    pub local: Ipv4Addr,
    pub hardware: Option<[u8; 6]>,
    pub ports: Ports,
    pub direction: Direction,
    pub bytes: u16,
    pub time: SystemTime,
}

impl Datagram {
    #[must_use]
    pub fn read(
        frame: &[u8],
        link: Link,
        network: AddressBlock,
        time: SystemTime,
        special: &Registry,
    ) -> Option<Self> {
        let packet = match link {
            Link::Ethernet => SlicedPacket::from_ethernet(frame),
            Link::Ip => SlicedPacket::from_ip(frame),
        }
        .ok()?;
        let Some(NetSlice::Ipv4(ipv4)) = &packet.net else {
            return None;
        };
        let hardware = match &packet.link {
            Some(LinkSlice::Ethernet2(ethernet)) => Some(ethernet.source()),
            _ => None,
        };
        if !packet.link_exts.is_empty() {
            return None;
        }
        let header = ipv4.header();
        if header.protocol() != IpNumber::UDP {
            return None;
        }
        let ports = match &packet.transport {
            Some(TransportSlice::Udp(udp)) => [udp.source_port(), udp.destination_port()],
            _ => first_fragment(&header, ipv4.payload().payload)?,
        };
        let [source_port, destination_port] = ports;
        if !is_kept_port(source_port, destination_port) {
            return None;
        }
        let (source, destination) = (header.source_addr(), header.destination_addr());
        let (local, direction) = match (network.contains(source), network.contains(destination)) {
            (true, false) => (source, Direction::Sent),
            (false, true) => (destination, Direction::Received),
            (true, true) | (false, false) => return None,
        };
        let (remote, remote_port, reading) = if ports.contains(&TEREDO_PORT) {
            let endpoint = teredo::peer(udp_payload(&packet, ipv4)?, direction)?.endpoint?;
            if !special.is_public(endpoint.address) {
                return None;
            }
            (endpoint.address, endpoint.port, endpoint.reading)
        } else {
            let (remote, remote_port) = match direction {
                Direction::Sent => (destination, destination_port),
                Direction::Received => (source, source_port),
            };
            if !special.is_public(remote) {
                return None;
            }
            (remote, remote_port, AddressReading::Ipv4Header)
        };
        Some(Self {
            remote,
            reading,
            local,
            hardware,
            ports: Ports {
                local: match direction {
                    Direction::Sent => source_port,
                    Direction::Received => destination_port,
                },
                remote: remote_port,
            },
            direction,
            bytes: header.total_len(),
            time,
        })
    }
}

fn udp_payload<'a>(packet: &SlicedPacket<'a>, ipv4: &Ipv4Slice<'a>) -> Option<&'a [u8]> {
    match &packet.transport {
        Some(TransportSlice::Udp(udp)) => Some(udp.payload()),
        _ => ipv4.payload().payload.get(UdpHeader::LEN..),
    }
}

fn first_fragment(header: &Ipv4HeaderSlice<'_>, payload: &[u8]) -> Option<[u16; 2]> {
    if header.fragments_offset().value() != 0 {
        return None;
    }
    let udp = UdpHeaderSlice::from_slice(payload).ok()?;
    (usize::from(udp.length()) >= payload.len())
        .then(|| [udp.source_port(), udp.destination_port()])
}

#[cfg(test)]
pub(crate) mod tests {
    use std::net::Ipv4Addr;
    use std::time::{Duration, SystemTime};

    use etherparse::{PacketBuilder, VlanId};
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    use super::{AddressReading, Datagram, Direction, Link, Ports, Unread};
    use crate::block::AddressBlock;
    use crate::special::{self, Registry};

    #[derive(Clone, Copy, Debug)]
    pub(crate) enum Piece {
        Whole,
        First,
        Later,
    }

    #[derive(Clone, Debug)]
    pub(crate) struct Spec {
        pub(crate) source: Ipv4Addr,
        pub(crate) destination: Ipv4Addr,
        pub(crate) ports: (u16, u16),
        pub(crate) payload: usize,
        pub(crate) trailing: usize,
        pub(crate) has_tag: bool,
        pub(crate) piece: Piece,
    }

    pub(crate) fn fixed(cases: u32) -> ProptestConfig {
        ProptestConfig {
            cases,
            rng_seed: RngSeed::Fixed(0),
            failure_persistence: None,
            ..ProptestConfig::default()
        }
    }

    fn address(local: Ipv4Addr) -> impl Strategy<Value = Ipv4Addr> {
        let local = local.to_bits() & 0xffff_ff00;
        prop_oneof![
            3 => any::<u8>().prop_map(move |host| Ipv4Addr::from(local | u32::from(host))),
            3 => any::<u32>().prop_map(Ipv4Addr::from),
            1 => any::<u16>().prop_map(|host| Ipv4Addr::from(0x0a00_0000 | u32::from(host))),
            1 => Just(Ipv4Addr::BROADCAST),
        ]
    }

    pub(crate) fn spec(local: Ipv4Addr) -> impl Strategy<Value = Spec> {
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
                    Spec {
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

    pub(crate) fn frame_of(spec: &Spec) -> Vec<u8> {
        let ethernet = PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2]);
        let mut frame = Vec::new();
        let payload = vec![0; spec.payload];
        let written = if spec.has_tag {
            ethernet
                .single_vlan(VlanId::try_new(5).expect("a VLAN identifier"))
                .ipv4(spec.source.octets(), spec.destination.octets(), 64)
                .udp(spec.ports.0, spec.ports.1)
                .write(&mut frame, &payload)
        } else {
            ethernet
                .ipv4(spec.source.octets(), spec.destination.octets(), 64)
                .udp(spec.ports.0, spec.ports.1)
                .write(&mut frame, &payload)
        };
        written.expect("the frame is built");
        match (spec.piece, spec.has_tag) {
            (_, true) => frame,
            (Piece::Whole, false) => with_trailing_bytes(frame, spec.trailing),
            (Piece::First, false) => fragment(&frame, 0, true, 8 + spec.payload / 2),
            (Piece::Later, false) => fragment(&frame, 1, false, spec.payload / 2),
        }
    }

    fn with_trailing_bytes(mut frame: Vec<u8>, trailing: usize) -> Vec<u8> {
        frame.resize(frame.len() + trailing, 0);
        let ip_bytes = u16::try_from(frame.len() - ETHERNET_BYTES).expect("a length");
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
        spec: &Spec,
        network: AddressBlock,
    ) -> Option<(Ipv4Addr, Direction, u16)> {
        let bytes = match (spec.piece, spec.has_tag) {
            (_, true) | (Piece::Later, false) => return None,
            (Piece::Whole, false) => 28 + spec.payload + spec.trailing,
            (Piece::First, false) => 28 + spec.payload / 2,
        };
        if [spec.ports.0, spec.ports.1]
            .iter()
            .any(|port| [53, 123, 3544].contains(port))
        {
            return None;
        }
        let (remote, direction) = match (
            network.contains(spec.source),
            network.contains(spec.destination),
        ) {
            (true, false) => (spec.destination, Direction::Sent),
            (false, true) => (spec.source, Direction::Received),
            (true, true) | (false, false) => return None,
        };
        special::is_public(remote).then(|| {
            (
                remote,
                direction,
                u16::try_from(bytes).expect("a frame under 64 KiB"),
            )
        })
    }

    const NOT_GLOBALLY_REACHABLE: [(u32, u32); 8] = [
        (0x0a00_0000, 8),
        (0x6440_0000, 10),
        (0x7f00_0000, 8),
        (0xa9fe_0000, 16),
        (0xac10_0000, 12),
        (0xc0a8_0000, 16),
        (0xe000_0000, 4),
        (0xf000_0000, 4),
    ];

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
            let locations = crate::location::Locations::built_in();
            let location = locations.locate(Ipv4Addr::from(address));
            prop_assert!(location.country.is_none_or(|country| country.code.len() == 2
                && country.code.bytes().all(|letter| letter.is_ascii_uppercase())));
        }
    }

    proptest! {
        #![proptest_config(fixed(256))]

        #[test]
        fn reads_every_generated_frame_as_the_model_says(spec in spec(Ipv4Addr::from(CONSOLE))) {
            let special = Registry::built_in();
            let read = Datagram::read(&frame_of(&spec), Link::Ethernet, network(), time(), &special)
                .map(|datagram| (datagram.remote, datagram.direction, datagram.bytes));
            prop_assert_eq!(read, expected(&spec, network()));
        }

        #[test]
        fn reads_any_change_to_a_frame_without_panicking(
            spec in spec(Ipv4Addr::from(CONSOLE)),
            changes in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 0..4),
            kept in proptest::option::of(any::<prop::sample::Index>()),
            is_ethernet in any::<bool>(),
            first in any::<u32>(),
            prefix_length in 0_u8..=32,
        ) {
            let mut frame = frame_of(&spec);
            for (place, byte) in changes {
                let place = place.index(frame.len());
                frame[place] = byte;
            }
            if let Some(kept) = kept {
                frame.truncate(kept.index(frame.len() + 1));
            }
            let link = if is_ethernet { Link::Ethernet } else { Link::Ip };
            let network = AddressBlock::new(Ipv4Addr::from(first), prefix_length).expect("a block");
            let special = Registry::built_in();
            let read = Datagram::read(&frame, link, network, time(), &special);
            prop_assert!(read.is_none_or(|datagram| datagram.bytes >= 28 && special::is_public(datagram.remote)));
            let raw = Datagram::read(frame.get(14..).unwrap_or_default(), Link::Ip, network, time(), &special);
            prop_assert!(raw.is_none_or(|datagram| network.contains(datagram.local)));
        }
    }

    const CONSOLE: [u8; 4] = [192, 168, 137, 23];
    const PLAYER: [u8; 4] = [81, 12, 40, 7];

    fn network() -> AddressBlock {
        AddressBlock::try_from("192.168.137.0/24").expect("a block")
    }

    fn time() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_793_999_534)
    }

    fn udp(source: [u8; 4], destination: [u8; 4], ports: (u16, u16), payload: usize) -> Vec<u8> {
        let builder = PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2])
            .ipv4(source, destination, 64)
            .udp(ports.0, ports.1);
        let mut frame = Vec::new();
        builder
            .write(&mut frame, &vec![0; payload])
            .expect("the frame is built");
        frame
    }

    fn read(frame: &[u8]) -> Option<Datagram> {
        let special = Registry::built_in();
        Datagram::read(frame, Link::Ethernet, network(), time(), &special)
    }

    pub(crate) const CONSOLE_V6: [u8; 16] = [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x17];
    pub(crate) const PLAYER_V6: [u8; 16] = [
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x07,
    ];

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
    fn counts_each_ipv6_packet_it_cannot_read_and_never_names_it_a_peer() {
        let sent = ipv6_udp(CONSOLE_V6, PLAYER_V6, (6672, 6672), 10);
        let received = ipv6_udp(PLAYER_V6, CONSOLE_V6, (6672, 6672), 10);
        assert_eq!(read(&sent), None);
        assert_eq!(read(&received), None);
        assert_eq!(
            Unread::of(&sent, Link::Ethernet, network()),
            Some(Unread::Ipv6)
        );
        assert_eq!(
            Unread::of(&received, Link::Ethernet, network()),
            Some(Unread::Ipv6)
        );
        let mut packet = Vec::new();
        PacketBuilder::ipv6(CONSOLE_V6, PLAYER_V6, 64)
            .udp(6672, 6672)
            .write(&mut packet, &[0; 20])
            .expect("the packet is built");
        assert_eq!(Unread::of(&packet, Link::Ip, network()), Some(Unread::Ipv6));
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
            assert_eq!(Unread::of(&frame, Link::Ethernet, network()), None);
        }
        let multicast = [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xfb];
        assert_eq!(
            Unread::of(
                &ipv6_udp(CONSOLE_V6, multicast, (5353, 5353), 10),
                Link::Ethernet,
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
        assert_eq!(Unread::of(&tcp, Link::Ethernet, network()), None);
        let mut tagged = Vec::new();
        PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2])
            .single_vlan(VlanId::try_new(5).expect("a VLAN identifier"))
            .ipv6(CONSOLE_V6, PLAYER_V6, 64)
            .udp(6672, 6672)
            .write(&mut tagged, &[0; 10])
            .expect("the frame is built");
        assert_eq!(Unread::of(&tagged, Link::Ethernet, network()), None);
        let mut unknown = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x12, 0x34];
        unknown.extend_from_slice(&[0; 20]);
        assert_eq!(Unread::of(&unknown, Link::Ethernet, network()), None);
        assert_eq!(Unread::of(&[], Link::Ethernet, network()), None);
        let mut tcp4 = Vec::new();
        PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2])
            .ipv4(CONSOLE, PLAYER, 64)
            .tcp(50_000, 443, 1, 64_240)
            .write(&mut tcp4, &[0; 10])
            .expect("the frame is built");
        assert_eq!(Unread::of(&tcp4, Link::Ethernet, network()), None);
    }

    const SERVER: [u8; 4] = [65, 54, 227, 120];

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
                Ipv4Addr::from(PLAYER),
                AddressReading::TeredoAddress,
                Ipv4Addr::from(CONSOLE),
                Ports {
                    local: 50_000,
                    remote: 40_000
                },
                Direction::Sent
            ))
        );
        let packet = ipv6_packet(player, console, (6672, 6672), 16);
        let received = teredo(SERVER, CONSOLE, (3544, 50_001), &packet);
        assert_eq!(
            read(&received).map(|datagram| (
                datagram.remote,
                datagram.reading,
                datagram.local,
                datagram.ports,
                datagram.direction
            )),
            Some((
                Ipv4Addr::from(PLAYER),
                AddressReading::TeredoAddress,
                Ipv4Addr::from(CONSOLE),
                Ports {
                    local: 50_001,
                    remote: 40_000
                },
                Direction::Received
            ))
        );
    }

    #[test]
    fn reads_the_origin_of_a_received_teredo_packet() {
        let console = teredo_address(SERVER, CONSOLE, 50_000);
        let mut payload = vec![0x00, 0x00, 0xfe, 0xae, 0xfe, 0xfd, 0xfc, 0xfb];
        payload.extend(ipv6_packet(PLAYER_V6, console, (6672, 6672), 16));
        let received = teredo(SERVER, CONSOLE, (3544, 50_001), &payload);
        assert_eq!(
            read(&received).map(|datagram| (
                datagram.remote,
                datagram.reading,
                datagram.ports,
                datagram.direction
            )),
            Some((
                Ipv4Addr::new(1, 2, 3, 4),
                AddressReading::OriginIndication,
                Ports {
                    local: 50_001,
                    remote: 337
                },
                Direction::Received
            ))
        );
        assert_eq!(Unread::of(&received, Link::Ethernet, network()), None);
    }

    #[test]
    fn counts_only_the_teredo_packets_it_cannot_read() {
        let console = teredo_address(SERVER, CONSOLE, 50_000);
        let player = teredo_address(SERVER, PLAYER, 40_000);
        let packet = ipv6_packet(console, player, (6672, 6672), 3000);
        let envelope = teredo(CONSOLE, SERVER, (50_000, 3544), &packet);
        assert_eq!(
            read(&fragment(&envelope, 0, true, 1480)).map(|datagram| datagram.remote),
            Some(Ipv4Addr::from(PLAYER))
        );
        assert_eq!(Unread::of(&envelope, Link::Ethernet, network()), None);
        let private = teredo_address(SERVER, [192, 168, 1, 5], 40_000);
        let packet = ipv6_packet(console, private, (6672, 6672), 16);
        let dropped = teredo(CONSOLE, SERVER, (50_000, 3544), &packet);
        assert_eq!(read(&dropped), None);
        assert_eq!(Unread::of(&dropped, Link::Ethernet, network()), None);
        let packet = ipv6_packet(PLAYER_V6, console, (6672, 6672), 16);
        let native = teredo(SERVER, CONSOLE, (3544, 50_001), &packet);
        assert_eq!(read(&native), None);
        assert_eq!(
            Unread::of(&native, Link::Ethernet, network()),
            Some(Unread::Teredo)
        );
        let opaque = udp(CONSOLE, PLAYER, (50_000, 3544), 100);
        assert_eq!(read(&opaque), None);
        assert_eq!(
            Unread::of(&opaque, Link::Ethernet, network()),
            Some(Unread::Teredo)
        );
        let answer = udp(PLAYER, CONSOLE, (3544, 50_001), 100);
        assert_eq!(
            Unread::of(&answer, Link::Ethernet, network()),
            Some(Unread::Teredo)
        );
        let inside = udp(CONSOLE, [192, 168, 137, 1], (3544, 3544), 10);
        assert_eq!(Unread::of(&inside, Link::Ethernet, network()), None);
        let whole = udp(CONSOLE, PLAYER, (50_000, 3544), 3000);
        assert_eq!(
            Unread::of(&fragment(&whole, 0, true, 1480), Link::Ethernet, network()),
            Some(Unread::Teredo)
        );
        assert_eq!(
            Unread::of(
                &fragment(&whole, 185, true, 1480),
                Link::Ethernet,
                network()
            ),
            None
        );
    }

    #[test]
    fn reads_a_datagram_the_console_sends() {
        assert_eq!(
            read(&udp(CONSOLE, PLAYER, (6672, 6672), 100)),
            Some(Datagram {
                remote: Ipv4Addr::from(PLAYER),
                reading: AddressReading::Ipv4Header,
                local: Ipv4Addr::from(CONSOLE),
                hardware: Some([2, 0, 0, 0, 0, 1]),
                ports: Ports {
                    local: 6672,
                    remote: 6672
                },
                direction: Direction::Sent,
                bytes: 128,
                time: time(),
            })
        );
    }

    #[test]
    fn keeps_the_source_hardware_of_an_ethernet_frame_only() {
        assert_eq!(
            read(&udp(CONSOLE, PLAYER, (6672, 6672), 10)).map(|datagram| datagram.hardware),
            Some(Some([2, 0, 0, 0, 0, 1]))
        );
        let mut packet = Vec::new();
        PacketBuilder::ipv4(CONSOLE, PLAYER, 64)
            .udp(6672, 6672)
            .write(&mut packet, &[0; 20])
            .expect("the packet is built");
        let special = Registry::built_in();
        assert_eq!(
            Datagram::read(&packet, Link::Ip, network(), time(), &special)
                .map(|datagram| datagram.hardware),
            Some(None)
        );
    }

    #[test]
    fn keeps_each_port_on_the_side_it_belongs_to() {
        let sent = read(&udp(CONSOLE, PLAYER, (50_123, 6672), 10)).expect("a datagram");
        let received = read(&udp(PLAYER, CONSOLE, (61_455, 3074), 10)).expect("a datagram");
        assert_eq!(
            (sent.ports, received.ports),
            (
                Ports {
                    local: 50_123,
                    remote: 6672
                },
                Ports {
                    local: 3074,
                    remote: 61_455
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
        let datagram = read(&udp(PLAYER, CONSOLE, (61455, 6672), 20)).expect("a datagram");
        assert_eq!(datagram.remote, Ipv4Addr::from(PLAYER));
        assert_eq!(datagram.local, Ipv4Addr::from(CONSOLE));
        assert_eq!(datagram.direction, Direction::Received);
        assert_eq!(datagram.bytes, 48);
    }

    #[test]
    fn keeps_every_game_port() {
        for port in [3074, 3478, 6672, 49152, 65535] {
            assert!(
                read(&udp(CONSOLE, PLAYER, (port, port), 10)).is_some(),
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
            [192, 168, 18, 17],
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
    fn drops_ipv6_and_frames_it_cannot_read() {
        let builder = PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2])
            .ipv6([0xfd; 16], [0x20; 16], 64)
            .udp(6672, 6672);
        let mut frame = Vec::new();
        builder
            .write(&mut frame, &[0; 10])
            .expect("the frame is built");
        assert_eq!(read(&frame), None);
        let whole = udp(CONSOLE, PLAYER, (6672, 6672), 10);
        assert_eq!(read(&whole[..20]), None);
        assert_eq!(read(&[]), None);
    }

    const ETHERNET_BYTES: usize = 14;
    const IP_HEADER_BYTES: usize = 20;

    fn fragment(whole: &[u8], offset_in_eight_bytes: u16, has_more: bool, kept: usize) -> Vec<u8> {
        let ip_bytes = IP_HEADER_BYTES + kept;
        let mut frame = whole[..ETHERNET_BYTES + ip_bytes].to_vec();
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
        let first = read(&fragment(&whole, 0, true, 1480)).expect("the first fragment counts");
        assert_eq!((first.direction, first.bytes), (Direction::Sent, 1500));
        assert_eq!(read(&fragment(&whole, 185, true, 1480)), None);
        assert_eq!(read(&fragment(&whole, 370, false, 48)), None);
    }

    #[test]
    fn drops_the_first_fragment_of_domain_name_traffic() {
        let answer = udp([1, 1, 1, 1], CONSOLE, (53, 60795), 3000);
        assert_eq!(read(&fragment(&answer, 0, true, 1480)), None);
    }

    #[test]
    fn drops_a_first_fragment_too_short_for_its_header_or_its_own_bytes() {
        let whole = udp(CONSOLE, PLAYER, (6672, 6672), 3000);
        assert_eq!(read(&fragment(&whole, 0, true, 7)), None);
        let mut claims_less = fragment(&whole, 0, true, 1480);
        claims_less[38..40].copy_from_slice(&1000_u16.to_be_bytes());
        assert_eq!(read(&claims_less), None);
        let mut claims_most = fragment(&whole, 0, true, 8);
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
            Datagram::read(&packet, Link::Ip, network(), time(), &special)
                .map(|datagram| datagram.bytes),
            Some(48)
        );
        assert_eq!(
            Datagram::read(&packet, Link::Ethernet, network(), time(), &special),
            None
        );
    }

    #[test]
    fn reads_the_link_types_npcap_gives_ethernet_and_raw_ip_adapters() {
        assert_eq!(Link::of(pcap::Linktype::ETHERNET), Some(Link::Ethernet));
        assert_eq!(Link::of(pcap::Linktype(12)), Some(Link::Ip));
        assert_eq!(Link::of(pcap::Linktype::NULL), None);
    }
}
