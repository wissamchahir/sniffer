use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::SystemTime;

use etherparse::{
    IpNumber, Ipv4HeaderSlice, Ipv4Slice, Ipv6HeaderSlice, Ipv6Slice, LinkSlice, NetSlice,
    SlicedPacket, TransportSlice, UdpHeader, UdpHeaderSlice,
};

use crate::VariantArray;
use crate::block::AddressBlock;
use crate::libpcap;
use crate::special::Registry;
use crate::teredo;

const DOMAIN_NAME_PORT: u16 = 53;
const NETWORK_TIME_PORT: u16 = 123;
pub(crate) const LEFT_OUT_PORTS: [u16; 2] = [DOMAIN_NAME_PORT, NETWORK_TIME_PORT];
const TEREDO_PORT: u16 = 3544;
const RAW_IP: libpcap::Linktype = libpcap::Linktype(12);

#[derive(Clone, Copy, Debug, PartialEq, Eq, VariantArray)]
pub enum LinkLayer {
    Ethernet,
    Ip,
}

impl LinkLayer {
    #[must_use]
    pub fn of(link_type: libpcap::Linktype) -> Option<Self> {
        match link_type {
            libpcap::Linktype::ETHERNET => Some(Self::Ethernet),
            RAW_IP => Some(Self::Ip),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, VariantArray)]
pub enum Direction {
    Sent,
    Received,
}

impl Direction {
    #[must_use]
    pub fn pick<T>(self, sent: T, received: T) -> T {
        match self {
            Self::Sent => sent,
            Self::Received => received,
        }
    }

    #[must_use]
    pub fn is_received(self) -> bool {
        matches!(self, Self::Received)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddressReading {
    Ipv4Header,
    Ipv6Header,
    TeredoAddress,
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
    pub fn of(frame: &[u8], link: LinkLayer, network: AddressBlock) -> Option<Self> {
        let packet = match link {
            LinkLayer::Ethernet => SlicedPacket::from_ethernet(frame),
            LinkLayer::Ip => SlicedPacket::from_ip(frame),
        }
        .ok()?;
        if !packet.link_exts.is_empty() {
            return None;
        }
        match &packet.net {
            Some(NetSlice::Ipv6(ipv6)) => {
                let header = ipv6.header();
                let (source, destination) = (header.source_addr(), header.destination_addr());
                let has_local = is_local_ipv6(source) || is_local_ipv6(destination);
                match &packet.transport {
                    Some(TransportSlice::Udp(udp))
                        if header.next_header() == IpNumber::UDP
                            && !destination.is_multicast()
                            && !has_local =>
                    {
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
                let direction = match (
                    network.has_address(source),
                    network.has_address(destination),
                ) {
                    (true, false) => Direction::Sent,
                    (false, true) => Direction::Received,
                    (true, true) | (false, false) => return None,
                };
                let outer = direction.pick(destination, source);
                match teredo::read(udp_payload(&packet, ipv4)?, outer, direction) {
                    teredo::TunnelReading::Peer(peer) if peer.endpoint.is_none() => {
                        Some(Self::Teredo)
                    }
                    teredo::TunnelReading::Peer(_)
                    | teredo::TunnelReading::NoPeer
                    | teredo::TunnelReading::NotTunnel => None,
                }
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
pub struct Fragmentation {
    pub is_forbidden: bool,
    pub has_zero_identification: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub hop_limit: u8,
    pub differentiated_services: u8,
    pub congestion: u8,
    pub fragmentation: Option<Fragmentation>,
}

impl Header {
    fn of_ipv4(header: &Ipv4HeaderSlice<'_>) -> Self {
        Self {
            hop_limit: header.ttl(),
            differentiated_services: header.dcp().value(),
            congestion: header.ecn().value(),
            fragmentation: Some(Fragmentation {
                is_forbidden: header.dont_fragment(),
                has_zero_identification: header.identification() == 0,
            }),
        }
    }

    fn of_ipv6(header: &Ipv6HeaderSlice<'_>) -> Self {
        Self {
            hop_limit: header.hop_limit(),
            differentiated_services: header.dscp().value(),
            congestion: header.ecn().value(),
            fragmentation: None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Datagram {
    pub remote: IpAddr,
    pub reading: AddressReading,
    pub local: IpAddr,
    pub hardware: Option<[u8; 6]>,
    pub local_hardware: Option<[u8; 6]>,
    pub ports: Ports,
    pub direction: Direction,
    pub bytes: u16,
    pub header: Option<Header>,
    pub time: SystemTime,
}

#[derive(Clone, Copy)]
struct EthernetAddresses {
    source: [u8; 6],
    destination: [u8; 6],
}

struct Parsed<'frame> {
    source: Ipv4Addr,
    destination: Ipv4Addr,
    ports: [u16; 2],
    payload: &'frame [u8],
    bytes: u16,
    header: Header,
}

impl<'frame> Parsed<'frame> {
    fn of(packet: &SlicedPacket<'frame>, ipv4: &Ipv4Slice<'frame>) -> Option<Self> {
        let header = ipv4.header();
        if header.protocol() != IpNumber::UDP {
            return None;
        }
        let ports = match &packet.transport {
            Some(TransportSlice::Udp(udp)) => [udp.source_port(), udp.destination_port()],
            _ => first_fragment(&header, ipv4.payload().payload)?,
        };
        Some(Self {
            source: header.source_addr(),
            destination: header.destination_addr(),
            ports,
            payload: udp_payload(packet, ipv4)?,
            bytes: header.total_len(),
            header: Header::of_ipv4(&header),
        })
    }

    fn sides(&self, network: AddressBlock) -> Option<(Ipv4Addr, Direction)> {
        match (
            network.has_address(self.source),
            network.has_address(self.destination),
        ) {
            (true, false) => Some((self.source, Direction::Sent)),
            (false, true) => Some((self.destination, Direction::Received)),
            (true, true) | (false, false) => None,
        }
    }

    fn remote(
        &self,
        special: &Registry,
        direction: Direction,
    ) -> Option<(Ipv4Addr, u16, AddressReading)> {
        if self.ports.contains(&TEREDO_PORT) {
            let outer = direction.pick(self.destination, self.source);
            match teredo::read(self.payload, outer, direction) {
                teredo::TunnelReading::Peer(peer) => {
                    let endpoint = peer.endpoint?;
                    return special.is_public(endpoint.address).then_some((
                        endpoint.address,
                        endpoint.port,
                        endpoint.reading,
                    ));
                }
                teredo::TunnelReading::NoPeer => return None,
                teredo::TunnelReading::NotTunnel => {}
            }
        }
        let (remote, remote_port) = direction.pick(
            (self.destination, self.ports[1]),
            (self.source, self.ports[0]),
        );
        special
            .is_public(remote)
            .then_some((remote, remote_port, AddressReading::Ipv4Header))
    }
}

impl Datagram {
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn sample(remote: IpAddr) -> Self {
        Self {
            remote,
            reading: match remote {
                IpAddr::V4(_) => AddressReading::Ipv4Header,
                IpAddr::V6(_) => AddressReading::Ipv6Header,
            },
            local: crate::test_support::THIS_COMPUTER.into(),
            hardware: None,
            local_hardware: None,
            ports: Ports {
                local: 3074,
                remote: 3074,
            },
            direction: Direction::Sent,
            bytes: 100,
            header: None,
            time: SystemTime::UNIX_EPOCH,
        }
    }

    #[must_use]
    pub fn read(
        frame: &[u8],
        link: LinkLayer,
        network: AddressBlock,
        time: SystemTime,
        special: &Registry,
    ) -> Option<Self> {
        let packet = match link {
            LinkLayer::Ethernet => SlicedPacket::from_ethernet(frame),
            LinkLayer::Ip => SlicedPacket::from_ip(frame),
        }
        .ok()?;
        let hardware = match &packet.link {
            Some(LinkSlice::Ethernet2(ethernet)) => Some(EthernetAddresses {
                source: ethernet.source(),
                destination: ethernet.destination(),
            }),
            _ => None,
        };
        if !packet.link_exts.is_empty() {
            return None;
        }
        match &packet.net {
            Some(NetSlice::Ipv4(ipv4)) => {
                Self::read_ipv4(&packet, ipv4, network, time, special, hardware)
            }
            Some(NetSlice::Ipv6(ipv6)) => Self::read_ipv6(ipv6, time, special, hardware),
            Some(NetSlice::Arp(_)) | None => None,
        }
    }

    fn read_ipv4(
        packet: &SlicedPacket<'_>,
        ipv4: &Ipv4Slice<'_>,
        network: AddressBlock,
        time: SystemTime,
        special: &Registry,
        hardware: Option<EthernetAddresses>,
    ) -> Option<Self> {
        let parsed = Parsed::of(packet, ipv4)?;
        let [source_port, destination_port] = parsed.ports;
        if !is_kept_port(source_port, destination_port) {
            return None;
        }
        let (local, direction) = parsed.sides(network)?;
        let (remote, remote_port, reading) = parsed.remote(special, direction)?;
        Some(Self {
            remote: IpAddr::V4(remote),
            reading,
            local: IpAddr::V4(local),
            hardware: hardware.map(|addresses| addresses.source),
            local_hardware: hardware
                .map(|addresses| direction.pick(addresses.source, addresses.destination)),
            ports: Ports {
                local: direction.pick(source_port, destination_port),
                remote: remote_port,
            },
            direction,
            bytes: parsed.bytes,
            header: Some(parsed.header),
            time,
        })
    }

    fn read_ipv6(
        ipv6: &Ipv6Slice<'_>,
        time: SystemTime,
        special: &Registry,
        hardware: Option<EthernetAddresses>,
    ) -> Option<Self> {
        let header = ipv6.header();
        if header.next_header() != IpNumber::UDP {
            return None;
        }
        if header.destination_addr().is_multicast() {
            return None;
        }
        let payload = ipv6.payload().payload;
        let udp = UdpHeaderSlice::from_slice(payload).ok()?;
        if usize::from(udp.length()) < payload.len() {
            return None;
        }
        let (source_port, destination_port) = (udp.source_port(), udp.destination_port());
        if !is_kept_port(source_port, destination_port) {
            return None;
        }
        let (source, destination) = (header.source_addr(), header.destination_addr());
        let (remote, local, direction) = match (is_local_ipv6(source), is_local_ipv6(destination)) {
            (true, false) => (destination, source, Direction::Sent),
            (false, true) => (source, destination, Direction::Received),
            (true, true) | (false, false) => return None,
        };
        special.is_public(remote).then_some(Self {
            remote: IpAddr::V6(remote),
            reading: AddressReading::Ipv6Header,
            local: IpAddr::V6(local),
            hardware: hardware.map(|addresses| addresses.source),
            local_hardware: hardware
                .map(|addresses| direction.pick(addresses.source, addresses.destination)),
            ports: direction.pick(
                Ports {
                    local: source_port,
                    remote: destination_port,
                },
                Ports {
                    local: destination_port,
                    remote: source_port,
                },
            ),
            direction,
            bytes: header.payload_length().saturating_add(40),
            header: Some(Header::of_ipv6(&header)),
            time,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Syn {
    pub remote: IpAddr,
    pub local: IpAddr,
    pub hardware: Option<[u8; 6]>,
    pub local_hardware: Option<[u8; 6]>,
    pub ports: Ports,
    pub time: SystemTime,
}

impl Syn {
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn sample(remote: IpAddr) -> Self {
        Self {
            remote,
            local: crate::test_support::THIS_COMPUTER.into(),
            hardware: None,
            local_hardware: None,
            ports: Ports {
                local: 3074,
                remote: 3074,
            },
            time: SystemTime::UNIX_EPOCH,
        }
    }

    #[must_use]
    pub fn read(
        frame: &[u8],
        link: LinkLayer,
        network: AddressBlock,
        time: SystemTime,
        special: &Registry,
    ) -> Option<Self> {
        let packet = match link {
            LinkLayer::Ethernet => SlicedPacket::from_ethernet(frame),
            LinkLayer::Ip => SlicedPacket::from_ip(frame),
        }
        .ok()?;
        if !packet.link_exts.is_empty() {
            return None;
        }
        let Some(TransportSlice::Tcp(tcp)) = &packet.transport else {
            return None;
        };
        if !tcp.syn() || tcp.ack() {
            return None;
        }
        let (remote, local) = match &packet.net {
            Some(NetSlice::Ipv4(ipv4)) => {
                let header = ipv4.header();
                let (source, destination) = (header.source_addr(), header.destination_addr());
                (network.has_address(destination)
                    && !network.has_address(source)
                    && special.is_public(source))
                .then_some((IpAddr::V4(source), IpAddr::V4(destination)))?
            }
            Some(NetSlice::Ipv6(ipv6)) => {
                let header = ipv6.header();
                let (source, destination) = (header.source_addr(), header.destination_addr());
                (header.next_header() == IpNumber::TCP
                    && is_local_ipv6(destination)
                    && !is_local_ipv6(source)
                    && special.is_public(source))
                .then_some((IpAddr::V6(source), IpAddr::V6(destination)))?
            }
            Some(NetSlice::Arp(_)) | None => return None,
        };
        let hardware = match &packet.link {
            Some(LinkSlice::Ethernet2(ethernet)) => {
                Some((ethernet.source(), ethernet.destination()))
            }
            _ => None,
        };
        Some(Self {
            remote,
            local,
            hardware: hardware.map(|(source, _)| source),
            local_hardware: hardware.map(|(_, destination)| destination),
            ports: Ports {
                local: tcp.destination_port(),
                remote: tcp.source_port(),
            },
            time,
        })
    }
}

fn is_local_ipv6(address: Ipv6Addr) -> bool {
    address.is_unicast_link_local() || address.is_unique_local()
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
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::time::{Duration, SystemTime};

    use etherparse::{
        IpDscp, IpEcn, IpHeaders, Ipv4Extensions, Ipv4Header, Ipv6Extensions, Ipv6Header,
        PacketBuilder, PacketBuilderStep, TcpHeader, VlanId,
    };
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    use super::{
        AddressReading, Datagram, Direction, Fragmentation, Header, LinkLayer, Ports, Syn, Unread,
    };
    use crate::VariantArray;
    use crate::block::AddressBlock;
    use crate::libpcap;
    use crate::special::{self, Registry};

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
            (Piece::First, false) => {
                fragment(&frame, 0, true, 8 + datagram_specification.payload / 2)
            }
            (Piece::Later, false) => fragment(&frame, 1, false, datagram_specification.payload / 2),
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
        datagram_specification: &DatagramSpecification,
        network: AddressBlock,
    ) -> Option<(IpAddr, Direction, u16)> {
        let bytes = match (datagram_specification.piece, datagram_specification.has_tag) {
            (_, true) | (Piece::Later, false) => return None,
            (Piece::Whole, false) => {
                28 + datagram_specification.payload + datagram_specification.trailing
            }
            (Piece::First, false) => 28 + datagram_specification.payload / 2,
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
        fn reads_every_generated_frame_as_the_model_says(datagram_specification in datagram_specification(Ipv4Addr::from(CONSOLE))) {
            let special = Registry::built_in();
            let read = Datagram::read(&frame_of(&datagram_specification), LinkLayer::Ethernet, network(), time(), &special)
                .map(|datagram| (datagram.remote, datagram.direction, datagram.bytes));
            prop_assert_eq!(read, expected(&datagram_specification, network()));
        }

        #[test]
        fn reads_any_change_to_a_frame_without_panicking(
            datagram_specification in datagram_specification(Ipv4Addr::from(CONSOLE)),
            changes in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 0..4),
            kept in proptest::option::of(any::<prop::sample::Index>()),
            is_ethernet in any::<bool>(),
            first in any::<u32>(),
            prefix_length in 0_u8..=32,
        ) {
            let mut frame = frame_of(&datagram_specification);
            for (place, byte) in changes {
                let place = place.index(frame.len());
                frame[place] = byte;
            }
            if let Some(kept) = kept {
                frame.truncate(kept.index(frame.len() + 1));
            }
            let link = if is_ethernet { LinkLayer::Ethernet } else { LinkLayer::Ip };
            let network = AddressBlock::new(Ipv4Addr::from(first), prefix_length).expect("a block");
            let special = Registry::built_in();
            let read = Datagram::read(&frame, link, network, time(), &special);
            prop_assert!(read.is_none_or(|datagram| datagram.bytes >= 28 && special::is_public(datagram.remote)));
            let raw = Datagram::read(frame.get(14..).unwrap_or_default(), LinkLayer::Ip, network, time(), &special);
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
                let read = Datagram::read(&frame, link, network(), time(), &special);
                prop_assert!(read.is_none_or(|datagram| special::is_public(datagram.remote)));
                let syn = Syn::read(&frame, link, network(), time(), &special);
                prop_assert!(syn.is_none_or(|syn| special::is_public(syn.remote)));
                let _ = Unread::of(&frame, link, network());
            }
        }

        #[test]
        fn reads_a_mangled_ipv6_or_teredo_frame_without_panicking(
            seed in 0_usize..4,
            changes in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 0..8),
            kept in proptest::option::of(any::<prop::sample::Index>()),
            is_ethernet in any::<bool>(),
        ) {
            let mut frame = hostile_frame_seeds().swap_remove(seed);
            for (place, byte) in changes {
                let place = place.index(frame.len());
                frame[place] = byte;
            }
            if let Some(kept) = kept {
                frame.truncate(kept.index(frame.len() + 1));
            }
            let link = if is_ethernet { LinkLayer::Ethernet } else { LinkLayer::Ip };
            let special = Registry::built_in();
            let read = Datagram::read(&frame, link, network(), time(), &special);
            prop_assert!(read.is_none_or(|datagram| special::is_public(datagram.remote)));
            let _ = Unread::of(&frame, link, network());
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

    fn read(frame: &[u8]) -> Option<Datagram> {
        let special = Registry::built_in();
        Datagram::read(frame, LinkLayer::Ethernet, network(), time(), &special)
    }

    pub(crate) const CONSOLE_V6: [u8; 16] =
        [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x17];
    const THIS_COMPUTER_V6: [u8; 16] = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01];
    pub(crate) const PLAYER_V6: [u8; 16] = [
        0x20, 0x01, 0x48, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x07,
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
    fn reads_a_public_ipv6_peer_in_either_direction() {
        let sent = read(&ipv6_udp(CONSOLE_V6, PLAYER_V6, (50_000, 6672), 10))
            .expect("a datagram the console sends");
        assert_eq!(
            sent,
            Datagram {
                local: IpAddr::V6(Ipv6Addr::from(CONSOLE_V6)),
                hardware: Some([2, 0, 0, 0, 0, 1]),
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
        assert_eq!(received.hardware, Some([2, 0, 0, 0, 0, 1]));
        assert_eq!(received.local_hardware, Some([2, 0, 0, 0, 0, 2]));
        let mut packet = Vec::new();
        PacketBuilder::ipv6(CONSOLE_V6, PLAYER_V6, 64)
            .udp(6672, 6672)
            .write(&mut packet, &[0; 20])
            .expect("the packet is built");
        assert_eq!(
            Datagram::read(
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
        let multicast = [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xfb];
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
        link_local[0] = 0xfe;
        link_local[1] = 0x80;
        link_local[15] = 2;
        let mut unique_local = [0_u8; 16];
        unique_local[0] = 0xfd;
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
                Unread::of(&frame, LinkLayer::Ethernet, network()),
                None,
                "{peer:?} {direction}"
            );
        }
        let mut packet = Vec::new();
        PacketBuilder::ipv6(CONSOLE_V6, link_local, 64)
            .udp(6672, 6672)
            .write(&mut packet, &[0; 10])
            .expect("the packet is built");
        assert_eq!(Unread::of(&packet, LinkLayer::Ip, network()), None);
        let public: [u8; 16] = [
            0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        ];
        let both_public = ipv6_udp(public, PLAYER_V6, (6672, 6672), 10);
        assert_eq!(read(&both_public), None);
        assert_eq!(
            Unread::of(&both_public, LinkLayer::Ethernet, network()),
            Some(Unread::Ipv6)
        );
    }

    #[test]
    fn counts_no_unread_ipv6_peer_for_a_dhcpv6_reply_from_this_computer() {
        let reply = ipv6_udp(THIS_COMPUTER_V6, CONSOLE_V6, (547, 546), 40);
        assert_eq!(Unread::of(&reply, LinkLayer::Ethernet, network()), None);
    }

    #[test]
    fn does_not_count_a_readable_ipv6_peer() {
        let frame = ipv6_udp(CONSOLE_V6, PLAYER_V6, (6672, 6672), 10);
        read(&frame).expect("a readable IPv6 peer is counted");
        assert_eq!(Unread::of(&frame, LinkLayer::Ethernet, network()), None);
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
            assert_eq!(Unread::of(&frame, LinkLayer::Ethernet, network()), None);
        }
        let multicast = [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xfb];
        assert_eq!(
            Unread::of(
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
        assert_eq!(Unread::of(&tcp, LinkLayer::Ethernet, network()), None);
        let mut tagged = Vec::new();
        PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2])
            .single_vlan(VlanId::try_new(5).expect("a VLAN identifier"))
            .ipv6(CONSOLE_V6, PLAYER_V6, 64)
            .udp(6672, 6672)
            .write(&mut tagged, &[0; 10])
            .expect("the frame is built");
        assert_eq!(Unread::of(&tagged, LinkLayer::Ethernet, network()), None);
        let mut unknown = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x12, 0x34];
        unknown.extend_from_slice(&[0; 20]);
        assert_eq!(Unread::of(&unknown, LinkLayer::Ethernet, network()), None);
        assert_eq!(Unread::of(&[], LinkLayer::Ethernet, network()), None);
        let mut tcp4 = Vec::new();
        PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2])
            .ipv4(CONSOLE, PLAYER, 64)
            .tcp(50_000, 443, 1, 64_240)
            .write(&mut tcp4, &[0; 10])
            .expect("the frame is built");
        assert_eq!(Unread::of(&tcp4, LinkLayer::Ethernet, network()), None);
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
        let packet = ipv6_packet(player, console, (6672, 6672), 16);
        let received = teredo(PLAYER, CONSOLE, (3544, 50_001), &packet);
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
            Unread::of(&from_the_server, LinkLayer::Ethernet, network()),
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
            Unread::of(&frame, LinkLayer::Ethernet, network()),
            Some(Unread::Teredo),
            "the packet counts as one Sniffer can't read"
        );
    }

    #[test]
    fn counts_no_peer_in_the_router_solicitation_that_keeps_the_tunnel_open() {
        let link_local: [u8; 16] = [
            0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0x80, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
        ];
        let all_routers: [u8; 16] = [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02];
        let mut solicitation = Vec::new();
        PacketBuilder::ipv6(link_local, all_routers, 255)
            .icmpv6_raw(133, 0, [0; 4])
            .write(&mut solicitation, &[])
            .expect("the packet is built");
        let frame = teredo(CONSOLE, SERVER, (50_000, 3544), &solicitation);
        assert_eq!(read(&frame).map(|datagram| datagram.remote), None);
        assert_eq!(
            Unread::of(&frame, LinkLayer::Ethernet, network()),
            None,
            "RFC 4380 5.2.5: a router solicitation to the server carries no peer"
        );
    }

    #[test]
    fn counts_a_received_native_teredo_packet_with_an_origin_as_unread() {
        let console = teredo_address(SERVER, CONSOLE, 50_000);
        let mut payload = vec![0x00, 0x00, 0xfe, 0xae, 0xfe, 0xfd, 0xfc, 0xfb];
        payload.extend(ipv6_packet(PLAYER_V6, console, (6672, 6672), 16));
        let received = teredo(SERVER, CONSOLE, (3544, 50_001), &payload);
        assert_eq!(read(&received), None);
        assert_eq!(
            Unread::of(&received, LinkLayer::Ethernet, network()),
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
        assert_eq!(Unread::of(&envelope, LinkLayer::Ethernet, network()), None);
        let private = teredo_address(SERVER, [192, 168, 1, 5], 40_000);
        let packet = ipv6_packet(console, private, (6672, 6672), 16);
        let dropped = teredo(CONSOLE, SERVER, (50_000, 3544), &packet);
        assert_eq!(read(&dropped), None);
        assert_eq!(Unread::of(&dropped, LinkLayer::Ethernet, network()), None);
        let packet = ipv6_packet(PLAYER_V6, console, (6672, 6672), 16);
        let native = teredo(SERVER, CONSOLE, (3544, 50_001), &packet);
        assert_eq!(read(&native), None);
        assert_eq!(
            Unread::of(&native, LinkLayer::Ethernet, network()),
            Some(Unread::Teredo)
        );
        let victim = teredo_address(SERVER, [9, 9, 9, 9], 40_000);
        let packet = ipv6_packet(victim, console, (6672, 6672), 16);
        let forged = teredo(PLAYER, CONSOLE, (3544, 50_001), &packet);
        assert_eq!(read(&forged), None);
        assert_eq!(
            Unread::of(&forged, LinkLayer::Ethernet, network()),
            Some(Unread::Teredo)
        );
        let opaque = udp(CONSOLE, PLAYER, (50_000, 3544), 100);
        assert_eq!(
            read(&opaque).map(|datagram| datagram.remote),
            Some(IpAddr::V4(Ipv4Addr::from(PLAYER)))
        );
        assert_eq!(Unread::of(&opaque, LinkLayer::Ethernet, network()), None);
        let answer = udp(PLAYER, CONSOLE, (3544, 50_001), 100);
        assert_eq!(
            read(&answer).map(|datagram| datagram.remote),
            Some(IpAddr::V4(Ipv4Addr::from(PLAYER)))
        );
        assert_eq!(Unread::of(&answer, LinkLayer::Ethernet, network()), None);
        let inside = udp(CONSOLE, [192, 168, 137, 1], (3544, 3544), 10);
        assert_eq!(Unread::of(&inside, LinkLayer::Ethernet, network()), None);
        let whole = udp(CONSOLE, PLAYER, (50_000, 3544), 3000);
        assert_eq!(
            read(&first_piece(&whole, 1480)).map(|datagram| datagram.remote),
            Some(IpAddr::V4(Ipv4Addr::from(PLAYER)))
        );
        assert_eq!(
            Unread::of(&first_piece(&whole, 1480), LinkLayer::Ethernet, network()),
            None
        );
        assert_eq!(
            Unread::of(
                &middle_piece(&whole, 185, 1480),
                LinkLayer::Ethernet,
                network()
            ),
            None
        );
    }

    #[test]
    fn reads_a_game_datagram_from_a_peer_whose_port_is_3544() {
        let frame = teredo(PLAYER, CONSOLE, (3544, 3074), &[0xff; 100]);
        assert_eq!(
            read(&frame).map(|datagram| datagram.remote),
            Some(IpAddr::V4(Ipv4Addr::from(PLAYER))),
            "a payload that holds no IPv6 packet is no Teredo tunnel"
        );
        assert_eq!(Unread::of(&frame, LinkLayer::Ethernet, network()), None);
    }

    #[test]
    fn reads_a_datagram_the_console_sends() {
        assert_eq!(
            read(&udp(CONSOLE, PLAYER, (6672, 6672), 100)),
            Some(Datagram {
                local: Ipv4Addr::from(CONSOLE).into(),
                hardware: Some([2, 0, 0, 0, 0, 1]),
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

    const EXPEDITED_FORWARDING: u8 = 46;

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
        Syn::read(
            frame,
            LinkLayer::Ethernet,
            network(),
            time(),
            &Registry::built_in(),
        )
    }

    #[test]
    fn reads_a_tcp_syn_a_peer_sends_to_the_console() {
        assert_eq!(
            read_syn(&syn_between(PLAYER, CONSOLE, (50_000, 6672))),
            Some(Syn {
                remote: Ipv4Addr::from(PLAYER).into(),
                local: Ipv4Addr::from(CONSOLE).into(),
                hardware: Some([2, 0, 0, 0, 0, 1]),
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
                hardware: Some([2, 0, 0, 0, 0, 1]),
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
            Datagram::read(&packet, LinkLayer::Ip, network(), time(), &special)
                .map(|datagram| datagram.hardware),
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
            Datagram::read(&packet, LinkLayer::Ip, network(), time(), &special)
                .map(|datagram| datagram.local_hardware),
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

    const ETHERNET_BYTES: usize = 14;
    const IP_HEADER_BYTES: usize = 20;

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
            Datagram::read(&packet, LinkLayer::Ip, network(), time(), &special)
                .map(|datagram| datagram.bytes),
            Some(48)
        );
        assert_eq!(
            Datagram::read(&packet, LinkLayer::Ethernet, network(), time(), &special),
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
}
