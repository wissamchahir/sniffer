#[cfg(test)]
pub(crate) mod tests;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::SystemTime;

use etherparse::{
    IpNumber, Ipv4HeaderSlice, Ipv4Slice, Ipv6Header, Ipv6HeaderSlice, Ipv6Slice, LinkSlice,
    NetSlice, SlicedPacket, TcpSlice, TransportSlice, UdpHeader, UdpHeaderSlice,
};

use crate::VariantArray;
use crate::arp::Claim;
use crate::block::Subnet;
pub use crate::libpcap::Linktype;
use crate::special::Registry;
use crate::teredo::{self, TunnelReading};
#[cfg(any(test, feature = "testing"))]
use crate::test_support::THIS_COMPUTER;

const DOMAIN_NAME_PORT: u16 = 53;
const NETWORK_TIME_PORT: u16 = 123;
pub(crate) const LEFT_OUT_PORTS: [u16; 2] = [DOMAIN_NAME_PORT, NETWORK_TIME_PORT];
const TEREDO_PORT: u16 = 3544;
const RAW_IP: Linktype = Linktype(12);

#[derive(Clone, Copy, Debug, PartialEq, Eq, VariantArray)]
pub enum LinkLayer {
    Ethernet,
    Ip,
}

impl LinkLayer {
    #[must_use]
    pub fn of(link_type: Linktype) -> Option<Self> {
        match link_type {
            Linktype::ETHERNET => Some(Self::Ethernet),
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameReading {
    Datagram(Datagram),
    Unread(Unread),
    Arp(Claim),
    Syn(Syn),
}

impl FrameReading {
    #[must_use]
    pub fn of(
        frame: &[u8],
        link: LinkLayer,
        network: Subnet,
        time: SystemTime,
        special: &Registry,
    ) -> Option<Self> {
        let packet = match link {
            LinkLayer::Ethernet => SlicedPacket::from_ethernet(frame),
            LinkLayer::Ip => SlicedPacket::from_ip(frame),
        }
        .ok()?;
        if let Some(NetSlice::Arp(arp)) = &packet.net {
            return Claim::of(arp).map(Self::Arp);
        }
        if !packet.link_exts.is_empty() {
            return None;
        }
        let read = Read {
            hardware: EthernetAddresses::of(&packet),
            time,
            special,
        };
        match (&packet.net, &packet.transport) {
            (Some(net), Some(TransportSlice::Tcp(tcp))) => {
                read.syn(net, tcp, network).map(Self::Syn)
            }
            (Some(NetSlice::Ipv4(ipv4)), _) => read.ipv4(&packet, ipv4, network),
            (Some(NetSlice::Ipv6(ipv6)), _) => read.ipv6(&packet, ipv6),
            _ => None,
        }
    }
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
    pub sender_hardware: Option<[u8; 6]>,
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

impl EthernetAddresses {
    fn of(packet: &SlicedPacket<'_>) -> Option<Self> {
        match &packet.link {
            Some(LinkSlice::Ethernet2(ethernet)) => Some(Self {
                source: ethernet.source(),
                destination: ethernet.destination(),
            }),
            _ => None,
        }
    }

    fn local(self, direction: Direction) -> [u8; 6] {
        direction.pick(self.source, self.destination)
    }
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

    fn sides(&self, network: Subnet) -> Option<(Ipv4Addr, Direction)> {
        sides_of(network, self.source, self.destination)
    }

    fn tunnel(&self, direction: Direction) -> TunnelReading {
        if !self.ports.contains(&TEREDO_PORT) {
            return TunnelReading::NotTunnel;
        }
        let outer = direction.pick(self.destination, self.source);
        teredo::read(self.payload, outer, direction)
    }
}

impl Datagram {
    #[cfg(any(test, feature = "testing"))]
    #[must_use]
    pub fn sample(remote: IpAddr) -> Self {
        let syn = Syn::sample(remote);
        Self {
            remote,
            reading: match remote {
                IpAddr::V4(_) => AddressReading::Ipv4Header,
                IpAddr::V6(_) => AddressReading::Ipv6Header,
            },
            local: syn.local,
            sender_hardware: syn.sender_hardware,
            local_hardware: syn.local_hardware,
            ports: syn.ports,
            direction: Direction::Sent,
            bytes: 100,
            header: None,
            time: syn.time,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Syn {
    pub remote: IpAddr,
    pub local: IpAddr,
    pub sender_hardware: Option<[u8; 6]>,
    pub local_hardware: Option<[u8; 6]>,
    pub ports: Ports,
    pub time: SystemTime,
}

impl Syn {
    #[cfg(any(test, feature = "testing"))]
    #[must_use]
    pub fn sample(remote: IpAddr) -> Self {
        Self {
            remote,
            local: THIS_COMPUTER.into(),
            sender_hardware: None,
            local_hardware: None,
            ports: Ports {
                local: 3074,
                remote: 3074,
            },
            time: SystemTime::UNIX_EPOCH,
        }
    }
}

struct Read<'special> {
    hardware: Option<EthernetAddresses>,
    time: SystemTime,
    special: &'special Registry,
}

impl Read<'_> {
    fn keeps(&self, source_port: u16, destination_port: u16, remote: impl Into<IpAddr>) -> bool {
        is_kept_port(source_port, destination_port) && self.special.is_public(remote)
    }

    fn hardware_pair(&self, direction: Direction) -> (Option<[u8; 6]>, Option<[u8; 6]>) {
        (
            self.hardware.map(|addresses| addresses.source),
            self.hardware.map(|addresses| addresses.local(direction)),
        )
    }

    fn syn(&self, net: &NetSlice<'_>, tcp: &TcpSlice<'_>, network: Subnet) -> Option<Syn> {
        if !tcp.syn() || tcp.ack() {
            return None;
        }
        let (remote, local) = match net {
            NetSlice::Ipv4(ipv4) => {
                let header = ipv4.header();
                let (source, destination) = (header.source_addr(), header.destination_addr());
                (matches!(
                    sides_of(network, source, destination),
                    Some((_, Direction::Received))
                ) && self.special.is_public(source))
                .then_some((IpAddr::V4(source), IpAddr::V4(destination)))?
            }
            NetSlice::Ipv6(ipv6) => {
                let header = ipv6.header();
                let (source, destination) = (header.source_addr(), header.destination_addr());
                (header.next_header() == IpNumber::TCP
                    && is_local_ipv6(destination)
                    && !is_local_ipv6(source)
                    && self.special.is_public(source))
                .then_some((IpAddr::V6(source), IpAddr::V6(destination)))?
            }
            NetSlice::Arp(_) => return None,
        };
        let (sender_hardware, local_hardware) = self.hardware_pair(Direction::Received);
        Some(Syn {
            remote,
            local,
            sender_hardware,
            local_hardware,
            ports: Ports {
                local: tcp.destination_port(),
                remote: tcp.source_port(),
            },
            time: self.time,
        })
    }

    fn ipv4(
        &self,
        packet: &SlicedPacket<'_>,
        ipv4: &Ipv4Slice<'_>,
        network: Subnet,
    ) -> Option<FrameReading> {
        let parsed = Parsed::of(packet, ipv4)?;
        let (local, direction) = parsed.sides(network)?;
        let [source_port, destination_port] = parsed.ports;
        let (remote, remote_port, reading) = match parsed.tunnel(direction) {
            TunnelReading::Peer(peer) => {
                let Some(endpoint) = peer.endpoint else {
                    return Some(FrameReading::Unread(Unread::Teredo));
                };
                (endpoint.address, endpoint.port, endpoint.reading)
            }
            TunnelReading::NoPeer => return None,
            TunnelReading::NotTunnel => {
                let (remote, remote_port) = direction.pick(
                    (parsed.destination, destination_port),
                    (parsed.source, source_port),
                );
                (remote, remote_port, AddressReading::Ipv4Header)
            }
        };
        if !self.keeps(source_port, destination_port, remote) {
            return None;
        }
        let (sender_hardware, local_hardware) = self.hardware_pair(direction);
        Some(FrameReading::Datagram(Datagram {
            remote: IpAddr::V4(remote),
            reading,
            local: IpAddr::V4(local),
            sender_hardware,
            local_hardware,
            ports: Ports {
                local: direction.pick(source_port, destination_port),
                remote: remote_port,
            },
            direction,
            bytes: parsed.bytes,
            header: Some(parsed.header),
            time: self.time,
        }))
    }

    fn ipv6(&self, packet: &SlicedPacket<'_>, ipv6: &Ipv6Slice<'_>) -> Option<FrameReading> {
        let header = ipv6.header();
        if header.next_header() != IpNumber::UDP {
            return None;
        }
        let (source, destination) = (header.source_addr(), header.destination_addr());
        if destination.is_multicast() {
            return None;
        }
        let (remote, local, direction) = match (is_local_ipv6(source), is_local_ipv6(destination)) {
            (true, false) => (destination, source, Direction::Sent),
            (false, true) => (source, destination, Direction::Received),
            (false, false) => return unread_ipv6(packet),
            (true, true) => return None,
        };
        let payload = ipv6.payload().payload;
        let udp = UdpHeaderSlice::from_slice(payload).ok()?;
        if usize::from(udp.length()) < payload.len() {
            return None;
        }
        let (source_port, destination_port) = (udp.source_port(), udp.destination_port());
        if !self.keeps(source_port, destination_port, remote) {
            return None;
        }
        let (sender_hardware, local_hardware) = self.hardware_pair(direction);
        Some(FrameReading::Datagram(Datagram {
            remote: IpAddr::V6(remote),
            reading: AddressReading::Ipv6Header,
            local: IpAddr::V6(local),
            sender_hardware,
            local_hardware,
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
            bytes: header
                .payload_length()
                .saturating_add(u16::try_from(Ipv6Header::LEN).unwrap_or(u16::MAX)),
            header: Some(Header::of_ipv6(&header)),
            time: self.time,
        }))
    }
}

fn sides_of(
    network: Subnet,
    source: Ipv4Addr,
    destination: Ipv4Addr,
) -> Option<(Ipv4Addr, Direction)> {
    match (
        network.has_address(source),
        network.has_address(destination),
    ) {
        (true, false) => Some((source, Direction::Sent)),
        (false, true) => Some((destination, Direction::Received)),
        (true, true) | (false, false) => None,
    }
}

fn is_kept_port(source: u16, destination: u16) -> bool {
    ![source, destination]
        .iter()
        .any(|port| LEFT_OUT_PORTS.contains(port))
}

fn unread_ipv6(packet: &SlicedPacket<'_>) -> Option<FrameReading> {
    match &packet.transport {
        Some(TransportSlice::Udp(udp))
            if is_kept_port(udp.source_port(), udp.destination_port()) =>
        {
            Some(FrameReading::Unread(Unread::Ipv6))
        }
        _ => None,
    }
}

fn is_local_ipv6(address: Ipv6Addr) -> bool {
    address.is_unicast_link_local() || address.is_unique_local()
}

fn udp_payload<'slice>(
    packet: &SlicedPacket<'slice>,
    ipv4: &Ipv4Slice<'slice>,
) -> Option<&'slice [u8]> {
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
