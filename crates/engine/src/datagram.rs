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
            sender_hardware: None,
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
            sender_hardware: hardware.map(|addresses| addresses.source),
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
            sender_hardware: hardware.map(|addresses| addresses.source),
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
    pub sender_hardware: Option<[u8; 6]>,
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
            sender_hardware: None,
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
            sender_hardware: hardware.map(|(source, _)| source),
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
pub(crate) mod tests;
