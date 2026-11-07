use std::net::Ipv4Addr;
use std::time::SystemTime;

use etherparse::{IpNumber, NetSlice, SlicedPacket, TransportSlice};

use crate::block::AddressBlock;
use crate::special;

const DOMAIN_NAME_PORT: u16 = 53;
const NETWORK_TIME_PORT: u16 = 123;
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
pub struct Datagram {
    pub remote: Ipv4Addr,
    pub local: Ipv4Addr,
    pub direction: Direction,
    pub bytes: u16,
    pub time: SystemTime,
}

impl Datagram {
    #[must_use]
    pub fn read(frame: &[u8], link: Link, network: AddressBlock, time: SystemTime) -> Option<Self> {
        let packet = match link {
            Link::Ethernet => SlicedPacket::from_ethernet(frame),
            Link::Ip => SlicedPacket::from_ip(frame),
        }
        .ok()?;
        let Some(NetSlice::Ipv4(ipv4)) = &packet.net else {
            return None;
        };
        let header = ipv4.header();
        if header.protocol() != IpNumber::UDP || carries_infrastructure(packet.transport.as_ref()) {
            return None;
        }
        let (source, destination) = (header.source_addr(), header.destination_addr());
        let (remote, local, direction) =
            match (network.contains(source), network.contains(destination)) {
                (true, false) => (destination, source, Direction::Sent),
                (false, true) => (source, destination, Direction::Received),
                (true, true) | (false, false) => return None,
            };
        special::is_public(remote).then_some(Self {
            remote,
            local,
            direction,
            bytes: header.total_len(),
            time,
        })
    }
}

fn carries_infrastructure(transport: Option<&TransportSlice<'_>>) -> bool {
    let Some(TransportSlice::Udp(udp)) = transport else {
        return false;
    };
    [udp.source_port(), udp.destination_port()]
        .iter()
        .any(|port| [DOMAIN_NAME_PORT, NETWORK_TIME_PORT].contains(port))
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::time::{Duration, SystemTime};

    use etherparse::PacketBuilder;

    use super::{Datagram, Direction, Link};
    use crate::block::AddressBlock;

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
        Datagram::read(frame, Link::Ethernet, network(), time())
    }

    #[test]
    fn reads_a_datagram_the_console_sends() {
        assert_eq!(
            read(&udp(CONSOLE, PLAYER, (6672, 6672), 100)),
            Some(Datagram {
                remote: Ipv4Addr::from(PLAYER),
                local: Ipv4Addr::from(CONSOLE),
                direction: Direction::Sent,
                bytes: 128,
                time: time(),
            })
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
        for port in [3074, 3478, 3544, 6672, 49152, 65535] {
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

    #[test]
    fn counts_a_fragment_whose_ports_it_cannot_see() {
        let mut frame = udp(CONSOLE, PLAYER, (6672, 6672), 10);
        frame[20] = 0x20;
        let header_checksum = etherparse::Ipv4HeaderSlice::from_slice(&frame[14..])
            .expect("a header")
            .to_header()
            .calc_header_checksum();
        frame[24..26].copy_from_slice(&header_checksum.to_be_bytes());
        assert_eq!(
            read(&frame).map(|datagram| datagram.direction),
            Some(Direction::Sent)
        );
    }

    #[test]
    fn reads_raw_ip_from_an_adapter_without_ethernet() {
        let mut packet = Vec::new();
        PacketBuilder::ipv4(CONSOLE, PLAYER, 64)
            .udp(6672, 6672)
            .write(&mut packet, &[0; 20])
            .expect("the packet is built");
        assert_eq!(
            Datagram::read(&packet, Link::Ip, network(), time()).map(|datagram| datagram.bytes),
            Some(48)
        );
        assert_eq!(
            Datagram::read(&packet, Link::Ethernet, network(), time()),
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
