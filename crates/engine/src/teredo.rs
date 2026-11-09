use std::net::{Ipv4Addr, Ipv6Addr};

use etherparse::Ipv6HeaderSlice;

use crate::datagram::{AddressReading, Direction};

const TEREDO_PREFIX: [u16; 2] = [0x2001, 0x0000];
const ORIGIN_INDICATION: [u8; 2] = [0x00, 0x00];
const AUTHENTICATION: [u8; 2] = [0x00, 0x01];
const AUTHENTICATION_FIXED_LENGTH: usize = 4 + 8 + 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TeredoPeer {
    pub(crate) address: Ipv6Addr,
    pub(crate) endpoint: Option<Endpoint>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Endpoint {
    pub(crate) address: Ipv4Addr,
    pub(crate) port: u16,
    pub(crate) reading: AddressReading,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct OriginIndication {
    address: Ipv4Addr,
    port: u16,
}

pub(crate) fn peer(payload: &[u8], direction: Direction) -> Option<TeredoPeer> {
    let (origin, packet) = parts(payload)?;
    let header = Ipv6HeaderSlice::from_slice(packet).ok()?;
    let (local, remote) = match direction {
        Direction::Sent => (header.source_addr(), header.destination_addr()),
        Direction::Received => (header.destination_addr(), header.source_addr()),
    };
    if !is_teredo(local) || !is_remote(remote) || remote == local {
        return None;
    }
    let endpoint = match mapped(remote) {
        Some((address, port)) => Some(Endpoint {
            address,
            port,
            reading: AddressReading::TeredoAddress,
        }),
        None if direction == Direction::Received => origin.map(|origin| Endpoint {
            address: origin.address,
            port: origin.port,
            reading: AddressReading::OriginIndication,
        }),
        None => None,
    };
    Some(TeredoPeer {
        address: remote,
        endpoint,
    })
}

fn parts(payload: &[u8]) -> Option<(Option<OriginIndication>, &[u8])> {
    let mut payload = payload;
    if payload.starts_with(&AUTHENTICATION) {
        let [_, _, identifier, authentication] = payload.get(..4)?.try_into().ok()?;
        let length =
            AUTHENTICATION_FIXED_LENGTH + usize::from(identifier) + usize::from(authentication);
        payload = payload.get(length..)?;
    }
    let mut origin = None;
    if payload.starts_with(&ORIGIN_INDICATION) {
        let [_, _, port_high, port_low, first, second, third, fourth] =
            payload.get(..8)?.try_into().ok()?;
        origin = Some(OriginIndication {
            address: Ipv4Addr::from(u32::from_be_bytes([first, second, third, fourth]) ^ u32::MAX),
            port: u16::from_be_bytes([port_high, port_low]) ^ u16::MAX,
        });
        payload = payload.get(8..)?;
    }
    Some((origin, payload))
}

fn is_teredo(address: Ipv6Addr) -> bool {
    address.segments()[..2] == TEREDO_PREFIX
}

fn is_remote(address: Ipv6Addr) -> bool {
    !(address.is_unspecified()
        || address.is_loopback()
        || address.is_multicast()
        || address.is_unicast_link_local()
        || address.is_unique_local())
}

fn mapped(address: Ipv6Addr) -> Option<(Ipv4Addr, u16)> {
    if !is_teredo(address) {
        return None;
    }
    let segments = address.segments();
    let port = !segments[5];
    let client = (u32::from(segments[6]) << 16) | u32::from(segments[7]);
    Some((Ipv4Addr::from(!client), port))
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use etherparse::PacketBuilder;

    use super::{Endpoint, TeredoPeer, peer};
    use crate::datagram::{AddressReading, Direction};

    const CONSOLE: [u8; 16] = [
        0x20, 0x01, 0x00, 0x00, 0x41, 0x36, 0xe3, 0x78, 0x80, 0x00, 0x3c, 0xaf, 0x3f, 0x57, 0x76,
        0xe8,
    ];
    const PLAYER: [u8; 16] = [
        0x20, 0x01, 0x00, 0x00, 0x41, 0x36, 0xe3, 0x78, 0x80, 0x00, 0x63, 0xbf, 0xae, 0xf3, 0xd7,
        0xf8,
    ];
    const NATIVE: [u8; 16] = [
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x07,
    ];

    fn packet(source: [u8; 16], destination: [u8; 16]) -> Vec<u8> {
        let mut packet = Vec::new();
        PacketBuilder::ipv6(source, destination, 64)
            .udp(6672, 6672)
            .write(&mut packet, &[0; 16])
            .expect("the packet is built");
        packet
    }

    #[test]
    fn reads_the_mapped_address_a_teredo_address_carries() {
        let endpoint = Some(Endpoint {
            address: Ipv4Addr::new(81, 12, 40, 7),
            port: 40_000,
            reading: AddressReading::TeredoAddress,
        });
        let some = |address| Some(TeredoPeer { address, endpoint });
        assert_eq!(
            peer(&packet(CONSOLE, PLAYER), Direction::Sent),
            some(PLAYER.into())
        );
        assert_eq!(
            peer(&packet(PLAYER, CONSOLE), Direction::Received),
            some(PLAYER.into())
        );
    }

    #[test]
    fn reads_the_example_address_from_the_rfc() {
        let example = "2001:0:4136:e378:8000:63bf:3fff:fdd2"
            .parse()
            .expect("an address");
        assert_eq!(
            super::mapped(example),
            Some((Ipv4Addr::new(192, 0, 2, 45), 40_000))
        );
    }

    #[test]
    fn reads_the_origin_a_received_packet_carries() {
        let mut payload = vec![0x00, 0x00, 0xfe, 0xae, 0xfe, 0xfd, 0xfc, 0xfb];
        payload.extend(packet(NATIVE, CONSOLE));
        assert_eq!(
            peer(&payload, Direction::Received),
            Some(TeredoPeer {
                address: NATIVE.into(),
                endpoint: Some(Endpoint {
                    address: Ipv4Addr::new(1, 2, 3, 4),
                    port: 337,
                    reading: AddressReading::OriginIndication,
                }),
            })
        );
        assert_eq!(peer(&payload, Direction::Sent), None);
        assert_eq!(
            peer(&packet(NATIVE, CONSOLE), Direction::Received),
            Some(TeredoPeer {
                address: NATIVE.into(),
                endpoint: None,
            })
        );
        assert_eq!(
            peer(&packet(CONSOLE, NATIVE), Direction::Sent),
            Some(TeredoPeer {
                address: NATIVE.into(),
                endpoint: None,
            })
        );
    }

    #[test]
    fn reads_past_an_authentication_header_to_the_origin_and_packet() {
        let mut payload = vec![0x00, 0x01, 0x02, 0x03];
        payload.extend([0; 2 + 3 + 8 + 1]);
        payload.extend([0x00, 0x00, 0xfe, 0xae, 0xfe, 0xfd, 0xfc, 0xfb]);
        payload.extend(packet(NATIVE, CONSOLE));
        assert_eq!(
            peer(&payload, Direction::Received).map(|peer| (
                peer.address,
                peer.endpoint
                    .map(|endpoint| (endpoint.address, endpoint.port, endpoint.reading))
            )),
            Some((
                NATIVE.into(),
                Some((
                    Ipv4Addr::new(1, 2, 3, 4),
                    337,
                    AddressReading::OriginIndication
                ))
            ))
        );
    }

    #[test]
    fn reads_no_peer_from_a_remote_that_is_not_global() {
        for remote in [
            Ipv6Addr::UNSPECIFIED,
            Ipv6Addr::LOCALHOST,
            "fe80::1".parse().expect("an address"),
            "fd00::1".parse().expect("an address"),
            "ff02::1".parse().expect("an address"),
        ] {
            assert_eq!(
                peer(&packet(remote.octets(), CONSOLE), Direction::Received),
                None,
                "{remote}"
            );
        }
    }

    #[test]
    fn reads_no_peer_from_the_console_itself() {
        assert_eq!(peer(&packet(CONSOLE, CONSOLE), Direction::Sent), None);
        assert_eq!(peer(&packet(CONSOLE, CONSOLE), Direction::Received), None);
    }

    #[test]
    fn reads_no_peer_from_a_packet_that_does_not_carry_one() {
        assert_eq!(peer(&[], Direction::Sent), None);
        assert_eq!(peer(&[0x00, 0x00, 0x01], Direction::Sent), None);
        assert_eq!(peer(&[0x00, 0x01, 0x00], Direction::Received), None);
        assert_eq!(
            peer(&[0x00, 0x01, 0xff, 0xff, 0], Direction::Received),
            None
        );
        assert_eq!(peer(&packet(NATIVE, CONSOLE), Direction::Sent), None);
        let mut changed = packet(CONSOLE, PLAYER);
        changed[0] = 0x40;
        assert_eq!(peer(&changed, Direction::Sent), None);
        assert_eq!(
            peer(
                &packet(
                    [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                    CONSOLE
                ),
                Direction::Received
            ),
            None
        );
    }
}
