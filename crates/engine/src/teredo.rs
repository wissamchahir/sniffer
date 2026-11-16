use std::net::{Ipv4Addr, Ipv6Addr};

use etherparse::Ipv6HeaderSlice;

use crate::datagram::{AddressReading, Direction};

const TEREDO_PREFIX: [u16; 2] = [0x2001, 0x0000];
const ORIGIN_INDICATION: [u8; 2] = [0x00, 0x00];
const AUTHENTICATION: [u8; 2] = [0x00, 0x01];
const AUTHENTICATION_HEADER_LENGTH: usize = 4;
const AUTHENTICATION_NONCE_LENGTH: usize = 8;
const AUTHENTICATION_CONFIRMATION_LENGTH: usize = 1;
const AUTHENTICATION_FIXED_LENGTH: usize =
    AUTHENTICATION_HEADER_LENGTH + AUTHENTICATION_NONCE_LENGTH + AUTHENTICATION_CONFIRMATION_LENGTH;
const ORIGIN_INDICATION_LENGTH: usize = 8;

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
pub(crate) enum TunnelReading {
    NotTunnel,
    NoPeer,
    Peer(TeredoPeer),
}

pub(crate) fn read(payload: &[u8], outer: Ipv4Addr, direction: Direction) -> TunnelReading {
    let Some(packet) = parts(payload) else {
        return TunnelReading::NotTunnel;
    };
    let Ok(header) = Ipv6HeaderSlice::from_slice(packet) else {
        return TunnelReading::NotTunnel;
    };
    let (local, remote) = direction.pick(
        (header.source_addr(), header.destination_addr()),
        (header.destination_addr(), header.source_addr()),
    );
    if !is_teredo(local) || !is_remote(remote) || remote == local {
        return TunnelReading::NoPeer;
    }
    let endpoint = mapped(remote)
        .filter(|(address, _)| !direction.is_received() || outer == *address)
        .map(|(address, port)| Endpoint {
            address,
            port,
            reading: AddressReading::TeredoAddress,
        });
    TunnelReading::Peer(TeredoPeer {
        address: remote,
        endpoint,
    })
}

fn parts(mut payload: &[u8]) -> Option<&[u8]> {
    if payload.starts_with(&AUTHENTICATION) {
        let [_, _, identifier, authentication] = payload
            .get(..AUTHENTICATION_HEADER_LENGTH)?
            .try_into()
            .ok()?;
        let length = AUTHENTICATION_FIXED_LENGTH
            .saturating_add(usize::from(identifier))
            .saturating_add(usize::from(authentication));
        payload = payload.get(length..)?;
    }
    if payload.starts_with(&ORIGIN_INDICATION) {
        payload = payload.get(ORIGIN_INDICATION_LENGTH..)?;
    }
    Some(payload)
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

pub(crate) fn mapped(address: Ipv6Addr) -> Option<(Ipv4Addr, u16)> {
    if !is_teredo(address) {
        return None;
    }
    let segments = address.segments();
    let port = !segments[5];
    let client = (u32::from(segments[6]) << u16::BITS) | u32::from(segments[7]);
    Some((Ipv4Addr::from(!client), port))
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use etherparse::PacketBuilder;

    use super::{Endpoint, TeredoPeer, TunnelReading, read};
    use crate::datagram::{AddressReading, Direction};

    const SERVER: Ipv4Addr = Ipv4Addr::new(65, 54, 227, 120);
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

    fn peer(payload: &[u8], outer: Ipv4Addr, direction: Direction) -> Option<TeredoPeer> {
        match read(payload, outer, direction) {
            TunnelReading::Peer(peer) => Some(peer),
            TunnelReading::NotTunnel | TunnelReading::NoPeer => None,
        }
    }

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
            peer(&packet(CONSOLE, PLAYER), SERVER, Direction::Sent),
            some(PLAYER.into())
        );
        assert_eq!(
            peer(&packet(PLAYER, CONSOLE), SERVER, Direction::Received),
            Some(TeredoPeer {
                address: PLAYER.into(),
                endpoint: None,
            }),
            "a packet the server relays names no endpoint, since Sniffer can't know the server"
        );
        assert_eq!(
            peer(
                &packet(PLAYER, CONSOLE),
                Ipv4Addr::new(81, 12, 40, 7),
                Direction::Received
            ),
            some(PLAYER.into())
        );
    }

    #[test]
    fn tells_no_tunnel_from_a_tunnel_that_names_no_peer() {
        assert_eq!(
            read(&[0xff; 40], SERVER, Direction::Sent),
            TunnelReading::NotTunnel
        );
        assert_eq!(
            read(&packet(NATIVE, CONSOLE), SERVER, Direction::Sent),
            TunnelReading::NoPeer
        );
    }

    #[test]
    fn reads_the_example_addresses_of_rfc_6081_figure_2() {
        for (example, mapped) in [
            (
                "2001:0:cb00:7178:0:efff:3fff:fdfe",
                (Ipv4Addr::new(192, 0, 2, 1), 4_096),
            ),
            (
                "2001:0:c633:6476:0:dfff:3fff:fdf5",
                (Ipv4Addr::new(192, 0, 2, 10), 8_192),
            ),
        ] {
            let address = example.parse().expect("an address");
            assert_eq!(super::mapped(address), Some(mapped), "{example}");
        }
    }

    #[test]
    fn ignores_the_origin_a_received_packet_carries() {
        let native = Some(TeredoPeer {
            address: NATIVE.into(),
            endpoint: None,
        });
        let mut payload = vec![0x00, 0x00, 0xfe, 0xae, 0xfe, 0xfd, 0xfc, 0xfb];
        payload.extend(packet(NATIVE, CONSOLE));
        assert_eq!(peer(&payload, SERVER, Direction::Received), native);
        assert_eq!(
            peer(&packet(NATIVE, CONSOLE), SERVER, Direction::Received),
            native
        );
        assert_eq!(peer(&payload, SERVER, Direction::Sent), None);
        assert_eq!(
            peer(&packet(CONSOLE, NATIVE), SERVER, Direction::Sent),
            native
        );
    }

    #[test]
    fn reads_past_an_authentication_header_and_an_origin_to_the_packet() {
        let mut payload = vec![0x00, 0x01, 0x02, 0x03];
        payload.extend([0; 2 + 3 + 8 + 1]);
        payload.extend([0x00, 0x00, 0xfe, 0xae, 0xfe, 0xfd, 0xfc, 0xfb]);
        payload.extend(packet(NATIVE, CONSOLE));
        assert_eq!(
            peer(&payload, SERVER, Direction::Received).map(|peer| (peer.address, peer.endpoint)),
            Some((NATIVE.into(), None))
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
                peer(
                    &packet(remote.octets(), CONSOLE),
                    SERVER,
                    Direction::Received
                ),
                None,
                "{remote}"
            );
        }
    }

    #[test]
    fn reads_no_peer_from_the_console_itself() {
        assert_eq!(
            peer(&packet(CONSOLE, CONSOLE), SERVER, Direction::Sent),
            None
        );
        assert_eq!(
            peer(&packet(CONSOLE, CONSOLE), SERVER, Direction::Received),
            None
        );
    }

    #[test]
    fn reads_no_peer_from_a_packet_that_does_not_carry_one() {
        assert_eq!(peer(&[], SERVER, Direction::Sent), None);
        assert_eq!(peer(&[0x00, 0x00, 0x01], SERVER, Direction::Sent), None);
        assert_eq!(peer(&[0x00, 0x01, 0x00], SERVER, Direction::Received), None);
        assert_eq!(
            peer(&[0x00, 0x01, 0xff, 0xff, 0], SERVER, Direction::Received),
            None
        );
        assert_eq!(
            peer(&packet(NATIVE, CONSOLE), SERVER, Direction::Sent),
            None
        );
        let mut changed = packet(CONSOLE, PLAYER);
        changed[0] = 0x40;
        assert_eq!(peer(&changed, SERVER, Direction::Sent), None);
        assert_eq!(
            peer(
                &packet(
                    [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                    CONSOLE
                ),
                SERVER,
                Direction::Received
            ),
            None
        );
    }
}
