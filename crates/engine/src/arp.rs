use std::hash::Hash;
use std::net::{IpAddr, Ipv4Addr};

use etherparse::{ArpHardwareId, ArpOperation, ArpPacketSlice, EtherType};
use foldhash::{HashMap, HashSet};

use crate::datagram::{Datagram, Direction};
use crate::peers::PEER_LIMIT;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Claim {
    address: Ipv4Addr,
    hardware: [u8; 6],
}

impl Claim {
    pub(crate) fn of(arp: &ArpPacketSlice<'_>) -> Option<Self> {
        if arp.hw_addr_type() != ArpHardwareId::ETHERNET
            || arp.proto_addr_type() != EtherType::IPV4
            || ![ArpOperation::REQUEST, ArpOperation::REPLY].contains(&arp.operation())
        {
            return None;
        }
        let hardware = <[u8; 6]>::try_from(arp.sender_hw_addr()).ok()?;
        let address = Ipv4Addr::from(<[u8; 4]>::try_from(arp.sender_protocol_addr()).ok()?);
        Self::new(address, hardware)
    }

    #[must_use]
    pub fn sent_by(datagram: &Datagram) -> Option<Self> {
        match (datagram.direction, datagram.local, datagram.sender_hardware) {
            (Direction::Sent, IpAddr::V4(address), Some(hardware)) => Self::new(address, hardware),
            _ => None,
        }
    }

    #[must_use]
    pub fn new(address: Ipv4Addr, hardware: [u8; 6]) -> Option<Self> {
        let is_unusable =
            address.is_unspecified() || hardware == [0; 6] || hardware.first()? & 1 == 1;
        (!is_unusable).then_some(Self { address, hardware })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Warning {
    AddressMoved {
        address: Ipv4Addr,
        was: [u8; 6],
        now: [u8; 6],
    },
    HardwareHoldsTwo {
        hardware: [u8; 6],
        was: Ipv4Addr,
        now: Ipv4Addr,
    },
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Watch {
    hardware_of: HashMap<Ipv4Addr, [u8; 6]>,
    address_of: HashMap<[u8; 6], Ipv4Addr>,
    warned: HashSet<Warning>,
    warnings: Vec<Warning>,
    last: Option<Claim>,
}

impl Watch {
    pub fn record(&mut self, claim: Claim) {
        if self.last.replace(claim) == Some(claim) {
            return;
        }
        let moved = self
            .hardware_of
            .get(&claim.address)
            .copied()
            .filter(|was| *was != claim.hardware);
        let held = self
            .address_of
            .get(&claim.hardware)
            .copied()
            .filter(|was| *was != claim.address);
        insert_within_limit(&mut self.hardware_of, claim.address, claim.hardware);
        insert_within_limit(&mut self.address_of, claim.hardware, claim.address);
        if let Some(was) = moved {
            self.warn(Warning::AddressMoved {
                address: claim.address,
                was,
                now: claim.hardware,
            });
        }
        if let Some(was) = held {
            self.warn(Warning::HardwareHoldsTwo {
                hardware: claim.hardware,
                was,
                now: claim.address,
            });
        }
    }

    #[must_use]
    pub fn warnings(&self) -> &[Warning] {
        &self.warnings
    }

    fn warn(&mut self, warning: Warning) {
        if self.warnings.len() < PEER_LIMIT && self.warned.insert(warning) {
            self.warnings.push(warning);
        }
    }
}

fn insert_within_limit<Key, Value>(map: &mut HashMap<Key, Value>, key: Key, value: Value)
where
    Key: Hash + Eq,
{
    if map.len() < PEER_LIMIT || map.contains_key(&key) {
        map.insert(key, value);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::hash::BuildHasher as _;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::time::SystemTime;

    use etherparse::{ArpHardwareId, ArpOperation, ArpPacket, EtherType, PacketBuilder};
    use proptest::collection;
    use proptest::prelude::*;

    use super::{Claim, PEER_LIMIT, Warning, Watch};
    use crate::block::Subnet;
    use crate::datagram::{Datagram, Direction, FrameReading, LinkLayer};
    use crate::special::Registry;
    use crate::test_support;

    pub(crate) const ROUTER: Ipv4Addr = Ipv4Addr::new(192, 168, 137, 1);
    pub(crate) const CONSOLE: Ipv4Addr = Ipv4Addr::new(192, 168, 137, 20);
    pub(crate) const PHONE: Ipv4Addr = Ipv4Addr::new(192, 168, 137, 31);
    pub(crate) const ROUTER_HARDWARE: [u8; 6] = [0x2C, 0x30, 0x33, 0x01, 0x02, 0x03];
    pub(crate) const CONSOLE_HARDWARE: [u8; 6] = [0xA4, 0xFC, 0x77, 0x01, 0x02, 0x03];
    pub(crate) const PHONE_HARDWARE: [u8; 6] = [0xB2, 0xE8, 0x59, 0x76, 0x0C, 0x90];

    pub(crate) fn arp_frame(
        operation: ArpOperation,
        hardware: [u8; 6],
        address: Ipv4Addr,
    ) -> Vec<u8> {
        let packet = ArpPacket::new(
            ArpHardwareId::ETHERNET,
            EtherType::IPV4,
            operation,
            &hardware,
            &address.octets(),
            &[0; 6],
            &[192, 168, 137, 99],
        )
        .expect("the packet is built");
        let mut frame = Vec::new();
        PacketBuilder::ethernet2(hardware, [0xFF; 6])
            .arp(packet)
            .write(&mut frame)
            .expect("the frame is built");
        frame
    }

    fn hotspot_block() -> Subnet {
        Subnet::new(Ipv4Addr::new(192, 168, 137, 0), 24).expect("a block")
    }

    fn read_claim(frame: &[u8], link: LinkLayer) -> Option<Claim> {
        match FrameReading::of(
            frame,
            link,
            hotspot_block(),
            SystemTime::UNIX_EPOCH,
            &Registry::built_in(),
        )? {
            FrameReading::Arp(claim) => Some(claim),
            FrameReading::Datagram(_) | FrameReading::Unread(_) | FrameReading::Syn(_) => None,
        }
    }

    pub(crate) fn claim(address: Ipv4Addr, hardware: [u8; 6]) -> Claim {
        Claim { address, hardware }
    }

    fn watched(claims: &[Claim]) -> Watch {
        let mut watch = Watch::default();
        for claim in claims {
            watch.record(*claim);
        }
        watch
    }

    #[test]
    fn reads_the_sender_of_an_arp_request_and_of_an_arp_reply() {
        for operation in [ArpOperation::REQUEST, ArpOperation::REPLY] {
            assert_eq!(
                read_claim(
                    &arp_frame(operation, ROUTER_HARDWARE, ROUTER),
                    LinkLayer::Ethernet
                ),
                Some(claim(ROUTER, ROUTER_HARDWARE)),
                "{operation:?}"
            );
        }
    }

    #[test]
    fn reads_no_claim_from_a_frame_that_is_not_a_plain_ipv4_arp_claim() {
        let frame = arp_frame(ArpOperation::REPLY, ROUTER_HARDWARE, ROUTER);
        assert_eq!(read_claim(&frame, LinkLayer::Ip), None);
        assert_eq!(
            read_claim(
                &arp_frame(ArpOperation(3), ROUTER_HARDWARE, ROUTER),
                LinkLayer::Ethernet
            ),
            None
        );
        assert_eq!(
            read_claim(
                &arp_frame(
                    ArpOperation::REQUEST,
                    ROUTER_HARDWARE,
                    Ipv4Addr::UNSPECIFIED
                ),
                LinkLayer::Ethernet
            ),
            None
        );
        let mut udp = Vec::new();
        PacketBuilder::ethernet2(ROUTER_HARDWARE, [0xFF; 6])
            .ipv4([192, 168, 137, 1], [192, 168, 137, 20], 64)
            .udp(1, 2)
            .write(&mut udp, &[0; 4])
            .expect("the frame is built");
        assert_eq!(read_claim(&udp, LinkLayer::Ethernet), None);
        assert_eq!(read_claim(&frame[..20], LinkLayer::Ethernet), None);
    }

    #[test]
    fn reads_no_claim_from_a_wrong_hardware_or_protocol_type_or_length() {
        let frame = arp_frame(ArpOperation::REPLY, ROUTER_HARDWARE, ROUTER);
        let start = frame.len() - 28;
        for (offset, value) in [(1, 6), (3, 0xDD), (4, 8), (5, 16)] {
            let mut changed = frame.clone();
            changed[start + offset] = value;
            assert_eq!(read_claim(&changed, LinkLayer::Ethernet), None, "{offset}");
        }
    }

    #[test]
    fn reads_the_console_as_the_sender_of_a_datagram_it_sent_and_nobody_from_one_it_received() {
        let sent = Datagram {
            local: IpAddr::V4(CONSOLE),
            sender_hardware: Some(CONSOLE_HARDWARE),
            direction: Direction::Sent,
            ..Datagram::sample(Ipv4Addr::new(74, 125, 250, 129).into())
        };
        assert_eq!(
            Claim::sent_by(&sent),
            Some(claim(CONSOLE, CONSOLE_HARDWARE))
        );
        for (case, unclaiming) in [
            (
                "received",
                Datagram {
                    direction: Direction::Received,
                    ..sent
                },
            ),
            (
                "no hardware",
                Datagram {
                    sender_hardware: None,
                    ..sent
                },
            ),
            (
                "IPv6",
                Datagram {
                    local: IpAddr::V6(Ipv6Addr::LOCALHOST),
                    ..sent
                },
            ),
        ] {
            assert_eq!(Claim::sent_by(&unclaiming), None, "{case}");
        }
    }

    #[test]
    fn reads_no_claim_from_a_sender_that_cannot_own_an_address() {
        for hardware in [[0; 6], [0xFF; 6], [0x01, 0, 0x5E, 0, 0, 1]] {
            assert_eq!(Claim::new(ROUTER, hardware), None);
        }
        assert_eq!(Claim::new(Ipv4Addr::UNSPECIFIED, ROUTER_HARDWARE), None);
        assert_eq!(
            Claim::new(ROUTER, ROUTER_HARDWARE),
            Some(claim(ROUTER, ROUTER_HARDWARE))
        );
    }

    #[test]
    fn warns_about_nothing_on_a_normal_network() {
        let watch = watched(&[
            claim(ROUTER, ROUTER_HARDWARE),
            claim(CONSOLE, CONSOLE_HARDWARE),
            claim(PHONE, PHONE_HARDWARE),
            claim(ROUTER, ROUTER_HARDWARE),
            claim(CONSOLE, CONSOLE_HARDWARE),
            claim(PHONE, PHONE_HARDWARE),
            claim(ROUTER, ROUTER_HARDWARE),
        ]);
        assert_eq!(watch.warnings(), []);
    }

    #[test]
    fn warns_once_each_for_the_two_signs_of_a_spoofer_however_often_it_repeats() {
        let mut claims = vec![claim(ROUTER, ROUTER_HARDWARE), claim(PHONE, PHONE_HARDWARE)];
        claims.extend([claim(ROUTER, PHONE_HARDWARE); 5]);
        let watch = watched(&claims);
        assert_eq!(
            watch.warnings(),
            [
                Warning::AddressMoved {
                    address: ROUTER,
                    was: ROUTER_HARDWARE,
                    now: PHONE_HARDWARE,
                },
                Warning::HardwareHoldsTwo {
                    hardware: PHONE_HARDWARE,
                    was: PHONE,
                    now: ROUTER,
                },
            ]
        );
    }

    #[test]
    fn warns_when_an_address_changes_hardware_address() {
        let watch = watched(&[
            claim(CONSOLE, CONSOLE_HARDWARE),
            claim(CONSOLE, PHONE_HARDWARE),
        ]);
        assert_eq!(
            watch.warnings(),
            [Warning::AddressMoved {
                address: CONSOLE,
                was: CONSOLE_HARDWARE,
                now: PHONE_HARDWARE,
            }]
        );
    }

    #[test]
    fn warns_when_two_addresses_claim_one_hardware_address() {
        let watch = watched(&[
            claim(CONSOLE, CONSOLE_HARDWARE),
            claim(PHONE, CONSOLE_HARDWARE),
        ]);
        assert_eq!(
            watch.warnings(),
            [Warning::HardwareHoldsTwo {
                hardware: CONSOLE_HARDWARE,
                was: CONSOLE,
                now: PHONE,
            }]
        );
    }

    #[test]
    fn each_watch_hashes_addresses_and_hardware_with_its_own_random_seed() {
        let first = Watch::default();
        let second = Watch::default();
        assert_ne!(
            first.hardware_of.hasher().hash_one(CONSOLE),
            second.hardware_of.hasher().hash_one(CONSOLE)
        );
        assert_ne!(
            first.address_of.hasher().hash_one(CONSOLE_HARDWARE),
            second.address_of.hasher().hash_one(CONSOLE_HARDWARE)
        );
    }

    #[test]
    fn warns_again_when_an_address_goes_back_to_the_hardware_it_had() {
        let watch = watched(&[
            claim(ROUTER, ROUTER_HARDWARE),
            claim(ROUTER, PHONE_HARDWARE),
            claim(ROUTER, ROUTER_HARDWARE),
            claim(ROUTER, ROUTER_HARDWARE),
        ]);
        assert_eq!(
            watch.warnings(),
            [
                Warning::AddressMoved {
                    address: ROUTER,
                    was: ROUTER_HARDWARE,
                    now: PHONE_HARDWARE,
                },
                Warning::AddressMoved {
                    address: ROUTER,
                    was: PHONE_HARDWARE,
                    now: ROUTER_HARDWARE,
                },
            ]
        );
    }

    fn numbered(index: u32) -> Claim {
        let [_, high, middle, low] = index.to_be_bytes();
        claim(
            Ipv4Addr::from(0x0A00_0000_u32.saturating_add(index)),
            [0x02, 0, high, middle, low, 1],
        )
    }

    #[test]
    fn warns_about_a_change_only_for_an_address_it_still_keeps() {
        let limit = u32::try_from(PEER_LIMIT).expect("a small number");
        let mut watch = Watch::default();
        for index in 0..limit {
            watch.record(numbered(index));
        }
        let left_out = claim(Ipv4Addr::new(10, 255, 0, 1), PHONE_HARDWARE);
        watch.record(left_out);
        watch.record(claim(left_out.address, CONSOLE_HARDWARE));
        assert_eq!(watch.warnings(), []);
        watch.record(claim(numbered(0).address, CONSOLE_HARDWARE));
        assert_eq!(watch.warnings().len(), 1);
    }

    #[test]
    fn keeps_no_more_warnings_than_it_can_hold() {
        let hardware = [0x02, 0, 0, 0, 0, 1];
        let mut watch = Watch::default();
        for index in 0..u32::try_from(PEER_LIMIT + 5).expect("a small number") {
            watch.record(claim(
                Ipv4Addr::from(0x0A00_0000_u32.saturating_add(index)),
                hardware,
            ));
        }
        assert_eq!(watch.warnings().len(), PEER_LIMIT);
    }

    proptest! {
        #![proptest_config(test_support::fixed(256))]

        #[test]
        fn warns_the_same_whether_or_not_each_claim_comes_twice_in_a_row(
            picks in collection::vec((0_usize..3, 0_usize..3), 0..40),
        ) {
            let addresses = [ROUTER, CONSOLE, PHONE];
            let hardware = [ROUTER_HARDWARE, CONSOLE_HARDWARE, PHONE_HARDWARE];
            let claims: Vec<Claim> = picks
                .iter()
                .filter_map(|(address, held)| {
                    Some(claim(*addresses.get(*address)?, *hardware.get(*held)?))
                })
                .collect();
            let doubled: Vec<Claim> = claims.iter().flat_map(|each| [*each, *each]).collect();
            let once = watched(&claims);
            let twice = watched(&doubled);
            prop_assert_eq!(twice.warnings(), once.warnings());
        }

        #[test]
        fn reads_any_bytes_without_panicking(frame in collection::vec(any::<u8>(), 0..80)) {
            let _ignored = read_claim(&frame, LinkLayer::Ethernet);
        }
    }
}
