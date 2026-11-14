use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::IpAddr;
use std::time::SystemTime;

use crate::datagram::Datagram;
use crate::devices::Devices;
use crate::gaps::Gaps;
use crate::ports::PortTrail;
use crate::rates::Rates;
use crate::sizes::{Average, Sizes};
use crate::text;

pub const PEER_LIMIT: usize = 20_000;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PacketsBeforeConsoleSent {
    packets: u64,
    addresses: HashSet<IpAddr>,
}

impl PacketsBeforeConsoleSent {
    fn record(&mut self, address: IpAddr) {
        self.packets = self.packets.saturating_add(1);
        if self.addresses.len() < PEER_LIMIT {
            self.addresses.insert(address);
        }
    }

    #[must_use]
    pub fn packets(&self) -> u64 {
        self.packets
    }

    #[must_use]
    pub fn addresses(&self) -> usize {
        self.addresses.len()
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Traffic {
    pub packets: u64,
    pub bytes: u64,
    pub sizes: Option<Sizes>,
}

impl Traffic {
    pub(crate) fn add(&mut self, bytes: u16) {
        self.packets = self.packets.saturating_add(1);
        self.bytes = self.bytes.saturating_add(u64::from(bytes));
        match &mut self.sizes {
            Some(sizes) => sizes.add(bytes),
            None => self.sizes = Some(Sizes::starting(bytes)),
        }
    }

    #[must_use]
    pub fn average_size(&self) -> Option<Average> {
        Average::of(self.bytes, self.packets)
    }
}

impl fmt::Display for Traffic {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{}, {}",
            text::size(self.bytes),
            text::counted(self.packets, "packet", "packets")
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Peer {
    pub address: IpAddr,
    pub remote_ports: PortTrail,
    pub local_ports: PortTrail,
    pub sent: Traffic,
    pub received: Traffic,
    pub sent_rates: Rates,
    pub received_rates: Rates,
    pub received_gaps: Gaps,
    pub last_packet: SystemTime,
}

impl Peer {
    fn starting(datagram: Datagram) -> Self {
        let mut peer = Self {
            address: datagram.remote,
            remote_ports: PortTrail::of(datagram.ports.remote),
            local_ports: PortTrail::of(datagram.ports.local),
            sent: Traffic::default(),
            received: Traffic::default(),
            sent_rates: Rates::default(),
            received_rates: Rates::default(),
            received_gaps: Gaps::default(),
            last_packet: datagram.time,
        };
        peer.add(datagram);
        peer
    }

    fn add(&mut self, datagram: Datagram) {
        datagram
            .direction
            .pick(&mut self.sent, &mut self.received)
            .add(datagram.bytes);
        datagram
            .direction
            .pick(&mut self.sent_rates, &mut self.received_rates)
            .add(datagram.time, datagram.bytes);
        if datagram.direction.is_received() {
            self.received_gaps.add(datagram.time);
        }
        self.remote_ports.add(datagram.ports.remote);
        self.local_ports.add(datagram.ports.local);
        self.last_packet = self.last_packet.max(datagram.time);
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Peers {
    by_address: HashMap<IpAddr, Peer>,
    arrival_order: Vec<IpAddr>,
}

impl Peers {
    pub fn record(&mut self, datagram: Datagram, limit: usize) -> Admission {
        let remote = datagram.remote;
        match self.by_address.entry(remote) {
            Entry::Occupied(mut entry) => {
                entry.get_mut().add(datagram);
                Admission::Kept { is_new: false }
            }
            Entry::Vacant(entry) => {
                if datagram.direction.is_received() {
                    return Admission::Unanswered;
                }
                if self.arrival_order.len() >= limit {
                    return Admission::LeftOut;
                }
                self.arrival_order.push(remote);
                entry.insert(Peer::starting(datagram));
                Admission::Kept { is_new: true }
            }
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = &Peer> {
        self.arrival_order
            .iter()
            .filter_map(|address| self.by_address.get(address))
    }

    #[must_use]
    pub fn get(&self, address: IpAddr) -> Option<&Peer> {
        self.by_address.get(&address)
    }

    #[must_use]
    pub fn count(&self) -> usize {
        self.arrival_order.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.arrival_order.is_empty()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admission {
    Kept { is_new: bool },
    Unanswered,
    LeftOut,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Roster {
    peers: Peers,
    devices: Devices,
    packets_before_console_sent: PacketsBeforeConsoleSent,
    left_out: u64,
    limit: usize,
}

impl Default for Roster {
    fn default() -> Self {
        Self {
            peers: Peers::default(),
            devices: Devices::default(),
            packets_before_console_sent: PacketsBeforeConsoleSent::default(),
            left_out: 0,
            limit: PEER_LIMIT,
        }
    }
}

impl Roster {
    pub(crate) fn record(&mut self, datagram: Datagram) -> Admission {
        match self.peers.record(datagram, self.limit) {
            Admission::Kept { is_new } => {
                self.devices.record(datagram);
                Admission::Kept { is_new }
            }
            Admission::Unanswered => {
                self.packets_before_console_sent.record(datagram.remote);
                Admission::Unanswered
            }
            Admission::LeftOut => {
                self.left_out = self.left_out.saturating_add(1);
                Admission::LeftOut
            }
        }
    }

    pub(crate) fn peers(&self) -> &Peers {
        &self.peers
    }

    pub(crate) fn devices(&self) -> &Devices {
        &self.devices
    }

    pub(crate) fn packets_before_console_sent(&self) -> &PacketsBeforeConsoleSent {
        &self.packets_before_console_sent
    }

    pub(crate) fn left_out(&self) -> u64 {
        self.left_out
    }

    #[cfg(test)]
    pub(crate) fn holding(limit: usize) -> Self {
        Self {
            limit,
            ..Self::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::{Duration, SystemTime};

    use super::{Admission, Roster, Traffic};
    use crate::analysis::Spread;
    use crate::datagram::{Datagram, Direction, Ports};
    use crate::sizes::Sizes;
    use crate::test_support::{GOOGLE, INTERNET_PEER};

    fn at(seconds: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(seconds)
    }

    fn datagram(remote: [u8; 4], direction: Direction, bytes: u16, seconds: u64) -> Datagram {
        Datagram {
            local: Ipv4Addr::new(192, 168, 137, 23).into(),
            ports: Ports {
                local: 6672,
                remote: 6672,
            },
            direction,
            bytes,
            time: at(seconds),
            ..Datagram::sample(Ipv4Addr::from(remote).into())
        }
    }

    fn from_device(
        remote: [u8; 4],
        hardware: [u8; 6],
        direction: Direction,
        seconds: u64,
    ) -> Datagram {
        Datagram {
            hardware: Some(hardware),
            ..datagram(remote, direction, 48, seconds)
        }
    }

    fn with_ports(remote: [u8; 4], direction: Direction, ports: Ports, seconds: u64) -> Datagram {
        Datagram {
            ports,
            ..datagram(remote, direction, 48, seconds)
        }
    }

    fn ipv6_datagram(address: &str, direction: Direction, seconds: u64) -> Datagram {
        Datagram {
            remote: address
                .parse::<std::net::Ipv6Addr>()
                .expect("an address")
                .into(),
            ..datagram([0, 0, 0, 0], direction, 48, seconds)
        }
    }

    #[test]
    fn keys_a_peer_by_an_address_of_either_family() {
        let mut roster = Roster::default();
        let player = "2606:4700:4700::1111";
        assert_eq!(
            roster.record(ipv6_datagram(player, Direction::Sent, 1)),
            Admission::Kept { is_new: true }
        );
        assert_eq!(
            roster.record(datagram([74, 125, 250, 129], Direction::Sent, 48, 2)),
            Admission::Kept { is_new: true }
        );
        let addresses: Vec<IpAddr> = roster.peers().iter().map(|peer| peer.address).collect();
        assert_eq!(
            addresses,
            [
                player
                    .parse::<std::net::Ipv6Addr>()
                    .expect("an address")
                    .into(),
                IpAddr::V4(Ipv4Addr::new(74, 125, 250, 129))
            ]
        );
        assert!(
            roster
                .peers()
                .get(
                    player
                        .parse::<std::net::Ipv6Addr>()
                        .expect("an address")
                        .into()
                )
                .is_some()
        );
    }

    #[test]
    fn counts_packets_and_bytes_each_way_per_address() {
        let mut roster = Roster::default();
        assert_eq!(
            roster.record(datagram([74, 125, 250, 129], Direction::Sent, 48, 10)),
            Admission::Kept { is_new: true }
        );
        assert_eq!(
            roster.record(datagram([74, 125, 250, 129], Direction::Received, 60, 11)),
            Admission::Kept { is_new: false }
        );
        assert_eq!(
            roster.record(datagram([74, 125, 250, 129], Direction::Sent, 48, 12)),
            Admission::Kept { is_new: false }
        );
        assert_eq!(
            roster
                .peers()
                .iter()
                .map(|peer| (peer.address, peer.sent, peer.received, peer.last_packet))
                .collect::<Vec<_>>(),
            [(
                INTERNET_PEER.into(),
                Traffic {
                    packets: 2,
                    bytes: 96,
                    sizes: Some(Sizes {
                        smallest: 48,
                        largest: 48
                    })
                },
                Traffic {
                    packets: 1,
                    bytes: 60,
                    sizes: Some(Sizes {
                        smallest: 60,
                        largest: 60
                    })
                },
                at(12),
            )]
        );
        let peer = roster.peers().iter().next().cloned().expect("a peer");
        assert_eq!(
            peer.sent_rates.at(at(13)),
            crate::rates::Rate {
                packets: 1,
                bytes: 48
            }
        );
        assert_eq!(
            peer.received_rates.at(at(12)),
            crate::rates::Rate {
                packets: 1,
                bytes: 60
            }
        );
    }

    #[test]
    fn keeps_each_sides_ports_apart_in_either_direction() {
        let mut roster = Roster::default();
        for (direction, ports) in [
            (
                Direction::Sent,
                Ports {
                    local: 50_000,
                    remote: 30_740,
                },
            ),
            (
                Direction::Sent,
                Ports {
                    local: 50_001,
                    remote: 30_741,
                },
            ),
            (
                Direction::Received,
                Ports {
                    local: 50_002,
                    remote: 30_742,
                },
            ),
        ] {
            roster.record(with_ports([74, 125, 250, 129], direction, ports, 1));
        }
        let peer = roster.peers().iter().next().cloned().expect("a peer");
        assert_eq!(
            peer.remote_ports.to_string(),
            "first 30740, last 30742, between 30741, 2 changes"
        );
        assert_eq!(
            peer.local_ports.to_string(),
            "first 50000, last 50002, between 50001, 2 changes"
        );
    }

    #[test]
    fn counts_an_older_packet_in_the_totals_without_moving_its_rate_back() {
        let mut roster = Roster::default();
        roster.record(datagram([1, 1, 1, 1], Direction::Sent, 32, 20));
        roster.record(datagram([1, 1, 1, 1], Direction::Sent, 64, 19));
        let peer = roster.peers().iter().next().cloned().expect("a peer");
        assert_eq!(
            peer.sent,
            Traffic {
                packets: 2,
                bytes: 96,
                sizes: Some(Sizes {
                    smallest: 32,
                    largest: 64
                })
            }
        );
        assert_eq!(
            peer.sent_rates.at(at(21)),
            crate::rates::Rate {
                packets: 1,
                bytes: 32
            }
        );
    }

    #[test]
    fn keeps_each_directions_smallest_and_largest_packets() {
        let mut roster = Roster::default();
        for (direction, bytes) in [
            (Direction::Sent, 48),
            (Direction::Sent, 120),
            (Direction::Received, 60),
        ] {
            roster.record(datagram([74, 125, 250, 129], direction, bytes, 1));
        }
        let peer = roster.peers().get(INTERNET_PEER.into()).expect("the peer");
        assert_eq!(
            peer.sent.sizes,
            Some(Sizes {
                smallest: 48,
                largest: 120
            })
        );
        assert_eq!(
            peer.received.sizes,
            Some(Sizes {
                smallest: 60,
                largest: 60
            })
        );
        assert_eq!(
            peer.sent.average_size().map(|average| average.to_string()),
            Some("84.0 B".to_owned())
        );
    }

    #[test]
    fn leaves_a_direction_without_a_packet_without_sizes() {
        let mut roster = Roster::default();
        roster.record(datagram([74, 125, 250, 129], Direction::Sent, 48, 1));
        let peer = roster.peers().get(INTERNET_PEER.into()).expect("the peer");
        assert_eq!(peer.received.sizes, None);
        assert_eq!(peer.received.average_size(), None);
    }

    #[test]
    fn measures_the_gaps_between_the_packets_the_peer_sent() {
        let mut roster = Roster::default();
        let received_at = |millis: u64| Datagram {
            direction: Direction::Received,
            time: at(0) + Duration::from_millis(millis),
            ..datagram([1, 1, 1, 1], Direction::Received, 48, 0)
        };
        roster.record(datagram([1, 1, 1, 1], Direction::Sent, 48, 0));
        for millis in [1_000, 1_010, 1_020, 1_015, 1_025] {
            roster.record(received_at(millis));
        }
        roster.record(Datagram {
            direction: Direction::Sent,
            time: at(0) + Duration::from_millis(1_030),
            ..datagram([1, 1, 1, 1], Direction::Sent, 48, 0)
        });
        let peer = roster.peers().iter().next().cloned().expect("a peer");
        assert_eq!(
            peer.received_gaps.spread(),
            Some(Spread {
                count: 4,
                minimum: 0,
                lower_quartile: 0,
                median: 10_000,
                upper_quartile: 10_000,
                maximum: 10_000,
            })
        );
    }

    #[test]
    fn stops_a_traffic_count_at_the_largest_number() {
        let mut traffic = Traffic {
            packets: u64::MAX,
            bytes: u64::MAX,
            sizes: None,
        };
        traffic.add(1);
        assert_eq!(
            traffic,
            Traffic {
                packets: u64::MAX,
                bytes: u64::MAX,
                sizes: Some(Sizes {
                    smallest: 1,
                    largest: 1
                })
            }
        );
    }

    #[test]
    fn lists_peers_in_the_order_they_first_appeared() {
        let mut roster = Roster::default();
        assert!(roster.peers().is_empty());
        for remote in [
            [162, 159, 207, 0],
            [74, 125, 250, 129],
            [162, 159, 207, 0],
            [1, 1, 1, 1],
        ] {
            roster.record(datagram(remote, Direction::Sent, 48, 1));
        }
        let addresses: Vec<String> = roster
            .peers()
            .iter()
            .map(|peer| peer.address.to_string())
            .collect();
        assert_eq!(addresses, ["162.159.207.0", "74.125.250.129", "1.1.1.1"]);
        assert_eq!(roster.peers().count(), 3);
        assert!(!roster.peers().is_empty());
        assert_eq!(
            roster
                .peers()
                .get(INTERNET_PEER.into())
                .map(|peer| peer.sent.packets),
            Some(1)
        );
        assert_eq!(roster.peers().get(GOOGLE.into()), None);
    }

    #[test]
    fn keeps_the_latest_packet_time_when_packets_arrive_out_of_order() {
        let mut roster = Roster::default();
        roster.record(datagram([1, 1, 1, 1], Direction::Sent, 32, 20));
        roster.record(datagram([1, 1, 1, 1], Direction::Received, 32, 19));
        assert_eq!(
            roster.peers().iter().next().map(|peer| peer.last_packet),
            Some(at(20))
        );
    }

    #[test]
    fn counts_a_packet_from_an_address_the_console_never_answered() {
        let mut roster = Roster::default();
        assert_eq!(
            roster.record(datagram([203, 0, 113, 9], Direction::Received, 48, 1)),
            Admission::Unanswered
        );
        assert!(roster.peers().is_empty());
        let before = roster.packets_before_console_sent();
        assert_eq!((before.packets(), before.addresses()), (1, 1));
        assert_eq!(roster.left_out(), 0);
    }

    #[test]
    fn leaves_out_a_new_peer_past_the_limit_and_keeps_a_known_one() {
        let mut roster = Roster::holding(2);
        assert_eq!(
            roster.record(datagram([1, 1, 1, 1], Direction::Sent, 48, 1)),
            Admission::Kept { is_new: true }
        );
        assert_eq!(
            roster.record(datagram([8, 8, 8, 8], Direction::Sent, 48, 1)),
            Admission::Kept { is_new: true }
        );
        assert_eq!(
            roster.record(datagram([9, 9, 9, 9], Direction::Sent, 48, 1)),
            Admission::LeftOut
        );
        assert_eq!(roster.peers().count(), 2);
        assert_eq!(roster.left_out(), 1);
        assert_eq!(
            roster.record(datagram([1, 1, 1, 1], Direction::Received, 48, 2)),
            Admission::Kept { is_new: false }
        );
        assert_eq!(
            roster
                .peers()
                .get(Ipv4Addr::new(1, 1, 1, 1).into())
                .map(|peer| peer.received.packets),
            Some(1)
        );
    }

    #[test]
    fn keeps_a_peers_new_hardware_address() {
        let mut roster = Roster::holding(1);
        let sony = [0x28, 0x6f, 0xb9, 0x01, 0x02, 0x03];
        let random = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        assert_eq!(
            roster.record(from_device([74, 125, 250, 129], sony, Direction::Sent, 1)),
            Admission::Kept { is_new: true }
        );
        assert_eq!(
            roster.record(from_device([74, 125, 250, 129], random, Direction::Sent, 2)),
            Admission::Kept { is_new: false }
        );
        assert_eq!(roster.devices().count(), 2);
    }

    #[test]
    fn words_traffic_in_its_size_and_count() {
        let written = |bytes, packets| {
            Traffic {
                packets,
                bytes,
                sizes: None,
            }
            .to_string()
        };
        assert_eq!(written(0, 0), "0 B, 0 packets");
        assert_eq!(written(999, 1), "999 B, 1 packet");
        assert_eq!(written(1_000, 2), "1.0 kB, 2 packets");
        assert_eq!(written(11_437, 17), "11.4 kB, 17 packets");
        assert_eq!(written(999_999, 17), "999.9 kB, 17 packets");
        assert_eq!(written(1_000_000, 17), "1.0 MB, 17 packets");
        assert_eq!(written(26_583_120, 17), "26.5 MB, 17 packets");
        assert_eq!(written(1_000_000_000, 17), "1.0 GB, 17 packets");
        assert_eq!(written(4_512_000_000, 17), "4.5 GB, 17 packets");
    }

    #[test]
    fn documents_the_largest_value_session_sniffers_setting_takes() {
        for (name, document) in [
            (
                "measurements.md",
                include_str!("../../../docs/reference/measurements.md"),
            ),
            (
                "engine-api.md",
                include_str!("../../../docs/development/engine-api.md"),
            ),
        ] {
            let line = document
                .lines()
                .find(|line| line.contains("Session-Sniffer"))
                .expect("the document says where 20,000 comes from");
            assert!(
                line.contains(
                    "the largest value Session-Sniffer's setting for disconnected players takes"
                ),
                "{name} does not say 20,000 is the largest value the setting takes: {line}"
            );
            assert!(
                !line.contains("Session-Sniffer's limit"),
                "{name} calls 20,000 Session-Sniffer's limit: {line}"
            );
        }
    }
}
