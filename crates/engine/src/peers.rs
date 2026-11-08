use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::SystemTime;

use crate::datagram::{Datagram, Direction};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Traffic {
    pub packets: u64,
    pub bytes: u64,
}

impl Traffic {
    pub(crate) fn add(&mut self, bytes: u16) {
        self.packets += 1;
        self.bytes += u64::from(bytes);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Peer {
    pub address: Ipv4Addr,
    pub sent: Traffic,
    pub received: Traffic,
    pub last_packet: SystemTime,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Peers {
    by_address: HashMap<Ipv4Addr, Peer>,
    arrival_order: Vec<Ipv4Addr>,
}

impl Peers {
    pub fn record(&mut self, datagram: Datagram) {
        let peer = self.by_address.entry(datagram.remote).or_insert_with(|| {
            self.arrival_order.push(datagram.remote);
            Peer {
                address: datagram.remote,
                sent: Traffic::default(),
                received: Traffic::default(),
                last_packet: datagram.time,
            }
        });
        match datagram.direction {
            Direction::Sent => peer.sent.add(datagram.bytes),
            Direction::Received => peer.received.add(datagram.bytes),
        }
        peer.last_packet = peer.last_packet.max(datagram.time);
    }

    pub fn iter(&self) -> impl Iterator<Item = &Peer> {
        self.arrival_order
            .iter()
            .filter_map(|address| self.by_address.get(address))
    }

    #[must_use]
    pub fn get(&self, address: Ipv4Addr) -> Option<&Peer> {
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

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::time::{Duration, SystemTime};

    use super::{Peer, Peers, Traffic};
    use crate::datagram::{Datagram, Direction, Ports};

    fn at(seconds: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(seconds)
    }

    fn datagram(remote: [u8; 4], direction: Direction, bytes: u16, seconds: u64) -> Datagram {
        Datagram {
            remote: Ipv4Addr::from(remote),
            local: Ipv4Addr::new(192, 168, 137, 23),
            hardware: None,
            ports: Ports {
                local: 6672,
                remote: 6672,
            },
            direction,
            bytes,
            time: at(seconds),
        }
    }

    #[test]
    fn counts_packets_and_bytes_each_way_per_address() {
        let mut peers = Peers::default();
        peers.record(datagram([74, 125, 250, 129], Direction::Sent, 48, 10));
        peers.record(datagram([74, 125, 250, 129], Direction::Received, 60, 11));
        peers.record(datagram([74, 125, 250, 129], Direction::Sent, 48, 12));
        assert_eq!(
            peers.iter().copied().collect::<Vec<_>>(),
            [Peer {
                address: Ipv4Addr::new(74, 125, 250, 129),
                sent: Traffic {
                    packets: 2,
                    bytes: 96
                },
                received: Traffic {
                    packets: 1,
                    bytes: 60
                },
                last_packet: at(12),
            }]
        );
    }

    #[test]
    fn lists_peers_in_the_order_they_first_appeared() {
        let mut peers = Peers::default();
        assert!(peers.is_empty());
        for remote in [
            [162, 159, 207, 0],
            [74, 125, 250, 129],
            [162, 159, 207, 0],
            [1, 1, 1, 1],
        ] {
            peers.record(datagram(remote, Direction::Sent, 48, 1));
        }
        let addresses: Vec<String> = peers.iter().map(|peer| peer.address.to_string()).collect();
        assert_eq!(addresses, ["162.159.207.0", "74.125.250.129", "1.1.1.1"]);
        assert_eq!(peers.count(), 3);
        assert!(!peers.is_empty());
        assert_eq!(
            peers
                .get(Ipv4Addr::new(74, 125, 250, 129))
                .map(|peer| peer.sent.packets),
            Some(1)
        );
        assert_eq!(peers.get(Ipv4Addr::new(8, 8, 8, 8)), None);
    }

    #[test]
    fn keeps_the_latest_packet_time_when_packets_arrive_out_of_order() {
        let mut peers = Peers::default();
        peers.record(datagram([1, 1, 1, 1], Direction::Sent, 32, 20));
        peers.record(datagram([1, 1, 1, 1], Direction::Received, 32, 19));
        assert_eq!(
            peers.iter().next().map(|peer| peer.last_packet),
            Some(at(20))
        );
    }
}
