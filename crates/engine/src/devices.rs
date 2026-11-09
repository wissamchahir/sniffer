use std::collections::HashMap;
use std::net::IpAddr;

use crate::datagram::{Datagram, Direction};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Device {
    pub address: IpAddr,
    pub hardware: [u8; 6],
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Devices {
    by_hardware: HashMap<[u8; 6], Device>,
    arrival_order: Vec<[u8; 6]>,
}

impl Devices {
    pub fn record(&mut self, datagram: Datagram, limit: usize) {
        if datagram.direction != Direction::Sent {
            return;
        }
        let Some(hardware) = datagram.hardware else {
            return;
        };
        if self.arrival_order.len() >= limit {
            return;
        }
        if self.by_hardware.contains_key(&hardware) {
            return;
        }
        self.arrival_order.push(hardware);
        self.by_hardware.insert(
            hardware,
            Device {
                address: datagram.local,
                hardware,
            },
        );
    }

    pub fn iter(&self) -> impl Iterator<Item = &Device> {
        self.arrival_order
            .iter()
            .filter_map(|hardware| self.by_hardware.get(hardware))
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
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::time::{Duration, SystemTime};

    use super::{Device, Devices};
    use crate::datagram::{AddressReading, Datagram, Direction, Ports};
    use crate::peers::PEER_LIMIT;
    use crate::recording::{self, Entry};

    const CONSOLE: [u8; 4] = [192, 168, 137, 23];
    const PHONE: [u8; 4] = [192, 168, 137, 50];
    const SONY: [u8; 6] = [0x28, 0x6f, 0xb9, 0x01, 0x02, 0x03];
    const RANDOM: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
    const ROUTER: [u8; 6] = [0xac, 0xde, 0x48, 0x00, 0x00, 0x01];

    fn at(seconds: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(seconds)
    }

    fn datagram(
        remote: [u8; 4],
        local: [u8; 4],
        hardware: Option<[u8; 6]>,
        direction: Direction,
    ) -> Datagram {
        Datagram {
            remote: Ipv4Addr::from(remote).into(),
            reading: AddressReading::Ipv4Header,
            local: Ipv4Addr::from(local).into(),
            hardware,
            ports: Ports {
                local: 6672,
                remote: 6672,
            },
            direction,
            bytes: 48,
            time: at(1),
        }
    }

    #[test]
    fn keeps_each_device_that_sends_once_in_the_order_it_first_appears() {
        let mut devices = Devices::default();
        assert!(devices.is_empty());
        devices.record(
            datagram([74, 125, 250, 129], CONSOLE, Some(SONY), Direction::Sent),
            PEER_LIMIT,
        );
        devices.record(
            datagram([74, 125, 250, 130], PHONE, Some(RANDOM), Direction::Sent),
            PEER_LIMIT,
        );
        devices.record(
            datagram([74, 125, 250, 131], CONSOLE, Some(SONY), Direction::Sent),
            PEER_LIMIT,
        );
        devices.record(
            datagram(
                [74, 125, 250, 129],
                CONSOLE,
                Some(ROUTER),
                Direction::Received,
            ),
            PEER_LIMIT,
        );
        devices.record(
            datagram([74, 125, 250, 129], CONSOLE, None, Direction::Sent),
            PEER_LIMIT,
        );
        assert_eq!(
            devices.iter().copied().collect::<Vec<_>>(),
            [
                Device {
                    address: IpAddr::V4(Ipv4Addr::from(CONSOLE)),
                    hardware: SONY,
                },
                Device {
                    address: IpAddr::V4(Ipv4Addr::from(PHONE)),
                    hardware: RANDOM,
                },
            ]
        );
        assert_eq!(devices.count(), 2);
        assert!(!devices.is_empty());
    }

    #[test]
    fn keys_a_device_by_an_address_of_either_family() {
        let console = "fd00::23".parse::<Ipv6Addr>().expect("an address");
        let mut devices = Devices::default();
        devices.record(
            Datagram {
                local: IpAddr::V6(console),
                ..datagram([74, 125, 250, 129], CONSOLE, Some(SONY), Direction::Sent)
            },
            PEER_LIMIT,
        );
        assert_eq!(
            devices.iter().next().map(|device| device.address),
            Some(IpAddr::V6(console))
        );
    }

    #[test]
    fn rebuilds_the_devices_a_recording_saw_send() {
        let recording = "sniffer-recording 2\n\
            1793999534.000000 started 1 this-pc 192.168.137.0/24 {3C5D6B5A}\n\
            1793999534.137643 sent 192.168.137.23:6672 81.12.40.7:6672 48 28:6F:B9:01:02:03\n\
            1793999534.237643 sent 192.168.137.50:6672 81.12.40.7:6672 48 02:00:00:00:00:01\n\
            1793999534.337643 received 81.12.40.7:6672 192.168.137.23:6672 48 02:00:00:00:00:02\n";
        let mut devices = Devices::default();
        for entry in recording::entries(recording.as_bytes()) {
            if let Ok(Entry::Datagram(datagram)) = entry {
                devices.record(datagram, PEER_LIMIT);
            }
        }
        assert_eq!(
            devices.iter().copied().collect::<Vec<_>>(),
            [
                Device {
                    address: IpAddr::V4(Ipv4Addr::from(CONSOLE)),
                    hardware: SONY,
                },
                Device {
                    address: IpAddr::V4(Ipv4Addr::from(PHONE)),
                    hardware: RANDOM,
                },
            ]
        );
    }

    #[test]
    fn keeps_no_more_devices_than_its_limit() {
        let mut devices = Devices::default();
        let limit = u32::try_from(PEER_LIMIT).expect("the limit fits a hardware count");
        for host in 0..=limit {
            let hardware = [
                0x28,
                0x6f,
                0xb9,
                u8::try_from(host >> 16).expect("a byte"),
                u8::try_from((host >> 8) & 0xff).expect("a byte"),
                u8::try_from(host & 0xff).expect("a byte"),
            ];
            devices.record(
                datagram(
                    [74, 125, 250, 129],
                    CONSOLE,
                    Some(hardware),
                    Direction::Sent,
                ),
                PEER_LIMIT,
            );
        }
        assert_eq!(devices.count(), PEER_LIMIT);
    }
}
