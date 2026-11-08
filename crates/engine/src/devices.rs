use std::collections::HashMap;
use std::net::Ipv4Addr;

use crate::capturing::PEER_LIMIT;
use crate::datagram::{Datagram, Direction};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Device {
    pub address: Ipv4Addr,
    pub hardware: [u8; 6],
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Devices {
    by_hardware: HashMap<[u8; 6], Device>,
    arrival_order: Vec<[u8; 6]>,
}

impl Devices {
    pub fn record(&mut self, datagram: Datagram) {
        if datagram.direction != Direction::Sent {
            return;
        }
        let Some(hardware) = datagram.hardware else {
            return;
        };
        if self.arrival_order.len() >= PEER_LIMIT {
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
    use std::net::Ipv4Addr;
    use std::time::{Duration, SystemTime};

    use super::{Device, Devices};
    use crate::capturing::PEER_LIMIT;
    use crate::datagram::{Datagram, Direction, Ports};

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
            remote: Ipv4Addr::from(remote),
            local: Ipv4Addr::from(local),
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
        devices.record(datagram(
            [74, 125, 250, 129],
            CONSOLE,
            Some(SONY),
            Direction::Sent,
        ));
        devices.record(datagram(
            [74, 125, 250, 130],
            PHONE,
            Some(RANDOM),
            Direction::Sent,
        ));
        devices.record(datagram(
            [74, 125, 250, 131],
            CONSOLE,
            Some(SONY),
            Direction::Sent,
        ));
        devices.record(datagram(
            [74, 125, 250, 129],
            CONSOLE,
            Some(ROUTER),
            Direction::Received,
        ));
        devices.record(datagram(
            [74, 125, 250, 129],
            CONSOLE,
            None,
            Direction::Sent,
        ));
        assert_eq!(
            devices.iter().copied().collect::<Vec<_>>(),
            [
                Device {
                    address: Ipv4Addr::from(CONSOLE),
                    hardware: SONY,
                },
                Device {
                    address: Ipv4Addr::from(PHONE),
                    hardware: RANDOM,
                },
            ]
        );
        assert_eq!(devices.count(), 2);
        assert!(!devices.is_empty());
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
            devices.record(datagram(
                [74, 125, 250, 129],
                CONSOLE,
                Some(hardware),
                Direction::Sent,
            ));
        }
        assert_eq!(devices.count(), PEER_LIMIT);
    }
}
