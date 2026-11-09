use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AddressBlock {
    Ipv4 { first: Ipv4Addr, prefix_length: u8 },
    Ipv6 { first: Ipv6Addr, prefix_length: u8 },
}

impl AddressBlock {
    pub const MULTICAST: Self = Self::Ipv4 {
        first: Ipv4Addr::new(224, 0, 0, 0),
        prefix_length: 4,
    };

    #[must_use]
    pub fn new(address: impl Into<IpAddr>, prefix_length: u8) -> Option<Self> {
        match address.into() {
            IpAddr::V4(address) => {
                let mask = mask(prefix_length)?;
                Some(Self::Ipv4 {
                    first: Ipv4Addr::from_bits(address.to_bits() & mask),
                    prefix_length,
                })
            }
            IpAddr::V6(address) => {
                let mask = mask6(prefix_length)?;
                Some(Self::Ipv6 {
                    first: Ipv6Addr::from_bits(address.to_bits() & mask),
                    prefix_length,
                })
            }
        }
    }

    #[must_use]
    pub fn from_netmask(address: Ipv4Addr, netmask: Ipv4Addr) -> Option<Self> {
        let bits = netmask.to_bits();
        let prefix_length = bits.leading_ones();
        if bits.count_ones() != prefix_length {
            return None;
        }
        Self::new(address, u8::try_from(prefix_length).ok()?)
    }

    #[must_use]
    pub fn first_address(self) -> IpAddr {
        match self {
            Self::Ipv4 { first, .. } => IpAddr::V4(first),
            Self::Ipv6 { first, .. } => IpAddr::V6(first),
        }
    }

    #[must_use]
    pub fn contains(self, address: impl Into<IpAddr>) -> bool {
        match (self, address.into()) {
            (
                Self::Ipv4 {
                    first,
                    prefix_length,
                },
                IpAddr::V4(address),
            ) => {
                mask(prefix_length).is_some_and(|mask| address.to_bits() & mask == first.to_bits())
            }
            (
                Self::Ipv6 {
                    first,
                    prefix_length,
                },
                IpAddr::V6(address),
            ) => {
                mask6(prefix_length).is_some_and(|mask| address.to_bits() & mask == first.to_bits())
            }
            (Self::Ipv4 { .. }, IpAddr::V6(_)) | (Self::Ipv6 { .. }, IpAddr::V4(_)) => false,
        }
    }

    #[must_use]
    pub fn prefix_length(self) -> u8 {
        match self {
            Self::Ipv4 { prefix_length, .. } | Self::Ipv6 { prefix_length, .. } => prefix_length,
        }
    }

    #[must_use]
    pub fn is_ipv4(self) -> bool {
        matches!(self, Self::Ipv4 { .. })
    }
}

fn mask(prefix_length: u8) -> Option<u32> {
    let host_bits = 32_u8.checked_sub(prefix_length)?;
    Some(u32::MAX.checked_shl(u32::from(host_bits)).unwrap_or(0))
}

fn mask6(prefix_length: u8) -> Option<u128> {
    let host_bits = 128_u8.checked_sub(prefix_length)?;
    Some(u128::MAX.checked_shl(u32::from(host_bits)).unwrap_or(0))
}

impl fmt::Display for AddressBlock {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ipv4 {
                first,
                prefix_length,
            } => write!(formatter, "{first}/{prefix_length}"),
            Self::Ipv6 {
                first,
                prefix_length,
            } => write!(formatter, "{first}/{prefix_length}"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotABlock;

impl TryFrom<&str> for AddressBlock {
    type Error = NotABlock;

    fn try_from(text: &str) -> Result<Self, Self::Error> {
        let (address, prefix_length) = text.split_once('/').ok_or(NotABlock)?;
        let address = address.parse::<IpAddr>().map_err(|_| NotABlock)?;
        let prefix_length = prefix_length.parse::<u8>().map_err(|_| NotABlock)?;
        Self::new(address, prefix_length).ok_or(NotABlock)
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::{AddressBlock, NotABlock};

    fn block(text: &str) -> AddressBlock {
        AddressBlock::try_from(text).expect("a valid block")
    }

    #[test]
    fn keeps_only_the_network_part_of_the_address() {
        assert_eq!(
            AddressBlock::new(Ipv4Addr::new(192, 168, 137, 1), 24),
            Some(block("192.168.137.0/24"))
        );
        assert_eq!(block("192.168.137.77/24").to_string(), "192.168.137.0/24");
        assert_eq!(
            AddressBlock::new("fd00::1".parse::<Ipv6Addr>().expect("an address"), 64),
            Some(block("fd00::/64"))
        );
        assert_eq!(block("fd00::1/64").to_string(), "fd00::/64");
    }

    #[test]
    fn contains_exactly_the_addresses_of_its_prefix() {
        let sharing = block("192.168.137.0/24");
        assert!(sharing.contains(Ipv4Addr::new(192, 168, 137, 0)));
        assert!(sharing.contains(Ipv4Addr::new(192, 168, 137, 255)));
        assert!(!sharing.contains(Ipv4Addr::new(192, 168, 136, 255)));
        assert!(!sharing.contains(Ipv4Addr::new(192, 168, 138, 0)));
        assert!(!sharing.contains(Ipv4Addr::new(64, 168, 137, 1)));
        let players = block("2001:4860::/32");
        assert!(players.contains(block("2001:4860:4860::8888/128").first_address()));
        assert!(!players.contains(block("2001:4861::1/128").first_address()));
        assert!(!players.contains(Ipv4Addr::new(8, 8, 8, 8)));
        assert!(!sharing.contains(block("fd00::1/128").first_address()));
    }

    #[test]
    fn covers_everything_at_length_zero_and_one_address_at_its_longest() {
        assert!(block("0.0.0.0/0").contains(Ipv4Addr::new(203, 0, 113, 9)));
        let broadcast = block("255.255.255.255/32");
        assert!(broadcast.contains(Ipv4Addr::BROADCAST));
        assert!(!broadcast.contains(Ipv4Addr::new(255, 255, 255, 254)));
        assert!(block("::/0").contains(Ipv6Addr::from(0x2001_4860_u128 << 96)));
        let one = block("2001:db8::1/128");
        assert!(one.contains(block("2001:db8::1/128").first_address()));
        assert!(!one.contains(block("2001:db8::2/128").first_address()));
    }

    #[test]
    fn reads_a_netmask_as_a_prefix_length() {
        assert_eq!(
            AddressBlock::from_netmask(
                Ipv4Addr::new(192, 168, 18, 17),
                Ipv4Addr::new(255, 255, 255, 0)
            ),
            Some(block("192.168.1.0/24"))
        );
        assert_eq!(
            AddressBlock::from_netmask(
                Ipv4Addr::new(172, 22, 160, 1),
                Ipv4Addr::new(255, 255, 240, 0)
            )
            .map(AddressBlock::prefix_length),
            Some(20)
        );
    }

    #[test]
    fn refuses_a_netmask_with_gaps() {
        assert_eq!(
            AddressBlock::from_netmask(Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(255, 0, 255, 0)),
            None
        );
    }

    #[test]
    fn tells_ipv4_blocks_from_ipv6_ones() {
        assert!(block("192.168.0.0/16").is_ipv4());
        assert!(!block("fc00::/7").is_ipv4());
        assert_eq!(
            block("192.168.0.0/16").first_address(),
            IpAddr::V4(Ipv4Addr::new(192, 168, 0, 0))
        );
        assert_eq!(
            block("fc00::/7").first_address(),
            IpAddr::V6(Ipv6Addr::from(0xfc00_u128 << 112))
        );
    }

    #[test]
    fn refuses_text_that_is_not_a_block() {
        for text in [
            "192.168.0.0",
            "192.168.0/16",
            "192.168.0.0/x",
            "192.168.0.0/33",
            "fd00::/129",
            "fd00::/x",
            "fd00::",
        ] {
            assert_eq!(AddressBlock::try_from(text), Err(NotABlock), "{text}");
        }
    }
}
