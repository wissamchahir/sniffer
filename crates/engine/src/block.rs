use std::fmt;
use std::net::Ipv4Addr;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AddressBlock {
    first: Ipv4Addr,
    prefix_length: u8,
}

impl AddressBlock {
    pub const MULTICAST: Self = Self {
        first: Ipv4Addr::new(224, 0, 0, 0),
        prefix_length: 4,
    };

    #[must_use]
    pub fn new(address: Ipv4Addr, prefix_length: u8) -> Option<Self> {
        let mask = mask(prefix_length)?;
        Some(Self {
            first: Ipv4Addr::from_bits(address.to_bits() & mask),
            prefix_length,
        })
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
    pub fn first_address(self) -> Ipv4Addr {
        self.first
    }

    #[must_use]
    pub fn contains(self, address: Ipv4Addr) -> bool {
        mask(self.prefix_length)
            .is_some_and(|mask| address.to_bits() & mask == self.first.to_bits())
    }

    #[must_use]
    pub fn prefix_length(self) -> u8 {
        self.prefix_length
    }
}

fn mask(prefix_length: u8) -> Option<u32> {
    let host_bits = 32_u8.checked_sub(prefix_length)?;
    Some(u32::MAX.checked_shl(u32::from(host_bits)).unwrap_or(0))
}

impl fmt::Display for AddressBlock {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}/{}", self.first, self.prefix_length)
    }
}

impl TryFrom<&str> for AddressBlock {
    type Error = String;

    fn try_from(text: &str) -> Result<Self, Self::Error> {
        let (address, prefix_length) = text
            .split_once('/')
            .ok_or_else(|| format!("{text} has no prefix length"))?;
        let address = address
            .parse::<Ipv4Addr>()
            .map_err(|error| format!("{text}: {error}"))?;
        let prefix_length = prefix_length
            .parse::<u8>()
            .map_err(|error| format!("{text}: {error}"))?;
        Self::new(address, prefix_length).ok_or_else(|| format!("{text} is longer than 32 bits"))
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::AddressBlock;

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
    }

    #[test]
    fn contains_exactly_the_addresses_of_its_prefix() {
        let sharing = block("192.168.137.0/24");
        assert!(sharing.contains(Ipv4Addr::new(192, 168, 137, 0)));
        assert!(sharing.contains(Ipv4Addr::new(192, 168, 137, 255)));
        assert!(!sharing.contains(Ipv4Addr::new(192, 168, 136, 255)));
        assert!(!sharing.contains(Ipv4Addr::new(192, 168, 138, 0)));
        assert!(!sharing.contains(Ipv4Addr::new(64, 168, 137, 1)));
    }

    #[test]
    fn covers_everything_at_length_zero_and_one_address_at_thirty_two() {
        assert!(block("0.0.0.0/0").contains(Ipv4Addr::new(203, 0, 113, 9)));
        let broadcast = block("255.255.255.255/32");
        assert!(broadcast.contains(Ipv4Addr::BROADCAST));
        assert!(!broadcast.contains(Ipv4Addr::new(255, 255, 255, 254)));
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
    fn refuses_text_that_is_not_a_block() {
        for text in [
            "192.168.0.0",
            "192.168.0/16",
            "192.168.0.0/x",
            "192.168.0.0/33",
        ] {
            assert!(AddressBlock::try_from(text).is_err(), "{text}");
        }
    }
}
