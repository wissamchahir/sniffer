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

    pub const GLOBAL_UNICAST_IPV6: Self = Self::Ipv6 {
        first: Ipv6Addr::new(0x2000, 0, 0, 0, 0, 0, 0, 0),
        prefix_length: 3,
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
    pub fn has_address(self, address: impl Into<IpAddr>) -> bool {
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
pub struct IpRange {
    first: IpAddr,
    last: IpAddr,
}

impl IpRange {
    #[must_use]
    pub fn new(first: impl Into<IpAddr>, last: impl Into<IpAddr>) -> Option<Self> {
        let first = first.into();
        let last = last.into();
        let is_ordered = has_one_family(first, last) && first <= last;
        is_ordered.then_some(Self { first, last })
    }

    #[must_use]
    pub fn of(block: AddressBlock) -> Self {
        match block {
            AddressBlock::Ipv4 {
                first,
                prefix_length,
            } => {
                let last = first.to_bits() | !mask(prefix_length).unwrap_or(0);
                Self {
                    first: IpAddr::V4(first),
                    last: IpAddr::V4(Ipv4Addr::from_bits(last)),
                }
            }
            AddressBlock::Ipv6 {
                first,
                prefix_length,
            } => {
                let last = first.to_bits() | !mask6(prefix_length).unwrap_or(0);
                Self {
                    first: IpAddr::V6(first),
                    last: IpAddr::V6(Ipv6Addr::from_bits(last)),
                }
            }
        }
    }

    #[must_use]
    pub fn first(self) -> IpAddr {
        self.first
    }

    #[must_use]
    pub fn last(self) -> IpAddr {
        self.last
    }

    #[must_use]
    pub fn has_address(self, address: impl Into<IpAddr>) -> bool {
        let address = address.into();
        has_one_family(self.first, address) && self.first <= address && address <= self.last
    }

    #[must_use]
    pub(crate) fn is_next_to(self, other: Self) -> bool {
        has_one_family(self.first, other.first)
            && (other.first <= self.last || next(self.last) == Some(other.first))
    }

    #[must_use]
    pub(crate) fn covering(self, other: Self) -> Self {
        Self {
            first: self.first.min(other.first),
            last: self.last.max(other.last),
        }
    }
}

fn has_one_family(first: IpAddr, second: IpAddr) -> bool {
    matches!(
        (first, second),
        (IpAddr::V4(_), IpAddr::V4(_)) | (IpAddr::V6(_), IpAddr::V6(_))
    )
}

fn next(address: IpAddr) -> Option<IpAddr> {
    match address {
        IpAddr::V4(address) => address
            .to_bits()
            .checked_add(1)
            .map(|next| IpAddr::V4(Ipv4Addr::from_bits(next))),
        IpAddr::V6(address) => address
            .to_bits()
            .checked_add(1)
            .map(|next| IpAddr::V6(Ipv6Addr::from_bits(next))),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotABlock;

impl TryFrom<&str> for AddressBlock {
    type Error = NotABlock;

    fn try_from(text: &str) -> Result<Self, Self::Error> {
        let (address, prefix_length) = match text.split_once('/') {
            Some((address, prefix_length)) => (address, Some(prefix_length)),
            None => (text, None),
        };
        let address = address.parse::<IpAddr>().map_err(|_| NotABlock)?;
        let prefix_length = match prefix_length {
            Some(prefix_length) => {
                if prefix_length.is_empty()
                    || !prefix_length.bytes().all(|byte| byte.is_ascii_digit())
                {
                    return Err(NotABlock);
                }
                prefix_length.parse::<u8>().map_err(|_| NotABlock)?
            }
            None => match address {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => 128,
            },
        };
        Self::new(address, prefix_length).ok_or(NotABlock)
    }
}

impl TryFrom<&str> for IpRange {
    type Error = NotABlock;

    fn try_from(text: &str) -> Result<Self, Self::Error> {
        AddressBlock::try_from(text).map(Self::of)
    }
}

#[cfg(feature = "fuzzing")]
#[must_use]
pub(crate) fn reads_text(bytes: &[u8]) -> bool {
    let text = String::from_utf8_lossy(bytes);
    let block = AddressBlock::try_from(text.as_ref());
    let range = IpRange::try_from(text.as_ref());
    block.is_ok() || range.is_ok()
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    use super::{AddressBlock, IpRange, NotABlock};

    fn fixed(cases: u32) -> ProptestConfig {
        ProptestConfig {
            cases,
            rng_seed: RngSeed::Fixed(0),
            failure_persistence: None,
            ..ProptestConfig::default()
        }
    }

    fn an_address_and_its_longest_prefix() -> impl Strategy<Value = (IpAddr, u8)> {
        prop_oneof![
            (any::<u32>(), 0_u8..=32).prop_map(|(bits, prefix_length)| (
                IpAddr::V4(Ipv4Addr::from_bits(bits)),
                prefix_length
            )),
            (any::<u128>(), 0_u8..=128).prop_map(|(bits, prefix_length)| (
                IpAddr::V6(Ipv6Addr::from_bits(bits)),
                prefix_length
            )),
        ]
    }

    fn is_in_prefix(block: AddressBlock, address: IpAddr) -> bool {
        match (block, address) {
            (
                AddressBlock::Ipv4 {
                    first,
                    prefix_length,
                },
                IpAddr::V4(address),
            ) => {
                let mask = if prefix_length == 0 {
                    0
                } else {
                    u32::MAX << (32 - prefix_length)
                };
                first.to_bits() & mask == address.to_bits() & mask
            }
            (
                AddressBlock::Ipv6 {
                    first,
                    prefix_length,
                },
                IpAddr::V6(address),
            ) => {
                let mask = if prefix_length == 0 {
                    0
                } else {
                    u128::MAX << (128 - prefix_length)
                };
                first.to_bits() & mask == address.to_bits() & mask
            }
            (AddressBlock::Ipv4 { .. }, IpAddr::V6(_))
            | (AddressBlock::Ipv6 { .. }, IpAddr::V4(_)) => false,
        }
    }

    fn block(text: &str) -> AddressBlock {
        AddressBlock::try_from(text).expect("a valid block")
    }

    fn v4(bits: u32) -> IpAddr {
        IpAddr::V4(Ipv4Addr::from_bits(bits))
    }

    fn v6(bits: u128) -> IpAddr {
        IpAddr::V6(Ipv6Addr::from_bits(bits))
    }

    #[test]
    fn reads_an_address_or_a_block_of_either_family() {
        let range = |text| {
            let range = IpRange::try_from(text).expect("a valid range");
            (range.first(), range.last())
        };
        assert_eq!(range("104.24.0.0/14"), (v4(0x6818_0000), v4(0x681B_FFFF)));
        assert_eq!(range("3.4.12.4/32"), (v4(0x0304_0C04), v4(0x0304_0C04)));
        assert_eq!(range("155.133.248.36"), (v4(0x9B85_F824), v4(0x9B85_F824)));
        assert_eq!(range("10.1.2.3/8"), (v4(0x0A00_0000), v4(0x0AFF_FFFF)));
        assert_eq!(range("0.0.0.0/0"), (v4(0), v4(u32::MAX)));
        assert_eq!(
            range("2600:3c00::/32"),
            (
                v6(0x2600_3c00_0000_0000_0000_0000_0000_0000),
                v6(0x2600_3C00_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF)
            )
        );
        assert_eq!(
            range("2a04:4e40::1"),
            (
                v6(0x2a04_4e40_0000_0000_0000_0000_0000_0001),
                v6(0x2a04_4e40_0000_0000_0000_0000_0000_0001)
            )
        );
        assert_eq!(range("::/0"), (v6(0), v6(u128::MAX)));
    }

    #[test]
    fn refuses_text_that_is_not_a_block() {
        for text in [
            "192.168.0/16",
            "192.168.0.0/x",
            "192.168.0.0/33",
            "fd00::/129",
            "fd00::/x",
            "10.0.0.0/",
            "2600:3c00::/",
            "10.0.0.0/+8",
            "10.0.0/8",
            "",
            "10.0.0.0/8/8",
        ] {
            assert_eq!(IpRange::try_from(text), Err(NotABlock), "{text}");
        }
    }

    #[test]
    fn reads_a_bare_address_as_one_address() {
        assert_eq!(
            AddressBlock::try_from("155.133.248.36").map(AddressBlock::prefix_length),
            Ok(32)
        );
        assert_eq!(
            AddressBlock::try_from("155.133.248.36").map(|block| block.to_string()),
            Ok("155.133.248.36/32".to_owned())
        );
        assert_eq!(
            AddressBlock::try_from("2600:3c00::1").map(AddressBlock::prefix_length),
            Ok(128)
        );
        assert_eq!(
            AddressBlock::try_from("2600:3c00::1").map(|block| block.to_string()),
            Ok("2600:3c00::1/128".to_owned())
        );
    }

    #[test]
    fn refuses_a_range_whose_ends_are_reversed_or_of_two_families() {
        assert_eq!(IpRange::new(Ipv4Addr::from(10), Ipv4Addr::from(9)), None);
        assert_eq!(IpRange::new(Ipv4Addr::LOCALHOST, Ipv6Addr::LOCALHOST), None);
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
        assert!(sharing.has_address(Ipv4Addr::new(192, 168, 137, 0)));
        assert!(sharing.has_address(Ipv4Addr::new(192, 168, 137, 255)));
        assert!(!sharing.has_address(Ipv4Addr::new(192, 168, 136, 255)));
        assert!(!sharing.has_address(Ipv4Addr::new(192, 168, 138, 0)));
        assert!(!sharing.has_address(Ipv4Addr::new(64, 168, 137, 1)));
        let players = block("2001:4860::/32");
        assert!(players.has_address(block("2001:4860:4860::8888/128").first_address()));
        assert!(!players.has_address(block("2001:4861::1/128").first_address()));
        assert!(!players.has_address(Ipv4Addr::new(8, 8, 8, 8)));
        assert!(!sharing.has_address(block("fd00::1/128").first_address()));
    }

    #[test]
    fn covers_everything_at_length_zero_and_one_address_at_its_longest() {
        assert!(block("0.0.0.0/0").has_address(Ipv4Addr::new(203, 0, 113, 9)));
        let broadcast = block("255.255.255.255/32");
        assert!(broadcast.has_address(Ipv4Addr::BROADCAST));
        assert!(!broadcast.has_address(Ipv4Addr::new(255, 255, 255, 254)));
        assert!(block("::/0").has_address(Ipv6Addr::from(0x2001_4860_u128 << 96)));
        let one = block("2001:db8::1/128");
        assert!(one.has_address(block("2001:db8::1/128").first_address()));
        assert!(!one.has_address(block("2001:db8::2/128").first_address()));
    }

    #[test]
    fn reads_a_netmask_as_a_prefix_length() {
        assert_eq!(
            AddressBlock::from_netmask(
                Ipv4Addr::new(192, 168, 1, 17),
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

    proptest! {
        #![proptest_config(fixed(256))]

        #[test]
        fn prints_every_block_in_a_form_it_reads_back(
            (address, prefix_length) in an_address_and_its_longest_prefix(),
            probes in prop::collection::vec(an_address_and_its_longest_prefix(), 0..8),
        ) {
            let block = AddressBlock::new(address, prefix_length).expect("a prefix in range");
            let printed = block.to_string();
            prop_assert_eq!(AddressBlock::try_from(printed.as_str()), Ok(block));
            prop_assert_eq!(block.prefix_length(), prefix_length);
            let range = IpRange::of(block);
            prop_assert_eq!(IpRange::try_from(printed.as_str()), Ok(range));
            for (probe, _) in probes {
                prop_assert_eq!(block.has_address(probe), is_in_prefix(block, probe));
                prop_assert_eq!(block.has_address(probe), range.has_address(probe));
            }
        }

        #[test]
        fn reads_any_text_as_a_prefix_or_refuses_it(text in any::<String>()) {
            if let Ok(block) = AddressBlock::try_from(text.as_str()) {
                prop_assert_eq!(AddressBlock::try_from(block.to_string().as_str()), Ok(block));
            }
            if let Ok(range) = IpRange::try_from(text.as_str()) {
                prop_assert!(range.first() <= range.last());
                prop_assert_eq!(range.first().is_ipv4(), range.last().is_ipv4());
            }
        }
    }
}
