#[cfg(test)]
mod tests;

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Subnet {
    first: IpAddr,
    prefix_length: u8,
}

impl Subnet {
    pub const MULTICAST: Self = Self {
        first: IpAddr::V4(Ipv4Addr::new(224, 0, 0, 0)),
        prefix_length: 4,
    };

    pub const GLOBAL_UNICAST_IPV6: Self = Self {
        first: IpAddr::V6(Ipv6Addr::new(0x2000, 0, 0, 0, 0, 0, 0, 0)),
        prefix_length: 3,
    };

    #[must_use]
    pub fn new(address: impl Into<IpAddr>, prefix_length: u8) -> Option<Self> {
        let converted_address = address.into();
        if prefix_length > width(converted_address) {
            return None;
        }
        Some(Self {
            first: address_of(
                converted_address,
                bits(converted_address) & mask(converted_address, prefix_length),
            ),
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
    pub fn first_address(self) -> IpAddr {
        self.first
    }

    #[must_use]
    pub fn has_address(self, address: impl Into<IpAddr>) -> bool {
        let converted_address = address.into();
        has_one_family(self.first, converted_address)
            && bits(converted_address) & mask(self.first, self.prefix_length) == bits(self.first)
    }

    #[must_use]
    pub fn prefix_length(self) -> u8 {
        self.prefix_length
    }

    #[must_use]
    pub fn is_ipv4(self) -> bool {
        self.first.is_ipv4()
    }
}

impl fmt::Display for Subnet {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}/{}", self.first, self.prefix_length)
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
        let first_address = first.into();
        let last_address = last.into();
        let is_ordered =
            has_one_family(first_address, last_address) && first_address <= last_address;
        is_ordered.then_some(Self {
            first: first_address,
            last: last_address,
        })
    }

    #[must_use]
    pub fn of(block: Subnet) -> Self {
        let first = block.first;
        let host = !mask(first, block.prefix_length) & every_bit(first);
        Self {
            first,
            last: address_of(first, bits(first) | host),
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
        let converted_address = address.into();
        has_one_family(self.first, converted_address)
            && self.first <= converted_address
            && converted_address <= self.last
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotASubnet;

impl TryFrom<&str> for Subnet {
    type Error = NotASubnet;

    fn try_from(text: &str) -> Result<Self, Self::Error> {
        let (address, prefix_length) = match text.split_once('/') {
            Some((address, prefix_length)) => (address, Some(prefix_length)),
            None => (text, None),
        };
        let parsed_address = address.parse::<IpAddr>().ok().ok_or(NotASubnet)?;
        let checked_prefix_length = match prefix_length {
            Some(given_prefix_length) => {
                if given_prefix_length.is_empty()
                    || !given_prefix_length
                        .bytes()
                        .all(|byte| byte.is_ascii_digit())
                {
                    return Err(NotASubnet);
                }
                given_prefix_length.parse::<u8>().ok().ok_or(NotASubnet)?
            }
            None => width(parsed_address),
        };
        Self::new(parsed_address, checked_prefix_length).ok_or(NotASubnet)
    }
}

impl TryFrom<&str> for IpRange {
    type Error = NotASubnet;

    fn try_from(text: &str) -> Result<Self, Self::Error> {
        Subnet::try_from(text).map(Self::of)
    }
}

fn width(address: IpAddr) -> u8 {
    match address {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    }
}

fn bits(address: IpAddr) -> u128 {
    match address {
        IpAddr::V4(ipv4_address) => u128::from(ipv4_address.to_bits()),
        IpAddr::V6(ipv6_address) => ipv6_address.to_bits(),
    }
}

fn address_of(family: IpAddr, bits: u128) -> IpAddr {
    match family {
        IpAddr::V4(_) => {
            let [first, second, third, fourth, ..] = bits.to_le_bytes();
            IpAddr::V4(Ipv4Addr::from_bits(u32::from_le_bytes([
                first, second, third, fourth,
            ])))
        }
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::from_bits(bits)),
    }
}

fn every_bit(family: IpAddr) -> u128 {
    match family {
        IpAddr::V4(_) => u128::from(u32::MAX),
        IpAddr::V6(_) => u128::MAX,
    }
}

fn mask(family: IpAddr, prefix_length: u8) -> u128 {
    let host_bits = width(family).saturating_sub(prefix_length);
    let every_bit = every_bit(family);
    every_bit & every_bit.checked_shl(u32::from(host_bits)).unwrap_or(0)
}

fn has_one_family(first: IpAddr, second: IpAddr) -> bool {
    matches!(
        (first, second),
        (IpAddr::V4(_), IpAddr::V4(_)) | (IpAddr::V6(_), IpAddr::V6(_))
    )
}

fn next(address: IpAddr) -> Option<IpAddr> {
    let following = bits(address).checked_add(1)?;
    (following <= every_bit(address)).then(|| address_of(address, following))
}

#[cfg(feature = "fuzzing")]
#[must_use]
pub(crate) fn reads_text(bytes: &[u8]) -> bool {
    let text = String::from_utf8_lossy(bytes);
    let block = Subnet::try_from(text.as_ref());
    let range = IpRange::try_from(text.as_ref());
    block.is_ok() || range.is_ok()
}
