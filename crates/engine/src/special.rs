#[cfg(test)]
mod tests;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, LazyLock, RwLock};

use crate::block::Subnet;
use crate::lists::csv::rows;
use crate::lock::Recovered as _;
use crate::lookups::Family;
use crate::teredo;

const BUILT_IN_REGISTRY: &str = include_str!("special/iana-ipv4-special-registry-1.csv");
const BUILT_IN_REGISTRY_V6: &str = include_str!("special/iana-ipv6-special-registry-1.csv");
const ADDRESS_BLOCK: &str = "Address Block";
const GLOBALLY_REACHABLE: &str = "Globally Reachable";
const SIX_TO_FOUR_PREFIX: u16 = 0x2002;
const NAT64_PREFIX_SEGMENTS: [u16; 6] = [0x64, 0xff9b, 0, 0, 0, 0];

static BUILT_IN: LazyLock<SpecialBlocks> = LazyLock::new(|| SpecialBlocks {
    ipv4: family_blocks(BUILT_IN_REGISTRY, Family::Ipv4),
    ipv6: family_blocks(BUILT_IN_REGISTRY_V6, Family::Ipv6),
});

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SpecialBlock {
    block: Subnet,
    reachability: Reachability,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reachability {
    Reachable,
    Unreachable,
    ByCarriedAddress,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PublicAddress(IpAddr);

impl PublicAddress {
    #[must_use]
    pub fn parse(registry: &Registry, address: impl Into<IpAddr>) -> Option<Self> {
        let ip_address = address.into();
        registry.is_public(ip_address).then_some(Self(ip_address))
    }

    pub(crate) fn parse_in(blocks: &SpecialBlocks, address: impl Into<IpAddr>) -> Option<Self> {
        let ip_address = address.into();
        blocks.is_public(ip_address).then_some(Self(ip_address))
    }

    #[must_use]
    pub fn address(self) -> IpAddr {
        self.0
    }
}

#[derive(Clone, Debug)]
pub(crate) struct SpecialBlocks {
    ipv4: Option<Arc<[SpecialBlock]>>,
    ipv6: Option<Arc<[SpecialBlock]>>,
}

impl SpecialBlocks {
    pub(crate) fn built_in() -> Self {
        BUILT_IN.clone()
    }

    pub(crate) fn parse(registry: &str, family: Family) -> Option<Self> {
        let blocks = family_blocks(registry, family)?;
        Some(match family {
            Family::Ipv4 => Self {
                ipv4: Some(blocks),
                ipv6: None,
            },
            Family::Ipv6 => Self {
                ipv4: None,
                ipv6: Some(blocks),
            },
        })
    }

    pub(crate) fn replace(&mut self, other: &Self) {
        if let Some(ipv4) = &other.ipv4 {
            self.ipv4 = Some(Arc::clone(ipv4));
        }
        if let Some(ipv6) = &other.ipv6 {
            self.ipv6 = Some(Arc::clone(ipv6));
        }
    }

    pub(crate) fn records(&self) -> usize {
        [&self.ipv4, &self.ipv6]
            .into_iter()
            .flatten()
            .map(|blocks| blocks.len())
            .sum()
    }

    pub(crate) fn is_tunnel(&self, address: impl Into<IpAddr>) -> bool {
        let ip_address = address.into();
        match (ip_address, self.ipv6.as_ref()) {
            (IpAddr::V6(_), Some(blocks)) => {
                reachability(blocks, ip_address) == Reachability::ByCarriedAddress
            }
            _ => false,
        }
    }

    pub(crate) fn is_public(&self, address: impl Into<IpAddr>) -> bool {
        match address.into() {
            IpAddr::V4(ipv4_address) => {
                !Subnet::MULTICAST.has_address(ipv4_address)
                    && self.ipv4.as_ref().is_some_and(|ipv4| {
                        reachability(ipv4, IpAddr::V4(ipv4_address)) == Reachability::Reachable
                    })
            }
            IpAddr::V6(ipv6_address) => {
                !ipv6_address.is_multicast()
                    && self.ipv6.as_ref().is_some_and(|ipv6| {
                        match reachability(ipv6, IpAddr::V6(ipv6_address)) {
                            Reachability::Reachable => match translated(ipv6_address) {
                                Some(embedded) => self.is_public(embedded),
                                None => Subnet::GLOBAL_UNICAST_IPV6.has_address(ipv6_address),
                            },
                            Reachability::Unreachable => false,
                            Reachability::ByCarriedAddress => {
                                carried(ipv6_address).is_some_and(|carried| self.is_public(carried))
                            }
                        }
                    })
            }
        }
    }
}

#[derive(Debug)]
pub struct Registry(RwLock<Option<SpecialBlocks>>);

impl Registry {
    #[must_use]
    pub fn built_in() -> Self {
        Self(RwLock::new(Some(SpecialBlocks::built_in())))
    }

    #[cfg(test)]
    fn from_text(text: &str) -> Self {
        Self(RwLock::new(SpecialBlocks::parse(text, Family::Ipv4)))
    }

    pub(crate) fn install(&self, blocks: &SpecialBlocks) {
        let mut held = self.0.write().recovered();
        match held.as_mut() {
            Some(installed) => installed.replace(blocks),
            None => *held = Some(blocks.clone()),
        }
    }

    pub(crate) fn is_public(&self, address: impl Into<IpAddr>) -> bool {
        let specials = self.0.read().recovered().clone();
        specials.is_some_and(|present_specials| present_specials.is_public(address))
    }
}

#[must_use]
pub fn is_public(address: impl Into<IpAddr>) -> bool {
    BUILT_IN.is_public(address)
}

fn reachability(blocks: &[SpecialBlock], address: IpAddr) -> Reachability {
    if blocks.is_empty() {
        return Reachability::Unreachable;
    }
    blocks
        .iter()
        .filter(|special| special.block.has_address(address))
        .max_by_key(|special| special.block.prefix_length())
        .map_or(Reachability::Reachable, |special| special.reachability)
}

fn family_blocks(registry: &str, family: Family) -> Option<Arc<[SpecialBlock]>> {
    let blocks: Vec<SpecialBlock> = parse_registry(registry)?
        .into_iter()
        .filter(|special| Family::of(special.block.first_address()) == family)
        .collect();
    (!blocks.is_empty()).then(|| Arc::from(blocks))
}

fn translated(address: Ipv6Addr) -> Option<Ipv4Addr> {
    let [first, second, third, fourth, fifth, sixth, high, low] = address.segments();
    ([first, second, third, fourth, fifth, sixth] == NAT64_PREFIX_SEGMENTS)
        .then(|| embedded_ipv4(high, low))
}

fn embedded_ipv4(high: u16, low: u16) -> Ipv4Addr {
    Ipv4Addr::from((u32::from(high) << u16::BITS) | u32::from(low))
}

fn carried(address: Ipv6Addr) -> Option<Ipv4Addr> {
    let [prefix, high, low, ..] = address.segments();
    if prefix == SIX_TO_FOUR_PREFIX {
        return Some(embedded_ipv4(high, low));
    }
    teredo::mapped(address).map(|(mapped, _)| mapped)
}

fn parse_registry(registry: &str) -> Option<Vec<SpecialBlock>> {
    let mut rows = rows(registry);
    let header = rows.next()?.fields;
    let block_column = header.iter().position(|name| name == ADDRESS_BLOCK)?;
    let reachable_column = header.iter().position(|name| name == GLOBALLY_REACHABLE)?;
    let mut specials = Vec::new();
    for row in rows {
        let reachability = match row.fields.get(reachable_column)?.split_whitespace().next() {
            Some(status) if status.eq_ignore_ascii_case("true") => Reachability::Reachable,
            Some(status) if status.eq_ignore_ascii_case("n/a") => Reachability::ByCarriedAddress,
            Some(_) | None => Reachability::Unreachable,
        };
        for cell in row.fields.get(block_column)?.split(',') {
            let block = Subnet::try_from(cell.split_whitespace().next()?).ok()?;
            specials.push(SpecialBlock {
                block,
                reachability,
            });
        }
    }
    (!specials.is_empty()).then_some(specials)
}
