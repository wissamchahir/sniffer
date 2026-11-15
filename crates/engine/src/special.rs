use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, PoisonError, RwLock};

use crate::block::AddressBlock;
use crate::lists::csv::rows;
use crate::lookups::Family;
use crate::teredo;

const BUILT_IN_REGISTRY: &str = include_str!("special/iana-ipv4-special-registry-1.csv");
const BUILT_IN_REGISTRY_V6: &str = include_str!("special/iana-ipv6-special-registry-1.csv");
const ADDRESS_BLOCK: &str = "Address Block";
const GLOBALLY_REACHABLE: &str = "Globally Reachable";
const SIX_TO_FOUR_PREFIX: u16 = 0x2002;
const NAT64_PREFIX_SEGMENTS: [u16; 6] = [0x64, 0xff9b, 0, 0, 0, 0];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SpecialBlock {
    block: AddressBlock,
    reachability: Reachability,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reachability {
    Reachable,
    Unreachable,
    ByCarriedAddress,
}

#[must_use]
pub fn is_public(address: impl Into<IpAddr>) -> bool {
    SpecialBlocks::built_in().is_public(address)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PublicAddress(IpAddr);

impl PublicAddress {
    #[must_use]
    pub fn parse(registry: &Registry, address: impl Into<IpAddr>) -> Option<Self> {
        let address = address.into();
        registry.is_public(address).then_some(Self(address))
    }

    pub(crate) fn parse_in(blocks: &SpecialBlocks, address: impl Into<IpAddr>) -> Option<Self> {
        let address = address.into();
        blocks.is_public(address).then_some(Self(address))
    }

    #[must_use]
    pub fn address(self) -> IpAddr {
        self.0
    }
}

#[derive(Clone)]
pub(crate) struct SpecialBlocks {
    ipv4: Option<Arc<[SpecialBlock]>>,
    ipv6: Option<Arc<[SpecialBlock]>>,
}

impl SpecialBlocks {
    pub(crate) fn built_in() -> Self {
        Self {
            ipv4: family_blocks(BUILT_IN_REGISTRY, Family::Ipv4),
            ipv6: family_blocks(BUILT_IN_REGISTRY_V6, Family::Ipv6),
        }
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
        let address = address.into();
        match (address, self.ipv6.as_ref()) {
            (IpAddr::V6(_), Some(blocks)) => {
                reachability(blocks, address) == Reachability::ByCarriedAddress
            }
            _ => false,
        }
    }

    pub(crate) fn is_public(&self, address: impl Into<IpAddr>) -> bool {
        match address.into() {
            IpAddr::V4(address) => {
                !AddressBlock::MULTICAST.has_address(address)
                    && self.ipv4.as_ref().is_some_and(|ipv4| {
                        reachability(ipv4, IpAddr::V4(address)) == Reachability::Reachable
                    })
            }
            IpAddr::V6(address) => {
                !address.is_multicast()
                    && self.ipv6.as_ref().is_some_and(|ipv6| {
                        match reachability(ipv6, IpAddr::V6(address)) {
                            Reachability::Reachable => match translated(address) {
                                Some(embedded) => self.is_public(embedded),
                                None => AddressBlock::GLOBAL_UNICAST_IPV6.has_address(address),
                            },
                            Reachability::Unreachable => false,
                            Reachability::ByCarriedAddress => {
                                carried(address).is_some_and(|carried| self.is_public(carried))
                            }
                        }
                    })
            }
        }
    }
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
        .then(|| Ipv4Addr::from((u32::from(high) << 16) | u32::from(low)))
}

fn carried(address: Ipv6Addr) -> Option<Ipv4Addr> {
    let [prefix, high, low, ..] = address.segments();
    if prefix == SIX_TO_FOUR_PREFIX {
        return Some(Ipv4Addr::from((u32::from(high) << 16) | u32::from(low)));
    }
    teredo::mapped(address).map(|(mapped, _)| mapped)
}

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
        let mut held = self.0.write().unwrap_or_else(PoisonError::into_inner);
        match held.as_mut() {
            Some(installed) => installed.replace(blocks),
            None => *held = Some(blocks.clone()),
        }
    }

    pub(crate) fn is_public(&self, address: impl Into<IpAddr>) -> bool {
        let specials = self
            .0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        specials.is_some_and(|specials| specials.is_public(address))
    }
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
            let block = AddressBlock::try_from(cell.split_whitespace().next()?).ok()?;
            specials.push(SpecialBlock {
                block,
                reachability,
            });
        }
    }
    (!specials.is_empty()).then_some(specials)
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::Arc;

    use super::{
        BUILT_IN_REGISTRY, BUILT_IN_REGISTRY_V6, PublicAddress, Reachability, Registry,
        SpecialBlock, SpecialBlocks, is_public, parse_registry,
    };
    use crate::block::AddressBlock;
    use crate::lists::csv::rows;
    use crate::lookups::Family;
    use crate::test_support::{GOOGLE, INTERNET_PEER};

    fn ipv6(text: &str) -> IpAddr {
        IpAddr::V6(text.parse::<Ipv6Addr>().expect("an IPv6 address"))
    }

    #[test]
    fn keeps_a_public_address_in_a_type_that_says_so() {
        let registry = Registry::built_in();
        let google = Ipv4Addr::new(9, 9, 9, 9);
        let public = PublicAddress::parse(&registry, google).expect("a public address");
        assert_eq!(public.address(), IpAddr::V4(google));
        assert_eq!(
            PublicAddress::parse(&registry, Ipv4Addr::new(10, 0, 0, 1)),
            None
        );
    }

    #[test]
    fn answers_from_a_refreshed_registry_once_it_is_installed() {
        let registry = Registry::built_in();
        let other = Registry::built_in();
        let google = GOOGLE;
        assert!(registry.is_public(google));
        let refreshed = SpecialBlocks::parse(
            "Address Block,Globally Reachable\n8.8.8.0/24,False\n10.0.0.0/8,False\n",
            Family::Ipv4,
        )
        .expect("a registry");
        assert_eq!(refreshed.records(), 2);
        registry.install(&refreshed);
        assert!(!registry.is_public(google));
        assert!(registry.is_public(Ipv4Addr::new(9, 9, 9, 9)));
        assert!(other.is_public(google));
        assert!(is_public(google));
        assert_eq!(
            SpecialBlocks::parse("Prefix\n10.0.0.0/8\n", Family::Ipv4)
                .map(|blocks| blocks.records()),
            None
        );
    }

    #[test]
    fn keeps_the_ipv6_registry_when_the_ipv4_one_is_refreshed() {
        let registry = Registry::built_in();
        let player = ipv6("2606:4700:4700::1111");
        assert!(registry.is_public(player));
        registry.install(
            &SpecialBlocks::parse(
                "Address Block,Globally Reachable\n8.8.8.0/24,False\n",
                Family::Ipv4,
            )
            .expect("a registry"),
        );
        assert!(registry.is_public(player));
        assert!(!registry.is_public(Ipv4Addr::new(8, 8, 8, 8)));
    }

    #[test]
    fn replaces_only_the_family_a_refreshed_registry_holds() {
        let registry = Registry::built_in();
        let documentation = ipv6("2001:db8::1");
        let benchmarking = ipv6("2001:2::1");
        assert!(!registry.is_public(documentation));
        assert!(!registry.is_public(benchmarking));
        let refreshed = SpecialBlocks::parse(
            "Address Block,Name,RFC,Allocation Date,Termination Date,Source,Destination,Forwardable,Globally Reachable,Reserved-by-Protocol\n\
             2001:db8::/32,Documentation,[RFC 3849],2004-07,N/A,False,False,False,False,False\n",
            Family::Ipv6,
        )
        .expect("an IPv6 registry");
        assert_eq!(refreshed.records(), 1);
        registry.install(&refreshed);
        assert!(!registry.is_public(documentation));
        assert!(registry.is_public(benchmarking));
        assert!(!registry.is_public(Ipv4Addr::new(10, 0, 0, 1)));
        assert_eq!(
            SpecialBlocks::parse(
                "Address Block,Globally Reachable\n10.0.0.0/8,False\n",
                Family::Ipv6
            )
            .map(|blocks| blocks.records()),
            None
        );
    }

    #[test]
    fn counts_no_address_as_public_when_a_registry_has_no_rows() {
        let registry = SpecialBlocks {
            ipv4: Some(Arc::from(Vec::new())),
            ipv6: Some(Arc::from(Vec::new())),
        };
        for address in [
            IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)),
            IpAddr::V4(GOOGLE),
            ipv6("2606:4700:4700::1111"),
        ] {
            assert!(!registry.is_public(address), "{address}");
        }
    }

    #[test]
    fn counts_no_address_as_public_while_the_built_in_registry_is_broken() {
        for broken in [
            "",
            "Prefix,Reachable\n10.0.0.0/8,False\n",
            "Address Block,Globally Reachable\n10.0.0.0/8\n",
            "Address Block,Globally Reachable\n",
        ] {
            let registry = Registry::from_text(broken);
            for address in [
                IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)),
                IpAddr::V4(Ipv4Addr::new(192, 168, 137, 1)),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V4(INTERNET_PEER),
                IpAddr::V4(GOOGLE),
                IpAddr::V4(Ipv4Addr::new(224, 0, 0, 251)),
                IpAddr::V4(Ipv4Addr::BROADCAST),
                ipv6("2606:4700:4700::1111"),
                ipv6("fe80::1"),
            ] {
                assert!(!registry.is_public(address), "{address} with {broken:?}");
            }
            registry.install(
                &SpecialBlocks::parse(
                    "Address Block,Globally Reachable\n10.0.0.0/8,False\n",
                    Family::Ipv4,
                )
                .expect("a registry"),
            );
            assert!(!registry.is_public(Ipv4Addr::new(10, 1, 2, 3)));
            assert!(registry.is_public(GOOGLE));
        }
    }

    #[test]
    fn keeps_every_block_of_the_built_in_registries() {
        let count = |specials: &[SpecialBlock], reachability| {
            specials
                .iter()
                .filter(|special| special.reachability == reachability)
                .count()
        };
        let specials = parse_registry(BUILT_IN_REGISTRY).expect("the built-in registry parses");
        assert_eq!(specials.len(), 26);
        assert_eq!(count(&specials, Reachability::Reachable), 5);
        assert_eq!(count(&specials, Reachability::ByCarriedAddress), 0);
        let specials = parse_registry(BUILT_IN_REGISTRY_V6).expect("the IPv6 registry parses");
        assert_eq!(specials.len(), 25);
        assert_eq!(count(&specials, Reachability::Reachable), 9);
        assert_eq!(count(&specials, Reachability::ByCarriedAddress), 2);
    }

    #[test]
    fn reads_the_reachable_status_whatever_its_case() {
        for (status, is_public) in [
            ("True", true),
            ("true", true),
            ("TRUE", true),
            ("False", false),
            ("false", false),
        ] {
            let registry = SpecialBlocks::parse(
                &format!("Address Block,Globally Reachable\n192.0.2.0/24,{status} [1]\n"),
                Family::Ipv4,
            )
            .expect("a registry");
            assert_eq!(
                registry.is_public(Ipv4Addr::new(192, 0, 2, 1)),
                is_public,
                "{status}"
            );
        }
    }

    #[test]
    fn reads_a_cell_with_two_blocks_and_a_footnote() {
        let specials = parse_registry(
            "Address Block,Globally Reachable\n\
             \"192.0.0.170/32, 192.0.0.171/32\",False\n\
             192.0.0.0/24 [2],False [1]\n\
             192.88.99.0/24,\n\
             2001::/32,N/A [2]\n\
             2002::/16 [3],N/A [3]\n",
        )
        .expect("a registry");
        let blocks: Vec<String> = specials
            .iter()
            .map(|special| special.block.to_string())
            .collect();
        assert_eq!(
            blocks,
            [
                "192.0.0.170/32",
                "192.0.0.171/32",
                "192.0.0.0/24",
                "192.88.99.0/24",
                "2001::/32",
                "2002::/16"
            ]
        );
        assert!(specials.iter().all(|special| {
            let expected = if special.block.to_string().starts_with("200") {
                Reachability::ByCarriedAddress
            } else {
                Reachability::Unreachable
            };
            special.reachability == expected
        }));
    }

    #[test]
    fn reads_a_registry_whose_quoted_cell_spans_lines() {
        let specials = parse_registry(
            "Address Block,Globally Reachable,Reference\n\
             192.31.196.0/24,True,\"[RFC 1,\r\nRFC 2]\"\n\
             10.0.0.0/8,False,N/A\n",
        )
        .expect("a registry with a quoted line break");
        assert_eq!(specials.len(), 2);
        assert_eq!(
            specials.first().map(|special| special.block),
            Some(AddressBlock::try_from("192.31.196.0/24").expect("a block"))
        );
        assert!(
            specials
                .first()
                .is_some_and(|special| special.reachability == Reachability::Reachable)
        );
        assert!(
            specials
                .get(1)
                .is_some_and(|special| special.reachability == Reachability::Unreachable)
        );
    }

    #[test]
    fn refuses_a_registry_without_its_columns() {
        assert_eq!(parse_registry("Prefix,Reachable\n10.0.0.0/8,False\n"), None);
        assert_eq!(
            parse_registry("Address Block,Name\n10.0.0.0/8,Private-Use\n"),
            None
        );
        assert_eq!(parse_registry(""), None);
        assert_eq!(parse_registry("Address Block,Globally Reachable\n"), None);
    }

    #[test]
    fn refuses_a_row_that_is_cut_short_or_wrong() {
        assert_eq!(
            parse_registry("Address Block,Globally Reachable\n10.0.0.0/8\n"),
            None
        );
        assert_eq!(
            parse_registry("Address Block,Globally Reachable\nten,False\n"),
            None
        );
        assert_eq!(
            parse_registry("Address Block,Globally Reachable\n,False\n"),
            None
        );
    }

    #[test]
    fn marks_reachable_blocks_from_the_registry_column() {
        assert_eq!(
            parse_registry("Address Block,Globally Reachable\n192.31.196.0/24,True\n"),
            Some(vec![SpecialBlock {
                block: AddressBlock::try_from("192.31.196.0/24").expect("a block"),
                reachability: Reachability::Reachable,
            }])
        );
    }

    #[test]
    fn treats_private_reserved_multicast_and_broadcast_addresses_as_not_public() {
        for address in [
            Ipv4Addr::new(10, 1, 2, 3),
            Ipv4Addr::new(100, 64, 0, 1),
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::new(169, 254, 105, 10),
            Ipv4Addr::new(172, 16, 0, 1),
            Ipv4Addr::new(192, 168, 137, 1),
            Ipv4Addr::new(192, 0, 2, 1),
            Ipv4Addr::new(224, 0, 0, 251),
            Ipv4Addr::new(239, 255, 255, 250),
            Ipv4Addr::new(240, 0, 0, 1),
            Ipv4Addr::BROADCAST,
        ] {
            assert!(!is_public(address), "{address}");
        }
    }

    #[test]
    fn treats_internet_addresses_as_public() {
        for address in [
            INTERNET_PEER,
            Ipv4Addr::new(162, 159, 207, 0),
            Ipv4Addr::new(104, 255, 104, 1),
            Ipv4Addr::new(192, 31, 196, 1),
            Ipv4Addr::new(223, 255, 255, 255),
        ] {
            assert!(is_public(address), "{address}");
        }
    }

    #[test]
    fn treats_public_ipv6_addresses_as_public_and_keeps_private_ones_off_the_internet() {
        for address in [
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
            "2a00:1450:4001:80e::200e",
            "2600:1901:0:38d7::",
        ] {
            assert!(is_public(ipv6(address)), "{address}");
        }
        for address in [
            "::",
            "::1",
            "::ffff:8.8.8.8",
            "100::1",
            "2001::1",
            "2001:db8::1",
            "2002::1",
            "3fff::1",
            "5f00::1",
            "fc00::1",
            "fd12:3456:789a::1",
            "fe80::1",
            "ff02::1",
        ] {
            assert!(!is_public(ipv6(address)), "{address}");
        }
    }

    #[test]
    fn counts_an_ipv6_address_as_public_only_inside_the_global_unicast_block() {
        let address_space = "IPv6 Prefix,Allocation,Reference,Notes\n\
             ::/8,Reserved by IETF,[RFC 3513]; [RFC 4291],\n\
             100::/8,Reserved by IETF,[RFC 3513]; [RFC 4291],\n\
             200::/7,Reserved by IETF,[RFC 4048],\n\
             400::/6,Reserved by IETF,[RFC 3513]; [RFC 4291],\n\
             800::/5,Reserved by IETF,[RFC 3513]; [RFC 4291],\n\
             1000::/4,Reserved by IETF,[RFC 3513]; [RFC 4291],\n\
             2000::/3,Global Unicast,[RFC 3513]; [RFC 4291],\n\
             4000::/3,Reserved by IETF,[RFC 3513]; [RFC 4291],\n\
             6000::/3,Reserved by IETF,[RFC 3513]; [RFC 4291],\n\
             8000::/3,Reserved by IETF,[RFC 3513]; [RFC 4291],\n\
             a000::/3,Reserved by IETF,[RFC 3513]; [RFC 4291],\n\
             c000::/3,Reserved by IETF,[RFC 3513]; [RFC 4291],\n\
             e000::/4,Reserved by IETF,[RFC 3513]; [RFC 4291],\n\
             f000::/5,Reserved by IETF,[RFC 3513]; [RFC 4291],\n\
             f800::/6,Reserved by IETF,[RFC 3513]; [RFC 4291],\n";
        let mut checked = 0;
        for row in rows(address_space).skip(1) {
            let [prefix, allocation, ..] = row.fields.as_slice() else {
                panic!("a short row");
            };
            let block = AddressBlock::try_from(&**prefix).expect("a block");
            let IpAddr::V6(first) = block.first_address() else {
                panic!("{block} is not IPv6");
            };
            let last = Ipv6Addr::from_bits(first.to_bits() | (u128::MAX >> block.prefix_length()));
            let is_global = &**allocation == "Global Unicast";
            assert_eq!(
                is_public(IpAddr::V6(first)),
                is_global,
                "{first} in {block}"
            );
            if !is_global {
                assert!(!is_public(IpAddr::V6(last)), "{last} in {block}");
            }
            checked += 1;
        }
        assert_eq!(checked, 15);
        assert!(is_public(ipv6("2000::1")));
    }

    #[test]
    fn judges_a_nat64_address_by_the_ipv4_address_it_embeds() {
        for (source, address) in [
            (
                "the IANA row 192.31.196.0/24, globally reachable, in 64:ff9b::/96",
                "64:ff9b::c01f:c401",
            ),
            (
                "the IANA row 192.0.0.9/32, globally reachable, in 64:ff9b::/96",
                "64:ff9b::c000:9",
            ),
        ] {
            assert!(is_public(ipv6(address)), "{source}");
        }
        for (source, address) in [
            (
                "RFC 6052 section 2.4, the documentation address 192.0.2.33",
                "64:ff9b::c000:221",
            ),
            (
                "the IANA row 10.0.0.0/8, private-use, in 64:ff9b::/96",
                "64:ff9b::a00:1",
            ),
            (
                "the IANA row 127.0.0.0/8, loopback, in 64:ff9b::/96",
                "64:ff9b::7f00:1",
            ),
            ("the IANA row 64:ff9b:1::/48", "64:ff9b:1::1"),
        ] {
            assert!(!is_public(ipv6(address)), "{source}");
        }
    }

    #[test]
    fn judges_a_6to4_or_teredo_address_by_the_ipv4_address_it_carries() {
        let specials = parse_registry(
            "Address Block,Name,RFC,Allocation Date,Termination Date,Source,Destination,Forwardable,Globally Reachable,Reserved-by-Protocol\n\
             2001::/23,IETF Protocol Assignments,[RFC 2928],2000-09,N/A,False [1],False [1],False [1],False [1],False\n\
             2001::/32,TEREDO,[RFC 4380]; [RFC 8190],2006-01,N/A,True,True,True,N/A [2],False\n\
             2001:2::/48,Benchmarking,[RFC 5180]; [RFC Errata 1752],2008-04,N/A,True,True,True,False,False\n\
             2002::/16 [3],6to4,[RFC 3056],2001-02,N/A,True,True,True,N/A [3],False\n",
        )
        .expect("the IPv6 rows parse");
        let registry = SpecialBlocks {
            ipv4: Some(Arc::from(
                parse_registry(BUILT_IN_REGISTRY).expect("the IPv4 registry parses"),
            )),
            ipv6: Some(Arc::from(specials)),
        };
        for (source, address) in [
            (
                "RFC 3056 section 5.1, site A of 192.1.2.3",
                "2002:c001:0203::",
            ),
            (
                "RFC 3056 section 5.1, site B of 9.254.253.252",
                "2002:09fe:fdfc::",
            ),
        ] {
            assert!(registry.is_public(ipv6(address)), "{source}");
        }
        for (source, address) in [
            ("the IANA row 2002::/16, carrying 0.0.0.0", "2002::"),
            ("the IANA row 2001::/32", "2001::"),
            ("the IANA row 2001:2::/48", "2001:2::"),
            (
                "RFC 6081 figure 2, client A behind 192.0.2.1",
                "2001:0:cb00:7178:0:efff:3fff:fdfe",
            ),
            (
                "RFC 6081 figure 2, client B behind 192.0.2.10",
                "2001:0:c633:6476:0:dfff:3fff:fdf5",
            ),
        ] {
            assert!(!registry.is_public(ipv6(address)), "{source}");
        }
        assert!(is_public(ipv6("2002:c001:0203::")));
    }

    #[test]
    fn lets_a_reachable_block_inside_a_reserved_one_win() {
        assert!(is_public(Ipv4Addr::new(192, 0, 0, 10)));
        assert!(!is_public(Ipv4Addr::new(192, 0, 0, 11)));
        assert!(is_public(ipv6("2001:1::1")));
        assert!(!is_public(ipv6("2001::1")));
    }
}
