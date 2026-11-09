use std::net::IpAddr;
use std::sync::{Arc, PoisonError, RwLock};

use crate::block::AddressBlock;
use crate::lists::csv::records;

const BUILT_IN_REGISTRY: &str = include_str!("special/iana-ipv4-special-registry-1.csv");
const BUILT_IN_REGISTRY_V6: &str = include_str!("special/iana-ipv6-special-registry-1.csv");
const ADDRESS_BLOCK: &str = "Address Block";
const GLOBALLY_REACHABLE: &str = "Globally Reachable";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SpecialBlock {
    block: AddressBlock,
    is_globally_reachable: bool,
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
    ipv4: Arc<Vec<SpecialBlock>>,
    ipv6: Option<Arc<Vec<SpecialBlock>>>,
}

impl SpecialBlocks {
    pub(crate) fn built_in() -> Self {
        Self {
            ipv4: Arc::new(parse_registry(BUILT_IN_REGISTRY).unwrap_or_default()),
            ipv6: parse_registry(BUILT_IN_REGISTRY_V6).map(Arc::new),
        }
    }

    pub(crate) fn parse(registry: &str) -> Option<Self> {
        parse_registry(registry).map(|ipv4| Self {
            ipv4: Arc::new(ipv4),
            ipv6: None,
        })
    }

    pub(crate) fn replace_ipv4(&mut self, other: &Self) {
        self.ipv4 = Arc::clone(&other.ipv4);
    }

    pub(crate) fn records(&self) -> usize {
        self.ipv4.len()
    }

    pub(crate) fn is_public(&self, address: impl Into<IpAddr>) -> bool {
        match address.into() {
            IpAddr::V4(address) => {
                !AddressBlock::MULTICAST.has_address(address)
                    && is_globally_reachable(self.ipv4.as_slice(), IpAddr::V4(address))
            }
            IpAddr::V6(address) => {
                !address.is_multicast()
                    && self.ipv6.as_ref().is_some_and(|ipv6| {
                        is_globally_reachable(ipv6.as_slice(), IpAddr::V6(address))
                    })
            }
        }
    }
}

fn is_globally_reachable(blocks: &[SpecialBlock], address: IpAddr) -> bool {
    if blocks.is_empty() {
        return false;
    }
    blocks
        .iter()
        .filter(|special| special.block.has_address(address))
        .max_by_key(|special| special.block.prefix_length())
        .is_none_or(|special| special.is_globally_reachable)
}

pub struct Registry(RwLock<Option<SpecialBlocks>>);

impl Registry {
    #[must_use]
    pub fn built_in() -> Self {
        Self(RwLock::new(Some(SpecialBlocks::built_in())))
    }

    #[cfg(test)]
    fn from_text(text: &str) -> Self {
        Self(RwLock::new(SpecialBlocks::parse(text)))
    }

    pub(crate) fn install(&self, blocks: &SpecialBlocks) {
        let mut held = self.0.write().unwrap_or_else(PoisonError::into_inner);
        match held.as_mut() {
            Some(installed) => installed.replace_ipv4(blocks),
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
    let mut rows = records(registry);
    let header = rows.next()?.fields;
    let block_column = header.iter().position(|name| name == ADDRESS_BLOCK)?;
    let reachable_column = header.iter().position(|name| name == GLOBALLY_REACHABLE)?;
    let mut specials = Vec::new();
    for row in rows {
        let is_globally_reachable = row
            .fields
            .get(reachable_column)?
            .split_whitespace()
            .next()
            .is_some_and(|status| status.eq_ignore_ascii_case("true"));
        for cell in row.fields.get(block_column)?.split(',') {
            let block = AddressBlock::try_from(cell.split_whitespace().next()?).ok()?;
            specials.push(SpecialBlock {
                block,
                is_globally_reachable,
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
        BUILT_IN_REGISTRY, BUILT_IN_REGISTRY_V6, PublicAddress, Registry, SpecialBlock,
        SpecialBlocks, is_public, parse_registry,
    };
    use crate::block::AddressBlock;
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
        )
        .expect("a registry");
        assert_eq!(refreshed.records(), 2);
        registry.install(&refreshed);
        assert!(!registry.is_public(google));
        assert!(registry.is_public(Ipv4Addr::new(9, 9, 9, 9)));
        assert!(other.is_public(google));
        assert!(is_public(google));
        assert!(SpecialBlocks::parse("Prefix\n10.0.0.0/8\n").is_none());
    }

    #[test]
    fn keeps_the_ipv6_registry_when_the_ipv4_one_is_refreshed() {
        let registry = Registry::built_in();
        let player = ipv6("2606:4700:4700::1111");
        assert!(registry.is_public(player));
        registry.install(
            &SpecialBlocks::parse("Address Block,Globally Reachable\n8.8.8.0/24,False\n")
                .expect("a registry"),
        );
        assert!(registry.is_public(player));
        assert!(!registry.is_public(Ipv4Addr::new(8, 8, 8, 8)));
    }

    #[test]
    fn counts_no_address_as_public_when_a_registry_has_no_rows() {
        let registry = SpecialBlocks {
            ipv4: Arc::new(Vec::new()),
            ipv6: None,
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
                &SpecialBlocks::parse("Address Block,Globally Reachable\n10.0.0.0/8,False\n")
                    .expect("a registry"),
            );
            assert!(!registry.is_public(Ipv4Addr::new(10, 1, 2, 3)));
            assert!(registry.is_public(GOOGLE));
        }
    }

    #[test]
    fn keeps_every_block_of_the_built_in_registries() {
        let specials = parse_registry(BUILT_IN_REGISTRY).expect("the built-in registry parses");
        assert_eq!(specials.len(), 26);
        assert_eq!(
            specials
                .iter()
                .filter(|special| special.is_globally_reachable)
                .count(),
            5
        );
        let specials = parse_registry(BUILT_IN_REGISTRY_V6).expect("the IPv6 registry parses");
        assert_eq!(specials.len(), 25);
        assert_eq!(
            specials
                .iter()
                .filter(|special| special.is_globally_reachable)
                .count(),
            9
        );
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
            let registry = SpecialBlocks::parse(&format!(
                "Address Block,Globally Reachable\n192.0.2.0/24,{status} [1]\n"
            ))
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
             2001::/32,True [2]\n\
             2002::/16 [3],False [3]\n",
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
        assert!(specials.iter().all(|special| special.is_globally_reachable
            == special.block.to_string().starts_with("2001:")));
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
                .is_some_and(|special| special.is_globally_reachable)
        );
        assert!(
            specials
                .get(1)
                .is_some_and(|special| !special.is_globally_reachable)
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
                is_globally_reachable: true,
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
    fn lets_a_reachable_block_inside_a_reserved_one_win() {
        assert!(is_public(Ipv4Addr::new(192, 0, 0, 10)));
        assert!(!is_public(Ipv4Addr::new(192, 0, 0, 11)));
        assert!(is_public(ipv6("2001:1::1")));
        assert!(!is_public(ipv6("2001::1")));
    }
}
