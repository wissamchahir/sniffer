use std::net::Ipv4Addr;
use std::sync::{Arc, LazyLock, PoisonError, RwLock};

use crate::block::AddressBlock;

const BUILT_IN_REGISTRY: &str = include_str!("special/iana-ipv4-special-registry-1.csv");

static REGISTRY: LazyLock<Registry> = LazyLock::new(Registry::built_in);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SpecialBlock {
    block: AddressBlock,
    is_globally_reachable: bool,
}

#[must_use]
pub fn is_public(address: Ipv4Addr) -> bool {
    REGISTRY.is_public(address)
}

pub(crate) fn registry() -> &'static Registry {
    &REGISTRY
}

pub(crate) struct SpecialBlocks(Vec<SpecialBlock>);

impl SpecialBlocks {
    pub(crate) fn parse(registry: &str) -> Option<Self> {
        parse_registry(registry).map(Self)
    }

    pub(crate) fn records(&self) -> usize {
        self.0.len()
    }
}

pub(crate) struct Registry(RwLock<Option<Arc<Vec<SpecialBlock>>>>);

impl Registry {
    pub(crate) fn built_in() -> Self {
        Self::from_text(BUILT_IN_REGISTRY)
    }

    fn from_text(text: &str) -> Self {
        Self(RwLock::new(parse_registry(text).map(Arc::new)))
    }

    pub(crate) fn install(&self, blocks: SpecialBlocks) {
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(blocks.0));
    }

    pub(crate) fn is_public(&self, address: Ipv4Addr) -> bool {
        let specials = self
            .0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let Some(specials) = specials else {
            return false;
        };
        !AddressBlock::MULTICAST.contains(address)
            && specials
                .iter()
                .filter(|special| special.block.contains(address))
                .max_by_key(|special| special.block.prefix_length())
                .is_none_or(|special| special.is_globally_reachable)
    }
}

fn parse_registry(registry: &str) -> Option<Vec<SpecialBlock>> {
    let mut lines = registry.lines();
    let header = fields(lines.next()?);
    let block_column = header.iter().position(|name| name == "Address Block")?;
    let reachable_column = header
        .iter()
        .position(|name| name == "Globally Reachable")?;
    let mut specials = Vec::new();
    for line in lines {
        let row = fields(line);
        let is_globally_reachable =
            row.get(reachable_column)?.split_whitespace().next() == Some("True");
        for cell in row.get(block_column)?.split(',') {
            let block = AddressBlock::try_from(cell.split_whitespace().next()?).ok()?;
            specials.push(SpecialBlock {
                block,
                is_globally_reachable,
            });
        }
    }
    (!specials.is_empty()).then_some(specials)
}

fn fields(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut field = String::new();
    let mut is_quoted = false;
    let mut characters = line.chars().peekable();
    while let Some(character) = characters.next() {
        match character {
            '"' if is_quoted && characters.peek() == Some(&'"') => {
                field.push('"');
                characters.next();
            }
            '"' => is_quoted = !is_quoted,
            ',' if !is_quoted => fields.push(std::mem::take(&mut field)),
            other => field.push(other),
        }
    }
    fields.push(field);
    fields
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::{
        BUILT_IN_REGISTRY, Registry, SpecialBlock, SpecialBlocks, fields, is_public, parse_registry,
    };
    use crate::block::AddressBlock;

    #[test]
    fn answers_from_a_refreshed_registry_once_it_is_installed() {
        let registry = Registry::built_in();
        let google = Ipv4Addr::new(8, 8, 8, 8);
        assert!(registry.is_public(google));
        let refreshed = SpecialBlocks::parse(
            "Address Block,Globally Reachable\n8.8.8.0/24,False\n10.0.0.0/8,False\n",
        )
        .expect("a registry");
        assert_eq!(refreshed.records(), 2);
        registry.install(refreshed);
        assert!(!registry.is_public(google));
        assert!(registry.is_public(Ipv4Addr::new(9, 9, 9, 9)));
        assert!(is_public(google));
        assert!(SpecialBlocks::parse("Prefix\n10.0.0.0/8\n").is_none());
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
                Ipv4Addr::new(10, 1, 2, 3),
                Ipv4Addr::new(192, 168, 137, 1),
                Ipv4Addr::LOCALHOST,
                Ipv4Addr::new(74, 125, 250, 129),
                Ipv4Addr::new(8, 8, 8, 8),
                Ipv4Addr::new(224, 0, 0, 251),
                Ipv4Addr::BROADCAST,
            ] {
                assert!(!registry.is_public(address), "{address} with {broken:?}");
            }
            registry.install(
                SpecialBlocks::parse("Address Block,Globally Reachable\n10.0.0.0/8,False\n")
                    .expect("a registry"),
            );
            assert!(!registry.is_public(Ipv4Addr::new(10, 1, 2, 3)));
            assert!(registry.is_public(Ipv4Addr::new(8, 8, 8, 8)));
        }
    }

    #[test]
    fn keeps_every_block_of_the_built_in_registry() {
        let specials = parse_registry(BUILT_IN_REGISTRY).expect("the built-in registry parses");
        assert_eq!(specials.len(), 26);
        assert_eq!(
            specials
                .iter()
                .filter(|special| special.is_globally_reachable)
                .count(),
            5
        );
    }

    #[test]
    fn reads_quoted_fields_as_the_registry_writes_them() {
        assert_eq!(
            fields(r#"0.0.0.0/8,"""This network""","[RFC 791, Section 3.2]",1981-09,N/A,True"#),
            [
                "0.0.0.0/8",
                "\"This network\"",
                "[RFC 791, Section 3.2]",
                "1981-09",
                "N/A",
                "True"
            ]
        );
        assert_eq!(fields(r#""",,x"#), ["", "", "x"]);
    }

    #[test]
    fn reads_a_cell_with_two_blocks_and_a_footnote() {
        let specials = parse_registry(
            "Address Block,Globally Reachable\n\
             \"192.0.0.170/32, 192.0.0.171/32\",False\n\
             192.0.0.0/24 [2],False [1]\n\
             192.88.99.0/24,\n",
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
                "192.88.99.0/24"
            ]
        );
        assert!(
            specials
                .iter()
                .all(|special| !special.is_globally_reachable)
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
            Ipv4Addr::new(74, 125, 250, 129),
            Ipv4Addr::new(162, 159, 207, 0),
            Ipv4Addr::new(104, 255, 104, 1),
            Ipv4Addr::new(192, 31, 196, 1),
            Ipv4Addr::new(223, 255, 255, 255),
        ] {
            assert!(is_public(address), "{address}");
        }
    }

    #[test]
    fn lets_a_reachable_block_inside_a_reserved_one_win() {
        assert!(is_public(Ipv4Addr::new(192, 0, 0, 10)));
        assert!(!is_public(Ipv4Addr::new(192, 0, 0, 11)));
    }
}
