use std::fmt;

use super::Target;
use crate::StaticText;
use crate::block::AddressBlock;
use crate::lists::ip_types::IpType;
use crate::lists::{AS_PREFIX, AS_PREFIX_LOWERCASE};
use crate::location::AsNumber;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RuleKind {
    Address,
    Block,
    Network,
    Organization,
    Type,
}

struct RuleKindEntry {
    kind: RuleKind,
    name: StaticText<'static>,
    option: StaticText<'static>,
    expects: fn() -> String,
    parse: fn(&str) -> Option<Target>,
    show: fn(&str) -> String,
}

const RULE_KINDS: [RuleKindEntry; 5] = [
    RuleKindEntry {
        kind: RuleKind::Address,
        name: "address",
        option: "--hide-address",
        expects: || "an IP address".to_owned(),
        parse: |text| text.parse().ok().map(Target::Address),
        show: |pattern| format!("address {pattern}"),
    },
    RuleKindEntry {
        kind: RuleKind::Block,
        name: "block",
        option: "--hide-block",
        expects: || "an IP block like 203.0.113.0/24 or 2001:db8::/32".to_owned(),
        parse: |text| AddressBlock::try_from(text).ok().map(Target::Block),
        show: |pattern| format!("block {pattern}"),
    },
    RuleKindEntry {
        kind: RuleKind::Network,
        name: "network",
        option: "--hide-network",
        expects: || "an AS number like AS46555".to_owned(),
        parse: |text| {
            text.strip_prefix(AS_PREFIX)
                .or_else(|| text.strip_prefix(AS_PREFIX_LOWERCASE))
                .unwrap_or(text)
                .parse::<u32>()
                .ok()
                .map(AsNumber)
                .map(Target::Network)
        },
        show: |pattern| format!("network {pattern}"),
    },
    RuleKindEntry {
        kind: RuleKind::Organization,
        name: "organization",
        option: "--hide-organization",
        expects: || "an organization's name".to_owned(),
        parse: |text| (!text.trim().is_empty()).then(|| Target::Organization(text.to_owned())),
        show: |pattern| format!("organization {pattern}"),
    },
    RuleKindEntry {
        kind: RuleKind::Type,
        name: "type",
        option: "--hide-type",
        expects: || {
            format!(
                "one of {}",
                IpType::ALL
                    .iter()
                    .map(|ip_type| ip_type.key())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        },
        parse: |text| IpType::of(text).map(Target::Type),
        show: |pattern| {
            format!(
                "type {}",
                IpType::of(pattern).unwrap_or(IpType::Unknown).name()
            )
        },
    },
];

impl RuleKind {
    pub const ALL: [Self; 5] = [
        Self::Address,
        Self::Block,
        Self::Network,
        Self::Organization,
        Self::Type,
    ];

    fn entry(self) -> &'static RuleKindEntry {
        RULE_KINDS
            .iter()
            .find(|entry| entry.kind == self)
            .unwrap_or(&RULE_KINDS[0])
    }

    #[must_use]
    pub fn name(self) -> StaticText<'static> {
        self.entry().name
    }

    #[must_use]
    pub fn option(self) -> StaticText<'static> {
        self.entry().option
    }

    #[must_use]
    pub fn named(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|kind| kind.name().eq_ignore_ascii_case(name))
    }

    #[must_use]
    pub fn of_option(option: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.option() == option)
    }

    #[must_use]
    pub fn expects(self) -> String {
        (self.entry().expects)()
    }
}

impl Target {
    #[must_use]
    pub fn kind(&self) -> RuleKind {
        match self {
            Self::Address(_) => RuleKind::Address,
            Self::Block(_) => RuleKind::Block,
            Self::Network(_) => RuleKind::Network,
            Self::Organization(_) => RuleKind::Organization,
            Self::Type(_) => RuleKind::Type,
        }
    }

    pub(crate) fn pattern(&self) -> String {
        match self {
            Self::Address(address) => address.to_string(),
            Self::Block(block) => block.to_string(),
            Self::Network(network) => format!("{AS_PREFIX}{}", network.number()),
            Self::Organization(organization) => organization.clone(),
            Self::Type(ip_type) => ip_type.key().to_owned(),
        }
    }

    pub(crate) fn stored(kind: RuleKind, pattern: &str) -> Option<Self> {
        (kind.entry().parse)(pattern)
    }

    #[must_use]
    pub fn parse(kind: RuleKind, text: &str) -> Option<Self> {
        Self::stored(kind, text.trim())
    }

    #[must_use]
    pub fn from_entry(entry: &str) -> Option<Self> {
        let (kind, pattern) = entry.split_once(':')?;
        Self::parse(RuleKind::named(kind)?, pattern)
    }

    #[must_use]
    pub fn entry(&self) -> String {
        format!("{}:{}", self.kind().name(), self.pattern())
    }
}

impl fmt::Display for Target {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&(self.kind().entry().show)(&self.pattern()))
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    use super::RuleKind;
    use crate::block::AddressBlock;
    use crate::hiding::Target;
    use crate::lists::ip_types::IpType;
    use crate::location::AsNumber;

    #[test]
    fn gives_every_rule_kind_its_own_table_entry() {
        for kind in RuleKind::ALL {
            assert_eq!(kind.entry().kind, kind);
            assert_eq!(RuleKind::named(kind.name()), Some(kind));
            assert_eq!(RuleKind::of_option(kind.option()), Some(kind));
            assert!(kind.option().starts_with("--hide-"));
        }
    }

    #[test]
    fn reads_and_prints_every_rule_it_saves() {
        let targets = [
            Target::Address(Ipv4Addr::new(203, 0, 113, 7).into()),
            Target::Block(AddressBlock::new(Ipv4Addr::new(198, 51, 100, 0), 24).expect("a block")),
            Target::Network(AsNumber(46_555)),
            Target::Organization("Example Hosting".to_owned()),
            Target::Type(IpType::GameServer),
        ];
        for target in targets {
            assert_eq!(
                Target::stored(target.kind(), &target.pattern()),
                Some(target)
            );
        }
        assert_eq!(Target::Network(AsNumber(46_555)).entry(), "network:AS46555");
        for ip_type in IpType::ALL {
            let target = Target::Type(ip_type);
            assert_eq!(target.entry(), format!("type:{}", ip_type.key()));
            assert_eq!(
                Target::parse(RuleKind::Type, ip_type.name()),
                Some(target.clone())
            );
            assert_eq!(Target::parse(RuleKind::Type, ip_type.key()), Some(target));
        }
        assert_eq!(
            Target::parse(RuleKind::Network, "46555")
                .expect("a bare AS number reads")
                .entry(),
            "network:AS46555"
        );
        assert_eq!(
            Target::from_entry("network:AS46555")
                .expect("a confirmation reads")
                .to_string(),
            "network AS46555"
        );
        assert_eq!(
            Target::Type(IpType::GameServer).to_string(),
            "type Game server"
        );
    }

    fn fixed(cases: u32) -> ProptestConfig {
        ProptestConfig {
            cases,
            rng_seed: RngSeed::Fixed(0),
            failure_persistence: None,
            ..ProptestConfig::default()
        }
    }

    fn a_target() -> impl Strategy<Value = Target> {
        prop_oneof![
            prop_oneof![
                any::<u32>().prop_map(|bits| IpAddr::V4(Ipv4Addr::from_bits(bits))),
                any::<u128>().prop_map(|bits| IpAddr::V6(Ipv6Addr::from_bits(bits))),
            ]
            .prop_map(Target::Address),
            prop_oneof![
                (any::<u32>(), 0_u8..=32).prop_map(|(bits, prefix_length)| {
                    AddressBlock::new(Ipv4Addr::from_bits(bits), prefix_length).expect("a block")
                }),
                (any::<u128>(), 0_u8..=128).prop_map(|(bits, prefix_length)| {
                    AddressBlock::new(Ipv6Addr::from_bits(bits), prefix_length).expect("a block")
                }),
            ]
            .prop_map(Target::Block),
            any::<u32>().prop_map(|number| Target::Network(AsNumber(number))),
            "[a-z][a-z ]{0,10}[a-z]".prop_map(Target::Organization),
            prop::sample::select(IpType::ALL.to_vec()).prop_map(Target::Type),
        ]
    }

    proptest! {
        #![proptest_config(fixed(256))]

        #[test]
        fn reads_back_every_rule_it_writes(target in a_target()) {
            prop_assert_eq!(Target::stored(target.kind(), &target.pattern()), Some(target.clone()));
            prop_assert_eq!(Target::from_entry(&target.entry()), Some(target));
        }

        #[test]
        fn reads_any_rule_text_without_panicking(kind in prop::sample::select(RuleKind::ALL.to_vec()), text in any::<String>()) {
            let _ = Target::parse(kind, &text);
            let _ = Target::from_entry(&text);
        }
    }
}
