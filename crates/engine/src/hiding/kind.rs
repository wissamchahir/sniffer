use super::{Protocol, Target};
use crate::StaticText;
use crate::VariantArray;
use crate::block::AddressBlock;
use crate::lists::ip_types::IpType;
use crate::lists::{AS_PREFIX, AS_PREFIX_LOWERCASE};
use crate::location::{AsNumber, Country};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, VariantArray)]
pub enum RuleKind {
    Address,
    Block,
    Network,
    Organization,
    Type,
    Country,
    Port,
}

#[derive(Clone, Copy)]
struct RuleKindEntry {
    name: StaticText<'static>,
    option: StaticText<'static>,
    parse: fn(&str) -> Option<Target>,
}

fn country_of(text: &str) -> Option<Country> {
    let is_code =
        text.len() == COUNTRY_CODE_LEN && text.bytes().all(|byte| byte.is_ascii_alphabetic());
    is_code.then(|| Country {
        code: text.to_ascii_uppercase(),
    })
}

fn port_of(text: &str) -> Option<(u16, Option<Protocol>)> {
    match text.split_once('/') {
        Some((port, protocol)) => Some((port.parse().ok()?, Some(Protocol::named(protocol)?))),
        None => Some((text.parse().ok()?, None)),
    }
}

const COUNTRY_CODE_LEN: usize = 2;

impl RuleKind {
    fn entry(self) -> RuleKindEntry {
        match self {
            Self::Address => RuleKindEntry {
                name: "address",
                option: "--hide-address",
                parse: |text| text.parse().ok().map(Target::Address),
            },
            Self::Block => RuleKindEntry {
                name: "block",
                option: "--hide-block",
                parse: |text| AddressBlock::try_from(text).ok().map(Target::Block),
            },
            Self::Network => RuleKindEntry {
                name: "network",
                option: "--hide-network",
                parse: |text| {
                    text.strip_prefix(AS_PREFIX)
                        .or_else(|| text.strip_prefix(AS_PREFIX_LOWERCASE))
                        .unwrap_or(text)
                        .parse::<u32>()
                        .ok()
                        .map(AsNumber)
                        .map(Target::Network)
                },
            },
            Self::Organization => RuleKindEntry {
                name: "organization",
                option: "--hide-organization",
                parse: |text| {
                    (!text.trim().is_empty()).then(|| Target::Organization(text.to_owned()))
                },
            },
            Self::Type => RuleKindEntry {
                name: "type",
                option: "--hide-type",
                parse: |text| IpType::of(text).map(Target::Type),
            },
            Self::Country => RuleKindEntry {
                name: "country",
                option: "--hide-country",
                parse: |text| country_of(text).map(Target::Country),
            },
            Self::Port => RuleKindEntry {
                name: "port",
                option: "--hide-port",
                parse: |text| port_of(text).map(|(port, protocol)| Target::Port { port, protocol }),
            },
        }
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
        Self::VARIANTS
            .iter()
            .copied()
            .find(|kind| kind.name().eq_ignore_ascii_case(name))
    }

    #[must_use]
    pub fn of_option(option: &str) -> Option<Self> {
        Self::VARIANTS
            .iter()
            .copied()
            .find(|kind| kind.option() == option)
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
            Self::Country(_) => RuleKind::Country,
            Self::Port { .. } => RuleKind::Port,
        }
    }

    #[must_use]
    pub fn pattern(&self) -> String {
        match self {
            Self::Address(address) => address.to_string(),
            Self::Block(block) => block.to_string(),
            Self::Network(network) => format!("{AS_PREFIX}{}", network.number()),
            Self::Organization(organization) => organization.clone(),
            Self::Type(ip_type) => ip_type.key().to_owned(),
            Self::Country(country) => country.code.clone(),
            Self::Port { port, protocol } => match protocol {
                Some(protocol) => format!("{port}/{}", protocol.name()),
                None => port.to_string(),
            },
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

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    use super::RuleKind;
    use crate::VariantArray;
    use crate::block::AddressBlock;
    use crate::hiding::Protocol;
    use crate::hiding::Target;
    use crate::lists::ip_types::IpType;
    use crate::location::{AsNumber, Country};

    #[test]
    fn finds_every_rule_kind_by_its_name_and_its_option() {
        for &kind in RuleKind::VARIANTS {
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
            Target::Country(Country {
                code: "FI".to_owned(),
            }),
            Target::Port {
                port: 3074,
                protocol: None,
            },
            Target::Port {
                port: 3074,
                protocol: Some(Protocol::Tcp),
            },
        ];
        for target in targets {
            assert_eq!(
                Target::stored(target.kind(), &target.pattern()),
                Some(target)
            );
        }
        assert_eq!(Target::Network(AsNumber(46_555)).entry(), "network:AS46555");
        for &ip_type in IpType::VARIANTS {
            let target = Target::Type(ip_type);
            assert_eq!(target.entry(), format!("type:{}", ip_type.key()));
            assert_eq!(Target::parse(RuleKind::Type, ip_type.key()), Some(target));
        }
        assert_eq!(
            Target::parse(RuleKind::Network, "46555")
                .expect("a bare AS number reads")
                .entry(),
            "network:AS46555"
        );
        assert_eq!(
            Target::Country(Country {
                code: "FI".to_owned()
            })
            .entry(),
            "country:FI"
        );
        assert_eq!(
            Target::Port {
                port: 3074,
                protocol: Some(Protocol::Udp)
            }
            .entry(),
            "port:3074/udp"
        );
        assert_eq!(
            Target::Port {
                port: 3074,
                protocol: None
            }
            .entry(),
            "port:3074"
        );
        assert_eq!(
            Target::from_entry("network:AS46555"),
            Some(Target::Network(AsNumber(46_555)))
        );
    }

    #[test]
    fn reads_a_country_by_its_code_and_a_port_by_its_number_and_protocol() {
        assert_eq!(
            Target::parse(RuleKind::Country, " fi "),
            Some(Target::Country(Country {
                code: "FI".to_owned()
            }))
        );
        for refused in ["", "F", "FIN", "F1", "Finland", "é1"] {
            assert_eq!(Target::parse(RuleKind::Country, refused), None, "{refused}");
        }
        assert_eq!(
            Target::parse(RuleKind::Port, "3074/UDP"),
            Some(Target::Port {
                port: 3074,
                protocol: Some(Protocol::Udp)
            })
        );
        assert_eq!(
            Target::parse(RuleKind::Port, "65535"),
            Some(Target::Port {
                port: 65_535,
                protocol: None
            })
        );
        for refused in [
            "",
            "65536",
            "-1",
            "3074/",
            "3074/icmp",
            "/udp",
            "udp",
            "3074/udp/x",
        ] {
            assert_eq!(Target::parse(RuleKind::Port, refused), None, "{refused}");
        }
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
            prop::sample::select(IpType::VARIANTS.to_vec()).prop_map(Target::Type),
            "[A-Z]{2}".prop_map(|code| Target::Country(Country { code })),
            (
                any::<u16>(),
                prop::option::of(prop::sample::select(Protocol::VARIANTS))
            )
                .prop_map(|(port, protocol)| Target::Port { port, protocol }),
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
        fn reads_any_rule_text_without_panicking(kind in prop::sample::select(RuleKind::VARIANTS.to_vec()), text in any::<String>()) {
            let _ = Target::parse(kind, &text);
            let _ = Target::from_entry(&text);
        }
    }
}
