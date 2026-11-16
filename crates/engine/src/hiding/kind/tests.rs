use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::test_support::fixed;
use proptest::prelude::*;

use super::RuleKind;
use crate::VariantArray as _;
use crate::block::Subnet;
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
        Target::Block(Subnet::new(Ipv4Addr::new(198, 51, 100, 0), 24).expect("a block")),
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
    for refused in ["", "F", "FIN", "F1", "Finland", "\u{e9}1"] {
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
            port: 0xFFFF,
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

fn a_target() -> impl Strategy<Value = Target> {
    prop_oneof![
        prop_oneof![
            any::<u32>().prop_map(|bits| IpAddr::V4(Ipv4Addr::from_bits(bits))),
            any::<u128>().prop_map(|bits| IpAddr::V6(Ipv6Addr::from_bits(bits))),
        ]
        .prop_map(Target::Address),
        prop_oneof![
            (any::<u32>(), 0_u8..=32).prop_map(|(bits, prefix_length)| {
                Subnet::new(Ipv4Addr::from_bits(bits), prefix_length).expect("a block")
            }),
            (any::<u128>(), 0_u8..=128).prop_map(|(bits, prefix_length)| {
                Subnet::new(Ipv6Addr::from_bits(bits), prefix_length).expect("a block")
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
        drop(Target::parse(kind, &text));
        drop(Target::from_entry(&text));
    }
}
