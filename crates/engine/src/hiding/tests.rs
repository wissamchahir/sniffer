use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use super::{
    Approved, Protocol, Refusal, Rule, RuleBook, RuleId, Step, Target, Warning, approve, warnings,
};
use crate::block::Subnet;
use crate::lists::Observed;
use crate::lists::ip_types::{Classification, CompanyNetwork, IpType, Matched, Typing};
use crate::location::{AsNumber, Country, Locations, MaxMindDatabase, MaxMindLayout};
use crate::testing::GOOGLE;
use crate::testing::fixtures::NETWORKS;

fn block(text: &str) -> Subnet {
    Subnet::try_from(text).expect("a valid block")
}

fn company_network(company: &str, network: AsNumber) -> CompanyNetwork {
    CompanyNetwork {
        company: company.to_owned(),
        network,
    }
}

fn known_peer(address: [u8; 4], network: Option<AsNumber>, ip_type: IpType) -> Observed {
    classified_peer(address, network, ip_type, true)
}

fn provisional_peer(address: [u8; 4]) -> Observed {
    classified_peer(address, None, IpType::Hosting, false)
}

fn classified_peer(
    address: [u8; 4],
    network: Option<AsNumber>,
    ip_type: IpType,
    is_known: bool,
) -> Observed {
    let typing = Typing {
        ip_type,
        matched: Matched::Nothing,
        is_stale: false,
    };
    Observed {
        address: Ipv4Addr::from(address).into(),
        network,
        organization: None,
        country: None,
        ports: Vec::new(),
        classification: if is_known {
            Classification::Known(typing)
        } else {
            Classification::Provisional(typing)
        },
        classification_source: None,
    }
}

fn warning_within(target: Target, locations: &Locations) -> Option<Vec<CompanyNetwork>> {
    match approve(vec![target.clone()], &[], locations) {
        Ok(approved) => {
            assert_eq!(approved, [Approved { target }]);
            None
        }
        Err(refusal) => match refusal {
            Refusal::Unconfirmed {
                target: warned,
                networks,
            } => {
                assert_eq!(warned, target);
                Some(networks)
            }
            Refusal::Stray(stray) => panic!("no confirmation was given, yet {stray:?} strays"),
        },
    }
}

fn warning(target: Target) -> Option<Vec<CompanyNetwork>> {
    warning_within(target, &Locations::built_in())
}

fn book(targets: Vec<Target>) -> RuleBook {
    let mut book = RuleBook::default();
    for (number, target) in (1..).zip(targets) {
        book.insert(Rule {
            id: RuleId(number),
            target,
            is_on: true,
        });
    }
    book
}

fn hidden_by(book: &RuleBook, peers: Vec<Observed>) -> Vec<(IpAddr, Option<RuleId>)> {
    let sorted = book.sort(peers);
    sorted
        .shown
        .iter()
        .map(|peer| (peer.address, None))
        .chain(
            sorted
                .hidden
                .iter()
                .map(|(peer, rule)| (peer.address, Some(rule.id))),
        )
        .collect()
}

#[test]
fn hides_a_peer_by_its_country_code_and_by_each_port_it_used() {
    let book = book(vec![
        Target::Country(Country {
            code: "FI".to_owned(),
        }),
        Target::Port {
            port: 3074,
            protocol: None,
        },
        Target::Port {
            port: 6672,
            protocol: Some(Protocol::Udp),
        },
        Target::Port {
            port: 6673,
            protocol: Some(Protocol::Tcp),
        },
    ]);
    let peer = |address: [u8; 4], country: Option<&str>, ports: Vec<u16>| {
        let mut peer = known_peer(address, None, IpType::Isp);
        peer.country = country.map(str::to_owned);
        peer.ports = ports;
        peer
    };
    let peers = vec![
        peer([10, 0, 0, 1], Some("FI"), vec![]),
        peer([10, 0, 0, 2], Some("SE"), vec![50_000, 3074]),
        peer([10, 0, 0, 3], None, vec![6672]),
        peer([10, 0, 0, 4], None, vec![6673]),
        peer([10, 0, 0, 5], Some("fi"), vec![50_000]),
        peer([10, 0, 0, 6], None, vec![]),
    ];
    assert_eq!(
        hidden_by(&book, peers),
        vec![
            (Ipv4Addr::new(10, 0, 0, 4).into(), None),
            (Ipv4Addr::new(10, 0, 0, 5).into(), None),
            (Ipv4Addr::new(10, 0, 0, 6).into(), None),
            (Ipv4Addr::new(10, 0, 0, 1).into(), Some(RuleId(1))),
            (Ipv4Addr::new(10, 0, 0, 2).into(), Some(RuleId(2))),
            (Ipv4Addr::new(10, 0, 0, 3).into(), Some(RuleId(3))),
        ]
    );
}

#[test]
fn asks_no_confirmation_for_a_country_or_a_port_rule() {
    assert_eq!(
        warning(Target::Country(Country {
            code: "US".to_owned()
        })),
        None
    );
    assert_eq!(
        warning(Target::Port {
            port: 3074,
            protocol: None
        }),
        None
    );
}

#[test]
fn hides_each_peer_by_the_first_rule_that_matches_and_names_it() {
    let block = Subnet::new(Ipv4Addr::new(203, 0, 113, 0), 24).expect("a block");
    let book = book(vec![
        Target::Address(Ipv4Addr::new(1, 1, 1, 1).into()),
        Target::Block(block),
        Target::Network(AsNumber(16_509)),
        Target::Organization("Example Hosting".to_owned()),
        Target::Type(IpType::Hosting),
        Target::Address(Ipv4Addr::new(203, 0, 113, 9).into()),
        Target::Network(AsNumber(32_590)),
    ]);
    let mut organized = known_peer([9, 9, 9, 9], None, IpType::Unknown);
    organized.organization = Some("Example Hosting".to_owned());
    let peers = vec![
        known_peer([1, 1, 1, 1], None, IpType::Isp),
        known_peer([203, 0, 113, 9], None, IpType::Isp),
        known_peer([3, 5, 140, 1], Some(AsNumber(16_509)), IpType::Isp),
        organized,
        known_peer([8, 8, 8, 8], None, IpType::Hosting),
        provisional_peer([8, 8, 4, 4]),
        known_peer([2, 58, 100, 1], Some(AsNumber(3_320)), IpType::Isp),
    ];
    assert_eq!(
        hidden_by(&book, peers),
        vec![
            (Ipv4Addr::new(8, 8, 4, 4).into(), None),
            (Ipv4Addr::new(2, 58, 100, 1).into(), None),
            (Ipv4Addr::new(1, 1, 1, 1).into(), Some(RuleId(1))),
            (Ipv4Addr::new(203, 0, 113, 9).into(), Some(RuleId(2))),
            (Ipv4Addr::new(3, 5, 140, 1).into(), Some(RuleId(3))),
            (Ipv4Addr::new(9, 9, 9, 9).into(), Some(RuleId(4))),
            (GOOGLE.into(), Some(RuleId(5))),
        ]
    );
}

#[test]
fn hides_an_ipv6_peer_by_the_ipv6_block_or_address_that_holds_it() {
    let book = book(vec![
        Target::Block(block("2001:4860::/32")),
        Target::Address("2001:db9::7".parse().expect("an address")),
    ]);
    let mut inside = known_peer([0, 0, 0, 0], None, IpType::Isp);
    inside.address = "2001:4860:4860::8888".parse().expect("an address");
    let mut elsewhere = known_peer([0, 0, 0, 0], None, IpType::Isp);
    elsewhere.address = "2001:4861::1".parse().expect("an address");
    let mut exact = known_peer([0, 0, 0, 0], None, IpType::Isp);
    exact.address = "2001:db9::7".parse().expect("an address");
    assert_eq!(
        hidden_by(&book, vec![inside, elsewhere, exact]),
        vec![
            ("2001:4861::1".parse().expect("an address"), None),
            (
                "2001:4860:4860::8888".parse().expect("an address"),
                Some(RuleId(1))
            ),
            ("2001:db9::7".parse().expect("an address"), Some(RuleId(2))),
        ]
    );
}

#[test]
fn keeps_a_rule_that_is_off_without_using_it() {
    let mut book = book(vec![Target::Address(Ipv4Addr::new(1, 1, 1, 1).into())]);
    let peer = || vec![known_peer([1, 1, 1, 1], None, IpType::Isp)];
    let rule = book.rules().first().expect("the rule").clone();
    book.update(&Rule {
        is_on: false,
        ..rule
    });
    assert_eq!(
        hidden_by(&book, peer()),
        vec![(Ipv4Addr::new(1, 1, 1, 1).into(), None)]
    );
    assert!(book.rules().iter().all(|candidate| !candidate.is_on));
}

#[test]
fn uses_a_rule_again_once_it_is_turned_back_on() {
    let mut book = book(vec![Target::Address(Ipv4Addr::new(1, 1, 1, 1).into())]);
    let peer = || vec![known_peer([1, 1, 1, 1], None, IpType::Isp)];
    let rule = book.rules().first().expect("the rule").clone();
    book.update(&Rule {
        is_on: false,
        ..rule.clone()
    });
    book.update(&rule);
    assert_eq!(
        hidden_by(&book, peer()),
        vec![(Ipv4Addr::new(1, 1, 1, 1).into(), Some(RuleId(1)))]
    );
}

#[test]
fn removes_only_the_rule_with_the_given_id() {
    let mut book = book(vec![
        Target::Address(Ipv4Addr::new(1, 1, 1, 1).into()),
        Target::Address(Ipv4Addr::new(2, 2, 2, 2).into()),
    ]);
    book.remove(RuleId(1));
    assert_eq!(
        book.rules().iter().map(|rule| rule.id).collect::<Vec<_>>(),
        [RuleId(2)]
    );
}

#[test]
fn warns_before_a_rule_hides_a_game_company_network() {
    assert_eq!(warning(Target::Network(AsNumber(16_509))), None);
    let warned = warning(Target::Network(AsNumber(32_590))).expect("a game network warns");
    assert_eq!(warned, [company_network("Valve", AsNumber(32_590))]);
    let every = warning(Target::Type(IpType::GameServer)).expect("game servers warn");
    assert!(every.contains(&company_network("Valve", AsNumber(32_590))));
    assert!(every.contains(&company_network("Bungie", AsNumber(394_073))));
    assert_eq!(warning(Target::Type(IpType::Hosting)), None);
}

#[test]
fn warns_before_a_rule_hides_a_block_of_a_game_company_network() {
    let relay = Subnet::new(Ipv4Addr::new(155, 133, 224, 0), 24).expect("a block");
    assert_eq!(
        warning(Target::Block(relay)),
        Some(vec![company_network("Valve", AsNumber(32_590))])
    );
    let elsewhere = Subnet::new(Ipv4Addr::new(8, 8, 8, 0), 24).expect("a block");
    assert_eq!(warning(Target::Block(elsewhere)), None);
}

#[test]
fn decides_a_block_from_the_locations_it_is_given() {
    let mut locations = Locations::built_in();
    let networks = MaxMindDatabase::open(NETWORKS.to_vec(), MaxMindLayout::Networks)
        .expect("the fixture is an ASN database");
    locations.set_networks(Arc::new(networks));
    let relay = Subnet::try_from("155.133.224.0/24").expect("a block");
    assert_eq!(warning_within(Target::Block(relay), &locations), None);
    assert_eq!(
        warning(Target::Block(relay)),
        Some(vec![company_network("Valve", AsNumber(32_590))])
    );
}

#[test]
fn warns_before_a_rule_hides_a_game_company_address() {
    assert_eq!(
        warning(Target::Address(Ipv4Addr::new(155, 133, 224, 10).into())),
        Some(vec![company_network("Valve", AsNumber(32_590))])
    );
    assert_eq!(warning(Target::Address(GOOGLE.into())), None);
}

#[test]
fn review_finds_the_network_of_an_ipv6_address_or_block_before_a_rule_hides_it() {
    use crate::testing::fixtures::NETWORKS_V6;
    let mut locations = Locations::built_in();
    let networks = MaxMindDatabase::open(NETWORKS_V6.to_vec(), MaxMindLayout::Networks)
        .expect("the fixture is an ASN database");
    locations.set_networks(Arc::new(networks));
    let address: IpAddr = "2a00:1450:4001:82f::200e".parse().expect("an address");
    assert_eq!(locations.network_number(address), Some(AsNumber(15_169)));
    assert_eq!(
        Target::Address(address).networks_within(&locations),
        [AsNumber(15_169)]
    );
    assert_eq!(
        Target::Block(block("2a00:1450:4001:82f::/64")).networks_within(&locations),
        [AsNumber(15_169)]
    );
}

#[test]
fn warns_before_a_rule_hides_an_ipv6_address_or_block_of_a_game_company_network() {
    use crate::testing::fixtures::NETWORKS_V6_GAME;
    let mut locations = Locations::built_in();
    let networks = MaxMindDatabase::open(NETWORKS_V6_GAME.to_vec(), MaxMindLayout::Networks)
        .expect("the fixture is an ASN database");
    locations.set_networks(Arc::new(networks));
    let warning = |target| warning_within(target, &locations);
    assert_eq!(
        warning(Target::Address(
            "2a00:1450:4001:82f::200e".parse().expect("an address")
        )),
        Some(vec![company_network("Sony", AsNumber(33_353))])
    );
    assert_eq!(
        warning(Target::Block(block("2a00:1450:4001:82f::/64"))),
        Some(vec![company_network("Sony", AsNumber(33_353))])
    );
}

#[test]
fn warns_before_a_rule_hides_an_ipv6_block_whose_networks_share_a_terminal_record() {
    use crate::testing::fixtures::NETWORKS_V6_SHARED_GAME;
    let mut locations = Locations::built_in();
    let networks = MaxMindDatabase::open(NETWORKS_V6_SHARED_GAME.to_vec(), MaxMindLayout::Networks)
        .expect("the fixture is an ASN database");
    locations.set_networks(Arc::new(networks));
    let target = Target::Block(block("::/0"));
    assert_eq!(
        target.networks_within(&locations),
        [AsNumber(33_353), AsNumber(33_353)],
        "both IPv6 networks that share a terminal record are found"
    );
    assert_eq!(
        warning_within(target, &locations),
        Some(vec![company_network("Sony", AsNumber(33_353))])
    );
}

#[test]
fn warns_before_a_rule_hides_a_game_company_organization() {
    assert_eq!(
        warning(Target::Organization("Valve".to_owned())),
        Some(vec![company_network("Valve", AsNumber(32_590))])
    );
    assert_eq!(
        warning(Target::Organization(
            "Sony Interactive Entertainment LLC".to_owned()
        )),
        Some(vec![
            company_network("Sony", AsNumber(33_353)),
            company_network("Sony", AsNumber(25_562)),
        ])
    );
    assert_eq!(
        warning(Target::Organization("Example Hosting".to_owned())),
        None
    );
}

#[test]
fn hides_the_organization_the_warning_names_whatever_its_case() {
    let book = book(vec![Target::Organization("Valve".to_owned())]);
    let mut relay = known_peer(
        [155, 133, 224, 10],
        Some(AsNumber(32_590)),
        IpType::GameServer,
    );
    relay.organization = Some("valve".to_owned());
    assert_eq!(
        hidden_by(&book, vec![relay]),
        vec![(Ipv4Addr::new(155, 133, 224, 10).into(), Some(RuleId(1)))]
    );
}

#[test]
fn approves_a_warned_rule_only_with_its_confirmation_and_refuses_the_first_stray() {
    let locations = Locations::built_in();
    let relay = || Target::Network(AsNumber(32_590));
    let every = || Target::Type(IpType::GameServer);
    let quiet = || Target::Address(Ipv4Addr::new(1, 1, 1, 1).into());
    let elsewhere = || Target::Address(Ipv4Addr::new(9, 9, 9, 9).into());
    assert_eq!(
        approve(vec![quiet(), relay()], &[relay(), relay()], &locations),
        Ok(vec![
            Approved { target: quiet() },
            Approved { target: relay() }
        ])
    );
    assert_eq!(approve(Vec::new(), &[], &locations), Ok(Vec::new()));
    assert_eq!(
        approve(vec![quiet(), relay(), every()], &[every()], &locations),
        Err(Refusal::Unconfirmed {
            target: relay(),
            networks: vec![company_network("Valve", AsNumber(32_590))],
        })
    );
    assert_eq!(
        approve(vec![relay()], &[elsewhere()], &locations),
        Err(Refusal::Stray(elsewhere()))
    );
    assert_eq!(
        approve(vec![relay(), quiet()], &[relay(), quiet()], &locations),
        Err(Refusal::Stray(quiet()))
    );
    assert_eq!(
        approve(Vec::new(), &[relay()], &locations),
        Err(Refusal::Stray(relay()))
    );
}

#[test]
fn warns_of_every_target_that_hides_a_game_company_network_in_the_order_given() {
    let locations = Locations::built_in();
    let relay = Target::Address(Ipv4Addr::new(155, 133, 224, 10).into());
    let quiet = Target::Address(GOOGLE.into());
    let network = Target::Network(AsNumber(32_590));
    let valve = vec![company_network("Valve", AsNumber(32_590))];
    assert_eq!(
        warnings(&[relay.clone(), quiet.clone(), network.clone()], &locations),
        vec![
            Warning {
                target: relay,
                networks: valve.clone(),
            },
            Warning {
                target: network,
                networks: valve,
            },
        ]
    );
    assert_eq!(warnings(&[quiet], &locations), Vec::new());
}

#[test]
fn plans_to_keep_a_rule_already_on_turn_on_one_off_and_add_the_rest_once() {
    let on = Target::Address(Ipv4Addr::new(1, 1, 1, 1).into());
    let off = Target::Type(IpType::Hosting);
    let new = Target::Organization("Example Hosting".to_owned());
    let book = RuleBook::from_rules(vec![
        Rule {
            id: RuleId(3),
            target: on.clone(),
            is_on: true,
        },
        Rule {
            id: RuleId(7),
            target: off.clone(),
            is_on: false,
        },
    ]);
    let approved = [&new, &off, &on, &new, &off]
        .map(|target| Approved {
            target: target.clone(),
        })
        .to_vec();
    assert_eq!(
        book.plan(approved),
        [
            Step::Add(new),
            Step::TurnOn(RuleId(7)),
            Step::Keep(RuleId(3))
        ]
    );
    assert_eq!(book.plan(Vec::new()), []);
}
