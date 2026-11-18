use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::SystemTime;

use super::{
    Answer, Classification, Evidence, Hostname, IpType, LookupAnswers, Matched, PRECEDENCE,
    Registered, Typing,
};
use crate::VariantArray as _;
use crate::block::IpRange;
use crate::lists::Observed;
use crate::lists::catalogue::tests::EXCERPTS;
use crate::lists::catalogue::{CATALOGUE, ListKind};
use crate::lists::formats::{addresses, categories, shares};
use crate::lists::index::{Blocks, Categories, Category, Networks, Share, Shares};
use crate::lists::refresh::Index;
use crate::lists::tables::{BUILT_IN, NetworkTables};
use crate::lists::{Lists, Shelved};
use crate::location::{AsNumber, Cities, MaxMindDatabase, MaxMindLayout};
use crate::lookups::Family;
use crate::source::{self, Source};
use crate::special::SpecialBlocks;
use crate::test_support::catalogue_entry;
use crate::test_support::fixtures::{CITIES_V6, COUNTRIES, COUNTRIES_V6, NETWORKS, NETWORKS_V6};
use crate::test_support::{GOOGLE, clock};

const SOME_HOSTING: AsNumber = AsNumber(3_000);
const HOSTING_UNDER_THE_CAP: AsNumber = AsNumber(3_001);
const HOSTING_AT_THE_CAP: AsNumber = AsNumber(3_002);
const FLAGGED_AT_ITS_CAP: AsNumber = AsNumber(3_003);
const ISP_UNKNOWN_TO_APNIC: AsNumber = AsNumber(3_004);
const FLAGGED_ONLY: AsNumber = AsNumber(3_005);
const FLAGGED_OVER_ITS_CAP: AsNumber = AsNumber(3_006);
const COUNTED_BY_APNIC: AsNumber = AsNumber(3_007);
const ANNOUNCED_BY_GCORE_ON_RIPESTAT: &str = "193.36.180.0/24";
const ANNOUNCED_BY_MULLVAD_ON_RIPESTAT: &str = "2a10:7402::/32";

const SILENT: Heard = Heard {
    hostname: Answer::Nothing,
    registered: Answer::Nothing,
};

struct Heard {
    hostname: Answer<Hostname<'static>>,
    registered: Answer<Box<Registered>>,
}

impl LookupAnswers for Heard {
    fn hostname(&self, _address: IpAddr) -> Answer<Hostname<'_>> {
        self.hostname
    }

    fn registered(&self, _address: IpAddr) -> Answer<&Registered> {
        lent(&self.registered)
    }
}

fn lent(answer: &Answer<Box<Registered>>) -> Answer<&Registered> {
    match answer {
        Answer::Waiting => Answer::Waiting,
        Answer::Offline => Answer::Offline,
        Answer::Nothing => Answer::Nothing,
        Answer::Found(found) => Answer::Found(found),
    }
}

fn named(name: &str, is_verified: bool) -> Answer<Hostname<'_>> {
    Answer::Found(Hostname { name, is_verified })
}

fn blocks(texts: &[&str]) -> Index {
    Index::Blocks(Blocks::new(
        texts
            .iter()
            .filter_map(|text| IpRange::try_from(*text).ok())
            .collect(),
    ))
}

fn excerpt(key: &str, rows: &str) -> Index {
    let ListKind::Addresses { format, .. } = &catalogue_entry(key).kind else {
        panic!("{key} is an address list");
    };
    Index::Blocks(addresses(format, rows.as_bytes()).expect("the excerpt reads"))
}

fn shelves(held: Vec<(&str, Index)>, stale: &[&str]) -> Lists {
    shelves_at(held, stale, None)
}

fn shelves_at(
    mut held: Vec<(&str, Index)>,
    stale: &[&str],
    confirmed: Option<SystemTime>,
) -> Lists {
    Lists::holding(
        CATALOGUE
            .iter()
            .map(|entry| {
                let index = held
                    .iter()
                    .position(|(key, _)| *key == entry.key)
                    .map(|position| held.swap_remove(position).1);
                Shelved::holding_at(entry, index, stale.contains(&entry.key), confirmed)
            })
            .collect(),
    )
}

fn world(stale: &[&str]) -> Lists {
    shelves(
        vec![
            (
                "steam",
                blocks(&["8.8.8.0/24", ANNOUNCED_BY_MULLVAD_ON_RIPESTAT]),
            ),
            (
                "nordvpn",
                blocks(&[
                    "8.8.8.0/24",
                    "9.9.9.0/24",
                    "5.5.5.0/24",
                    ANNOUNCED_BY_GCORE_ON_RIPESTAT,
                ]),
            ),
            ("starlink", blocks(&["4.4.4.0/24"])),
            (
                "aws",
                blocks(&["9.9.9.0/24", "4.4.4.0/24", "6.6.6.0/24", "5.5.5.0/24"]),
            ),
            (
                "ipverse",
                Index::Categories(Categories::keeping_the_ranked(
                    vec![
                        (SOME_HOSTING, Category::Hosting),
                        (HOSTING_UNDER_THE_CAP, Category::Hosting),
                        (HOSTING_AT_THE_CAP, Category::Hosting),
                        (FLAGGED_AT_ITS_CAP, Category::Hosting),
                        (FLAGGED_OVER_ITS_CAP, Category::Hosting),
                        (ISP_UNKNOWN_TO_APNIC, Category::Isp),
                    ],
                    Category::precedence,
                )),
            ),
            (
                "apnic",
                Index::Shares(Shares::keeping_the_highest(vec![
                    (HOSTING_UNDER_THE_CAP, Share::of(99)),
                    (HOSTING_AT_THE_CAP, Share::of(100)),
                    (FLAGGED_AT_ITS_CAP, Share::of(300)),
                    (FLAGGED_OVER_ITS_CAP, Share::of(301)),
                    (COUNTED_BY_APNIC, Share::of(5)),
                ])),
            ),
            (
                "brianhama",
                Index::Networks(Networks::keeping_the_first(vec![
                    (FLAGGED_AT_ITS_CAP, ()),
                    (FLAGGED_OVER_ITS_CAP, ()),
                    (FLAGGED_ONLY, ()),
                ])),
            ),
        ],
        stale,
    )
}

fn known(ip_type: IpType, matched: Matched<'static>) -> Classification<'static> {
    Classification::Known(Typing {
        ip_type,
        matched,
        is_stale: false,
    })
}

fn by(owner: &str, network: AsNumber) -> Matched<'_> {
    Matched::Network { owner, network }
}

#[test]
fn gives_every_type_but_unknown_a_row_in_the_precedence_table() {
    for &ip_type in IpType::VARIANTS {
        let key = ip_type.key();
        assert_eq!(IpType::of(key), Some(ip_type));
        if ip_type == IpType::Unknown {
            continue;
        }
        assert!(PRECEDENCE.iter().any(|row| row.ip_type == ip_type), "{key}");
    }
}

#[test]
fn reads_company_networks_from_the_downloaded_tables_once_they_are_held() {
    let rockstar_service = Ipv4Addr::new(192, 81, 241, 100);
    let rockstar = Some(AsNumber(46_555));
    let company = |ip_type| {
        known(
            ip_type,
            Matched::Company {
                name: "Rockstar".into(),
                network: AsNumber(46_555),
            },
        )
    };
    assert_eq!(
        shelves(vec![], &[]).classify_on(rockstar_service, rockstar, &SILENT),
        company(IpType::GameServer)
    );
    let moved = BUILT_IN.replace(
        r#""table": "game-server", "company": "Rockstar""#,
        r#""table": "hosting", "company": "Rockstar""#,
    );
    let downloaded =
        || Index::Tables(NetworkTables::parse(moved.as_bytes()).expect("the edited tables read"));
    assert_eq!(
        shelves(vec![("network-tables", downloaded())], &[]).classify_on(
            rockstar_service,
            rockstar,
            &SILENT
        ),
        company(IpType::Hosting)
    );
    assert!(
        shelves(vec![("network-tables", downloaded())], &["network-tables"])
            .classify_on(rockstar_service, rockstar, &SILENT)
            .typing()
            .is_stale
    );
}

#[test]
fn keeps_the_first_row_that_matches_and_names_whose_list_it_was() {
    let lists = world(&[]);
    let rockstar = Matched::Company {
        name: "Rockstar".into(),
        network: AsNumber(46_555),
    };
    let starlink = Matched::Company {
        name: "Starlink".into(),
        network: AsNumber(14_593),
    };
    for (address, network, expected) in [
        (
            [192, 168, 1, 1],
            None,
            known(IpType::Local, Matched::List("IANA")),
        ),
        (
            [8, 8, 8, 8],
            None,
            known(IpType::GameServer, Matched::List("Valve")),
        ),
        (
            [5, 5, 5, 5],
            Some(AsNumber(46_555)),
            known(IpType::GameServer, rockstar),
        ),
        (
            [9, 9, 9, 9],
            None,
            known(IpType::Vpn, Matched::List("NordVPN")),
        ),
        (
            [9, 9, 9, 9],
            Some(AsNumber(14_593)),
            known(IpType::Vpn, Matched::List("NordVPN")),
        ),
        (
            [45, 92, 0, 1],
            Some(AsNumber(216_025)),
            known(
                IpType::Vpn,
                Matched::Company {
                    name: "Mullvad".into(),
                    network: AsNumber(216_025),
                },
            ),
        ),
        (
            [4, 4, 4, 4],
            None,
            known(IpType::Satellite, Matched::List("Starlink")),
        ),
        (
            [6, 6, 6, 6],
            Some(AsNumber(14_593)),
            known(IpType::Satellite, starlink),
        ),
        (
            [6, 6, 6, 6],
            None,
            known(IpType::Hosting, Matched::List("AWS")),
        ),
        (
            [7, 7, 7, 7],
            Some(SOME_HOSTING),
            known(IpType::Hosting, by("ipverse", SOME_HOSTING)),
        ),
        (
            [85, 234, 68, 1],
            Some(AsNumber(199_524)),
            known(
                IpType::Hosting,
                Matched::Company {
                    name: "Gcore".into(),
                    network: AsNumber(199_524),
                },
            ),
        ),
        ([7, 7, 7, 7], None, known(IpType::Unknown, Matched::Nothing)),
    ] {
        assert_eq!(
            lists.classify_on(Ipv4Addr::from(address), network, &SILENT),
            expected,
            "{address:?} on {network:?}"
        );
    }
    for (block, network, expected) in [
        (
            ANNOUNCED_BY_GCORE_ON_RIPESTAT,
            AsNumber(199_524),
            known(IpType::Vpn, Matched::List("NordVPN")),
        ),
        (
            ANNOUNCED_BY_MULLVAD_ON_RIPESTAT,
            AsNumber(216_025),
            known(IpType::GameServer, Matched::List("Valve")),
        ),
    ] {
        let address: IpAddr = block
            .split_once('/')
            .and_then(|(first, _)| first.parse().ok())
            .expect("a block starts with its first address");
        assert_eq!(
            lists.classify_on(address, Some(network), &SILENT),
            expected,
            "{block}"
        );
    }
}

#[test]
fn leaves_telegram_networks_out_of_hosting_since_no_source_says_telegram_hosts() {
    let lists = world(&[]);
    for (source, address, network) in [
        (
            "RIPEstat announced-prefixes AS59930, 2026-11-15: 91.108.12.0/22",
            [91, 108, 12, 0],
            59_930,
        ),
        (
            "RIPEstat announced-prefixes AS44907, 2026-11-15: 91.108.20.0/22",
            [91, 108, 20, 0],
            44_907,
        ),
        (
            "RIPEstat announced-prefixes AS211157, 2026-11-15: 185.76.151.0/24",
            [185, 76, 151, 0],
            211_157,
        ),
    ] {
        assert_eq!(
            lists.classify_on(Ipv4Addr::from(address), Some(AsNumber(network)), &SILENT),
            known(IpType::Unknown, Matched::Nothing),
            "{source}"
        );
    }
}

#[test]
fn names_each_vpn_company_from_real_rows_of_its_list() {
    for (key, owner) in [
        ("nordvpn", "NordVPN"),
        ("mullvad", "Mullvad"),
        ("pia", "Private Internet Access"),
        ("ivpn", "IVPN"),
        ("windscribe", "Windscribe"),
        ("airvpn", "AirVPN"),
        ("ovpn", "OVPN"),
        ("google-vpn", "Google"),
        ("google-fi-vpn", "Google"),
        ("expressvpn", "ExpressVPN"),
        ("cyberghost", "CyberGhost"),
        ("protonvpn", "Proton"),
        ("surfshark", "Surfshark"),
        ("purevpn", "PureVPN"),
        ("privatevpn", "PrivateVPN"),
        ("privado", "PrivadoVPN"),
        ("vpnsecure", "VPNSecure"),
        ("fastestvpn", "FastestVPN"),
        ("pia-gluetun", "Private Internet Access"),
    ] {
        let (_, rows, inside) = EXCERPTS
            .iter()
            .find(|(listed, _, _)| *listed == key)
            .expect("an excerpt of the real list");
        let lists = shelves(vec![(key, excerpt(key, rows))], &[]);
        let inside_address: IpAddr = inside.parse().expect("an address");
        assert_eq!(
            lists.classify_on(inside_address, None, &SILENT),
            known(IpType::Vpn, Matched::List(owner)),
            "{key}"
        );
    }
}

#[test]
fn says_a_mobile_or_relay_type_shares_one_address_across_a_wide_area() {
    let lists = shelves(
        vec![
            (
                "icloud-private-relay",
                excerpt(
                    "icloud-private-relay",
                    "172.224.226.0/27,GB,GB-EN,London,\n2a02:26f7:b000:4000::/64,US,US-AK,Anchorage,\n",
                ),
            ),
            (
                "cloudflare",
                excerpt(
                    "cloudflare",
                    r#"{"result":{"ipv4_cidrs":["172.64.0.0/13"],"ipv6_cidrs":["2606:4700::/32"]}}"#,
                ),
            ),
        ],
        &[],
    );
    for (address, is_unreliable) in [
        ("172.224.226.31", true),
        ("2a02:26f7:b000:4000::1", true),
        ("172.64.0.1", false),
        ("2606:4700::1", false),
        ("8.8.8.8", false),
    ] {
        let parsed_address: IpAddr = address.parse().expect("an address");
        assert_eq!(
            lists
                .classify_on(parsed_address, None, &SILENT)
                .typing()
                .is_location_unreliable(),
            is_unreliable,
            "{parsed_address}"
        );
    }
    for &ip_type in IpType::VARIANTS {
        let typing = Typing {
            ip_type,
            matched: Matched::Nothing,
            is_stale: false,
        };
        assert_eq!(
            typing.is_location_unreliable(),
            matches!(ip_type, IpType::Mobile | IpType::Relay),
            "{ip_type:?}"
        );
    }
}

#[test]
fn reads_an_egress_row_as_a_relay_named_by_apple_before_cloudflare() {
    let lists = shelves(
        vec![
            (
                "icloud-private-relay",
                excerpt(
                    "icloud-private-relay",
                    "104.28.88.130/32,ES,ES-MD,Madrid,\n2a02:26f7:b000:4000::/64,US,US-AK,Anchorage,\n",
                ),
            ),
            (
                "cloudflare-egress",
                excerpt(
                    "cloudflare-egress",
                    "104.28.8.1/32,AD,,,\n104.28.88.130/32,ES,ES-MD,Madrid,\n172.70.220.0/24,DE,,D\u{fc}sseldorf,\n2a09:bac1:180::/64,AD,AD-07,Andorra la Vella,\n",
                ),
            ),
            ("tor", excerpt("tor", "171.25.193.25\n80.67.167.81\n")),
            (
                "cloudflare",
                excerpt(
                    "cloudflare",
                    r#"{"result":{"ipv4_cidrs":["104.16.0.0/13","104.24.0.0/14","172.64.0.0/13"],"ipv6_cidrs":["2606:4700::/32"]}}"#,
                ),
            ),
        ],
        &[],
    );
    for (address, expected) in [
        (
            "104.28.88.130",
            known(IpType::Relay, Matched::List("iCloud Private Relay")),
        ),
        (
            "2a02:26f7:b000:4000::1",
            known(IpType::Relay, Matched::List("iCloud Private Relay")),
        ),
        (
            "104.28.8.1",
            known(IpType::Relay, Matched::List("Cloudflare")),
        ),
        ("80.67.167.81", known(IpType::Relay, Matched::List("Tor"))),
        (
            "172.70.220.9",
            known(IpType::Relay, Matched::List("Cloudflare")),
        ),
        (
            "2a09:bac1:180::1",
            known(IpType::Relay, Matched::List("Cloudflare")),
        ),
        (
            "172.64.0.1",
            known(IpType::Hosting, Matched::List("Cloudflare")),
        ),
        (
            "2606:4700::1",
            known(IpType::Hosting, Matched::List("Cloudflare")),
        ),
        ("104.28.0.5", known(IpType::Unknown, Matched::Nothing)),
    ] {
        let parsed_address: IpAddr = address.parse().expect("an address");
        assert_eq!(
            lists.classify_on(parsed_address, None, &SILENT),
            expected,
            "{parsed_address}"
        );
    }
}

#[test]
fn reads_a_starlink_row_as_satellite_only_on_a_network_starlink_announces() {
    let lists = shelves(
        vec![(
            "starlink",
            excerpt(
                "starlink",
                "69.195.160.48/28,GB,GB-LND,London,\n2605:59c7:a000::/64,PA,PA-8,Panama City,\n98.97.8.0/24,US,US-IL,Chicago,\n103.114.116.0/25,ID,ID-JK,Jakarta,\n103.228.240.0/24,ID,ID-JK,Jakarta,\n173.250.192.0/24,US,US-CA,Hawthorne,\n",
            ),
        )],
        &[],
    );
    for (address, network, expected) in [
        (
            "69.195.160.49",
            Some(AsNumber(13_335)),
            known(
                IpType::Hosting,
                Matched::Company {
                    name: "Cloudflare".into(),
                    network: AsNumber(13_335),
                },
            ),
        ),
        (
            "2605:59c7:a000::1",
            Some(AsNumber(13_335)),
            known(
                IpType::Hosting,
                Matched::Company {
                    name: "Cloudflare".into(),
                    network: AsNumber(13_335),
                },
            ),
        ),
        (
            "69.195.160.49",
            None,
            known(IpType::Satellite, Matched::List("Starlink")),
        ),
        (
            "98.97.8.5",
            Some(AsNumber(14_593)),
            known(IpType::Satellite, Matched::List("Starlink")),
        ),
        (
            "103.228.240.1",
            Some(AsNumber(45_700)),
            known(IpType::Satellite, Matched::List("Starlink")),
        ),
        (
            "173.250.192.1",
            Some(AsNumber(27_277)),
            known(IpType::Satellite, Matched::List("Starlink")),
        ),
        (
            "103.114.116.1",
            Some(AsNumber(4_787)),
            known(IpType::Unknown, Matched::Nothing),
        ),
    ] {
        let parsed_address: IpAddr = address.parse().expect("an address");
        assert_eq!(
            lists.classify_on(parsed_address, network, &SILENT),
            expected,
            "{parsed_address} on {network:?}"
        );
    }
}

#[test]
fn names_the_list_that_decided_each_type_and_when_it_arrived() {
    let at = clock();
    let lists = shelves_at(
        vec![
            (
                "iana",
                Index::Special(
                    SpecialBlocks::parse(
                        "Address Block,Globally Reachable\n192.168.0.0/16,False\n",
                        Family::Ipv4,
                    )
                    .expect("a registry"),
                ),
            ),
            ("steam", blocks(&["8.8.8.0/24"])),
            (
                "origin-asn",
                Index::Database(Arc::new(
                    MaxMindDatabase::open(NETWORKS.to_vec(), MaxMindLayout::Networks)
                        .expect("the fixture is an ASN database"),
                )),
            ),
            (
                "ipverse",
                Index::Categories(Categories::keeping_the_ranked(
                    vec![(SOME_HOSTING, Category::Hosting)],
                    Category::precedence,
                )),
            ),
            (
                "apnic",
                Index::Shares(Shares::keeping_the_highest(vec![(
                    SOME_HOSTING,
                    Share::of(99),
                )])),
            ),
        ],
        &[],
        Some(at),
    );
    for (address, network, key) in [
        (Ipv4Addr::new(192, 168, 1, 1), None, "iana"),
        (Ipv4Addr::new(8, 8, 8, 8), None, "steam"),
        (
            Ipv4Addr::new(7, 7, 7, 7),
            Some(AsNumber(46_555)),
            "origin-asn",
        ),
        (Ipv4Addr::new(7, 7, 7, 7), Some(SOME_HOSTING), "ipverse"),
    ] {
        let (_, source) = lists.classify_with_source(&lists.locations(), address, network, &SILENT);
        assert_eq!(
            source,
            Some(Source::list(catalogue_entry(key), at)),
            "{address} on {network:?}"
        );
    }
    let (_, source) =
        lists.classify_with_source(&lists.locations(), Ipv4Addr::new(7, 7, 7, 7), None, &SILENT);
    assert_eq!(source, None);
    let link_local = Ipv6Addr::new(0xFE80, 0, 0, 0, 0, 0, 0, 1);
    let (_, link_local_source) =
        lists.classify_with_source(&lists.locations(), link_local, None, &SILENT);
    assert_eq!(
        link_local_source,
        Some(Source::list(
            catalogue_entry("iana-ipv6"),
            source::built_at()
        ))
    );
}

#[test]
fn reads_a_university_network_as_education_but_not_the_networks_ipverse_mislabels() {
    const IPVERSE_ROWS: &str = r#"[{"asn":3,"metadata":{"handle":"MIT-GATEWAYS","description":"Massachusetts Institute of Technology","category":"education_research"}},{"asn":11830,"metadata":{"handle":"INSTITUTO-COSTARRICENSE-ELECTRICIDAD","description":"Instituto Costarricense de Electricidad y Telecom","category":"education_research"}},{"asn":200702,"metadata":{"handle":"SPKVA-NET","description":"Kazakov Viktor Aleksandrovich","category":"education_research"}}]"#;
    const APNIC_ROWS: &str = r#"#Rank,AS,"AS Name",CC,"Users (est.)","% of Country","% of Internet","Samples"
593,"AS11830","AS11830 - Instituto Costarricense de Electricidad y Telecom.","CR",884446,21.10,0.0212,549636
623,"AS200702","SPKVA-NET - Kazakov Viktor Aleksandrovich","RU",820265,0.69,0.0197,784
20347,"AS3","MIT-GATEWAYS - Massachusetts Institute of Technology","US",2726,0.00,0.0001,1734
"#;
    const ANNOUNCED_BY_MIT_ON_RIPESTAT: Ipv4Addr = Ipv4Addr::new(18, 4, 0, 0);
    const ANNOUNCED_BY_ICE_ON_RIPESTAT: Ipv4Addr = Ipv4Addr::new(201, 201, 0, 0);
    const ANNOUNCED_BY_SPKVA_ON_RIPESTAT: Ipv4Addr = Ipv4Addr::new(77, 120, 56, 0);
    let lists = shelves(
        vec![
            (
                "ipverse",
                Index::Categories(
                    categories(IPVERSE_ROWS.as_bytes()).expect("ipverse's real rows"),
                ),
            ),
            (
                "apnic",
                Index::Shares(shares(APNIC_ROWS.as_bytes()).expect("APNIC's real rows")),
            ),
        ],
        &[],
    );
    for (address, network, expected) in [
        (
            ANNOUNCED_BY_MIT_ON_RIPESTAT,
            AsNumber(3),
            known(IpType::Education, by("ipverse", AsNumber(3))),
        ),
        (
            ANNOUNCED_BY_ICE_ON_RIPESTAT,
            AsNumber(11_830),
            known(IpType::Isp, by("APNIC", AsNumber(11_830))),
        ),
        (
            ANNOUNCED_BY_SPKVA_ON_RIPESTAT,
            AsNumber(200_702),
            known(IpType::Isp, by("APNIC", AsNumber(200_702))),
        ),
    ] {
        assert_eq!(
            lists.classify_on(address, Some(network), &SILENT),
            expected,
            "{network}"
        );
    }
    assert_eq!(
        lists.classify_on(ANNOUNCED_BY_MIT_ON_RIPESTAT, None, &SILENT),
        known(IpType::Unknown, Matched::Nothing)
    );
}

#[test]
fn reads_a_mobile_only_network_as_mobile_before_the_registered_rules() {
    const IPVERSE_ROWS: &str = r#"[{"asn":206067,"metadata":{"handle":"H3GUK","description":"Hutchison 3G UK Limited","category":"isp"}},{"asn":24608,"metadata":{"handle":"WINDTRE-AS","description":"WIND TRE S.P.A.","category":"business"}},{"asn":15897,"metadata":{"handle":"VODAFONETURKEY","description":"Vodafone Telekomunikasyon A.S.","category":"isp"}},{"asn":6614,"metadata":{"handle":"USCC-ASN","description":"T-Mobile USA Inc.","category":"isp"}},{"asn":28403,"metadata":{"handle":"RADIOMOVIL-DIPSA","description":"RadioMovil Dipsa S.A. de C.V.","category":"business"}},{"asn":398378,"metadata":{"handle":"BOOST-MOBILE","description":"Boost Mobile","category":"isp"}}]"#;
    const ANNOUNCED_ON_RIPESTAT: [(&str, AsNumber, Ipv4Addr); 6] = [
        ("Three UK", AsNumber(206_067), Ipv4Addr::new(92, 40, 0, 0)),
        ("WindTre", AsNumber(24_608), Ipv4Addr::new(5, 84, 0, 0)),
        (
            "Vodafone Turkey",
            AsNumber(15_897),
            Ipv4Addr::new(176, 54, 4, 0),
        ),
        ("T-Mobile", AsNumber(6_614), Ipv4Addr::new(166, 181, 6, 0)),
        ("Telcel", AsNumber(28_403), Ipv4Addr::new(200, 68, 173, 0)),
        (
            "Boost Mobile",
            AsNumber(398_378),
            Ipv4Addr::new(35, 33, 128, 0),
        ),
    ];
    let lists = shelves(
        vec![(
            "ipverse",
            Index::Categories(categories(IPVERSE_ROWS.as_bytes()).expect("ipverse's real rows")),
        )],
        &[],
    );
    let unanswered = Heard {
        hostname: Answer::Waiting,
        registered: Answer::Waiting,
    };
    for (name, network, address) in ANNOUNCED_ON_RIPESTAT {
        assert_eq!(
            lists.classify_on(address, Some(network), &unanswered),
            known(
                IpType::Mobile,
                Matched::Company {
                    name: name.into(),
                    network,
                }
            ),
            "{name}"
        );
    }
}

#[test]
fn reads_research_networks_ipverse_files_as_hosting_as_education() {
    const IPVERSE_ROWS: &str = r#"[{"asn":786,"metadata":{"handle":"JANET","description":"Jisc Services Limited","category":"hosting"}},{"asn":1103,"metadata":{"handle":"SURFNET-NL","description":"SURF B.V.","category":"hosting"}}]"#;
    const APNIC_ROWS: &str = r#"#Rank,AS,"AS Name",CC,"Users (est.)","% of Country","% of Internet","Samples"
1779,"AS786","JANET - Jisc Services Limited","GB",156715,0.24,0.0038,65413
2616,"AS1103","SURFNET-NL - SURF B.V.","NL",86767,0.53,0.0021,53770
"#;
    const ANNOUNCED_ON_RIPESTAT: [(&str, AsNumber, Ipv4Addr); 2] = [
        ("Jisc", AsNumber(786), Ipv4Addr::new(152, 78, 0, 0)),
        ("SURF", AsNumber(1_103), Ipv4Addr::new(145, 117, 0, 0)),
    ];
    let lists = shelves(
        vec![
            (
                "ipverse",
                Index::Categories(
                    categories(IPVERSE_ROWS.as_bytes()).expect("ipverse's real rows"),
                ),
            ),
            (
                "apnic",
                Index::Shares(shares(APNIC_ROWS.as_bytes()).expect("APNIC's real rows")),
            ),
        ],
        &[],
    );
    for (name, network, address) in ANNOUNCED_ON_RIPESTAT {
        assert_eq!(
            lists.classify_on(address, Some(network), &SILENT),
            known(
                IpType::Education,
                Matched::Company {
                    name: name.into(),
                    network,
                }
            ),
            "{name}"
        );
    }
}

#[test]
fn reads_comcast_networks_ipverse_files_as_hosting_as_isp() {
    const IPVERSE_ROWS: &str = r#"[{"asn":33654,"metadata":{"handle":"CMCS","description":"Comcast Cable Communications LLC","category":"hosting"}},{"asn":33655,"metadata":{"handle":"CMCS","description":"Comcast Cable Communications LLC","category":"hosting"}},{"asn":33656,"metadata":{"handle":"CMCS","description":"Comcast Cable Communications LLC","category":"hosting"}},{"asn":33665,"metadata":{"handle":"CMCS","description":"Comcast Cable Communications LLC","category":"hosting"}}]"#;
    const APNIC_ROWS: &str = r#"#Rank,AS,"AS Name",CC,"Users (est.)","% of Country","% of Internet","Samples"
8,"AS7922","COMCAST-7922 - Comcast Cable Communications, LLC","US",44348401,17.73,1.0627,28798071
"#;
    const ANNOUNCED_ON_RIPESTAT: [(AsNumber, &str); 4] = [
        (AsNumber(33_654), "2001:559:24d::"),
        (AsNumber(33_655), "2001:559:8689::"),
        (AsNumber(33_656), "2001:559:1e2::"),
        (AsNumber(33_665), "2001:559:868b::"),
    ];
    let lists = shelves(
        vec![
            (
                "ipverse",
                Index::Categories(
                    categories(IPVERSE_ROWS.as_bytes()).expect("ipverse's real rows"),
                ),
            ),
            (
                "apnic",
                Index::Shares(shares(APNIC_ROWS.as_bytes()).expect("APNIC's real rows")),
            ),
        ],
        &[],
    );
    for (network, address) in ANNOUNCED_ON_RIPESTAT {
        let parsed_address: Ipv6Addr = address.parse().expect("an IPv6 address");
        assert_eq!(
            lists.classify_on(parsed_address, Some(network), &SILENT),
            known(
                IpType::Isp,
                Matched::Company {
                    name: "Comcast".into(),
                    network
                }
            ),
            "{network}"
        );
    }
}

#[test]
fn reads_grain_home_broadband_ipverse_files_as_hosting_as_isp() {
    const IPVERSE_ROWS: &str = r#"[{"asn":199468,"metadata":{"handle":"SOLWAY-COMMS-UK","description":"GRAIN COMMUNICATIONS LIMITED","category":"hosting"}}]"#;
    const APNIC_ROWS: &str = r#"#Rank,AS,"AS Name",CC,"Users (est.)","% of Country","% of Internet","Samples"
2194,"AS199468","SOLWAY-COMMS-UK - GRAIN COMMUNICATIONS LIMITED","GB",112951,0.17,0.0027,5871
"#;
    let lists = shelves(
        vec![
            (
                "ipverse",
                Index::Categories(categories(IPVERSE_ROWS.as_bytes()).expect("ipverse's real row")),
            ),
            (
                "apnic",
                Index::Shares(shares(APNIC_ROWS.as_bytes()).expect("APNIC's real row")),
            ),
        ],
        &[],
    );
    let network = AsNumber(199_468);
    assert_eq!(
        lists.classify_on(
            "5.133.46.1".parse::<Ipv4Addr>().expect("an address"),
            Some(network),
            &SILENT
        ),
        known(
            IpType::Isp,
            Matched::Company {
                name: "Grain".into(),
                network
            }
        )
    );
}

#[test]
fn reads_google_and_cloudflare_public_resolvers_as_hosting_though_apnic_counts_users_there() {
    const IPVERSE_ROWS: &str = r#"[{"asn":15169,"metadata":{"handle":"GOOGLE","description":"Google LLC","category":"hosting"}},{"asn":13335,"metadata":{"handle":"CLOUDFLARENET","description":"Cloudflare Inc.","category":"hosting"}}]"#;
    const APNIC_ROWS: &str = r#"#Rank,AS,"AS Name",CC,"Users (est.)","% of Country","% of Internet","Samples"
47,"AS13335","CLOUDFLARENET - Cloudflare, Inc.","IR",14450421,23.21,0.3463,31644
502,"AS15169","GOOGLE - Google LLC","US",1125284,0.45,0.0270,739421
24593,"AS15169","GOOGLE - Google LLC","MC",1525,3.87,0.0000,45
"#;
    const ANNOUNCED_ON_RIPESTAT: [(AsNumber, &str, &str); 3] = [
        (AsNumber(15_169), "8.8.8.8", "Google"),
        (AsNumber(13_335), "1.1.1.1", "Cloudflare"),
        (AsNumber(15_169), "2001:4860:4860::8888", "Google"),
    ];
    let lists = shelves(
        vec![
            (
                "ipverse",
                Index::Categories(
                    categories(IPVERSE_ROWS.as_bytes()).expect("ipverse's real rows"),
                ),
            ),
            (
                "apnic",
                Index::Shares(shares(APNIC_ROWS.as_bytes()).expect("APNIC's real rows")),
            ),
        ],
        &[],
    );
    for (network, address, company) in ANNOUNCED_ON_RIPESTAT {
        let parsed_address: IpAddr = address.parse().expect("an address");
        assert_eq!(
            lists.classify_on(parsed_address, Some(network), &SILENT),
            known(
                IpType::Hosting,
                Matched::Company {
                    name: company.into(),
                    network
                }
            ),
            "{address}"
        );
    }
}

#[test]
fn caps_registered_hosting_by_its_share_of_a_country_users() {
    let lists = world(&[]);
    for (network, expected) in [
        (
            HOSTING_UNDER_THE_CAP,
            known(IpType::Hosting, by("ipverse", HOSTING_UNDER_THE_CAP)),
        ),
        (
            HOSTING_AT_THE_CAP,
            known(IpType::Isp, by("APNIC", HOSTING_AT_THE_CAP)),
        ),
        (
            FLAGGED_AT_ITS_CAP,
            known(IpType::Hosting, by("ipverse", FLAGGED_AT_ITS_CAP)),
        ),
        (
            FLAGGED_OVER_ITS_CAP,
            known(IpType::Isp, by("APNIC", FLAGGED_OVER_ITS_CAP)),
        ),
        (
            ISP_UNKNOWN_TO_APNIC,
            known(IpType::Isp, by("ipverse", ISP_UNKNOWN_TO_APNIC)),
        ),
        (
            COUNTED_BY_APNIC,
            known(IpType::Isp, by("APNIC", COUNTED_BY_APNIC)),
        ),
        (FLAGGED_ONLY, known(IpType::Unknown, Matched::Nothing)),
    ] {
        assert_eq!(
            lists.classify_on(Ipv4Addr::new(7, 7, 7, 7), Some(network), &SILENT),
            expected,
            "{network}"
        );
    }
    let without_apnic = shelves(
        vec![(
            "ipverse",
            Index::Categories(Categories::keeping_the_ranked(
                vec![(SOME_HOSTING, Category::Hosting)],
                Category::precedence,
            )),
        )],
        &[],
    );
    assert_eq!(
        without_apnic.classify_on(Ipv4Addr::new(7, 7, 7, 7), Some(SOME_HOSTING), &SILENT),
        known(IpType::Unknown, Matched::Nothing)
    );
}

#[test]
fn answers_yes_no_or_pending_without_contradicting_itself() {
    for (left, right, is_and, is_or) in [
        (Evidence::Yes, Evidence::Yes, Evidence::Yes, Evidence::Yes),
        (Evidence::Yes, Evidence::No, Evidence::No, Evidence::Yes),
        (
            Evidence::Yes,
            Evidence::Pending,
            Evidence::Pending,
            Evidence::Yes,
        ),
        (Evidence::No, Evidence::Yes, Evidence::No, Evidence::Yes),
        (Evidence::No, Evidence::No, Evidence::No, Evidence::No),
        (
            Evidence::No,
            Evidence::Pending,
            Evidence::No,
            Evidence::Pending,
        ),
        (
            Evidence::Pending,
            Evidence::Yes,
            Evidence::Pending,
            Evidence::Yes,
        ),
        (
            Evidence::Pending,
            Evidence::No,
            Evidence::No,
            Evidence::Pending,
        ),
        (
            Evidence::Pending,
            Evidence::Pending,
            Evidence::Pending,
            Evidence::Pending,
        ),
    ] {
        assert_eq!(left.and(right), is_and, "{left:?} and {right:?}");
        assert_eq!(left.or(right), is_or, "{left:?} or {right:?}");
    }
    for (evidence, is_not) in [
        (Evidence::Yes, Evidence::No),
        (Evidence::No, Evidence::Yes),
        (Evidence::Pending, Evidence::Pending),
    ] {
        assert_eq!(evidence.not(), is_not, "{evidence:?}");
    }
}

#[test]
fn reads_mobile_from_the_answers_and_waits_for_them() {
    let lists = world(&[]);
    let mobile_pool = Registered {
        name: None,
        remarks: vec!["Mobile pool".to_owned()],
        organization: None,
    };
    let hosting = Typing {
        ip_type: IpType::Hosting,
        matched: by("ipverse", SOME_HOSTING),
        is_stale: false,
    };
    let by_name = Typing {
        ip_type: IpType::Mobile,
        matched: Matched::Hostname,
        is_stale: false,
    };
    let by_registration = Typing {
        matched: Matched::Registration,
        ..by_name
    };
    let mobile_by_registration = || {
        Answer::Found(Box::new(Registered {
            name: Some("H3GUK".to_owned()),
            ..Registered::default()
        }))
    };
    for (hostname, answer, expected) in [
        (
            named("109.56.0.1.mobile.3.dk", true),
            Answer::Nothing,
            Classification::Known(by_name),
        ),
        (
            named("109.56.0.1.mobile.3.dk", false),
            Answer::Nothing,
            Classification::Known(hosting.clone()),
        ),
        (
            named("abts-north-dynamic-78.145.186.223.airtelbroadband.in", true),
            Answer::Found(Box::new(mobile_pool.clone())),
            Classification::Known(hosting.clone()),
        ),
        (
            named(
                "abts-north-dynamic-78.145.186.223.airtelbroadband.in",
                false,
            ),
            mobile_by_registration(),
            Classification::Known(by_registration.clone()),
        ),
        (
            Answer::Nothing,
            mobile_by_registration(),
            Classification::Known(by_registration.clone()),
        ),
        (
            Answer::Nothing,
            Answer::Nothing,
            Classification::Known(hosting.clone()),
        ),
        (
            Answer::Waiting,
            Answer::Nothing,
            Classification::Provisional(hosting.clone()),
        ),
        (
            Answer::Nothing,
            Answer::Waiting,
            Classification::Provisional(hosting.clone()),
        ),
        (
            named("x.example.net", false),
            Answer::Offline,
            Classification::Provisional(hosting.clone()),
        ),
        (
            Answer::Waiting,
            Answer::Found(Box::new(mobile_pool)),
            Classification::Provisional(by_registration),
        ),
    ] {
        let heard = Heard {
            hostname,
            registered: answer,
        };
        assert_eq!(
            lists.classify_on(Ipv4Addr::new(7, 7, 7, 7), Some(SOME_HOSTING), &heard),
            expected
        );
    }
    assert_eq!(
        Classification::Provisional(hosting.clone()).typing(),
        &hosting
    );
}

#[test]
fn reads_a_listed_type_before_a_mobile_name() {
    assert_eq!(
        world(&[]).classify_on(
            Ipv4Addr::new(6, 6, 6, 6),
            None,
            &Heard {
                hostname: named("109.56.0.1.mobile.3.dk", true),
                registered: Answer::Nothing,
            }
        ),
        known(IpType::Hosting, Matched::List("AWS"))
    );
}

#[test]
fn marks_a_registered_network_stale_only_from_the_lists_that_decided_it() {
    let is_stale = |stale: &str, network: AsNumber| {
        world(&[stale])
            .classify_on(Ipv4Addr::new(7, 7, 7, 7), Some(network), &SILENT)
            .typing()
            .is_stale
    };
    for stale in ["origin-asn", "ipverse", "apnic", "brianhama"] {
        assert!(is_stale(stale, FLAGGED_AT_ITS_CAP), "{stale}");
    }
    assert!(!is_stale("aws", FLAGGED_AT_ITS_CAP));
    for stale in ["origin-asn", "apnic"] {
        assert!(is_stale(stale, COUNTED_BY_APNIC), "{stale}");
    }
    for stale in ["ipverse", "brianhama"] {
        assert!(!is_stale(stale, COUNTED_BY_APNIC), "{stale}");
    }
    for stale in ["origin-asn", "ipverse"] {
        assert!(is_stale(stale, ISP_UNKNOWN_TO_APNIC), "{stale}");
    }
    for stale in ["apnic", "brianhama"] {
        assert!(!is_stale(stale, ISP_UNKNOWN_TO_APNIC), "{stale}");
    }
    assert!(is_stale("origin-asn", FLAGGED_ONLY));
    for stale in ["ipverse", "apnic", "brianhama"] {
        assert!(!is_stale(stale, FLAGGED_ONLY), "{stale}");
    }
    for stale in ["ipverse", "apnic"] {
        assert!(is_stale(stale, HOSTING_UNDER_THE_CAP), "{stale}");
    }
    assert!(!is_stale("brianhama", HOSTING_UNDER_THE_CAP));
}

#[test]
fn marks_a_match_from_a_stale_list() {
    let lists = world(&["aws", "origin-asn", "ipverse", "iana"]);
    for (address, network) in [
        ([6, 6, 6, 6], None),
        ([5, 5, 5, 5], Some(AsNumber(46_555))),
        ([7, 7, 7, 7], Some(SOME_HOSTING)),
        ([10, 0, 0, 1], None),
    ] {
        assert!(
            lists
                .classify_on(Ipv4Addr::from(address), network, &SILENT)
                .typing()
                .is_stale,
            "{address:?}"
        );
    }
    assert!(
        !lists
            .classify_on(Ipv4Addr::new(9, 9, 9, 9), None, &SILENT)
            .typing()
            .is_stale
    );
    assert_eq!(
        Lists::default().classify_on(Ipv4Addr::new(10, 0, 0, 1), None, &SILENT),
        known(IpType::Local, Matched::List("IANA"))
    );
}

#[test]
fn finds_the_network_of_an_address_in_the_network_list_it_holds() {
    let database = MaxMindDatabase::open(NETWORKS.to_vec(), MaxMindLayout::Networks)
        .expect("the fixture opens");
    let lists = shelves(
        vec![
            ("origin-asn", Index::Database(Arc::new(database))),
            (
                "ipverse",
                Index::Categories(Categories::keeping_the_ranked(
                    vec![(AsNumber(64_500), Category::Isp)],
                    Category::precedence,
                )),
            ),
        ],
        &[],
    );
    assert_eq!(
        lists
            .observe(Ipv4Addr::new(1, 2, 3, 4), &SILENT)
            .classification,
        known(IpType::Isp, by("ipverse", AsNumber(64_500)))
    );
}

#[test]
fn finds_the_country_of_an_address_in_the_country_list_it_holds() {
    let database = MaxMindDatabase::open(COUNTRIES.to_vec(), MaxMindLayout::Countries)
        .expect("the fixture opens");
    let lists = shelves(
        vec![("dbip-country-lite", Index::Database(Arc::new(database)))],
        &[],
    );
    assert_eq!(
        lists
            .locations()
            .locate(Ipv4Addr::new(1, 2, 3, 4))
            .country
            .map(|country| country.code),
        Some("FI".to_owned())
    );
}

#[test]
fn shows_the_country_city_network_and_type_of_an_ipv6_address() {
    let countries = MaxMindDatabase::open(COUNTRIES_V6.to_vec(), MaxMindLayout::Countries)
        .expect("the fixture is a country database");
    let networks = MaxMindDatabase::open(NETWORKS_V6.to_vec(), MaxMindLayout::Networks)
        .expect("the fixture is an ASN database");
    let cities = Cities::open(CITIES_V6.to_vec()).expect("the fixture is a city database");
    let lists = shelves(
        vec![
            ("dbip-country-lite", Index::Database(Arc::new(countries))),
            ("origin-asn", Index::Database(Arc::new(networks))),
            ("dbip-city-lite", Index::Cities(Arc::new(cities))),
            ("cloudflare", blocks(&["2606:4700::/32"])),
            (
                "ipverse",
                Index::Categories(Categories::keeping_the_ranked(
                    vec![(AsNumber(15_169), Category::Hosting)],
                    Category::precedence,
                )),
            ),
            (
                "apnic",
                Index::Shares(Shares::keeping_the_highest(vec![(
                    AsNumber(15_169),
                    Share::of(50),
                )])),
            ),
        ],
        &[],
    );
    let address = Ipv6Addr::new(0x2A00, 0x1450, 0x4001, 0x082F, 0, 0, 0, 0x200E);
    let locations = lists.locations();
    assert_eq!(
        locations
            .locate(address)
            .country
            .map(|country| country.code),
        Some("DE".to_owned())
    );
    assert_eq!(
        locations
            .locate(address)
            .network
            .map(|network| network.number),
        Some(AsNumber(15_169))
    );
    assert_eq!(
        locations.place(address).and_then(|place| place.city),
        Some("Frankfurt am Main".to_owned())
    );
    assert_eq!(
        lists.classify_on(address, lists.network(address), &SILENT),
        known(
            IpType::Hosting,
            Matched::Company {
                name: "Google".into(),
                network: AsNumber(15_169),
            }
        )
    );
    let observed = lists.observe(address, &SILENT);
    assert_eq!(
        observed.classification_source.map(|source| source.origin),
        Some(source::Origin::List(source::Provider::of(catalogue_entry(
            "origin-asn"
        ))))
    );
    assert_eq!(
        observed,
        Observed {
            address: IpAddr::V6(address),
            network: Some(AsNumber(15_169)),
            organization: None,
            country: None,
            ports: Vec::new(),
            classification: known(
                IpType::Hosting,
                Matched::Company {
                    name: "Google".into(),
                    network: AsNumber(15_169),
                }
            ),
            classification_source: observed.classification_source,
        }
    );
    let cloudflare = Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111);
    assert_eq!(
        lists.classify_on(cloudflare, lists.network(cloudflare), &SILENT),
        known(IpType::Hosting, Matched::List("Cloudflare"))
    );
}

#[test]
fn decides_local_from_the_special_list_it_holds() {
    let special = |reachable| {
        Some(Index::Special(
            SpecialBlocks::parse(
                &format!("Address Block,Globally Reachable\n8.8.8.0/24,{reachable}\n"),
                Family::Ipv4,
            )
            .expect("a registry"),
        ))
    };
    let first = shelves(
        vec![
            ("iana", special("False").expect("a list")),
            ("steam", blocks(&["8.8.8.0/24"])),
        ],
        &[],
    );
    let second = shelves(
        vec![
            ("iana", special("True").expect("a list")),
            ("steam", blocks(&["8.8.8.0/24"])),
        ],
        &[],
    );
    assert_eq!(
        first.observe(GOOGLE, &SILENT).classification,
        known(IpType::Local, Matched::List("IANA"))
    );
    assert_eq!(
        second.observe(GOOGLE, &SILENT).classification,
        known(IpType::GameServer, Matched::List("Valve"))
    );
    let reserved = Ipv6Addr::new(0x2001, 0x0DB8, 0, 0, 0, 0, 0, 1);
    assert_eq!(
        first.observe(reserved, &SILENT).classification,
        known(IpType::Local, Matched::List("IANA"))
    );
    let public = Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111);
    assert_eq!(
        first.observe(public, &SILENT).classification,
        Classification::unknown()
    );
    for tunnel in [
        Ipv6Addr::new(0x2002, 0x0808, 0x0808, 0, 0, 0, 0, 1),
        Ipv6Addr::new(0x2001, 0, 0x4136, 0xE378, 0x8000, 0x63BF, 0xF7F7, 0xF7F7),
    ] {
        assert_eq!(
            first.observe(tunnel, &SILENT).classification,
            known(IpType::Local, Matched::List("IANA")),
            "{tunnel}"
        );
        assert_eq!(
            second.observe(tunnel, &SILENT).classification,
            Classification::unknown(),
            "{tunnel}"
        );
    }
}

#[test]
fn reads_mobile_names_from_the_measured_carriers() {
    for name in [
        "92.40.0.2.threembb.co.uk",
        "1.sub-72-104-245.myvzw.com",
        "mobile-166-187-132-001.mycingular.net",
        "178.115.10.216.wireless.dyn.drei.com",
        "109.56.0.1.mobile.3.dk",
        "109.56.0.2.mobile.3.dk",
        "x.coucou-networks.fr.",
        "a-mbb-b.example.net",
        "myvzw.com",
    ] {
        assert!(
            NetworkTables::built_in().is_a_mobile_line_name(name),
            "{name}"
        );
    }
    for name in [
        "95-209-113-12.bredband.example.se",
        "abts-north-dynamic-246.32.79.171.airtelbroadband.in",
        "automobile.example.com",
        "notmyvzw.com",
        "myvzw.com.example.net",
    ] {
        assert!(
            !NetworkTables::built_in().is_a_mobile_line_name(name),
            "{name}"
        );
    }
}

#[test]
fn reads_fixed_lines_from_the_measured_carriers() {
    for name in [
        "static-176-165-124-120.ftth.abo.bbox.fr",
        "95-209-113-12.bredband.example.se",
        "86-93-76-224.FIXED.kpn.net",
        "abts-north-dynamic-246.32.79.171.airtelbroadband.in",
        "c-1-2-3-4.hsd1.cable.example.net",
    ] {
        assert!(
            NetworkTables::built_in().is_a_fixed_line_name(name),
            "{name}"
        );
    }
    assert!(!NetworkTables::built_in().is_a_fixed_line_name("109.56.0.1.mobile.3.dk"));
}

#[test]
fn reads_mobile_registrations_from_the_measured_carriers() {
    for text in [
        "H3GUK Mobile Broadband Service",
        "FR-FREEMOBILE-20230404",
        "QMOBILE",
        "IT-POSTEMOBILE",
        "MOBILE-USERS-BLOCK",
        "Telecom Italia Mobile",
        "Geofeed https://raw.githubusercontent.com/tmobile/tmus-geofeed/main/tmus-geo-ip.txt",
        "WIRELESSDATANETWORK",
        "ATT-MOBILITY-LLC",
        "MOBILITY",
        "MF-MOSCOW-MBB-FIXEDIP GPRS pool for APN",
        "BOUYGTEL Mobile Pool for APN 2G/3G/4G End users",
        "pool 5g",
        "MF-CENTER-3G-Static-Pool",
        "Center Branch of OJSC MegaFon GPRS Static Pool",
    ] {
        assert!(
            NetworkTables::built_in().has_a_mobile_network(text),
            "{text}"
        );
    }
    for text in [
        "UK-TM-20091118",
        "RELIANCEJIO-IN",
        "CORE2",
        "AS34G4",
        "4GB storage",
        "AUTOMOBILECLUBFIRENZE",
        "AUTOMOBILE CLUB FIRENZE",
        "BANCA DELL'IMMOBILE DI FRIGENI EBAN",
        "Scheiber-Reisemobile GesmbH",
        "BYTEMOBILE",
        "FTIP003138366 Bytemobile Europe Ltd",
        "SE-SONYMOBILE",
        "DMHS PartGmbB Steuerberater",
    ] {
        assert!(
            !NetworkTables::built_in().has_a_mobile_network(text),
            "{text}"
        );
    }
}
