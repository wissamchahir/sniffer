use super::{BUILT_IN, NetworkTable, NetworkTables};
use crate::json::{self, Json};
use crate::lists::catalogue::{CATALOGUE, ListKind, ListSource};
use crate::lists::formats::ParseError;
use crate::lists::index::Share;

const IP_TYPES: &str = include_str!("../../../../../docs/concepts/ip-types.md");
const OWN_CHOICE: &str = "Sniffer's own choice, unmeasured";

fn documented(heading: &str) -> Vec<(String, Vec<u32>)> {
    IP_TYPES
        .lines()
        .skip_while(|line| *line != heading)
        .skip(1)
        .take_while(|line| !line.starts_with('#'))
        .filter(|line| line.starts_with("| ") && !line.contains("---"))
        .skip(1)
        .map(|line| {
            let cells: Vec<&str> = line.split('|').map(str::trim).collect();
            let networks = cells[2]
                .split(", ")
                .map(|network| {
                    network
                        .strip_prefix("AS")
                        .and_then(|number| number.parse().ok())
                        .unwrap_or_else(|| panic!("{network} in {line}"))
                })
                .collect();
            (cells[1].to_owned(), networks)
        })
        .collect()
}

fn listed(table: NetworkTable) -> Vec<(String, Vec<u32>)> {
    let mut companies: Vec<(String, Vec<u32>)> = Vec::new();
    for (company, network) in NetworkTables::built_in().companies(table) {
        match companies.last_mut() {
            Some((last, networks)) if last == company => networks.push(network),
            _ => companies.push((company.to_owned(), vec![network])),
        }
    }
    companies
}

fn built_in_rows() -> Vec<Json> {
    let file = json::parse(BUILT_IN.as_bytes()).expect("the built-in tables are JSON");
    ["networks", "words", "caps"]
        .iter()
        .flat_map(|list| file.member(list).expect(list).items().to_vec())
        .collect()
}

fn is_a_date(text: &str) -> bool {
    let parts: Vec<&str> = text.split('-').collect();
    let number = |index: usize, digits: usize| {
        parts
            .get(index)
            .filter(|part| part.len() == digits && part.bytes().all(|byte| byte.is_ascii_digit()))
            .and_then(|part| part.parse::<u32>().ok())
    };
    parts.len() == 3
        && number(0, 4).is_some()
        && number(1, 2).is_some_and(|month| (1..=12).contains(&month))
        && number(2, 2).is_some_and(|day| (1..=31).contains(&day))
}

fn replaced(from: &str, to: &str) -> String {
    assert!(BUILT_IN.contains(from), "{from}");
    BUILT_IN.replacen(from, to, 1)
}

fn edited(from: &str, to: &str) -> Result<NetworkTables, ParseError> {
    NetworkTables::parse(replaced(from, to).as_bytes())
}

#[test]
fn reads_every_row_of_the_built_in_tables() {
    let tables = NetworkTables::parse(BUILT_IN.as_bytes()).expect("the built-in tables parse");
    assert_eq!(tables.records(), built_in_rows().len() - 2);
    assert_eq!(&tables, NetworkTables::built_in());
    assert_eq!(tables.hosting_share_cap(), Share::of(100));
    assert_eq!(tables.flagged_hosting_share_cap(), Share::of(300));
    for table in <NetworkTable as crate::VariantArray>::VARIANTS {
        assert!(tables.companies(*table).next().is_some(), "{table:?}");
    }
}

#[test]
fn names_a_source_and_its_date_on_every_row() {
    for row in built_in_rows() {
        let text = |name| row.member(name).and_then(Json::text).unwrap_or_default();
        let source = text("source");
        assert!(
            source.starts_with("https://") || source == OWN_CHOICE,
            "{row:?}"
        );
        assert!(is_a_date(text("checked")), "{row:?}");
        if row.member("network").is_some() {
            assert!(source.starts_with("https://rdap."), "{row:?}");
            assert!(!text("holder").is_empty(), "{row:?}");
        }
    }
}

#[test]
fn lists_every_company_network_as_the_ip_types_doc_does() {
    for (heading, table) in [
        ("### Game server", NetworkTable::GameServer),
        ("### VPN", NetworkTable::Vpn),
        ("### Satellite", NetworkTable::Satellite),
        ("### Hosting, from published lists", NetworkTable::Hosting),
        ("### Mobile", NetworkTable::Mobile),
        ("### Education", NetworkTable::Education),
        ("### ISP", NetworkTable::Isp),
    ] {
        assert_eq!(documented(heading), listed(table), "{heading}");
    }
}

#[test]
fn keeps_every_carrier_that_mixes_home_and_mobile_lines_out_of_the_mobile_networks() {
    let mixed: Vec<u32> = documented("#### Carriers that mix home and mobile lines")
        .into_iter()
        .flat_map(|(_, networks)| networks)
        .collect();
    assert!(!mixed.is_empty());
    for (name, network) in NetworkTables::built_in().companies(NetworkTable::Mobile) {
        assert!(!mixed.contains(&network), "{name} AS{network}");
    }
}

#[test]
fn finds_a_company_only_in_its_own_table() {
    let tables = NetworkTables::built_in();
    assert_eq!(
        tables
            .company(NetworkTable::GameServer, 32_590)
            .map(|name| &**name),
        Some("Valve")
    );
    assert!(tables.has_network(NetworkTable::PartyHost, 8_075));
    assert!(!tables.has_network(NetworkTable::GameServer, 8_075));
    assert!(tables.has_network(NetworkTable::SatelliteFeed, 45_700));
    assert!(!tables.has_network(NetworkTable::Satellite, 45_700));
}

#[test]
fn reads_a_word_in_the_case_its_rule_compares() {
    let tables = edited(r#""word": "UMTS""#, r#""word": "umts""#).expect("still tables");
    assert!(tables.has_a_mobile_network("UMTS company"));
    let uppercase_tables =
        edited(r#""word": "mobile""#, r#""word": "MOBILE""#).expect("still tables");
    assert!(uppercase_tables.is_a_mobile_line_name("109.56.0.1.mobile.3.dk"));
}

#[test]
fn refuses_a_file_that_isnt_whole_tables() {
    let bad_row = |list: &str, row| {
        Err(ParseError::BadTableRow {
            list: list.to_owned(),
            row,
        })
    };
    for (from, to, expected) in [
        (
            r#""table": "game-server""#,
            r#""table": "games""#,
            bad_row("networks", 1),
        ),
        (
            r#""network": 46555"#,
            r#""network": 46555.5"#,
            bad_row("networks", 1),
        ),
        (
            r#""network": 46555"#,
            r#""network": -46555"#,
            bad_row("networks", 1),
        ),
        (
            r#""network": 46555"#,
            r#""network": "46555""#,
            bad_row("networks", 1),
        ),
        (r#""company": "Rockstar", "#, "", bad_row("networks", 1)),
        (
            r#", "source": "https://rdap.arin.net/registry/autnum/46555""#,
            "",
            bad_row("networks", 1),
        ),
        (
            r#""checked": "2026-11-16""#,
            r#""checked": " ""#,
            bad_row("networks", 1),
        ),
        (r#""word": "mobile""#, r#""word": """#, bad_row("words", 1)),
        (
            r#""hundredths-of-a-percent": 100"#,
            r#""hundredths-of-a-percent": "100""#,
            bad_row("caps", 1),
        ),
        (
            r#""table": "flagged-hosting-share-cap""#,
            r#""table": "hosting-share-cap""#,
            Err(ParseError::NoTableCap("hosting-share-cap".to_owned())),
        ),
        (
            r#""words": ["#,
            r#""phrases": ["#,
            Err(ParseError::NoTables),
        ),
        (
            r#""caps": ["#,
            r#""caps": {"x": ["#,
            Err(ParseError::NoTables),
        ),
    ] {
        assert_eq!(edited(from, to), expected, "{from} to {to}");
    }
    assert_eq!(
        edited(
            r#""table": "hosting-share-cap""#,
            r#""table": "flagged-hosting-share-cap""#
        ),
        Err(ParseError::NoTableCap("hosting-share-cap".to_owned()))
    );
    assert!(matches!(
        NetworkTables::parse(&[0xff]),
        Err(ParseError::NotText(_))
    ));
}

#[test]
fn falls_back_to_empty_tables_that_match_nothing() {
    let tables = NetworkTables::default();
    assert_eq!(tables.records(), 0);
    assert!(!tables.has_network(NetworkTable::GameServer, 32_590));
    assert!(!tables.has_a_mobile_network("H3GUK Mobile Broadband Service"));
    assert!(!tables.is_a_mobile_line_name("109.56.0.1.mobile.3.dk"));
    assert!(!tables.is_a_fixed_line_name("static-176-165-124-120.ftth.abo.bbox.fr"));
}

#[test]
fn measures_the_downloaded_tables_by_the_built_in_copy() {
    let entry = CATALOGUE
        .iter()
        .find(|entry| matches!(entry.kind, ListKind::Tables))
        .expect("the catalogue has the network tables");
    assert!(entry.is_built_in);
    let ListSource::Feed(remote) = &entry.source else {
        panic!("the network tables are one file");
    };
    assert_eq!(
        usize::try_from(remote.expected.measured.value()),
        Ok(BUILT_IN.len())
    );
}
