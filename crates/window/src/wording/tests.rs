use super::{address, hostname, rule_target};
use crate::choices::Addresses;
use sniffer_engine::block::Subnet;
use sniffer_engine::hiding::Target;
use sniffer_engine::testing::{sentences, source_files};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const FONT_FAMILIES: [&str; 1] = ["JetBrains Mono"];

#[test]
fn every_sentence_the_window_shows_comes_from_wording() {
    let files = source_files(env!("CARGO_MANIFEST_DIR")).expect("the sources read");
    let found: Vec<String> = files
        .iter()
        .filter(|file| !file.is_test_code() && file.path != "wording.rs")
        .flat_map(|file| {
            sentences(&file.text)
                .into_iter()
                .filter(|(_, text)| !FONT_FAMILIES.contains(&text.as_str()))
                .map(move |(line, text)| format!("{}:{line}: \"{text}\"", file.path))
        })
        .collect();
    assert!(
        found.is_empty(),
        "{} sentences sit outside wording:\n{}",
        found.len(),
        found.join("\n")
    );
}

#[test]
fn hidden_addresses_cover_every_address_hostname_and_rule_target() {
    let four = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
    let six = IpAddr::V6(Ipv6Addr::new(0x2001, 0xDB8, 0, 0, 0, 0, 0, 1));
    assert_eq!(address(four, Addresses::Shown), "203.0.113.10");
    assert_eq!(address(six, Addresses::Shown), "2001:db8::1");
    assert_eq!(
        address(four, Addresses::Hidden),
        "\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}"
    );
    assert_eq!(
        address(six, Addresses::Hidden),
        "\u{2022}\u{2022}\u{2022}\u{2022}:\u{2022}\u{2022}\u{2022}\u{2022}:\u{2022}\u{2022}\u{2022}\u{2022}"
    );
    assert_eq!(hostname("host.example", Addresses::Shown), "host.example");
    assert_eq!(hostname("host.example", Addresses::Hidden), "Hidden");
    let block = Target::Block(Subnet::new(four, 24).expect("a block"));
    assert_eq!(
        rule_target(&block, Addresses::Shown),
        "Block 203.0.113.0/24"
    );
    assert_eq!(
        rule_target(&block, Addresses::Hidden),
        "Block \u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}/24"
    );
    assert_eq!(
        rule_target(&Target::Address(four), Addresses::Hidden),
        "Address \u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}"
    );
}
