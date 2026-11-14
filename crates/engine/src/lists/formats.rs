use std::fmt;

use crate::json::JsonError;
use crate::location::GeoIpError;
use crate::message::Message;

mod addresses;
mod categories;
mod networks;
mod pages;
mod registry;

pub(crate) use addresses::{AddressFormat, After, addresses};
#[cfg(test)]
pub(crate) use categories::{Field, field};
pub(crate) use categories::{categories, kept_categories};
pub(crate) use networks::{hosting_networks, shares};
pub(crate) use pages::{checksum, link};
pub(crate) use registry::makers;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParseError {
    NotText(Message),
    NotJson { offset: usize },
    TooDeep { offset: usize, deepest: usize },
    GeoIp(GeoIpError),
    NoColumns { list: String, columns: String },
    NoColumn { list: String, column: String },
    NoAssignment { line: usize },
    NoAsNumber { line: usize },
    NoAsShare { line: usize },
    NoAddressBlock { line: usize },
    NotAnAddress(String),
    BlockTooWide { block: String, widest: u8 },
    NoChecksum,
    NoPageLink,
    NoPageFile { starts: String, ends: String },
    TwoPageFiles { first: String, second: String },
    NoRegistryRows,
}

impl From<JsonError> for ParseError {
    fn from(error: JsonError) -> Self {
        match error {
            JsonError::NotJson { offset } => Self::NotJson { offset },
            JsonError::TooDeep { offset, deepest } => Self::TooDeep { offset, deepest },
        }
    }
}

impl fmt::Display for ParseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotText(reason) => {
                write!(formatter, "the list isn't UTF-8 text: {}", reason.text())
            }
            Self::NotJson { offset } => write!(formatter, "not JSON at byte {offset}"),
            Self::TooDeep { offset, deepest } => write!(
                formatter,
                "nested deeper than {deepest} levels at byte {offset}"
            ),
            Self::GeoIp(GeoIpError::Unreadable(reason)) => write!(
                formatter,
                "the file isn't a GeoIP database: {}",
                reason.text()
            ),
            Self::GeoIp(GeoIpError::Loops) => {
                formatter.write_str("the file isn't a GeoIP database: its search tree loops")
            }
            Self::GeoIp(GeoIpError::BuiltInUnreadable) => formatter.write_str(
                "Sniffer can't read its own copy of a GeoIP database, so it can't tell a download's kind",
            ),
            Self::GeoIp(GeoIpError::WrongDatabase { found, expected }) => write!(
                formatter,
                "the database is {}, not {}",
                found.text(),
                expected.text()
            ),
            Self::NoColumns { list, columns } => {
                write!(formatter, "{list} has no {columns} columns")
            }
            Self::NoColumn { list, column } => {
                write!(formatter, "{list} has no {column} column")
            }
            Self::NoAssignment { line } => write!(formatter, "line {line} holds no assignment"),
            Self::NoAsNumber { line } => write!(formatter, "line {line} holds no AS number"),
            Self::NoAsShare { line } => {
                write!(formatter, "line {line} holds no AS number and share")
            }
            Self::NoAddressBlock { line } => {
                write!(formatter, "line {line} holds no address block")
            }
            Self::NotAnAddress(address) => {
                write!(formatter, "{address} is no IP address or block")
            }
            Self::BlockTooWide { block, widest } => {
                write!(formatter, "{block} is wider than a /{widest} block")
            }
            Self::NoChecksum => formatter.write_str("the checksum file holds no SHA-256"),
            Self::NoPageLink => formatter.write_str("the page link needs a start and an end"),
            Self::NoPageFile { starts, ends } => {
                write!(formatter, "the page names no {starts}…{ends} file")
            }
            Self::TwoPageFiles { first, second } => {
                write!(formatter, "the page names two files, {first} and {second}")
            }
            Self::NoRegistryRows => formatter.write_str(
                "the registry has no rows, no Address Block and Globally Reachable columns, or a row without them",
            ),
        }
    }
}

pub(crate) fn text(download: &[u8]) -> Result<&str, ParseError> {
    let text = str::from_utf8(download)
        .map_err(|error| ParseError::NotText(Message::new(error.to_string())))?;
    Ok(text.strip_prefix('\u{feff}').unwrap_or(text))
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::{
        AddressFormat, After, Field, ParseError, addresses, categories, checksum, field,
        hosting_networks, kept_categories, link, makers, shares, text,
    };
    use crate::json::DEEPEST_NESTING;
    use crate::json::Part::{Any, Each, Key};
    use crate::json::Step;
    use crate::lists::csv;
    use crate::lists::index::{Category, Share};
    use crate::location::{AsNumber, GeoIpError};
    use crate::message::Message;

    fn cuts(text: &str) -> impl Iterator<Item = &str> {
        text.char_indices()
            .map(move |(end, _)| text.get(..end).expect("a character boundary"))
    }

    const PIA: AddressFormat = AddressFormat::Json {
        paths: &[&[Key("regions"), Each, Key("servers"), Any, Each, Key("ip")]],
        after: After::Signature,
    };
    const AZURE: AddressFormat = AddressFormat::Json {
        paths: &[&[
            Key("values"),
            Each,
            Key("properties"),
            Key("addressPrefixes"),
            Each,
        ]],
        after: After::Nothing,
    };

    fn holds(format: &AddressFormat, download: &str, inside: [u8; 4], outside: [u8; 4]) -> usize {
        let blocks = addresses(format, download.as_bytes()).expect("the sample is a list");
        assert!(blocks.has_address(Ipv4Addr::from(inside)), "{inside:?}");
        assert!(!blocks.has_address(Ipv4Addr::from(outside)), "{outside:?}");
        blocks.records()
    }

    fn holds_ipv6(format: &AddressFormat, download: &str, inside: &str, outside: &str) -> usize {
        let blocks = addresses(format, download.as_bytes()).expect("the sample is a list");
        let inside: Ipv6Addr = inside.parse().expect("an IPv6 address");
        let outside: Ipv6Addr = outside.parse().expect("an IPv6 address");
        assert!(blocks.has_address(inside), "{inside}");
        assert!(!blocks.has_address(outside), "{outside}");
        blocks.records()
    }

    #[test]
    fn keeps_only_the_hosting_and_isp_networks_of_ipverse() {
        let networks = r#"[{"asn":1,"metadata":{"handle":"LVLT-1","category":"isp"},"stats":{"ipv4":{"prefixes":8}}},{"asn":2,"metadata":{"category":"education_research"}},{"metadata":{"category":"hosting"},"asn":4711},{"asn":4712,"metadata":{"category":null},"stats":null},{"asn":5,"metadata":{}}]"#;
        let categories = categories(networks.as_bytes()).expect("the sample is ipverse's list");
        assert_eq!(categories.records(), 2);
        assert_eq!(categories.of(&AsNumber(1)).copied(), Some(Category::Isp));
        assert_eq!(
            categories.of(&AsNumber(4711)).copied(),
            Some(Category::Hosting)
        );
        let kept = kept_categories(&categories);
        assert_eq!(
            String::from_utf8_lossy(&kept),
            r#"[{"asn":1,"metadata":{"category":"isp"}},{"asn":4711,"metadata":{"category":"hosting"}}]"#
        );
        assert_eq!(super::categories(&kept), Ok(categories));
        assert!(super::categories(b"[{\"asn\":1,").is_err());
        assert_eq!(
            super::categories(b"{\"asn\":1}").map(|kept| kept.records()),
            Ok(0)
        );
        assert_eq!(super::categories(b"7").map(|kept| kept.records()), Ok(0));
    }

    #[test]
    fn checks_the_members_of_ipverse_it_does_not_read() {
        let networks = r#"[{"asn":1,"metadata":{"description":"a \"b\" é","category":"isp","tags":[{"category":"hosting"}]},"stats":{"asn":9,"metadata":{"category":"hosting"}}},{"stats":[1,[2]]},7,{"metadata":{"category":"hosting"},"asn":2}]"#;
        let categories = categories(networks.as_bytes()).expect("the sample is ipverse's list");
        assert_eq!(categories.records(), 2);
        assert_eq!(categories.of(&AsNumber(1)).copied(), Some(Category::Isp));
        assert_eq!(
            categories.of(&AsNumber(2)).copied(),
            Some(Category::Hosting)
        );
        assert_eq!(
            super::categories(br#"[{"asn":1,"stats":{"a":}}]"#),
            Err(ParseError::NotJson { offset: 23 })
        );
        assert_eq!(
            super::categories(br#"[{"asn":1,"stats":"\ud800"}]"#),
            Err(ParseError::NotJson { offset: 19 })
        );
        let deeper = format!(
            "[{{\"stats\":{}{}}}]",
            "[".repeat(DEEPEST_NESTING),
            "]".repeat(DEEPEST_NESTING)
        );
        assert_eq!(
            super::categories(deeper.as_bytes()),
            Err(ParseError::TooDeep {
                offset: DEEPEST_NESTING + 8,
                deepest: DEEPEST_NESTING,
            })
        );
    }

    #[test]
    fn keeps_hosting_when_a_network_is_listed_under_both_categories() {
        let networks = r#"[{"asn":7,"metadata":{"category":"isp"}},{"asn":7,"metadata":{"category":"hosting"}},{"asn":8,"metadata":{"category":"hosting"}},{"asn":8,"metadata":{"category":"isp"}}]"#;
        let categories = categories(networks.as_bytes()).expect("the sample is ipverse's list");
        assert_eq!(categories.records(), 2);
        for network in [7, 8] {
            assert_eq!(
                categories.of(&AsNumber(network)).copied(),
                Some(Category::Hosting),
                "{network}"
            );
        }
    }

    #[test]
    fn names_the_field_a_network_element_carries() {
        assert_eq!(
            field(&[Step::Index(3), Step::Key("asn".into())]),
            Some((3, Field::Network))
        );
        assert_eq!(
            field(&[
                Step::Index(3),
                Step::Key("metadata".into()),
                Step::Key("category".into())
            ]),
            Some((3, Field::Category))
        );
        assert_eq!(
            field(&[
                Step::Index(3),
                Step::Key("stats".into()),
                Step::Key("ipv4".into())
            ]),
            Some((3, Field::Other))
        );
        assert_eq!(field(&[Step::Key("asn".into())]), None);
        assert_eq!(field(&[]), None);
    }

    #[test]
    fn review_refuses_a_line_list_cut_inside_its_last_prefix() {
        let whole = "173.245.48.0/20\n103.21.244.0/22\n103.22.200.0/22\n103.31.4.0/22\n141.101.64.0/18\n108.162.192.0/18\n190.93.240.0/20\n188.114.96.0/20\n197.234.240.0/22\n198.41.128.0/17\n162.158.0.0/15\n104.16.0.0/13\n104.24.0.0/14\n172.64.0.0/13\n131.0.72.0/22";
        let cut = whole.get(..whole.len() - 1).expect("one byte less");
        assert_eq!(cut.lines().last(), Some("131.0.72.0/2"));
        let outside = Ipv4Addr::new(190, 1, 2, 3);
        assert!(
            !addresses(&AddressFormat::Lines, whole.as_bytes())
                .expect("the list")
                .has_address(outside)
        );
        assert!(
            !addresses(&AddressFormat::Lines, cut.as_bytes())
                .is_ok_and(|blocks| blocks.has_address(outside)),
            "a list one byte short puts 190.1.2.3 on Cloudflare's list"
        );
    }

    #[test]
    fn refuses_a_block_wider_than_a_registrys_widest_allocation() {
        for (block, widest) in [("0.0.0.0/0", 8), ("::/0", 12)] {
            let lists = [
                (&AddressFormat::Lines, block.to_owned()),
                (&AddressFormat::Geofeed, format!("{block},US")),
                (
                    &AZURE,
                    format!(r#"{{"values":[{{"properties":{{"addressPrefixes":["{block}"]}}}}]}}"#),
                ),
            ];
            for (format, list) in lists {
                assert_eq!(
                    addresses(format, list.as_bytes()),
                    Err(ParseError::BlockTooWide {
                        block: block.to_owned(),
                        widest,
                    }),
                    "{list}"
                );
            }
        }
    }

    #[test]
    fn keeps_a_block_as_wide_as_a_registrys_widest_allocation() {
        let list = "10.0.0.0/8\n2400::/12";
        let blocks = addresses(&AddressFormat::Lines, list.as_bytes()).expect("the widest blocks");
        assert_eq!(blocks.records(), 2);
        for (block, widest) in [("10.0.0.0/7", 8), ("2400::/11", 12)] {
            assert_eq!(
                addresses(&AddressFormat::Lines, block.as_bytes()),
                Err(ParseError::BlockTooWide {
                    block: block.to_owned(),
                    widest,
                }),
                "{block}"
            );
        }
    }

    #[test]
    fn reads_brianhamas_hosting_networks() {
        let list =
            b"ASN,Entity\n1442,\"Surehosting Internet Solutions, Inc.\"\n3223,\"Voxility, Ro\"\n\n";
        let networks = hosting_networks(list).expect("the sample is brianhama's list");
        assert!(networks.of(&AsNumber(1442)).is_some() && networks.of(&AsNumber(3223)).is_some());
        assert_eq!(networks.records(), 2);
        assert_eq!(
            hosting_networks(b"Entity,ASN\n"),
            Err(ParseError::NoColumn {
                list: "the list".to_owned(),
                column: "ASN".to_owned(),
            })
        );
        for row in ["AS12,x", "+12,x", ",x"] {
            let list = format!("ASN,Entity\n{row}\n");
            assert_eq!(
                hosting_networks(list.as_bytes()),
                Err(ParseError::NoAsNumber { line: 2 }),
                "{row}"
            );
        }
    }

    #[test]
    fn keeps_each_networks_highest_share_of_a_country() {
        let report = b"\"#Report of estimated users per AS - Date: 02/11/2026, Window: 60 days\"\n#Rank,AS,\"AS Name\",CC,\"Users (est.)\",\"% of Country\",\"% of Internet\",\"Samples\"\n1,\"AS55836\",\"RELIANCEJIO-IN - Reliance Jio Infocomm Limited\",\"IN\",286831114,48.56,6.8735,79228981\n9,\"AS24940\",\"HETZNER-AS, DE\",\"FI\",80000,1.46,0.01,100\n10,\"AS24940\",\"HETZNER \xe9\",\"DE\",80000,0.07,0.01,100\n";
        let shares = shares(report).expect("the sample is APNIC's report");
        assert_eq!(shares.of(&AsNumber(55_836)).copied(), Some(Share::of(4856)));
        assert_eq!(shares.of(&AsNumber(24_940)).copied(), Some(Share::of(146)));
        assert!(super::shares(b"AS,CC\n").is_err());
        for network in ["\"55836\"", "AS+12", "AS"] {
            let report = format!("AS,% of Country\n{network},1.00\n");
            assert_eq!(
                super::shares(report.as_bytes()),
                Err(ParseError::NoAsShare { line: 2 }),
                "{network}"
            );
        }
        for share in ["-1.00", "1.", ".5", "", "1e2", "42949672960.00"] {
            let row = format!("AS,% of Country\nAS1,{share}\n");
            assert!(super::shares(row.as_bytes()).is_err(), "{share}");
        }
        let too_whole = format!("AS,% of Country\nAS1,{}.00\n", u32::MAX / 100 + 1);
        assert!(super::shares(too_whole.as_bytes()).is_err(), "{too_whole}");
        let whole = super::shares(b"AS,% of Country\nAS1,3\nAS2,0.5\n").expect("a report");
        assert_eq!(
            (
                whole.of(&AsNumber(1)).copied(),
                whole.of(&AsNumber(2)).copied()
            ),
            (Some(Share::of(300)), Some(Share::of(50)))
        );
    }

    #[test]
    fn rounds_a_share_with_more_decimals_than_it_keeps() {
        let report = b"AS,% of Country\nAS1,1.234\nAS2,1.235\nAS3,0.999\nAS4,48.5678\n";
        let shares = shares(report).expect("a report with finer decimals");
        assert_eq!(shares.of(&AsNumber(1)).copied(), Some(Share::of(123)));
        assert_eq!(shares.of(&AsNumber(2)).copied(), Some(Share::of(124)));
        assert_eq!(shares.of(&AsNumber(3)).copied(), Some(Share::of(100)));
        assert_eq!(shares.of(&AsNumber(4)).copied(), Some(Share::of(4857)));
    }

    #[test]
    fn refuses_each_way_a_share_can_overflow_a_u32() {
        for share in ["4294967296.00", "42949673.00", "42949672.96"] {
            let report = format!("AS,% of Country\nAS1,{share}\n");
            assert_eq!(
                shares(report.as_bytes()),
                Err(ParseError::NoAsShare { line: 2 }),
                "{share}"
            );
        }
        let largest = shares(b"AS,% of Country\nAS1,42949672.95\n").expect("the largest share");
        assert_eq!(largest.of(&AsNumber(1)).copied(), Some(Share::of(u32::MAX)));
    }

    #[test]
    fn names_the_maker_of_each_assignment() {
        let registry = b"Registry,Assignment,Organization Name,Organization Address\r\nMA-L,286FB9,\"Nokia Shanghai Bell Co., Ltd.\",\"No.388 Ning Qiao Road,Jin Qiao Pudong Shanghai Shanghai   CN 201206 \"\r\nMA-L,E80AB9,\"Cisco Systems, Inc\",80 West Tasman Drive San Jose CA US 94568 \r\nMA-L,ACDE48,\"The \"\"Quoted\"\" Maker\",Somewhere\r\n";
        let makers = makers(registry).expect("the sample is IEEE's registry");
        assert_eq!(
            makers.of(&[0x28, 0x6F, 0xB9]).map(|maker| &**maker),
            Some("Nokia Shanghai Bell Co., Ltd.")
        );
        assert_eq!(
            makers.of(&[0xE8, 0x0A, 0xB9]).map(|maker| &**maker),
            Some("Cisco Systems, Inc")
        );
        assert_eq!(
            makers.of(&[0xAC, 0xDE, 0x48]).map(|maker| &**maker),
            Some("The \"Quoted\" Maker")
        );
        assert_eq!(makers.records(), 3);
        assert!(super::makers(b"Registry,Assignment\n").is_err());
        assert_eq!(
            super::makers(b"Registry,Assignment,Organization Name\nMA-L,28-6F-B9,Nokia\n"),
            Err(ParseError::NoAssignment { line: 2 })
        );
    }

    #[test]
    fn reads_a_maker_whose_address_spans_lines() {
        let registry = b"Registry,Assignment,Organization Name,Organization Address\r\nMA-L,001122,\"Split, Inc.\",\"First line\r\nSecond line\"\r\n";
        let makers = makers(registry).expect("a registry with a quoted line break");
        assert_eq!(
            makers.of(&[0x00, 0x11, 0x22]).map(|maker| &**maker),
            Some("Split, Inc.")
        );
        assert_eq!(makers.records(), 1);
    }

    #[test]
    fn finds_the_one_file_a_page_names() {
        let file = "https://download.microsoft.com/download/ServiceTags_Public_20261102.json";
        let page = format!(
            "{{\"url\":\"{file}\"}}<a href=\"https://download.microsoft.com/setup.zip\"></a><a href=\"{file}\">"
        );
        let starts = "https://download.microsoft.com/";
        assert_eq!(link(&page, starts, ".json"), Ok(file));
        assert_eq!(link(&format!("see {file}"), starts, ".json"), Ok(file));
        assert!(link("<html></html>", starts, ".json").is_err());
        for separator in ["\" \"", ",", "\n"] {
            let two = format!("{file}{separator}https://download.microsoft.com/other.json");
            assert!(link(&two, starts, ".json").is_err(), "{separator:?}");
        }
    }

    #[test]
    fn refuses_a_link_search_with_an_empty_start_or_end() {
        let file = "https://download.microsoft.com/download/ServiceTags_Public_20261102.json";
        assert_eq!(
            link(file, "https://download.microsoft.com/", ""),
            Err(ParseError::NoPageLink)
        );
        assert_eq!(link(file, "", ".json"), Err(ParseError::NoPageLink));
    }

    #[test]
    fn reads_a_published_sha256() {
        let digest = "9eaee397bad5d2b3aac15bd3b9699d4d412a907ff30e259b1c50ed0b86c94acc";
        let published =
            checksum(format!("{digest}  origin-asn.mmdb\n").as_bytes()).expect("a checksum file");
        assert_eq!(published.first(), Some(&0x9e));
        assert_eq!(published.last(), Some(&0xcc));
        for text in ["", "9eaee397", &digest.replace('9', "g"), "\u{feff}"] {
            assert!(checksum(text.as_bytes()).is_err(), "{text}");
        }
    }

    #[test]
    fn reads_the_addresses_at_a_json_lists_paths() {
        let servers = "{\"groups\":{\"wg\":[{\"name\":\"wireguard\",\"ports\":[1337]}]},\"regions\":[{\"id\":\"us_new_york_city\",\"servers\":{\"ikev2\":[{\"ip\":\"158.173.25.39\",\"cn\":\"newyork433\"}],\"wg\":[{\"ip\":\"158.173.25.24\",\"cn\":\"newyork434\"}]}}]}\n\nZXdPoNfGmU\ntVwA4DdfWH4/N54iWHwaubEEIk5qiIQ+LSnkMQQgRyy94upupARIH0staNWp\n";
        assert_eq!(
            holds(&PIA, servers, [158, 173, 25, 24], [158, 173, 25, 25]),
            2
        );
        let tags = r#"{"changeNumber":425,"values":[{"name":"ActionGroup","properties":{"addressPrefixes":["4.145.74.52/30","2603:1000:4::40/122","4.149.254.68/30"]}}]}"#;
        assert_eq!(holds(&AZURE, tags, [4, 145, 74, 55], [4, 145, 74, 56]), 3);
        assert_eq!(
            holds_ipv6(&AZURE, tags, "2603:1000:4::41", "2603:1000:4::80"),
            3
        );
    }

    #[test]
    fn reads_a_pia_shaped_feed_with_an_object_off_its_path() {
        let pia = r#"{"regions":[{"servers":{"wg":[{"ip":"158.173.25.24","meta":{"cn":"newyork434"}}]}}]}"#;
        assert_eq!(holds(&PIA, pia, [158, 173, 25, 24], [158, 173, 25, 25]), 1);
    }

    #[test]
    fn stops_a_wall_of_brackets_at_the_depth_bound() {
        let brackets = "[".repeat(100_000);
        assert_eq!(
            addresses(&PIA, brackets.as_bytes()),
            Err(ParseError::TooDeep {
                offset: DEEPEST_NESTING,
                deepest: DEEPEST_NESTING,
            })
        );
    }

    #[test]
    fn reads_the_block_that_starts_each_geofeed_line_of_either_family() {
        let feed = "# <pre>\n# VPN by Google Geofeed\n136.23.48.0/25,US,US-NY,New York City,\r\n2606:40:2950::/54,US,,,\n\n  9.161.65.0/24 ,CA,CA-NU,Hope Bay,\n# </pre>\n";
        assert_eq!(
            holds(
                &AddressFormat::Geofeed,
                feed,
                [136, 23, 48, 127],
                [136, 23, 48, 128]
            ),
            3
        );
        assert_eq!(
            holds_ipv6(
                &AddressFormat::Geofeed,
                feed,
                "2606:40:2950::1",
                "2606:40:2951::1"
            ),
            3
        );
    }

    #[test]
    fn reads_one_block_a_line_of_either_family() {
        let ranges = "\u{feff}173.245.48.0/20\n2400:cb00::/32\n103.21.244.0/22";
        assert_eq!(
            holds(
                &AddressFormat::Lines,
                ranges,
                [173, 245, 63, 255],
                [173, 245, 64, 0]
            ),
            3
        );
        assert_eq!(
            holds_ipv6(
                &AddressFormat::Lines,
                ranges,
                "2400:cb00::1",
                "2400:cb01::1"
            ),
            3
        );
    }

    #[test]
    fn holds_a_built_in_block_of_either_family() {
        let warp = AddressFormat::Fixed(&["104.28.0.0/14", "2a04:4e40::/32"]);
        assert_eq!(holds(&warp, "", [104, 31, 255, 255], [104, 32, 0, 0]), 2);
        assert_eq!(holds_ipv6(&warp, "", "2a04:4e40::1", "2a04:4e41::1"), 2);
    }

    #[test]
    fn refuses_a_built_in_block_that_is_no_ip_block() {
        let broken = AddressFormat::Fixed(&["104.28.0.0/14", "ten"]);
        assert_eq!(
            addresses(&broken, b""),
            Err(ParseError::NotAnAddress("ten".to_owned()))
        );
    }

    #[test]
    fn refuses_a_list_with_a_record_that_is_no_ip_block() {
        for (format, list, line) in [
            (&AddressFormat::Lines, "10.0.0.0/8\n<html>\n", 2),
            (&AddressFormat::Lines, "error code: 1015", 1),
            (&AddressFormat::Lines, "10.0.0.0/8,US", 1),
            (&AddressFormat::Lines, "2400:cb00::/129", 1),
            (
                &AddressFormat::Geofeed,
                "43.224.32.0/22,JP,JP-13,Shinagawa-ku,142-0002\n45.32.0.0/2",
                2,
            ),
            (&AddressFormat::Geofeed, "error code: 1015", 1),
            (
                &AddressFormat::Geofeed,
                "45.32.0.0/21,US\nhttp://example.com/,US",
                2,
            ),
        ] {
            assert_eq!(
                addresses(format, list.as_bytes()),
                Err(ParseError::NoAddressBlock { line }),
                "{list}"
            );
        }
        for prefix in ["4.145.74/30", "http://example.com/"] {
            let tags =
                format!(r#"{{"values":[{{"properties":{{"addressPrefixes":["{prefix}"]}}}}]}}"#);
            assert_eq!(
                addresses(&AZURE, tags.as_bytes()),
                Err(ParseError::NotAnAddress(prefix.to_owned()))
            );
        }
        assert_eq!(
            addresses(&PIA, b"<html></html>"),
            Err(ParseError::NotJson { offset: 0 })
        );
        assert!(text(b"10.0.0.0/8\xff").is_err());
    }

    #[test]
    fn says_each_parse_failure_in_a_sentence() {
        let failures = [
            (
                ParseError::NotText(Message::new("invalid utf-8")),
                "the list isn't UTF-8 text: invalid utf-8",
            ),
            (ParseError::NotJson { offset: 0 }, "not JSON at byte 0"),
            (
                ParseError::TooDeep {
                    offset: 72,
                    deepest: 64,
                },
                "nested deeper than 64 levels at byte 72",
            ),
            (
                ParseError::GeoIp(GeoIpError::Unreadable(Message::new("not a database"))),
                "the file isn't a GeoIP database: not a database",
            ),
            (
                ParseError::GeoIp(GeoIpError::Loops),
                "the file isn't a GeoIP database: its search tree loops",
            ),
            (
                ParseError::GeoIp(GeoIpError::BuiltInUnreadable),
                "Sniffer can't read its own copy of a GeoIP database, so it can't tell a download's kind",
            ),
            (
                ParseError::GeoIp(GeoIpError::WrongDatabase {
                    found: Message::new("DBIP-City-Lite"),
                    expected: Message::new("GeoIP2-Country"),
                }),
                "the database is DBIP-City-Lite, not GeoIP2-Country",
            ),
            (
                ParseError::NoColumns {
                    list: "the registry".to_owned(),
                    columns: "Assignment and Organization Name".to_owned(),
                },
                "the registry has no Assignment and Organization Name columns",
            ),
            (
                ParseError::NoColumn {
                    list: "the list".to_owned(),
                    column: "ASN".to_owned(),
                },
                "the list has no ASN column",
            ),
            (
                ParseError::NoAssignment { line: 2 },
                "line 2 holds no assignment",
            ),
            (
                ParseError::NoAsNumber { line: 2 },
                "line 2 holds no AS number",
            ),
            (
                ParseError::NoAsShare { line: 2 },
                "line 2 holds no AS number and share",
            ),
            (
                ParseError::NoAddressBlock { line: 2 },
                "line 2 holds no address block",
            ),
            (
                ParseError::NotAnAddress("x".to_owned()),
                "x is no IP address or block",
            ),
            (
                ParseError::BlockTooWide {
                    block: "0.0.0.0/0".to_owned(),
                    widest: 8,
                },
                "0.0.0.0/0 is wider than a /8 block",
            ),
            (ParseError::NoChecksum, "the checksum file holds no SHA-256"),
            (
                ParseError::NoPageLink,
                "the page link needs a start and an end",
            ),
            (
                ParseError::NoPageFile {
                    starts: "a".to_owned(),
                    ends: "b".to_owned(),
                },
                "the page names no a…b file",
            ),
            (
                ParseError::TwoPageFiles {
                    first: "a".to_owned(),
                    second: "b".to_owned(),
                },
                "the page names two files, a and b",
            ),
            (
                ParseError::NoRegistryRows,
                "the registry has no rows, no Address Block and Globally Reachable columns, or a row without them",
            ),
        ];
        for (failure, words) in failures {
            assert_eq!(failure.to_string(), words);
        }
    }

    #[test]
    fn reads_every_cut_of_a_real_registry_excerpt() {
        let registry = "Registry,Assignment,Organization Name,Organization Address\nMA-L,286FB9,\"Nokia Shanghai Bell Co., Ltd.\",\"No.388 Ning Qiao Road,Jin Qiao Pudong Shanghai Shanghai   CN 201206 \"\nMA-L,E80AB9,\"Cisco Systems, Inc\",80 West Tasman Drive San Jose CA US 94568 \n";
        let whole: Vec<_> = csv::records(registry).collect();
        for cut in cuts(registry) {
            let mut read = 0;
            for (record, expected) in csv::records(cut).zip(&whole) {
                assert_eq!(record.line, expected.line, "{cut:?}");
                assert!(record.fields.len() <= expected.fields.len(), "{cut:?}");
                for (field, expected) in record.fields.iter().zip(&expected.fields) {
                    assert!(expected.starts_with(field), "{cut:?}");
                }
                read += 1;
            }
            assert!(read <= whole.len(), "{cut:?}");
        }
    }

    #[test]
    fn reads_every_cut_of_a_real_geofeed_excerpt() {
        let feed = "# <pre>\n136.23.48.0/25,US,US-NY,New York City,\n2606:40:2950::/54,US,,,\n  9.161.65.0/24 ,CA,CA-NU,Hope Bay,\n# </pre>\n";
        let whole = addresses(&AddressFormat::Geofeed, feed.as_bytes()).expect("a geofeed");
        assert_eq!(whole.records(), 3);
        for cut in cuts(feed) {
            if let Ok(found) = addresses(&AddressFormat::Geofeed, cut.as_bytes()) {
                assert!(found.records() <= whole.records(), "{cut:?}");
            }
        }
    }

    #[test]
    fn reads_every_cut_of_a_real_page_excerpt() {
        let file = "https://download.microsoft.com/download/ServiceTags_Public_20261102.json";
        let page = format!(
            "{{\"url\":\"{file}\"}}<a href=\"https://download.microsoft.com/setup.zip\"></a>"
        );
        let starts = "https://download.microsoft.com/";
        assert_eq!(link(&page, starts, ".json"), Ok(file));
        for cut in cuts(&page) {
            if let Ok(found) = link(cut, starts, ".json") {
                assert_eq!(found, file, "{cut:?}");
            }
        }
    }

    #[test]
    fn reads_every_cut_of_a_real_checksum_excerpt() {
        let digest = "9eaee397bad5d2b3aac15bd3b9699d4d412a907ff30e259b1c50ed0b86c94acc";
        let published = format!("{digest}  origin-asn.mmdb\n");
        let whole = checksum(published.as_bytes()).expect("a checksum");
        for cut in cuts(&published) {
            if let Ok(found) = checksum(cut.as_bytes()) {
                assert_eq!(found, whole, "{cut:?}");
            }
        }
    }
}
