use std::fmt::Write;
use std::str;

use super::AS_PREFIX;
use super::SHA_256_BYTES;
use super::catalogue::deepest_path;
use super::csv::records;
use super::index::{Blocks, Categories, Category, Makers, Networks, Shares};
use crate::block::IpRange;
use crate::json::{Part, Scalar, Step, texts_at, visit};
use crate::location::AsNumber;

const HEX_DIGITS_PER_BYTE: usize = 2;
const SHA_256_HEX_DIGITS: usize = SHA_256_BYTES * HEX_DIGITS_PER_BYTE;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ParseError(pub(crate) String);

pub(crate) enum AddressFormat<'list> {
    Json {
        paths: &'list [&'list [Part<'list>]],
        after: After,
    },
    Geofeed,
    Lines,
    Fixed(&'list [&'list str]),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum After {
    Nothing,
    Signature,
}

pub(crate) fn text(download: &[u8]) -> Result<&str, ParseError> {
    let text = str::from_utf8(download)
        .map_err(|error| ParseError(format!("the list isn't UTF-8 text: {error}")))?;
    Ok(text.strip_prefix('\u{feff}').unwrap_or(text))
}

pub(crate) fn addresses(format: &AddressFormat<'_>, download: &[u8]) -> Result<Blocks, ParseError> {
    let ranges = match format {
        AddressFormat::Json { paths, after } => {
            let text = text(download)?;
            let document = match after {
                After::Nothing => text,
                After::Signature => text
                    .split_once("\n\n")
                    .map_or(text, |(document, _)| document),
            };
            texts_at(document, deepest_path(), paths)
                .map_err(|error| ParseError(error.to_string()))?
                .iter()
                .map(|address| {
                    IpRange::try_from(address.as_ref())
                        .map_err(|_| ParseError(format!("{address} is no IP address or block")))
                })
                .collect::<Result<Vec<_>, _>>()?
        }
        AddressFormat::Geofeed => lines(text(download)?, |line| {
            line.split_once(',').map(|(block, _)| block.trim())
        })?,
        AddressFormat::Lines => lines(text(download)?, Some)?,
        AddressFormat::Fixed(blocks) => blocks
            .iter()
            .filter_map(|block| IpRange::try_from(*block).ok())
            .collect(),
    };
    Ok(Blocks::new(ranges))
}

fn lines<'text>(
    text: &'text str,
    block: impl Fn(&'text str) -> Option<&'text str>,
) -> Result<Vec<IpRange>, ParseError> {
    let mut found = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let refusal = || ParseError(format!("line {} holds no address block", index + 1));
        let block = block(line).ok_or_else(refusal)?;
        found.push(IpRange::try_from(block).map_err(|_| refusal())?);
    }
    Ok(found)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Field {
    Network,
    Category,
    Other,
}

fn field(path: &[Step<'_>]) -> Option<(usize, Field)> {
    match path {
        [Step::Index(element), Step::Key(key)] if key == "asn" => Some((*element, Field::Network)),
        [Step::Index(element), Step::Key(metadata), Step::Key(key)]
            if metadata == "metadata" && key == "category" =>
        {
            Some((*element, Field::Category))
        }
        [Step::Index(element), ..] => Some((*element, Field::Other)),
        _ => None,
    }
}

pub(crate) fn categories(download: &[u8]) -> Result<Categories, ParseError> {
    let mut found = Vec::new();
    let mut entry: Option<(usize, Option<AsNumber>, Option<Category>)> = None;
    visit(text(download)?, deepest_path(), &mut |path, scalar| {
        let Some((element, field)) = field(path) else {
            return;
        };
        if entry.is_some_and(|(current, _, _)| current != element) {
            found.extend(complete(entry.take()));
        }
        let (_, network, category) = entry.get_or_insert((element, None, None));
        match (field, scalar) {
            (Field::Network, Scalar::Number(number)) => {
                *network = number.parse().ok().map(AsNumber);
            }
            (Field::Category, Scalar::Text(name)) if name == "hosting" => {
                *category = Some(Category::Hosting);
            }
            (Field::Category, Scalar::Text(name)) if name == "isp" => {
                *category = Some(Category::Isp);
            }
            (Field::Network | Field::Category | Field::Other, _) => {}
        }
    })
    .map_err(|error| ParseError(error.to_string()))?;
    found.extend(complete(entry));
    Ok(Categories::keeping_the_first(found))
}

fn complete(
    entry: Option<(usize, Option<AsNumber>, Option<Category>)>,
) -> Option<(AsNumber, Category)> {
    let (_, network, category) = entry?;
    network.zip(category)
}

pub(crate) fn kept_categories(categories: &Categories) -> Vec<u8> {
    let mut kept = String::from("[");
    for (index, (network, category)) in categories.iter().enumerate() {
        let separator = if index == 0 { "" } else { "," };
        let name = match category {
            Category::Hosting => "hosting",
            Category::Isp => "isp",
        };
        let _ = write!(
            kept,
            "{separator}{{\"asn\":{},\"metadata\":{{\"category\":\"{name}\"}}}}",
            network.number()
        );
    }
    kept.push(']');
    kept.into_bytes()
}

pub(crate) fn hosting_networks(download: &[u8]) -> Result<Networks, ParseError> {
    let mut rows = records(text(download)?);
    if rows
        .next()
        .is_none_or(|header| header.fields.first().map(String::as_str) != Some("ASN"))
    {
        return Err(ParseError("the list has no ASN column".to_owned()));
    }
    rows.filter(|row| !row.is_blank())
        .map(|row| {
            row.fields
                .first()
                .and_then(|network| network_number(network.trim()))
                .map(|network| (network, ()))
                .ok_or_else(|| ParseError(format!("line {} holds no AS number", row.line)))
        })
        .collect::<Result<Vec<_>, _>>()
        .map(Networks::keeping_the_first)
}

pub(crate) fn shares(download: &[u8]) -> Result<Shares, ParseError> {
    let report = String::from_utf8_lossy(download);
    let mut rows = records(&report);
    let (network_column, share_column) = rows
        .by_ref()
        .find_map(|row| {
            let header = row.fields;
            Some((
                header.iter().position(|name| name == "AS")?,
                header.iter().position(|name| name == "% of Country")?,
            ))
        })
        .ok_or_else(|| ParseError("the report has no AS and % of Country columns".to_owned()))?;
    rows.filter(|row| !row.is_blank())
        .map(|row| {
            row.fields
                .get(network_column)
                .and_then(|network| network_number(network.strip_prefix(AS_PREFIX)?))
                .zip(
                    row.fields
                        .get(share_column)
                        .and_then(|share| hundredths(share)),
                )
                .ok_or_else(|| {
                    ParseError(format!("line {} holds no AS number and share", row.line))
                })
        })
        .collect::<Result<Vec<_>, _>>()
        .map(Shares::keeping_the_highest)
}

fn network_number(digits: &str) -> Option<AsNumber> {
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok().map(AsNumber)
}

fn hundredths(share: &str) -> Option<u32> {
    let (whole, fraction) = share.split_once('.').unwrap_or((share, "0"));
    let is_digits =
        |digits: &str| !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit());
    if !(is_digits(whole) && is_digits(fraction) && fraction.len() <= 2) {
        return None;
    }
    let fraction: u32 = format!("{fraction:0<2}").parse().ok()?;
    whole
        .parse::<u32>()
        .ok()?
        .checked_mul(100)?
        .checked_add(fraction)
}

pub(crate) fn makers(download: &[u8]) -> Result<Makers, ParseError> {
    let registry = String::from_utf8_lossy(download);
    let mut rows = records(&registry);
    let header = rows.next().map(|row| row.fields).unwrap_or_default();
    let column = |name: &str| header.iter().position(|field| field == name);
    let (assignment, organization) = column("Assignment")
        .zip(column("Organization Name"))
        .ok_or_else(|| {
            ParseError("the registry has no Assignment and Organization Name columns".to_owned())
        })?;
    rows.filter(|row| !row.is_blank())
        .map(|row| {
            row.fields
                .get(assignment)
                .and_then(|digits| prefix(digits))
                .zip(
                    row.fields
                        .get(organization)
                        .map(|maker| maker.trim().into()),
                )
                .ok_or_else(|| ParseError(format!("line {} holds no assignment", row.line)))
        })
        .collect::<Result<Vec<_>, _>>()
        .map(Makers::keeping_the_first)
}

fn prefix(digits: &str) -> Option<[u8; 3]> {
    if digits.len() != 6 || !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let [_, first, second, third] = u32::from_str_radix(digits, 16).ok()?.to_be_bytes();
    Some([first, second, third])
}

pub(crate) fn link<'page>(
    page: &'page str,
    starts: &str,
    ends: &str,
) -> Result<&'page str, ParseError> {
    let mut found: Option<&str> = None;
    let mut rest = page;
    while let Some(start) = rest.find(starts) {
        let tail = rest.get(start..).unwrap_or_default();
        let end = tail
            .get(starts.len()..)
            .and_then(|path| {
                path.find(|character: char| {
                    !(character.is_ascii_alphanumeric()
                        || matches!(character, '/' | '_' | '.' | '-'))
                })
            })
            .map_or(tail.len(), |path_end| starts.len() + path_end);
        let candidate = tail.get(..end).unwrap_or_default();
        if candidate.ends_with(ends) {
            if found.is_some_and(|known| known != candidate) {
                return Err(ParseError(format!(
                    "the page names two files, {} and {candidate}",
                    found.unwrap_or_default()
                )));
            }
            found = Some(candidate);
        }
        rest = tail.get(end..).unwrap_or_default();
    }
    found.ok_or_else(|| ParseError(format!("the page names no {starts}…{ends} file")))
}

pub(crate) fn checksum(download: &[u8]) -> Result<[u8; SHA_256_BYTES], ParseError> {
    let refusal = || ParseError("the checksum file holds no SHA-256".to_owned());
    let digits = text(download)?
        .split_whitespace()
        .next()
        .ok_or_else(refusal)?;
    if digits.len() != SHA_256_HEX_DIGITS || !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(refusal());
    }
    let mut digest = [0; SHA_256_BYTES];
    for (index, byte) in digest.iter_mut().enumerate() {
        *byte = digits
            .get(index * HEX_DIGITS_PER_BYTE..(index + 1) * HEX_DIGITS_PER_BYTE)
            .and_then(|pair| u8::from_str_radix(pair, 16).ok())
            .ok_or_else(refusal)?;
    }
    Ok(digest)
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::{
        AddressFormat, After, Field, ParseError, addresses, categories, checksum, field,
        hosting_networks, kept_categories, link, makers, shares, text,
    };
    use crate::json::Part::{Any, Each, Key};
    use crate::json::Step;
    use crate::lists::index::Category;
    use crate::location::AsNumber;

    const PIA: AddressFormat<'_> = AddressFormat::Json {
        paths: &[&[Key("regions"), Each, Key("servers"), Any, Each, Key("ip")]],
        after: After::Signature,
    };
    const AZURE: AddressFormat<'_> = AddressFormat::Json {
        paths: &[&[
            Key("values"),
            Each,
            Key("properties"),
            Key("addressPrefixes"),
            Each,
        ]],
        after: After::Nothing,
    };

    fn holds(
        format: &AddressFormat<'_>,
        download: &str,
        inside: [u8; 4],
        outside: [u8; 4],
    ) -> usize {
        let blocks = addresses(format, download.as_bytes()).expect("the sample is a list");
        assert!(blocks.contains(Ipv4Addr::from(inside)), "{inside:?}");
        assert!(!blocks.contains(Ipv4Addr::from(outside)), "{outside:?}");
        blocks.records()
    }

    fn holds_ipv6(
        format: &AddressFormat<'_>,
        download: &str,
        inside: &str,
        outside: &str,
    ) -> usize {
        let blocks = addresses(format, download.as_bytes()).expect("the sample is a list");
        let inside: Ipv6Addr = inside.parse().expect("an IPv6 address");
        let outside: Ipv6Addr = outside.parse().expect("an IPv6 address");
        assert!(blocks.contains(inside), "{inside}");
        assert!(!blocks.contains(outside), "{outside}");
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
    fn reads_brianhamas_hosting_networks() {
        let list =
            b"ASN,Entity\n1442,\"Surehosting Internet Solutions, Inc.\"\n3223,\"Voxility, Ro\"\n\n";
        let networks = hosting_networks(list).expect("the sample is brianhama's list");
        assert!(networks.of(&AsNumber(1442)).is_some() && networks.of(&AsNumber(3223)).is_some());
        assert_eq!(networks.records(), 2);
        assert_eq!(
            hosting_networks(b"Entity,ASN\n"),
            Err(ParseError("the list has no ASN column".to_owned()))
        );
        for row in ["AS12,x", "+12,x", ",x"] {
            let list = format!("ASN,Entity\n{row}\n");
            assert_eq!(
                hosting_networks(list.as_bytes()),
                Err(ParseError("line 2 holds no AS number".to_owned())),
                "{row}"
            );
        }
    }

    #[test]
    fn keeps_each_networks_highest_share_of_a_country() {
        let report = b"\"#Report of estimated users per AS - Date: 02/11/2026, Window: 60 days\"\n#Rank,AS,\"AS Name\",CC,\"Users (est.)\",\"% of Country\",\"% of Internet\",\"Samples\"\n1,\"AS55836\",\"RELIANCEJIO-IN - Reliance Jio Infocomm Limited\",\"IN\",286831114,48.56,6.8735,79228981\n9,\"AS24940\",\"HETZNER-AS, DE\",\"FI\",80000,1.46,0.01,100\n10,\"AS24940\",\"HETZNER \xe9\",\"DE\",80000,0.07,0.01,100\n";
        let shares = shares(report).expect("the sample is APNIC's report");
        assert_eq!(shares.of(&AsNumber(55_836)).copied(), Some(4856));
        assert_eq!(shares.of(&AsNumber(24_940)).copied(), Some(146));
        assert!(super::shares(b"AS,CC\n").is_err());
        for network in ["\"55836\"", "AS+12", "AS"] {
            let report = format!("AS,% of Country\n{network},1.00\n");
            assert_eq!(
                super::shares(report.as_bytes()),
                Err(ParseError("line 2 holds no AS number and share".to_owned())),
                "{network}"
            );
        }
        for share in ["1.234", "-1.00", "1.", ".5", "", "1e2", "42949672960.00"] {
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
            (Some(300), Some(50))
        );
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
            Err(ParseError("line 2 holds no assignment".to_owned()))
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
    fn refuses_a_feed_nested_past_the_catalogues_deepest_path() {
        let allowed = r#"{"regions":[{"servers":{"wg":[{"ip":"158.173.25.24"}]}}]}"#;
        assert_eq!(
            holds(&PIA, allowed, [158, 173, 25, 24], [158, 173, 25, 25]),
            1
        );
        let deeper = r#"{"regions":[{"servers":{"wg":[{"meta":{"ip":"158.173.25.24"}}]}}]}"#;
        let deepest = super::deepest_path();
        assert_eq!(
            addresses(&PIA, deeper.as_bytes()),
            Err(ParseError(format!(
                "nested deeper than {deepest} levels at byte 38"
            )))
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
                Err(ParseError(format!("line {line} holds no address block"))),
                "{list}"
            );
        }
        for prefix in ["4.145.74/30", "http://example.com/"] {
            let tags =
                format!(r#"{{"values":[{{"properties":{{"addressPrefixes":["{prefix}"]}}}}]}}"#);
            assert_eq!(
                addresses(&AZURE, tags.as_bytes()),
                Err(ParseError(format!("{prefix} is no IP address or block")))
            );
        }
        assert_eq!(
            addresses(&PIA, b"<html></html>"),
            Err(ParseError("not JSON at byte 0".to_owned()))
        );
        assert!(text(b"10.0.0.0/8\xff").is_err());
    }
}
