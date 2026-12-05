use sniffer_engine::folders::FolderError;
use sniffer_engine::http::Unreached;
use sniffer_engine::http::{Ceiling, FetchError};
use sniffer_engine::lists::{
    Failure, FailureKind, LedgerProblem, ListsProblem, ParseError, SavedFailure, UnreadLedger,
};
use std::net::{IpAddr, Ipv4Addr};

use sniffer_engine::VariantArray as _;
use sniffer_engine::block::Subnet;
use sniffer_engine::hiding::{Protocol, Rule, RuleId, RuleKind, Target};
use sniffer_engine::lists::ip_types::{Classification, IpType, Matched, Typing};
use sniffer_engine::location::{AsNumber, Country, GeoIpError};
use sniffer_engine::message::Message;

use super::{
    classification, ip_type, ip_type_named, list_failure, lists_problem, not_a_rule_kind,
    parse_error, rule_expects, rule_line, rule_target,
};

#[test]
fn names_every_kind_of_rule_unhide_takes() {
    assert_eq!(
        not_a_rule_kind("colour"),
        "colour is no kind of rule: address, block, network, organization, type, country or port."
    );
}

#[test]
fn words_why_the_lists_cannot_be_kept() {
    let problems = [
        (
            ListsProblem::Unwatched,
            "Sniffer couldn't watch whether the PC is online, so a list that failed waits for its next check instead of retrying when the network comes back",
        ),
        (
            ListsProblem::Folder(FolderError::Unnamed),
            "Sniffer couldn't find its cache folder: Sniffer's cache files have no names",
        ),
        (
            ListsProblem::Folder(FolderError::Windows(Message::new("Element not found."))),
            "Sniffer couldn't find its cache folder: Element not found.",
        ),
        (
            ListsProblem::Ledger(LedgerProblem::Read(UnreadLedger::File(Message::new(
                "Permission denied",
            )))),
            "Sniffer couldn't read its list ledger: Permission denied",
        ),
        (
            ListsProblem::Ledger(LedgerProblem::Save(Message::new("the disk is full"))),
            "Sniffer couldn't save its list ledger: the disk is full",
        ),
        (
            ListsProblem::Ledger(LedgerProblem::Unreadable(UnreadLedger::NoVersion)),
            "Sniffer couldn't save its list ledger: the ledger couldn't be read: the first line is no version this Sniffer knows",
        ),
        (
            ListsProblem::Ledger(LedgerProblem::Read(UnreadLedger::UnknownVersion(3))),
            "Sniffer couldn't read its list ledger: version 3 is one this Sniffer doesn't know",
        ),
        (
            ListsProblem::Ledger(LedgerProblem::Held),
            "Another Sniffer keeps the lists current, so this Sniffer didn't download any list.",
        ),
        (
            ListsProblem::Unreadable(Failure::Empty),
            "the download holds no records",
        ),
        (
            ListsProblem::Many(vec![
                ListsProblem::Unwatched,
                ListsProblem::Folder(FolderError::Unnamed),
            ]),
            "Sniffer couldn't watch whether the PC is online, so a list that failed waits for its next check instead of retrying when the network comes back; Sniffer couldn't find its cache folder: Sniffer's cache files have no names",
        ),
    ];
    for (problem, sentence) in problems {
        assert_eq!(lists_problem(&problem), sentence);
    }
    assert_eq!(
        lists_problem(&ListsProblem::Folder(FolderError::Windows(Message::new(
            "a folder said \u{1b}[31mred"
        )))),
        "Sniffer couldn't find its cache folder: a folder said \\u{1b}[31mred"
    );
}

#[test]
fn words_why_a_list_download_failed() {
    let failures = [
        (
            Failure::Address("ftp://x".to_owned()),
            "ftp://x is no HTTPS address",
        ),
        (
            Failure::Fetch(FetchError::Stack(Message::new("WinHTTP didn't open"))),
            "Sniffer couldn't open Windows' HTTP stack: WinHTTP didn't open",
        ),
        (
            Failure::Fetch(FetchError::Unreachable(Unreached::Said(Message::new(
                "0x80072EE7",
            )))),
            "the server can't be reached: 0x80072EE7",
        ),
        (
            Failure::Fetch(FetchError::Status {
                code: 503,
                wait: None,
            }),
            "the server answered 503",
        ),
        (
            Failure::Fetch(FetchError::TooLarge(Ceiling(920))),
            "the download passed its ceiling of 920 bytes",
        ),
        (
            Failure::Fetch(FetchError::RefusedRedirect),
            "the server sent Sniffer away from HTTPS",
        ),
        (
            Failure::Fetch(FetchError::LeftHttps(Message::new("http://x"))),
            "the server sent Sniffer away from HTTPS",
        ),
        (
            Failure::Fetch(FetchError::Interrupted(Message::new("cut"))),
            "the download didn't finish: cut",
        ),
        (
            Failure::Fetch(FetchError::Short {
                promised: 10,
                sent: 3,
            }),
            "the download didn't finish: the server promised 10 bytes and sent 3",
        ),
        (
            Failure::Fetch(FetchError::Unsaved(Message::new("full"))),
            "the download didn't finish: full",
        ),
        (
            Failure::Unsaved(Message::new("disk")),
            "the download didn't finish: disk",
        ),
        (
            Failure::Unparsed(ParseError::NoAddressBlock { line: 2 }),
            "the download isn't the list: line 2 holds no address block",
        ),
    ];
    for (failure, sentence) in failures {
        assert_eq!(list_failure(&failure), sentence);
    }
}

#[test]
fn words_why_a_list_could_not_be_kept() {
    let failures = [
        (Failure::Empty, "the download holds no records"),
        (
            Failure::TooFew {
                records: 1,
                held: 4,
            },
            "the download holds 1 records, fewer than half of the 4 in use",
        ),
        (
            Failure::Older {
                built: None,
                held: None,
            },
            "the download is older than the copy in use",
        ),
        (
            Failure::Checksum,
            "the download doesn't match its published SHA-256",
        ),
        (
            Failure::Unhashed,
            "Sniffer couldn't hash the download to check it",
        ),
        (
            Failure::UnknownList("missing".to_owned()),
            "no list is named missing",
        ),
        (
            Failure::Unstarted(Message::new("Resource temporarily unavailable")),
            "Sniffer couldn't start the download: Resource temporarily unavailable",
        ),
        (
            Failure::NoFileName("cloudflare".to_owned()),
            "the download didn't finish: cloudflare has no file name",
        ),
        (
            Failure::NotAFileName("cloud/flare".to_owned()),
            "the download didn't finish: cloud/flare is no file name",
        ),
        (
            Failure::ThreadStopped,
            "Sniffer's trial thread stopped before it answered",
        ),
        (
            Failure::Saved {
                list: "cloudflare".to_owned(),
                reason: SavedFailure::Empty,
            },
            "Sniffer couldn't read the saved cloudflare list: it holds no records",
        ),
        (
            Failure::Saved {
                list: "cloudflare".to_owned(),
                reason: SavedFailure::File(Message::new("Permission denied")),
            },
            "Sniffer couldn't read the saved cloudflare list: Permission denied",
        ),
        (
            Failure::Saved {
                list: "dbip-city-lite".to_owned(),
                reason: SavedFailure::Unparsed(ParseError::GeoIp(GeoIpError::Loops)),
            },
            "Sniffer couldn't read the saved dbip-city-lite list: the file isn't a GeoIP database: its search tree loops",
        ),
        (
            Failure::NotPublished("2026-11".to_owned()),
            "the file for 2026-11 isn't published yet",
        ),
        (
            Failure::NoTrial("origin-asn".to_owned()),
            "origin-asn takes no other address because it is built in or checked against its own files",
        ),
        (
            Failure::Unpacked(Message::new("corrupt")),
            "the download doesn't unpack: corrupt",
        ),
        (Failure::Stopped, "a capture started, so the download waits"),
        (
            Failure::Fetch(FetchError::TimedOut),
            "the server didn't answer in time",
        ),
        (
            Failure::Fetch(FetchError::Lost),
            "the download thread stopped before it answered",
        ),
        (
            Failure::Fetch(FetchError::Stopped),
            "a capture started, so the download waits",
        ),
    ];
    for (failure, sentence) in failures {
        assert_eq!(list_failure(&failure), sentence);
    }
}

#[test]
fn words_each_failure_kind_a_kept_ledger_names() {
    let kinds = [
        (FailureKind::Unknown, "the last download failed"),
        (
            FailureKind::Address,
            "the list's address is no HTTPS address",
        ),
        (
            FailureKind::Stack,
            "Sniffer couldn't open Windows' HTTP stack",
        ),
        (FailureKind::Unreachable, "the server can't be reached"),
        (
            FailureKind::Status,
            "the server answered with an error code",
        ),
        (FailureKind::TooLarge, "the download passed its ceiling"),
        (
            FailureKind::AwayFromHttps,
            "the server sent Sniffer away from HTTPS",
        ),
        (FailureKind::Unfinished, "the download didn't finish"),
        (FailureKind::Unparsed, "the download isn't the list"),
        (FailureKind::Empty, "the download holds no records"),
        (
            FailureKind::TooFew,
            "the download holds fewer than half of the records in use",
        ),
        (
            FailureKind::Older,
            "the download is older than the copy in use",
        ),
        (
            FailureKind::Checksum,
            "the download doesn't match its published SHA-256",
        ),
        (
            FailureKind::Unhashed,
            "Sniffer couldn't hash the download to check it",
        ),
        (FailureKind::UnknownList, "no list has that name"),
        (
            FailureKind::NoTrial,
            "the list takes no other address because it is built in or checked against its own files",
        ),
        (
            FailureKind::NotPublished,
            "the month's file isn't published yet",
        ),
        (FailureKind::Unpacked, "the download doesn't unpack"),
        (
            FailureKind::Unstarted,
            "Sniffer couldn't start the download",
        ),
        (
            FailureKind::ThreadStopped,
            "Sniffer's trial thread stopped before it answered",
        ),
        (FailureKind::Saved, "Sniffer couldn't read the saved list"),
        (FailureKind::TimedOut, "the server didn't answer in time"),
        (
            FailureKind::Lost,
            "the download thread stopped before it answered",
        ),
        (
            FailureKind::Stopped,
            "a capture started, so the download waits",
        ),
    ];
    for (kind, sentence) in kinds {
        assert_eq!(list_failure(&Failure::Recorded(kind)), sentence);
    }
}

#[test]
fn words_why_a_list_is_not_the_list() {
    let errors = [
        (
            ParseError::NotText(Message::new("bad byte")),
            "the list isn't UTF-8 text: bad byte",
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
            ParseError::NoMakerColumns,
            "the registry has no Assignment and Organization Name columns",
        ),
        (ParseError::NoHostingColumn, "the list has no ASN column"),
        (
            ParseError::NoShareColumns,
            "the report has no AS and % of Country columns",
        ),
        (
            ParseError::NoAssignment { line: 3 },
            "line 3 holds no assignment",
        ),
        (
            ParseError::NoAsNumber { line: 4 },
            "line 4 holds no AS number",
        ),
        (
            ParseError::NoAsShare { line: 5 },
            "line 5 holds no AS number and share",
        ),
        (
            ParseError::NoAddressBlock { line: 6 },
            "line 6 holds no address block",
        ),
        (
            ParseError::NotAnAddress("1.2.3".to_owned()),
            "1.2.3 is no IP address or block",
        ),
        (
            ParseError::BlockTooWide {
                block: "::/0".to_owned(),
                widest: 12,
            },
            "::/0 is wider than a /12 block",
        ),
        (ParseError::NoChecksum, "the checksum file holds no SHA-256"),
        (
            ParseError::NoPageLink,
            "the page link needs a start and an end",
        ),
        (
            ParseError::NoPageFile {
                starts: "a".to_owned(),
                ends: ".zip".to_owned(),
            },
            "the page names no a\u{2026}.zip file",
        ),
        (
            ParseError::TwoPageFiles {
                first: "a.zip".to_owned(),
                second: "b.zip".to_owned(),
            },
            "the page names two files, a.zip and b.zip",
        ),
        (
            ParseError::NoRegistryRows,
            "the registry has no rows, no Address Block and Globally Reachable columns, or a row without them",
        ),
        (
            ParseError::NoTables,
            "the file has no networks, words and caps lists",
        ),
        (
            ParseError::BadTableRow {
                list: "words".to_owned(),
                row: 3,
            },
            "row 3 of words lacks a known table, its value, a source or a date",
        ),
        (
            ParseError::NoTableCap("hosting-share-cap".to_owned()),
            "the file has no single hosting-share-cap row",
        ),
    ];
    for (error, sentence) in errors {
        assert_eq!(parse_error(&error), sentence);
    }
}

#[test]
fn names_each_credit_owner_once_before_its_text() {
    let text = super::credits();
    assert!(text.contains("DB-IP:\nIP Geolocation by DB-IP"));
    assert_eq!(text.matches("DB-IP:").count(), 1);
    assert!(text.contains("GeoNames:\nTime zones by GeoNames"));
    assert_eq!(text.matches("GeoNames:").count(), 1);
    assert!(!text.ends_with('\n'));
}

#[test]
fn words_a_classification_with_its_match_and_marks() {
    let typing = |ip_type, matched| Typing {
        ip_type,
        matched,
        is_stale: false,
    };
    for (classified, text) in [
        (
            Classification::Known(typing(IpType::Vpn, Matched::List("NordVPN"))),
            "VPN, NordVPN",
        ),
        (
            Classification::Provisional(Typing {
                is_stale: true,
                ..typing(
                    IpType::GameServer,
                    Matched::Company {
                        name: "Valve".into(),
                        network: AsNumber(32_590),
                    },
                )
            }),
            "Game server, Valve AS32590 (stale, provisional)",
        ),
        (
            Classification::Known(Typing {
                is_stale: true,
                ..typing(
                    IpType::Isp,
                    Matched::Network {
                        owner: "APNIC",
                        network: AsNumber(3_320),
                    },
                )
            }),
            "ISP, APNIC AS3320 (stale)",
        ),
        (
            Classification::Known(typing(IpType::Mobile, Matched::Hostname)),
            "Mobile, reverse DNS (location unreliable)",
        ),
        (
            Classification::Known(typing(IpType::Mobile, Matched::Registration)),
            "Mobile, RDAP (location unreliable)",
        ),
        (
            Classification::Provisional(typing(IpType::Unknown, Matched::Nothing)),
            "Unknown (provisional)",
        ),
        (
            Classification::Known(typing(IpType::Relay, Matched::List("iCloud Private Relay"))),
            "Relay, iCloud Private Relay (location unreliable)",
        ),
        (
            Classification::Provisional(Typing {
                is_stale: true,
                ..typing(IpType::Mobile, Matched::Registration)
            }),
            "Mobile, RDAP (stale, provisional, location unreliable)",
        ),
    ] {
        assert_eq!(classification(&classified, false), text);
    }
}

#[test]
fn marks_a_tunnel_address_after_the_other_marks() {
    let unknown = Classification::Provisional(Typing {
        ip_type: IpType::Unknown,
        matched: Matched::Nothing,
        is_stale: true,
    });
    assert_eq!(
        classification(&unknown, true),
        "Unknown (stale, provisional, tunnel)"
    );
    assert_eq!(
        classification(&Classification::unknown(), true),
        "Unknown (tunnel)"
    );
}

#[test]
fn names_each_ip_type_and_reads_each_name_back() {
    assert_eq!(
        IpType::VARIANTS
            .iter()
            .copied()
            .map(ip_type)
            .collect::<Vec<_>>(),
        [
            "Local",
            "Game server",
            "Relay",
            "VPN",
            "Satellite",
            "Hosting",
            "Mobile",
            "Education",
            "ISP",
            "Unknown",
        ]
    );
    for &named in IpType::VARIANTS {
        assert_eq!(ip_type_named(ip_type(named)), Some(named));
    }
    assert_eq!(ip_type_named("game SERVER"), Some(IpType::GameServer));
    assert_eq!(ip_type_named("game-server"), None);
}

#[test]
fn words_a_kept_rule_with_its_number_and_marks_one_that_is_off() {
    let target = Target::Port {
        port: 6672,
        protocol: Some(Protocol::Udp),
    };
    let rule = |is_on| Rule {
        id: RuleId(7),
        target: target.clone(),
        is_on,
    };
    assert_eq!(rule_line(&rule(true)), "rule 7: port 6672/udp");
    assert_eq!(rule_line(&rule(false)), "rule 7: port 6672/udp (off)");
}

#[test]
fn words_each_hide_rule_and_what_each_kind_takes() {
    let block = Subnet::try_from("203.0.113.0/24").expect("a block");
    assert_eq!(
        [
            Target::Address(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))),
            Target::Block(block),
            Target::Network(AsNumber(32_590)),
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
                protocol: Some(Protocol::Udp),
            },
        ]
        .iter()
        .map(rule_target)
        .collect::<Vec<_>>(),
        [
            "address 203.0.113.7",
            "block 203.0.113.0/24",
            "network AS32590",
            "organization Example Hosting",
            "type Game server",
            "country Finland",
            "port 3074",
            "port 3074/udp",
        ]
    );
    assert_eq!(
        rule_target(&Target::Organization(
            "Example\u{1b}[2J Hosting\n".to_owned()
        )),
        "organization Example\\u{1b}[2J Hosting\\n"
    );
    assert_eq!(
        RuleKind::VARIANTS
            .iter()
            .copied()
            .map(rule_expects)
            .collect::<Vec<_>>(),
        [
            "an IP address".to_owned(),
            "an IP block like 203.0.113.0/24 or 2001:db8::/32".to_owned(),
            "an AS number like AS64496".to_owned(),
            "an organization's name".to_owned(),
            "one of local, game-server, relay, vpn, satellite, hosting, mobile, education, isp, unknown"
                .to_owned(),
            "a two-letter country code like FI".to_owned(),
            "a port from 0 to 65535, with /udp or /tcp to name the protocol, like 3074 or 3074/udp"
                .to_owned(),
        ]
    );
}
