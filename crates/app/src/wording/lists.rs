use std::fmt::Display;
use std::time::SystemTime;

use sniffer_engine::VariantArray;
use sniffer_engine::hiding::{Rule, RuleKind, Target};
use sniffer_engine::http::{FetchError, HttpsAddress};
use sniffer_engine::lists::ip_types::{Classification, CompanyNetwork, IpType, Matched};
use sniffer_engine::lists::{
    Age, Failure, FailureKind, LedgerProblem, ListsProblem, ParseError, SavedFailure, Trial,
    UnreadLedger,
};
use sniffer_engine::location::GeoIpError;

use crate::command::{ADAPTER_FLAG, CONFIRM_FLAG, CommandOption, FOR_FLAG, FROM_FLAG, TRY_FLAG};

use super::general::{ago, counted, folder_error, shown, unreached};
use super::lookups::as_number;

pub(crate) const LISTS_USAGE: &str = "sniffer lists [--for N] [--try LIST --from ADDRESS]";
pub(crate) const LISTS_SUMMARY: &str = "Refreshes the lists that are due and prints each one's age, records and last error; --try fetches one list once from another HTTPS address and keeps nothing";
pub(crate) const LISTS_OPTIONS: &[CommandOption] = &[
    CommandOption::new(
        FOR_FLAG,
        Some("N"),
        None,
        "Stops waiting for downloads after this many whole seconds",
    ),
    CommandOption::new(
        TRY_FLAG,
        Some("LIST"),
        None,
        "Fetches this list once from the --from address, and keeps nothing",
    ),
    CommandOption::new(
        FROM_FLAG,
        Some("ADDRESS"),
        None,
        "Names the HTTPS address to fetch the --try list from",
    ),
];
pub(crate) const LISTS_EXAMPLES: &[&str] = &[
    "sniffer lists",
    "sniffer lists --for 120",
    "sniffer lists --try ieee-oui --from https://example.org/oui.csv",
];
pub(crate) const TYPE_EXAMPLES: &[&str] = &["sniffer type 155.133.248.36 89.35.28.131"];
pub(crate) const TYPE_USAGE: &str = "sniffer type ADDRESS...";
pub(crate) const TYPE_SUMMARY: &str =
    "Prints each IPv4 or IPv6 address's IP type and whose list matched";
pub(crate) const TYPES_USAGE: &str = "sniffer types --for N [--adapter ID] [--hide-KIND RULE, once per kind] [--confirm KIND:RULE,...]";
pub(crate) const TYPES_SUMMARY: &str = "Captures like watch for N seconds, then prints each peer's IP type and whose list matched, hiding peers by address, block, network, organization, type, country or port";
pub(crate) const TYPES_OPTIONS: &[CommandOption] = &[
    CommandOption::new(
        ADAPTER_FLAG,
        Some("ID"),
        Some("Automatic"),
        "Captures on this adapter, an ID from sniffer adapters in any case, or automatic",
    ),
    CommandOption::new(
        FOR_FLAG,
        Some("N"),
        None,
        "Captures this many whole seconds, and is needed",
    ),
    CommandOption::new(
        CONFIRM_FLAG,
        Some("KIND:RULE,..."),
        None,
        "Lets rules that would hide a Game server network or the Game server type run",
    ),
    CommandOption::new(
        "--hide-address",
        Some("ADDRESS"),
        None,
        "Hides every peer with that address",
    ),
    CommandOption::new(
        "--hide-block",
        Some("BLOCK"),
        None,
        "Hides every peer in that block, such as 203.0.113.0/24",
    ),
    CommandOption::new(
        "--hide-network",
        Some("NETWORK"),
        None,
        "Hides every peer in that network, such as AS15169",
    ),
    CommandOption::new(
        "--hide-organization",
        Some("NAME"),
        None,
        "Hides every peer whose RDAP answer names that organization, or that block when it lists none",
    ),
    CommandOption::new(
        "--hide-type",
        Some("TYPE"),
        None,
        "Hides every peer of that type, such as hosting",
    ),
    CommandOption::new(
        "--hide-country",
        Some("COUNTRY"),
        None,
        "Hides every peer in that country, by its two-letter code",
    ),
    CommandOption::new(
        "--hide-port",
        Some("PORT"),
        None,
        "Hides every peer that used that port, with /udp or /tcp to name the protocol",
    ),
];
pub(crate) const TYPES_EXAMPLES: &[&str] = &[
    "sniffer types --for 60",
    "sniffer types --for 60 --hide-country FI --hide-port 3074/udp",
    "sniffer types --for 60 --hide-network AS46555 --confirm network:AS46555",
];
pub(crate) const RULES_EXAMPLES: &[&str] = &["sniffer rules"];
pub(crate) const UNHIDE_EXAMPLES: &[&str] = &[
    "sniffer unhide organization \"Google LLC\"",
    "sniffer unhide port 3074/udp",
];
pub(crate) const UNHIDE_USAGE: &str = "sniffer unhide KIND RULE";
pub(crate) const UNHIDE_SUMMARY: &str = "Removes the kept hide rule for that address, block, network, organization, type, country or port, as a hidden peer's rule names it";
pub(crate) const RULES_USAGE: &str = "sniffer rules";
pub(crate) const RULES_SUMMARY: &str =
    "Lists each kept hide rule with its number, and whether it is off";
pub(crate) const NO_RULES_KEPT: &str = "No hide rules are kept.";
pub(crate) const LIST_HEADINGS: [&str; 5] = ["List", "Owner", "Age", "Records", "Last error"];
pub(crate) const CREDITS_HEADING: &str = "Credits";
pub(crate) const NO_ADDRESS_GIVEN: &str = "Give at least one IPv4 or IPv6 address.";
pub(crate) const UNHIDE_ARGUMENTS: &str =
    "unhide takes a kind and its rule, as a hidden peer's rule names them.";

pub(crate) fn not_an_https_source(from: &str) -> String {
    format!("{FROM_FLAG} takes an HTTPS address, not {from}.")
}

pub(crate) fn try_without_from() -> String {
    format!("{TRY_FLAG} and {FROM_FLAG} go together.")
}

pub(crate) fn not_an_ip_address(argument: &str) -> String {
    format!("{argument} is no IPv4 or IPv6 address.")
}

pub(crate) fn no_duration() -> String {
    format!("{FOR_FLAG} is needed, in seconds.")
}

pub(crate) fn not_a_rule_kind(kind: &str) -> String {
    format!("{kind} is no kind of rule: address, block, network, organization or type.")
}

pub(crate) fn ip_type(ip_type: IpType) -> &'static str {
    match ip_type {
        IpType::Local => "Local",
        IpType::GameServer => "Game server",
        IpType::Relay => "Relay",
        IpType::Vpn => "VPN",
        IpType::Satellite => "Satellite",
        IpType::Hosting => "Hosting",
        IpType::Mobile => "Mobile",
        IpType::Education => "Education",
        IpType::Isp => "ISP",
        IpType::Unknown => "Unknown",
    }
}

pub(crate) fn ip_type_named(name: &str) -> Option<IpType> {
    IpType::VARIANTS
        .iter()
        .copied()
        .find(|named| ip_type(*named).eq_ignore_ascii_case(name))
}

pub(crate) fn classification(classification: &Classification<'_>, is_tunnel: bool) -> String {
    let typing = classification.typing();
    let matched = match typing.matched {
        Matched::List(owner) => format!(", {}", shown(owner)),
        Matched::Company { name, network } => {
            format!(", {} {}", shown(name), as_number(network))
        }
        Matched::Network { owner, network } => {
            format!(", {} {}", shown(owner), as_number(network))
        }
        Matched::Hostname => ", reverse DNS".to_owned(),
        Matched::Registration => ", RDAP".to_owned(),
        Matched::Nothing => String::new(),
    };
    let text = ip_type(typing.ip_type).to_owned() + &matched;
    let mut marks = Vec::new();
    if typing.is_stale {
        marks.push("stale");
    }
    if matches!(classification, Classification::Provisional(_)) {
        marks.push("provisional");
    }
    if is_tunnel {
        marks.push("tunnel");
    }
    if typing.is_location_unreliable() {
        marks.push("location unreliable");
    }
    if marks.is_empty() {
        text
    } else {
        format!("{text} ({})", marks.join(", "))
    }
}

pub(crate) fn rule_expects(kind: RuleKind) -> String {
    match kind {
        RuleKind::Address => "an IP address".to_owned(),
        RuleKind::Block => "an IP block like 203.0.113.0/24 or 2001:db8::/32".to_owned(),
        RuleKind::Network => "an AS number like AS46555".to_owned(),
        RuleKind::Organization => "an organization's name".to_owned(),
        RuleKind::Country => "a two-letter country code like FI".to_owned(),
        RuleKind::Port => {
            "a port from 0 to 65535, with /udp or /tcp to name the protocol, like 3074 or 3074/udp"
                .to_owned()
        }
        RuleKind::Type => format!(
            "one of {}",
            IpType::VARIANTS
                .iter()
                .map(|ip_type| ip_type.key())
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

pub(crate) fn rule_line(rule: &Rule) -> String {
    let off = if rule.is_on { "" } else { " (off)" };
    format!("rule {}: {}{off}", rule.id.0, rule_target(&rule.target))
}

pub(crate) fn rule_target(target: &Target) -> String {
    match target {
        Target::Address(address) => format!("address {address}"),
        Target::Block(block) => format!("block {block}"),
        Target::Network(network) => format!("network {}", as_number(*network)),
        Target::Organization(organization) => format!("organization {organization}"),
        Target::Type(named) => format!("type {}", ip_type(*named)),
        Target::Country(country) => format!("country {}", country.code),
        Target::Port {
            port,
            protocol: None,
        } => format!("port {port}"),
        Target::Port {
            port,
            protocol: Some(protocol),
        } => format!("port {port}/{}", protocol.name()),
    }
}

pub(crate) fn not_a_rule(named: impl Display, expects: &str, given: &str) -> String {
    format!("{named} takes {expects}, not {given}.")
}

pub(crate) fn not_an_unhide_rule(kind: impl Display, expects: &str, given: &str) -> String {
    format!("unhide {kind} takes {expects}, not {given}.")
}

pub(crate) fn no_rule_hides(target: &Target) -> String {
    format!("No kept hide rule hides {}.", rule_target(target))
}

pub(crate) fn stray_confirmation(given: &str) -> String {
    format!("{CONFIRM_FLAG} {given} confirms no rule that warns.")
}

pub(crate) fn unconfirmed(named: &str, networks: &[CompanyNetwork], target: &Target) -> String {
    let networks: Vec<String> = networks
        .iter()
        .map(|company_network| {
            format!(
                "{} {}",
                company_network.company,
                as_number(company_network.network)
            )
        })
        .collect();
    format!(
        "{named} would hide Game server networks: {}. Game relays live there, and players behind a relay show only as that relay. To hide them anyway, add {} to --confirm.",
        networks.join(", "),
        target.entry()
    )
}

pub(crate) fn unhidden(target: &Target) -> String {
    format!(
        "The rule for {} hides no peer from now on.",
        rule_target(target)
    )
}

pub(crate) fn unfinished_trial(key: &str, from: &HttpsAddress) -> String {
    format!(
        "The trial of {key} from {} hadn't finished when Sniffer stopped waiting.",
        from.text()
    )
}

pub(crate) fn tried(trial: &Trial) -> String {
    match &trial.outcome {
        Ok(records) => format!(
            "Tried {} once from {}: it reads as {}, and Sniffer kept nothing from it.",
            trial.key,
            trial.from,
            counted(*records, "record", "records")
        ),
        Err(reason) => format!(
            "Tried {} once from {}: refused, {}; the list in use is unchanged.",
            trial.key,
            trial.from,
            list_failure(reason)
        ),
    }
}

pub(crate) fn list_age(age: &Age, is_stale: bool, is_fetching: bool, now: SystemTime) -> String {
    let age = match age {
        Age::NotDownloadedYet => "Not downloaded yet".to_owned(),
        Age::BuiltIn => "Built in".to_owned(),
        Age::Updated(updated) => format!("Updated {}", ago(now, *updated)),
        Age::Unknown => "Downloaded, age unknown".to_owned(),
    };
    let stale = if is_stale { ", stale" } else { "" };
    let fetching = if is_fetching { ", refreshing" } else { "" };
    format!("{age}{stale}{fetching}")
}

fn geoip_error(error: &GeoIpError) -> String {
    match error {
        GeoIpError::Unreadable(reason) => {
            format!("the file isn't a GeoIP database: {}", reason.text())
        }
        GeoIpError::Loops => "the file isn't a GeoIP database: its search tree loops".to_owned(),
        GeoIpError::BuiltInUnreadable => "Sniffer can't read its own copy of a GeoIP database, so it can't tell a download's kind".to_owned(),
        GeoIpError::WrongDatabase { found, expected } => {
            format!("the database is {}, not {}", found.text(), expected.text())
        }
    }
}

fn parse_error(error: &ParseError) -> String {
    match error {
        ParseError::NotText(reason) => format!("the list isn't UTF-8 text: {}", reason.text()),
        ParseError::NotJson { offset } => format!("not JSON at byte {offset}"),
        ParseError::TooDeep { offset, deepest } => {
            format!("nested deeper than {deepest} levels at byte {offset}")
        }
        ParseError::GeoIp(error) => geoip_error(error),
        ParseError::NoMakerColumns => {
            "the registry has no Assignment and Organization Name columns".to_owned()
        }
        ParseError::NoHostingColumn => "the list has no ASN column".to_owned(),
        ParseError::NoShareColumns => "the report has no AS and % of Country columns".to_owned(),
        ParseError::NoAssignment { line } => format!("line {line} holds no assignment"),
        ParseError::NoAsNumber { line } => format!("line {line} holds no AS number"),
        ParseError::NoAsShare { line } => format!("line {line} holds no AS number and share"),
        ParseError::NoAddressBlock { line } => format!("line {line} holds no address block"),
        ParseError::NotAnAddress(address) => format!("{address} is no IP address or block"),
        ParseError::BlockTooWide { block, widest } => {
            format!("{block} is wider than a /{widest} block")
        }
        ParseError::NoChecksum => "the checksum file holds no SHA-256".to_owned(),
        ParseError::NoPageLink => "the page link needs a start and an end".to_owned(),
        ParseError::NoPageFile { starts, ends } => {
            format!("the page names no {starts}…{ends} file")
        }
        ParseError::TwoPageFiles { first, second } => {
            format!("the page names two files, {first} and {second}")
        }
        ParseError::NoRegistryRows => "the registry has no rows, no Address Block and Globally Reachable columns, or a row without them".to_owned(),
    }
}

fn failure_kind(kind: FailureKind) -> &'static str {
    match kind {
        FailureKind::Unknown => "the last download failed",
        FailureKind::Address => "the list's address is no HTTPS address",
        FailureKind::Stack => "Sniffer couldn't open Windows' HTTP stack",
        FailureKind::Unreachable => "the server can't be reached",
        FailureKind::Status => "the server answered with an error code",
        FailureKind::TooLarge => "the download passed its ceiling",
        FailureKind::AwayFromHttps => "the server sent Sniffer away from HTTPS",
        FailureKind::Unfinished => "the download didn't finish",
        FailureKind::Unparsed => "the download isn't the list",
        FailureKind::Empty => "the download holds no records",
        FailureKind::TooFew => "the download holds fewer than half of the records in use",
        FailureKind::Older => "the download is older than the copy in use",
        FailureKind::Checksum => "the download doesn't match its published SHA-256",
        FailureKind::Unhashed => "Sniffer couldn't hash the download to check it",
        FailureKind::UnknownList => "no list has that name",
        FailureKind::NoTrial => {
            "the list takes no other address, since it is built in or checked against its own files"
        }
        FailureKind::NotPublished => "the month's file isn't published yet",
        FailureKind::Unpacked => "the download doesn't unpack",
        FailureKind::Unstarted => "Sniffer couldn't start the download",
        FailureKind::ThreadStopped => "Sniffer's trial thread stopped before it answered",
        FailureKind::Saved => "Sniffer couldn't read the saved list",
        FailureKind::TimedOut => "the server didn't answer in time",
        FailureKind::Lost => "the download thread stopped before it answered",
        FailureKind::Stopped => "a capture started, so the download waits",
    }
}

pub(crate) fn list_failure(failure: &Failure) -> String {
    let words = match failure {
        Failure::Address(address) => format!("{address} is no HTTPS address"),
        Failure::Fetch(FetchError::Stack(reason)) => {
            format!(
                "Sniffer couldn't open Windows' HTTP stack: {}",
                reason.text()
            )
        }
        Failure::Fetch(FetchError::Unreachable(reason)) => {
            format!("the server can't be reached: {}", unreached(reason))
        }
        Failure::Fetch(FetchError::Status { code, .. }) => {
            format!("the server answered {code}")
        }
        Failure::Fetch(FetchError::TooLarge(ceiling)) => {
            format!("the download passed its ceiling of {} bytes", ceiling.0)
        }
        Failure::Fetch(FetchError::Interrupted(reason) | FetchError::Unsaved(reason)) => {
            format!("the download didn't finish: {}", reason.text())
        }
        Failure::Fetch(FetchError::Short { promised, sent }) => format!(
            "the download didn't finish: the server promised {promised} bytes and sent {sent}"
        ),
        Failure::Unsaved(reason) => format!("the download didn't finish: {}", reason.text()),
        Failure::NoFileName(key) => format!("the download didn't finish: {key} has no file name"),
        Failure::NotAFileName(key) => format!("the download didn't finish: {key} is no file name"),
        Failure::Unparsed(error) => format!("the download isn't the list: {}", parse_error(error)),
        Failure::TooFew { records, held } => {
            format!("the download holds {records} records, fewer than half of the {held} in use")
        }
        Failure::UnknownList(key) => format!("no list is named {key}"),
        Failure::Unstarted(reason) => {
            format!("Sniffer couldn't start the download: {}", reason.text())
        }
        Failure::Saved { list, reason } => {
            let reason = match reason {
                SavedFailure::File(reason) => reason.text().to_owned(),
                SavedFailure::Unparsed(error) => parse_error(error),
                SavedFailure::Empty => "it holds no records".to_owned(),
            };
            format!("Sniffer couldn't read the saved {list} list: {reason}")
        }
        Failure::NotPublished(month) => format!("the file for {month} isn't published yet"),
        Failure::NoTrial(key) => format!(
            "{key} takes no other address, since it is built in or checked against its own files"
        ),
        Failure::Unpacked(reason) => format!("the download doesn't unpack: {}", reason.text()),
        Failure::Fetch(
            FetchError::RefusedRedirect
            | FetchError::LeftHttps(_)
            | FetchError::TimedOut
            | FetchError::Lost
            | FetchError::Stopped,
        )
        | Failure::Empty
        | Failure::Older { .. }
        | Failure::Checksum
        | Failure::Unhashed
        | Failure::ThreadStopped
        | Failure::Recorded(_)
        | Failure::Stopped => failure_kind(failure.kind()).to_owned(),
    };
    shown(&words)
}

pub(crate) fn lists_problem(problem: &ListsProblem) -> String {
    match problem {
        ListsProblem::Unwatched => "Sniffer couldn't watch whether the PC is online, so a list that failed waits for its next check instead of retrying when the network comes back".to_owned(),
        ListsProblem::Folder(error) => format!(
            "Sniffer couldn't find its cache folder: {}",
            folder_error(error)
        ),
        ListsProblem::Ledger(problem) => ledger_problem(problem),
        ListsProblem::Unreadable(failure) => list_failure(failure),
        ListsProblem::Many(problems) => problems
            .iter()
            .map(lists_problem)
            .collect::<Vec<_>>()
            .join("; "),
    }
}

fn unread_ledger(reason: &UnreadLedger) -> String {
    match reason {
        UnreadLedger::File(reason) => shown(reason.text()),
        UnreadLedger::UnknownVersion(version) => {
            format!("version {version} is one this Sniffer doesn't know")
        }
        UnreadLedger::NoVersion => "the first line is no version this Sniffer knows".to_owned(),
    }
}

fn ledger_problem(problem: &LedgerProblem) -> String {
    match problem {
        LedgerProblem::Read(reason) => {
            format!(
                "Sniffer couldn't read its list ledger: {}",
                unread_ledger(reason)
            )
        }
        LedgerProblem::Save(reason) => {
            format!(
                "Sniffer couldn't save its list ledger: {}",
                shown(reason.text())
            )
        }
        LedgerProblem::Unreadable(reason) => format!(
            "Sniffer couldn't save its list ledger: the ledger couldn't be read: {}",
            unread_ledger(reason)
        ),
        LedgerProblem::Held => {
            "Another Sniffer keeps the lists current, so this Sniffer didn't download any list."
                .to_owned()
        }
    }
}

pub(crate) fn credits() -> String {
    sniffer_engine::lists::credits()
        .into_iter()
        .map(|(owner, credit)| format!("{owner}:\n{}", credit.trim_end()))
        .collect::<Vec<_>>()
        .join("\n\n")
}

#[cfg(test)]
mod tests {
    use sniffer_engine::folders::FolderError;
    use sniffer_engine::http::Unreached;
    use sniffer_engine::http::{Ceiling, FetchError};
    use sniffer_engine::lists::{
        Failure, FailureKind, LedgerProblem, ListsProblem, ParseError, SavedFailure, UnreadLedger,
    };
    use std::net::{IpAddr, Ipv4Addr};

    use sniffer_engine::VariantArray;
    use sniffer_engine::block::AddressBlock;
    use sniffer_engine::hiding::{Protocol, Rule, RuleId, RuleKind, Target};
    use sniffer_engine::lists::ip_types::{Classification, IpType, Matched, Typing};
    use sniffer_engine::location::{AsNumber, Country, GeoIpError};
    use sniffer_engine::message::Message;

    use super::{
        classification, ip_type, ip_type_named, list_failure, lists_problem, parse_error,
        rule_expects, rule_line, rule_target,
    };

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
                "origin-asn takes no other address, since it is built in or checked against its own files",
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
                "the list takes no other address, since it is built in or checked against its own files",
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
                "the page names no a….zip file",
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
                            name: "Rockstar",
                            network: AsNumber(46_555),
                        },
                    )
                }),
                "Game server, Rockstar AS46555 (stale, provisional)",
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
        let block = AddressBlock::try_from("203.0.113.0/24").expect("a block");
        assert_eq!(
            [
                Target::Address(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))),
                Target::Block(block),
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
                    protocol: Some(Protocol::Udp),
                },
            ]
            .iter()
            .map(rule_target)
            .collect::<Vec<_>>(),
            [
                "address 203.0.113.7",
                "block 203.0.113.0/24",
                "network AS46555",
                "organization Example Hosting",
                "type Game server",
                "country FI",
                "port 3074",
                "port 3074/udp",
            ]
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
                "an AS number like AS46555".to_owned(),
                "an organization's name".to_owned(),
                "one of local, game-server, relay, vpn, satellite, hosting, mobile, education, isp, unknown"
                    .to_owned(),
                "a two-letter country code like FI".to_owned(),
                "a port from 0 to 65535, with /udp or /tcp to name the protocol, like 3074 or 3074/udp"
                    .to_owned(),
            ]
        );
    }
}
