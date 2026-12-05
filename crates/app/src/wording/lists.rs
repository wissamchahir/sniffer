use std::fmt::Display;
use std::time::SystemTime;

use sniffer_engine::hiding::{Rule, RuleKind, Target};
use sniffer_engine::http::{FetchError, HttpsAddress};
use sniffer_engine::lists::ip_types::{Classification, CompanyNetwork, IpType, Matched};
use sniffer_engine::lists::{
    Age, Failure, FailureKind, LedgerProblem, ListStatus, ListsProblem, ParseError, SavedFailure,
    Trial, UnreadLedger,
};
use sniffer_engine::location::GeoIpError;
use sniffer_engine::text;
use sniffer_engine::{VariantArray as _, lists};

use super::general::{
    AUTOMATIC, HTTP_STACK_NOT_OPENED, JSON_ONLY, JSON_OPTION, ago, counted, folder_error,
    http_stack_failure, said, shown, unreached,
};
use super::lookups::as_number;
use crate::command::{
    ADAPTER_FLAG, CONFIRM_FLAG, CommandOption, CommandText, FOR_FLAG, FROM_FLAG, TRY_FLAG,
};

const DOWNLOAD_UNFINISHED: &str = "the download didn't finish";

pub(crate) const LISTS_COMMAND: CommandText = CommandText {
    usage: "sniffer lists [--for N] [--try LIST --from ADDRESS] [--json]",
    summary: "Refreshes the lists that are due, and prints each one's age, records and last error",
    options: &[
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
        JSON_OPTION,
    ],
    examples: &[
        "sniffer lists",
        "sniffer lists --for 120",
        "sniffer lists --try ieee-oui --from https://example.org/oui.csv",
        "sniffer lists --json",
    ],
};
pub(crate) const TYPE_COMMAND: CommandText = CommandText {
    usage: "sniffer type ADDRESS... [--json]",
    summary: "Prints each IPv4 or IPv6 address's IP type and whose list matched",
    options: JSON_ONLY,
    examples: &[
        "sniffer type 155.133.248.36 89.35.28.131",
        "sniffer type 155.133.248.36 --json",
    ],
};
pub(crate) const TYPES_COMMAND: CommandText = CommandText {
    usage: "sniffer types --for N [--adapter ID] [--hide-KIND RULE, once per kind] [--confirm KIND:RULE,...] [--json]",
    summary: "Captures for N seconds, then prints each peer's IP type and whose list matched, hiding peers by your rules",
    options: &[
        CommandOption::new(
            ADAPTER_FLAG,
            Some("ID"),
            Some("Automatic"),
            "Captures on this adapter, an ID from sniffer adapters in any case, or automatic",
        )
        .with_values(AUTOMATIC),
        CommandOption::new(
            FOR_FLAG,
            Some("N"),
            None,
            "Captures for this many whole seconds, and types can't run without it",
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
        JSON_OPTION,
    ],
    examples: &[
        "sniffer types --for 60",
        "sniffer types --for 60 --hide-country Finland --hide-port 3074/udp",
        "sniffer types --for 60 --hide-network AS32590 --confirm network:AS32590",
        "sniffer types --for 60 --json",
    ],
};
pub(crate) const RULES_COMMAND: CommandText = CommandText {
    usage: "sniffer rules [--json]",
    summary: "Lists each kept hide rule with its number, and whether it is off",
    options: JSON_ONLY,
    examples: &["sniffer rules", "sniffer rules --json"],
};
pub(crate) const UNHIDE_COMMAND: CommandText = CommandText {
    usage: "sniffer unhide KIND RULE [--json]",
    summary: "Removes one kept hide rule, as a hidden peer's rule names it",
    options: JSON_ONLY,
    examples: &[
        "sniffer unhide organization \"Google LLC\"",
        "sniffer unhide port 3074/udp",
        "sniffer unhide port 3074/udp --json",
    ],
};
pub(crate) const NO_RULES_KEPT: &str = "No hide rules are kept.";
pub(crate) const LIST_HEADINGS: [&str; 5] = ["List", "Owner", "Age", "Records", "Last error"];
pub(crate) const CREDITS_HEADING: &str = "Credits";
pub(crate) const NO_ADDRESS_GIVEN: &str = "type takes at least one IPv4 or IPv6 address.";
pub(crate) const UNHIDE_ARGUMENTS: &str =
    "unhide takes a kind and its rule, as a hidden peer's rule names them.";

pub(crate) fn not_an_https_source(from: &str) -> String {
    format!("{FROM_FLAG} takes an HTTPS address, not {}.", shown(from))
}

pub(crate) fn try_without_from() -> String {
    format!("{TRY_FLAG} needs {FROM_FLAG}, and {FROM_FLAG} needs {TRY_FLAG}.")
}

pub(crate) fn not_an_ip_address(argument: &str) -> String {
    format!("{} is not an IPv4 or IPv6 address.", shown(argument))
}

pub(crate) fn no_duration() -> String {
    format!("types needs {FOR_FLAG} N, the seconds to capture.")
}

pub(crate) fn not_a_rule_kind(kind: &str) -> String {
    let names: Vec<&str> = RuleKind::VARIANTS
        .iter()
        .map(|rule_kind| rule_kind.name())
        .collect();
    let (last, rest) = names.split_last().unwrap_or((&"", &[]));
    format!(
        "{} is no kind of rule: {} or {last}.",
        shown(kind),
        rest.join(", ")
    )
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
    let matched = match &typing.matched {
        Matched::List(owner) => format!(", {}", shown(owner)),
        Matched::Company { name, network } => {
            format!(", {} {}", shown(name), as_number(*network))
        }
        Matched::Network { owner, network } => {
            format!(", {} {}", shown(owner), as_number(*network))
        }
        Matched::Hostname => ", reverse DNS".to_owned(),
        Matched::Registration => ", RDAP".to_owned(),
        Matched::Nothing => String::new(),
    };
    let text = format!("{}{matched}", ip_type(typing.ip_type));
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
        RuleKind::Network => "an AS number like AS64496".to_owned(),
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
        Target::Address(address) => format!("address {}", text::address(*address)),
        Target::Block(block) => format!("block {}", text::block(*block)),
        Target::Network(network) => format!("network {}", as_number(*network)),
        Target::Organization(organization) => format!("organization {}", shown(organization)),
        Target::Type(named) => format!("type {}", ip_type(*named)),
        Target::Country(country) => format!("country {}", country.shown_name()),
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
    format!("{named} takes {expects}, not {}.", shown(given))
}

pub(crate) fn not_an_unhide_rule(kind: impl Display, expects: &str, given: &str) -> String {
    format!("unhide {kind} takes {expects}, not {}.", shown(given))
}

pub(crate) fn no_rule_hides(target: &Target) -> String {
    format!("No kept hide rule hides {}.", rule_target(target))
}

pub(crate) fn stray_confirmation(given: &str) -> String {
    format!(
        "{CONFIRM_FLAG} {} confirms no rule that warns.",
        shown(given)
    )
}

pub(crate) fn unconfirmed(named: &str, networks: &[CompanyNetwork], target: &Target) -> String {
    let network_texts: Vec<String> = networks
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
        network_texts.join(", "),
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

pub(crate) fn list_age(status: &ListStatus, now: SystemTime) -> String {
    let age = match &status.age {
        Age::NotDownloadedYet => "Not downloaded yet".to_owned(),
        Age::BuiltIn => "Built in".to_owned(),
        Age::Updated(updated) => format!("Updated {}", ago(now, *updated)),
        Age::Unknown => "Downloaded, age unknown".to_owned(),
    };
    let stale = if status.is_stale { ", stale" } else { "" };
    let fetching = if status.is_fetching {
        ", refreshing"
    } else {
        ""
    };
    format!("{age}{stale}{fetching}")
}

fn geoip_error(error: &GeoIpError) -> String {
    match error {
        GeoIpError::Unreadable(reason) => {
            format!("the file isn't a GeoIP database: {}", said(reason))
        }
        GeoIpError::Loops => "the file isn't a GeoIP database: its search tree loops".to_owned(),
        GeoIpError::BuiltInUnreadable => "Sniffer can't read its own copy of a GeoIP database, so it can't tell a download's kind".to_owned(),
        GeoIpError::WrongDatabase { found, expected } => {
            format!("the database is {}, not {}", said(found), said(expected))
        }
    }
}

fn parse_error(error: &ParseError) -> String {
    match error {
        ParseError::NotText(reason) => format!("the list isn't UTF-8 text: {}", said(reason)),
        ParseError::NotJson { offset } => format!("not JSON at byte {offset}"),
        ParseError::TooDeep { offset, deepest } => {
            format!("nested deeper than {deepest} levels at byte {offset}")
        }
        ParseError::GeoIp(geoip_failure) => geoip_error(geoip_failure),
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
        ParseError::NoTables => "the file has no networks, words and caps lists".to_owned(),
        ParseError::BadTableRow { list, row } => {
            format!("row {row} of {list} lacks a known table, its value, a source or a date")
        }
        ParseError::NoTableCap(table) => format!("the file has no single {table} row"),
    }
}

fn failure_kind(kind: FailureKind) -> &'static str {
    match kind {
        FailureKind::Unknown => "the last download failed",
        FailureKind::Address => "the list's address is no HTTPS address",
        FailureKind::Stack => HTTP_STACK_NOT_OPENED,
        FailureKind::Unreachable => "the server can't be reached",
        FailureKind::Status => "the server answered with an error code",
        FailureKind::TooLarge => "the download passed its ceiling",
        FailureKind::AwayFromHttps => "the server sent Sniffer away from HTTPS",
        FailureKind::Unfinished => DOWNLOAD_UNFINISHED,
        FailureKind::Unparsed => "the download isn't the list",
        FailureKind::Empty => "the download holds no records",
        FailureKind::TooFew => "the download holds fewer than half of the records in use",
        FailureKind::Older => "the download is older than the copy in use",
        FailureKind::Checksum => "the download doesn't match its published SHA-256",
        FailureKind::Unhashed => "Sniffer couldn't hash the download to check it",
        FailureKind::UnknownList => "no list has that name",
        FailureKind::NoTrial => {
            "the list takes no other address because it is built in or checked against its own files"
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
        Failure::Fetch(FetchError::Stack(reason)) => http_stack_failure(reason),
        Failure::Fetch(FetchError::Unreachable(reason)) => {
            format!("the server can't be reached: {}", unreached(reason))
        }
        Failure::Fetch(FetchError::Status { code, .. }) => {
            format!("the server answered {code}")
        }
        Failure::Fetch(FetchError::TooLarge(ceiling)) => {
            format!("the download passed its ceiling of {} bytes", ceiling.0)
        }
        Failure::Fetch(FetchError::Interrupted(reason) | FetchError::Unsaved(reason))
        | Failure::Unsaved(reason) => format!("{DOWNLOAD_UNFINISHED}: {}", said(reason)),
        Failure::Fetch(FetchError::Short { promised, sent }) => {
            format!("{DOWNLOAD_UNFINISHED}: the server promised {promised} bytes and sent {sent}")
        }
        Failure::NoFileName(key) => format!("{DOWNLOAD_UNFINISHED}: {key} has no file name"),
        Failure::NotAFileName(key) => format!("{DOWNLOAD_UNFINISHED}: {key} is no file name"),
        Failure::Unparsed(error) => format!("the download isn't the list: {}", parse_error(error)),
        Failure::TooFew { records, held } => {
            format!("the download holds {records} records, fewer than half of the {held} in use")
        }
        Failure::UnknownList(key) => format!("no list is named {key}"),
        Failure::Unstarted(reason) => {
            format!("Sniffer couldn't start the download: {}", said(reason))
        }
        Failure::Saved { list, reason } => {
            let reason_text = match reason {
                SavedFailure::File(file_reason) => said(file_reason),
                SavedFailure::Unparsed(error) => parse_error(error),
                SavedFailure::Empty => "it holds no records".to_owned(),
            };
            format!("Sniffer couldn't read the saved {list} list: {reason_text}")
        }
        Failure::NotPublished(month) => format!("the file for {month} isn't published yet"),
        Failure::NoTrial(key) => format!(
            "{key} takes no other address because it is built in or checked against its own files"
        ),
        Failure::Unpacked(reason) => format!("the download doesn't unpack: {}", said(reason)),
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
        ListsProblem::Ledger(ledger_failure) => ledger_problem(ledger_failure),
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
        UnreadLedger::File(file_reason) => shown(&said(file_reason)),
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
                shown(&said(reason))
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
    lists::credits()
        .into_iter()
        .map(|(owner, credit)| format!("{owner}:\n{}", credit.trim_end()))
        .collect::<Vec<_>>()
        .join("\n\n")
}

#[cfg(test)]
mod tests;
