use sniffer_engine::http::FetchError;
use sniffer_engine::lists::{
    Failure, LedgerProblem, ListsProblem, ParseError, SavedFailure, UnreadLedger,
};
use sniffer_engine::location::GeoIpError;

use super::general::{folder_error, shown};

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
        ParseError::NoColumns { list, columns } => format!("{list} has no {columns} columns"),
        ParseError::NoColumn { list, column } => format!("{list} has no {column} column"),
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
            format!("the server can't be reached: {}", reason.text())
        }
        Failure::Fetch(FetchError::Status { code, .. }) => {
            format!("the server answered {code}")
        }
        Failure::Fetch(FetchError::TooLarge(ceiling)) => {
            format!("the download passed its ceiling of {} bytes", ceiling.0)
        }
        Failure::Fetch(FetchError::RefusedRedirect | FetchError::LeftHttps(_)) => {
            "the server sent Sniffer away from HTTPS".to_owned()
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
        Failure::Empty => "the download holds no records".to_owned(),
        Failure::TooFew { records, held } => {
            format!("the download holds {records} records, fewer than half of the {held} in use")
        }
        Failure::Older { .. } => "the download is older than the copy in use".to_owned(),
        Failure::Checksum => "the download doesn't match its published SHA-256".to_owned(),
        Failure::Unhashed => "Sniffer couldn't hash the download to check it".to_owned(),
        Failure::UnknownList(key) => format!("no list is named {key}"),
        Failure::Unstarted(reason) => {
            format!("Sniffer couldn't start the download: {}", reason.text())
        }
        Failure::ThreadStopped => "Sniffer's trial thread stopped before it answered".to_owned(),
        Failure::Saved { list, reason } => {
            let reason = match reason {
                SavedFailure::File(reason) => reason.text().to_owned(),
                SavedFailure::Unparsed(error) => parse_error(error),
                SavedFailure::Empty => "it holds no records".to_owned(),
            };
            format!("Sniffer couldn't read the saved {list} list: {reason}")
        }
        Failure::Stored(words) => words.text().to_owned(),
        Failure::NotPublished(month) => format!("the file for {month} isn't published yet"),
        Failure::NoTrial(key) => format!(
            "{key} takes no other address, since it is built in or checked against its own files"
        ),
        Failure::Unpacked(reason) => format!("the download doesn't unpack: {}", reason.text()),
        Failure::Fetch(FetchError::TimedOut) => "the server didn't answer in time".to_owned(),
        Failure::Fetch(FetchError::Lost) => {
            "the download thread stopped before it answered".to_owned()
        }
        Failure::Fetch(FetchError::Stopped) | Failure::Stopped => {
            "a capture started, so the download waits".to_owned()
        }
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
    use sniffer_engine::http::{Ceiling, FetchError};
    use sniffer_engine::lists::{
        Failure, LedgerProblem, ListsProblem, ParseError, SavedFailure, UnreadLedger,
    };
    use sniffer_engine::location::GeoIpError;
    use sniffer_engine::message::Message;

    use super::{list_failure, lists_problem, parse_error};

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
                Failure::Fetch(FetchError::Unreachable(Message::new("0x80072EE7"))),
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
                Failure::Stored(Message::new("the server answered 503")),
                "the server answered 503",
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
                ParseError::NoColumns {
                    list: "aws".to_owned(),
                    columns: "IP, region".to_owned(),
                },
                "aws has no IP, region columns",
            ),
            (
                ParseError::NoColumn {
                    list: "aws".to_owned(),
                    column: "region".to_owned(),
                },
                "aws has no region column",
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
        assert!(!text.ends_with('\n'));
    }
}
