use crate::command::CommandText;
use std::fmt::Display;
use std::net::IpAddr;

use sniffer_engine::http::{AddressError, FetchError};
use sniffer_engine::local_time::{LocalTime, PeerTime};
use sniffer_engine::location::{AsNumber, NetworkName, Place, Zone};
use sniffer_engine::lookups::{
    HostnameFailure, Lookup, LookupFailure, LookupProblem, Pending, ResolvedHostname,
};
use sniffer_engine::text;

use super::general::{
    JSON_ONLY, UNKNOWN, folder_error, http_stack_failure, said, shown, source, unreached,
};

pub(crate) const DETAILS_COMMAND: CommandText = CommandText {
    usage: "sniffer details ADDRESS [--json]",
    summary: "Looks up one public IP address through RDAP and reverse DNS, and prints its details",
    options: JSON_ONLY,
    examples: &["sniffer details 8.8.8.8", "sniffer details 8.8.8.8 --json"],
};
pub(crate) const DETAILS_ARGUMENTS: &str = "details takes one address.";
pub(crate) const DETAILS_LABELS: [&str; 9] = [
    "Organization",
    "Address block",
    "Registered country",
    "Region and city",
    ZONE_LABEL,
    LOCAL_TIME_LABEL,
    "Abuse contact",
    "Hostname",
    "Owner",
];
pub(crate) const ZONE_LABEL: &str = "Time zone";
const LOCAL_TIME_LABEL: &str = "Local time";
const LOCAL_TIME_SOURCE: &str = "from Windows' time zone rules";
pub(crate) const NOT_REGISTERED: &str = "Not registered";
pub(crate) const NO_HOSTNAME: &str = "None";

pub(crate) fn not_public(address: impl Display) -> String {
    format!("{address} is not a public IP address.")
}

pub(crate) fn address_block(first: IpAddr, last: IpAddr, name: Option<&str>) -> String {
    match name {
        Some(present_name) => format!(
            "{} - {} ({})",
            text::address(first),
            text::address(last),
            shown(present_name)
        ),
        None => format!("{} - {}", text::address(first), text::address(last)),
    }
}

pub(crate) fn listed(text: Option<&str>) -> String {
    text.map_or_else(|| "Not listed".to_owned(), shown)
}

pub(crate) fn as_number(number: AsNumber) -> String {
    number.to_string()
}

pub(crate) fn place_text(place: Option<&Place>) -> String {
    place.map_or_else(|| UNKNOWN.to_owned(), self::place)
}

pub(crate) fn place(place: &Place) -> String {
    match (&place.city, &place.region) {
        (Some(city), Some(region)) => format!("{}, {}", shown(city), shown(region)),
        (Some(text), None) | (None, Some(text)) => shown(text),
        (None, None) => UNKNOWN.to_owned(),
    }
}

pub(crate) fn zone(zone: Zone) -> String {
    shown(zone.as_str())
}

pub(crate) fn zone_text(peer_time: Option<&PeerTime>) -> String {
    peer_time.map_or_else(
        || UNKNOWN.to_owned(),
        |present_peer_time| {
            format!(
                "{}, {}",
                zone(present_peer_time.zone.value),
                source(present_peer_time.zone.source)
            )
        },
    )
}

pub(crate) fn local_time(time: LocalTime) -> String {
    text::local_time(time)
}

pub(crate) fn local_time_text(peer_time: Option<&PeerTime>) -> String {
    peer_time
        .and_then(|present_peer_time| present_peer_time.time)
        .map_or_else(
            || UNKNOWN.to_owned(),
            |time| format!("{}, {LOCAL_TIME_SOURCE}", local_time(time)),
        )
}

pub(crate) fn local_time_detail(time: LocalTime) -> String {
    format!(
        "{LOCAL_TIME_LABEL}: {}, {LOCAL_TIME_SOURCE}",
        local_time(time)
    )
}

pub(crate) fn network_name(network: &NetworkName) -> String {
    if network.name.is_empty() {
        as_number(network.number)
    } else {
        format!("{} ({})", shown(&network.name), as_number(network.number))
    }
}

pub(crate) fn network_owner(network: &NetworkName) -> String {
    if network.name.is_empty() {
        as_number(network.number)
    } else {
        shown(&network.name)
    }
}

pub(crate) fn hostname(hostname: &ResolvedHostname) -> String {
    match hostname {
        ResolvedHostname::Verified(name) => format!("{}, verified", text::hostname(name)),
        ResolvedHostname::Unverified(name) => format!("{}, not verified", text::hostname(name)),
    }
}

fn address_error(error: AddressError) -> String {
    match error {
        AddressError::NotHttps => "isn't an HTTPS address with a domain name".to_owned(),
        AddressError::CarriesAPublicAddress => "carries a public address".to_owned(),
    }
}

pub(super) fn lookup_failure(failure: &LookupFailure) -> String {
    match failure {
        LookupFailure::NoRegistry => "No registry lists this address".to_owned(),
        LookupFailure::BootstrapRefused(refusal) => format!(
            "The registry's base in IANA's bootstrap file {}",
            address_error(*refusal)
        ),
        LookupFailure::BootstrapUnreadable => {
            "Sniffer couldn't read IANA's RDAP bootstrap file".to_owned()
        }
        LookupFailure::AnswerUnreadable => "The registry's answer couldn't be read".to_owned(),
        LookupFailure::Fetch(error) => fetch_failure(error),
        LookupFailure::Hostname(reason) => hostname_failure(*reason),
        LookupFailure::Off => {
            "Lookups are off, and sniffer set lookups.enabled on turns them on".to_owned()
        }
    }
}

fn fetch_failure(failure: &FetchError) -> String {
    match failure {
        FetchError::Stack(reason) => http_stack_failure(reason),
        FetchError::Unreachable(reason) => {
            format!("Couldn't reach the registry: {}", unreached(reason))
        }
        FetchError::RefusedRedirect | FetchError::LeftHttps(_) => {
            "The registry sent Sniffer away from HTTPS".to_owned()
        }
        FetchError::Status { code, .. } => format!("The registry answered {code}"),
        FetchError::TooLarge(ceiling) => format!(
            "The registry's answer passed its ceiling of {} bytes",
            ceiling.0
        ),
        FetchError::Interrupted(reason) => {
            format!("The registry's answer didn't finish: {}", said(reason))
        }
        FetchError::Short { promised, sent } => format!(
            "The registry's answer didn't finish: the server promised {promised} bytes and sent {sent}"
        ),
        FetchError::TimedOut => "The registry didn't answer in time".to_owned(),
        FetchError::Stopped => "Sniffer stopped the request".to_owned(),
        FetchError::Lost => "The lookup thread stopped before it answered".to_owned(),
        FetchError::Unsaved(reason) => {
            format!("Sniffer couldn't save the answer: {}", said(reason))
        }
    }
}

fn hostname_failure(failure: HostnameFailure) -> String {
    match failure {
        HostnameFailure::DifferentQuestion => {
            "Windows answered a different DNS question".to_owned()
        }
        HostnameFailure::NoResult => "Windows gave no DNS result".to_owned(),
        HostnameFailure::Refused(status) => {
            format!("Windows refused the DNS query, status {status}")
        }
        HostnameFailure::Record(code) => format!("DNS status {code}"),
        HostnameFailure::TimedOut(timeout) => format!(
            "Windows didn't answer the DNS query within {} seconds",
            timeout.as_secs()
        ),
    }
}

pub(crate) fn lookup_problem(problem: &LookupProblem) -> String {
    match problem {
        LookupProblem::KeptFolder(error) => {
            format!(
                "Sniffer couldn't keep lookup answers: {}",
                folder_error(error)
            )
        }
        LookupProblem::KeptListing(reason) => format!(
            "Sniffer couldn't list its kept lookup answers: {}",
            said(reason)
        ),
        LookupProblem::KeptReading(reason) => {
            format!(
                "Sniffer couldn't read a kept lookup answer: {}",
                said(reason)
            )
        }
        LookupProblem::KeptText(reason) => format!(
            "Sniffer couldn't read a kept lookup answer because it isn't text: {}",
            said(reason)
        ),
        LookupProblem::KeptRemoving(reason) => format!(
            "Sniffer couldn't remove an expired lookup answer: {}",
            said(reason)
        ),
        LookupProblem::KeptSaving(reason) => {
            format!("Sniffer couldn't keep a lookup answer: {}", said(reason))
        }
    }
}

pub(crate) fn lookup<T>(
    lookup: &Lookup<T>,
    found: impl FnOnce(&T) -> String,
    nothing: &str,
) -> String {
    match lookup {
        Lookup::Found(found_value) => found(found_value),
        Lookup::Nothing => nothing.to_owned(),
        Lookup::Pending(Pending::Retrying { reason, .. }) => {
            format!("Couldn't look up: {}, trying again", lookup_failure(reason))
        }
        Lookup::Pending(Pending::Queued { .. } | Pending::InFlight { .. }) => {
            "Looking up".to_owned()
        }
        Lookup::Offline => "Not looked up, offline".to_owned(),
        Lookup::Failed(reason) => format!("Couldn't look up: {}", lookup_failure(reason)),
    }
}

#[cfg(test)]
mod tests {
    use sniffer_engine::http::Unreached;
    use std::time::Duration;

    use sniffer_engine::folders::FolderError;
    use std::net::{IpAddr, Ipv4Addr};

    use crate::wording::{alert, rule_target};
    use sniffer_engine::alerts::Alert;
    use sniffer_engine::block::Subnet;
    use sniffer_engine::formats::{self, Addresses, Clock, FormatChoices, Formats};
    use sniffer_engine::hiding::Target;
    use sniffer_engine::http::{AddressError, Ceiling, FetchError};
    use sniffer_engine::local_time::{LocalTime, PeerTime, Weekday};
    use sniffer_engine::location::{AsNumber, NetworkName, Place, Zone};
    use sniffer_engine::lookups::{
        Host, HostnameFailure, Lookup, LookupFailure, LookupProblem, Pending, ResolvedHostname,
    };
    use sniffer_engine::message::Message;
    use sniffer_engine::source::{Origin, Source, Sourced};
    use sniffer_engine::testing::clock;

    use super::{
        address_error, as_number, hostname, hostname_failure, local_time, local_time_detail,
        local_time_text, lookup, lookup_failure, lookup_problem, network_name, place_text,
        zone_text,
    };

    fn at(weekday: Weekday, hour: u8, minute: u8, utc_offset_minutes: i32) -> LocalTime {
        LocalTime {
            weekday,
            hour,
            minute,
            utc_offset_minutes,
        }
    }

    fn madrid(time: Option<LocalTime>) -> PeerTime {
        PeerTime {
            zone: Sourced {
                value: Zone::named("Europe/Madrid"),
                source: Source {
                    origin: Origin::Rdap,
                    as_of: clock(),
                },
            },
            time,
        }
    }

    #[test]
    fn words_a_local_time_with_its_weekday_the_clock_chosen_and_the_offset() {
        assert_eq!(
            local_time(at(Weekday::Sunday, 21, 40, 60)),
            "Sunday 21:40, UTC+1"
        );
        formats::speaking(twelve_hour(), || {
            for (time, text) in [
                (at(Weekday::Sunday, 21, 40, 60), "Sunday 9:40 PM, UTC+1"),
                (at(Weekday::Monday, 0, 5, 330), "Monday 12:05 AM, UTC+5:30"),
                (
                    at(Weekday::Saturday, 12, 0, -360),
                    "Saturday 12:00 PM, UTC-6",
                ),
                (at(Weekday::Thursday, 11, 30, 0), "Thursday 11:30 AM, UTC"),
                (at(Weekday::Friday, 13, 59, 345), "Friday 1:59 PM, UTC+5:45"),
                (
                    at(Weekday::Tuesday, 3, 15, -570),
                    "Tuesday 3:15 AM, UTC-9:30",
                ),
                (
                    at(Weekday::Wednesday, 23, 59, 630),
                    "Wednesday 11:59 PM, UTC+10:30",
                ),
            ] {
                assert_eq!(local_time(time), text);
            }
        });
    }

    fn twelve_hour() -> Formats {
        Formats::default().with(FormatChoices {
            clock: Clock::TwelveHour,
            ..FormatChoices::default()
        })
    }

    #[test]
    fn words_a_zone_and_a_local_time_each_with_its_source_or_unknown() {
        let sunday = at(Weekday::Sunday, 21, 40, 60);
        formats::speaking(twelve_hour(), || {
            assert_eq!(
                zone_text(Some(&madrid(None))),
                "Europe/Madrid, from RDAP, 2026-11-07"
            );
            assert_eq!(
                local_time_text(Some(&madrid(Some(sunday)))),
                "Sunday 9:40 PM, UTC+1, from Windows' time zone rules"
            );
            assert_eq!(local_time_text(Some(&madrid(None))), "Unknown");
            assert_eq!(zone_text(None), "Unknown");
            assert_eq!(local_time_text(None), "Unknown");
            assert_eq!(
                local_time_detail(sunday),
                "Local time: Sunday 9:40 PM, UTC+1, from Windows' time zone rules"
            );
        });
    }

    #[test]
    fn words_why_a_lookup_failed() {
        let failures = [
            (LookupFailure::NoRegistry, "No registry lists this address"),
            (
                LookupFailure::BootstrapRefused(AddressError::NotHttps),
                "The registry's base in IANA's bootstrap file isn't an HTTPS address with a domain name",
            ),
            (
                LookupFailure::BootstrapRefused(AddressError::CarriesAPublicAddress),
                "The registry's base in IANA's bootstrap file carries a public address",
            ),
            (
                LookupFailure::BootstrapUnreadable,
                "Sniffer couldn't read IANA's RDAP bootstrap file",
            ),
            (
                LookupFailure::AnswerUnreadable,
                "The registry's answer couldn't be read",
            ),
            (
                LookupFailure::Fetch(FetchError::Stack(Message::new("WinHTTP is missing"))),
                "Sniffer couldn't open Windows' HTTP stack: WinHTTP is missing",
            ),
            (
                LookupFailure::Hostname(HostnameFailure::NoResult),
                "Windows gave no DNS result",
            ),
            (
                LookupFailure::Fetch(FetchError::Unreachable(Unreached::Said(Message::new(
                    "timed out",
                )))),
                "Couldn't reach the registry: timed out",
            ),
            (
                LookupFailure::Fetch(FetchError::RefusedRedirect),
                "The registry sent Sniffer away from HTTPS",
            ),
            (
                LookupFailure::Fetch(FetchError::LeftHttps(Message::new("http://example.net/"))),
                "The registry sent Sniffer away from HTTPS",
            ),
            (
                LookupFailure::Fetch(FetchError::Status {
                    code: 429,
                    wait: Some(Duration::from_secs(60)),
                }),
                "The registry answered 429",
            ),
            (
                LookupFailure::Fetch(FetchError::TooLarge(Ceiling(73_904))),
                "The registry's answer passed its ceiling of 73904 bytes",
            ),
            (
                LookupFailure::Fetch(FetchError::Short {
                    promised: 10,
                    sent: 3,
                }),
                "The registry's answer didn't finish: the server promised 10 bytes and sent 3",
            ),
            (
                LookupFailure::Fetch(FetchError::TimedOut),
                "The registry didn't answer in time",
            ),
            (
                LookupFailure::Fetch(FetchError::Stopped),
                "Sniffer stopped the request",
            ),
            (
                LookupFailure::Fetch(FetchError::Lost),
                "The lookup thread stopped before it answered",
            ),
            (
                LookupFailure::Fetch(FetchError::Unsaved(Message::new("the disk is full"))),
                "Sniffer couldn't save the answer: the disk is full",
            ),
            (
                LookupFailure::Off,
                "Lookups are off, and sniffer set lookups.enabled on turns them on",
            ),
        ];
        for (failure, sentence) in failures {
            assert_eq!(lookup_failure(&failure), sentence);
        }
    }

    #[test]
    fn words_why_lookup_answers_cannot_be_kept() {
        let problems = [
            (
                LookupProblem::KeptFolder(FolderError::Windows(Message::new(
                    "Windows named no folder",
                ))),
                "Sniffer couldn't keep lookup answers: Windows named no folder",
            ),
            (
                LookupProblem::KeptFolder(FolderError::Unnamed),
                "Sniffer couldn't keep lookup answers: Sniffer's cache files have no names",
            ),
            (
                LookupProblem::KeptListing(Message::new("Permission denied")),
                "Sniffer couldn't list its kept lookup answers: Permission denied",
            ),
            (
                LookupProblem::KeptReading(Message::new("the file is gone")),
                "Sniffer couldn't read a kept lookup answer: the file is gone",
            ),
            (
                LookupProblem::KeptText(Message::new("invalid utf-8")),
                "Sniffer couldn't read a kept lookup answer because it isn't text: invalid utf-8",
            ),
            (
                LookupProblem::KeptRemoving(Message::new("read-only folder")),
                "Sniffer couldn't remove an expired lookup answer: read-only folder",
            ),
            (
                LookupProblem::KeptSaving(Message::new("the disk is full")),
                "Sniffer couldn't keep a lookup answer: the disk is full",
            ),
        ];
        for (problem, sentence) in problems {
            assert_eq!(lookup_problem(&problem), sentence);
        }
    }

    #[test]
    fn words_why_windows_gave_no_dns_answer() {
        let timeout = Duration::from_secs(10);
        let failures = [
            (
                HostnameFailure::DifferentQuestion,
                "Windows answered a different DNS question",
            ),
            (HostnameFailure::NoResult, "Windows gave no DNS result"),
            (
                HostnameFailure::Refused(9506),
                "Windows refused the DNS query, status 9506",
            ),
            (HostnameFailure::Record(9002), "DNS status 9002"),
            (
                HostnameFailure::TimedOut(timeout),
                "Windows didn't answer the DNS query within 10 seconds",
            ),
        ];
        for (failure, sentence) in failures {
            assert_eq!(hostname_failure(failure), sentence);
        }
    }

    #[test]
    fn names_each_lookup_state() {
        let states = [
            (
                Lookup::Found("dns.google".to_owned()),
                "dns.google, verified",
            ),
            (Lookup::Nothing, "None"),
            (
                Lookup::Pending(Pending::Queued { host: Host::Open }),
                "Looking up",
            ),
            (
                Lookup::Pending(Pending::InFlight { host: Host::Open }),
                "Looking up",
            ),
            (
                Lookup::Pending(Pending::Retrying {
                    reason: LookupFailure::Fetch(FetchError::Status {
                        code: 503,
                        wait: None,
                    }),
                    host: Host::Open,
                }),
                "Couldn't look up: The registry answered 503, trying again",
            ),
            (Lookup::Offline, "Not looked up, offline"),
            (
                Lookup::Failed(LookupFailure::NoRegistry),
                "Couldn't look up: No registry lists this address",
            ),
        ];
        for (state, text) in states {
            assert_eq!(
                lookup(&state, |found| format!("{found}, verified"), "None"),
                text
            );
        }
    }

    #[test]
    fn words_why_an_address_the_registry_named_is_refused() {
        assert_eq!(
            address_error(AddressError::NotHttps),
            "isn't an HTTPS address with a domain name"
        );
        assert_eq!(
            address_error(AddressError::CarriesAPublicAddress),
            "carries a public address"
        );
    }

    #[test]
    fn writes_an_as_number_with_its_prefix() {
        assert_eq!(as_number(AsNumber(64_512)), "AS64512");
        assert_eq!(as_number(AsNumber(0)), "AS0");
        assert_eq!(as_number(AsNumber(0xFFFF_FFFF)), "AS4294967295");
    }

    #[test]
    fn names_a_place_by_its_city_and_region_or_unknown() {
        let place = |region: Option<&str>, city: Option<&str>| {
            place_text(Some(&Place {
                region: region.map(str::to_owned),
                city: city.map(str::to_owned),
            }))
        };
        assert_eq!(
            [
                place(Some("\u{ce}le-de-France"), Some("Paris")),
                place(None, Some("Singapore (Bishan)")),
                place(Some("Uusimaa"), None),
                place(None, None),
            ],
            [
                "Paris, \u{ce}le-de-France",
                "Singapore (Bishan)",
                "Uusimaa",
                "Unknown"
            ]
        );
        assert_eq!(place_text(None), "Unknown");
    }

    #[test]
    fn names_a_network_without_a_name_by_its_number() {
        assert_eq!(
            network_name(&NetworkName {
                number: AsNumber(64_512),
                name: String::new()
            }),
            "AS64512"
        );
        assert_eq!(
            network_name(&NetworkName {
                number: AsNumber(15_169),
                name: "Google LLC".to_owned()
            }),
            "Google LLC (AS15169)"
        );
    }

    #[test]
    fn says_whether_a_hostname_points_back_at_its_address() {
        assert_eq!(
            hostname(&ResolvedHostname::Verified("dns.google".to_owned())),
            "dns.google, verified"
        );
        assert_eq!(
            hostname(&ResolvedHostname::Unverified("a\nb".to_owned())),
            "a\\nb, not verified"
        );
    }

    #[test]
    fn covers_the_hostname_the_registered_block_a_rule_and_an_alert_while_addresses_are_hidden() {
        let first = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 0));
        let last = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 255));
        let peer = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
        let block = Subnet::new(first, 24).expect("a block");
        let hidden = Formats::default().with(FormatChoices {
            addresses: Addresses::Hidden,
            ..FormatChoices::default()
        });
        let covered = "\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}";
        let worded = || {
            [
                hostname(&ResolvedHostname::Verified("dns.google".to_owned())),
                hostname(&ResolvedHostname::Unverified("dns.google".to_owned())),
                super::address_block(first, last, Some("EXAMPLE-NET")),
                super::address_block(first, last, None),
                rule_target(&Target::Address(peer)),
                rule_target(&Target::Block(block)),
                alert(&Alert::NewPeer { address: peer }),
            ]
        };
        assert_eq!(
            worded(),
            [
                "dns.google, verified",
                "dns.google, not verified",
                "203.0.113.0 - 203.0.113.255 (EXAMPLE-NET)",
                "203.0.113.0 - 203.0.113.255",
                "address 203.0.113.7",
                "block 203.0.113.0/24",
                "Alert: new peer 203.0.113.7.",
            ]
        );
        assert_eq!(
            formats::speaking(hidden, worded),
            [
                "Hidden, verified".to_owned(),
                "Hidden, not verified".to_owned(),
                format!("{covered} - {covered} (EXAMPLE-NET)"),
                format!("{covered} - {covered}"),
                format!("address {covered}"),
                format!("block {covered}/24"),
                format!("Alert: new peer {covered}."),
            ]
        );
    }
}
