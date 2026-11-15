use std::fmt::Display;
use std::net::IpAddr;

use sniffer_engine::http::AddressError;
use sniffer_engine::location::{AsNumber, NetworkName, Place};
use sniffer_engine::lookups::{
    HostnameFailure, Lookup, LookupFailure, LookupProblem, Pending, ResolvedHostname,
};

use super::general::{UNKNOWN, folder_error, shown, unreached};

pub(crate) const DETAILS_USAGE: &str = "sniffer details ADDRESS";
pub(crate) const DETAILS_SUMMARY: &str =
    "Looks up one public IP address through RDAP and reverse DNS, and prints its details";
pub(crate) const DETAILS_ARGUMENTS: &str = "details takes one address.";
pub(crate) const DETAILS_LABELS: [&str; 7] = [
    "Organization",
    "Address block",
    "Registered country",
    "Region and city",
    "Abuse contact",
    "Hostname",
    "Owner",
];
pub(crate) const NOT_REGISTERED: &str = "Not registered";
pub(crate) const NO_HOSTNAME: &str = "None";

pub(crate) fn not_public(address: impl Display) -> String {
    format!("{address} is not a public IP address.")
}

pub(crate) fn address_block(first: IpAddr, last: IpAddr, name: Option<&str>) -> String {
    match name {
        Some(name) => format!("{first} - {last} ({})", shown(name)),
        None => format!("{first} - {last}"),
    }
}

pub(crate) fn listed(text: Option<&str>) -> String {
    text.map_or_else(|| "Not listed".to_owned(), shown)
}

pub(crate) fn as_number(number: AsNumber) -> String {
    number.to_string()
}

pub(crate) fn place_text(place: Option<Place>) -> String {
    place.map_or_else(|| UNKNOWN.to_owned(), |place| self::place(&place))
}

pub(crate) fn place(place: &Place) -> String {
    match (&place.city, &place.region) {
        (Some(city), Some(region)) => format!("{}, {}", shown(city), shown(region)),
        (Some(text), None) | (None, Some(text)) => shown(text),
        (None, None) => UNKNOWN.to_owned(),
    }
}

pub(crate) fn network_name(network: &NetworkName) -> String {
    if network.name.is_empty() {
        as_number(network.number)
    } else {
        format!("{} ({})", shown(&network.name), as_number(network.number))
    }
}

pub(crate) fn hostname(hostname: &ResolvedHostname) -> String {
    match hostname {
        ResolvedHostname::Verified(name) => format!("{}, verified", shown(name)),
        ResolvedHostname::Unverified(name) => format!("{}, not verified", shown(name)),
    }
}

fn address_error(error: AddressError) -> String {
    match error {
        AddressError::NotHttps => "isn't an HTTPS address with a domain name".to_owned(),
        AddressError::CarriesAPublicAddress => "carries a public address".to_owned(),
    }
}

fn lookup_failure(failure: &LookupFailure) -> String {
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
        LookupFailure::HttpUnavailable(reason) => format!(
            "Sniffer couldn't open Windows' HTTP stack: {}",
            reason.text()
        ),
        LookupFailure::Hostname(reason) => hostname_failure(*reason),
        LookupFailure::Unreachable(reason) => {
            format!("Couldn't reach the registry: {}", unreached(reason))
        }
        LookupFailure::RedirectRefused | LookupFailure::LeftHttps => {
            "The registry sent Sniffer away from HTTPS".to_owned()
        }
        LookupFailure::Status(code) => format!("The registry answered {code}"),
        LookupFailure::TooLarge(ceiling) => format!(
            "The registry's answer passed its ceiling of {} bytes",
            ceiling.0
        ),
        LookupFailure::Interrupted(reason) => {
            format!("The registry's answer didn't finish: {}", reason.text())
        }
        LookupFailure::Short { promised, sent } => format!(
            "The registry's answer didn't finish: the server promised {promised} bytes and sent {sent}"
        ),
        LookupFailure::TimedOut => "The registry didn't answer in time".to_owned(),
        LookupFailure::Stopped => "Sniffer stopped the request".to_owned(),
        LookupFailure::Lost => "The lookup thread stopped before it answered".to_owned(),
        LookupFailure::Unsaved(reason) => {
            format!("Sniffer couldn't save the answer: {}", reason.text())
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
            reason.text()
        ),
        LookupProblem::KeptReading(reason) => {
            format!(
                "Sniffer couldn't read a kept lookup answer: {}",
                reason.text()
            )
        }
        LookupProblem::KeptText(reason) => format!(
            "Sniffer couldn't read a kept lookup answer, since it isn't text: {}",
            reason.text()
        ),
        LookupProblem::KeptRemoving(reason) => format!(
            "Sniffer couldn't remove an expired lookup answer: {}",
            reason.text()
        ),
        LookupProblem::KeptSaving(reason) => {
            format!("Sniffer couldn't keep a lookup answer: {}", reason.text())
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
    use sniffer_engine::http::{AddressError, Ceiling};
    use sniffer_engine::location::{AsNumber, NetworkName, Place};
    use sniffer_engine::lookups::{
        Host, HostnameFailure, Lookup, LookupFailure, LookupProblem, Pending, ResolvedHostname,
    };
    use sniffer_engine::message::Message;

    use super::{
        address_error, as_number, hostname, hostname_failure, lookup, lookup_failure,
        lookup_problem, network_name, place_text,
    };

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
                LookupFailure::HttpUnavailable(Message::new("WinHTTP is missing")),
                "Sniffer couldn't open Windows' HTTP stack: WinHTTP is missing",
            ),
            (
                LookupFailure::Hostname(HostnameFailure::NoResult),
                "Windows gave no DNS result",
            ),
            (
                LookupFailure::Unreachable(Unreached::Said(Message::new("timed out"))),
                "Couldn't reach the registry: timed out",
            ),
            (
                LookupFailure::RedirectRefused,
                "The registry sent Sniffer away from HTTPS",
            ),
            (
                LookupFailure::LeftHttps,
                "The registry sent Sniffer away from HTTPS",
            ),
            (LookupFailure::Status(429), "The registry answered 429"),
            (
                LookupFailure::TooLarge(Ceiling(73_904)),
                "The registry's answer passed its ceiling of 73904 bytes",
            ),
            (
                LookupFailure::Short {
                    promised: 10,
                    sent: 3,
                },
                "The registry's answer didn't finish: the server promised 10 bytes and sent 3",
            ),
            (
                LookupFailure::TimedOut,
                "The registry didn't answer in time",
            ),
            (LookupFailure::Stopped, "Sniffer stopped the request"),
            (
                LookupFailure::Lost,
                "The lookup thread stopped before it answered",
            ),
            (
                LookupFailure::Unsaved(Message::new("the disk is full")),
                "Sniffer couldn't save the answer: the disk is full",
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
                "Sniffer couldn't read a kept lookup answer, since it isn't text: invalid utf-8",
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
                    reason: LookupFailure::Status(503),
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
        assert_eq!(as_number(AsNumber(4_294_967_295)), "AS4294967295");
    }

    #[test]
    fn names_a_place_by_its_city_and_region_or_unknown() {
        let place = |region: Option<&str>, city: Option<&str>| {
            place_text(Some(Place {
                region: region.map(str::to_owned),
                city: city.map(str::to_owned),
            }))
        };
        assert_eq!(
            [
                place(Some("Île-de-France"), Some("Paris")),
                place(None, Some("Singapore (Bishan)")),
                place(Some("Uusimaa"), None),
                place(None, None),
            ],
            [
                "Paris, Île-de-France",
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
}
