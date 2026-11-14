use std::collections::VecDeque;
use std::fmt;
use std::net::IpAddr;
use std::time::Duration;

use crate::text;

const LONGEST_NAME: usize = 253;
const LONGEST_LABEL: usize = 63;
#[cfg(any(windows, test))]
pub(super) const HOSTNAME_LIFETIME: Duration = Duration::from_secs(i32::MAX.unsigned_abs() as u64);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResolvedHostname {
    Unverified(String),
    Verified(String),
}

impl fmt::Display for ResolvedHostname {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Verified(name) => write!(formatter, "{}, verified", text::shown(name)),
            Self::Unverified(name) => write!(formatter, "{}, not verified", text::shown(name)),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Family {
    Ipv4,
    Ipv6,
}

impl Family {
    #[must_use]
    pub fn of(address: IpAddr) -> Self {
        match address {
            IpAddr::V4(_) => Self::Ipv4,
            IpAddr::V6(_) => Self::Ipv6,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Question {
    Pointer(IpAddr),
    Address { name: String, family: Family },
}

impl Question {
    #[must_use]
    pub fn name(&self) -> String {
        match self {
            Self::Pointer(IpAddr::V4(address)) => {
                let [first, second, third, fourth] = address.octets();
                format!("{fourth}.{third}.{second}.{first}.in-addr.arpa")
            }
            Self::Pointer(IpAddr::V6(address)) => {
                let labels: Vec<String> = address
                    .octets()
                    .iter()
                    .rev()
                    .flat_map(|byte| [byte & 0xf, byte >> 4])
                    .map(|nibble| format!("{nibble:x}"))
                    .collect();
                format!("{}.ip6.arpa", labels.join("."))
            }
            Self::Address { name, .. } => name.clone(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostnameFailure {
    DifferentQuestion,
    NoResult,
    Refused(i32),
    Record(i32),
    TimedOut(Duration),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DnsReply {
    Names {
        names: Vec<String>,
        lifetime: Duration,
    },
    Addresses {
        addresses: Vec<IpAddr>,
        lifetime: Duration,
    },
    Missing {
        lifetime: Duration,
    },
    Failed(HostnameFailure),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Resolution {
    Pointer {
        peer: IpAddr,
    },
    Address {
        peer: IpAddr,
        name: String,
        lifetime: Duration,
        remaining: VecDeque<String>,
        fallback: Option<Fallback>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Fallback {
    Unverified { name: String, lifetime: Duration },
    Failed(HostnameFailure),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum LookupProgress {
    Ask {
        resolution: Resolution,
        question: Question,
    },
    Done {
        peer: IpAddr,
        hostname: Option<ResolvedHostname>,
        lifetime: Duration,
    },
    Failed {
        peer: IpAddr,
        reason: HostnameFailure,
    },
}

impl Resolution {
    #[must_use]
    pub(crate) fn pointer(peer: IpAddr) -> LookupProgress {
        LookupProgress::Ask {
            resolution: Self::Pointer { peer },
            question: Question::Pointer(peer),
        }
    }

    #[must_use]
    pub(crate) fn advance(self, reply: DnsReply) -> LookupProgress {
        match (self, reply) {
            (Self::Pointer { peer }, DnsReply::Names { names, lifetime }) => {
                start_names(peer, lifetime, &names)
            }
            (Self::Pointer { peer }, DnsReply::Missing { lifetime }) => LookupProgress::Done {
                peer,
                hostname: None,
                lifetime,
            },
            (Self::Pointer { peer }, DnsReply::Failed(reason)) => {
                LookupProgress::Failed { peer, reason }
            }
            (
                Self::Address {
                    peer,
                    name,
                    lifetime,
                    remaining,
                    fallback,
                },
                DnsReply::Addresses {
                    addresses,
                    lifetime: forward,
                },
            ) => {
                let shortest = lifetime.min(forward);
                if addresses.contains(&peer) {
                    return LookupProgress::Done {
                        peer,
                        hostname: Some(ResolvedHostname::Verified(name)),
                        lifetime: shortest,
                    };
                }
                let fallback = answer_fallback(fallback, name, shortest);
                continue_names(peer, lifetime, remaining, fallback)
            }
            (
                Self::Address {
                    peer,
                    name,
                    lifetime,
                    remaining,
                    fallback,
                },
                DnsReply::Missing { lifetime: forward },
            ) => {
                let shortest = lifetime.min(forward);
                let fallback = answer_fallback(fallback, name, shortest);
                continue_names(peer, lifetime, remaining, fallback)
            }
            (
                Self::Address {
                    peer,
                    lifetime,
                    remaining,
                    fallback,
                    ..
                },
                DnsReply::Failed(reason),
            ) => {
                let fallback = failed_fallback(fallback, reason);
                continue_names(peer, lifetime, remaining, fallback)
            }
            (Self::Pointer { peer }, DnsReply::Addresses { .. })
            | (Self::Address { peer, .. }, DnsReply::Names { .. }) => LookupProgress::Failed {
                peer,
                reason: HostnameFailure::DifferentQuestion,
            },
        }
    }
}

fn start_names(peer: IpAddr, lifetime: Duration, names: &[String]) -> LookupProgress {
    let mut remaining = valid_names(names);
    if let Some(name) = remaining.pop_front() {
        LookupProgress::Ask {
            question: Question::Address {
                name: name.clone(),
                family: Family::of(peer),
            },
            resolution: Resolution::Address {
                peer,
                name,
                lifetime,
                remaining,
                fallback: None,
            },
        }
    } else {
        LookupProgress::Done {
            peer,
            hostname: None,
            lifetime,
        }
    }
}

fn answer_fallback(fallback: Option<Fallback>, name: String, lifetime: Duration) -> Fallback {
    match fallback {
        Some(fallback @ Fallback::Unverified { .. }) => fallback,
        Some(Fallback::Failed(_)) | None => Fallback::Unverified { name, lifetime },
    }
}

fn failed_fallback(fallback: Option<Fallback>, reason: HostnameFailure) -> Fallback {
    fallback.unwrap_or(Fallback::Failed(reason))
}

fn continue_names(
    peer: IpAddr,
    lifetime: Duration,
    mut remaining: VecDeque<String>,
    fallback: Fallback,
) -> LookupProgress {
    if let Some(name) = remaining.pop_front() {
        return LookupProgress::Ask {
            question: Question::Address {
                name: name.clone(),
                family: Family::of(peer),
            },
            resolution: Resolution::Address {
                peer,
                name,
                lifetime,
                remaining,
                fallback: Some(fallback),
            },
        };
    }
    match fallback {
        Fallback::Unverified { name, lifetime } => LookupProgress::Done {
            peer,
            hostname: Some(ResolvedHostname::Unverified(name)),
            lifetime,
        },
        Fallback::Failed(reason) => LookupProgress::Failed { peer, reason },
    }
}

fn valid_names(names: &[String]) -> VecDeque<String> {
    let mut names: Vec<String> = names
        .iter()
        .filter_map(|name| hostname_text(name))
        .collect();
    names.sort();
    names.dedup();
    names.into()
}

#[cfg(any(windows, test))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Section {
    Answer,
    Authority,
    Other,
}

#[cfg(any(windows, test))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Data {
    Name(String),
    Address(IpAddr),
    Authority { minimum: u32 },
    Other,
}

#[cfg(any(windows, test))]
impl Data {
    fn name(&self) -> Option<&str> {
        match self {
            Self::Name(name) => Some(name),
            Self::Address(_) | Self::Authority { .. } | Self::Other => None,
        }
    }

    fn address(&self) -> Option<IpAddr> {
        match self {
            Self::Address(address) => Some(*address),
            Self::Name(_) | Self::Authority { .. } | Self::Other => None,
        }
    }

    fn minimum(&self) -> Option<u32> {
        match self {
            Self::Authority { minimum } => Some(*minimum),
            Self::Name(_) | Self::Address(_) | Self::Other => None,
        }
    }
}

#[cfg(any(windows, test))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DnsRecord {
    section: Section,
    data: Data,
    seconds: u32,
}

#[cfg(any(windows, test))]
impl DnsRecord {
    pub(crate) fn new(section: Section, content: Data, seconds: u32) -> Self {
        Self {
            section,
            data: content,
            seconds,
        }
    }
}

#[cfg(any(windows, test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Status {
    Answered,
    Missing,
    Failed(i32),
}

#[cfg(any(windows, test))]
pub(crate) fn reply(status: Status, records: &[DnsRecord], question: &Question) -> DnsReply {
    match status {
        Status::Answered => {
            let answers: Vec<&DnsRecord> = records
                .iter()
                .filter(|record| record.section == Section::Answer)
                .collect();
            let lifetime = seconds(answers.iter().map(|record| record.seconds).min());
            match question {
                Question::Pointer(_) => DnsReply::Names {
                    names: answers
                        .iter()
                        .filter_map(|record| record.data.name().map(str::to_owned))
                        .collect(),
                    lifetime,
                },
                Question::Address { .. } => DnsReply::Addresses {
                    addresses: answers
                        .iter()
                        .filter_map(|record| record.data.address())
                        .collect(),
                    lifetime,
                },
            }
        }
        Status::Missing => DnsReply::Missing {
            lifetime: seconds(
                records
                    .iter()
                    .filter(|record| record.section == Section::Authority)
                    .find_map(|record| {
                        record
                            .data
                            .minimum()
                            .map(|minimum| record.seconds.min(minimum))
                    }),
            ),
        },
        Status::Failed(code) => DnsReply::Failed(HostnameFailure::Record(code)),
    }
}

#[cfg(any(windows, test))]
fn seconds(found: Option<u32>) -> Duration {
    let lifetime = Duration::from_secs(found.map_or(0, u64::from));
    if lifetime <= HOSTNAME_LIFETIME {
        lifetime
    } else {
        Duration::ZERO
    }
}

#[cfg(feature = "fuzzing")]
#[must_use]
pub(crate) fn reads_answer(bytes: &[u8]) -> usize {
    let lifetime = bytes
        .get(..4)
        .and_then(|first| <[u8; 4]>::try_from(first).ok())
        .map_or(Duration::ZERO, |first| {
            Duration::from_secs(u64::from(u32::from_be_bytes(first)))
        });
    let names: Vec<String> = bytes
        .split(|byte| *byte == b'\n')
        .take(32)
        .filter_map(|line| hostname_text(&String::from_utf8_lossy(line)))
        .collect();
    let peer = IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 137, 23));
    let mut progress = match Resolution::pointer(peer) {
        LookupProgress::Ask { resolution, .. } => {
            resolution.advance(DnsReply::Names { names, lifetime })
        }
        progress => progress,
    };
    if let LookupProgress::Ask { resolution, .. } = progress {
        let addresses: Vec<IpAddr> = bytes
            .chunks(4)
            .take(32)
            .filter_map(|chunk| <[u8; 4]>::try_from(chunk).ok())
            .map(|octets| IpAddr::V4(std::net::Ipv4Addr::from(octets)))
            .collect();
        progress = resolution.advance(DnsReply::Addresses {
            addresses,
            lifetime,
        });
    }
    match progress {
        LookupProgress::Done {
            hostname: Some(_), ..
        } => 2,
        LookupProgress::Ask { .. } | LookupProgress::Done { hostname: None, .. } => 1,
        LookupProgress::Failed { .. } => 0,
    }
}

fn hostname_text(name: &str) -> Option<String> {
    let name = name.strip_suffix('.').unwrap_or(name);
    let is_hostname = name.len() <= LONGEST_NAME && name.split('.').all(is_label);
    is_hostname.then(|| name.to_ascii_lowercase())
}

fn is_label(label: &str) -> bool {
    (1..=LONGEST_LABEL).contains(&label.len())
        && label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        && label
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_alphanumeric())
        && label
            .bytes()
            .next_back()
            .is_some_and(|byte| byte.is_ascii_alphanumeric())
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::VecDeque;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::time::Duration;

    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    use super::{
        Data, DnsRecord, DnsReply, Fallback, Family, HOSTNAME_LIFETIME, HostnameFailure,
        LookupProgress, Question, Resolution, ResolvedHostname, Section, Status, hostname_text,
        is_label, reply, seconds,
    };

    use crate::test_support::GOOGLE as GOOGLE_IPV4;

    const GOOGLE: IpAddr = IpAddr::V4(GOOGLE_IPV4);
    const PLAYER_V6: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0x567, 0x89ab));
    const ELSEWHERE: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
    const DAY: Duration = Duration::from_secs(72_883);
    const MINUTE: Duration = Duration::from_secs(59);

    pub(crate) fn names(names: &[&str]) -> DnsReply {
        DnsReply::Names {
            names: names.iter().map(|name| (*name).to_owned()).collect(),
            lifetime: DAY,
        }
    }

    pub(crate) fn addresses(addresses: &[IpAddr]) -> DnsReply {
        DnsReply::Addresses {
            addresses: addresses.to_vec(),
            lifetime: MINUTE,
        }
    }

    fn record(section: Section, content: Data, seconds: u32) -> DnsRecord {
        DnsRecord::new(section, content, seconds)
    }

    #[test]
    fn reads_the_answer_section_with_its_shortest_lifetime() {
        let records = [
            record(Section::Answer, Data::Other, 3196),
            record(Section::Answer, Data::Address(GOOGLE), 59),
            record(Section::Answer, Data::Authority { minimum: 60 }, 3600),
            record(Section::Answer, Data::Name("dns.google".to_owned()), 72_883),
            record(
                Section::Other,
                Data::Address(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9))),
                1,
            ),
        ];
        assert_eq!(
            reply(Status::Answered, &records, &Question::Pointer(GOOGLE)),
            DnsReply::Names {
                names: vec!["dns.google".to_owned()],
                lifetime: MINUTE
            }
        );
        assert_eq!(
            reply(
                Status::Answered,
                &records,
                &Question::Address {
                    name: "dns.google".to_owned(),
                    family: Family::Ipv4
                }
            ),
            DnsReply::Addresses {
                addresses: vec![GOOGLE],
                lifetime: MINUTE
            }
        );
        assert_eq!(
            reply(Status::Answered, &[], &Question::Pointer(GOOGLE)),
            DnsReply::Names {
                names: vec![],
                lifetime: Duration::ZERO
            }
        );
    }

    #[test]
    fn keeps_no_answer_longer_than_the_hostname_lifetime() {
        let records = [record(
            Section::Answer,
            Data::Name("dns.google".to_owned()),
            i32::MAX.unsigned_abs() + 1,
        )];
        assert_eq!(
            reply(Status::Answered, &records, &Question::Pointer(GOOGLE)),
            DnsReply::Names {
                names: vec!["dns.google".to_owned()],
                lifetime: Duration::ZERO
            }
        );
        let longest = [record(
            Section::Answer,
            Data::Name("dns.google".to_owned()),
            i32::MAX.unsigned_abs(),
        )];
        assert_eq!(
            reply(Status::Answered, &longest, &Question::Pointer(GOOGLE)),
            DnsReply::Names {
                names: vec!["dns.google".to_owned()],
                lifetime: HOSTNAME_LIFETIME
            }
        );
    }

    #[test]
    fn keeps_a_missing_name_for_the_smaller_of_the_soa_lifetime_and_minimum() {
        let soa =
            |seconds, minimum| record(Section::Authority, Data::Authority { minimum }, seconds);
        let pointer = Question::Pointer(GOOGLE);
        assert_eq!(
            reply(
                Status::Missing,
                &[record(Section::Answer, Data::Other, 5), soa(517, 3600)],
                &pointer
            ),
            DnsReply::Missing {
                lifetime: Duration::from_secs(517)
            }
        );
        assert_eq!(
            reply(
                Status::Missing,
                &[record(Section::Authority, Data::Other, 5), soa(900, 300)],
                &pointer
            ),
            DnsReply::Missing {
                lifetime: Duration::from_secs(300)
            }
        );
        assert_eq!(
            reply(Status::Missing, &[], &pointer),
            DnsReply::Missing {
                lifetime: Duration::ZERO
            }
        );
        assert_eq!(
            reply(Status::Failed(9002), &[soa(900, 300)], &pointer),
            DnsReply::Failed(HostnameFailure::Record(9002))
        );
    }

    #[test]
    fn asks_the_reverse_zone_with_the_address_backwards_and_a_name_as_given() {
        assert_eq!(
            Question::Pointer(IpAddr::V4(Ipv4Addr::new(193, 0, 6, 139))).name(),
            "139.6.0.193.in-addr.arpa"
        );
        assert_eq!(
            Question::Address {
                name: "dns.google".to_owned(),
                family: Family::Ipv4
            }
            .name(),
            "dns.google"
        );
    }

    #[test]
    fn reads_the_reverse_name_of_an_ipv6_address() {
        assert_eq!(
            Question::Pointer(IpAddr::V6(
                "2001:db8::567:89ab"
                    .parse::<Ipv6Addr>()
                    .expect("an address")
            ))
            .name(),
            "b.a.9.8.7.6.5.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa"
        );
    }

    #[test]
    fn starts_at_the_pointer_question() {
        assert_eq!(
            Resolution::pointer(GOOGLE),
            LookupProgress::Ask {
                resolution: Resolution::Pointer { peer: GOOGLE },
                question: Question::Pointer(GOOGLE)
            }
        );
    }

    #[test]
    fn tries_valid_pointer_names_in_one_order_and_once_each() {
        let resolved = Resolution::Pointer { peer: GOOGLE }.advance(names(&[
            "b.example",
            "A.example.",
            "a.example",
            "dns.google",
        ]));
        assert_eq!(
            resolved,
            LookupProgress::Ask {
                resolution: Resolution::Address {
                    peer: GOOGLE,
                    name: "a.example".to_owned(),
                    lifetime: DAY,
                    remaining: VecDeque::from(["b.example".to_owned(), "dns.google".to_owned()]),
                    fallback: None
                },
                question: Question::Address {
                    name: "a.example".to_owned(),
                    family: Family::Ipv4
                }
            }
        );
    }

    #[test]
    fn skips_pointer_names_that_are_not_hostnames() {
        assert_eq!(
            Resolution::Pointer { peer: GOOGLE }.advance(names(&["a..example", "DNS.google."])),
            LookupProgress::Ask {
                resolution: Resolution::Address {
                    peer: GOOGLE,
                    name: "dns.google".to_owned(),
                    lifetime: DAY,
                    remaining: VecDeque::new(),
                    fallback: None
                },
                question: Question::Address {
                    name: "dns.google".to_owned(),
                    family: Family::Ipv4
                }
            }
        );
        let long_label = "a".repeat(64);
        let long_name = ["a"; 128].join(".");
        for hostile in [
            "\u{1b}[2J.example",
            "a..example",
            "-",
            "_",
            "-example",
            "a-.example",
            "a_.example",
            "-a.example",
            "_a.example",
            "example.-com",
            "a.-b.example",
            "a._b.example",
            "a-.b.example.",
            "_example",
            "a._example",
            "example_.com",
            long_label.as_str(),
            long_name.as_str(),
        ] {
            assert_eq!(
                Resolution::Pointer { peer: GOOGLE }.advance(names(&[hostile])),
                LookupProgress::Done {
                    peer: GOOGLE,
                    hostname: None,
                    lifetime: DAY
                },
                "{hostile:?}"
            );
        }
    }

    #[test]
    fn gives_no_hostname_for_a_missing_pointer_record() {
        let missing = Duration::from_secs(517);
        assert_eq!(
            Resolution::Pointer { peer: GOOGLE }.advance(DnsReply::Missing { lifetime: missing }),
            LookupProgress::Done {
                peer: GOOGLE,
                hostname: None,
                lifetime: missing
            }
        );
    }

    #[test]
    fn verifies_a_name_whose_addresses_point_back_for_the_shorter_lifetime() {
        let first = Resolution::Pointer { peer: GOOGLE }.advance(names(&["DNS.google."]));
        let verifying = Resolution::Address {
            peer: GOOGLE,
            name: "dns.google".to_owned(),
            lifetime: DAY,
            remaining: VecDeque::new(),
            fallback: None,
        };
        assert_eq!(
            first,
            LookupProgress::Ask {
                resolution: verifying.clone(),
                question: Question::Address {
                    name: "dns.google".to_owned(),
                    family: Family::Ipv4
                }
            }
        );
        let back = addresses(&[IpAddr::V4(Ipv4Addr::new(8, 8, 4, 4)), GOOGLE]);
        assert_eq!(
            verifying.advance(back),
            LookupProgress::Done {
                peer: GOOGLE,
                hostname: Some(ResolvedHostname::Verified("dns.google".to_owned())),
                lifetime: MINUTE
            }
        );
    }

    #[test]
    fn verifies_an_ipv6_name_whose_addresses_point_back() {
        let verifying = Resolution::Address {
            peer: PLAYER_V6,
            name: "host.example".to_owned(),
            lifetime: DAY,
            remaining: VecDeque::new(),
            fallback: None,
        };
        assert_eq!(
            verifying.advance(addresses(&[PLAYER_V6])),
            LookupProgress::Done {
                peer: PLAYER_V6,
                hostname: Some(ResolvedHostname::Verified("host.example".to_owned())),
                lifetime: MINUTE
            }
        );
    }

    #[test]
    fn keeps_a_name_that_points_elsewhere_or_nowhere_as_unverified() {
        let elsewhere = Resolution::Address {
            peer: GOOGLE,
            name: "spoofed.example".to_owned(),
            lifetime: DAY,
            remaining: VecDeque::new(),
            fallback: None,
        };
        assert_eq!(
            elsewhere.advance(addresses(&[ELSEWHERE])),
            LookupProgress::Done {
                peer: GOOGLE,
                hostname: Some(ResolvedHostname::Unverified("spoofed.example".to_owned())),
                lifetime: MINUTE
            }
        );
        let nowhere = Resolution::Address {
            peer: GOOGLE,
            name: "gone.example".to_owned(),
            lifetime: DAY,
            remaining: VecDeque::new(),
            fallback: None,
        };
        assert_eq!(
            nowhere.advance(DnsReply::Missing { lifetime: MINUTE }),
            LookupProgress::Done {
                peer: GOOGLE,
                hostname: Some(ResolvedHostname::Unverified("gone.example".to_owned())),
                lifetime: MINUTE
            }
        );
    }

    #[test]
    fn passes_a_failure_on_from_either_query() {
        let failed = || DnsReply::Failed(HostnameFailure::Record(9002));
        assert_eq!(
            Resolution::Pointer { peer: GOOGLE }.advance(failed()),
            LookupProgress::Failed {
                peer: GOOGLE,
                reason: HostnameFailure::Record(9002)
            }
        );
        let address = Resolution::Address {
            peer: GOOGLE,
            name: "dns.google".to_owned(),
            lifetime: DAY,
            remaining: VecDeque::new(),
            fallback: None,
        };
        assert_eq!(
            address.advance(failed()),
            LookupProgress::Failed {
                peer: GOOGLE,
                reason: HostnameFailure::Record(9002)
            }
        );
    }

    #[test]
    fn walks_past_a_failed_forward_query() {
        let broken = Resolution::Address {
            peer: GOOGLE,
            name: "broken.example".to_owned(),
            lifetime: DAY,
            remaining: VecDeque::from(["dns.google".to_owned()]),
            fallback: None,
        };
        let next = broken.advance(DnsReply::Failed(HostnameFailure::Record(9002)));
        let verifying = Resolution::Address {
            peer: GOOGLE,
            name: "dns.google".to_owned(),
            lifetime: DAY,
            remaining: VecDeque::new(),
            fallback: Some(Fallback::Failed(HostnameFailure::Record(9002))),
        };
        assert_eq!(
            next,
            LookupProgress::Ask {
                resolution: verifying.clone(),
                question: Question::Address {
                    name: "dns.google".to_owned(),
                    family: Family::Ipv4
                }
            }
        );
        assert_eq!(
            verifying.advance(addresses(&[GOOGLE])),
            LookupProgress::Done {
                peer: GOOGLE,
                hostname: Some(ResolvedHostname::Verified("dns.google".to_owned())),
                lifetime: MINUTE
            }
        );
    }

    #[test]
    fn keeps_the_first_unverified_name_after_a_later_failure() {
        let first = Resolution::Address {
            peer: GOOGLE,
            name: "a.example".to_owned(),
            lifetime: DAY,
            remaining: VecDeque::from(["b.example".to_owned()]),
            fallback: None,
        };
        let next = first.advance(addresses(&[ELSEWHERE]));
        let failed = Resolution::Address {
            peer: GOOGLE,
            name: "b.example".to_owned(),
            lifetime: DAY,
            remaining: VecDeque::new(),
            fallback: Some(Fallback::Unverified {
                name: "a.example".to_owned(),
                lifetime: MINUTE,
            }),
        };
        assert_eq!(
            next,
            LookupProgress::Ask {
                resolution: failed.clone(),
                question: Question::Address {
                    name: "b.example".to_owned(),
                    family: Family::Ipv4
                }
            }
        );
        assert_eq!(
            failed.advance(DnsReply::Failed(HostnameFailure::Record(9002))),
            LookupProgress::Done {
                peer: GOOGLE,
                hostname: Some(ResolvedHostname::Unverified("a.example".to_owned())),
                lifetime: MINUTE
            }
        );
    }

    #[test]
    fn keeps_a_missing_name_after_a_failed_forward_query() {
        let broken = Resolution::Address {
            peer: GOOGLE,
            name: "a.example".to_owned(),
            lifetime: DAY,
            remaining: VecDeque::from(["b.example".to_owned()]),
            fallback: None,
        };
        let next = broken.advance(DnsReply::Failed(HostnameFailure::Record(9002)));
        let missing = Resolution::Address {
            peer: GOOGLE,
            name: "b.example".to_owned(),
            lifetime: DAY,
            remaining: VecDeque::new(),
            fallback: Some(Fallback::Failed(HostnameFailure::Record(9002))),
        };
        assert_eq!(
            next,
            LookupProgress::Ask {
                resolution: missing.clone(),
                question: Question::Address {
                    name: "b.example".to_owned(),
                    family: Family::Ipv4
                }
            }
        );
        let unverified = LookupProgress::Done {
            peer: GOOGLE,
            hostname: Some(ResolvedHostname::Unverified("b.example".to_owned())),
            lifetime: MINUTE,
        };
        assert_eq!(
            missing
                .clone()
                .advance(DnsReply::Missing { lifetime: MINUTE }),
            unverified
        );
        assert_eq!(
            missing.advance(addresses(&[ELSEWHERE])),
            LookupProgress::Done {
                peer: GOOGLE,
                hostname: Some(ResolvedHostname::Unverified("b.example".to_owned())),
                lifetime: MINUTE
            }
        );
    }

    #[test]
    fn refuses_a_reply_that_answers_a_different_question() {
        assert_eq!(
            Resolution::Pointer { peer: GOOGLE }.advance(addresses(&[GOOGLE])),
            LookupProgress::Failed {
                peer: GOOGLE,
                reason: HostnameFailure::DifferentQuestion
            }
        );
        let address = Resolution::Address {
            peer: GOOGLE,
            name: "dns.google".to_owned(),
            lifetime: DAY,
            remaining: VecDeque::new(),
            fallback: None,
        };
        assert_eq!(
            address.advance(names(&["dns.google"])),
            LookupProgress::Failed {
                peer: GOOGLE,
                reason: HostnameFailure::DifferentQuestion
            }
        );
    }

    #[test]
    fn keeps_nothing_for_a_lifetime_with_the_top_bit_set() {
        assert_eq!(
            reply(
                Status::Answered,
                &[record(Section::Answer, Data::Address(GOOGLE), u32::MAX)],
                &Question::Address {
                    name: "dns.google".to_owned(),
                    family: Family::Ipv4
                }
            ),
            DnsReply::Addresses {
                addresses: vec![GOOGLE],
                lifetime: Duration::ZERO
            }
        );
    }

    fn an_address() -> impl Strategy<Value = IpAddr> {
        prop_oneof![
            any::<u32>().prop_map(|bits| IpAddr::V4(Ipv4Addr::from_bits(bits))),
            any::<u128>().prop_map(|bits| IpAddr::V6(Ipv6Addr::from_bits(bits))),
        ]
    }

    fn a_record() -> impl Strategy<Value = DnsRecord> {
        (
            prop::sample::select(vec![Section::Answer, Section::Authority, Section::Other]),
            prop_oneof![
                any::<String>().prop_map(Data::Name),
                an_address().prop_map(Data::Address),
                any::<u32>().prop_map(|minimum| Data::Authority { minimum }),
                Just(Data::Other),
            ],
            any::<u32>(),
        )
            .prop_map(|(section, data, seconds)| DnsRecord::new(section, data, seconds))
    }

    fn a_question() -> impl Strategy<Value = Question> {
        prop_oneof![
            an_address().prop_map(Question::Pointer),
            (
                any::<String>(),
                prop::sample::select(vec![Family::Ipv4, Family::Ipv6]),
            )
                .prop_map(|(name, family)| Question::Address { name, family }),
        ]
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            rng_seed: RngSeed::Fixed(0),
            failure_persistence: None,
            ..ProptestConfig::default()
        })]

        #[test]
        fn reads_any_records_without_panicking(
            records in prop::collection::vec(a_record(), 0..8),
            question in a_question(),
            status in prop_oneof![
                Just(Status::Answered),
                Just(Status::Missing),
                any::<i32>().prop_map(Status::Failed),
            ],
        ) {
            let answers: Vec<&DnsRecord> = records
                .iter()
                .filter(|record| record.section == Section::Answer)
                .collect();
            let lifetime = seconds(answers.iter().map(|record| record.seconds).min());
            match (status, &question, reply(status, &records, &question)) {
                (Status::Answered, Question::Pointer(_), DnsReply::Names { names, lifetime: found }) => {
                    let expected: Vec<String> = answers
                        .iter()
                        .filter_map(|record| record.data.name().map(str::to_owned))
                        .collect();
                    prop_assert_eq!(names, expected);
                    prop_assert_eq!(found, lifetime);
                }
                (Status::Answered, Question::Address { .. }, DnsReply::Addresses { addresses, lifetime: found }) => {
                    let expected: Vec<IpAddr> = answers
                        .iter()
                        .filter_map(|record| record.data.address())
                        .collect();
                    prop_assert_eq!(addresses, expected);
                    prop_assert_eq!(found, lifetime);
                }
                (Status::Missing, _, DnsReply::Missing { lifetime: found }) => {
                    prop_assert!(found <= HOSTNAME_LIFETIME);
                }
                (Status::Failed(_), _, DnsReply::Failed(_)) => {}
                (_, _, reply) => prop_assert!(false, "{:?}", reply),
            }
        }

        #[test]
        fn reads_only_a_hostname_name(text in any::<String>()) {
            if let Some(name) = hostname_text(&text) {
                let expected = text.trim_end_matches('.').to_ascii_lowercase();
                prop_assert_eq!(name.as_str(), expected.as_str());
                prop_assert_eq!(hostname_text(&name), Some(name.clone()));
                prop_assert!(name.split('.').all(is_label), "{}", name);
            }
        }
    }
}
