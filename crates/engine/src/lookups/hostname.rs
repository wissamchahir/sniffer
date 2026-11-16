#[cfg(test)]
pub(crate) mod tests;

use std::collections::VecDeque;
use std::net::IpAddr;
use std::time::Duration;

use crate::text::BITS_PER_HEXADECIMAL_DIGIT;

const LONGEST_NAME: usize = 253;
const LONGEST_LABEL: usize = 63;
const NIBBLE_MASK: u8 = (1 << BITS_PER_HEXADECIMAL_DIGIT) - 1;
#[cfg(any(windows, test))]
#[expect(
    clippy::as_conversions,
    reason = "a const cannot call From, and this widening never truncates"
)]
pub(super) const HOSTNAME_LIFETIME: Duration = Duration::from_secs(i32::MAX.unsigned_abs() as u64);

#[cfg(feature = "fuzzing")]
const FUZZ_ITEM_LIMIT: usize = 32;
#[cfg(feature = "fuzzing")]
const FUZZ_PEER: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 137, 23));
#[cfg(feature = "fuzzing")]
const FUZZ_WORD_BYTES: usize = size_of::<u32>();

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResolvedHostname {
    Unverified(String),
    Verified(String),
}

impl ResolvedHostname {
    #[must_use]
    pub fn name(&self) -> &str {
        match self {
            Self::Verified(name) | Self::Unverified(name) => name,
        }
    }

    #[must_use]
    pub fn into_name(self) -> String {
        match self {
            Self::Verified(name) | Self::Unverified(name) => name,
        }
    }

    #[must_use]
    pub fn is_verified(&self) -> bool {
        matches!(self, Self::Verified(_))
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
                    .flat_map(|byte| [byte & NIBBLE_MASK, byte >> BITS_PER_HEXADECIMAL_DIGIT])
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
                let answered_fallback = answer_fallback(fallback, name, shortest);
                continue_names(peer, lifetime, remaining, Some(answered_fallback))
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
                let answered_fallback = answer_fallback(fallback, name, shortest);
                continue_names(peer, lifetime, remaining, Some(answered_fallback))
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
                let reasoned_fallback = failed_fallback(fallback, reason);
                continue_names(peer, lifetime, remaining, Some(reasoned_fallback))
            }
            (Self::Pointer { peer }, DnsReply::Addresses { .. })
            | (Self::Address { peer, .. }, DnsReply::Names { .. }) => LookupProgress::Failed {
                peer,
                reason: HostnameFailure::DifferentQuestion,
            },
        }
    }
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
    Authority { minimum: Duration },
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

    fn minimum(&self) -> Option<Duration> {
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
    lifetime: Duration,
}

#[cfg(any(windows, test))]
impl DnsRecord {
    pub(crate) fn new(section: Section, content: Data, lifetime: Duration) -> Self {
        Self {
            section,
            data: content,
            lifetime,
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

fn start_names(peer: IpAddr, lifetime: Duration, names: &[String]) -> LookupProgress {
    continue_names(peer, lifetime, valid_names(names), None)
}

fn answer_fallback(fallback: Option<Fallback>, name: String, lifetime: Duration) -> Fallback {
    match fallback {
        Some(unverified_fallback @ Fallback::Unverified { .. }) => unverified_fallback,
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
    fallback: Option<Fallback>,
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
                fallback,
            },
        };
    }
    match fallback {
        None => LookupProgress::Done {
            peer,
            hostname: None,
            lifetime,
        },
        Some(Fallback::Unverified {
            name,
            lifetime: fallback_lifetime,
        }) => LookupProgress::Done {
            peer,
            hostname: Some(ResolvedHostname::Unverified(name)),
            lifetime: fallback_lifetime,
        },
        Some(Fallback::Failed(reason)) => LookupProgress::Failed { peer, reason },
    }
}

fn valid_names(names: &[String]) -> VecDeque<String> {
    let mut hostname_texts: Vec<String> = names
        .iter()
        .filter_map(|name| hostname_text(name))
        .collect();
    hostname_texts.sort();
    hostname_texts.dedup();
    hostname_texts.into()
}

#[cfg(any(windows, test))]
pub(crate) fn reply(status: Status, records: &[DnsRecord], question: &Question) -> DnsReply {
    match status {
        Status::Answered => {
            let answers: Vec<&DnsRecord> = records
                .iter()
                .filter(|record| record.section == Section::Answer)
                .collect();
            let lifetime = kept_lifetime(answers.iter().map(|record| record.lifetime).min());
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
            lifetime: kept_lifetime(
                records
                    .iter()
                    .filter(|record| record.section == Section::Authority)
                    .find_map(|record| {
                        record
                            .data
                            .minimum()
                            .map(|minimum| record.lifetime.min(minimum))
                    }),
            ),
        },
        Status::Failed(code) => DnsReply::Failed(HostnameFailure::Record(code)),
    }
}

#[cfg(any(windows, test))]
fn kept_lifetime(found: Option<Duration>) -> Duration {
    let lifetime = found.unwrap_or_default();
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
        .get(..FUZZ_WORD_BYTES)
        .and_then(|first| <[u8; FUZZ_WORD_BYTES]>::try_from(first).ok())
        .map_or(Duration::ZERO, |first| {
            Duration::from_secs(u64::from(u32::from_be_bytes(first)))
        });
    let names: Vec<String> = bytes
        .split(|byte| *byte == b'\n')
        .take(FUZZ_ITEM_LIMIT)
        .filter_map(|line| hostname_text(&String::from_utf8_lossy(line)))
        .collect();
    let peer = FUZZ_PEER;
    let mut progress = match Resolution::pointer(peer) {
        LookupProgress::Ask { resolution, .. } => {
            resolution.advance(DnsReply::Names { names, lifetime })
        }
        progress => progress,
    };
    if let LookupProgress::Ask { resolution, .. } = progress {
        let addresses: Vec<IpAddr> = bytes
            .chunks(FUZZ_WORD_BYTES)
            .take(FUZZ_ITEM_LIMIT)
            .filter_map(|chunk| <[u8; FUZZ_WORD_BYTES]>::try_from(chunk).ok())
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
    let unrooted_name = name.strip_suffix('.').unwrap_or(name);
    let is_hostname = unrooted_name.len() <= LONGEST_NAME && unrooted_name.split('.').all(is_label);
    is_hostname.then(|| unrooted_name.to_ascii_lowercase())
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
