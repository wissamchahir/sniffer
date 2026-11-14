mod bootstrap;
mod hostname;
mod kept;
mod registration;
mod registry;
pub(crate) mod service;
#[cfg(windows)]
mod windows;

use std::borrow::Borrow;
use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Instant, SystemTime};

use crate::connectivity::Link;
use crate::folders::FolderError;
use crate::http::{AddressError, Ceiling, FetchError};
use crate::lists::ip_types::{self, Answer, Registered};
use crate::message::Message;
use crate::service::Sink;
use crate::source::{Source, Sourced};
use crate::special::PublicAddress;

pub use bootstrap::Bootstrap;
pub use hostname::{DnsReply, Family, HostnameFailure, Question, ResolvedHostname};

#[cfg(feature = "fuzzing")]
#[must_use]
pub(crate) fn reads_dns_answer(bytes: &[u8]) -> usize {
    hostname::reads_answer(bytes)
}
pub use registration::Registration;
pub use registry::{Fetch, Job};
pub use service::{Command, Event, LookUpAnswer, LookUpRefusal, LookupService};
#[cfg(windows)]
pub use windows::WindowsLookups;

pub trait LookupSystem: Send + 'static {
    fn resolve(&self, question: &Question, reply: Sink<DnsReply>);
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LookupFailure {
    NoRegistry,
    BootstrapRefused(AddressError),
    BootstrapUnreadable,
    AnswerUnreadable,
    HttpUnavailable(Message),
    Hostname(HostnameFailure),
    Unreachable(Message),
    RedirectRefused,
    LeftHttps,
    Status(u16),
    TooLarge(Ceiling),
    Interrupted(Message),
    Short { promised: u64, sent: u64 },
    TimedOut,
    Stopped,
    Lost,
    Unsaved(Message),
}

impl From<FetchError> for LookupFailure {
    fn from(error: FetchError) -> Self {
        match error {
            FetchError::Stack(reason) => Self::HttpUnavailable(reason),
            FetchError::Unreachable(reason) => Self::Unreachable(reason),
            FetchError::RefusedRedirect => Self::RedirectRefused,
            FetchError::LeftHttps(_) => Self::LeftHttps,
            FetchError::Status { code, .. } => Self::Status(code),
            FetchError::TooLarge(ceiling) => Self::TooLarge(ceiling),
            FetchError::Interrupted(reason) => Self::Interrupted(reason),
            FetchError::Short { promised, sent } => Self::Short { promised, sent },
            FetchError::TimedOut => Self::TimedOut,
            FetchError::Stopped => Self::Stopped,
            FetchError::Lost => Self::Lost,
            FetchError::Unsaved(reason) => Self::Unsaved(reason),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Host {
    Open,
    Spaced { until: Instant },
    Refused { count: u32, until: Instant },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Pending {
    Queued { host: Host },
    InFlight { host: Host },
    Retrying { reason: LookupFailure, host: Host },
}

impl Pending {
    fn set_host(&mut self, new: Host) {
        let host = match self {
            Self::Queued { host } | Self::InFlight { host } | Self::Retrying { host, .. } => host,
        };
        *host = new;
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Settled<T> {
    Nothing,
    Found(T),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Lookup<T> {
    Pending(Pending),
    Offline,
    Failed(LookupFailure),
    Nothing,
    Found(T),
}

impl<T> Lookup<T> {
    #[must_use]
    pub fn is_in_progress(&self) -> bool {
        matches!(
            self,
            Self::Pending(Pending::Queued { .. } | Pending::InFlight { .. })
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answers {
    pub registration: Lookup<Registration>,
    pub hostname: Lookup<ResolvedHostname>,
}

impl Answers {
    #[must_use]
    pub fn is_settled(&self) -> bool {
        !self.registration.is_in_progress() && !self.hostname.is_in_progress()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourcedAnswers {
    pub registration: Lookup<Sourced<Registration>>,
    pub hostname: Lookup<Sourced<ResolvedHostname>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum StoredAnswer<T> {
    Pending(Pending),
    Failed(LookupFailure),
    Settled(SettledAnswer<T>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SettledAnswer<T> {
    pub(crate) answer: Settled<T>,
    pub(crate) at: SystemTime,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct StoredAnswers {
    registration: StoredAnswer<Registration>,
    hostname: StoredAnswer<ResolvedHostname>,
}

impl StoredAnswers {
    fn nothing() -> Self {
        Self {
            registration: StoredAnswer::Settled(SettledAnswer {
                answer: Settled::Nothing,
                at: SystemTime::UNIX_EPOCH,
            }),
            hostname: StoredAnswer::Settled(SettledAnswer {
                answer: Settled::Nothing,
                at: SystemTime::UNIX_EPOCH,
            }),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct KeptAnswers {
    pub(crate) registration: Option<SettledAnswer<Registration>>,
    pub(crate) hostname: Option<SettledAnswer<ResolvedHostname>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LookupAdmission {
    Open,
    AlreadyKnown,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LookupProblem {
    KeptFolder(FolderError),
    KeptListing(Message),
    KeptReading(Message),
    KeptText(Message),
    KeptRemoving(Message),
    KeptSaving(Message),
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Lookups {
    found: HashMap<IpAddr, StoredAnswers>,
    link: Link,
    problem: Option<LookupProblem>,
}

impl Lookups {
    #[must_use]
    pub fn answers(&self, address: impl Into<IpAddr>) -> Option<Answers> {
        let found = self.found.get(&address.into())?;
        Some(Answers {
            registration: self.shown(&found.registration),
            hostname: self.shown(&found.hostname),
        })
    }

    #[must_use]
    pub fn sourced_answers(&self, address: impl Into<IpAddr>) -> Option<SourcedAnswers> {
        let found = self.found.get(&address.into())?;
        Some(SourcedAnswers {
            registration: self.shown_sourced(&found.registration, Source::rdap),
            hostname: self.shown_sourced(&found.hostname, Source::reverse_dns),
        })
    }

    #[must_use]
    pub fn problem(&self) -> Option<&LookupProblem> {
        self.problem.as_ref()
    }

    fn shown<T: Clone>(&self, stored: &StoredAnswer<T>) -> Lookup<T> {
        match stored {
            StoredAnswer::Pending(_) if self.link == Link::Down => Lookup::Offline,
            StoredAnswer::Pending(pending) => Lookup::Pending(pending.clone()),
            StoredAnswer::Failed(reason) => Lookup::Failed(reason.clone()),
            StoredAnswer::Settled(settled) => match &settled.answer {
                Settled::Nothing => Lookup::Nothing,
                Settled::Found(found) => Lookup::Found(found.clone()),
            },
        }
    }

    fn shown_sourced<T: Clone>(
        &self,
        stored: &StoredAnswer<T>,
        make_source: fn(SystemTime) -> Source,
    ) -> Lookup<Sourced<T>> {
        match stored {
            StoredAnswer::Pending(_) if self.link == Link::Down => Lookup::Offline,
            StoredAnswer::Pending(pending) => Lookup::Pending(pending.clone()),
            StoredAnswer::Failed(reason) => Lookup::Failed(reason.clone()),
            StoredAnswer::Settled(settled) => match &settled.answer {
                Settled::Nothing => Lookup::Nothing,
                Settled::Found(found) => Lookup::Found(Sourced {
                    value: found.clone(),
                    source: make_source(settled.at),
                }),
            },
        }
    }

    #[must_use]
    pub(crate) fn admission(&self, address: PublicAddress) -> LookupAdmission {
        if self.is_known(address.address()) {
            LookupAdmission::AlreadyKnown
        } else {
            LookupAdmission::Open
        }
    }

    #[must_use]
    pub(crate) fn is_known(&self, address: impl Into<IpAddr>) -> bool {
        self.found.contains_key(&address.into())
    }

    #[must_use]
    pub(crate) fn can_admit(&self, address: PublicAddress) -> bool {
        self.admission(address) == LookupAdmission::Open
    }

    pub(crate) fn admit(&mut self, address: PublicAddress, kept: KeptAnswers) {
        if !self.can_admit(address) {
            return;
        }
        let address = address.address();
        let registration = kept.registration.map_or(
            StoredAnswer::Pending(Pending::Queued { host: Host::Open }),
            StoredAnswer::Settled,
        );
        let hostname = kept.hostname.map_or(
            StoredAnswer::Pending(Pending::Queued { host: Host::Open }),
            StoredAnswer::Settled,
        );
        self.found.insert(
            address,
            StoredAnswers {
                registration,
                hostname,
            },
        );
    }

    pub(crate) fn work_registration(&mut self, address: impl Into<IpAddr>, pending: Pending) {
        if let Some(answers) = self.found.get_mut(&address.into()) {
            answers.registration = StoredAnswer::Pending(pending);
        }
    }

    pub(crate) fn work_hostname(&mut self, address: impl Into<IpAddr>, pending: Pending) {
        if let Some(answers) = self.found.get_mut(&address.into()) {
            answers.hostname = StoredAnswer::Pending(pending);
        }
    }

    pub(crate) fn show_host(&mut self, address: impl Into<IpAddr>, host: Host) {
        if let Some(answers) = self.found.get_mut(&address.into())
            && let StoredAnswer::Pending(pending) = &mut answers.registration
        {
            pending.set_host(host);
        }
    }

    pub(crate) fn fail_registration(&mut self, address: impl Into<IpAddr>, reason: LookupFailure) {
        if let Some(answers) = self.found.get_mut(&address.into()) {
            answers.registration = StoredAnswer::Failed(reason);
        }
    }

    pub(crate) fn settle_registration(
        &mut self,
        address: impl Into<IpAddr>,
        settled: Settled<Registration>,
        at: SystemTime,
    ) {
        self.found
            .entry(address.into())
            .or_insert_with(StoredAnswers::nothing)
            .registration = StoredAnswer::Settled(SettledAnswer {
            answer: settled,
            at,
        });
    }

    pub(crate) fn settle_hostname(
        &mut self,
        address: impl Into<IpAddr>,
        settled: Settled<ResolvedHostname>,
        at: SystemTime,
    ) {
        self.found
            .entry(address.into())
            .or_insert_with(StoredAnswers::nothing)
            .hostname = StoredAnswer::Settled(SettledAnswer {
            answer: settled,
            at,
        });
    }

    pub(crate) fn has_link(&self, link: Link) -> bool {
        self.link == link
    }

    pub(crate) fn set_link(&mut self, link: Link) {
        self.link = link;
    }

    pub(crate) fn set_problem(&mut self, problem: Option<LookupProblem>) {
        self.problem = problem;
    }

    #[must_use]
    pub fn answered(&self, addresses: impl IntoIterator<Item = impl Into<IpAddr>>) -> AnswerSet {
        AnswerSet(
            addresses
                .into_iter()
                .filter_map(|address| {
                    let address = address.into();
                    let answers = self.answers(address)?;
                    let hostname = answer(answers.hostname, |hostname| match hostname {
                        ResolvedHostname::Verified(name) => Named {
                            name,
                            is_verified: true,
                        },
                        ResolvedHostname::Unverified(name) => Named {
                            name,
                            is_verified: false,
                        },
                    });
                    let registered = answer(answers.registration, |registration| {
                        Registered::from(&registration)
                    });
                    Some((address, (hostname, registered)))
                })
                .collect(),
        )
    }
}

impl From<&Registration> for Registered {
    fn from(registration: &Registration) -> Self {
        Self {
            name: registration.name.clone(),
            remarks: registration.remarks.clone(),
            organization: registration.organization.clone(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Named {
    name: String,
    is_verified: bool,
}
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AnswerSet(HashMap<IpAddr, (Answer<Named>, Answer<Registered>)>);

impl ip_types::LookupAnswers for AnswerSet {
    fn hostname(&self, address: IpAddr) -> Answer<ip_types::Hostname<'_>> {
        match self.0.get(&address).map(|(hostname, _)| hostname) {
            Some(Answer::Found(named)) => Answer::Found(ip_types::Hostname {
                name: &named.name,
                is_verified: named.is_verified,
            }),
            Some(Answer::Offline) => Answer::Offline,
            Some(Answer::Nothing) => Answer::Nothing,
            Some(Answer::Waiting) | None => Answer::Waiting,
        }
    }

    fn registered(&self, address: IpAddr) -> Answer<&Registered> {
        lent(self.0.get(&address).map(|(_, registered)| registered))
    }
}

fn answer<T, U>(lookup: Lookup<T>, read: impl FnOnce(T) -> U) -> Answer<U> {
    match lookup {
        Lookup::Pending(_) => Answer::Waiting,
        Lookup::Offline => Answer::Offline,
        Lookup::Failed(_) | Lookup::Nothing => Answer::Nothing,
        Lookup::Found(found) => Answer::Found(read(found)),
    }
}

fn lent<Held: Borrow<Lent>, Lent: ?Sized>(answer: Option<&Answer<Held>>) -> Answer<&Lent> {
    match answer {
        Some(Answer::Found(found)) => Answer::Found(found.borrow()),
        Some(Answer::Offline) => Answer::Offline,
        Some(Answer::Nothing) => Answer::Nothing,
        Some(Answer::Waiting) | None => Answer::Waiting,
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::mpsc;
    use std::time::{Duration, SystemTime};

    use super::{
        AnswerSet, Answers, DnsReply, Host, HostnameFailure, KeptAnswers, Lookup, LookupFailure,
        LookupSystem, Lookups, Pending, Question, Registration, ResolvedHostname, Settled,
        SettledAnswer,
    };
    use crate::connectivity::{Link, Reach};
    use crate::http::{Ceiling, FetchError, HttpsAddress, Outgoing};
    use crate::lists::Lists;
    use crate::lists::hiding::{Rule, RuleBook, RuleId, Target};
    use crate::lists::ip_types::{
        Answer, Classification, Hostname, IpType, LookupAnswers as _, Matched, Registered, Typing,
    };
    use crate::message::Message;
    use crate::network::Network;
    use crate::service::Sink;
    use crate::source::{Source, Sourced};
    use crate::special::{PublicAddress, Registry};
    use crate::test_support::{GOOGLE, UnpluggedLookups};

    const MOBILE: Ipv4Addr = Ipv4Addr::new(81, 2, 69, 160);
    const FIXED: Ipv4Addr = Ipv4Addr::new(81, 2, 69, 161);
    const FAILED: Ipv4Addr = Ipv4Addr::new(81, 2, 69, 162);
    const UNASKED: Ipv4Addr = Ipv4Addr::new(81, 2, 69, 163);
    const NO_NAME: Ipv4Addr = Ipv4Addr::new(81, 2, 69, 164);
    const REJECTED: Ipv4Addr = Ipv4Addr::new(81, 2, 69, 166);

    fn at() -> SystemTime {
        crate::test_support::clock()
    }

    fn kept_answer<T>(answer: Settled<T>) -> SettledAnswer<T> {
        SettledAnswer { answer, at: at() }
    }

    #[test]
    fn keeps_each_http_failure_as_its_own_kind() {
        let failures = [
            (
                FetchError::Stack(Message::new("WinHTTP is missing")),
                LookupFailure::HttpUnavailable(Message::new("WinHTTP is missing")),
            ),
            (
                FetchError::Unreachable(Message::new("timed out")),
                LookupFailure::Unreachable(Message::new("timed out")),
            ),
            (FetchError::RefusedRedirect, LookupFailure::RedirectRefused),
            (
                FetchError::LeftHttps(Message::new("https://example.net/")),
                LookupFailure::LeftHttps,
            ),
            (
                FetchError::Status {
                    code: 503,
                    wait: None,
                },
                LookupFailure::Status(503),
            ),
            (
                FetchError::TooLarge(Ceiling(73_904)),
                LookupFailure::TooLarge(Ceiling(73_904)),
            ),
            (
                FetchError::Interrupted(Message::new("cut")),
                LookupFailure::Interrupted(Message::new("cut")),
            ),
            (
                FetchError::Short {
                    promised: 10,
                    sent: 3,
                },
                LookupFailure::Short {
                    promised: 10,
                    sent: 3,
                },
            ),
            (FetchError::TimedOut, LookupFailure::TimedOut),
            (FetchError::Stopped, LookupFailure::Stopped),
            (FetchError::Lost, LookupFailure::Lost),
            (
                FetchError::Unsaved(Message::new("the disk is full")),
                LookupFailure::Unsaved(Message::new("the disk is full")),
            ),
        ];
        for (error, kind) in failures {
            assert_eq!(LookupFailure::from(error), kind);
        }
    }

    #[test]
    fn keeps_a_registry_status_as_its_own_kind() {
        let refusal = LookupFailure::from(FetchError::Status {
            code: 429,
            wait: None,
        });
        assert_eq!(refusal, LookupFailure::Status(429));
    }

    #[test]
    fn names_rdap_and_reverse_dns_as_the_source_of_their_answers() {
        let registration = Registration {
            first_address: GOOGLE.into(),
            last_address: GOOGLE.into(),
            organization: Some("Google LLC".to_owned()),
            ..Registration::default()
        };
        let hostname = ResolvedHostname::Verified("dns.google".to_owned());
        let at = at();
        let mut lookups = Lookups::default();
        lookups.admit(public(GOOGLE), KeptAnswers::default());
        lookups.set_link(Link::Up);
        lookups.settle_registration(GOOGLE, Settled::Found(registration.clone()), at);
        lookups.settle_hostname(GOOGLE, Settled::Found(hostname.clone()), at);
        assert_eq!(
            lookups.sourced_answers(GOOGLE),
            Some(super::SourcedAnswers {
                registration: Lookup::Found(Sourced {
                    value: registration,
                    source: Source::rdap(at),
                }),
                hostname: Lookup::Found(Sourced {
                    value: hostname,
                    source: Source::reverse_dns(at),
                }),
            })
        );
        assert_eq!(lookups.sourced_answers(Ipv4Addr::new(8, 8, 4, 4)), None);
    }

    fn special() -> Registry {
        Registry::built_in()
    }

    fn public(address: impl Into<IpAddr>) -> PublicAddress {
        PublicAddress::parse(&special(), address).expect("a public address")
    }

    #[test]
    fn admits_a_public_ipv6_address_and_refuses_a_local_one() {
        let address = IpAddr::V6(
            "2001:4860:4860::8888"
                .parse::<Ipv6Addr>()
                .expect("an address"),
        );
        let public = PublicAddress::parse(&special(), address).expect("a public address");
        let mut lookups = Lookups::default();
        assert!(lookups.can_admit(public));
        lookups.admit(public, KeptAnswers::default());
        assert!(!lookups.can_admit(public));
        for local in ["fe80::1", "fc00::1", "::1", "::", "ff02::1", "2001:db8::1"] {
            let address = IpAddr::V6(local.parse::<Ipv6Addr>().expect("an address"));
            assert!(
                PublicAddress::parse(&special(), address).is_none(),
                "{local}"
            );
        }
    }

    fn heard() -> AnswerSet {
        let registration = Registration {
            first_address: IpAddr::V4(MOBILE),
            last_address: IpAddr::V4(MOBILE),
            name: Some("EXAMPLE-NET".to_owned()),
            organization: Some("Example Mobile".to_owned()),
            country: None,
            abuse: None,
            remarks: vec!["Customer lines".to_owned()],
        };
        let mobile_name = ResolvedHostname::Verified("host-7.mobile.example.net".to_owned());
        let fixed_name = ResolvedHostname::Unverified("host-8.ftth.example.net".to_owned());
        let mut lookups = Lookups::default();
        for address in [MOBILE, FIXED, FAILED, REJECTED, NO_NAME] {
            lookups.admit(public(address), KeptAnswers::default());
        }
        lookups.set_link(Link::Up);
        lookups.settle_registration(MOBILE, Settled::Found(registration), at());
        lookups.settle_hostname(MOBILE, Settled::Found(mobile_name), at());
        lookups.settle_registration(FIXED, Settled::Nothing, at());
        lookups.settle_hostname(FIXED, Settled::Found(fixed_name), at());
        lookups.settle_registration(FAILED, Settled::Nothing, at());
        lookups.work_hostname(
            FAILED,
            Pending::Retrying {
                reason: LookupFailure::Hostname(HostnameFailure::Record(9002)),
                host: Host::Open,
            },
        );
        lookups.fail_registration(REJECTED, LookupFailure::NoRegistry);
        lookups.settle_hostname(REJECTED, Settled::Nothing, at());
        lookups.settle_registration(NO_NAME, Settled::Nothing, at());
        lookups.settle_hostname(NO_NAME, Settled::Nothing, at());
        lookups.answered([MOBILE, FIXED, FAILED, REJECTED, NO_NAME, UNASKED])
    }

    #[test]
    fn builds_the_registered_answer_from_the_registration() {
        let registration = Registration {
            first_address: "8.8.8.0".parse().expect("an address"),
            last_address: "8.8.8.255".parse().expect("an address"),
            name: Some("GOGL".to_owned()),
            organization: Some("Google LLC".to_owned()),
            country: Some("US".to_owned()),
            abuse: Some("abuse@example".to_owned()),
            remarks: vec!["Customer lines".to_owned()],
        };
        assert_eq!(
            Registered::from(&registration),
            Registered {
                name: Some("GOGL".to_owned()),
                remarks: vec!["Customer lines".to_owned()],
                organization: Some("Google LLC".to_owned()),
            }
        );
    }

    #[test]
    fn answers_the_ip_types_with_what_each_lookup_found() {
        let answered = heard();
        assert_eq!(
            [MOBILE, FIXED, FAILED, REJECTED, NO_NAME, UNASKED]
                .map(|address| answered.hostname(IpAddr::V4(address))),
            [
                Answer::Found(Hostname {
                    name: "host-7.mobile.example.net",
                    is_verified: true,
                }),
                Answer::Found(Hostname {
                    name: "host-8.ftth.example.net",
                    is_verified: false,
                }),
                Answer::Waiting,
                Answer::Nothing,
                Answer::Nothing,
                Answer::Waiting,
            ]
        );
        let registered = Registered {
            name: Some("EXAMPLE-NET".to_owned()),
            remarks: vec!["Customer lines".to_owned()],
            organization: Some("Example Mobile".to_owned()),
        };
        assert_eq!(
            [MOBILE, FIXED, FAILED, REJECTED, NO_NAME, UNASKED]
                .map(|address| answered.registered(IpAddr::V4(address))),
            [
                Answer::Found(&registered),
                Answer::Nothing,
                Answer::Nothing,
                Answer::Nothing,
                Answer::Nothing,
                Answer::Waiting,
            ]
        );
        let mut offline = Lookups::default();
        offline.admit(public(FAILED), KeptAnswers::default());
        offline.set_link(Link::Down);
        let offline = offline.answered([FAILED]);
        assert_eq!(
            (
                offline.hostname(IpAddr::V4(FAILED)),
                offline.registered(IpAddr::V4(FAILED)),
            ),
            (Answer::Offline, Answer::Offline)
        );
    }

    #[test]
    fn answers_a_final_failure_as_nothing_and_lets_the_type_settle() {
        let mut lookups = Lookups::default();
        lookups.admit(public(REJECTED), KeptAnswers::default());
        lookups.fail_registration(REJECTED, LookupFailure::NoRegistry);
        lookups.settle_hostname(REJECTED, Settled::Nothing, at());
        let answered = lookups.answered([REJECTED]);
        assert_eq!(answered.registered(IpAddr::V4(REJECTED)), Answer::Nothing);
        assert_eq!(
            Lists::default().observe(REJECTED, &answered).classification,
            Classification::Known(Typing {
                ip_type: IpType::Unknown,
                matched: Matched::Nothing,
                is_stale: false,
            })
        );
    }

    #[test]
    fn waits_for_an_address_of_either_family_until_a_lookup_reads_it() {
        let answered = heard();
        let address = Ipv6Addr::new(0x2a00, 0x1450, 0x4001, 0x082f, 0, 0, 0, 0x200e);
        assert_eq!(
            (
                answered.hostname(IpAddr::V6(address)),
                answered.registered(IpAddr::V6(address)),
            ),
            (Answer::Waiting, Answer::Waiting)
        );
        let lists = Lists::default();
        assert_eq!(
            lists.classify_on(address, lists.network(address), &answered),
            Classification::Provisional(Typing {
                ip_type: IpType::Unknown,
                matched: Matched::Nothing,
                is_stale: false,
            })
        );
        let registration = Registration {
            first_address: IpAddr::V6(address),
            last_address: IpAddr::V6(address),
            name: Some("EXAMPLE-NET".to_owned()),
            organization: Some("Example Mobile".to_owned()),
            country: None,
            abuse: None,
            remarks: Vec::new(),
        };
        let mut lookups = Lookups::default();
        lookups.admit(public(address), KeptAnswers::default());
        lookups.set_link(Link::Up);
        lookups.settle_registration(address, Settled::Found(registration), at());
        lookups.settle_hostname(
            address,
            Settled::Found(ResolvedHostname::Verified("host.example.net".to_owned())),
            at(),
        );
        let answered = lookups.answered([address]);
        assert_eq!(
            answered.hostname(IpAddr::V6(address)),
            Answer::Found(Hostname {
                name: "host.example.net",
                is_verified: true,
            })
        );
        assert_eq!(
            answered.registered(IpAddr::V6(address)),
            Answer::Found(&Registered {
                name: Some("EXAMPLE-NET".to_owned()),
                remarks: Vec::new(),
                organization: Some("Example Mobile".to_owned()),
            })
        );
        assert_eq!(
            lists.classify_on(address, lists.network(address), &answered),
            Classification::Known(Typing {
                ip_type: IpType::Unknown,
                matched: Matched::Nothing,
                is_stale: false,
            })
        );
    }

    #[test]
    fn types_and_hides_each_peer_by_what_its_lookups_answered() {
        let answered = heard();
        let lists = Lists::default();
        let typed = lists.observe(MOBILE, &answered);
        assert_eq!(
            typed.classification,
            Classification::Known(Typing {
                ip_type: IpType::Mobile,
                matched: Matched::Hostname,
                is_stale: false,
            })
        );
        assert_eq!(typed.organization.as_deref(), Some("Example Mobile"));
        let waiting = lists.observe(UNASKED, &answered);
        for peer in [&waiting, &lists.observe(FAILED, &answered)] {
            assert!(matches!(
                peer.classification,
                Classification::Provisional(_)
            ));
        }
        let mut book = RuleBook::default();
        let rule = RuleId(1);
        for (id, target) in [
            (rule, Target::Organization("Example Mobile".to_owned())),
            (RuleId(2), Target::Type(IpType::GameServer)),
        ] {
            book.insert(Rule {
                id,
                target,
                is_on: true,
            });
        }
        let sorted = book.sort([typed, waiting]);
        assert_eq!(
            sorted
                .shown
                .iter()
                .map(|peer| peer.address)
                .collect::<Vec<_>>(),
            [UNASKED]
        );
        assert_eq!(
            sorted
                .hidden
                .iter()
                .map(|(peer, hiding)| (peer.address, hiding.id))
                .collect::<Vec<_>>(),
            [(MOBILE.into(), rule)]
        );
    }

    #[test]
    fn an_unverified_mobile_name_does_not_make_a_peer_mobile() {
        let address = Ipv4Addr::new(81, 2, 69, 165);
        let mut lookups = Lookups::default();
        lookups.admit(
            public(address),
            KeptAnswers {
                registration: Some(kept_answer(Settled::Nothing)),
                hostname: Some(kept_answer(Settled::Found(ResolvedHostname::Unverified(
                    "host-9.mobile.example.net".to_owned(),
                )))),
            },
        );
        let answered = lookups.answered([address]);
        assert_eq!(
            Lists::default().observe(address, &answered).classification,
            Classification::Known(Typing {
                ip_type: IpType::Unknown,
                matched: Matched::Nothing,
                is_stale: false,
            })
        );
    }

    #[test]
    fn shows_what_a_lookup_is_doing_and_hides_pending_work_offline() {
        let address = Ipv4Addr::new(81, 2, 69, 167);
        let mut lookups = Lookups::default();
        let is_in_progress = |lookups: &Lookups| {
            lookups
                .answers(address)
                .is_some_and(|answers| answers.hostname.is_in_progress())
        };
        assert!(lookups.can_admit(public(address)));
        lookups.admit(public(address), KeptAnswers::default());
        assert!(is_in_progress(&lookups));
        assert_eq!(
            lookups.answers(address).map(|answers| answers.hostname),
            Some(Lookup::Pending(Pending::Queued { host: Host::Open }))
        );
        lookups.work_hostname(address, Pending::InFlight { host: Host::Open });
        assert!(is_in_progress(&lookups));
        assert_eq!(
            lookups.answers(address).map(|answers| answers.hostname),
            Some(Lookup::Pending(Pending::InFlight { host: Host::Open }))
        );
        let reason = LookupFailure::Hostname(HostnameFailure::Record(9002));
        lookups.work_hostname(
            address,
            Pending::Retrying {
                reason: reason.clone(),
                host: Host::Open,
            },
        );
        assert!(!is_in_progress(&lookups));
        assert_eq!(
            lookups.answers(address).map(|answers| answers.hostname),
            Some(Lookup::Pending(Pending::Retrying {
                reason: reason.clone(),
                host: Host::Open,
            }))
        );
        lookups.set_link(Link::Down);
        assert!(!is_in_progress(&lookups));
        assert_eq!(
            lookups.answers(address).map(|answers| answers.hostname),
            Some(Lookup::Offline)
        );
        lookups.set_link(Link::Up);
        assert!(!is_in_progress(&lookups));
        assert_eq!(
            lookups.answers(address).map(|answers| answers.hostname),
            Some(Lookup::Pending(Pending::Retrying {
                reason,
                host: Host::Open,
            }))
        );
        lookups.settle_hostname(address, Settled::Nothing, at());
        assert!(!is_in_progress(&lookups));
        assert_eq!(
            lookups.answers(address).map(|answers| answers.hostname),
            Some(Lookup::Nothing)
        );
        assert!(!lookups.can_admit(public(address)));
        lookups.admit(public(address), KeptAnswers::default());
        assert_eq!(
            lookups.answers(address).map(|answers| answers.hostname),
            Some(Lookup::Nothing)
        );
        assert!(PublicAddress::parse(&special(), Ipv4Addr::new(192, 168, 1, 1)).is_none());
    }

    #[test]
    fn a_lookup_is_settled_only_when_neither_half_is_still_working() {
        let address = Ipv4Addr::new(81, 2, 69, 167);
        let mut lookups = Lookups::default();
        lookups.admit(public(address), KeptAnswers::default());
        let is_settled = |lookups: &Lookups| {
            lookups
                .answers(address)
                .expect("the address was admitted")
                .is_settled()
        };
        assert!(!is_settled(&lookups));
        lookups.work_hostname(address, Pending::InFlight { host: Host::Open });
        assert!(!is_settled(&lookups));
        lookups.settle_hostname(address, Settled::Nothing, at());
        assert!(!is_settled(&lookups));
        lookups.settle_registration(address, Settled::Nothing, at());
        assert!(is_settled(&lookups));
    }

    #[test]
    fn an_answer_reaches_an_address_no_lookup_asked_for() {
        let address = Ipv4Addr::new(81, 2, 69, 169);
        let hostname = ResolvedHostname::Verified("dns.google".to_owned());
        let registration = Registration {
            first_address: IpAddr::V4(address),
            last_address: IpAddr::V4(address),
            name: Some("EXAMPLE-NET".to_owned()),
            organization: Some("Example Mobile".to_owned()),
            country: None,
            abuse: None,
            remarks: Vec::new(),
        };
        let mut lookups = Lookups::default();
        lookups.settle_hostname(address, Settled::Found(hostname.clone()), at());
        lookups.settle_registration(address, Settled::Found(registration.clone()), at());
        let answers = lookups.answers(address).expect("the answer was kept");
        assert_eq!(answers.hostname, Lookup::Found(hostname));
        assert_eq!(answers.registration, Lookup::Found(registration));
        assert!(answers.is_settled());
    }

    #[test]
    fn a_lone_answer_leaves_the_other_half_settled() {
        let hostname_address = Ipv4Addr::new(81, 2, 69, 170);
        let registration_address = Ipv4Addr::new(81, 2, 69, 171);
        let registration = Registration {
            first_address: IpAddr::V4(registration_address),
            last_address: IpAddr::V4(registration_address),
            name: Some("EXAMPLE-NET".to_owned()),
            organization: Some("Example Mobile".to_owned()),
            country: None,
            abuse: None,
            remarks: Vec::new(),
        };
        let mut lookups = Lookups::default();
        lookups.settle_hostname(
            hostname_address,
            Settled::Found(ResolvedHostname::Verified("dns.google".to_owned())),
            at(),
        );
        let hosted = lookups
            .answers(hostname_address)
            .expect("the hostname answer was kept");
        assert_eq!(hosted.registration, Lookup::Nothing);
        assert!(hosted.is_settled());
        lookups.settle_registration(
            registration_address,
            Settled::Found(registration.clone()),
            at(),
        );
        let registered = lookups
            .answers(registration_address)
            .expect("the registration answer was kept");
        assert_eq!(registered.hostname, Lookup::Nothing);
        assert_eq!(registered.registration, Lookup::Found(registration));
        assert!(registered.is_settled());
    }

    #[test]
    fn a_registration_answer_serves_only_the_address_it_was_asked_about() {
        let first = GOOGLE;
        let second = Ipv4Addr::new(8, 8, 8, 9);
        let registration = Registration {
            first_address: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 0)),
            last_address: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 255)),
            name: Some("GOGL".to_owned()),
            organization: Some("Google LLC".to_owned()),
            country: None,
            abuse: None,
            remarks: vec![],
        };
        let mut lookups = Lookups::default();
        lookups.admit(public(first), KeptAnswers::default());
        lookups.admit(public(second), KeptAnswers::default());
        lookups.settle_registration(first, Settled::Found(registration.clone()), at());
        assert_eq!(
            lookups.answers(first).map(|answers| answers.registration),
            Some(Lookup::Found(registration.clone()))
        );
        assert_eq!(
            lookups.answers(second).map(|answers| answers.registration),
            Some(Lookup::Pending(Pending::Queued { host: Host::Open }))
        );
        lookups.settle_registration(second, Settled::Found(registration.clone()), at());
        assert_eq!(
            lookups.answers(second).map(|answers| answers.registration),
            Some(Lookup::Found(registration))
        );
    }

    #[test]
    fn admits_a_kept_answer_ready_and_a_lookup_it_has_not_done_as_queued() {
        let address = Ipv4Addr::new(81, 2, 69, 168);
        let mut lookups = Lookups::default();
        lookups.admit(
            public(address),
            KeptAnswers {
                registration: Some(kept_answer(Settled::Nothing)),
                hostname: Some(kept_answer(Settled::Found(ResolvedHostname::Verified(
                    "dns.google".to_owned(),
                )))),
            },
        );
        assert_eq!(
            lookups.answers(address),
            Some(Answers {
                registration: Lookup::Nothing,
                hostname: Lookup::Found(ResolvedHostname::Verified("dns.google".to_owned())),
            })
        );
    }

    #[test]
    fn an_unplugged_system_reports_offline_and_reaches_nothing() {
        let (sender, receiver) = mpsc::channel();
        let watch = Network::watch_reach(
            &crate::network::UnpluggedNetwork,
            Sink::new(move |reach| sender.send(reach).is_ok()),
        );
        assert!(watch.is_some());
        assert_eq!(receiver.try_recv(), Ok(Reach::Offline));
        let (sender, receiver) = mpsc::channel();
        UnpluggedLookups.resolve(
            &Question::Pointer(IpAddr::V4(GOOGLE)),
            Sink::new(move |reply| sender.send(reply).is_ok()),
        );
        assert!(matches!(receiver.try_recv(), Ok(DnsReply::Failed(_))));
        let address =
            HttpsAddress::parse("https://rdap.arin.net/registry/").expect("an HTTPS base");
        let refused = Network::exchange(&crate::network::UnpluggedNetwork).map(|mut exchange| {
            exchange
                .exchange(&Outgoing::new(&address, vec![], Duration::from_secs(30)))
                .err()
        });
        assert_eq!(
            refused,
            Ok(Some(
                "Sniffer looks nothing up without a network".to_owned()
            ))
        );
    }
}
