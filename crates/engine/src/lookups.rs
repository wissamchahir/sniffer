mod bootstrap;
mod hostname;
mod kept;
mod registration;
mod registry;
#[cfg(any(test, feature = "test-support"))]
mod scripted;
pub(crate) mod service;
#[cfg(windows)]
mod windows;

use std::borrow::Borrow;
use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Instant, SystemTime};

use crate::connectivity::Link;
use crate::folders::FolderError;
use crate::http::{AddressError, Ceiling, FetchError, Unreached};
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
#[cfg(any(test, feature = "test-support"))]
pub use scripted::ScriptedLookups;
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
    Unreachable(Unreached),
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
    Off,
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

    pub(crate) fn fail_hostname(&mut self, address: impl Into<IpAddr>, reason: LookupFailure) {
        if let Some(answers) = self.found.get_mut(&address.into()) {
            answers.hostname = StoredAnswer::Failed(reason);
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
mod tests;
