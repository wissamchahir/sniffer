mod bootstrap;
mod hostname;
mod kept;
mod registration;
mod registry;
#[cfg(any(test, feature = "testing"))]
mod scripted;
pub(crate) mod service;
#[cfg(windows)]
mod windows;

use std::collections::HashMap;
use std::fmt::Debug;
use std::net::IpAddr;
use std::time::{Instant, SystemTime};

pub use crate::connectivity::Link;
use crate::folders::FolderError;
use crate::http::{AddressError, FetchError};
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
#[cfg(any(test, feature = "testing"))]
pub use scripted::ScriptedSystem;
pub use service::{Command, Event, LookUpAnswer, LookUpRefusal, LookupInputs, LookupService};
#[cfg(windows)]
pub use windows::WindowsSystem;

pub trait LookupSystem: Debug + Send + 'static {
    fn resolve(&self, question: &Question, reply: Sink<DnsReply>);
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LookupFailure {
    NoRegistry,
    BootstrapRefused(AddressError),
    BootstrapUnreadable,
    AnswerUnreadable,
    Fetch(FetchError),
    Hostname(HostnameFailure),
    Off,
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

    fn has_server_reply(&self) -> bool {
        matches!(
            self,
            Self::Retrying {
                reason: LookupFailure::Hostname(HostnameFailure::Record(_)),
                ..
            }
        )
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
    pub fn found(&self) -> Option<&T> {
        match self {
            Self::Found(found) => Some(found),
            Self::Pending(_) | Self::Offline | Self::Failed(_) | Self::Nothing => None,
        }
    }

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

impl<T> StoredAnswer<T> {
    fn kept(kept: Option<SettledAnswer<T>>) -> Self {
        kept.map_or(
            Self::Pending(Pending::Queued { host: Host::Open }),
            Self::Settled,
        )
    }

    fn nothing() -> Self {
        Self::Settled(SettledAnswer {
            answer: Settled::Nothing,
            at: SystemTime::UNIX_EPOCH,
        })
    }
}

impl StoredAnswers {
    fn nothing() -> Self {
        Self {
            registration: StoredAnswer::nothing(),
            hostname: StoredAnswer::nothing(),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct KeptAnswers {
    pub(crate) registration: Option<SettledAnswer<Registration>>,
    pub(crate) hostname: Option<SettledAnswer<ResolvedHostname>>,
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
            registration: self.shown(&found.registration, |settled_answer, _| {
                settled_answer.clone()
            }),
            hostname: self.shown(&found.hostname, |settled_answer, _| settled_answer.clone()),
        })
    }

    #[must_use]
    pub fn sourced_answers(&self, address: impl Into<IpAddr>) -> Option<SourcedAnswers> {
        let found = self.found.get(&address.into())?;
        Some(SourcedAnswers {
            registration: self.shown(&found.registration, |settled_answer, at| Sourced {
                value: settled_answer.clone(),
                source: Source::rdap(at),
            }),
            hostname: self.shown(&found.hostname, |settled_answer, at| Sourced {
                value: settled_answer.clone(),
                source: Source::reverse_dns(at),
            }),
        })
    }

    #[must_use]
    pub fn problem(&self) -> Option<&LookupProblem> {
        self.problem.as_ref()
    }

    fn shown<T, Shown>(
        &self,
        stored: &StoredAnswer<T>,
        show: impl FnOnce(&T, SystemTime) -> Shown,
    ) -> Lookup<Shown> {
        match stored {
            StoredAnswer::Pending(_) if self.link == Link::Down => Lookup::Offline,
            StoredAnswer::Pending(pending) => Lookup::Pending(pending.clone()),
            StoredAnswer::Failed(reason) => Lookup::Failed(reason.clone()),
            StoredAnswer::Settled(settled) => match &settled.answer {
                Settled::Nothing => Lookup::Nothing,
                Settled::Found(found) => Lookup::Found(show(found, settled.at)),
            },
        }
    }

    #[must_use]
    pub(crate) fn is_known(&self, address: impl Into<IpAddr>) -> bool {
        self.found.contains_key(&address.into())
    }

    pub(crate) fn admit(&mut self, address: PublicAddress, kept: KeptAnswers) {
        if self.is_known(address.address()) {
            return;
        }
        let ip_address = address.address();
        self.found.insert(
            ip_address,
            StoredAnswers {
                registration: StoredAnswer::kept(kept.registration),
                hostname: StoredAnswer::kept(kept.hostname),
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
                    let converted_address = address.into();
                    let answers = self.answers(converted_address)?;
                    let hostname = answer(answers.hostname, |hostname| {
                        let is_verified = hostname.is_verified();
                        Named {
                            name: hostname.into_name(),
                            is_verified,
                        }
                    });
                    let registered = answer(answers.registration, |registration| {
                        Registered::from(&registration)
                    });
                    Some((converted_address, (hostname, registered)))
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
pub(crate) struct Named {
    name: String,
    is_verified: bool,
}

pub(crate) type Heard = (Answer<Named>, Answer<Registered>);

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AnswerSet(HashMap<IpAddr, Heard>);

impl AnswerSet {
    pub(crate) fn about(&self, address: IpAddr) -> Option<&Heard> {
        self.0.get(&address)
    }
}

impl ip_types::LookupAnswers for AnswerSet {
    fn hostname(&self, address: IpAddr) -> Answer<ip_types::Hostname<'_>> {
        lent_with(
            self.0.get(&address).map(|(hostname, _)| hostname),
            |named| ip_types::Hostname {
                name: &named.name,
                is_verified: named.is_verified,
            },
        )
    }

    fn registered(&self, address: IpAddr) -> Answer<&Registered> {
        lent(self.0.get(&address).map(|(_, registered)| registered))
    }
}

fn answer<T, U>(lookup: Lookup<T>, read: impl FnOnce(T) -> U) -> Answer<U> {
    match lookup {
        Lookup::Pending(pending) if pending.has_server_reply() => Answer::Nothing,
        Lookup::Pending(_) => Answer::Waiting,
        Lookup::Offline => Answer::Offline,
        Lookup::Failed(_) | Lookup::Nothing => Answer::Nothing,
        Lookup::Found(found) => Answer::Found(read(found)),
    }
}

fn lent(answer: Option<&Answer<Registered>>) -> Answer<&Registered> {
    lent_with(answer, |found| found)
}

fn lent_with<'held, Held, Lent>(
    answer: Option<&'held Answer<Held>>,
    lend: impl FnOnce(&'held Held) -> Lent,
) -> Answer<Lent> {
    match answer {
        Some(Answer::Found(found)) => Answer::Found(lend(found)),
        Some(Answer::Offline) => Answer::Offline,
        Some(Answer::Nothing) => Answer::Nothing,
        Some(Answer::Waiting) | None => Answer::Waiting,
    }
}

#[cfg(test)]
mod tests;
