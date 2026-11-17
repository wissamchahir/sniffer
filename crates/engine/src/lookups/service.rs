mod hostnames;
mod hosts;
mod queue;
mod registrations;
mod retries;
#[cfg(test)]
pub(crate) mod tests;

use std::collections::VecDeque;
use std::fmt::{self, Debug, Formatter};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::hostname::{DnsReply, Family, LookupProgress, Question, Resolution};
use super::kept::Kept;
use super::registry::{Courier, Fetch, Job, JobKind, spacing, start_courier};
use super::{
    Bootstrap, Host, HostnameFailure, KeptAnswers, LookupFailure, LookupProblem, LookupSystem,
    Lookups, Pending, Registration, ResolvedHostname, Settled,
};
use crate::cache::LOOKUPS_SHELF;
use crate::connectivity::Link;
use crate::folders::{FolderError, Folders};
use crate::http::{FetchError, HostName, NOT_FOUND, TOO_MANY_REQUESTS};
use crate::json;
use crate::message::Message;
use crate::network::Network;
use crate::service::{Mailbox, Moment, Publisher, Reply as ServiceReply, Service};
use crate::special::{PublicAddress, Registry};
use hostnames::PausedWalk;
use hosts::Hosts;
use queue::Queue;
use retries::MissingBootstraps;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LookUpRefusal {
    NotPublic,
    AlreadyKnown,
    Stopped,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LookUpAnswer {
    Queued,
    Refused(LookUpRefusal),
}

#[derive(Debug)]
pub enum Command {
    LookUp(IpAddr, ServiceReply<LookUpAnswer>),
}

#[cfg(test)]
impl Command {
    pub(crate) fn look_up(address: IpAddr) -> Self {
        let (reply, _) = ServiceReply::channel(LookUpAnswer::Refused(LookUpRefusal::Stopped));
        Self::LookUp(address, reply)
    }
}

#[derive(Debug)]
pub enum Event {
    Peer(IpAddr),
    Link(Link),
    Resolved(DnsReply),
    Fetched(Fetch),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fetching {
    Idle,
    Sent { has_link_changed: bool },
}

#[derive(Debug)]
pub struct LookupInputs {
    pub system: Box<dyn LookupSystem>,
    pub network: Arc<dyn Network>,
    pub folders: Result<Folders, FolderError>,
    pub special: Arc<Registry>,
    pub is_enabled: bool,
}

#[derive(Debug)]
enum Shelving {
    NotOpened,
    Kept(Kept),
    Unavailable(LookupProblem),
}

impl Shelving {
    fn kept(&mut self) -> Option<&mut Kept> {
        match self {
            Self::Kept(kept) => Some(kept),
            Self::NotOpened | Self::Unavailable(_) => None,
        }
    }

    fn problem(&self) -> Option<LookupProblem> {
        match self {
            Self::Kept(kept) => kept.problem().cloned(),
            Self::Unavailable(problem) => Some(problem.clone()),
            Self::NotOpened => None,
        }
    }
}

#[derive(Debug)]
enum CourierState {
    NotStarted,
    Running(Courier),
    Failed(String),
}

impl CourierState {
    fn running(&self) -> Option<&Courier> {
        match self {
            Self::Running(courier) => Some(courier),
            Self::NotStarted | Self::Failed(_) => None,
        }
    }

    fn failure(&self) -> Option<String> {
        match self {
            Self::Failed(reason) => Some(reason.clone()),
            Self::NotStarted | Self::Running(_) => None,
        }
    }
}

pub struct LookupService {
    lookups: Publisher<Lookups>,
    system: Box<dyn LookupSystem>,
    network: Arc<dyn Network>,
    folders: Result<Folders, FolderError>,
    mailbox: Mailbox<Self>,
    special: Arc<Registry>,
    watch: Option<Box<dyn Send>>,
    link: Link,
    hostnames: Queue,
    resolution: Option<Resolution>,
    paused_walks: VecDeque<PausedWalk>,
    courier: CourierState,
    bootstrap: Bootstrap,
    missing_bootstraps: MissingBootstraps,
    registrations: Queue,
    fetching: Fetching,
    hosts: Hosts,
    shelving: Shelving,
    is_enabled: bool,
}

impl Debug for LookupService {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LookupService")
            .finish_non_exhaustive()
    }
}

impl LookupService {
    #[must_use]
    pub fn new(lookups: Publisher<Lookups>, mailbox: Mailbox<Self>, inputs: LookupInputs) -> Self {
        let LookupInputs {
            system,
            network,
            folders,
            special,
            is_enabled,
        } = inputs;
        Self {
            lookups,
            system,
            network,
            folders,
            mailbox,
            special,
            watch: None,
            link: Link::Unsure,
            hostnames: Queue::default(),
            resolution: None,
            paused_walks: VecDeque::new(),
            courier: CourierState::NotStarted,
            bootstrap: Bootstrap::default(),
            missing_bootstraps: MissingBootstraps::default(),
            registrations: Queue::default(),
            fetching: Fetching::Idle,
            hosts: Hosts::default(),
            shelving: Shelving::NotOpened,
            is_enabled,
        }
    }

    fn want(&mut self, address: IpAddr, now: Moment) -> LookUpAnswer {
        let Some(public_address) = PublicAddress::parse(&self.special, address) else {
            return LookUpAnswer::Refused(LookUpRefusal::NotPublic);
        };
        if self
            .lookups
            .read(|lookups| lookups.is_known(public_address.address()))
        {
            return LookUpAnswer::Refused(LookUpRefusal::AlreadyKnown);
        }
        self.admit(public_address, now);
        LookUpAnswer::Queued
    }

    fn peer(&mut self, address: IpAddr, now: Moment) {
        let _ignored = self.want(address, now);
    }

    fn admit(&mut self, address: PublicAddress, now: Moment) {
        if !self.is_enabled {
            self.lookups.update(|lookups| {
                lookups.admit(address, KeptAnswers::default());
                lookups.fail_registration(address.address(), LookupFailure::Off);
                lookups.fail_hostname(address.address(), LookupFailure::Off);
            });
            return;
        }
        let hostname = self
            .shelving
            .kept()
            .and_then(|kept| kept.hostname(address.address(), now.wall));
        let registration = self
            .shelving
            .kept()
            .and_then(|kept| kept.registration(address.address(), now.wall));
        let is_hostname_kept = hostname.is_some();
        let has_registration = registration.is_some();
        self.publish(|lookups| {
            lookups.admit(
                address,
                KeptAnswers {
                    registration,
                    hostname,
                },
            );
        });
        if !is_hostname_kept {
            self.hostnames.add(address.address(), now.instant, None);
        }
        if !has_registration {
            if let Some(reason) = self.courier.failure() {
                self.fail_registration(
                    address.address(),
                    LookupFailure::Fetch(FetchError::Stack(Message::new(reason))),
                );
            } else {
                self.registrations.add(address.address(), now.instant, None);
                let bootstrap_host = self
                    .bootstrap
                    .base(address.address())
                    .map(|base| base.host().clone());
                if let Some(host) = bootstrap_host {
                    self.show_host(&host);
                }
            }
        }
        self.resolve_next(now);
        self.fetch_next(now);
    }

    fn publish(&mut self, change: impl FnOnce(&mut Lookups)) {
        let problem = self.kept_problem();
        self.lookups.update(|lookups| {
            change(lookups);
            lookups.set_problem(problem);
        });
    }

    fn kept_problem(&self) -> Option<LookupProblem> {
        self.shelving.problem()
    }

    fn link(&mut self, link: Link, now: Moment) {
        if self.link != link
            && let Fetching::Sent { has_link_changed } = &mut self.fetching
        {
            *has_link_changed = true;
        }
        self.link = link;
        let _ignored = self.lookups.update_if(
            |lookups| !lookups.has_link(link),
            |lookups| lookups.set_link(link),
        );
        self.resolve_next(now);
        self.fetch_next(now);
    }

    pub(super) fn resolve_next(&mut self, now: Moment) {
        if !self.link.can_download() || self.resolution.is_some() {
            return;
        }
        if let Some(waiting) = self.hostnames.due(now) {
            self.lookups.update(|lookups| {
                lookups.work_hostname(waiting.address, Pending::InFlight { host: Host::Open });
            });
            self.walk(Resolution::pointer(waiting.address), now);
        } else if let Some(paused) = self.paused_walks.pop_front() {
            self.ask(paused.resolution, &paused.question);
        }
    }

    fn ask(&mut self, resolution: Resolution, question: &Question) {
        self.resolution = Some(resolution);
        let reply = self.mailbox.sink(Event::Resolved);
        self.system.resolve(question, reply);
    }

    fn walk(&mut self, progress: LookupProgress, now: Moment) {
        match progress {
            LookupProgress::Ask {
                resolution,
                question,
            } => {
                if matches!(
                    resolution,
                    Resolution::Address {
                        fallback: Some(_),
                        ..
                    }
                ) {
                    self.paused_walks.push_back(PausedWalk {
                        resolution,
                        question,
                    });
                    self.resolve_next(now);
                } else {
                    self.ask(resolution, &question);
                }
            }
            LookupProgress::Done {
                peer,
                hostname,
                lifetime,
            } => self.hostname_settled(peer, hostname, lifetime, now),
            LookupProgress::Failed { peer, .. } if !self.link.can_download() => {
                self.hostname_waiting_again(peer, now);
            }
            LookupProgress::Failed { peer, reason } => self.hostname_failed(peer, reason, now),
        }
    }

    fn hostname_settled(
        &mut self,
        peer: IpAddr,
        hostname: Option<ResolvedHostname>,
        lifetime: Duration,
        now: Moment,
    ) {
        self.hostnames.succeed(peer);
        let settled_hostname = hostname.map_or(Settled::Nothing, Settled::Found);
        if let Some(kept) = self.shelving.kept() {
            kept.keep_hostname(peer, &settled_hostname, lifetime, now.wall);
        }
        self.publish(|lookups| lookups.settle_hostname(peer, settled_hostname, now.wall));
        self.resolve_next(now);
    }

    fn hostname_waiting_again(&mut self, peer: IpAddr, now: Moment) {
        self.hostnames.add_first(peer, now.instant, None);
        self.lookups.update(|lookups| {
            lookups.work_hostname(peer, Pending::Queued { host: Host::Open });
        });
        self.resolve_next(now);
    }

    fn hostname_failed(&mut self, peer: IpAddr, reason: HostnameFailure, now: Moment) {
        self.hostnames.fail(peer);
        let delay = self.hostnames.retry_delay(peer);
        self.hostnames.add(
            peer,
            now.instant.checked_add(delay).unwrap_or(now.instant),
            None,
        );
        self.lookups.update(|lookups| {
            lookups.work_hostname(
                peer,
                Pending::Retrying {
                    reason: LookupFailure::Hostname(reason),
                    host: Host::Open,
                },
            );
        });
        self.resolve_next(now);
    }

    pub(super) fn resolved(&mut self, reply: DnsReply, now: Moment) {
        if let Some(resolution) = self.resolution.take() {
            self.walk(resolution.advance(reply), now);
        }
    }

    pub(super) fn fetch_next(&mut self, now: Moment) {
        if !self.link.can_download() || self.fetching != Fetching::Idle {
            return;
        }
        let missing = self
            .registrations
            .each()
            .find_map(|waiting| self.missing_bootstraps.due(waiting.address, now.instant));
        let job = match missing {
            Some(family) => Job::bootstrap(family),
            None if self.registrations.is_empty() => None,
            None => self.next_registration(now),
        };
        let Some(present_job) = job else {
            return;
        };
        let peer = present_job.peer();
        let host = self.hosts.of(present_job.host());
        let is_sent = self
            .courier
            .running()
            .is_some_and(|courier| courier.has_sent(present_job, self.mailbox.errand()));
        if is_sent && let Some(address) = peer {
            self.lookups.update(|lookups| {
                lookups.work_registration(address, Pending::InFlight { host });
            });
        }
        if is_sent {
            self.fetching = Fetching::Sent {
                has_link_changed: false,
            };
        }
    }

    fn next_registration(&mut self, now: Moment) -> Option<Job> {
        loop {
            let waiting = self.registrations.take_where(|waiting| {
                !self.missing_bootstraps.is_missing(waiting.address)
                    && waiting.due(&self.bootstrap, &self.hosts) <= now.instant
            })?;
            let address = waiting.address;
            let job = self
                .bootstrap
                .base(address)
                .and_then(|base| Job::registration(base, address));
            if let Some(present_job) = job {
                return Some(present_job);
            }
            let reason = match self.bootstrap.refusal(address) {
                Some(refusal) => LookupFailure::BootstrapRefused(refusal),
                None => LookupFailure::NoRegistry,
            };
            self.fail_registration(address, reason);
        }
    }

    pub(super) fn fetched(&mut self, fetch: Fetch, now: Moment) {
        let is_interrupted = !self.link.can_download()
            || self.fetching
                == Fetching::Sent {
                    has_link_changed: true,
                };
        self.fetching = Fetching::Idle;
        match &fetch.job.kind {
            JobKind::Bootstrap { family } => {
                self.bootstrap_fetched(*family, fetch.outcome, now, is_interrupted);
            }
            JobKind::Registration { peer } => {
                let address = *peer;
                let first_host = fetch.job.host();
                if first_host != &fetch.final_host {
                    self.host_answered(first_host, now);
                }
                self.registration_fetched(
                    address,
                    &fetch.final_host,
                    fetch.outcome,
                    now,
                    is_interrupted,
                );
            }
        }
        self.fetch_next(now);
    }

    fn bootstrap_fetched(
        &mut self,
        family: Family,
        outcome: Result<Vec<u8>, FetchError>,
        now: Moment,
        is_interrupted: bool,
    ) {
        let read = outcome
            .as_ref()
            .ok()
            .and_then(|bytes| json::parse(bytes))
            .and_then(|file| Bootstrap::read(&file));
        if let Some(bootstrap) = read {
            self.bootstrap.merge(bootstrap);
            self.missing_bootstraps.found(family);
            return;
        }
        if is_interrupted {
            return;
        }
        let wait = outcome.as_ref().err().and_then(FetchError::told_wait);
        self.missing_bootstraps.missed(family, now, wait);
        let reason = match outcome {
            Ok(_) => LookupFailure::BootstrapUnreadable,
            Err(error) => LookupFailure::Fetch(error),
        };
        let waiting: Vec<IpAddr> = self
            .registrations
            .each()
            .map(|waiting| waiting.address)
            .filter(|address| Family::of(*address) == family)
            .collect();
        for address in waiting {
            let host = self.host_state(address);
            self.retry_registration(address, host, reason.clone());
        }
    }

    fn registration_fetched(
        &mut self,
        address: IpAddr,
        host: &HostName,
        outcome: Result<Vec<u8>, FetchError>,
        now: Moment,
        is_interrupted: bool,
    ) {
        match outcome {
            Ok(bytes) => {
                self.host_answered(host, now);
                self.registration_answer(address, host, &bytes, now);
            }
            Err(FetchError::Status {
                code: NOT_FOUND, ..
            }) => {
                self.host_answered(host, now);
                self.keep_registration(address, Settled::Nothing, now);
            }
            Err(FetchError::Status { code, wait })
                if code == TOO_MANY_REQUESTS || wait.is_some() =>
            {
                self.registration_refused(address, host, code, wait, now);
            }
            Err(_) if is_interrupted => {
                self.waiting_again(address, now);
            }
            Err(error) => {
                self.registration_failed(address, host, LookupFailure::Fetch(error), now);
            }
        }
    }

    fn host_answered(&mut self, host: &HostName, now: Moment) {
        self.hosts.answered(host, spacing(host), now);
        self.show_host(host);
    }

    fn registration_answer(&mut self, address: IpAddr, host: &HostName, bytes: &[u8], now: Moment) {
        match json::parse(bytes).and_then(|answer| Registration::read(&answer, address)) {
            Some(registration) => {
                self.registrations.succeed(address);
                self.keep_registration(address, Settled::Found(registration), now);
            }
            None => {
                self.registration_failed(address, host, LookupFailure::AnswerUnreadable, now);
            }
        }
    }

    fn registration_refused(
        &mut self,
        address: IpAddr,
        host: &HostName,
        code: u16,
        wait: Option<Duration>,
        now: Moment,
    ) {
        self.hosts.refused(host, wait, spacing(host), now);
        self.registrations
            .add_first(address, now.instant, Some(host.clone()));
        self.show_host(host);
        let state = self.hosts.of(host);
        self.retry_registration(
            address,
            state,
            LookupFailure::Fetch(FetchError::Status { code, wait }),
        );
    }

    fn keep_registration(
        &mut self,
        address: IpAddr,
        registration: Settled<Registration>,
        now: Moment,
    ) {
        if let Some(kept) = self.shelving.kept() {
            kept.keep_registration(address, &registration, now.wall);
        }
        self.publish(|lookups| lookups.settle_registration(address, registration, now.wall));
    }

    fn waiting_again(&mut self, address: IpAddr, now: Moment) {
        self.registrations.add_first(address, now.instant, None);
        let host = self.host_state(address);
        self.lookups.update(|lookups| {
            lookups.work_registration(address, Pending::Queued { host });
        });
    }

    fn registration_failed(
        &mut self,
        address: IpAddr,
        host: &HostName,
        reason: LookupFailure,
        now: Moment,
    ) {
        self.registrations.fail(address);
        let delay = self.registrations.retry_delay(address);
        self.registrations.add(
            address,
            now.instant.checked_add(delay).unwrap_or(now.instant),
            Some(host.clone()),
        );
        let state = self.hosts.of(host);
        self.retry_registration(address, state, reason);
    }

    pub(super) fn fail_registration(&mut self, address: IpAddr, reason: LookupFailure) {
        self.lookups
            .update(|lookups| lookups.fail_registration(address, reason));
    }

    fn retry_registration(&mut self, address: IpAddr, host: Host, reason: LookupFailure) {
        self.lookups.update(|lookups| {
            lookups.work_registration(address, Pending::Retrying { reason, host });
        });
    }

    fn host_state(&self, address: IpAddr) -> Host {
        self.bootstrap
            .base(address)
            .map_or(Host::Open, |base| self.hosts.of(base.host()))
    }

    pub(super) fn show_host(&mut self, host: &HostName) {
        let state = self.hosts.of(host);
        let waiting: Vec<IpAddr> = self
            .registrations
            .each()
            .map(|waiting| waiting.address)
            .filter(|address| {
                self.bootstrap
                    .base(*address)
                    .is_some_and(|base| base.host() == host)
            })
            .collect();
        if waiting.is_empty() {
            return;
        }
        self.lookups.update(|lookups| {
            for address in waiting {
                lookups.show_host(address, state);
            }
        });
    }
}

impl Service for LookupService {
    type Command = Command;
    type Event = Event;
    type State = Lookups;

    const THREAD: &str = "lookups";

    fn begin(&mut self, now: Moment) {
        let kept_folder = self
            .folders
            .clone()
            .and_then(|folders| folders.cache(LOOKUPS_SHELF));
        self.shelving = match kept_folder {
            Ok(held) => Shelving::Kept(Kept::new(held, now.wall)),
            Err(error) => Shelving::Unavailable(LookupProblem::KeptFolder(error)),
        };
        let problem = self.kept_problem();
        let is_changed = self
            .lookups
            .read(|lookups| lookups.problem() != problem.as_ref());
        if is_changed {
            self.lookups.update(|lookups| lookups.set_problem(problem));
        }
        self.courier = match self
            .network
            .exchange()
            .and_then(|exchange| start_courier(exchange, self.mailbox.sink(Event::Fetched)))
        {
            Ok(courier) => CourierState::Running(courier),
            Err(reason) => CourierState::Failed(reason),
        };
        self.watch = self.network.watch_reach(
            self.mailbox
                .sink(|reach| Event::Link(Link::from_reach(reach))),
        );
        if self.watch.is_none() {
            self.link(Link::Up, now);
        }
    }

    fn command(&mut self, command: Command, now: Moment) {
        match command {
            Command::LookUp(address, reply) => {
                let answer = self.want(address, now);
                reply.send(answer);
            }
        }
    }

    fn event(&mut self, event: Event, now: Moment) {
        match event {
            Event::Peer(address) => self.peer(address, now),
            Event::Link(link) => self.link(link, now),
            Event::Resolved(reply) => self.resolved(reply, now),
            Event::Fetched(fetch) => self.fetched(fetch, now),
        }
    }

    fn due(&self, _now: Moment) -> Option<Instant> {
        let hostname = (self.link.can_download() && self.resolution.is_none())
            .then(|| self.hostnames.next_time())
            .flatten();
        let registration = (self.link.can_download()
            && self.fetching == Fetching::Idle
            && self.courier.running().is_some())
        .then(|| {
            let bootstraps = self
                .registrations
                .each()
                .filter_map(|waiting| self.missing_bootstraps.next_try(waiting.address))
                .min();
            let registrations = self
                .registrations
                .each()
                .filter(|waiting| !self.missing_bootstraps.is_missing(waiting.address))
                .map(|waiting| waiting.due(&self.bootstrap, &self.hosts))
                .min();
            bootstraps.into_iter().chain(registrations).min()
        })
        .flatten();
        hostname.into_iter().chain(registration).min()
    }

    fn wake(&mut self, now: Moment) {
        self.resolve_next(now);
        self.fetch_next(now);
    }
}
