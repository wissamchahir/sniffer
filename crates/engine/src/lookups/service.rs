mod hostnames;
mod hosts;
mod queue;
mod registrations;
mod retries;
#[cfg(test)]
pub(crate) mod tests;

use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

use super::hostname::{DnsReply, Resolution};
use super::kept::Kept;
use super::registry::{Courier, Fetch, start_courier};
use super::{Bootstrap, KeptAnswers, LookupFailure, LookupProblem, LookupSystem, Lookups};
use crate::cache::LOOKUPS_SHELF;
use crate::connectivity::Link;
use crate::folders::{FolderError, Folders};
use crate::http::FetchError;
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

pub enum Event {
    Peer(IpAddr),
    Link(Link),
    Resolved(DnsReply),
    Fetched(Fetch),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Fetching {
    Idle,
    Sent { has_link_changed: bool },
}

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

impl LookupService {
    #[must_use]
    pub fn new(
        lookups: Publisher<Lookups>,
        system: Box<dyn LookupSystem>,
        network: Arc<dyn Network>,
        folders: Result<Folders, FolderError>,
        mailbox: Mailbox<Self>,
        special: Arc<Registry>,
    ) -> Self {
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
            is_enabled: true,
        }
    }

    #[must_use]
    pub fn enabled(mut self, is_enabled: bool) -> Self {
        self.is_enabled = is_enabled;
        self
    }

    fn want(&mut self, address: IpAddr, now: Moment) -> LookUpAnswer {
        let Some(address) = PublicAddress::parse(&self.special, address) else {
            return LookUpAnswer::Refused(LookUpRefusal::NotPublic);
        };
        if self
            .lookups
            .read(|lookups| lookups.is_known(address.address()))
        {
            return LookUpAnswer::Refused(LookUpRefusal::AlreadyKnown);
        }
        self.admit(address, now);
        LookUpAnswer::Queued
    }

    fn peer(&mut self, address: IpAddr, now: Moment) {
        let Some(address) = PublicAddress::parse(&self.special, address) else {
            return;
        };
        if !self
            .lookups
            .read(|lookups| lookups.is_known(address.address()))
        {
            self.admit(address, now);
        }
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
        let problem = self.kept_problem();
        self.lookups.update(|lookups| {
            lookups.admit(
                address,
                KeptAnswers {
                    registration,
                    hostname,
                },
            );
            lookups.set_problem(problem);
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
