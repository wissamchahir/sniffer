use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::mpsc::Sender;
use std::time::{Duration, Instant};

use super::hostname::{DnsReply, Family, LookupProgress, Resolution};
use super::kept::Kept;
use super::registry::{Fetch, Job, pause_after_refusal, spacing, start_courier};
use super::{
    Bootstrap, KeptAnswers, LookupAdmission, LookupFailure, LookupSystem, Lookups, Pending,
    Registration, Settled,
};
use crate::cache::LOOKUPS_SHELF;
use crate::connectivity::Link;
use crate::folders::{FolderError, Folders};
use crate::http::{FetchError, Host, NOT_FOUND, TOO_MANY_REQUESTS};
use crate::json;
use crate::network::Network;
use crate::retry;
use crate::service::{Mailbox, Moment, Publisher, Reply as ServiceReply, Service};
use crate::special::{PublicAddress, Registry};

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

struct Waiting {
    address: IpAddr,
    not_before: Instant,
}

impl Waiting {
    fn due(&self, bootstrap: &Bootstrap, paused: &HashMap<Host, Instant>) -> Instant {
        bootstrap
            .base(self.address)
            .and_then(|base| paused.get(base.host()).copied())
            .map_or(self.not_before, |until| until.max(self.not_before))
    }
}

#[derive(Default)]
struct Queue {
    waiting: VecDeque<Waiting>,
    failures: HashMap<IpAddr, u32>,
}

impl Queue {
    fn add(&mut self, address: IpAddr, not_before: Instant) {
        self.waiting.push_back(Waiting {
            address,
            not_before,
        });
    }

    fn add_first(&mut self, address: IpAddr, not_before: Instant) {
        self.waiting.push_front(Waiting {
            address,
            not_before,
        });
    }

    fn due(&mut self, now: Moment) -> Option<Waiting> {
        self.take_where(|waiting| waiting.not_before <= now.instant)
    }

    fn take_where(&mut self, is_wanted: impl FnMut(&Waiting) -> bool) -> Option<Waiting> {
        let position = self.waiting.iter().position(is_wanted)?;
        self.waiting.remove(position)
    }

    fn fail(&mut self, address: IpAddr) -> u32 {
        let failures = self.failures.entry(address).or_insert(0);
        *failures = failures.saturating_add(1);
        *failures
    }

    fn succeed(&mut self, address: IpAddr) {
        self.failures.remove(&address);
    }

    fn is_empty(&self) -> bool {
        self.waiting.is_empty()
    }

    fn each(&self) -> impl Iterator<Item = &Waiting> {
        self.waiting.iter()
    }

    fn next_time(&self) -> Option<Instant> {
        self.waiting.iter().map(|waiting| waiting.not_before).min()
    }
}

#[derive(Clone, Copy, Debug)]
struct BootstrapRetry {
    failures: u32,
    not_before: Option<Instant>,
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
    has_link_changed_since_fetch: bool,
    hostnames: Queue,
    resolution: Option<Resolution>,
    courier: Result<Sender<Job>, String>,
    bootstrap: Bootstrap,
    bootstrap_missing: Vec<Family>,
    bootstrap_retries: HashMap<Family, BootstrapRetry>,
    registrations: Queue,
    is_fetching: bool,
    paused: HashMap<Host, Instant>,
    refusals: HashMap<Host, u32>,
    kept: Option<Kept>,
    shelf_problem: Option<String>,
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
            has_link_changed_since_fetch: false,
            hostnames: Queue::default(),
            resolution: None,
            courier: Err(String::new()),
            bootstrap: Bootstrap::default(),
            bootstrap_missing: vec![Family::Ipv4, Family::Ipv6],
            bootstrap_retries: HashMap::new(),
            registrations: Queue::default(),
            is_fetching: false,
            paused: HashMap::new(),
            refusals: HashMap::new(),
            kept: None,
            shelf_problem: None,
        }
    }

    fn want(&mut self, address: IpAddr, now: Moment) -> LookUpAnswer {
        let Some(address) = PublicAddress::parse(&self.special, address) else {
            return LookUpAnswer::Refused(LookUpRefusal::NotPublic);
        };
        match self.lookups.read(|lookups| lookups.admission(address)) {
            LookupAdmission::AlreadyKnown => {
                return LookUpAnswer::Refused(LookUpRefusal::AlreadyKnown);
            }
            LookupAdmission::Open => self.admit(address, now),
        }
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
        let hostname = self
            .kept
            .as_mut()
            .and_then(|kept| kept.hostname(address.address(), now.wall));
        let registration = self
            .kept
            .as_mut()
            .and_then(|kept| kept.registration(address.address(), now.wall))
            .or_else(|| {
                self.lookups
                    .read(|lookups| lookups.registration(address.address()))
            });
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
            self.hostnames.add(address.address(), now.instant);
        }
        if !has_registration {
            match self.courier.as_ref().err().cloned() {
                Some(reason) => {
                    self.fail_registration(
                        address.address(),
                        LookupFailure::HttpUnavailable(reason),
                    );
                }
                None => self.registrations.add(address.address(), now.instant),
            }
        }
        self.resolve_next(now);
        self.fetch_next(now);
    }

    fn kept_problem(&self) -> Option<String> {
        self.kept
            .as_ref()
            .and_then(Kept::problem)
            .map(str::to_owned)
            .or_else(|| self.shelf_problem.clone())
    }

    fn fetch_next(&mut self, now: Moment) {
        if !self.link.can_download() || self.is_fetching {
            return;
        }
        let missing = self.registrations.each().find_map(|waiting| {
            let family = Family::of(waiting.address);
            let is_due = self.bootstrap_retries.get(&family).is_none_or(|retry| {
                retry
                    .not_before
                    .is_none_or(|not_before| not_before <= now.instant)
            });
            (self.bootstrap_missing.contains(&family) && is_due).then_some(family)
        });
        let job = match missing {
            Some(family) => Job::bootstrap(family),
            None if self.registrations.is_empty() => None,
            None => self.next_registration(now),
        };
        let Some(job) = job else {
            return;
        };
        let peer = job.peer();
        let is_sent = self
            .courier
            .as_ref()
            .is_ok_and(|courier| courier.send(job).is_ok());
        if is_sent && let Some(address) = peer {
            self.lookups.update(|lookups| {
                lookups.work_registration(address, Pending::InFlight);
            });
        }
        if is_sent {
            self.has_link_changed_since_fetch = false;
        }
        self.is_fetching = is_sent;
    }

    fn next_registration(&mut self, now: Moment) -> Option<Job> {
        loop {
            let waiting = self.registrations.take_where(|waiting| {
                !self
                    .bootstrap_missing
                    .contains(&Family::of(waiting.address))
                    && waiting.due(&self.bootstrap, &self.paused) <= now.instant
            })?;
            let address = waiting.address;
            if self
                .lookups
                .read(|lookups| lookups.registration(address).is_some())
            {
                continue;
            }
            let job = self
                .bootstrap
                .base(address)
                .and_then(|base| Job::registration(base, address));
            if let Some(job) = job {
                return Some(job);
            }
            let reason = match self.bootstrap.refusal(address) {
                Some(refusal) => LookupFailure::BootstrapRefused(refusal),
                None => LookupFailure::NoRegistry,
            };
            self.fail_registration(address, reason);
        }
    }

    fn fetched(&mut self, fetch: Fetch, now: Moment) {
        self.is_fetching = false;
        let has_link_changed = self.has_link_changed_since_fetch;
        self.has_link_changed_since_fetch = false;
        match &fetch.job {
            Job::Bootstrap { family, .. } => {
                self.bootstrap_fetched(*family, fetch.outcome, now, has_link_changed);
            }
            Job::Registration { peer, .. } => {
                let address = *peer;
                let host = fetch.job.host().clone();
                let spaced = now.instant + spacing(&host);
                let paused = self.paused.entry(host.clone()).or_insert(spaced);
                *paused = (*paused).max(spaced);
                self.registration_fetched(address, &host, fetch.outcome, now, has_link_changed);
            }
        }
        self.fetch_next(now);
    }

    fn bootstrap_fetched(
        &mut self,
        family: Family,
        outcome: Result<Vec<u8>, FetchError>,
        now: Moment,
        has_link_changed: bool,
    ) {
        let read = outcome
            .as_ref()
            .ok()
            .and_then(|bytes| json::parse(bytes))
            .and_then(|file| Bootstrap::read(&file));
        if let Some(bootstrap) = read {
            self.bootstrap.merge(bootstrap);
            self.bootstrap_missing.retain(|missing| *missing != family);
            self.bootstrap_retries.remove(&family);
            return;
        }
        if !self.link.can_download() || has_link_changed {
            return;
        }
        let wait = match &outcome {
            Err(FetchError::Status { wait, .. }) => *wait,
            _ => None,
        };
        let attempt = self
            .bootstrap_retries
            .entry(family)
            .or_insert(BootstrapRetry {
                failures: 0,
                not_before: None,
            });
        attempt.failures = attempt.failures.saturating_add(1);
        attempt.not_before = Some(not_before(
            now.instant,
            retry::delay(attempt.failures),
            wait,
        ));
        let reason = match outcome {
            Ok(_) => LookupFailure::BootstrapUnreadable,
            Err(error) => LookupFailure::from(error),
        };
        let waiting: Vec<IpAddr> = self
            .registrations
            .each()
            .map(|waiting| waiting.address)
            .filter(|address| Family::of(*address) == family)
            .collect();
        for address in waiting {
            self.retry_registration(address, reason.clone());
        }
    }

    fn registration_fetched(
        &mut self,
        address: IpAddr,
        host: &Host,
        outcome: Result<Vec<u8>, FetchError>,
        now: Moment,
        has_link_changed: bool,
    ) {
        match outcome {
            Ok(bytes) => self.registration_answer(address, host, &bytes, now),
            Err(FetchError::Status {
                code: NOT_FOUND, ..
            }) => {
                self.keep_registration(address, Settled::Nothing, now);
            }
            Err(FetchError::Status { code, wait })
                if code == TOO_MANY_REQUESTS || wait.is_some() =>
            {
                self.registration_refused(address, host, code, wait, now);
            }
            Err(_) if !self.link.can_download() || has_link_changed => {
                self.waiting_again(address, now);
            }
            Err(error) => self.registration_failed(address, LookupFailure::from(error), now),
        }
    }

    fn registration_answer(&mut self, address: IpAddr, host: &Host, bytes: &[u8], now: Moment) {
        match json::parse(bytes).and_then(|answer| Registration::read(&answer, address)) {
            Some(registration) => {
                self.registrations.succeed(address);
                self.refusals.remove(host);
                self.keep_registration(address, Settled::Found(registration), now);
            }
            None => self.registration_failed(address, LookupFailure::AnswerUnreadable, now),
        }
    }

    fn registration_refused(
        &mut self,
        address: IpAddr,
        host: &Host,
        code: u16,
        wait: Option<Duration>,
        now: Moment,
    ) {
        let refusals = self.refusals.entry(host.to_owned()).or_insert(0);
        *refusals = refusals.saturating_add(1);
        let until = pause_after_refusal(host, wait, retry::delay(*refusals), now);
        let paused = self.paused.entry(host.to_owned()).or_insert(until);
        *paused = (*paused).max(until);
        self.registrations.add_first(address, now.instant);
        self.retry_registration(address, LookupFailure::Status(code));
    }

    fn keep_registration(
        &mut self,
        address: IpAddr,
        registration: Settled<Registration>,
        now: Moment,
    ) {
        if let Some(kept) = &mut self.kept {
            kept.keep_registration(address, &registration, now.wall);
        }
        let problem = self.kept_problem();
        self.lookups.update(|lookups| {
            lookups.settle_registration(address, registration);
            lookups.set_problem(problem);
        });
    }

    fn waiting_again(&mut self, address: IpAddr, now: Moment) {
        self.registrations.add_first(address, now.instant);
        self.lookups
            .update(|lookups| lookups.work_registration(address, Pending::Queued));
    }

    fn registration_failed(&mut self, address: IpAddr, reason: LookupFailure, now: Moment) {
        let delay = retry::delay(self.registrations.fail(address));
        self.registrations.add(address, now.instant + delay);
        self.retry_registration(address, reason);
    }

    fn fail_registration(&mut self, address: IpAddr, reason: LookupFailure) {
        self.lookups
            .update(|lookups| lookups.fail_registration(address, reason));
    }

    fn retry_registration(&mut self, address: IpAddr, reason: LookupFailure) {
        self.lookups.update(|lookups| {
            lookups.work_registration(address, Pending::Retrying { reason });
        });
    }

    fn take_due(&mut self, now: Moment) -> Option<Waiting> {
        self.hostnames.due(now)
    }

    fn resolve_next(&mut self, now: Moment) {
        if !self.link.can_download() || self.resolution.is_some() {
            return;
        }
        if let Some(waiting) = self.take_due(now) {
            self.lookups.update(|lookups| {
                lookups.work_hostname(waiting.address, Pending::InFlight);
            });
            self.walk(Resolution::pointer(waiting.address), now);
        }
    }

    fn walk(&mut self, progress: LookupProgress, now: Moment) {
        match progress {
            LookupProgress::Ask {
                resolution,
                question,
            } => {
                self.resolution = Some(resolution);
                let reply = self.mailbox.sink(Event::Resolved);
                self.system.resolve(&question, reply);
            }
            LookupProgress::Done {
                peer,
                hostname,
                lifetime,
            } => {
                self.hostnames.succeed(peer);
                let hostname = hostname.map_or(Settled::Nothing, Settled::Found);
                if let Some(kept) = &mut self.kept {
                    kept.keep_hostname(peer, &hostname, lifetime, now.wall);
                }
                let problem = self.kept_problem();
                self.lookups.update(|lookups| {
                    lookups.settle_hostname(peer, hostname);
                    lookups.set_problem(problem);
                });
                self.resolve_next(now);
            }
            LookupProgress::Failed { peer, .. } if !self.link.can_download() => {
                self.hostnames.add_first(peer, now.instant);
                self.lookups
                    .update(|lookups| lookups.work_hostname(peer, Pending::Queued));
                self.resolve_next(now);
            }
            LookupProgress::Failed { peer, reason } => {
                let delay = retry::delay(self.hostnames.fail(peer));
                self.hostnames.add(peer, now.instant + delay);
                self.lookups.update(|lookups| {
                    lookups.work_hostname(
                        peer,
                        Pending::Retrying {
                            reason: LookupFailure::Hostname(reason),
                        },
                    );
                });
                self.resolve_next(now);
            }
        }
    }

    fn resolved(&mut self, reply: DnsReply, now: Moment) {
        if let Some(resolution) = self.resolution.take() {
            self.walk(resolution.advance(reply), now);
        }
    }

    fn link(&mut self, link: Link, now: Moment) {
        if self.link != link {
            self.has_link_changed_since_fetch = true;
        }
        self.link = link;
        let _ = self.lookups.update_if(
            |lookups| !lookups.has_link(link),
            |lookups| lookups.set_link(link),
        );
        self.resolve_next(now);
        self.fetch_next(now);
    }
}

fn not_before(now: Instant, ours: Duration, asked: Option<Duration>) -> Instant {
    let ours = now.checked_add(ours).unwrap_or(now);
    asked
        .and_then(|asked| now.checked_add(asked))
        .map_or(ours, |asked| asked.max(ours))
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
        let (kept, shelf_problem) = match kept_folder {
            Ok(held) => (Some(Kept::new(held, now.wall)), None),
            Err(error) => (
                None,
                Some(format!("Sniffer couldn't keep lookup answers: {error}")),
            ),
        };
        self.kept = kept;
        self.shelf_problem = shelf_problem;
        let problem = self.kept_problem();
        let is_changed = self
            .lookups
            .read(|lookups| lookups.problem() != problem.as_deref());
        if is_changed {
            self.lookups.update(|lookups| lookups.set_problem(problem));
        }
        self.courier = self
            .network
            .exchange()
            .and_then(|exchange| start_courier(exchange, self.mailbox.sink(Event::Fetched)));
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
        let registration = (self.link.can_download() && !self.is_fetching && self.courier.is_ok())
            .then(|| {
                let bootstraps = self
                    .registrations
                    .each()
                    .filter(|waiting| {
                        self.bootstrap_missing
                            .contains(&Family::of(waiting.address))
                    })
                    .filter_map(|waiting| {
                        self.bootstrap_retries
                            .get(&Family::of(waiting.address))
                            .and_then(|retry| retry.not_before)
                    })
                    .min();
                let registrations = self
                    .registrations
                    .each()
                    .filter(|waiting| {
                        !self
                            .bootstrap_missing
                            .contains(&Family::of(waiting.address))
                    })
                    .map(|waiting| waiting.due(&self.bootstrap, &self.paused))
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

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::HashMap;
    use std::fs;
    use std::io::Cursor;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex, PoisonError};
    use std::time::{Duration, Instant, SystemTime};

    use super::{Command, Event, LookUpAnswer, LookUpRefusal, LookupService, Queue, not_before};
    use crate::connectivity::{Link, Reach};
    use crate::folders::{FolderError, Folders};
    use crate::http::{AddressError, Exchange, Headers, Incoming, Outgoing, RetryAfter};
    use crate::lookups::kept::tests::Scratch;
    use crate::lookups::{
        Answers, DnsReply, Lookup, LookupFailure, LookupSystem, Lookups, Pending, Question,
        Registration, ResolvedHostname, UnpluggedLookups,
    };
    use crate::network::Network;
    use crate::retry;
    use crate::service::tests::{has_settled_within, is_done_within};
    use crate::service::{Changes, Handle, Moment, Reply as ServiceReply, Sink, start};
    use crate::special::Registry;
    use crate::test_support::GOOGLE as GOOGLE_IPV4;

    const GOOGLE: IpAddr = IpAddr::V4(GOOGLE_IPV4);
    const GOOGLE_V6: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888));
    const CONSOLE: IpAddr = ipv4([192, 168, 137, 2]);

    const fn ipv4(address: [u8; 4]) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(
            address[0], address[1], address[2], address[3],
        ))
    }

    fn ipv6(text: &str) -> IpAddr {
        IpAddr::V6(text.parse().expect("an address"))
    }

    type Shared<T> = Arc<Mutex<T>>;
    type Page = (u16, Vec<u8>, Option<RetryAfter>);
    type Pages = Shared<HashMap<String, Page>>;

    #[derive(Clone, Default)]
    pub(crate) struct Fake {
        pub(crate) replies: Arc<Mutex<HashMap<String, DnsReply>>>,
        pub(crate) asked: Arc<Mutex<Vec<String>>>,
        pub(crate) reach: Shared<(Option<Sink<Reach>>, Option<Reach>)>,
        pub(crate) has_no_watch: bool,
        pub(crate) goes_offline_on: Option<String>,
        pub(crate) has_early_reconnect: bool,
        pub(crate) panics_on: Option<String>,
        pub(crate) pages: Pages,
        pub(crate) fetched: Arc<Mutex<Vec<String>>>,
        pub(crate) fetched_at: Arc<Mutex<Vec<(String, Instant)>>>,
        pub(crate) has_broken_http: bool,
        pub(crate) shelf_root: Option<PathBuf>,
        pub(crate) shelf_problem: Option<String>,
    }

    struct Exchanging {
        pages: Pages,
        fetched: Arc<Mutex<Vec<String>>>,
        fake: Fake,
    }

    impl Exchange for Exchanging {
        fn exchange(&mut self, outgoing: &Outgoing<'_>) -> Result<Incoming<'_>, String> {
            let address = outgoing.address().text().to_owned();
            let is_first_fetch = !self
                .fake
                .fetched
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .iter()
                .any(|seen| seen == &address);
            if self.fake.goes_offline_on.as_ref() == Some(&address) {
                self.fake.set_reach(Reach::Offline);
                if self.fake.has_early_reconnect && is_first_fetch {
                    self.fake.set_reach(Reach::Internet);
                }
            }
            assert!(
                self.fake.panics_on.as_ref() != Some(&address),
                "the fetch gave up"
            );
            self.fetched
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(address.clone());
            self.fake
                .fetched_at
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push((address.clone(), Instant::now()));
            let (status, body, retry_after) = self
                .pages
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&address)
                .cloned()
                .ok_or_else(|| "no such page in the fake".to_owned())?;
            Ok(Incoming::new(
                status,
                address,
                SystemTime::now(),
                Headers {
                    retry_after,
                    ..Headers::default()
                },
                Box::new(Cursor::new(body)),
            ))
        }
    }

    impl Fake {
        pub(crate) fn answering(replies: &[(&str, DnsReply)]) -> Self {
            let fake = Self::default();
            fake.replies
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend(
                    replies
                        .iter()
                        .map(|(name, reply)| ((*name).to_owned(), reply.clone())),
                );
            fake
        }

        pub(crate) fn set_reach(&self, reach: Reach) {
            let mut watch = self.reach.lock().unwrap_or_else(PoisonError::into_inner);
            watch.1 = Some(reach);
            if let Some(sink) = watch.0.as_ref() {
                sink.has_delivered(reach);
            }
        }

        pub(crate) fn serve(&self, address: &str, status: u16, body: &[u8]) {
            self.serve_with_wait(address, status, body, None);
        }

        pub(crate) fn serve_with_wait(
            &self,
            address: &str,
            status: u16,
            body: &[u8],
            wait: Option<&str>,
        ) {
            self.pages
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(
                    address.to_owned(),
                    (
                        status,
                        body.to_vec(),
                        wait.map(|text| RetryAfter::of(text.to_owned())),
                    ),
                );
        }

        pub(crate) fn fetched(&self) -> Vec<String> {
            self.fetched
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        }

        pub(crate) fn asked(&self) -> Vec<String> {
            self.asked
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        }
    }

    impl LookupSystem for Fake {
        fn resolve(&self, question: &Question, reply: Sink<DnsReply>) {
            let name = question.name();
            self.asked
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(name.clone());
            if self.goes_offline_on.as_ref() == Some(&name) {
                self.set_reach(Reach::Offline);
            }
            let answer = self
                .replies
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&name)
                .cloned()
                .unwrap_or(DnsReply::Failed("no such name in the fake".to_owned()));
            reply.has_delivered(answer);
        }
    }

    impl Network for Fake {
        fn watch_reach(&self, changes: Sink<Reach>) -> Option<Box<dyn Send>> {
            if self.has_no_watch {
                return None;
            }
            let mut watch = self.reach.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(reach) = watch.1 {
                changes.has_delivered(reach);
            }
            watch.0 = Some(changes);
            Some(Box::new(()))
        }

        fn exchange(&self) -> Result<Box<dyn Exchange>, String> {
            if self.has_broken_http {
                return Err("WinHTTP is missing".to_owned());
            }
            Ok(Box::new(Exchanging {
                pages: Arc::clone(&self.pages),
                fetched: Arc::clone(&self.fetched),
                fake: self.clone(),
            }))
        }
    }

    impl Fake {
        fn folders(&self) -> Result<Folders, FolderError> {
            if let Some(problem) = &self.shelf_problem {
                return Err(FolderError::Windows(problem.clone()));
            }
            let Some(root) = self.shelf_root.as_ref() else {
                return Err(FolderError::Windows("the tests keep no cache".to_owned()));
            };
            Ok(Folders::under(&root.join("Roaming"), &root.join("Local")))
        }
    }

    pub(crate) use crate::lookups::hostname::tests::{addresses, names};

    pub(crate) struct LookupRun {
        pub(crate) changes: Changes,
        pub(crate) handle: Handle<LookupService>,
        pub(crate) peers: Sink<IpAddr>,
    }

    pub(crate) fn run(fake: &Fake) -> LookupRun {
        run_with(
            Box::new(fake.clone()),
            Arc::new(fake.clone()),
            fake.folders(),
        )
    }

    pub(crate) fn run_with(
        system: Box<dyn LookupSystem>,
        network: Arc<dyn Network>,
        folders: Result<Folders, FolderError>,
    ) -> LookupRun {
        let changes = Changes::default();
        let peers = Arc::new(Mutex::new(None));
        let kept = Arc::clone(&peers);
        let handle = start(
            Lookups::default(),
            &changes.doorbell(),
            move |publisher, mailbox| {
                *kept.lock().unwrap_or_else(PoisonError::into_inner) =
                    Some(mailbox.sink(Event::Peer));
                LookupService::new(
                    publisher,
                    system,
                    network,
                    folders,
                    mailbox,
                    Arc::new(Registry::built_in()),
                )
            },
        )
        .expect("the lookups service starts");
        let peers = peers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .expect("the build closure ran");
        LookupRun {
            changes,
            handle,
            peers,
        }
    }

    pub(crate) fn has_settled(
        running: &LookupRun,
        address: IpAddr,
        is_done: impl Fn(&Answers) -> bool,
    ) -> bool {
        has_settled_within(
            &running.changes,
            &running.handle,
            Duration::from_secs(1),
            |lookups| lookups.answers(address).as_ref().is_some_and(&is_done),
        )
    }

    #[test]
    fn looks_up_each_peer_once_and_verifies_its_name() {
        let fake = Fake::answering(&[
            ("8.8.8.8.in-addr.arpa", names(&["dns.google"])),
            ("dns.google", addresses(&[GOOGLE])),
        ]);
        let running = run(&fake);
        fake.set_reach(Reach::Internet);
        assert!(running.peers.has_delivered(GOOGLE));
        running.peers.has_delivered(GOOGLE);
        assert!(has_settled(&running, GOOGLE, |answers| answers.hostname
            == Lookup::Found(ResolvedHostname::Verified(
                "dns.google".to_owned()
            ))));
        assert!(running.handle.has_sent(Command::look_up(GOOGLE)));
        assert_eq!(fake.asked(), ["8.8.8.8.in-addr.arpa", "dns.google"]);
    }

    #[test]
    fn looks_up_an_ipv6_peer_through_ip6_arpa_and_the_ipv6_bootstrap() {
        let reverse = "8.8.8.8.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.6.8.4.0.6.8.4.1.0.0.2.ip6.arpa";
        let fake = Fake::answering(&[
            (reverse, names(&["dns.google"])),
            ("dns.google", addresses(&[GOOGLE_V6])),
        ]);
        fake.serve(
            IANA_V6,
            200,
            br#"{"services":[[["2001:4860::/32"],["https:\/\/rdap.arin.net\/registry\/"]]]}"#,
        );
        let registration = "https://rdap.arin.net/registry/ip/2001:4860:4860::8888";
        fake.serve(
            registration,
            200,
            br#"{"startAddress":"2001:4860::","endAddress":"2001:4860:ffff:ffff:ffff:ffff:ffff:ffff","name":"GOOGLE","entities":[{"roles":["registrant"],"vcardArray":["vcard",[["fn",{},"text","Google LLC"],["kind",{},"text","org"]]]}]}"#,
        );
        let running = run(&fake);
        fake.set_reach(Reach::Internet);
        running.peers.has_delivered(GOOGLE_V6);
        assert!(has_settled(&running, GOOGLE_V6, |answers| organization(
            answers
        ) == Some(
            "Google LLC"
        ) && answers
            .hostname
            == Lookup::Found(ResolvedHostname::Verified(
                "dns.google".to_owned()
            ))));
        assert_eq!(
            running
                .handle
                .read(|lookups| lookups.answers(GOOGLE_V6))
                .map(|answers| answers.registration),
            Some(Lookup::Found(Registration {
                first_address: ipv6("2001:4860::"),
                last_address: ipv6("2001:4860:ffff:ffff:ffff:ffff:ffff:ffff"),
                name: Some("GOOGLE".to_owned()),
                organization: Some("Google LLC".to_owned()),
                country: None,
                abuse: None,
                remarks: vec![],
            }))
        );
        assert_eq!(fake.asked(), [reverse, "dns.google"]);
        assert_eq!(fake.fetched(), [IANA_V6, registration]);
    }

    #[test]
    fn answers_queued_or_refused_for_a_lookup() {
        let fake = Fake::answering(&[]);
        let running = run(&fake);
        fake.set_reach(Reach::Internet);
        let ask = |address| {
            let (reply, answer) =
                ServiceReply::channel(LookUpAnswer::Refused(LookUpRefusal::Stopped));
            assert!(running.handle.has_sent(Command::LookUp(address, reply)));
            answer
                .recv_timeout(Duration::from_secs(1))
                .expect("the lookups service answers")
        };
        assert_eq!(ask(GOOGLE), LookUpAnswer::Queued);
        assert_eq!(
            ask(GOOGLE),
            LookUpAnswer::Refused(LookUpRefusal::AlreadyKnown)
        );
        assert_eq!(
            ask(CONSOLE),
            LookUpAnswer::Refused(LookUpRefusal::NotPublic)
        );
    }

    #[test]
    fn says_nothing_or_unverified_when_the_name_is_missing_or_points_elsewhere() {
        let elsewhere = ipv4([1, 1, 1, 1]);
        let fake = Fake::answering(&[
            ("8.8.8.8.in-addr.arpa", names(&["spoofed.example"])),
            ("spoofed.example", addresses(&[elsewhere])),
            (
                "1.1.1.1.in-addr.arpa",
                DnsReply::Missing {
                    lifetime: Duration::from_secs(517),
                },
            ),
        ]);
        let running = run(&fake);
        fake.set_reach(Reach::Internet);
        assert!(running.handle.has_sent(Command::look_up(GOOGLE)));
        assert!(running.handle.has_sent(Command::look_up(elsewhere)));
        assert!(has_settled(&running, GOOGLE, |answers| answers.hostname
            == Lookup::Found(ResolvedHostname::Unverified(
                "spoofed.example".to_owned()
            ))));
        assert!(has_settled(&running, elsewhere, |answers| answers.hostname
            == Lookup::Nothing));
    }

    #[test]
    fn waits_offline_then_looks_up_when_the_network_returns() {
        let fake = Fake::answering(&[(
            "8.8.8.8.in-addr.arpa",
            DnsReply::Missing {
                lifetime: Duration::ZERO,
            },
        )]);
        let running = run(&fake);
        fake.set_reach(Reach::LocalOnly);
        assert!(running.handle.has_sent(Command::look_up(GOOGLE)));
        assert!(has_settled(&running, GOOGLE, |answers| answers.hostname
            == Lookup::Offline
            && answers.registration == Lookup::Offline));
        assert_eq!(fake.asked(), Vec::<String>::new());
        fake.set_reach(Reach::Internet);
        assert!(has_settled(&running, GOOGLE, |answers| answers.hostname
            == Lookup::Nothing));
    }

    #[test]
    fn waits_rather_than_saying_offline_before_windows_reports_the_network() {
        let fake = Fake::default();
        let running = run(&fake);
        assert!(running.handle.has_sent(Command::look_up(GOOGLE)));
        assert!(has_settled(&running, GOOGLE, |answers| answers.hostname
            == Lookup::Pending(Pending::Queued)
            && answers.registration == Lookup::Pending(Pending::Queued)));
        assert_eq!(fake.asked(), Vec::<String>::new());
    }

    #[test]
    fn counts_no_failure_when_the_network_went_away_mid_lookup() {
        let fake = Fake {
            goes_offline_on: Some("8.8.8.8.in-addr.arpa".to_owned()),
            ..Fake::default()
        };
        let running = run(&fake);
        fake.set_reach(Reach::Internet);
        assert!(running.handle.has_sent(Command::look_up(GOOGLE)));
        assert!(has_settled(&running, GOOGLE, |answers| answers.hostname
            == Lookup::Offline));
        assert_eq!(fake.asked(), ["8.8.8.8.in-addr.arpa"]);
        fake.set_reach(Reach::Internet);
        assert!(is_done_within(
            &running.changes,
            Duration::from_secs(1),
            || fake.asked().len() == 2
        ));
    }

    #[test]
    fn a_reach_that_changes_nothing_does_not_wake_the_screen() {
        let fake = Fake::default();
        let running = run(&fake);
        fake.set_reach(Reach::Internet);
        assert!(running.changes.has_woken_within(Duration::from_secs(1)));
        assert!(is_done_within(
            &running.changes,
            Duration::from_secs(1),
            || { running.handle.read(|lookups| lookups.has_link(Link::Up)) }
        ));
        while running.changes.has_woken_within(Duration::ZERO) {}
        fake.set_reach(Reach::Internet);
        assert!(running.handle.has_flushed());
        assert!(!running.changes.has_woken_within(Duration::ZERO));
    }

    #[test]
    fn shows_a_failure_and_looks_up_without_a_connectivity_watch() {
        let fake = Fake {
            has_no_watch: true,
            ..Fake::default()
        };
        let running = run(&fake);
        assert!(running.handle.has_sent(Command::look_up(GOOGLE)));
        assert!(has_settled(&running, GOOGLE, |answers| answers.hostname
            == Lookup::Pending(Pending::Retrying {
                reason: LookupFailure::Hostname("no such name in the fake".to_owned())
            })));
        assert!(running.handle.has_sent(Command::look_up(CONSOLE)));
        assert!(!has_settled(&running, CONSOLE, |_| true));
    }

    const IANA: &str = "https://data.iana.org/rdap/ipv4.json";
    const IANA_V6: &str = "https://data.iana.org/rdap/ipv6.json";
    const ARIN: &str = "https://rdap.arin.net/registry/ip/8.8.8.8";

    fn bootstrap(fake: &Fake) {
        fake.serve(
            IANA,
            200,
            br#"{"services":[[["8.0.0.0/8"],["https:\/\/rdap.arin.net\/registry\/"]],[["193.0.0.0/8"],["https:\/\/rdap.db.ripe.net\/"]]]}"#,
        );
    }

    fn organization(answers: &Answers) -> Option<&str> {
        match &answers.registration {
            Lookup::Found(registration) => registration.organization.as_deref(),
            Lookup::Pending(_) | Lookup::Offline | Lookup::Failed(_) | Lookup::Nothing => None,
        }
    }

    #[test]
    fn finds_each_peer_registration_once_through_the_bootstrap() {
        let fake = Fake::default();
        bootstrap(&fake);
        fake.serve(
            ARIN,
            200,
            include_bytes!("../../samples/rdap-arin-8.8.8.8.json"),
        );
        let running = run(&fake);
        fake.set_reach(Reach::Internet);
        running.peers.has_delivered(GOOGLE);
        running.peers.has_delivered(GOOGLE);
        assert!(has_settled(&running, GOOGLE, |answers| organization(
            answers
        ) == Some(
            "Google LLC"
        )));
        assert_eq!(fake.fetched(), [IANA, ARIN]);
    }

    #[test]
    fn one_registration_answer_serves_every_peer_in_its_range() {
        let fake = Fake::default();
        bootstrap(&fake);
        fake.serve(
            ARIN,
            200,
            include_bytes!("../../samples/rdap-arin-8.8.8.8.json"),
        );
        let running = run(&fake);
        fake.set_reach(Reach::Internet);
        let neighbour = ipv4([8, 8, 8, 9]);
        running.peers.has_delivered(GOOGLE);
        running.peers.has_delivered(neighbour);
        assert!(has_settled(&running, GOOGLE, |answers| organization(
            answers
        ) == Some(
            "Google LLC"
        )));
        assert!(has_settled(&running, neighbour, |answers| organization(
            answers
        ) == Some(
            "Google LLC"
        )));
        assert_eq!(fake.fetched(), [IANA, ARIN]);
    }

    #[test]
    fn keeps_looking_up_ipv4_while_an_ipv6_bootstrap_waits() {
        let fake = Fake::default();
        bootstrap(&fake);
        fake.serve(IANA_V6, 503, b"");
        let registration = "https://rdap.arin.net/registry/ip/8.8.4.4";
        fake.serve(
            registration,
            200,
            br#"{"startAddress":"8.8.4.0","endAddress":"8.8.4.255","entities":[{"roles":["registrant"],"vcardArray":["vcard",[["fn",{},"text","Example LLC"],["kind",{},"text","org"]]]}]}"#,
        );
        let running = run(&fake);
        fake.set_reach(Reach::Internet);
        let waiting = ipv6("2001:4860::1");
        let peer = ipv4([8, 8, 4, 4]);
        assert!(running.handle.has_sent(Command::look_up(waiting)));
        assert!(running.handle.has_sent(Command::look_up(peer)));
        assert!(has_settled(&running, peer, |answers| organization(answers)
            == Some("Example LLC")));
        assert!(has_settled(&running, waiting, |answers| answers
            .registration
            == Lookup::Pending(Pending::Retrying {
                reason: LookupFailure::Status(503)
            })));
        assert_eq!(fake.fetched(), [IANA_V6, IANA, registration]);
    }

    #[test]
    fn keeps_one_answer_for_every_address_in_its_range_across_a_restart() {
        let scratch = Scratch::new("restart-range");
        let first = Fake {
            shelf_root: Some(scratch.0.clone()),
            ..Fake::default()
        };
        bootstrap(&first);
        first.serve(
            ARIN,
            200,
            include_bytes!("../../samples/rdap-arin-8.8.8.8.json"),
        );
        let running = run(&first);
        first.set_reach(Reach::Internet);
        running.peers.has_delivered(GOOGLE);
        assert!(has_settled(&running, GOOGLE, |answers| organization(
            answers
        ) == Some(
            "Google LLC"
        )));
        let neighbour = ipv4([8, 8, 8, 9]);
        let again = Fake {
            shelf_root: Some(scratch.0.clone()),
            ..Fake::default()
        };
        let running = run(&again);
        again.set_reach(Reach::Internet);
        assert!(running.handle.has_sent(Command::look_up(neighbour)));
        assert!(has_settled(&running, neighbour, |answers| organization(
            answers
        ) == Some(
            "Google LLC"
        )));
        assert_eq!(again.fetched(), Vec::<String>::new());
    }

    #[test]
    fn carries_on_when_a_fetch_thread_stops_mid_lookup() {
        let second = ipv4([8, 8, 4, 4]);
        let fake = Fake {
            panics_on: Some(ARIN.to_owned()),
            ..Fake::default()
        };
        bootstrap(&fake);
        fake.serve(
            "https://rdap.arin.net/registry/ip/8.8.4.4",
            200,
            br#"{"startAddress":"8.8.4.0","endAddress":"8.8.4.255","entities":[{"roles":["registrant"],"vcardArray":["vcard",[["fn",{},"text","Example LLC"],["kind",{},"text","org"]]]}]}"#,
        );
        let running = run(&fake);
        fake.set_reach(Reach::Internet);
        assert!(running.handle.has_sent(Command::look_up(GOOGLE)));
        assert!(running.handle.has_sent(Command::look_up(second)));
        assert!(has_settled(&running, second, |answers| organization(
            answers
        ) == Some(
            "Example LLC"
        )));
        assert_eq!(
            running
                .handle
                .read(|lookups| lookups.answers(GOOGLE))
                .map(|answers| answers.registration),
            Some(Lookup::Pending(Pending::Retrying {
                reason: LookupFailure::Lost
            }))
        );
    }

    #[test]
    fn says_nothing_for_an_unregistered_address_and_why_others_failed() {
        let fake = Fake::default();
        bootstrap(&fake);
        let unregistered = ipv4([8, 8, 4, 4]);
        let unlisted = ipv4([1, 1, 1, 1]);
        fake.serve("https://rdap.arin.net/registry/ip/8.8.4.4", 404, b"");
        fake.serve(ARIN, 200, b"garbled");
        let running = run(&fake);
        fake.set_reach(Reach::Internet);
        for address in [unregistered, unlisted, GOOGLE] {
            assert!(running.handle.has_sent(Command::look_up(address)));
        }
        assert!(has_settled(&running, unregistered, |answers| answers
            .registration
            == Lookup::Nothing));
        assert!(has_settled(&running, unlisted, |answers| answers
            .registration
            == Lookup::Failed(LookupFailure::NoRegistry)));
        assert!(has_settled(&running, GOOGLE, |answers| answers
            .registration
            == Lookup::Pending(Pending::Retrying {
                reason: LookupFailure::AnswerUnreadable
            })));
    }

    #[test]
    fn says_when_iana_names_a_registry_base_sniffer_refuses() {
        let fake = Fake::default();
        fake.serve(
            IANA,
            200,
            br#"{"services":[[["8.0.0.0/8"],["https:\/\/rdap.example.net\/8.8.8.8\/"]],[["193.0.0.0/8"],["https:\/\/rdap.db.ripe.net\/"]]]}"#,
        );
        let running = run(&fake);
        fake.set_reach(Reach::Internet);
        assert!(running.handle.has_sent(Command::look_up(GOOGLE)));
        assert!(has_settled(&running, GOOGLE, |answers| !matches!(
            answers.registration,
            Lookup::Pending(Pending::Queued)
        )));
        let answers = running
            .handle
            .read(|lookups| lookups.answers(GOOGLE))
            .expect("an answer");
        assert_eq!(
            answers.registration,
            Lookup::Failed(LookupFailure::BootstrapRefused(
                AddressError::CarriesAPublicAddress
            ))
        );
        assert_eq!(fake.fetched(), [IANA]);
    }

    #[test]
    fn holds_a_registry_after_a_503_that_names_a_wait() {
        let fake = Fake::default();
        bootstrap(&fake);
        let refused = ipv4([8, 8, 8, 8]);
        let other = ipv4([8, 8, 4, 4]);
        fake.serve_with_wait(ARIN, 503, b"", Some("90"));
        let running = run(&fake);
        fake.set_reach(Reach::Internet);
        assert!(running.handle.has_sent(Command::look_up(refused)));
        assert!(has_settled(&running, refused, |answers| answers
            .registration
            == Lookup::Pending(Pending::Retrying {
                reason: LookupFailure::Status(503)
            })));
        assert_eq!(fake.fetched(), [IANA, ARIN]);
        assert!(running.handle.has_sent(Command::look_up(other)));
        assert!(has_settled(&running, other, |answers| answers.registration
            == Lookup::Pending(Pending::Queued)));
        assert_eq!(fake.fetched(), [IANA, ARIN]);
    }

    #[test]
    fn reads_a_wait_that_the_bootstrap_names() {
        let fake = Fake::default();
        fake.serve_with_wait(IANA, 503, b"", Some("90"));
        let running = run(&fake);
        fake.set_reach(Reach::Internet);
        assert!(running.handle.has_sent(Command::look_up(GOOGLE)));
        assert!(has_settled(&running, GOOGLE, |answers| answers
            .registration
            == Lookup::Pending(Pending::Retrying {
                reason: LookupFailure::Status(503)
            })));
        assert_eq!(fake.fetched(), [IANA]);
    }

    #[test]
    fn waits_out_a_refusal_and_reports_a_bootstrap_it_cannot_read() {
        let fake = Fake::default();
        bootstrap(&fake);
        let ripe = ipv4([193, 0, 6, 139]);
        fake.serve("https://rdap.db.ripe.net/ip/193.0.6.139", 429, b"");
        let running = run(&fake);
        fake.set_reach(Reach::Internet);
        assert!(running.handle.has_sent(Command::look_up(ripe)));
        assert!(has_settled(&running, ripe, |answers| answers.registration
            == Lookup::Pending(Pending::Retrying {
                reason: LookupFailure::Status(429)
            })));
        assert_eq!(
            fake.fetched(),
            [IANA, "https://rdap.db.ripe.net/ip/193.0.6.139"]
        );
        let broken = Fake::default();
        broken.serve(IANA, 200, b"not json");
        let running = run(&broken);
        broken.set_reach(Reach::Internet);
        assert!(running.handle.has_sent(Command::look_up(GOOGLE)));
        assert!(has_settled(&running, GOOGLE, |answers| answers
            .registration
            == Lookup::Pending(Pending::Retrying {
                reason: LookupFailure::BootstrapUnreadable
            })));
    }

    #[test]
    fn says_why_when_windows_http_stack_cannot_open() {
        let fake = Fake {
            has_broken_http: true,
            ..Fake::default()
        };
        let running = run(&fake);
        fake.set_reach(Reach::Internet);
        assert!(running.handle.has_sent(Command::look_up(GOOGLE)));
        assert!(has_settled(&running, GOOGLE, |answers| answers
            .registration
            == Lookup::Failed(LookupFailure::HttpUnavailable(
                "WinHTTP is missing".to_owned()
            ))));
        let unplugged = run_with(
            Box::new(UnpluggedLookups),
            Arc::new(crate::network::UnpluggedNetwork),
            Err(FolderError::Windows("the tests keep no cache".to_owned())),
        );
        assert!(unplugged.handle.has_sent(Command::look_up(GOOGLE)));
        assert!(has_settled(&unplugged, GOOGLE, |answers| answers
            .registration
            == Lookup::Offline
            && answers.hostname == Lookup::Offline));
    }

    #[test]
    fn spaces_two_lacnic_lookups_six_seconds_apart() {
        let fake = Fake::default();
        fake.serve(
            IANA,
            200,
            br#"{"services":[[["200.0.0.0/8"],["https:\/\/rdap.lacnic.net\/rdap\/"]]]}"#,
        );
        let first = ipv4([200, 3, 14, 10]);
        let second = ipv4([200, 160, 2, 3]);
        fake.serve("https://rdap.lacnic.net/rdap/ip/200.3.14.10", 404, b"");
        fake.serve("https://rdap.lacnic.net/rdap/ip/200.160.2.3", 404, b"");
        let running = run(&fake);
        fake.set_reach(Reach::Internet);
        assert!(running.handle.has_sent(Command::look_up(first)));
        assert!(running.handle.has_sent(Command::look_up(second)));
        assert!(has_settled(&running, first, |answers| answers.registration
            == Lookup::Nothing));
        assert!(is_done_within(
            &running.changes,
            Duration::from_secs(10),
            || {
                running.handle.read(|lookups| {
                    lookups
                        .answers(second)
                        .is_some_and(|answers| answers.registration == Lookup::Nothing)
                })
            }
        ));
        let asked_at = |name: &str| {
            fake.fetched_at
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .iter()
                .find(|(address, _)| address.ends_with(name))
                .map(|(_, at)| *at)
                .expect("the registry was asked")
        };
        let gap = asked_at("ip/200.160.2.3")
            .checked_duration_since(asked_at("ip/200.3.14.10"))
            .expect("the second lookup came after the first");
        let spacing = crate::lookups::registry::spacing(
            &crate::http::Host::parse("rdap.lacnic.net").expect("a host"),
        );
        assert!(gap >= spacing, "{gap:?}");
    }

    #[test]
    fn says_when_a_registry_or_iana_cannot_be_reached_and_waits_when_offline() {
        let fake = Fake::default();
        bootstrap(&fake);
        let running = run(&fake);
        fake.set_reach(Reach::Internet);
        assert!(running.handle.has_sent(Command::look_up(GOOGLE)));
        assert!(has_settled(&running, GOOGLE, |answers| answers
            .registration
            == Lookup::Pending(Pending::Retrying {
                reason: LookupFailure::Unreachable("no such page in the fake".to_owned())
            })));
        let unreachable = Fake::default();
        let running = run(&unreachable);
        unreachable.set_reach(Reach::Internet);
        assert!(running.handle.has_sent(Command::look_up(GOOGLE)));
        assert!(has_settled(&running, GOOGLE, |answers| answers
            .registration
            == Lookup::Pending(Pending::Retrying {
                reason: LookupFailure::Unreachable("no such page in the fake".to_owned())
            })));
        for dropped in [IANA, ARIN] {
            let fake = Fake {
                goes_offline_on: Some(dropped.to_owned()),
                ..Fake::default()
            };
            if dropped == ARIN {
                bootstrap(&fake);
            }
            let running = run(&fake);
            fake.set_reach(Reach::Internet);
            assert!(running.handle.has_sent(Command::look_up(GOOGLE)));
            assert!(
                has_settled(&running, GOOGLE, |answers| answers.registration
                    == Lookup::Offline),
                "{dropped}"
            );
            let before = fake.fetched().len();
            fake.set_reach(Reach::Internet);
            assert!(
                is_done_within(&running.changes, Duration::from_secs(1), || fake
                    .fetched()
                    .len()
                    > before),
                "{dropped}"
            );
            assert!(fake.fetched().contains(&dropped.to_owned()), "{dropped}");
        }
    }

    #[test]
    fn retries_at_once_when_the_network_returns_before_a_fetch_answers() {
        for dropped in [IANA, ARIN] {
            let fake = Fake {
                goes_offline_on: Some(dropped.to_owned()),
                has_early_reconnect: true,
                ..Fake::default()
            };
            if dropped == ARIN {
                bootstrap(&fake);
            }
            let running = run(&fake);
            fake.set_reach(Reach::Internet);
            assert!(running.handle.has_sent(Command::look_up(GOOGLE)));
            assert!(
                is_done_within(&running.changes, Duration::from_secs(1), || fake
                    .fetched()
                    .iter()
                    .filter(|address| *address == dropped)
                    .count()
                    == 2),
                "{dropped}"
            );
        }
    }

    #[test]
    fn reports_a_cache_folder_it_cannot_use_and_still_looks_up() {
        let fake = Fake {
            shelf_problem: Some("Windows named no folder".to_owned()),
            ..Fake::default()
        };
        let running = run(&fake);
        assert!(is_done_within(
            &running.changes,
            Duration::from_secs(1),
            || {
                running.handle.read(|lookups| {
                    lookups.problem()
                        == Some("Sniffer couldn't keep lookup answers: Windows named no folder")
                })
            }
        ));
        fake.set_reach(Reach::Internet);
        running.peers.has_delivered(GOOGLE);
        assert!(has_settled(&running, GOOGLE, |answers| answers.hostname
            == Lookup::Pending(Pending::Retrying {
                reason: LookupFailure::Hostname("no such name in the fake".to_owned())
            })));
    }

    #[test]
    fn keeps_answers_so_a_restart_looks_nothing_up_again() {
        let scratch = Scratch::new("restart");
        let first = Fake {
            shelf_root: Some(scratch.0.clone()),
            ..Fake::answering(&[
                ("8.8.8.8.in-addr.arpa", names(&["dns.google"])),
                ("dns.google", addresses(&[GOOGLE])),
            ])
        };
        bootstrap(&first);
        first.serve(ARIN, 404, b"");
        let running = run(&first);
        first.set_reach(Reach::Internet);
        assert!(running.handle.has_sent(Command::look_up(GOOGLE)));
        assert!(has_settled(&running, GOOGLE, |answers| answers
            .registration
            == Lookup::Nothing
            && answers.hostname
                == Lookup::Found(ResolvedHostname::Verified(
                    "dns.google".to_owned()
                ))));
        let again = Fake {
            shelf_root: Some(scratch.0.clone()),
            ..Fake::default()
        };
        let running = run(&again);
        again.set_reach(Reach::Internet);
        assert!(running.handle.has_sent(Command::look_up(GOOGLE)));
        assert!(has_settled(&running, GOOGLE, |answers| answers
            .registration
            == Lookup::Nothing
            && answers.hostname
                == Lookup::Found(ResolvedHostname::Verified(
                    "dns.google".to_owned()
                ))));
        assert_eq!(again.asked(), Vec::<String>::new());
        assert_eq!(again.fetched(), Vec::<String>::new());
    }

    #[test]
    fn reports_a_kept_answer_it_cannot_write() {
        let scratch = Scratch::new("unwritable-answer-service");
        let folder = scratch
            .0
            .join("Local")
            .join("Sniffer")
            .join("Cache")
            .join("lookups");
        fs::create_dir_all(folder.join("hostname-8.8.8.8"))
            .expect("a folder where the kept answer belongs");
        let fake = Fake {
            shelf_root: Some(scratch.0.clone()),
            ..Fake::answering(&[
                ("8.8.8.8.in-addr.arpa", names(&["dns.google"])),
                ("dns.google", addresses(&[GOOGLE])),
            ])
        };
        let running = run(&fake);
        fake.set_reach(Reach::Internet);
        assert!(running.handle.has_sent(Command::look_up(GOOGLE)));
        assert!(has_settled(&running, GOOGLE, |answers| answers.hostname
            == Lookup::Found(ResolvedHostname::Verified(
                "dns.google".to_owned()
            ))));
        let problem = running
            .handle
            .read(|lookups| lookups.problem().map(str::to_owned));
        assert!(
            problem
                .as_deref()
                .is_some_and(|problem| problem.contains("couldn't keep")),
            "{problem:?}"
        );
    }

    #[test]
    fn keeps_the_waiting_addresses_and_failure_streaks_of_one_queue_together() {
        let now = Moment {
            instant: Instant::now(),
            wall: SystemTime::UNIX_EPOCH,
        };
        let mut queue = Queue::default();
        assert!(queue.is_empty());
        assert_eq!(queue.next_time(), None);
        queue.add(GOOGLE, now.instant + Duration::from_mins(1));
        queue.add_first(CONSOLE, now.instant);
        assert_eq!(queue.next_time(), Some(now.instant));
        assert_eq!(queue.due(now).map(|waiting| waiting.address), Some(CONSOLE));
        assert!(queue.due(now).is_none());
        assert!(!queue.is_empty());
        assert_eq!(queue.fail(GOOGLE), 1);
        assert_eq!(queue.fail(GOOGLE), 2);
        queue.succeed(GOOGLE);
        assert_eq!(queue.fail(GOOGLE), 1);
        assert_eq!(
            queue
                .each()
                .map(|waiting| waiting.address)
                .collect::<Vec<_>>(),
            [GOOGLE]
        );
    }

    #[test]
    fn retries_after_one_minute_doubling_up_to_six_hours() {
        let minutes: Vec<u64> = [1, 2, 3, 9, 10, 40]
            .map(|failures| retry::delay(failures).as_secs() / 60)
            .to_vec();
        assert_eq!(minutes, [1, 2, 4, 256, 360, 360]);
    }

    #[test]
    fn waits_for_the_later_of_its_own_backoff_and_the_server() {
        let now = Instant::now();
        let minute = Duration::from_mins(1);
        let hour = Duration::from_hours(1);
        assert_eq!(not_before(now, minute, None), now + minute);
        assert_eq!(not_before(now, minute, Some(Duration::ZERO)), now + minute);
        assert_eq!(not_before(now, minute, Some(hour)), now + hour);
        assert_eq!(not_before(now, minute, Some(Duration::MAX)), now + minute);
    }

    #[test]
    fn walks_past_a_pointer_name_that_is_not_a_hostname() {
        let orders: [&[&str]; 2] = [&["a..example", "dns.google"], &["dns.google", "a..example"]];
        for order in orders {
            let fake = Fake::answering(&[
                ("8.8.8.8.in-addr.arpa", names(order)),
                ("dns.google", addresses(&[GOOGLE])),
            ]);
            let running = run(&fake);
            fake.set_reach(Reach::Internet);
            assert!(running.handle.has_sent(Command::look_up(GOOGLE)));
            assert!(
                has_settled(&running, GOOGLE, |answers| answers.hostname
                    == Lookup::Found(ResolvedHostname::Verified(
                        "dns.google".to_owned()
                    ))),
                "{order:?}"
            );
        }
    }

    #[test]
    fn chooses_the_same_verified_pointer_name_whatever_order_the_records_come_in() {
        let elsewhere = ipv4([1, 1, 1, 1]);
        let orders: [&[&str]; 2] = [
            &["spoofed.example", "dns.google"],
            &["dns.google", "spoofed.example"],
        ];
        for order in orders {
            let fake = Fake::answering(&[
                ("8.8.8.8.in-addr.arpa", names(order)),
                ("dns.google", addresses(&[GOOGLE])),
                ("spoofed.example", addresses(&[elsewhere])),
            ]);
            let running = run(&fake);
            fake.set_reach(Reach::Internet);
            assert!(running.handle.has_sent(Command::look_up(GOOGLE)));
            assert!(
                has_settled(&running, GOOGLE, |answers| answers.hostname
                    == Lookup::Found(ResolvedHostname::Verified(
                        "dns.google".to_owned()
                    ))),
                "{order:?}"
            );
        }
    }

    #[test]
    fn walks_past_a_forward_query_that_fails() {
        let orders: [&[&str]; 2] = [
            &["broken.example", "dns.google"],
            &["dns.google", "broken.example"],
        ];
        for order in orders {
            let fake = Fake::answering(&[
                ("8.8.8.8.in-addr.arpa", names(order)),
                ("dns.google", addresses(&[GOOGLE])),
            ]);
            let running = run(&fake);
            fake.set_reach(Reach::Internet);
            assert!(running.handle.has_sent(Command::look_up(GOOGLE)));
            assert!(
                has_settled(&running, GOOGLE, |answers| answers.hostname
                    == Lookup::Found(ResolvedHostname::Verified(
                        "dns.google".to_owned()
                    ))),
                "{order:?}"
            );
            assert_eq!(
                fake.asked(),
                ["8.8.8.8.in-addr.arpa", "broken.example", "dns.google"],
                "{order:?}"
            );
        }
    }

    #[test]
    fn chooses_the_same_unverified_pointer_name_whatever_order_the_records_come_in() {
        let elsewhere = ipv4([1, 1, 1, 1]);
        let orders: [&[&str]; 2] = [&["b.example", "a.example"], &["a.example", "b.example"]];
        for order in orders {
            let fake = Fake::answering(&[
                ("8.8.8.8.in-addr.arpa", names(order)),
                ("a.example", addresses(&[elsewhere])),
                ("b.example", addresses(&[elsewhere])),
            ]);
            let running = run(&fake);
            fake.set_reach(Reach::Internet);
            assert!(running.handle.has_sent(Command::look_up(GOOGLE)));
            assert!(
                has_settled(&running, GOOGLE, |answers| answers.hostname
                    == Lookup::Found(ResolvedHostname::Unverified(
                        "a.example".to_owned()
                    ))),
                "{order:?}"
            );
        }
    }
}
