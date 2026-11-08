use std::collections::{HashMap, VecDeque};
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use std::sync::mpsc::Sender;

use super::hostname::{Question, Reply, Step, after_address, after_pointer};
use super::kept::Kept;
use super::registry::{Fetch, Job, Wanted, describe, pause_after_refusal, spacing, start_courier};
use super::{Answers, Bootstrap, Lookup, LookupSystem, Lookups, Registration};
use crate::capturing::Feed;
use crate::connectivity::Reach;
use crate::http::FetchError;
use crate::service::{Mailbox, Moment, Publisher, Service};
use crate::special;

const FIRST_RETRY: Duration = Duration::from_mins(1);
const LONGEST_RETRY: Duration = Duration::from_hours(6);

pub enum Command {
    LookUp(Ipv4Addr),
}

pub enum Event {
    Feed(Feed),
    Reach(Reach),
    Resolved {
        address: Ipv4Addr,
        asked: Asked,
        reply: Reply,
    },
    Fetched(Fetch),
}

#[derive(Clone)]
pub enum Asked {
    Pointer,
    Address { name: String, lifetime: Duration },
}

struct Waiting {
    address: Ipv4Addr,
    not_before: Instant,
}

pub struct LookupService {
    lookups: Publisher<Lookups>,
    system: Box<dyn LookupSystem>,
    mailbox: Mailbox<Self>,
    watch: Option<Box<dyn Send>>,
    is_online: bool,
    hostnames: VecDeque<Waiting>,
    is_resolving: bool,
    failures: HashMap<Ipv4Addr, u32>,
    courier: Result<Sender<Job>, String>,
    bootstrap: Option<Bootstrap>,
    bootstrap_failures: u32,
    bootstrap_not_before: Option<Instant>,
    registrations: VecDeque<Waiting>,
    is_fetching: bool,
    paused: HashMap<String, Instant>,
    refusals: HashMap<String, u32>,
    registration_failures: HashMap<Ipv4Addr, u32>,
    kept: Option<Kept>,
}

impl LookupService {
    #[must_use]
    pub fn new(
        lookups: Publisher<Lookups>,
        system: Box<dyn LookupSystem>,
        mailbox: Mailbox<Self>,
    ) -> Self {
        Self {
            lookups,
            system,
            mailbox,
            watch: None,
            is_online: false,
            hostnames: VecDeque::new(),
            is_resolving: false,
            failures: HashMap::new(),
            courier: Err(String::new()),
            bootstrap: None,
            bootstrap_failures: 0,
            bootstrap_not_before: None,
            registrations: VecDeque::new(),
            is_fetching: false,
            paused: HashMap::new(),
            refusals: HashMap::new(),
            registration_failures: HashMap::new(),
            kept: None,
        }
    }

    fn want(&mut self, address: Ipv4Addr, now: Moment) {
        if !special::is_public(address)
            || self
                .lookups
                .read(|lookups| lookups.found.contains_key(&address))
        {
            return;
        }
        let hostname = self
            .kept
            .as_ref()
            .and_then(|kept| kept.hostname(address, now.wall));
        let registration = self
            .kept
            .as_ref()
            .and_then(|kept| kept.registration(address, now.wall));
        let is_hostname_kept = hostname.is_some();
        let is_registration_kept = registration.is_some();
        self.lookups.update(|lookups| {
            lookups.found.insert(
                address,
                Answers {
                    registration: registration.unwrap_or(Lookup::Waiting),
                    hostname: hostname.unwrap_or(Lookup::Waiting),
                },
            );
        });
        if !is_hostname_kept {
            self.hostnames.push_back(Waiting {
                address,
                not_before: now.instant,
            });
        }
        if !is_registration_kept {
            match self.courier.as_ref().err().cloned() {
                Some(reason) => self.show_registration(
                    address,
                    Lookup::Failed(format!(
                        "Sniffer couldn't open Windows' HTTP stack: {reason}"
                    )),
                ),
                None => self.registrations.push_back(Waiting {
                    address,
                    not_before: now.instant,
                }),
            }
        }
        self.resolve_next(now);
        self.fetch_next(now);
    }

    fn fetch_next(&mut self, now: Moment) {
        if !self.is_online || self.is_fetching {
            return;
        }
        let job = match &self.bootstrap {
            None if self.registrations.is_empty() => None,
            None => self
                .bootstrap_not_before
                .is_none_or(|not_before| not_before <= now.instant)
                .then(Job::bootstrap)
                .flatten(),
            Some(_) => self.next_registration(now),
        };
        let Some(job) = job else {
            return;
        };
        if let Ok(courier) = &self.courier
            && courier.send(job).is_ok()
        {
            self.is_fetching = true;
        }
    }

    fn next_registration(&mut self, now: Moment) -> Option<Job> {
        let bootstrap = self.bootstrap.clone()?;
        let mut position = 0;
        while let Some(waiting) = self.registrations.get(position) {
            let address = waiting.address;
            let job = bootstrap
                .base(address)
                .and_then(|base| Job::registration(base, address));
            let is_due = waiting.not_before <= now.instant
                && job.as_ref().is_none_or(|job| {
                    self.paused
                        .get(job.host())
                        .is_none_or(|until| *until <= now.instant)
                });
            if !is_due {
                position += 1;
                continue;
            }
            self.registrations.remove(position);
            match job {
                Some(job) => return Some(job),
                None => self.show_registration(
                    address,
                    Lookup::Failed("No registry lists this address".to_owned()),
                ),
            }
        }
        None
    }

    fn fetched(&mut self, fetch: Fetch, now: Moment) {
        self.is_fetching = false;
        match fetch.job.wanted {
            Wanted::Bootstrap => self.bootstrap_fetched(fetch.outcome, now),
            Wanted::Registration(address) => {
                let host = fetch.job.host().to_owned();
                let spaced = now.instant + spacing(&host);
                let paused = self.paused.entry(host.clone()).or_insert(spaced);
                *paused = (*paused).max(spaced);
                self.registration_fetched(address, &host, fetch.outcome, now);
            }
        }
        self.fetch_next(now);
    }

    fn bootstrap_fetched(&mut self, outcome: Result<Vec<u8>, FetchError>, now: Moment) {
        let read = outcome
            .as_ref()
            .ok()
            .and_then(|bytes| self.system.parse(bytes))
            .and_then(|file| Bootstrap::read(&file));
        if let Some(bootstrap) = read {
            self.bootstrap = Some(bootstrap);
            self.bootstrap_failures = 0;
            return;
        }
        if !self.is_online {
            return;
        }
        self.bootstrap_failures = self.bootstrap_failures.saturating_add(1);
        self.bootstrap_not_before = Some(now.instant + retry_after(self.bootstrap_failures));
        let reason = match outcome {
            Ok(_) => "Sniffer couldn't read IANA's RDAP bootstrap file".to_owned(),
            Err(error) => describe(&error),
        };
        let waiting: Vec<Ipv4Addr> = self
            .registrations
            .iter()
            .map(|waiting| waiting.address)
            .collect();
        for address in waiting {
            self.show_registration(address, Lookup::Failed(reason.clone()));
        }
    }

    fn registration_fetched(
        &mut self,
        address: Ipv4Addr,
        host: &str,
        outcome: Result<Vec<u8>, FetchError>,
        now: Moment,
    ) {
        match outcome {
            Ok(bytes) => match self
                .system
                .parse(&bytes)
                .and_then(|answer| Registration::read(&answer, address))
            {
                Some(registration) => {
                    self.registration_failures.remove(&address);
                    self.refusals.remove(host);
                    self.keep_registration(address, Lookup::Found(registration), now);
                }
                None => self.registration_failed(
                    address,
                    "The registry's answer couldn't be read".to_owned(),
                    now,
                ),
            },
            Err(FetchError::Status { code: 404, .. }) => {
                self.keep_registration(address, Lookup::Nothing, now);
            }
            Err(FetchError::Status {
                code: 429,
                retry_after: asked,
            }) => {
                let refusals = self.refusals.entry(host.to_owned()).or_insert(0);
                *refusals = refusals.saturating_add(1);
                let until = pause_after_refusal(host, asked, retry_after(*refusals), now);
                let paused = self.paused.entry(host.to_owned()).or_insert(until);
                *paused = (*paused).max(until);
                self.registrations.push_front(Waiting {
                    address,
                    not_before: now.instant,
                });
                self.show_registration(
                    address,
                    Lookup::Failed("The registry answered 429".to_owned()),
                );
            }
            Err(_) if !self.is_online => self.waiting_again(address, now),
            Err(error) => self.registration_failed(address, describe(&error), now),
        }
    }

    fn keep_registration(
        &mut self,
        address: Ipv4Addr,
        registration: Lookup<Registration>,
        now: Moment,
    ) {
        if let Some(kept) = &self.kept {
            kept.keep_registration(address, &registration, now.wall);
        }
        self.show_registration(address, registration);
    }

    fn waiting_again(&mut self, address: Ipv4Addr, now: Moment) {
        self.registrations.push_front(Waiting {
            address,
            not_before: now.instant,
        });
        self.show_registration(address, Lookup::Waiting);
    }

    fn registration_failed(&mut self, address: Ipv4Addr, reason: String, now: Moment) {
        let failures = self.registration_failures.entry(address).or_insert(0);
        *failures = failures.saturating_add(1);
        let delay = retry_after(*failures);
        self.registrations.push_back(Waiting {
            address,
            not_before: now.instant + delay,
        });
        self.show_registration(address, Lookup::Failed(reason));
    }

    fn show_registration(&mut self, address: Ipv4Addr, registration: Lookup<Registration>) {
        self.lookups.update(|lookups| {
            if let Some(answers) = lookups.found.get_mut(&address) {
                answers.registration = registration;
            }
        });
    }

    fn resolve_next(&mut self, now: Moment) {
        if !self.is_online || self.is_resolving {
            return;
        }
        let Some(position) = self
            .hostnames
            .iter()
            .position(|waiting| waiting.not_before <= now.instant)
        else {
            return;
        };
        if let Some(waiting) = self.hostnames.remove(position) {
            self.is_resolving = true;
            self.ask(
                waiting.address,
                &Question::Pointer(waiting.address),
                Asked::Pointer,
            );
        }
    }

    fn ask(&self, address: Ipv4Addr, question: &Question, asked: Asked) {
        let reply = self.mailbox.sink(move |reply| Event::Resolved {
            address,
            asked: asked.clone(),
            reply,
        });
        self.system.resolve(question, reply);
    }

    fn resolved(&mut self, address: Ipv4Addr, asked: Asked, reply: Reply, now: Moment) {
        let step = match asked {
            Asked::Pointer => after_pointer(reply),
            Asked::Address { name, lifetime } => after_address(name, lifetime, reply, address),
        };
        match step {
            Step::Verify { name, lifetime } => {
                self.ask(
                    address,
                    &Question::Address(name.clone()),
                    Asked::Address { name, lifetime },
                );
                return;
            }
            Step::Done { hostname, lifetime } => {
                self.failures.remove(&address);
                let hostname = hostname.map_or(Lookup::Nothing, Lookup::Found);
                if let Some(kept) = &self.kept {
                    kept.keep_hostname(address, &hostname, lifetime, now.wall);
                }
                self.show_hostname(address, hostname);
            }
            Step::Failed(_) if !self.is_online => {
                self.hostnames.push_front(Waiting {
                    address,
                    not_before: now.instant,
                });
            }
            Step::Failed(reason) => {
                let failures = self.failures.entry(address).or_insert(0);
                *failures = failures.saturating_add(1);
                let delay = retry_after(*failures);
                self.hostnames.push_back(Waiting {
                    address,
                    not_before: now.instant + delay,
                });
                self.show_hostname(address, Lookup::Failed(reason));
            }
        }
        self.is_resolving = false;
        self.resolve_next(now);
    }

    fn show_hostname(&mut self, address: Ipv4Addr, hostname: Lookup<super::Hostname>) {
        self.lookups.update(|lookups| {
            if let Some(answers) = lookups.found.get_mut(&address) {
                answers.hostname = hostname;
            }
        });
    }

    fn reach(&mut self, reach: Reach, now: Moment) {
        self.is_online = reach.is_online();
        let is_offline = !self.is_online;
        self.lookups
            .update(|lookups| lookups.is_offline = is_offline);
        self.resolve_next(now);
        self.fetch_next(now);
    }
}

fn retry_after(failures: u32) -> Duration {
    let doublings = failures.saturating_sub(1).min(u32::BITS - 1);
    FIRST_RETRY
        .saturating_mul(1 << doublings)
        .min(LONGEST_RETRY)
}

impl Service for LookupService {
    type Command = Command;
    type Event = Event;
    type State = Lookups;

    const THREAD: &str = "lookups";

    fn begin(&mut self, now: Moment) {
        self.kept = self.system.shelf().map(Kept::new);
        self.courier = self
            .system
            .exchange()
            .and_then(|exchange| start_courier(exchange, self.mailbox.sink(Event::Fetched)));
        self.watch = self.system.watch_reach(self.mailbox.sink(Event::Reach));
        if self.watch.is_none() {
            self.reach(Reach::Internet, now);
        }
    }

    fn command(&mut self, command: Command, now: Moment) {
        match command {
            Command::LookUp(address) => self.want(address, now),
        }
    }

    fn event(&mut self, event: Event, now: Moment) {
        match event {
            Event::Feed(feed) => {
                if let Feed::Datagram(datagram) = feed {
                    self.want(datagram.remote, now);
                }
            }
            Event::Reach(reach) => self.reach(reach, now),
            Event::Resolved {
                address,
                asked,
                reply,
            } => self.resolved(address, asked, reply, now),
            Event::Fetched(fetch) => self.fetched(fetch, now),
        }
    }

    fn due(&self) -> Option<Instant> {
        let hostname = (self.is_online && !self.is_resolving)
            .then(|| {
                self.hostnames
                    .iter()
                    .map(|waiting| waiting.not_before)
                    .min()
            })
            .flatten();
        let registration = (self.is_online && !self.is_fetching && self.courier.is_ok())
            .then(|| match &self.bootstrap {
                None => self.bootstrap_not_before,
                Some(bootstrap) => self
                    .registrations
                    .iter()
                    .map(|waiting| {
                        bootstrap
                            .base(waiting.address)
                            .and_then(|base| Job::registration(base, waiting.address))
                            .and_then(|job| self.paused.get(job.host()).copied())
                            .map_or(waiting.not_before, |until| until.max(waiting.not_before))
                    })
                    .min(),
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
    use std::io::Cursor;
    use std::net::Ipv4Addr;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex, PoisonError};
    use std::time::{Duration, SystemTime};

    use super::{Command, Event, LookupService, retry_after};
    use crate::cache::{FileName, Shelf};
    use crate::capturing::Feed;
    use crate::connectivity::Reach;
    use crate::datagram::{Datagram, Direction};
    use crate::folders::Folders;
    use crate::http::{Exchange, Incoming, Outgoing};
    use crate::json::Json;
    use crate::lookups::bootstrap::tests::file;
    use crate::lookups::kept::tests::Scratch;
    use crate::lookups::registration::tests::{answer, entity};
    use crate::lookups::{
        Answers, Hostname, Lookup, LookupSystem, Lookups, Question, Reply, Unplugged,
    };
    use crate::service::tests::until;
    use crate::service::{Changes, Handle, Sink, start};

    const GOOGLE: Ipv4Addr = Ipv4Addr::new(8, 8, 8, 8);
    const CONSOLE: Ipv4Addr = Ipv4Addr::new(192, 168, 137, 2);

    type Shared<T> = Arc<Mutex<T>>;
    type Pages = Shared<HashMap<String, (u16, Vec<u8>)>>;

    #[derive(Clone, Default)]
    pub(crate) struct Fake {
        pub(crate) replies: Arc<Mutex<HashMap<String, Reply>>>,
        pub(crate) asked: Arc<Mutex<Vec<String>>>,
        pub(crate) reach: Shared<(Option<Sink<Reach>>, Option<Reach>)>,
        pub(crate) has_no_watch: bool,
        pub(crate) goes_offline_on: Option<String>,
        pub(crate) pages: Pages,
        pub(crate) fetched: Arc<Mutex<Vec<String>>>,
        pub(crate) trees: Shared<HashMap<Vec<u8>, Json>>,
        pub(crate) has_broken_http: bool,
        pub(crate) shelf_root: Option<PathBuf>,
    }

    struct Exchanging {
        pages: Pages,
        fetched: Arc<Mutex<Vec<String>>>,
        fake: Fake,
    }

    impl Exchange for Exchanging {
        fn exchange(&mut self, outgoing: &Outgoing<'_>) -> Result<Incoming<'_>, String> {
            let address = outgoing.address.text().to_owned();
            if self.fake.goes_offline_on.as_ref() == Some(&address) {
                self.fake.set_reach(Reach::Offline);
            }
            self.fetched
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(address.clone());
            let (status, body) = self
                .pages
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&address)
                .cloned()
                .ok_or_else(|| "no such page in the fake".to_owned())?;
            Ok(Incoming {
                status,
                final_address: address,
                received: SystemTime::now(),
                entity_tag: None,
                last_modified: None,
                retry_after: None,
                content_length: None,
                body: Box::new(Cursor::new(body)),
            })
        }
    }

    impl Fake {
        pub(crate) fn answering(replies: &[(&str, Reply)]) -> Self {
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
                sink.deliver(reach);
            }
        }

        pub(crate) fn serve(&self, address: &str, status: u16, body: &[u8], tree: Option<Json>) {
            self.pages
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(address.to_owned(), (status, body.to_vec()));
            if let Some(tree) = tree {
                self.trees
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(body.to_vec(), tree);
            }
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
        fn watch_reach(&self, changes: Sink<Reach>) -> Option<Box<dyn Send>> {
            if self.has_no_watch {
                return None;
            }
            let mut watch = self.reach.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(reach) = watch.1 {
                changes.deliver(reach);
            }
            watch.0 = Some(changes);
            Some(Box::new(()))
        }

        fn resolve(&self, question: &Question, reply: Sink<Reply>) {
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
                .unwrap_or(Reply::Failed("no such name in the fake".to_owned()));
            reply.deliver(answer);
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

        fn shelf(&self) -> Option<Shelf> {
            let root = self.shelf_root.as_ref()?;
            let folders = Folders::under(&root.join("Roaming"), &root.join("Local"));
            Some(Shelf::open(&folders, &FileName::new("lookups")?))
        }

        fn parse(&self, bytes: &[u8]) -> Option<Json> {
            self.trees
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(bytes)
                .cloned()
        }
    }

    pub(crate) fn names(names: &[&str]) -> Reply {
        Reply::Records {
            names: names.iter().map(|name| (*name).to_owned()).collect(),
            addresses: vec![],
            lifetime: Duration::from_secs(72_883),
        }
    }

    pub(crate) fn addresses(addresses: &[Ipv4Addr]) -> Reply {
        Reply::Records {
            names: vec![],
            addresses: addresses.to_vec(),
            lifetime: Duration::from_secs(59),
        }
    }

    pub(crate) struct Running {
        pub(crate) changes: Changes,
        pub(crate) handle: Handle<LookupService>,
        pub(crate) feed: Sink<Feed>,
    }

    pub(crate) fn run(fake: &Fake) -> Running {
        run_with(Box::new(fake.clone()))
    }

    pub(crate) fn run_with(system: Box<dyn LookupSystem>) -> Running {
        let changes = Changes::default();
        let feed = Arc::new(Mutex::new(None));
        let kept = Arc::clone(&feed);
        let handle = start(
            Lookups::default(),
            &changes.doorbell(),
            move |publisher, mailbox| {
                *kept.lock().unwrap_or_else(PoisonError::into_inner) =
                    Some(mailbox.sink(Event::Feed));
                LookupService::new(publisher, system, mailbox)
            },
        )
        .expect("the lookups service starts");
        let feed = feed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .expect("the build closure ran");
        Running {
            changes,
            handle,
            feed,
        }
    }

    pub(crate) fn datagram(remote: Ipv4Addr) -> Feed {
        Feed::Datagram(Datagram {
            ports: crate::datagram::Ports {
                local: 3074,
                remote: 3074,
            },
            remote,
            local: CONSOLE,
            hardware: None,
            direction: Direction::Received,
            bytes: 100,
            time: SystemTime::UNIX_EPOCH,
        })
    }

    pub(crate) fn settle(
        running: &Running,
        address: Ipv4Addr,
        is_done: impl Fn(&Answers) -> bool,
    ) -> bool {
        until(&running.changes, Duration::from_secs(1), || {
            running
                .handle
                .read(|lookups| lookups.answers(address).as_ref().is_some_and(&is_done))
        })
    }

    #[test]
    fn looks_up_each_peer_once_and_verifies_its_name() {
        let fake = Fake::answering(&[
            ("8.8.8.8.in-addr.arpa", names(&["dns.google"])),
            ("dns.google", addresses(&[GOOGLE])),
        ]);
        let running = run(&fake);
        fake.set_reach(Reach::Internet);
        running.feed.deliver(datagram(GOOGLE));
        running.feed.deliver(datagram(GOOGLE));
        assert!(settle(&running, GOOGLE, |answers| answers.hostname
            == Lookup::Found(Hostname::Verified("dns.google".to_owned()))));
        assert!(running.handle.send(Command::LookUp(GOOGLE)));
        assert_eq!(fake.asked(), ["8.8.8.8.in-addr.arpa", "dns.google"]);
    }

    #[test]
    fn says_nothing_or_unverified_when_the_name_is_missing_or_points_elsewhere() {
        let elsewhere = Ipv4Addr::new(1, 1, 1, 1);
        let fake = Fake::answering(&[
            ("8.8.8.8.in-addr.arpa", names(&["spoofed.example"])),
            ("spoofed.example", addresses(&[elsewhere])),
            (
                "1.1.1.1.in-addr.arpa",
                Reply::Missing {
                    lifetime: Duration::from_secs(517),
                },
            ),
        ]);
        let running = run(&fake);
        fake.set_reach(Reach::Internet);
        assert!(running.handle.send(Command::LookUp(GOOGLE)));
        assert!(running.handle.send(Command::LookUp(elsewhere)));
        assert!(settle(&running, GOOGLE, |answers| answers.hostname
            == Lookup::Found(Hostname::Unverified(
                "spoofed.example".to_owned()
            ))));
        assert!(settle(&running, elsewhere, |answers| answers.hostname
            == Lookup::Nothing));
    }

    #[test]
    fn waits_offline_then_looks_up_when_the_network_returns() {
        let fake = Fake::answering(&[(
            "8.8.8.8.in-addr.arpa",
            Reply::Missing {
                lifetime: Duration::ZERO,
            },
        )]);
        let running = run(&fake);
        fake.set_reach(Reach::LocalOnly);
        assert!(running.handle.send(Command::LookUp(GOOGLE)));
        assert!(settle(&running, GOOGLE, |answers| answers.hostname
            == Lookup::Offline
            && answers.registration == Lookup::Offline));
        assert_eq!(fake.asked(), Vec::<String>::new());
        fake.set_reach(Reach::Internet);
        assert!(settle(&running, GOOGLE, |answers| answers.hostname
            == Lookup::Nothing));
    }

    #[test]
    fn waits_rather_than_saying_offline_before_windows_reports_the_network() {
        let fake = Fake::default();
        let running = run(&fake);
        assert!(running.handle.send(Command::LookUp(GOOGLE)));
        assert!(settle(&running, GOOGLE, |answers| answers.hostname
            == Lookup::Waiting
            && answers.registration == Lookup::Waiting));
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
        assert!(running.handle.send(Command::LookUp(GOOGLE)));
        assert!(settle(&running, GOOGLE, |answers| answers.hostname
            == Lookup::Offline));
        assert_eq!(fake.asked(), ["8.8.8.8.in-addr.arpa"]);
        fake.set_reach(Reach::Internet);
        assert!(until(&running.changes, Duration::from_secs(1), || fake
            .asked()
            .len()
            == 2));
    }

    #[test]
    fn shows_a_failure_and_looks_up_without_a_connectivity_watch() {
        let fake = Fake {
            has_no_watch: true,
            ..Fake::default()
        };
        let running = run(&fake);
        assert!(running.handle.send(Command::LookUp(GOOGLE)));
        assert!(settle(&running, GOOGLE, |answers| answers.hostname
            == Lookup::Failed("no such name in the fake".to_owned())));
        assert!(running.handle.send(Command::LookUp(CONSOLE)));
        assert!(!settle(&running, CONSOLE, |_| true));
    }

    const IANA: &str = "https://data.iana.org/rdap/ipv4.json";
    const ARIN: &str = "https://rdap.arin.net/registry/ip/8.8.8.8";

    fn bootstrap(fake: &Fake) {
        fake.serve(
            IANA,
            200,
            b"bootstrap",
            Some(file(&[
                (&["8.0.0.0/8"], &["https://rdap.arin.net/registry/"]),
                (&["193.0.0.0/8"], &["https://rdap.db.ripe.net/"]),
            ])),
        );
    }

    fn organization(answers: &Answers) -> Option<&str> {
        match &answers.registration {
            Lookup::Found(registration) => registration.organization.as_deref(),
            Lookup::Waiting | Lookup::Offline | Lookup::Failed(_) | Lookup::Nothing => None,
        }
    }

    #[test]
    fn finds_each_peer_registration_once_through_the_bootstrap() {
        let fake = Fake::default();
        bootstrap(&fake);
        let google = answer(
            "8.8.8.0",
            "8.8.8.255",
            vec![(
                "entities",
                Json::List(vec![entity(
                    &["registrant"],
                    &[("kind", "org"), ("fn", "Google LLC")],
                    vec![],
                )]),
            )],
        );
        fake.serve(ARIN, 200, b"arin", Some(google));
        let running = run(&fake);
        fake.set_reach(Reach::Internet);
        running.feed.deliver(datagram(GOOGLE));
        running.feed.deliver(datagram(GOOGLE));
        assert!(settle(&running, GOOGLE, |answers| organization(answers)
            == Some("Google LLC")));
        assert_eq!(fake.fetched(), [IANA, ARIN]);
    }

    #[test]
    fn says_nothing_for_an_unregistered_address_and_why_others_failed() {
        let fake = Fake::default();
        bootstrap(&fake);
        let unregistered = Ipv4Addr::new(8, 8, 4, 4);
        let unlisted = Ipv4Addr::new(1, 1, 1, 1);
        fake.serve("https://rdap.arin.net/registry/ip/8.8.4.4", 404, b"", None);
        fake.serve(ARIN, 200, b"garbled", None);
        let running = run(&fake);
        fake.set_reach(Reach::Internet);
        for address in [unregistered, unlisted, GOOGLE] {
            assert!(running.handle.send(Command::LookUp(address)));
        }
        assert!(settle(&running, unregistered, |answers| answers
            .registration
            == Lookup::Nothing));
        assert!(settle(&running, unlisted, |answers| answers.registration
            == Lookup::Failed("No registry lists this address".to_owned())));
        assert!(settle(&running, GOOGLE, |answers| answers.registration
            == Lookup::Failed(
                "The registry's answer couldn't be read".to_owned()
            )));
    }

    #[test]
    fn waits_out_a_refusal_and_reports_a_bootstrap_it_cannot_read() {
        let fake = Fake::default();
        bootstrap(&fake);
        let ripe = Ipv4Addr::new(193, 0, 6, 139);
        fake.serve("https://rdap.db.ripe.net/ip/193.0.6.139", 429, b"", None);
        let running = run(&fake);
        fake.set_reach(Reach::Internet);
        assert!(running.handle.send(Command::LookUp(ripe)));
        assert!(settle(&running, ripe, |_| fake.fetched().len() == 2));
        assert_eq!(
            running
                .handle
                .read(|lookups| lookups.answers(ripe))
                .map(|answers| answers.registration),
            Some(Lookup::Failed("The registry answered 429".to_owned()))
        );
        let broken = Fake::default();
        broken.serve(IANA, 200, b"not json", None);
        let running = run(&broken);
        broken.set_reach(Reach::Internet);
        assert!(running.handle.send(Command::LookUp(GOOGLE)));
        assert!(settle(&running, GOOGLE, |answers| answers.registration
            == Lookup::Failed(
                "Sniffer couldn't read IANA's RDAP bootstrap file".to_owned()
            )));
    }

    #[test]
    fn says_why_when_windows_http_stack_cannot_open() {
        let fake = Fake {
            has_broken_http: true,
            ..Fake::default()
        };
        let running = run(&fake);
        fake.set_reach(Reach::Internet);
        assert!(running.handle.send(Command::LookUp(GOOGLE)));
        assert!(settle(&running, GOOGLE, |answers| answers.registration
            == Lookup::Failed(
                "Sniffer couldn't open Windows' HTTP stack: WinHTTP is missing".to_owned()
            )));
        let unplugged = run_with(Box::new(Unplugged));
        assert!(unplugged.handle.send(Command::LookUp(GOOGLE)));
        assert!(settle(&unplugged, GOOGLE, |answers| answers.registration
            == Lookup::Offline
            && answers.hostname == Lookup::Offline));
    }

    #[test]
    fn spaces_two_lacnic_lookups_six_seconds_apart() {
        let fake = Fake::default();
        fake.serve(
            IANA,
            200,
            b"bootstrap",
            Some(file(&[(
                &["200.0.0.0/8"],
                &["https://rdap.lacnic.net/rdap/"],
            )])),
        );
        let first = Ipv4Addr::new(200, 3, 14, 10);
        let second = Ipv4Addr::new(200, 160, 2, 3);
        fake.serve(
            "https://rdap.lacnic.net/rdap/ip/200.3.14.10",
            404,
            b"",
            None,
        );
        fake.serve(
            "https://rdap.lacnic.net/rdap/ip/200.160.2.3",
            404,
            b"",
            None,
        );
        let running = run(&fake);
        fake.set_reach(Reach::Internet);
        assert!(running.handle.send(Command::LookUp(first)));
        assert!(running.handle.send(Command::LookUp(second)));
        assert!(settle(&running, first, |answers| answers.registration
            == Lookup::Nothing));
        let started = std::time::Instant::now();
        assert!(until(&running.changes, Duration::from_secs(10), || {
            running.handle.read(|lookups| {
                lookups
                    .answers(second)
                    .is_some_and(|answers| answers.registration == Lookup::Nothing)
            })
        }));
        assert!(started.elapsed() >= Duration::from_secs(5));
    }

    #[test]
    fn says_when_a_registry_or_iana_cannot_be_reached_and_waits_when_offline() {
        let fake = Fake::default();
        bootstrap(&fake);
        let running = run(&fake);
        fake.set_reach(Reach::Internet);
        assert!(running.handle.send(Command::LookUp(GOOGLE)));
        assert!(settle(&running, GOOGLE, |answers| answers.registration
            == Lookup::Failed(
                "Couldn't reach the registry: no such page in the fake".to_owned()
            )));
        let unreachable = Fake::default();
        let running = run(&unreachable);
        unreachable.set_reach(Reach::Internet);
        assert!(running.handle.send(Command::LookUp(GOOGLE)));
        assert!(settle(&running, GOOGLE, |answers| answers.registration
            == Lookup::Failed(
                "Couldn't reach the registry: no such page in the fake".to_owned()
            )));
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
            assert!(running.handle.send(Command::LookUp(GOOGLE)));
            assert!(
                settle(&running, GOOGLE, |answers| answers.registration
                    == Lookup::Offline),
                "{dropped}"
            );
            let before = fake.fetched().len();
            fake.set_reach(Reach::Internet);
            assert!(
                until(&running.changes, Duration::from_secs(1), || fake
                    .fetched()
                    .len()
                    > before),
                "{dropped}"
            );
            assert!(fake.fetched().contains(&dropped.to_owned()), "{dropped}");
        }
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
        first.serve(ARIN, 404, b"", None);
        let running = run(&first);
        first.set_reach(Reach::Internet);
        assert!(running.handle.send(Command::LookUp(GOOGLE)));
        assert!(settle(&running, GOOGLE, |answers| answers.registration
            == Lookup::Nothing
            && answers.hostname
                == Lookup::Found(Hostname::Verified(
                    "dns.google".to_owned()
                ))));
        let again = Fake {
            shelf_root: Some(scratch.0.clone()),
            ..Fake::default()
        };
        let running = run(&again);
        again.set_reach(Reach::Internet);
        assert!(running.handle.send(Command::LookUp(GOOGLE)));
        assert!(settle(&running, GOOGLE, |answers| answers.registration
            == Lookup::Nothing
            && answers.hostname
                == Lookup::Found(Hostname::Verified(
                    "dns.google".to_owned()
                ))));
        assert_eq!(again.asked(), Vec::<String>::new());
        assert_eq!(again.fetched(), Vec::<String>::new());
    }

    #[test]
    fn retries_after_one_minute_doubling_up_to_six_hours() {
        let minutes: Vec<u64> = [1, 2, 3, 9, 10, 40]
            .map(|failures| retry_after(failures).as_secs() / 60)
            .to_vec();
        assert_eq!(minutes, [1, 2, 4, 256, 360, 360]);
    }
}
