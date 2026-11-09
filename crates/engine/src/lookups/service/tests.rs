use std::collections::HashMap;
use std::fs;
use std::io::Cursor;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use super::{Command, Event, LookUpAnswer, LookUpRefusal, LookupService};
use crate::connectivity::{Link, Reach};
use crate::folders::{FolderError, Folders};
use crate::http::{Exchange, Headers, Incoming, Outgoing, RetryAfter};
use crate::lookups::kept::tests::Scratch;
use crate::lookups::{
    Answers, DnsReply, Host, HostnameFailure, Lookup, LookupFailure, LookupProblem, LookupSystem,
    Lookups, Pending, Question, ResolvedHostname, UnpluggedLookups,
};
use crate::message::Message;
use crate::network::Network;
use crate::service::tests::{has_settled_within, is_done_within};
use crate::service::{Changes, Handle, Reply as ServiceReply, Sink, start};
use crate::special::Registry;
use crate::test_support::GOOGLE as GOOGLE_IPV4;

pub(crate) const GOOGLE: IpAddr = IpAddr::V4(GOOGLE_IPV4);
pub(crate) const GOOGLE_V6: IpAddr =
    IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888));
pub(crate) const CONSOLE: IpAddr = ipv4([192, 168, 137, 2]);

pub(crate) const fn ipv4(address: [u8; 4]) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(
        address[0], address[1], address[2], address[3],
    ))
}

pub(crate) fn ipv6(text: &str) -> IpAddr {
    IpAddr::V6(text.parse().expect("an address"))
}

type Shared<T> = Arc<Mutex<T>>;
type Page = (u16, Vec<u8>, Option<RetryAfter>);
type Pages = Shared<HashMap<String, Page>>;

#[derive(Clone)]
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

impl Default for Fake {
    fn default() -> Self {
        Self {
            replies: Arc::default(),
            asked: Arc::default(),
            reach: Arc::new(Mutex::new((None, Some(Reach::Internet)))),
            has_no_watch: false,
            goes_offline_on: None,
            has_early_reconnect: false,
            panics_on: None,
            pages: Arc::default(),
            fetched: Arc::default(),
            fetched_at: Arc::default(),
            has_broken_http: false,
            shelf_root: None,
            shelf_problem: None,
        }
    }
}

impl Fake {
    pub(crate) fn waiting_for_windows() -> Self {
        Self {
            reach: Arc::new(Mutex::new((None, None))),
            ..Self::default()
        }
    }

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
            .unwrap_or(DnsReply::Failed(HostnameFailure::NoResult));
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
            *kept.lock().unwrap_or_else(PoisonError::into_inner) = Some(mailbox.sink(Event::Peer));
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
fn answers_queued_or_refused_for_a_lookup() {
    let fake = Fake::answering(&[]);
    let running = run(&fake);
    fake.set_reach(Reach::Internet);
    let ask = |address| {
        let (reply, answer) = ServiceReply::channel(LookUpAnswer::Refused(LookUpRefusal::Stopped));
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
fn looks_up_as_soon_as_the_watch_registers() {
    let fake = Fake::answering(&[
        ("8.8.8.8.in-addr.arpa", names(&["dns.google"])),
        ("dns.google", addresses(&[GOOGLE])),
    ]);
    let running = run(&fake);
    assert!(running.handle.has_sent(Command::look_up(GOOGLE)));
    assert!(has_settled(&running, GOOGLE, |answers| {
        answers.hostname == Lookup::Found(ResolvedHostname::Verified("dns.google".to_owned()))
    }));
}

#[test]
fn waits_rather_than_saying_offline_before_windows_reports_the_network() {
    let fake = Fake::waiting_for_windows();
    let running = run(&fake);
    assert!(running.handle.has_sent(Command::look_up(GOOGLE)));
    assert!(has_settled(&running, GOOGLE, |answers| answers.hostname
        == Lookup::Pending(Pending::Queued { host: Host::Open })
        && answers.registration
            == Lookup::Pending(Pending::Queued { host: Host::Open })));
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
    let fake = Fake::waiting_for_windows();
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
            reason: LookupFailure::Hostname(HostnameFailure::NoResult),
            host: Host::Open,
        })));
    assert!(running.handle.has_sent(Command::look_up(CONSOLE)));
    assert!(!has_settled(&running, CONSOLE, |_| true));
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
            Message::new("WinHTTP is missing")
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
                    == Some(&LookupProblem::KeptFolder(FolderError::Windows(
                        "Windows named no folder".to_owned(),
                    )))
            })
        }
    ));
    fake.set_reach(Reach::Internet);
    running.peers.has_delivered(GOOGLE);
    assert!(has_settled(&running, GOOGLE, |answers| answers.hostname
        == Lookup::Pending(Pending::Retrying {
            reason: LookupFailure::Hostname(HostnameFailure::NoResult),
            host: Host::Open,
        })));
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
    let problem = running.handle.read(|lookups| lookups.problem().cloned());
    assert!(
        matches!(problem, Some(LookupProblem::KeptSaving(_))),
        "{problem:?}"
    );
}

pub(crate) const IANA: &str = "https://data.iana.org/rdap/ipv4.json";
pub(crate) const IANA_V6: &str = "https://data.iana.org/rdap/ipv6.json";
pub(crate) const ARIN: &str = "https://rdap.arin.net/registry/ip/8.8.8.8";

pub(crate) fn bootstrap(fake: &Fake) {
    fake.serve(
            IANA,
            200,
            br#"{"services":[[["8.0.0.0/8"],["https:\/\/rdap.arin.net\/registry\/"]],[["193.0.0.0/8"],["https:\/\/rdap.db.ripe.net\/"]]]}"#,
        );
}

pub(crate) fn organization(answers: &Answers) -> Option<&str> {
    match &answers.registration {
        Lookup::Found(registration) => registration.organization.as_deref(),
        Lookup::Pending(_) | Lookup::Offline | Lookup::Failed(_) | Lookup::Nothing => None,
    }
}
