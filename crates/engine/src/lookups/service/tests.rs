use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::{Command, Event, LookUpAnswer, LookUpRefusal, LookupInputs, LookupService};
use crate::connectivity::{Link, Reach};
use crate::folders::{FolderError, Folders};
use crate::http::FetchError;
use crate::lock::Recovered as _;
use crate::lookups::{
    Answers, Host, HostnameFailure, Lookup, LookupFailure, LookupProblem, LookupSystem, Lookups,
    Pending, ResolvedHostname, ScriptedSystem,
};
use crate::message::Message;
use crate::network::{Network, ScriptedNetwork, Unplugged};
use crate::service::{Changes, Clock, FINISH_PATIENCE, Handle, Reply as ServiceReply, Sink, start};
use crate::special::Registry;
use crate::testing::{GOOGLE as GOOGLE_IPV4, ManualClock, Page, Scratch, ServedPages};
use crate::testing::{PATIENCE, has_rung, has_rung_already, settle, until};

pub(crate) const GOOGLE: IpAddr = IpAddr::V4(GOOGLE_IPV4);
pub(crate) const GOOGLE_V6: IpAddr =
    IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888));
pub(crate) const CONSOLE: IpAddr = ipv4([192, 168, 137, 2]);

pub(crate) const IANA: &str = "https://data.iana.org/rdap/ipv4.json";
pub(crate) const IANA_V6: &str = "https://data.iana.org/rdap/ipv6.json";
pub(crate) const ARIN: &str = "https://rdap.arin.net/registry/ip/8.8.8.8";

#[derive(Clone)]
pub(crate) struct Fake {
    pub(crate) lookups: ScriptedSystem,
    pub(crate) network: ScriptedNetwork,
    pub(crate) shelf_root: Option<PathBuf>,
    pub(crate) shelf_problem: Option<String>,
    pub(crate) clock: Clock,
}

impl Default for Fake {
    fn default() -> Self {
        Self::on(ManualClock::default().clock())
    }
}

impl Fake {
    pub(crate) fn on(clock: Clock) -> Self {
        Self {
            lookups: ScriptedSystem::default(),
            network: ScriptedNetwork::serving(pages(&clock)),
            shelf_root: None,
            shelf_problem: None,
            clock,
        }
    }

    pub(crate) fn waiting_for_windows() -> Self {
        let fake = Self::default();
        Self {
            network: fake.network.clone().reporting(None),
            ..fake
        }
    }

    pub(crate) fn resolving(lookups: ScriptedSystem) -> Self {
        Self {
            lookups,
            ..Self::default()
        }
    }

    pub(crate) fn set_reach(&self, reach: Reach) {
        self.network.set_reach(reach);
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
        let page = Page::answering(status, body);
        let waited_page = match wait {
            Some(retry_after_text) => page.with_retry_after(retry_after_text),
            None => page,
        };
        self.network.pages().serve(address, waited_page);
    }

    pub(crate) fn serve_redirecting(&self, address: &str, to: &str) {
        self.network.pages().serve(address, Page::redirecting(to));
    }

    pub(crate) fn fetched(&self) -> Vec<String> {
        self.network
            .pages()
            .asked()
            .into_iter()
            .map(|(address, _)| address)
            .collect()
    }

    pub(crate) fn fetched_at(&self) -> Vec<(String, Instant)> {
        self.network.pages().asked_at()
    }

    fn folders(&self) -> Result<Folders, FolderError> {
        if let Some(problem) = &self.shelf_problem {
            return Err(FolderError::Windows(Message::new(problem.clone())));
        }
        let Some(root) = self.shelf_root.as_ref() else {
            return Err(FolderError::Windows(Message::new(
                "the tests keep no cache",
            )));
        };
        Ok(Folders::under(&root.join("Roaming"), &root.join("Local")))
    }
}

pub(crate) struct LookupRun {
    pub(crate) changes: Changes,
    pub(crate) handle: Handle<LookupService>,
    pub(crate) peers: Sink<IpAddr>,
}

impl LookupRun {
    pub(crate) fn has_settled(&self, address: IpAddr, is_done: impl Fn(&Answers) -> bool) -> bool {
        settle(&self.changes, &self.handle, |lookups| {
            lookups.answers(address).as_ref().is_some_and(&is_done)
        })
    }
}

pub(crate) const fn ipv4(address: [u8; 4]) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(
        address[0], address[1], address[2], address[3],
    ))
}

pub(crate) fn ipv6(text: &str) -> IpAddr {
    IpAddr::V6(text.parse().expect("an address"))
}

pub(crate) fn pages(clock: &Clock) -> ServedPages {
    let pages = ServedPages::default().with_clock(clock.clone());
    pages.failing_missing("no such page in the fake");
    pages
}

pub(crate) fn run(fake: &Fake) -> LookupRun {
    let running = run_with(
        Box::new(fake.lookups.clone()),
        Arc::new(fake.network.clone()),
        fake.folders(),
        &fake.clock,
    );
    fake.network
        .pages()
        .ring_when_asked(running.changes.doorbell());
    running
}

pub(crate) fn run_with(
    system: Box<dyn LookupSystem>,
    network: Arc<dyn Network>,
    folders: Result<Folders, FolderError>,
    clock: &Clock,
) -> LookupRun {
    run_enabled(system, network, folders, clock, true)
}

pub(crate) fn run_enabled(
    system: Box<dyn LookupSystem>,
    network: Arc<dyn Network>,
    folders: Result<Folders, FolderError>,
    clock: &Clock,
    is_enabled: bool,
) -> LookupRun {
    let changes = Changes::with_clock(clock.clone());
    let peers = Arc::new(Mutex::new(None));
    let kept = Arc::clone(&peers);
    let handle = start(Lookups::default(), &changes, move |publisher, mailbox| {
        *kept.lock().recovered() = Some(mailbox.sink(Event::Peer));
        LookupService::new(
            publisher,
            mailbox,
            LookupInputs {
                system,
                network,
                folders,
                special: Arc::new(Registry::built_in()),
                is_enabled,
            },
        )
    })
    .expect("the lookups service starts");
    let built_peers = peers
        .lock()
        .recovered()
        .take()
        .expect("the build closure ran");
    LookupRun {
        changes,
        handle,
        peers: built_peers,
    }
}

#[test]
fn asks_nothing_and_says_lookups_are_off_while_they_are_disabled() {
    let fake = Fake::resolving(
        ScriptedSystem::default()
            .pointing(GOOGLE, &["dns.google"])
            .addressing("dns.google", &[GOOGLE]),
    );
    let running = run_enabled(
        Box::new(fake.lookups.clone()),
        Arc::new(fake.network.clone()),
        fake.folders(),
        &fake.clock,
        false,
    );
    fake.set_reach(Reach::Internet);
    assert!(running.peers.has_delivered(GOOGLE));
    assert!(running.handle.has_sent(Command::look_up(GOOGLE_V6)));
    let is_off = |answers: &Answers| {
        answers.hostname == Lookup::Failed(LookupFailure::Off)
            && answers.registration == Lookup::Failed(LookupFailure::Off)
    };
    assert!(running.has_settled(GOOGLE, is_off));
    assert!(running.has_settled(GOOGLE_V6, is_off));
    assert!(running.handle.has_flushed());
    assert_eq!(fake.lookups.asked(), Vec::<String>::new());
    assert_eq!(fake.fetched(), Vec::<String>::new());
}

#[test]
fn answers_queued_or_refused_for_a_lookup() {
    let fake = Fake::default();
    let running = run(&fake);
    fake.set_reach(Reach::Internet);
    let ask = |address| {
        let (reply, answer) = ServiceReply::channel(LookUpAnswer::Refused(LookUpRefusal::Stopped));
        assert!(running.handle.has_sent(Command::LookUp(address, reply)));
        answer
            .recv_timeout(PATIENCE)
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
    let fake = Fake::resolving(ScriptedSystem::default().unnamed(GOOGLE, Duration::ZERO));
    let running = run(&fake);
    fake.set_reach(Reach::LocalOnly);
    assert!(running.handle.has_sent(Command::look_up(GOOGLE)));
    assert!(
        running.has_settled(GOOGLE, |answers| answers.hostname == Lookup::Offline
            && answers.registration == Lookup::Offline)
    );
    assert_eq!(fake.lookups.asked(), Vec::<String>::new());
    fake.set_reach(Reach::Internet);
    assert!(running.has_settled(GOOGLE, |answers| answers.hostname == Lookup::Nothing));
}

#[test]
fn looks_up_as_soon_as_the_watch_registers() {
    let fake = Fake::resolving(
        ScriptedSystem::default()
            .pointing(GOOGLE, &["dns.google"])
            .addressing("dns.google", &[GOOGLE]),
    );
    let running = run(&fake);
    assert!(running.handle.has_sent(Command::look_up(GOOGLE)));
    assert!(running.has_settled(GOOGLE, |answers| {
        answers.hostname == Lookup::Found(ResolvedHostname::Verified("dns.google".to_owned()))
    }));
}

#[test]
fn waits_rather_than_saying_offline_before_windows_reports_the_network() {
    let fake = Fake::waiting_for_windows();
    let running = run(&fake);
    assert!(running.handle.has_sent(Command::look_up(GOOGLE)));
    assert!(running.has_settled(GOOGLE, |answers| answers.hostname
        == Lookup::Pending(Pending::Queued { host: Host::Open })
        && answers.registration == Lookup::Pending(Pending::Queued { host: Host::Open })));
    assert_eq!(fake.lookups.asked(), Vec::<String>::new());
}

#[test]
fn counts_no_failure_when_the_network_went_away_mid_lookup() {
    let fake = Fake::default();
    let configured_fake = Fake {
        lookups: ScriptedSystem::default().going_offline_on("8.8.8.8.in-addr.arpa", &fake.network),
        ..fake
    };
    let running = run(&configured_fake);
    configured_fake.set_reach(Reach::Internet);
    assert!(running.handle.has_sent(Command::look_up(GOOGLE)));
    assert!(running.has_settled(GOOGLE, |answers| answers.hostname == Lookup::Offline));
    assert_eq!(configured_fake.lookups.asked(), ["8.8.8.8.in-addr.arpa"]);
    configured_fake.set_reach(Reach::Internet);
    assert!(until(&running.changes, || configured_fake
        .lookups
        .asked()
        .len()
        == 2));
}

#[test]
fn a_reach_that_changes_nothing_does_not_wake_the_screen() {
    let fake = Fake::waiting_for_windows();
    let running = run(&fake);
    fake.set_reach(Reach::Internet);
    assert!(has_rung(&running.changes));
    assert!(until(&running.changes, || {
        running.handle.read(|lookups| lookups.has_link(Link::Up))
    }));
    assert!(running.handle.has_flushed());
    while has_rung_already(&running.changes) {}
    fake.set_reach(Reach::Internet);
    assert!(running.handle.has_flushed());
    assert!(!has_rung_already(&running.changes));
}

#[test]
fn shows_a_failure_and_looks_up_without_a_connectivity_watch() {
    let fake = Fake::default();
    let watchless_fake = Fake {
        network: fake.network.clone().without_watch(),
        ..fake
    };
    let running = run(&watchless_fake);
    assert!(running.handle.has_sent(Command::look_up(GOOGLE)));
    assert!(running.has_settled(GOOGLE, |answers| answers.hostname
        == Lookup::Pending(Pending::Retrying {
            reason: LookupFailure::Hostname(HostnameFailure::NoResult),
            host: Host::Open,
        })));
    assert!(running.handle.has_sent(Command::look_up(CONSOLE)));
    assert!(running.handle.has_gone_idle());
    assert_eq!(
        running.handle.read(|lookups| lookups.answers(CONSOLE)),
        None
    );
}

#[test]
fn says_why_when_windows_http_stack_cannot_open() {
    let fake = Fake::default();
    let refusing_fake = Fake {
        network: fake.network.clone().refusing_exchange("WinHTTP is missing"),
        ..fake
    };
    let running = run(&refusing_fake);
    refusing_fake.set_reach(Reach::Internet);
    assert!(running.handle.has_sent(Command::look_up(GOOGLE)));
    assert!(running.has_settled(GOOGLE, |answers| answers.registration
        == Lookup::Failed(LookupFailure::Fetch(FetchError::Stack(Message::new(
            "WinHTTP is missing"
        ))))));
}

#[test]
fn says_offline_while_the_network_is_unplugged() {
    let unplugged = run_with(
        Box::new(ScriptedSystem::default()),
        Arc::new(Unplugged),
        Err(FolderError::Windows(Message::new(
            "the tests keep no cache",
        ))),
        &ManualClock::default().clock(),
    );
    assert!(unplugged.handle.has_sent(Command::look_up(GOOGLE)));
    assert!(
        unplugged.has_settled(GOOGLE, |answers| answers.registration == Lookup::Offline
            && answers.hostname == Lookup::Offline)
    );
}

#[test]
fn reports_a_cache_folder_it_cannot_use_and_still_looks_up() {
    let fake = Fake {
        shelf_problem: Some("Windows named no folder".to_owned()),
        ..Fake::default()
    };
    let running = run(&fake);
    assert!(until(&running.changes, || {
        running.handle.read(|lookups| {
            lookups.problem()
                == Some(&LookupProblem::KeptFolder(FolderError::Windows(
                    Message::new("Windows named no folder"),
                )))
        })
    }));
    fake.set_reach(Reach::Internet);
    running.peers.has_delivered(GOOGLE);
    assert!(running.has_settled(GOOGLE, |answers| answers.hostname
        == Lookup::Pending(Pending::Retrying {
            reason: LookupFailure::Hostname(HostnameFailure::NoResult),
            host: Host::Open,
        })));
}

#[test]
fn reports_a_kept_answer_it_cannot_write() {
    let scratch = Scratch::new();
    let folder = scratch.shelf_folder("lookups");
    fs::create_dir_all(folder.join("hostname-8.8.8.8"))
        .expect("a folder where the kept answer belongs");
    let fake = Fake {
        shelf_root: Some(scratch.path().to_path_buf()),
        ..Fake::resolving(
            ScriptedSystem::default()
                .pointing(GOOGLE, &["dns.google"])
                .addressing("dns.google", &[GOOGLE]),
        )
    };
    let running = run(&fake);
    fake.set_reach(Reach::Internet);
    assert!(running.handle.has_sent(Command::look_up(GOOGLE)));
    assert!(running.has_settled(GOOGLE, |answers| answers.hostname
        == Lookup::Found(ResolvedHostname::Verified("dns.google".to_owned()))));
    let problem = running.handle.read(|lookups| lookups.problem().cloned());
    assert!(
        matches!(problem, Some(LookupProblem::KeptSaving(_))),
        "{problem:?}"
    );
}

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

#[test]
fn joins_its_fetch_thread_before_it_finishes() {
    let fake = Fake::default();
    fake.network.pages().serve(IANA, Page::empty(200).slowing());
    let running = run(&fake);
    assert!(running.handle.has_sent(Command::look_up(GOOGLE)));
    assert!(until(&running.changes, || fake
        .fetched()
        .iter()
        .any(|address| address == IANA)));
    let started = Instant::now();
    assert_eq!(running.handle.finish(), Ok(()));
    assert!(started.elapsed() < FINISH_PATIENCE);
    assert!(!fake.network.pages().is_held_elsewhere());
}

#[test]
fn prints_the_service_without_what_it_holds() {
    let changes = Changes::default();
    let mut printed = String::new();
    let handle = start(Lookups::default(), &changes, |publisher, mailbox| {
        let service = LookupService::new(
            publisher,
            mailbox,
            LookupInputs {
                system: Box::new(ScriptedSystem::default()),
                network: Arc::new(Unplugged),
                folders: Err(FolderError::Windows(Message::new("no folders"))),
                special: Arc::new(Registry::built_in()),
                is_enabled: true,
            },
        );
        printed = format!("{service:?}");
        service
    })
    .expect("the lookups service starts");
    assert_eq!(printed, "LookupService { .. }");
    assert_eq!(handle.stop(), Ok(()));
}
