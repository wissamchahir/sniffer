use std::net::IpAddr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use super::Sniffer;
use crate::analysis::NetworkOwners;
#[cfg(windows)]
use crate::capturing::WindowsCapture;
use crate::capturing::{CaptureService, CaptureSystem, Capturing, Command, Feed, Subscription};
#[cfg(windows)]
use crate::devices::WindowsNeighbours;
use crate::devices::{Neighbours, NoNeighbours};
use crate::folders::{FolderError, Folders};
#[cfg(windows)]
use crate::line::WindowsPinger;
use crate::line::{LineService, LineState, Pinger, Reply};
#[cfg(windows)]
use crate::lists::WindowsLists;
use crate::lists::{Lists, ListsService, ListsSystem, SHA_256_BYTES, Sources};
#[cfg(windows)]
use crate::local_time::WindowsZoneClock;
use crate::local_time::{NoZoneClock, ZoneClock};
use crate::lookups::{
    self, DnsReply, HostnameFailure, LookupService, LookupSystem, Lookups, Question,
};
#[cfg(windows)]
use crate::network::WindowsNetwork;
use crate::network::{Network, UnpluggedNetwork};
use crate::service::Sink;
use crate::service::{
    Changes, Clock, Commands, Handle, Mailbox, Service, StartError, StartFailure, Step, start,
};
use crate::session::{Numbers, Owners, Session, SessionService};
use crate::special::Registry;
use crate::storage::{Event, StorageService, Stored};

#[derive(Default)]
pub(super) struct Wiring(OnceLock<StartError>);

impl Wiring {
    pub(super) fn join(&self, is_joined: bool, next: Step) {
        if !is_joined {
            drop(self.0.set(StartError {
                thread: CaptureService::THREAD.to_owned(),
                failure: StartFailure::StoppedBefore(next),
            }));
        }
    }

    pub(super) fn check(&self) -> Result<(), StartError> {
        self.0.get().map_or(Ok(()), |error| {
            Err(StartError {
                thread: error.thread.clone(),
                failure: error.failure.clone(),
            })
        })
    }

    fn checked<T>(&self, started: Result<T, StartError>) -> Result<T, StartError> {
        let started = started?;
        self.check()?;
        Ok(started)
    }
}

pub struct Parts {
    pub capture: Box<dyn CaptureSystem>,
    pub folders: Result<Folders, FolderError>,
    pub network: Arc<dyn Network>,
    pub lookups: Box<dyn LookupSystem>,
    pub lists: Arc<dyn ListsSystem>,
    pub line: Box<dyn Pinger>,
    pub neighbours: Box<dyn Neighbours>,
    pub zones: Box<dyn ZoneClock>,
    pub owners: Arc<dyn Owners>,
    pub clock: Clock,
}

impl Parts {
    #[must_use]
    pub fn offline(capture: Box<dyn CaptureSystem>) -> Self {
        Self {
            capture,
            folders: Err(FolderError::Unnamed),
            network: Arc::new(UnpluggedNetwork),
            lookups: Box::new(NoLookups),
            lists: Arc::new(NoLists),
            line: Box::new(NoPinger),
            neighbours: Box::new(NoNeighbours),
            zones: Box::new(NoZoneClock),
            owners: Arc::new(NetworkOwners::built_in()),
            clock: Clock::system(),
        }
    }
}

struct NoLookups;

impl LookupSystem for NoLookups {
    fn resolve(&self, _question: &Question, reply: Sink<DnsReply>) {
        let _ignored = reply.has_delivered(DnsReply::Failed(HostnameFailure::NoResult));
    }
}

struct NoLists;

impl ListsSystem for NoLists {
    fn sha256(&self, _bytes: &[u8]) -> Option<[u8; SHA_256_BYTES]> {
        None
    }
}

struct NoPinger;

impl Pinger for NoPinger {
    fn echo(&self, _target: IpAddr, _timeout: Duration, _hop_limit: Option<u8>) -> Reply {
        Reply::TimedOut
    }
}

#[cfg(windows)]
impl Parts {
    #[must_use]
    pub fn windows() -> Self {
        Self {
            capture: Box::new(WindowsCapture::default()),
            folders: Folders::locate(),
            network: Arc::new(WindowsNetwork::open()),
            lookups: Box::new(lookups::WindowsLookups),
            lists: Arc::new(WindowsLists),
            line: Box::new(WindowsPinger),
            neighbours: Box::new(WindowsNeighbours),
            zones: Box::new(WindowsZoneClock::default()),
            owners: Arc::new(NetworkOwners::built_in()),
            clock: Clock::system(),
        }
    }
}

fn history_sink<S>(
    mailbox: &Mailbox<S>,
    wrap: impl Fn(Vec<Feed>) -> S::Event + Send + Sync + 'static,
) -> Sink<Vec<Feed>>
where
    S: Service,
{
    mailbox.sink_weighing(
        wrap,
        |feeds| feeds.iter().any(Feed::is_run_letter),
        |feeds| u64::try_from(feeds.len()).unwrap_or(u64::MAX),
    )
}

fn start_session(
    numbers: Numbers,
    owners: Arc<dyn Owners>,
    events: Option<Mailbox<StorageService>>,
    capture: Commands<CaptureService>,
    changes: &Changes,
    wiring: &Arc<Wiring>,
) -> Result<Handle<SessionService>, StartError> {
    let wire = Arc::clone(wiring);
    let started = start(Session::new(numbers), changes, move |publisher, mailbox| {
        let fallback = Sink::new(|_: Event| false);
        let history = events.map_or(fallback, |events| events.sink(|event: Event| event));
        wire.join(
            capture.has_subscribed(Subscription::History(history_sink(&mailbox, |feeds| feeds))),
            Step::SessionFeed,
        );
        SessionService::new(publisher, owners, history)
    });
    wiring.checked(started)
}

struct LookupInputs {
    system: Box<dyn LookupSystem>,
    network: Arc<dyn Network>,
    folders: Result<Folders, FolderError>,
    special: Arc<Registry>,
    is_enabled: bool,
}

fn start_lookups(
    changes: &Changes,
    capture: &Handle<CaptureService>,
    inputs: LookupInputs,
    wiring: &Arc<Wiring>,
) -> Result<Handle<LookupService>, StartError> {
    let feeds = capture.commands();
    let wire = Arc::clone(wiring);
    let started = start(Lookups::default(), changes, move |publisher, mailbox| {
        wire.join(
            feeds.has_subscribed(Subscription::Peers(mailbox.sink(lookups::Event::Peer))),
            Step::LookupPeers,
        );
        let LookupInputs {
            system,
            network,
            folders,
            special,
            is_enabled,
        } = inputs;
        LookupService::new(publisher, system, network, folders, mailbox, special)
            .enabled(is_enabled)
    });
    wiring.checked(started)
}

fn start_capturing(
    changes: &Changes,
    system: Box<dyn CaptureSystem>,
    special: Arc<Registry>,
) -> Result<Handle<CaptureService>, StartError> {
    let log = changes.log();
    start(Capturing::default(), changes, move |publisher, mailbox| {
        CaptureService::new(publisher, system, mailbox, special).logging(log)
    })
}

fn start_storage(
    changes: &Changes,
    capture: &Handle<CaptureService>,
    folders: Result<Folders, FolderError>,
    wiring: &Arc<Wiring>,
) -> Result<(Handle<StorageService>, Option<Mailbox<StorageService>>), StartError> {
    let feed = capture.commands();
    let wire = Arc::clone(wiring);
    let mut events = None;
    let slot = &mut events;
    let storage = start(Stored::default(), changes, move |publisher, mailbox| {
        let service = StorageService::new(publisher, folders);
        wire.join(
            feed.has_subscribed(Subscription::History(history_sink(&mailbox, Event::Feeds))),
            Step::HistoryFeed,
        );
        *slot = Some(mailbox);
        service
    });
    let storage = storage?;
    wiring.join(
        capture.has_sent(Command::Choose(
            storage.read(|stored| stored.choice().clone()),
        )),
        Step::SavedAdapterChoice,
    );
    wiring.join(
        capture.has_sent(Command::ChooseDevice(storage.read(Stored::device_choice))),
        Step::SavedDeviceChoice,
    );
    wiring.join(
        capture.has_sent(Command::ChooseMirroring(storage.read(Stored::mirroring))),
        Step::SavedMirroring,
    );
    wiring.check()?;
    Ok((storage, events))
}

fn start_lists(
    changes: &Changes,
    capture: &Handle<CaptureService>,
    system: Arc<dyn ListsSystem>,
    network: Arc<dyn Network>,
    folders: Result<Folders, FolderError>,
    special: Arc<Registry>,
    wiring: &Arc<Wiring>,
) -> Result<Handle<ListsService>, StartError> {
    let commands = capture.commands();
    let wire = Arc::clone(wiring);
    let lists = start(Lists::default(), changes, move |publisher, mailbox| {
        ListsService::new(
            publisher,
            Sources {
                system,
                network,
                folders,
            },
            mailbox,
            Box::new(move |feed| {
                wire.join(
                    commands.has_subscribed(Subscription::Feed(feed)),
                    Step::ListFeed,
                );
            }),
            special,
        )
    });
    wiring.checked(lists)
}

fn start_line(
    changes: &Changes,
    capture: &Handle<CaptureService>,
    target: IpAddr,
    pinger: Box<dyn Pinger>,
    wiring: &Arc<Wiring>,
) -> Result<Handle<LineService>, StartError> {
    let feed = capture.commands();
    let wire = Arc::clone(wiring);
    let started = start(
        LineState::new(target),
        changes,
        move |publisher, mailbox| {
            wire.join(
                feed.has_subscribed(Subscription::Runs(
                    mailbox.sink_reserving_room(|incoming| incoming, Feed::is_run_letter),
                )),
                Step::LineFeed,
            );
            LineService::new(publisher, pinger)
        },
    );
    wiring.checked(started)
}

impl Sniffer {
    pub fn assemble(parts: Parts, numbers: Option<Numbers>) -> Result<Self, StartError> {
        let Parts {
            capture: capture_system,
            folders,
            network,
            lookups: lookup_system,
            lists: lists_system,
            line: line_system,
            neighbours,
            zones,
            owners,
            clock,
        } = parts;
        let changes = Changes::with_clock(clock).logging(&folders);
        let wiring = Arc::new(Wiring::default());
        let special = Arc::new(Registry::built_in());
        let capture = start_capturing(&changes, capture_system, Arc::clone(&special))?;
        let (storage, events) = start_storage(&changes, &capture, folders.clone(), &wiring)?;
        let started = start_line(
            &changes,
            &capture,
            storage.read(Stored::line_target),
            line_system,
            &wiring,
        );
        let line = started?;
        let lookups = start_lookups(
            &changes,
            &capture,
            LookupInputs {
                system: lookup_system,
                network: Arc::clone(&network),
                folders: folders.clone(),
                special: Arc::clone(&special),
                is_enabled: storage.read(Stored::is_lookups_enabled),
            },
            &wiring,
        );
        let lookups = lookups?;
        let lists = start_lists(
            &changes,
            &capture,
            lists_system,
            network,
            folders,
            Arc::clone(&special),
            &wiring,
        );
        let lists = lists?;
        let session = numbers
            .map(|loaded| {
                start_session(
                    loaded,
                    Arc::clone(&owners),
                    events,
                    capture.commands(),
                    &changes,
                    &wiring,
                )
            })
            .transpose()?;
        Ok(Self {
            changes,
            capture,
            storage,
            lookups,
            lists,
            line,
            session,
            neighbours,
            owners,
            zones,
            alerts: Mutex::default(),
        })
    }
}
