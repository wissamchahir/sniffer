use std::net::IpAddr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use crate::analysis::NetworkOwners;
#[cfg(windows)]
use crate::capturing::WindowsCapture;
use crate::capturing::{CaptureService, CaptureSystem, Capturing, Command, Feed, Subscription};
#[cfg(windows)]
use crate::devices::WindowsNeighbours;
use crate::devices::{Neighbours, NoNeighbours};
use crate::folders::{FolderError, Folders};
#[cfg(windows)]
use crate::formats::WindowsLocale;
use crate::formats::{FallbackLocale, Locale};
#[cfg(windows)]
use crate::line::WindowsPinger;
use crate::line::{self, Monitor, Pinger, Quality, Reply};
#[cfg(windows)]
use crate::lists::WindowsHasher;
use crate::lists::{Hasher, Lists, ListsService, SHA_256_BYTES, Sources};
#[cfg(windows)]
use crate::local_time::WindowsZoneClock;
use crate::local_time::{NoZoneClock, ZoneClock};
use crate::lookups::{
    self, DnsReply, HostnameFailure, LookupInputs, LookupService, LookupSystem, Lookups, Question,
};
#[cfg(windows)]
use crate::network::WindowsConnection;
use crate::network::{Network, Unplugged};
use crate::service::Sink;
use crate::service::{
    Changes, Clock, Handle, Mailbox, Publisher, Service, StartError, StartFailure, Step, start,
};
use crate::session::{Numbers, Owners, Session, SessionService};
use crate::special::Registry;
use crate::storage::{Event, StorageService, Stored};
#[cfg(windows)]
use crate::uplink::WindowsSurvey;
use crate::uplink::{NoSurvey, Survey};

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
        let started_service = started?;
        self.check()?;
        Ok(started_service)
    }
}

#[derive(Debug)]
pub struct Parts {
    pub capture: Box<dyn CaptureSystem>,
    pub folders: Result<Folders, FolderError>,
    pub network: Arc<dyn Network>,
    pub lookups: Box<dyn LookupSystem>,
    pub lists: Arc<dyn Hasher>,
    pub line: Box<dyn Pinger>,
    pub neighbours: Box<dyn Neighbours>,
    pub survey: Box<dyn Survey>,
    pub zones: Box<dyn ZoneClock>,
    pub locale: Arc<dyn Locale>,
    pub owners: Arc<dyn Owners>,
    pub clock: Clock,
}

impl Parts {
    #[must_use]
    pub fn offline(capture: Box<dyn CaptureSystem>) -> Self {
        Self {
            capture,
            folders: Err(FolderError::Unnamed),
            network: Arc::new(Unplugged),
            lookups: Box::new(NoLookups),
            lists: Arc::new(NoLists),
            line: Box::new(NoPinger),
            neighbours: Box::new(NoNeighbours),
            survey: Box::new(NoSurvey),
            zones: Box::new(NoZoneClock),
            locale: Arc::new(FallbackLocale),
            owners: Arc::new(NetworkOwners::built_in()),
            clock: Clock::system(),
        }
    }

    #[cfg(windows)]
    #[must_use]
    pub fn windows() -> Self {
        Self {
            capture: Box::new(WindowsCapture),
            folders: Folders::locate(),
            network: Arc::new(WindowsConnection::open()),
            lookups: Box::new(lookups::WindowsSystem::default()),
            lists: Arc::new(WindowsHasher),
            line: Box::new(WindowsPinger),
            neighbours: Box::new(WindowsNeighbours),
            survey: Box::new(WindowsSurvey),
            zones: Box::new(WindowsZoneClock::default()),
            locale: Arc::new(WindowsLocale),
            owners: Arc::new(NetworkOwners::built_in()),
            clock: Clock::system(),
        }
    }
}

#[derive(Debug)]
struct NoLookups;

impl LookupSystem for NoLookups {
    fn resolve(&self, _question: &Question, reply: Sink<DnsReply>) {
        let _ignored = reply.has_delivered(DnsReply::Failed(HostnameFailure::NoResult));
    }
}

#[derive(Debug)]
struct NoLists;

impl Hasher for NoLists {
    fn sha256(&self, _bytes: &[u8]) -> Option<[u8; SHA_256_BYTES]> {
        None
    }
}

#[derive(Debug)]
struct NoPinger;

impl Pinger for NoPinger {
    fn echo(&self, _target: IpAddr, _timeout: Duration, _hop_limit: Option<u8>) -> Reply {
        Reply::TimedOut
    }
}

pub(super) struct Starter<'run> {
    pub(super) changes: &'run Changes,
    pub(super) capture: &'run Handle<CaptureService>,
    pub(super) wiring: &'run Arc<Wiring>,
}

impl Starter<'_> {
    pub(super) fn start_session(
        &self,
        numbers: Numbers,
        owners: Arc<dyn Owners>,
        events: Option<Mailbox<StorageService>>,
    ) -> Result<Handle<SessionService>, StartError> {
        let capture = self.capture.commands();
        start_wired(
            Session::new(numbers),
            self.changes,
            self.wiring,
            move |publisher, mailbox, wire| {
                let fallback = Sink::new(|_: Event| false);
                let history = events.map_or(fallback, |present_events| {
                    present_events.sink(|event: Event| event)
                });
                wire.join(
                    capture
                        .has_subscribed(Subscription::History(history_sink(&mailbox, |feeds| {
                            feeds
                        }))),
                    Step::SessionFeed,
                );
                SessionService::new(publisher, owners, history)
            },
        )
    }

    pub(super) fn start_lookups(
        &self,
        inputs: LookupInputs,
    ) -> Result<Handle<LookupService>, StartError> {
        let feeds = self.capture.commands();
        start_wired(
            Lookups::default(),
            self.changes,
            self.wiring,
            move |publisher, mailbox, wire| {
                wire.join(
                    feeds.has_subscribed(Subscription::Peers(mailbox.sink(lookups::Event::Peer))),
                    Step::LookupPeers,
                );
                LookupService::new(publisher, mailbox, inputs)
            },
        )
    }

    pub(super) fn start_storage(
        &self,
        folders: Result<Folders, FolderError>,
    ) -> Result<(Handle<StorageService>, Option<Mailbox<StorageService>>), StartError> {
        let feed = self.capture.commands();
        let wire = Arc::clone(self.wiring);
        let mut events = None;
        let slot = &mut events;
        let storage = start(
            Stored::default(),
            self.changes,
            move |publisher, mailbox| {
                let service = StorageService::new(publisher, folders);
                wire.join(
                    feed.has_subscribed(Subscription::History(history_sink(
                        &mailbox,
                        Event::Feeds,
                    ))),
                    Step::HistoryFeed,
                );
                *slot = Some(mailbox);
                service
            },
        )?;
        self.wiring.join(
            self.capture.has_sent(Command::Choose(
                storage.read(|stored| stored.choice().clone()),
            )),
            Step::SavedAdapterChoice,
        );
        self.wiring.join(
            self.capture
                .has_sent(Command::ChooseDevice(storage.read(Stored::device_choice))),
            Step::SavedDeviceChoice,
        );
        self.wiring.join(
            self.capture
                .has_sent(Command::ChooseMirroring(storage.read(Stored::mirroring))),
            Step::SavedMirroring,
        );
        self.wiring.check()?;
        Ok((storage, events))
    }

    pub(super) fn start_lists(
        &self,
        sources: Sources,
        special: Arc<Registry>,
        should_load_cities: bool,
    ) -> Result<Handle<ListsService>, StartError> {
        let commands = self.capture.commands();
        start_wired(
            Lists::default(),
            self.changes,
            self.wiring,
            move |publisher, mailbox, wire| {
                ListsService::new(
                    publisher,
                    sources,
                    mailbox,
                    Box::new(move |feed| {
                        wire.join(
                            commands.has_subscribed(Subscription::Feed(feed)),
                            Step::ListFeed,
                        );
                    }),
                    special,
                    should_load_cities,
                )
            },
        )
    }

    pub(super) fn start_line(
        &self,
        target: IpAddr,
        pinger: Box<dyn Pinger>,
    ) -> Result<Handle<Monitor>, StartError> {
        let feed = self.capture.commands();
        let capture = self.capture.view();
        start_wired(
            Quality::new(target),
            self.changes,
            self.wiring,
            move |publisher, mailbox, wire| {
                wire.join(
                    feed.has_subscribed(Subscription::Runs(
                        mailbox.sink_reserving_room(line::Event::Feed, Feed::is_run_letter),
                    )),
                    Step::LineFeed,
                );
                wire.join(
                    feed.has_subscribed(Subscription::Peers(mailbox.sink(|_| line::Event::Peer))),
                    Step::LinePeers,
                );
                Monitor::new(publisher, pinger, capture)
            },
        )
    }
}

pub(super) fn history_sink<S>(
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

fn start_wired<S>(
    state: S::State,
    changes: &Changes,
    wiring: &Arc<Wiring>,
    build: impl FnOnce(Publisher<S::State>, Mailbox<S>, Arc<Wiring>) -> S,
) -> Result<Handle<S>, StartError>
where
    S: Service,
{
    let wire = Arc::clone(wiring);
    let started = start(state, changes, move |publisher, mailbox| {
        build(publisher, mailbox, wire)
    });
    wiring.checked(started)
}

pub(super) fn start_capturing(
    changes: &Changes,
    system: Box<dyn CaptureSystem>,
    special: Arc<Registry>,
) -> Result<Handle<CaptureService>, StartError> {
    let log = changes.log();
    start(Capturing::default(), changes, move |publisher, mailbox| {
        CaptureService::new(publisher, system, mailbox, special).logging(log)
    })
}
