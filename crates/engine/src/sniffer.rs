use std::net::IpAddr;
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::adapter::{CaptureAdapter, Choice};
use crate::alerts::{AlertSettings, Tracker};
use crate::analysis::NetworkOwners;
use crate::arp;
use crate::capture::STATISTICS_INTERVAL;
use crate::capturing::{
    Adapters, CaptureService, CaptureSystem, Capturing, Command, Feed, Handled, PauseAnswer,
    ResumeAnswer, Snapshot, Subscription,
};
use crate::devices::{self, Device, Neighbourhood, Neighbours};
use crate::folders::{FolderError, Folders};
use crate::hiding::{self, HideError, Outcome, Rule, RuleId, Target};
use crate::line::{LineService, LineState, Pinger};
use crate::lists::{Lists, ListsService, ListsSystem, Report, Sources};
use crate::local_time::{PeerTime, ZoneClock};
use crate::location::{Locations, Place};
use crate::lookups::{self, Answers, LookupProblem, LookupService, LookupSystem, Lookups};
use crate::mirroring::Mirroring;
use crate::network::Network;
#[cfg(windows)]
use crate::network::WindowsNetwork;
use crate::processes::ProcessName;
use crate::recorder::{Recording, RecordingError};
use crate::service::Sink;
use crate::service::{
    self, Changes, Clock, Commands, Doorbell, FinishError, Handle, Mailbox, Moment, Reply, Service,
    StartError, StartFailure, Step, Stopped, Waited, start,
};
use crate::session::{Numbers, Owner, Owners, Session, SessionService};
use crate::special::Registry;
use crate::storage::{
    AddressList, Command as StorageCommand, Counts, Edit, Event, Export, ExportFailure,
    ImportReport, ListName, NotebookFile, PeerHistory, PeerNotes, Problem, Query, StorageService,
    Stored, ask,
};
use crate::watching::DeviceChoice;

mod readiness;

#[cfg(any(test, feature = "test-support"))]
pub use readiness::waiting_for;
pub use readiness::{CAPTURE_PATIENCE, Need, Readiness, Why};

#[derive(Default)]
struct Wiring(OnceLock<StartError>);

impl Wiring {
    fn join(&self, is_joined: bool, next: Step) {
        if !is_joined {
            let _ = self.0.set(StartError {
                thread: CaptureService::THREAD.to_owned(),
                failure: StartFailure::StoppedBefore(next),
            });
        }
    }

    fn check(&self) -> Result<(), StartError> {
        self.0.get().map_or(Ok(()), |error| {
            Err(StartError {
                thread: error.thread.clone(),
                failure: error.failure.clone(),
            })
        })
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
    pub clock: Clock,
}

pub struct SessionParts {
    pub numbers: Numbers,
    pub owners: Box<dyn Owners>,
}

#[cfg(windows)]
impl Parts {
    #[must_use]
    pub fn windows() -> Self {
        Self {
            capture: Box::new(crate::capturing::WindowsCapture::default()),
            folders: Folders::locate(),
            network: Arc::new(WindowsNetwork::open()),
            lookups: Box::new(lookups::WindowsLookups),
            lists: Arc::new(crate::lists::WindowsLists),
            line: Box::new(crate::line::WindowsPinger),
            neighbours: Box::new(devices::WindowsNeighbours),
            zones: Box::new(crate::local_time::WindowsZoneClock::default()),
            clock: Clock::system(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answered {
    pub answers: Answers,
    pub place: Option<Place>,
    pub problem: Option<LookupProblem>,
    pub owner: Owner,
}

pub struct Sniffer {
    changes: Changes,
    capture: Handle<CaptureService>,
    storage: Handle<StorageService>,
    lookups: Handle<LookupService>,
    lists: Handle<ListsService>,
    line: Handle<LineService>,
    session: Option<Handle<SessionService>>,
    neighbours: Box<dyn Neighbours>,
    owners: NetworkOwners,
    zones: Box<dyn ZoneClock>,
    alerts: Mutex<Tracker>,
}

fn history_sink<S: Service>(
    mailbox: &Mailbox<S>,
    wrap: impl Fn(Vec<Feed>) -> S::Event + Send + Sync + 'static,
) -> Sink<Vec<Feed>> {
    mailbox.sink_weighing(
        wrap,
        |feeds| feeds.iter().any(Feed::is_run_letter),
        |feeds| u64::try_from(feeds.len()).unwrap_or(u64::MAX),
    )
}

fn start_session(
    parts: SessionParts,
    events: Option<Mailbox<StorageService>>,
    capture: Commands<CaptureService>,
    changes: &Changes,
    wiring: Arc<Wiring>,
) -> Result<Handle<SessionService>, StartError> {
    let SessionParts { numbers, owners } = parts;
    start(Session::new(numbers), changes, move |publisher, mailbox| {
        let fallback = Sink::new(|_: Event| false);
        let history = events.map_or(fallback, |events| events.sink(|event: Event| event));
        wiring.join(
            capture.has_subscribed(Subscription::History(history_sink(&mailbox, |feeds| feeds))),
            Step::SessionFeed,
        );
        SessionService::new(publisher, owners, history)
    })
}

fn start_lookups(
    changes: &Changes,
    capture: &Handle<CaptureService>,
    system: Box<dyn LookupSystem>,
    network: Arc<dyn Network>,
    folders: Result<Folders, FolderError>,
    special: Arc<Registry>,
    wiring: &Arc<Wiring>,
) -> Result<Handle<LookupService>, StartError> {
    let feeds = capture.commands();
    let wire = Arc::clone(wiring);
    start(Lookups::default(), changes, move |publisher, mailbox| {
        wire.join(
            feeds.has_subscribed(Subscription::Peers(mailbox.sink(lookups::Event::Peer))),
            Step::LookupPeers,
        );
        LookupService::new(publisher, system, network, folders, mailbox, special)
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StopError {
    Save(Problem),
    Service(Stopped),
    StillRunning(String),
}

fn start_capturing(
    changes: &Changes,
    system: Box<dyn CaptureSystem>,
    special: Arc<Registry>,
) -> Result<Handle<CaptureService>, StartError> {
    start(Capturing::default(), changes, move |publisher, mailbox| {
        CaptureService::new(publisher, system, mailbox, special)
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
    let lists = lists?;
    wiring.check()?;
    Ok(lists)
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
    start(
        LineState::new(target),
        changes,
        move |publisher, mailbox| {
            wire.join(
                feed.has_subscribed(Subscription::Runs(
                    mailbox.sink_reserving_room(|feed| feed, Feed::is_run_letter),
                )),
                Step::LineFeed,
            );
            LineService::new(publisher, pinger)
        },
    )
}

impl Sniffer {
    pub fn assemble(parts: Parts, session: Option<SessionParts>) -> Result<Self, StartError> {
        let Parts {
            capture: capture_system,
            folders,
            network,
            lookups: lookup_system,
            lists: lists_system,
            line: line_system,
            neighbours,
            zones,
            clock,
        } = parts;
        let changes = Changes::with_clock(clock);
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
        wiring.check()?;
        let lookups = start_lookups(
            &changes,
            &capture,
            lookup_system,
            Arc::clone(&network),
            folders.clone(),
            Arc::clone(&special),
            &wiring,
        );
        let lookups = lookups?;
        wiring.check()?;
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
        let session = session
            .map(|session| {
                start_session(
                    session,
                    events,
                    capture.commands(),
                    &changes,
                    Arc::clone(&wiring),
                )
            })
            .transpose()?;
        wiring.check()?;
        Ok(Self {
            changes,
            capture,
            storage,
            lookups,
            lists,
            line,
            session,
            neighbours,
            owners: NetworkOwners::built_in(),
            zones,
            alerts: Mutex::default(),
        })
    }

    pub fn record(
        &self,
        path: &str,
        create: impl FnOnce(&str) -> std::io::Result<Box<dyn std::io::Write + Send>>,
    ) -> Result<Recording, RecordingError> {
        crate::recorder::start(&self.capture, &self.changes, path, create)
    }

    #[must_use]
    pub fn died(&self) -> Option<Stopped> {
        [
            self.capture.death(),
            self.storage.death(),
            self.lookups.death(),
            self.lists.death(),
            self.line.death(),
            self.session.as_ref().and_then(Handle::death),
        ]
        .into_iter()
        .flatten()
        .min_by_key(|(order, _)| *order)
        .map(|(_, stopped)| stopped)
    }

    pub fn wait(&self, longest: Duration) {
        self.changes.wait(longest);
    }

    #[must_use]
    pub fn now(&self) -> Moment {
        self.changes.clock().now()
    }

    #[must_use]
    pub fn doorbell(&self) -> Doorbell {
        self.changes.doorbell()
    }

    #[must_use]
    pub fn choose(&self, choice: Choice) -> bool {
        self.capture.has_sent(Command::Choose(choice))
    }

    #[must_use]
    pub fn choose_device(&self, choice: DeviceChoice) -> bool {
        self.capture.has_sent(Command::ChooseDevice(choice))
    }

    #[must_use]
    pub fn choose_mirroring(&self, mirroring: Mirroring) -> bool {
        self.capture.has_sent(Command::ChooseMirroring(mirroring))
    }

    #[must_use]
    pub fn choose_process(&self, choice: Option<ProcessName>) -> bool {
        self.capture.has_sent(Command::ChooseProcess(choice))
    }

    #[must_use]
    pub fn pause(&self) -> Waited<PauseAnswer> {
        let (reply, answer) = Reply::channel(PauseAnswer::Stopped);
        self.capture.has_sent(Command::Pause(reply));
        wait_for_answer(&answer, &self.changes.clock(), None, &|| false)
    }

    #[must_use]
    pub fn resume(&self) -> Waited<ResumeAnswer> {
        let (reply, answer) = Reply::channel(ResumeAnswer::Stopped);
        self.capture.has_sent(Command::Resume(reply));
        wait_for_answer(&answer, &self.changes.clock(), None, &|| false)
    }

    #[must_use]
    pub fn capture(&self) -> Snapshot {
        self.capture.read(Capturing::snapshot)
    }

    #[must_use]
    pub fn arp_warnings(&self) -> Vec<arp::Warning> {
        self.capture
            .read(|capturing| capturing.arp_warnings().to_vec())
    }

    #[must_use]
    pub fn adapters(&self) -> Adapters {
        self.capture.read(Capturing::listed_adapters)
    }

    #[must_use]
    pub fn handled(&self) -> Handled {
        self.capture.read(Capturing::handled)
    }

    #[must_use]
    pub fn left_behind(&self) -> u64 {
        self.capture.left_behind()
    }

    #[must_use]
    pub fn neighbours(&self, adapter: &CaptureAdapter) -> Neighbourhood {
        let reading = self.neighbours.read(adapter);
        let captured: Vec<Device> = self
            .capture
            .read(|capturing| capturing.devices().iter().copied().collect());
        let mut neighbourhood = devices::merge(reading, captured);
        self.lists.read(|lists| {
            for neighbour in &mut neighbourhood.neighbours {
                neighbour.maker = lists.sourced_maker(neighbour.hardware);
            }
        });
        neighbourhood
    }

    #[must_use]
    pub fn answers(&self, address: IpAddr) -> Option<Answered> {
        let (answers, problem) = self
            .lookups
            .read(|lookups| (lookups.answers(address), lookups.problem().cloned()));
        Some(Answered {
            answers: answers?,
            place: self.lists.read(|lists| lists.place(address)),
            problem,
            owner: self.owners.owner(address),
        })
    }

    pub(crate) fn owner_of(&self, address: IpAddr) -> Owner {
        self.owners.owner(address)
    }

    #[must_use]
    pub fn local_time(&self, address: IpAddr) -> Option<PeerTime> {
        let zone = self.lists.read(|lists| lists.zone(address))?;
        let time = self.zones.read(zone.value, self.now().wall);
        Some(PeerTime { zone, time })
    }

    #[must_use]
    pub fn line(&self) -> LineState {
        self.line.read(LineState::clone)
    }

    #[must_use]
    pub fn line_target(&self) -> IpAddr {
        self.storage.read(Stored::line_target)
    }

    #[must_use]
    pub fn lists(&self) -> Report {
        self.lists.read(Lists::report)
    }

    #[must_use]
    pub fn locations(&self) -> Locations {
        self.lists.read(Lists::locations)
    }

    pub(crate) fn maker(&self, hardware: [u8; 6]) -> Option<String> {
        self.lists.read(|lists| lists.maker(hardware))
    }

    #[must_use]
    pub fn choice(&self) -> Choice {
        self.storage.read(|stored| stored.choice().clone())
    }

    pub fn history(&self, query: Query) -> Result<Vec<PeerHistory>, Problem> {
        ask(&self.storage, |reply| StorageCommand::History(query, reply))
    }

    pub fn sessions_before(&self, peer: IpAddr) -> Result<u64, Problem> {
        ask(&self.storage, |reply| {
            StorageCommand::SessionsBefore(peer, reply)
        })
    }

    pub fn notes(&self, peer: IpAddr) -> Result<PeerNotes, Problem> {
        self.storage.read(|stored| stored.notes(peer))
    }

    #[must_use]
    pub fn mirroring(&self) -> Mirroring {
        self.storage.read(Stored::mirroring)
    }

    #[must_use]
    pub fn device_choice(&self) -> DeviceChoice {
        self.storage.read(Stored::device_choice)
    }

    pub fn rules(&self) -> Result<Vec<Rule>, Problem> {
        self.storage.read(Stored::rules)
    }

    pub fn hide(
        &self,
        targets: Vec<Target>,
        confirmations: &[Target],
    ) -> Result<Vec<Outcome>, HideError> {
        let locations = self.lists.read(Lists::locations);
        let approved =
            hiding::approve(targets, confirmations, &locations).map_err(HideError::Refused)?;
        ask(&self.storage, |reply| StorageCommand::Hide(approved, reply))
            .map_err(HideError::Unsaved)
    }

    pub fn turn_rule_off(&self, id: RuleId) -> Result<(), Problem> {
        ask(&self.storage, |reply| {
            StorageCommand::TurnRuleOff(id, reply)
        })
    }

    pub fn remove_rule(&self, id: RuleId) -> Result<(), Problem> {
        ask(&self.storage, |reply| StorageCommand::RemoveRule(id, reply))
    }

    pub(crate) fn capture_handle(&self) -> &Handle<CaptureService> {
        &self.capture
    }

    pub(crate) fn storage_handle(&self) -> &Handle<StorageService> {
        &self.storage
    }

    pub(crate) fn lookups_handle(&self) -> &Handle<LookupService> {
        &self.lookups
    }

    pub(crate) fn lists_handle(&self) -> &Handle<ListsService> {
        &self.lists
    }

    pub(crate) fn line_handle(&self) -> &Handle<LineService> {
        &self.line
    }

    pub(crate) fn alert_tracker(&self) -> &Mutex<Tracker> {
        &self.alerts
    }

    pub(crate) fn session_handle(&self) -> Option<&Handle<SessionService>> {
        self.session.as_ref()
    }

    pub fn stop(self) -> Result<(), StopError> {
        self.stop_within(service::FINISH_PATIENCE)
    }

    pub fn stop_within(mut self, longest: Duration) -> Result<(), StopError> {
        let storage = self.storage.view();
        let mut outcomes = vec![self.capture.finish_within(longest)];
        if let Some(session) = self.session.take() {
            outcomes.push(session.finish_within(longest));
        }
        outcomes.push(self.lookups.finish_within(longest));
        outcomes.push(self.lists.finish_within(longest));
        outcomes.push(self.line.finish_within(longest));
        outcomes.push(self.storage.finish_within(longest));
        let saved = storage.read(|stored| stored.final_save_problem.clone());
        let still_running = outcomes.iter().find_map(|outcome| match outcome {
            Err(FinishError::StillRunning(thread)) => Some(thread.clone()),
            _ => None,
        });
        let stopped = outcomes
            .into_iter()
            .filter_map(Result::err)
            .filter_map(|error| match error {
                FinishError::Stopped(stopped) => Some(stopped),
                FinishError::StillRunning(_) => None,
            })
            .min_by_key(|stopped| stopped.order);
        stop_error(saved, still_running, stopped)
    }
}

#[cfg(all(test, windows))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Queue {
    pub(crate) backlog: u64,
    pub(crate) left_behind: u64,
}

#[cfg(all(test, windows))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Queues {
    pub(crate) capture: Queue,
    pub(crate) storage: Queue,
    pub(crate) lookups: Queue,
    pub(crate) lists: Queue,
    pub(crate) session: Queue,
}

#[cfg(all(test, windows))]
fn queue<S: Service>(handle: &Handle<S>) -> Queue {
    Queue {
        backlog: handle.backlog(),
        left_behind: handle.left_behind(),
    }
}

#[cfg(test)]
impl Sniffer {
    pub(crate) fn stop_capture(&self) -> bool {
        self.capture.has_sent(Command::Stop)
    }

    pub(crate) fn has_flushed_capture(&self) -> bool {
        self.capture.has_flushed()
    }

    pub(crate) fn has_flushed_line(&self) -> bool {
        self.line.has_flushed()
    }

    #[cfg(windows)]
    pub(crate) fn queues(&self) -> Queues {
        Queues {
            capture: queue(&self.capture),
            storage: queue(&self.storage),
            lookups: queue(&self.lookups),
            lists: queue(&self.lists),
            session: self.session.as_ref().map_or_default(queue),
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl crate::test_support::Rings for Sniffer {
    fn has_rung_within(&self, longest: Duration) -> bool {
        self.changes.has_woken_within(longest)
    }
}

fn wait_for_answer<T>(
    answers: &Receiver<T>,
    clock: &Clock,
    deadline: Option<Instant>,
    is_interrupted: &dyn Fn() -> bool,
) -> Waited<T> {
    loop {
        if is_interrupted() {
            return Waited::Interrupted;
        }
        let wait = deadline.map_or(STATISTICS_INTERVAL, |deadline| {
            deadline
                .saturating_duration_since(clock.now().instant)
                .min(STATISTICS_INTERVAL)
        });
        let answered = match deadline {
            Some(_) => clock.receive(answers, wait),
            None => answers.recv_timeout(wait),
        };
        match answered {
            Ok(answer) => break Waited::Ready(answer),
            Err(RecvTimeoutError::Timeout) => {
                if deadline.is_some_and(|deadline| clock.now().instant >= deadline) {
                    break Waited::Late;
                }
            }
            Err(RecvTimeoutError::Disconnected) => break Waited::Stopped(None),
        }
    }
}

fn stop_error(
    saved: Option<Problem>,
    still_running: Option<String>,
    outcome: Option<Stopped>,
) -> Result<(), StopError> {
    match (saved, still_running, outcome) {
        (Some(problem), _, _) => Err(StopError::Save(problem)),
        (None, Some(thread), _) => Err(StopError::StillRunning(thread)),
        (None, None, Some(stopped)) => Err(StopError::Service(stopped)),
        (None, None, None) => Ok(()),
    }
}

pub struct StorageOnly {
    storage: Handle<StorageService>,
}

impl StorageOnly {
    pub fn open(folders: Result<Folders, FolderError>) -> Result<Self, StartError> {
        let changes = Changes::default();
        let storage = start(Stored::default(), &changes, move |publisher, _mailbox| {
            StorageService::new(publisher, folders)
        });
        let storage = storage?;
        Ok(Self { storage })
    }

    pub fn edit(&self, edit: Edit) -> Result<(), Problem> {
        ask(&self.storage, |reply| StorageCommand::Edit(edit, reply))
    }

    pub fn history(&self, query: Query) -> Result<Vec<PeerHistory>, Problem> {
        ask(&self.storage, |reply| StorageCommand::History(query, reply))
    }

    pub fn notes(&self, peer: IpAddr) -> Result<PeerNotes, Problem> {
        self.storage.read(|stored| stored.notes(peer))
    }

    #[must_use]
    pub fn alert_settings(&self) -> AlertSettings {
        self.storage.read(Stored::alerts)
    }

    pub fn export(&self) -> Result<Export, ExportFailure> {
        let file = self
            .storage
            .read(Stored::file)
            .map_err(ExportFailure::Notebook)?;
        file.export().map_err(ExportFailure::Refused)
    }

    pub fn import(&self, file: NotebookFile, is_replace: bool) -> Result<ImportReport, Problem> {
        ask(&self.storage, |reply| StorageCommand::Import {
            file,
            is_replace,
            reply,
        })
    }

    pub fn add_to_list(&self, list: ListName, addresses: AddressList) -> Result<Counts, Problem> {
        ask(&self.storage, |reply| StorageCommand::AddToList {
            list,
            addresses,
            reply,
        })
    }

    pub fn check_import(
        &self,
        file: &NotebookFile,
        is_replace: bool,
    ) -> Result<ImportReport, Problem> {
        self.storage
            .read(|stored| stored.check_import(file, is_replace))
    }

    pub fn check_add_to_list(
        &self,
        list: &ListName,
        addresses: &AddressList,
    ) -> Result<Counts, Problem> {
        self.storage
            .read(|stored| stored.check_add_to_list(list, addresses))
    }

    pub fn stop(self) -> Result<(), StopError> {
        let saved = self.storage.view();
        let outcome = self.storage.finish().err();
        let (still_running, stopped) = match outcome {
            Some(FinishError::Stopped(stopped)) => (None, Some(stopped)),
            Some(FinishError::StillRunning(thread)) => (Some(thread), None),
            None => (None, None),
        };
        stop_error(
            saved.read(|stored| stored.final_save_problem.clone()),
            still_running,
            stopped,
        )
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, mpsc};
    use std::time::{Duration, Instant};

    use super::{Sniffer, StopError, StorageOnly, Wiring, stop_error, wait_for_answer};
    use crate::adapter::{AdapterId, CaptureAdapter, Choice, Origin};
    use crate::block::AddressBlock;
    use crate::capture::{CaptureEvent, STATISTICS_INTERVAL};
    use crate::capturing::{
        CaptureService, CaptureState, Capturing, Command, Feed, PauseAnswer, PauseReason,
        ResumeAnswer, Subscription,
    };
    use crate::connectivity::Reach;
    use crate::datagram::Datagram;
    use crate::devices::{Hotspot, NeighbourRow, NeighbourState, Neighbours, Reading};
    use crate::hiding::{Outcome, RuleId, Target};
    use crate::line::{Pinger, Reply};
    use crate::lists::Lists;
    use crate::lists::ip_types::{Classification, IpType, Matched, Typing};
    use crate::lists::tests::Computer;
    use crate::local_time::{ScriptedZoneClock, ZoneClock};
    use crate::location::Zone;
    use crate::lock::Recovered;
    use crate::lookups::Command as LookupCommand;
    use crate::lookups::{LookUpAnswer, LookUpRefusal, Lookup, ScriptedLookups};
    use crate::message::Message;
    use crate::mirroring::Mirroring;
    use crate::network::ScriptedNetwork;
    use crate::peers::Traffic;
    use crate::service::{
        Cause, Changes, Clock, Sink, StartError, StartFailure, Step, Stopped, Waited, start,
    };
    use crate::session::Owner;
    use crate::special::Registry;
    use crate::storage::tests::refuse_joins;
    use crate::storage::{Command as StorageCommand, Edit, NonEmptyText, Problem, ask};
    use crate::test_support::fixtures::CITIES_ZONES;
    use crate::test_support::{GOOGLE, ManualClock, Opening, TestCapture, TestEngine};
    use crate::test_support::{PATIENCE, has_started, settle, until};
    use crate::test_support::{Page, Scratch, ServedPages};
    use crate::watching::DeviceChoice;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write;

    const CLOUDFLARE: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);

    fn datagram(remote: Ipv4Addr) -> Datagram {
        Datagram::sample(remote.into())
    }

    fn has_found_hostname(sniffer: &Sniffer, hostname: &str) -> bool {
        let found = crate::lookups::ResolvedHostname::Verified(hostname.to_owned());
        until(&sniffer.changes, || {
            sniffer.lookups.read(|lookups| {
                lookups
                    .answers(GOOGLE)
                    .is_some_and(|answers| answers.hostname == Lookup::Found(found.clone()))
            })
        })
    }

    fn one_pc() -> TestCapture {
        TestCapture::with(
            vec![crate::test_support::wi_fi()],
            Opening::Delivers(vec![CaptureEvent::Datagram(datagram(GOOGLE))]),
        )
    }

    const PLAYER_V6: &str = "2606:4700:4700::1111";

    fn ipv6_datagram(remote: &str) -> Datagram {
        Datagram::sample(
            remote
                .parse::<std::net::Ipv6Addr>()
                .expect("an address")
                .into(),
        )
    }

    fn two_pcs() -> TestCapture {
        TestCapture::with(
            vec![crate::test_support::wi_fi()],
            Opening::Delivers(vec![
                CaptureEvent::Datagram(datagram(GOOGLE)),
                CaptureEvent::Datagram(datagram(CLOUDFLARE)),
                CaptureEvent::Datagram(ipv6_datagram(PLAYER_V6)),
            ]),
        )
    }

    fn panicking_pc() -> TestCapture {
        TestCapture {
            opening: Opening::Panics,
            ..TestCapture::opened()
        }
    }

    struct Naming(Reading);

    impl Neighbours for Naming {
        fn read(&self, _adapter: &CaptureAdapter) -> Reading {
            self.0.clone()
        }
    }

    fn only_cloudflare() -> ScriptedNetwork {
        let pages = ServedPages::default();
        pages.failing_missing("this test downloads only the Cloudflare list");
        pages.serve_containing(
            "client/v4/ips",
            Page::answering(200, crate::test_support::fixtures::CLOUDFLARE),
        );
        ScriptedNetwork::serving(pages)
    }

    fn only_zoned_cities() -> ScriptedNetwork {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder
            .write_all(CITIES_ZONES)
            .expect("the fixture compresses");
        let packed = encoder.finish().expect("the encoder finishes");
        let pages = ServedPages::default();
        pages.failing_missing("this test downloads only the City Lite list");
        pages.serve_containing("dbip-city-lite", Page::answering(200, packed));
        ScriptedNetwork::serving(pages)
    }

    const DALLAS: IpAddr = IpAddr::V4(Ipv4Addr::new(5, 6, 7, 8));
    const DENVER: IpAddr = IpAddr::V4(Ipv4Addr::new(9, 10, 11, 12));
    const HELSINKI: IpAddr = IpAddr::V4(Ipv4Addr::new(13, 14, 15, 16));

    #[test]
    fn reads_the_local_time_of_two_peers_in_two_zones_and_none_for_a_city_without_a_point() {
        let scratch = Scratch::new();
        let zones = ScriptedZoneClock::default()
            .keeping("America/Chicago", -360)
            .keeping("America/Denver", -420);
        let sniffer = TestEngine::default()
            .capturing(one_pc())
            .keeping(&scratch)
            .watching(only_zoned_cities())
            .zoning(zones.clone())
            .build()
            .expect("the services start");
        assert!(until(&sniffer.changes, || {
            sniffer.lists.read(|lists| lists.zone(DALLAS).is_some())
        }));
        let now = sniffer.now().wall;
        let dallas = sniffer.local_time(DALLAS).expect("Dallas has a zone");
        let denver = sniffer.local_time(DENVER).expect("Denver has a zone");
        let (chicago, mountain) = (
            Zone::named("America/Chicago"),
            Zone::named("America/Denver"),
        );
        assert_eq!(dallas.zone.value, chicago);
        assert_eq!(dallas.time, zones.read(chicago, now));
        assert_eq!(denver.zone.value, mountain);
        assert_eq!(denver.time, zones.read(mountain, now));
        assert_eq!(
            [dallas.time, denver.time].map(|time| time.map(|time| time.utc_offset_minutes)),
            [Some(-360), Some(-420)]
        );
        assert_eq!(sniffer.local_time(HELSINKI), None);
        assert_eq!(
            sniffer.local_time(IpAddr::V4(Ipv4Addr::new(99, 99, 99, 99))),
            None
        );
        assert_eq!(sniffer.stop(), Ok(()));
    }

    #[test]
    fn names_a_zone_the_clock_cannot_read_without_a_time() {
        let scratch = Scratch::new();
        let sniffer = TestEngine::default()
            .capturing(one_pc())
            .keeping(&scratch)
            .watching(only_zoned_cities())
            .zoning(ScriptedZoneClock::default().keeping("America/Chicago", -360))
            .build()
            .expect("the services start");
        assert!(until(&sniffer.changes, || {
            sniffer.lists.read(|lists| lists.zone(DENVER).is_some())
        }));
        let denver = sniffer.local_time(DENVER).expect("Denver has a zone");
        assert_eq!(denver.zone.value, Zone::named("America/Denver"));
        assert_eq!(denver.time, None);
        assert_eq!(sniffer.stop(), Ok(()));
    }

    #[test]
    fn a_stop_reports_a_failed_save_before_a_running_thread_before_a_stopped_service() {
        fn problem() -> crate::storage::Problem {
            crate::storage::Problem::Failed(crate::storage::ProblemFailure::Refused(
                crate::storage::DatabaseFailure::Said(crate::message::Message::new(
                    "disk I/O error",
                )),
            ))
        }

        fn save() -> StopError {
            StopError::Save(problem())
        }

        fn running() -> String {
            "capturing".to_owned()
        }

        fn stopped() -> Stopped {
            Stopped {
                thread: "storage".to_owned(),
                cause: Cause::Said(Message::new("the disk gave up")),
                order: 0,
            }
        }

        assert_eq!(stop_error(None, None, None), Ok(()));
        assert_eq!(
            stop_error(None, None, Some(stopped())),
            Err(StopError::Service(stopped()))
        );
        assert_eq!(
            stop_error(None, Some(running()), None),
            Err(StopError::StillRunning(running()))
        );
        assert_eq!(stop_error(Some(problem()), None, None), Err(save()));
        assert_eq!(
            stop_error(Some(problem()), Some(running()), None),
            Err(save())
        );
        assert_eq!(
            stop_error(None, Some(running()), Some(stopped())),
            Err(StopError::StillRunning(running()))
        );
        assert_eq!(
            stop_error(Some(problem()), None, Some(stopped())),
            Err(save())
        );
        assert_eq!(
            stop_error(Some(problem()), Some(running()), Some(stopped())),
            Err(save())
        );
    }

    #[test]
    fn a_wait_for_an_answer_says_ready_stopped_late_or_interrupted() {
        let (sender, answers) = mpsc::channel();
        sender.send(7).expect("an answer");
        assert_eq!(
            wait_for_answer(&answers, &Clock::system(), None, &|| false),
            Waited::Ready(7)
        );

        let (sender, answers) = mpsc::channel::<u32>();
        drop(sender);
        assert_eq!(
            wait_for_answer(&answers, &Clock::system(), None, &|| false),
            Waited::Stopped(None)
        );

        let (_sender, answers) = mpsc::channel::<u32>();
        assert_eq!(
            wait_for_answer(&answers, &Clock::system(), Some(Instant::now()), &|| false),
            Waited::Late
        );

        let (_sender, answers) = mpsc::channel::<u32>();
        assert_eq!(
            wait_for_answer(&answers, &Clock::system(), None, &|| true),
            Waited::Interrupted
        );
    }

    #[test]
    fn a_wait_for_an_answer_keeps_waiting_until_its_deadline() {
        let clock = ManualClock::default();
        let (sender, answers) = mpsc::channel();
        let patience = STATISTICS_INTERVAL * 2;
        let deadline = clock.now().instant.checked_add(patience);
        let looks = AtomicUsize::new(0);
        let step = || match looks.fetch_add(1, Ordering::SeqCst) {
            0 => {
                clock.advance(patience.checked_sub(Duration::from_nanos(1)).unwrap());
                false
            }
            1 => sender.send(7).is_err(),
            _ => true,
        };
        assert_eq!(
            wait_for_answer(&answers, &clock.clock(), deadline, &step),
            Waited::Ready(7)
        );
        assert_eq!(looks.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn starts_every_service_on_the_shared_doorbell() {
        let sniffer = TestEngine::default()
            .capturing(two_pcs())
            .build()
            .expect("the services start");
        assert!(settle(&sniffer.changes, &sniffer.capture, |capturing| {
            capturing.npcap().is_some()
        }));
        assert!(sniffer.capture.has_sent(Command::start()));
        assert!(settle(
            &sniffer.changes,
            &sniffer.capture,
            |capturing| matches!(capturing.state(), CaptureState::Capturing { .. })
        ));
        assert!(until(&sniffer.changes, || {
            sniffer.lookups.read(|lookups| {
                [GOOGLE, CLOUDFLARE].into_iter().all(|address| {
                    lookups
                        .answers(address)
                        .is_some_and(|answers| answers.hostname == Lookup::Offline)
                })
            })
        }));
        assert!(until(&sniffer.changes, || sniffer
            .lists
            .read(Lists::is_idle)));
    }

    #[test]
    fn pauses_and_resumes_the_capture_through_the_sniffer() {
        let sniffer = TestEngine::default()
            .capturing(one_pc())
            .build()
            .expect("the services start");
        assert!(settle(&sniffer.changes, &sniffer.capture, |capturing| {
            capturing.npcap().is_some()
        }));
        assert!(sniffer.capture.has_sent(Command::start()));
        assert!(until(&sniffer.changes, || sniffer.capture.read(
            |capturing| matches!(capturing.state(), CaptureState::Capturing { .. })
        )));
        assert!(matches!(
            sniffer.pause(),
            Waited::Ready(PauseAnswer::Paused(_))
        ));
        assert_eq!(
            sniffer
                .capture
                .read(|capturing| capturing.state().pause_reason()),
            Some(PauseReason::You)
        );
        assert!(matches!(
            sniffer.resume(),
            Waited::Ready(ResumeAnswer::Resumed(_))
        ));
        assert!(until(&sniffer.changes, || sniffer.capture.read(
            |capturing| matches!(capturing.state(), CaptureState::Capturing { .. })
        )));
        assert_eq!(sniffer.stop(), Ok(()));
    }

    #[test]
    fn says_which_service_died_first_and_why() {
        let sniffer = TestEngine::default()
            .capturing(panicking_pc())
            .build()
            .expect("the services start");
        assert!(settle(&sniffer.changes, &sniffer.capture, |capturing| {
            capturing.npcap().is_some()
        }));
        assert!(sniffer.capture.has_sent(Command::start()));
        assert!(until(&sniffer.changes, || { sniffer.died().is_some() }));
        let died = sniffer.died().expect("the capture service died");
        assert_eq!(died.thread, "capturing");
        assert_eq!(
            died.cause,
            Cause::Said(Message::new("the capture can't open"))
        );
        let stopped = sniffer.stop().expect_err("a service died");
        assert!(matches!(
            stopped,
            StopError::Service(Stopped {
                thread,
                cause: Cause::Said(message),
                ..
            }) if thread == "capturing" && message == Message::new("the capture can't open")
        ));
    }

    #[test]
    fn one_sightings_read_joins_the_peer_with_its_capture() {
        let sniffer = TestEngine::default()
            .capturing(one_pc())
            .build()
            .expect("the services start");
        assert!(settle(&sniffer.changes, &sniffer.capture, |capturing| {
            capturing.npcap().is_some()
        }));
        assert!(sniffer.capture.has_sent(Command::start()));
        assert!(until(&sniffer.changes, || {
            sniffer
                .capture
                .read(|capturing| capturing.peers().count() == 1)
        }));
        let sightings = sniffer.sightings();
        assert_eq!(sightings.rows.len(), 1);
        let row = &sightings.rows[0];
        assert_eq!(row.address, GOOGLE);
        assert_eq!(
            row.traffic.map(|traffic| traffic.sent),
            Some(Traffic {
                packets: 1,
                bytes: 100,
                sizes: Some(crate::sizes::Sizes {
                    smallest: 100,
                    largest: 100
                })
            })
        );
        assert_eq!(row.hidden_by, None);
        assert!(!sightings.is_measured);
        assert!(matches!(
            sightings.problems.first(),
            Some(crate::storage::Problem::NoFolders(_))
        ));
        assert_eq!(sniffer.stop(), Ok(()));
    }

    #[test]
    fn sightings_of_names_the_addresses_it_is_given_without_the_capture() {
        let sniffer = TestEngine::default()
            .capturing(one_pc())
            .build()
            .expect("the services start");
        let sightings = sniffer.sightings_of(&[IpAddr::V4(GOOGLE)]);
        assert_eq!(sightings.rows.len(), 1);
        assert_eq!(sightings.rows[0].address, GOOGLE);
        assert_eq!(sightings.rows[0].traffic, None);
        assert!(sightings.devices.is_empty());
        assert_eq!(sniffer.stop(), Ok(()));
    }

    #[test]
    fn reads_a_saved_mirroring_choice_and_sends_a_new_one_to_the_capture() {
        let scratch = Scratch::new();
        let storage = StorageOnly::open(Ok(scratch.folders())).expect("the storage starts");
        assert_eq!(storage.edit(Edit::ChooseMirroring(Mirroring::On)), Ok(()));
        assert_eq!(storage.stop(), Ok(()));
        let sniffer = TestEngine::default()
            .capturing(one_pc())
            .with_folders(Ok(scratch.folders()))
            .build()
            .expect("the services start");
        assert_eq!(sniffer.mirroring(), Mirroring::On);
        assert!(until(&sniffer.changes, || {
            sniffer
                .capture
                .read(|capturing| capturing.mirroring() == Mirroring::On)
        }));
        assert!(sniffer.choose_mirroring(Mirroring::Off));
        assert!(until(&sniffer.changes, || {
            sniffer
                .capture
                .read(|capturing| capturing.mirroring() == Mirroring::Off)
        }));
        assert_eq!(sniffer.stop(), Ok(()));
    }

    #[test]
    fn reads_a_saved_device_choice_and_sends_a_new_one_to_the_capture() {
        let scratch = Scratch::new();
        let saved = DeviceChoice::Device([0x28, 0x6f, 0xb9, 0x01, 0x02, 0x03]);
        let storage = StorageOnly::open(Ok(scratch.folders())).expect("the storage starts");
        assert_eq!(storage.edit(Edit::ChooseDevice(saved)), Ok(()));
        assert_eq!(storage.stop(), Ok(()));
        let sniffer = TestEngine::default()
            .capturing(one_pc())
            .with_folders(Ok(scratch.folders()))
            .build()
            .expect("the services start");
        assert_eq!(sniffer.device_choice(), saved);
        assert!(until(&sniffer.changes, || {
            sniffer
                .capture
                .read(|capturing| capturing.device_choice() == saved)
        }));
        let chosen = DeviceChoice::Device([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
        assert!(sniffer.choose_device(chosen));
        assert!(until(&sniffer.changes, || {
            sniffer
                .capture
                .read(|capturing| capturing.device_choice() == chosen)
        }));
        assert_eq!(sniffer.stop(), Ok(()));
    }

    #[test]
    fn reads_a_saved_adapter_choice_and_sends_a_new_one_to_the_capture() {
        let scratch = Scratch::new();
        let saved = Choice::Chosen(AdapterId::of("{D2C4A6E8-1B3D-4F5A-9C7E-0A2B4C6D8E1F}"));
        let storage = StorageOnly::open(Ok(scratch.folders())).expect("the storage starts");
        assert_eq!(storage.edit(Edit::Choose(saved.clone())), Ok(()));
        assert_eq!(storage.stop(), Ok(()));
        let sniffer = TestEngine::default()
            .capturing(one_pc())
            .with_folders(Ok(scratch.folders()))
            .build()
            .expect("the services start");
        assert!(until(&sniffer.changes, || {
            sniffer
                .capture
                .read(|capturing| capturing.choice() == &saved)
        }));
        let chosen = Choice::Chosen(AdapterId::of("{A1B2C3D4-E5F6-7890-ABCD-EF1234567890}"));
        assert!(sniffer.choose(chosen.clone()));
        assert!(until(&sniffer.changes, || {
            sniffer
                .capture
                .read(|capturing| capturing.choice() == &chosen)
        }));
        assert_eq!(sniffer.stop(), Ok(()));
    }

    #[test]
    fn neighbours_joins_a_system_row_with_the_device_the_capture_saw() {
        let console = [0x28, 0x6f, 0xb9, 0x01, 0x02, 0x03];
        let captured_address = Ipv4Addr::new(192, 168, 1, 17);
        let table_address = Ipv4Addr::new(192, 168, 1, 18);
        let datagram = Datagram {
            hardware: Some(console),
            local: captured_address.into(),
            ..Datagram::sample(GOOGLE.into())
        };
        let sniffer = TestEngine::default()
            .capturing(TestCapture::with(
                vec![crate::test_support::wi_fi()],
                Opening::Delivers(vec![CaptureEvent::Datagram(datagram)]),
            ))
            .naming(Naming(Reading {
                neighbour_table: Ok(vec![NeighbourRow {
                    hardware: console,
                    addresses: vec![table_address.into()],
                    state: NeighbourState::Usable,
                }]),
                hotspot: Hotspot::NotRunning,
                own_hardware: Vec::new(),
            }))
            .build()
            .expect("the services start");
        assert!(settle(&sniffer.changes, &sniffer.capture, |capturing| {
            capturing.npcap().is_some()
        }));
        assert!(sniffer.capture.has_sent(Command::start()));
        assert!(until(&sniffer.changes, || {
            sniffer
                .capture
                .read(|capturing| capturing.devices().count() == 1)
        }));
        let adapter = CaptureAdapter {
            name: "\\Device\\NPF_{D2C4A6E8-1B3D-4F5A-9C7E-0A2B4C6D8E1F}".to_owned(),
            description: "Intel(R) Wi-Fi 6 AX201 160MHz".to_owned(),
            network: AddressBlock::try_from("192.168.1.0/24").expect("a block"),
            origin: Origin::ThisComputer,
        };
        let neighbourhood = sniffer.neighbours(&adapter);
        let neighbour = neighbourhood.neighbours.first().expect("one device");
        assert_eq!(neighbour.hardware, console);
        assert_eq!(
            neighbour.addresses,
            [IpAddr::from(table_address), IpAddr::from(captured_address)]
        );
        assert!(neighbour.seen_by.is_neighbour_table);
        assert!(neighbour.seen_by.is_captured);
        assert!(!neighbour.seen_by.is_mobile_hotspot);
        assert_eq!(sniffer.stop(), Ok(()));
    }

    #[test]
    fn a_sighting_holds_a_public_ipv6_peer_without_details_of_the_ipv4_lists() {
        let scratch = Scratch::new();
        let sniffer = TestEngine::default()
            .capturing(two_pcs())
            .keeping(&scratch)
            .build()
            .expect("the services start");
        assert!(settle(&sniffer.changes, &sniffer.capture, |capturing| {
            capturing.npcap().is_some()
        }));
        assert!(sniffer.capture.has_sent(Command::start()));
        assert!(until(&sniffer.changes, || {
            sniffer
                .capture
                .read(|capturing| capturing.peers().count() == 3)
        }));
        let sightings = sniffer.sightings();
        let player = IpAddr::V6(PLAYER_V6.parse().expect("an address"));
        let row = sightings
            .rows
            .iter()
            .find(|row| row.address == player)
            .expect("the IPv6 peer");
        assert_eq!(
            row.classification,
            Classification::Provisional(Typing {
                ip_type: IpType::Unknown,
                matched: Matched::Nothing,
                is_stale: false,
            })
        );
        assert_eq!(row.place, None);
        assert_eq!(row.hostname, None);
        assert_eq!(row.label, None);
        assert_eq!(row.session, None);
        assert_eq!(row.traffic.map(|traffic| traffic.sent.packets), Some(1));
        assert_eq!(
            sniffer.hide(vec![Target::Address(player)], &[]),
            Ok(vec![Outcome::Added(RuleId(1))])
        );
        let sightings = sniffer.sightings();
        assert_eq!(
            sightings
                .rows
                .iter()
                .filter(|row| row.address == player)
                .map(|row| row.hidden_by.as_ref().map(|rule| rule.id))
                .collect::<Vec<_>>(),
            [Some(RuleId(1))]
        );
        assert_eq!(sniffer.stop(), Ok(()));
    }

    #[test]
    fn a_sighting_names_the_owner_of_each_peer_by_its_company_network() {
        let rockstar = Ipv4Addr::new(104, 255, 104, 10);
        let microsoft = Ipv4Addr::new(51, 137, 137, 111);
        let scratch = Scratch::new();
        let sniffer = TestEngine::default()
            .capturing(TestCapture::with(
                vec![crate::test_support::wi_fi()],
                Opening::Delivers(
                    [rockstar, microsoft, GOOGLE]
                        .map(|address| CaptureEvent::Datagram(datagram(address)))
                        .to_vec(),
                ),
            ))
            .keeping(&scratch)
            .build()
            .expect("the services start");
        assert!(settle(&sniffer.changes, &sniffer.capture, |capturing| {
            capturing.npcap().is_some()
        }));
        assert!(sniffer.capture.has_sent(Command::start()));
        assert!(until(&sniffer.changes, || {
            sniffer
                .capture
                .read(|capturing| capturing.peers().count() == 3)
        }));
        let owners: Vec<(IpAddr, Owner)> = sniffer
            .sightings()
            .rows
            .iter()
            .map(|row| (row.address, row.owner))
            .collect();
        for (address, owner) in [
            (rockstar, Owner::Company),
            (microsoft, Owner::PartyHost),
            (GOOGLE, Owner::Unlisted),
        ] {
            assert!(
                owners.contains(&(IpAddr::V4(address), owner)),
                "{address}: {owners:?}"
            );
        }
        assert_eq!(sniffer.stop(), Ok(()));
    }

    #[test]
    fn a_session_with_one_fast_peer_gives_it_a_factor_over_the_average_of_the_peers_that_spoke() {
        let scratch = Scratch::new();
        let clock = ManualClock::default();
        let started = clock.start();
        let since_epoch = started
            .duration_since(std::time::SystemTime::UNIX_EPOCH)
            .expect("a time after the epoch");
        let earlier_second = std::time::SystemTime::UNIX_EPOCH
            + Duration::from_secs(since_epoch.as_secs())
            - Duration::from_millis(500);
        let slow = [
            Ipv4Addr::new(4, 4, 4, 4),
            Ipv4Addr::new(8, 8, 4, 4),
            Ipv4Addr::new(9, 9, 9, 9),
            CLOUDFLARE,
        ];
        let events: Vec<CaptureEvent> = slow
            .iter()
            .flat_map(|remote| std::iter::repeat_n(*remote, 10))
            .chain(std::iter::repeat_n(GOOGLE, 160))
            .map(|remote| {
                CaptureEvent::Datagram(Datagram {
                    time: earlier_second,
                    ..datagram(remote)
                })
            })
            .collect();
        let sniffer = TestEngine::default()
            .on(&clock)
            .capturing(TestCapture::with(
                vec![crate::test_support::wi_fi()],
                Opening::Delivers(events),
            ))
            .keeping(&scratch)
            .build()
            .expect("the services start");
        assert!(settle(&sniffer.changes, &sniffer.capture, |capturing| {
            capturing.npcap().is_some()
        }));
        assert!(sniffer.capture.has_sent(Command::start()));
        assert!(until(&sniffer.changes, || {
            sniffer
                .capture
                .read(|capturing| capturing.peers().count() == 5)
        }));
        assert!(until(&sniffer.changes, || {
            sniffer.capture.read(|capturing| {
                capturing
                    .peers()
                    .get(GOOGLE.into())
                    .is_some_and(|peer| peer.sent.packets == 160)
            })
        }));
        let factor_of = |remote: Ipv4Addr| {
            sniffer
                .sightings()
                .rows
                .into_iter()
                .find(|row| row.address == IpAddr::V4(remote))
                .and_then(|row| row.rate_factors)
                .map(|factors| {
                    (
                        factors
                            .packets
                            .map(|factor| format!("{}.{}", factor.whole, factor.tenths)),
                        factors
                            .bytes
                            .map(|factor| format!("{}.{}", factor.whole, factor.tenths)),
                    )
                })
        };
        assert_eq!(
            factor_of(GOOGLE),
            Some((Some("4.0".to_owned()), Some("4.0".to_owned())))
        );
        for remote in slow {
            assert_eq!(
                factor_of(remote),
                Some((Some("0.2".to_owned()), Some("0.2".to_owned())))
            );
        }
        assert_eq!(
            sniffer.hide(vec![Target::Address(GOOGLE.into())], &[]),
            Ok(vec![Outcome::Added(RuleId(1))])
        );
        let sightings = sniffer.sightings();
        assert_eq!(
            sightings
                .rows
                .iter()
                .find(|row| row.address == IpAddr::V4(GOOGLE))
                .map(|row| row.rate_factors),
            Some(None),
            "a hidden peer gets no factor"
        );
        assert_eq!(
            sightings
                .rows
                .iter()
                .find(|row| row.address == IpAddr::V4(CLOUDFLARE))
                .and_then(|row| row.rate_factors)
                .and_then(|factors| factors.packets)
                .map(|factor| (factor.whole, factor.tenths)),
            Some((1, 0)),
            "the four slow peers are the whole average once the fast one is hidden"
        );
        assert_eq!(sniffer.stop(), Ok(()));
    }

    #[test]
    fn a_port_rule_hides_the_peer_that_used_that_port_and_a_protocol_rule_it_never_saw_hides_none()
    {
        let scratch = Scratch::new();
        let sniffer = TestEngine::default()
            .capturing(one_pc())
            .keeping(&scratch)
            .build()
            .expect("the services start");
        assert!(settle(&sniffer.changes, &sniffer.capture, |capturing| {
            capturing.npcap().is_some()
        }));
        assert!(sniffer.capture.has_sent(Command::start()));
        assert!(until(&sniffer.changes, || {
            sniffer
                .capture
                .read(|capturing| capturing.peers().count() == 1)
        }));
        let port = |port, protocol| Target::Port { port, protocol };
        assert_eq!(
            sniffer.hide(
                vec![
                    port(3075, None),
                    port(3074, Some(crate::hiding::Protocol::Tcp))
                ],
                &[]
            ),
            Ok(vec![Outcome::Added(RuleId(1)), Outcome::Added(RuleId(2))])
        );
        let hidden = |sniffer: &Sniffer| {
            sniffer
                .sightings()
                .rows
                .iter()
                .map(|row| row.hidden_by.as_ref().map(|rule| rule.id))
                .collect::<Vec<_>>()
        };
        assert_eq!(hidden(&sniffer), [None]);
        assert_eq!(
            sniffer.hide(vec![port(3074, None)], &[]),
            Ok(vec![Outcome::Added(RuleId(3))])
        );
        assert_eq!(hidden(&sniffer), [Some(RuleId(3))]);
        assert_eq!(sniffer.stop(), Ok(()));
    }

    #[test]
    fn a_wiring_send_that_a_stopped_capture_refuses_names_it() {
        let changes = Changes::default();
        let capture = start(Capturing::default(), &changes, |publisher, mailbox| {
            CaptureService::new(
                publisher,
                Box::new(one_pc()),
                mailbox,
                Arc::new(Registry::built_in()),
            )
        })
        .expect("the capture service starts");
        let commands = capture.commands();
        let wiring = Wiring::default();
        wiring.join(
            commands.has_sent(Command::Choose(Choice::Automatic)),
            Step::SavedAdapterChoice,
        );
        assert_eq!(wiring.check(), Ok(()));
        assert_eq!(capture.stop(), Ok(()));
        wiring.join(
            commands.has_sent(Command::Choose(Choice::Automatic)),
            Step::SavedAdapterChoice,
        );
        assert_eq!(
            wiring.check(),
            Err(StartError {
                thread: "capturing".to_owned(),
                failure: StartFailure::StoppedBefore(Step::SavedAdapterChoice),
            })
        );
    }

    #[test]
    fn a_storage_only_start_saves_the_notebook_without_the_other_services() {
        let scratch = Scratch::new();
        let folders = scratch.folders();
        let friend = Ipv4Addr::new(203, 0, 113, 7);
        let label = |storage: &StorageOnly| {
            storage
                .storage
                .read(|stored| stored.label(friend.into()).map(|label| label.text.clone()))
        };
        let storage = StorageOnly::open(Ok(folders.clone())).expect("the storage starts");
        let edit = Edit::Label {
            peer: friend.into(),
            text: NonEmptyText::parse("Friend"),
        };
        assert_eq!(
            ask(&storage.storage, |reply| StorageCommand::Edit(edit, reply)),
            Ok(())
        );
        assert_eq!(label(&storage), Some("Friend".to_owned()));
        assert_eq!(storage.stop(), Ok(()));
        let again = StorageOnly::open(Ok(folders)).expect("the storage starts again");
        assert_eq!(label(&again), Some("Friend".to_owned()));
        assert_eq!(again.stop(), Ok(()));
    }

    struct HeldPinger {
        started: mpsc::Sender<()>,
        gate: Mutex<mpsc::Receiver<()>>,
    }

    impl Pinger for HeldPinger {
        fn echo(&self, _target: IpAddr, _timeout: Duration, _hop_limit: Option<u8>) -> Reply {
            let _ = self.started.send(());
            let _ = self.gate.lock().recovered().recv();
            Reply::TimedOut
        }
    }

    #[test]
    fn a_stop_names_a_service_thread_still_running_at_its_deadline() {
        let (started, is_started) = mpsc::channel();
        let (gate, is_open) = mpsc::channel();
        let sniffer = TestEngine::default()
            .pinging(HeldPinger {
                started,
                gate: Mutex::new(is_open),
            })
            .build()
            .expect("the services start");
        assert!(sniffer.capture.has_sent(Command::start()));
        is_started
            .recv_timeout(PATIENCE)
            .expect("the line pings once the capture starts");
        assert_eq!(
            sniffer.stop_within(STATISTICS_INTERVAL),
            Err(StopError::StillRunning("line".to_owned()))
        );
        drop(gate);
    }

    #[test]
    fn a_storage_only_stop_says_when_the_last_save_failed() {
        let scratch = Scratch::new();
        refuse_joins(&scratch.folders());
        let sniffer = TestEngine::default()
            .capturing(one_pc())
            .keeping(&scratch)
            .build()
            .expect("the services start");
        assert!(sniffer.capture.has_sent(Command::start()));
        assert!(until(&sniffer.changes, || {
            sniffer
                .capture
                .read(|capturing| capturing.peers().count() == 1)
        }));
        let Sniffer {
            capture, storage, ..
        } = sniffer;
        assert_eq!(capture.finish(), Ok(()));
        assert!(matches!(
            StorageOnly { storage }.stop(),
            Err(StopError::Save(Problem::Failed(_)))
        ));
    }

    #[test]
    fn both_services_watch_the_one_network_parts_built() {
        let computer = Computer::new();
        let network = computer.network();
        let sniffer = TestEngine::default()
            .capturing(one_pc())
            .watching(network.clone())
            .resolving(ScriptedLookups::default())
            .build()
            .expect("the services start");
        assert!(until(&sniffer.changes, || network.watch_count() == 2));
        let (reply, _) =
            crate::service::Reply::channel(LookUpAnswer::Refused(LookUpRefusal::Stopped));
        assert!(
            sniffer
                .lookups
                .has_sent(LookupCommand::LookUp(GOOGLE.into(), reply))
        );
        assert!(until(&sniffer.changes, || {
            sniffer
                .lookups
                .read(|lookups| lookups.answers(GOOGLE).is_some())
        }));
        assert!(network.has_delivered(Reach::Offline));
        assert!(until(&sniffer.changes, || {
            sniffer.lookups.read(|lookups| {
                lookups
                    .answers(GOOGLE)
                    .is_some_and(|answers| answers.hostname == Lookup::Offline)
            })
        }));
        assert_eq!(sniffer.stop(), Ok(()));
    }

    #[test]
    fn downloads_the_due_lists_as_soon_as_the_network_watch_registers() {
        let scratch = Scratch::new();
        let folders = scratch.folders();
        let computer = Computer::new();
        let network = computer.network();
        let sniffer = TestEngine::default()
            .capturing(one_pc())
            .with_folders(Ok(folders))
            .watching(network)
            .resolving(ScriptedLookups::default())
            .build()
            .expect("the services start");
        assert!(until(&sniffer.changes, || sniffer.lists.read(|lists| {
            lists
                .statuses()
                .iter()
                .any(|status| status.key == "cloudflare" && status.records == Some(4))
        })));
        assert_eq!(sniffer.stop(), Ok(()));
    }

    #[test]
    fn keeps_every_kind_of_data_in_the_one_scratch_root_across_a_restart() {
        let scratch = Scratch::new();
        let folders = scratch.folders();
        let lookups = ScriptedLookups::default()
            .pointing(GOOGLE.into(), &["dns.google"])
            .addressing("dns.google", &[GOOGLE.into()]);
        let parts = || {
            TestEngine::default()
                .capturing(one_pc())
                .with_folders(Ok(folders.clone()))
                .watching(only_cloudflare())
                .resolving(lookups.clone())
                .build()
                .expect("the services start")
        };
        let friend = |sniffer: &Sniffer| {
            sniffer
                .storage
                .read(|stored| stored.label(GOOGLE.into()).map(|label| label.text.clone()))
        };
        let sniffer = parts();
        let edit = Edit::Label {
            peer: GOOGLE.into(),
            text: NonEmptyText::parse("Friend"),
        };
        assert_eq!(
            ask(&sniffer.storage, |reply| StorageCommand::Edit(edit, reply)),
            Ok(())
        );
        assert!(sniffer.capture.has_sent(Command::start()));
        let (reply, _) =
            crate::service::Reply::channel(LookUpAnswer::Refused(LookUpRefusal::Stopped));
        assert!(
            sniffer
                .lookups
                .has_sent(LookupCommand::LookUp(GOOGLE.into(), reply))
        );
        assert!(has_found_hostname(&sniffer, "dns.google"));
        assert!(until(&sniffer.changes, || sniffer
            .lists
            .read(Lists::is_idle)));
        assert_eq!(sniffer.stop(), Ok(()));
        for file in [
            "Sniffer.sqlite",
            "History.sqlite",
            "Cache/lists/cloudflare",
            "Cache/lookups/hostname-8.8.8.8",
        ] {
            let path = scratch.path().join("Local").join("Sniffer").join(file);
            assert!(path.is_file(), "{}", path.display());
        }
        let asked = lookups.asked().len();
        let again = parts();
        assert_eq!(friend(&again), Some("Friend".to_owned()));
        let history = ask(&again.storage, |reply| {
            StorageCommand::History(crate::storage::Query::Peer(GOOGLE.into()), reply)
        })
        .expect("the history reads");
        assert!(
            history
                .iter()
                .any(|peer| peer.address == IpAddr::from(GOOGLE))
        );
        assert!(until(&again.changes, || {
            again.lists.read(|lists| {
                lists
                    .statuses()
                    .iter()
                    .any(|status| status.key == "cloudflare" && status.records.is_some())
            })
        }));
        let (reply, _) =
            crate::service::Reply::channel(LookUpAnswer::Refused(LookUpRefusal::Stopped));
        assert!(
            again
                .lookups
                .has_sent(LookupCommand::LookUp(GOOGLE.into(), reply))
        );
        assert!(has_found_hostname(&again, "dns.google"));
        assert_eq!(lookups.asked().len(), asked);
        assert_eq!(again.stop(), Ok(()));
    }

    #[test]
    fn stopping_ends_the_capture_service() {
        let scratch = Scratch::new();
        let sniffer = TestEngine::default()
            .capturing(TestCapture::delivering(Vec::new()))
            .keeping(&scratch)
            .build()
            .expect("the services start");
        let (feeds, receiver) = mpsc::channel();
        assert!(
            sniffer
                .capture
                .has_subscribed(Subscription::Feed(Sink::new(move |feed| feeds
                    .send(feed)
                    .is_ok())))
        );
        assert!(has_started(&sniffer));
        assert!(until(&sniffer, || matches!(
            sniffer.capture().state,
            CaptureState::Capturing { .. }
        )));
        let capture = sniffer.capture.view();
        assert_eq!(sniffer.stop(), Ok(()));
        assert!(capture.read(|capturing| matches!(capturing.state(), CaptureState::Stopped)));
        assert!(
            receiver
                .try_iter()
                .any(|feed| matches!(feed, Feed::Closed(_)))
        );
    }
}
