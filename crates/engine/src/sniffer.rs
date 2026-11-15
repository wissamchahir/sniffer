use std::net::IpAddr;
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use crate::adapter::{CaptureAdapter, Choice};
use crate::capture::STATISTICS_INTERVAL;
use crate::capturing::{
    CaptureService, CaptureSystem, Capturing, Command, Feed, PauseAnswer, ResumeAnswer,
    StartAnswer, StartRefusal, Subscription,
};
use crate::devices::{self, Device, Neighbourhood, Neighbours};
use crate::folders::{FolderError, Folders};
use crate::hiding::{self, HideError, Outcome, Rule, RuleId, Target};
use crate::http::HttpsAddress;
use crate::line::{LineService, LineState, Pinger};
use crate::lists::{Lists, ListsService, ListsSystem, Sources, TrialAnswer};
use crate::lookups::{self, LookUpAnswer, LookUpRefusal, LookupService, LookupSystem, Lookups};
use crate::network::Network;
#[cfg(windows)]
use crate::network::WindowsNetwork;
use crate::recorder::{Recording, RecordingError};
use crate::service::Sink;
use crate::service::{
    self, Changes, Commands, Doorbell, FinishError, Handle, Mailbox, Reply, Service, StartError,
    StartFailure, Step, Stopped, Waited, start,
};
use crate::session::{Numbers, Owners, Session, SessionService};
use crate::special::Registry;
use crate::storage::{
    Command as StorageCommand, Edit, Event, ImportReport, NotebookFile, PeerHistory, PeerNotes,
    Problem, Query, StorageService, Stored, ask,
};
use crate::watching::DeviceChoice;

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
        }
    }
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
        } = parts;
        let changes = Changes::default();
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
        })
    }

    pub fn record(
        &self,
        path: &str,
        create: impl FnOnce(&str) -> std::io::Result<Box<dyn std::io::Write + Send>>,
    ) -> Result<Recording, RecordingError> {
        crate::recorder::start(self, path, create)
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
    pub fn pause(&self) -> Waited<PauseAnswer> {
        let (reply, answer) = Reply::channel(PauseAnswer::Stopped);
        self.capture.has_sent(Command::Pause(reply));
        wait_for_answer(&answer, None, &|| false)
    }

    #[must_use]
    pub fn resume(&self) -> Waited<ResumeAnswer> {
        let (reply, answer) = Reply::channel(ResumeAnswer::Stopped);
        self.capture.has_sent(Command::Resume(reply));
        wait_for_answer(&answer, None, &|| false)
    }

    #[must_use]
    pub fn start_capture(
        &self,
        choice: Option<&Choice>,
        deadline: Option<Instant>,
        is_interrupted: &dyn Fn() -> bool,
    ) -> Waited<StartAnswer> {
        if let Some(choice) = choice {
            self.capture.has_sent(Command::Choose(choice.clone()));
        }
        let (reply, answer) = Reply::channel(StartAnswer::Refused(StartRefusal::Stopped));
        self.capture.has_sent(Command::Start(reply));
        wait_for_answer(&answer, deadline, is_interrupted)
    }

    #[must_use]
    pub fn capture<T>(&self, read: impl FnOnce(&Capturing) -> T) -> T {
        self.capture.read(read)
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
        devices::merge(reading, captured)
    }

    #[must_use]
    pub fn wait_capture<T>(
        &self,
        deadline: Option<Instant>,
        is_interrupted: &dyn Fn() -> bool,
        look: impl Fn(&Capturing) -> Option<T>,
    ) -> Waited<T> {
        wait_until(&self.changes, &self.capture, deadline, is_interrupted, look)
    }

    #[must_use]
    pub fn has_seen_feeds(&self, sent: u64) -> bool {
        self.session.as_ref().is_none_or(|session| {
            session
                .read(Session::feeds_seen)
                .saturating_add(session.left_behind())
                >= sent
        })
    }

    #[must_use]
    pub fn look_up(
        &self,
        address: IpAddr,
        deadline: Option<Instant>,
        is_interrupted: &dyn Fn() -> bool,
    ) -> Waited<LookUpAnswer> {
        let (reply, answer) = Reply::channel(LookUpAnswer::Refused(LookUpRefusal::Stopped));
        self.lookups
            .has_sent(lookups::Command::LookUp(address, reply));
        wait_for_answer(&answer, deadline, is_interrupted)
    }

    #[must_use]
    pub fn lookups<T>(&self, read: impl FnOnce(&Lookups) -> T) -> T {
        self.lookups.read(read)
    }

    #[must_use]
    pub fn line<T>(&self, read: impl FnOnce(&LineState) -> T) -> T {
        self.line.read(read)
    }

    #[must_use]
    pub fn line_target(&self) -> IpAddr {
        self.storage.read(Stored::line_target)
    }

    #[must_use]
    pub fn wait_line<T>(
        &self,
        deadline: Option<Instant>,
        is_interrupted: &dyn Fn() -> bool,
        look: impl Fn(&LineState) -> Option<T>,
    ) -> Waited<T> {
        wait_until(&self.changes, &self.line, deadline, is_interrupted, look)
    }

    #[must_use]
    pub fn wait_lookups<T>(
        &self,
        deadline: Option<Instant>,
        is_interrupted: &dyn Fn() -> bool,
        look: impl Fn(&Lookups) -> Option<T>,
    ) -> Waited<T> {
        wait_until(&self.changes, &self.lookups, deadline, is_interrupted, look)
    }

    #[must_use]
    pub fn try_list(
        &self,
        key: &str,
        from: &HttpsAddress,
        deadline: Option<Instant>,
        is_interrupted: &dyn Fn() -> bool,
    ) -> Waited<TrialAnswer> {
        let (reply, answer) = Reply::channel(TrialAnswer::Stopped);
        self.lists.has_sent(crate::lists::Command::Try {
            key: key.to_owned(),
            from: from.clone(),
            reply,
        });
        wait_for_answer(&answer, deadline, is_interrupted)
    }

    #[must_use]
    pub fn lists<T>(&self, read: impl FnOnce(&Lists) -> T) -> T {
        self.lists.read(read)
    }

    #[must_use]
    pub fn wait_lists<T>(
        &self,
        deadline: Option<Instant>,
        is_interrupted: &dyn Fn() -> bool,
        look: impl Fn(&Lists) -> Option<T>,
    ) -> Waited<T> {
        wait_until(&self.changes, &self.lists, deadline, is_interrupted, look)
    }

    #[must_use]
    pub fn choice(&self) -> Choice {
        self.storage.read(|stored| stored.choice().clone())
    }

    pub fn history(&self, query: Query) -> Result<Vec<PeerHistory>, Problem> {
        ask(&self.storage, |reply| StorageCommand::History(query, reply))
    }

    pub fn notes(&self, peer: IpAddr) -> Result<PeerNotes, Problem> {
        let (notes, unavailable) = self
            .storage
            .read(|stored| (stored.notes(peer), stored.notebook_problem.clone()));
        match unavailable {
            Some(problem) => Err(problem),
            None => Ok(notes),
        }
    }

    #[must_use]
    pub fn device_choice(&self) -> DeviceChoice {
        self.storage.read(Stored::device_choice)
    }

    #[must_use]
    pub fn is_lists_running(&self) -> bool {
        self.lists.is_running()
    }

    pub fn rules(&self) -> Result<Vec<Rule>, Problem> {
        let (problem, rules) = self.storage.read(|stored| {
            (
                stored.notebook_problem.clone(),
                stored.rules.rules().to_vec(),
            )
        });
        match problem {
            Some(problem) => Err(problem),
            None => Ok(rules),
        }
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

    pub(crate) fn changes_handle(&self) -> &Changes {
        &self.changes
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

    pub(crate) fn session_handle(&self) -> Option<&Handle<SessionService>> {
        self.session.as_ref()
    }

    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn capture_commands(&self) -> Commands<CaptureService> {
        self.capture.commands()
    }

    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn storage_commands(&self) -> Commands<StorageService> {
        self.storage.commands()
    }

    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn lists_commands(&self) -> Commands<ListsService> {
        self.lists.commands()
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

fn wait_for_answer<T>(
    answers: &Receiver<T>,
    deadline: Option<Instant>,
    is_interrupted: &dyn Fn() -> bool,
) -> Waited<T> {
    loop {
        if is_interrupted() {
            return Waited::Interrupted;
        }
        let wait = deadline.map_or(STATISTICS_INTERVAL, |deadline| {
            deadline
                .saturating_duration_since(Instant::now())
                .min(STATISTICS_INTERVAL)
        });
        match answers.recv_timeout(wait) {
            Ok(answer) => break Waited::Ready(answer),
            Err(RecvTimeoutError::Timeout) => {
                if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                    break Waited::Late;
                }
            }
            Err(RecvTimeoutError::Disconnected) => break Waited::Stopped(None),
        }
    }
}

fn wait_until<S: Service, T>(
    changes: &Changes,
    service: &Handle<S>,
    deadline: Option<Instant>,
    is_interrupted: &dyn Fn() -> bool,
    look: impl Fn(&S::State) -> Option<T>,
) -> Waited<T> {
    if is_interrupted() {
        return Waited::Interrupted;
    }
    if !service.is_running() {
        return Waited::Stopped(service.died());
    }
    loop {
        if let Some(found) = service.read(&look) {
            return Waited::Ready(found);
        }
        if !service.is_running() {
            return Waited::Stopped(service.died());
        }
        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            return Waited::Late;
        }
        let wait = deadline.map_or(STATISTICS_INTERVAL, |deadline| {
            deadline
                .saturating_duration_since(Instant::now())
                .min(STATISTICS_INTERVAL)
        });
        changes.wait(wait);
        if is_interrupted() {
            return Waited::Interrupted;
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
        let (notes, unavailable) = self
            .storage
            .read(|stored| (stored.notes(peer), stored.notebook_problem.clone()));
        match unavailable {
            Some(problem) => Err(problem),
            None => Ok(notes),
        }
    }

    pub fn export(&self) -> Result<NotebookFile, Problem> {
        let (file, unavailable) = self
            .storage
            .read(|stored| (stored.export(), stored.notebook_problem.clone()));
        match unavailable {
            Some(problem) => Err(problem),
            None => Ok(file),
        }
    }

    pub fn import(&self, file: NotebookFile, is_replace: bool) -> Result<ImportReport, Problem> {
        ask(&self.storage, |reply| StorageCommand::Import {
            file,
            is_replace,
            reply,
        })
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
    use std::sync::{Arc, Mutex, PoisonError, mpsc};
    use std::thread;
    use std::time::{Duration, Instant};

    use super::{Sniffer, StopError, StorageOnly, Wiring, stop_error, wait_for_answer};
    use crate::adapter::{AdapterId, CaptureAdapter, Choice, Origin};
    use crate::block::AddressBlock;
    use crate::capture::{CaptureEvent, STATISTICS_INTERVAL};
    use crate::capturing::{
        CaptureService, CaptureState, Capturing, Command, PauseAnswer, PauseReason, ResumeAnswer,
        StartAnswer,
    };
    use crate::connectivity::Reach;
    use crate::datagram::Datagram;
    use crate::devices::{Hotspot, NeighbourRow, NeighbourState, Neighbours, Reading};
    use crate::folders::Folders;
    use crate::hiding::{Outcome, RuleId, Target};
    use crate::http::Exchange;
    use crate::line::Pinger;
    use crate::lists::Lists;
    use crate::lists::ip_types::{Classification, IpType, Matched, Typing};
    use crate::lists::tests::Computer;
    use crate::lookups::Command as LookupCommand;
    use crate::lookups::service::tests::{Fake, addresses, names};
    use crate::lookups::{LookUpAnswer, LookUpRefusal, Lookup};
    use crate::message::Message;
    use crate::network::Network;
    use crate::peers::Traffic;
    use crate::service::Sink;
    use crate::service::{Cause, Changes, StartError, StartFailure, Step, Stopped, Waited, start};
    use crate::session::{EveryAddressUnlisted, Numbers};
    use crate::special::Registry;
    use crate::storage::tests::refuse_joins;
    use crate::storage::{Command as StorageCommand, Edit, NonEmptyText, Problem, ask};
    use crate::test_support::Scratch;
    use crate::test_support::{GOOGLE, Opening, TestCapture, TestEngine};
    use crate::test_support::{PATIENCE, settle_within, until};
    use crate::watching::DeviceChoice;

    const CLOUDFLARE: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);

    fn datagram(remote: Ipv4Addr) -> Datagram {
        Datagram::sample(remote.into())
    }

    fn has_found_hostname(sniffer: &Sniffer, hostname: &str) -> bool {
        let found = crate::lookups::ResolvedHostname::Verified(hostname.to_owned());
        until(&sniffer.changes, Duration::from_secs(10), || {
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

    #[derive(Clone)]
    struct Watching {
        computer: Computer,
        sinks: Arc<Mutex<Vec<Sink<Reach>>>>,
    }

    impl Watching {
        fn new(computer: &Computer) -> Self {
            Self {
                computer: computer.clone(),
                sinks: Arc::default(),
            }
        }

        fn count(&self) -> usize {
            self.sinks
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .len()
        }

        fn has_rung(&self, reach: Reach) -> bool {
            self.sinks
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .iter()
                .all(|sink| sink.has_delivered(reach))
        }
    }

    impl Network for Watching {
        fn exchange(&self) -> Result<Box<dyn Exchange>, String> {
            self.computer.exchange()
        }

        fn watch_reach(&self, changes: Sink<Reach>) -> Option<Box<dyn Send>> {
            self.sinks
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(changes.clone());
            self.computer.watch_reach(changes)
        }
    }

    #[derive(Clone)]
    struct OneList(Computer);

    impl Network for OneList {
        fn exchange(&self) -> Result<Box<dyn Exchange>, String> {
            self.0
                .exchange()
                .map(|inner| -> Box<dyn Exchange> { Box::new(OnlyCloudflare(inner)) })
        }

        fn watch_reach(&self, changes: Sink<Reach>) -> Option<Box<dyn Send>> {
            self.0.watch_reach(changes)
        }
    }

    struct OnlyCloudflare(Box<dyn Exchange>);

    impl Exchange for OnlyCloudflare {
        fn exchange(
            &mut self,
            outgoing: &crate::http::Outgoing<'_>,
        ) -> Result<crate::http::Incoming<'_>, String> {
            if outgoing.address().text().contains("ips-v4") {
                self.0.exchange(outgoing)
            } else {
                Err("this test downloads only the Cloudflare list".to_owned())
            }
        }
    }

    #[test]
    fn a_stop_reports_a_failed_save_before_a_running_thread_before_a_stopped_service() {
        fn problem() -> crate::storage::Problem {
            crate::storage::Problem::Failed(crate::storage::ProblemFailure::Refused(
                crate::message::Message::new("disk I/O error"),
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
        assert_eq!(wait_for_answer(&answers, None, &|| false), Waited::Ready(7));

        let (sender, answers) = mpsc::channel::<u32>();
        drop(sender);
        assert_eq!(
            wait_for_answer(&answers, None, &|| false),
            Waited::Stopped(None)
        );

        let (_sender, answers) = mpsc::channel::<u32>();
        assert_eq!(
            wait_for_answer(&answers, Some(Instant::now()), &|| false),
            Waited::Late
        );

        let (_sender, answers) = mpsc::channel::<u32>();
        assert_eq!(
            wait_for_answer(&answers, None, &|| true),
            Waited::Interrupted
        );
    }

    #[test]
    fn a_wait_for_an_answer_keeps_waiting_until_its_deadline() {
        let (sender, answers) = mpsc::channel();
        let deadline = Some(Instant::now() + STATISTICS_INTERVAL * 2);
        let answering = thread::spawn(move || {
            thread::sleep(STATISTICS_INTERVAL + STATISTICS_INTERVAL / 10);
            let _ = sender.send(7);
        });
        assert_eq!(
            wait_for_answer(&answers, deadline, &|| false),
            Waited::Ready(7)
        );
        let _ = answering.join();
    }

    #[test]
    fn a_wait_stops_when_the_caller_is_interrupted_after_it_began() {
        let sniffer = TestEngine::new(Arc::new(Computer::offline()))
            .capturing(one_pc())
            .build()
            .expect("the services start");
        sniffer.doorbell().ring();
        let calls = AtomicUsize::new(0);
        let is_interrupted = || calls.fetch_add(1, Ordering::Relaxed) > 0;
        assert_eq!(
            sniffer.wait_capture(None, &is_interrupted, |_| None::<()>),
            Waited::Interrupted
        );
        assert!(sniffer.stop().is_ok());
    }

    fn engine_with_a_quiet_doorbell() -> Sniffer {
        let mut sniffer = TestEngine::new(Arc::new(Computer::offline()))
            .capturing(one_pc())
            .build()
            .expect("the services start");
        sniffer.changes = Changes::default();
        sniffer
    }

    #[test]
    fn a_wait_gives_up_at_its_deadline_before_the_next_tick() {
        let sniffer = engine_with_a_quiet_doorbell();
        let deadline = Instant::now() + Duration::from_millis(50);
        let started = Instant::now();
        assert_eq!(
            sniffer.wait_capture(Some(deadline), &|| false, |_| None::<()>),
            Waited::Late
        );
        let waited = started.elapsed();
        assert!(waited >= Duration::from_millis(50), "{waited:?}");
        assert!(waited < STATISTICS_INTERVAL / 2, "{waited:?}");
        assert!(sniffer.stop().is_ok());
    }

    #[test]
    fn a_wait_looks_before_it_waits_for_a_ring() {
        let sniffer = engine_with_a_quiet_doorbell();
        let started = Instant::now();
        assert_eq!(
            sniffer.wait_capture(
                Some(Instant::now() + STATISTICS_INTERVAL),
                &|| false,
                |_| Some(7)
            ),
            Waited::Ready(7)
        );
        let waited = started.elapsed();
        assert!(waited < STATISTICS_INTERVAL / 2, "{waited:?}");
        assert!(sniffer.stop().is_ok());
    }

    #[test]
    fn starts_every_service_on_the_shared_doorbell() {
        let computer = Computer::offline();
        let sniffer = TestEngine::new(Arc::new(computer))
            .capturing(two_pcs())
            .build()
            .expect("the services start");
        assert!(settle_within(
            &sniffer.changes,
            &sniffer.capture,
            Duration::from_secs(1),
            |capturing| capturing.npcap().is_some()
        ));
        assert!(sniffer.capture.has_sent(Command::start()));
        assert!(settle_within(
            &sniffer.changes,
            &sniffer.capture,
            Duration::from_secs(1),
            |capturing| matches!(capturing.state(), CaptureState::Capturing { .. })
        ));
        assert!(until(&sniffer.changes, Duration::from_secs(1), || {
            sniffer.lookups.read(|lookups| {
                [GOOGLE, CLOUDFLARE].into_iter().all(|address| {
                    lookups
                        .answers(address)
                        .is_some_and(|answers| answers.hostname == Lookup::Offline)
                })
            })
        }));
        assert!(until(&sniffer.changes, Duration::from_secs(10), || sniffer
            .lists
            .read(Lists::is_idle)));
    }

    #[test]
    fn counts_the_feeds_it_sends_and_waits_for_the_session_to_see_them() {
        let numbers =
            Numbers::read(crate::session::numbers::tests::REPORT).expect("the report reads");
        let sniffer = TestEngine::new(Arc::new(Computer::offline()))
            .capturing(one_pc())
            .with_session(numbers, EveryAddressUnlisted)
            .build()
            .expect("the services start");
        assert!(matches!(
            sniffer.start_capture(None, None, &|| false),
            Waited::Ready(StartAnswer::Started(_))
        ));
        assert!(until(&sniffer.changes, PATIENCE, || sniffer
            .capture
            .read(|capturing| capturing.peers().count() == 1)));
        let sent = sniffer.capture(Capturing::feeds_sent);
        assert_eq!(sent, 2);
        assert!(until(&sniffer.changes, PATIENCE, || sniffer.has_seen_feeds(sent)));
        assert!(!sniffer.has_seen_feeds(sent + 1));
        assert!(sniffer.stop().is_ok());
    }

    #[test]
    fn pauses_and_resumes_the_capture_through_the_sniffer() {
        let computer = Computer::offline();
        let sniffer = TestEngine::new(Arc::new(computer))
            .capturing(one_pc())
            .build()
            .expect("the services start");
        assert!(settle_within(
            &sniffer.changes,
            &sniffer.capture,
            Duration::from_secs(1),
            |capturing| capturing.npcap().is_some()
        ));
        assert!(sniffer.capture.has_sent(Command::start()));
        assert!(until(&sniffer.changes, Duration::from_secs(1), || sniffer
            .capture
            .read(|capturing| matches!(
                capturing.state(),
                CaptureState::Capturing { .. }
            ))));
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
        assert!(until(&sniffer.changes, Duration::from_secs(1), || sniffer
            .capture
            .read(|capturing| matches!(
                capturing.state(),
                CaptureState::Capturing { .. }
            ))));
        assert!(sniffer.stop().is_ok());
    }

    #[test]
    fn says_which_service_died_first_and_why() {
        let computer = Computer::offline();
        let sniffer = TestEngine::new(Arc::new(computer))
            .capturing(panicking_pc())
            .build()
            .expect("the services start");
        assert!(settle_within(
            &sniffer.changes,
            &sniffer.capture,
            Duration::from_secs(1),
            |capturing| capturing.npcap().is_some()
        ));
        assert!(sniffer.capture.has_sent(Command::start()));
        assert!(until(&sniffer.changes, Duration::from_secs(1), || {
            sniffer.died().is_some()
        }));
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
        let computer = Computer::offline();
        let sniffer = TestEngine::new(Arc::new(computer))
            .capturing(one_pc())
            .build()
            .expect("the services start");
        assert!(settle_within(
            &sniffer.changes,
            &sniffer.capture,
            Duration::from_secs(1),
            |capturing| capturing.npcap().is_some()
        ));
        assert!(sniffer.capture.has_sent(Command::start()));
        assert!(until(&sniffer.changes, Duration::from_secs(1), || {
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
        assert!(row.hidden_by.is_none());
        assert!(!sightings.is_measured);
        assert!(matches!(
            sightings.problems.first(),
            Some(crate::storage::Problem::NoFolders(_))
        ));
        assert!(sniffer.stop().is_ok());
    }

    #[test]
    fn sightings_of_names_the_addresses_it_is_given_without_the_capture() {
        let sniffer = TestEngine::new(Arc::new(Computer::offline()))
            .capturing(one_pc())
            .build()
            .expect("the services start");
        let sightings = sniffer.sightings_of(&[IpAddr::V4(GOOGLE)]);
        assert_eq!(sightings.rows.len(), 1);
        assert_eq!(sightings.rows[0].address, GOOGLE);
        assert!(sightings.rows[0].traffic.is_none());
        assert!(sightings.devices.is_empty());
        assert!(sniffer.stop().is_ok());
    }

    #[test]
    fn reads_a_saved_device_choice_and_sends_a_new_one_to_the_capture() {
        let scratch = Scratch::new();
        let saved = DeviceChoice::Device([0x28, 0x6f, 0xb9, 0x01, 0x02, 0x03]);
        let storage = StorageOnly::open(Ok(scratch.folders())).expect("the storage starts");
        assert_eq!(storage.edit(Edit::ChooseDevice(saved)), Ok(()));
        assert!(storage.stop().is_ok());
        let sniffer = TestEngine::new(Arc::new(Computer::offline()))
            .capturing(one_pc())
            .with_folders(Ok(scratch.folders()))
            .build()
            .expect("the services start");
        assert_eq!(sniffer.device_choice(), saved);
        assert!(until(&sniffer.changes, Duration::from_secs(1), || {
            sniffer
                .capture
                .read(|capturing| capturing.device_choice() == saved)
        }));
        let chosen = DeviceChoice::Device([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
        assert!(sniffer.choose_device(chosen));
        assert!(until(&sniffer.changes, Duration::from_secs(1), || {
            sniffer
                .capture
                .read(|capturing| capturing.device_choice() == chosen)
        }));
        assert!(sniffer.stop().is_ok());
    }

    #[test]
    fn reads_a_saved_adapter_choice_and_sends_a_new_one_to_the_capture() {
        let scratch = Scratch::new();
        let saved = Choice::Chosen(AdapterId::of("{8EAF1B11-C398-4664-A300-6F4B82485CE5}"));
        let storage = StorageOnly::open(Ok(scratch.folders())).expect("the storage starts");
        assert_eq!(storage.edit(Edit::Choose(saved.clone())), Ok(()));
        assert!(storage.stop().is_ok());
        let sniffer = TestEngine::new(Arc::new(Computer::offline()))
            .capturing(one_pc())
            .with_folders(Ok(scratch.folders()))
            .build()
            .expect("the services start");
        assert!(until(&sniffer.changes, Duration::from_secs(1), || {
            sniffer
                .capture
                .read(|capturing| capturing.choice() == &saved)
        }));
        let chosen = Choice::Chosen(AdapterId::of("{A1B2C3D4-E5F6-7890-ABCD-EF1234567890}"));
        assert!(sniffer.choose(chosen.clone()));
        assert!(until(&sniffer.changes, Duration::from_secs(1), || {
            sniffer
                .capture
                .read(|capturing| capturing.choice() == &chosen)
        }));
        assert!(sniffer.stop().is_ok());
    }

    #[test]
    fn neighbours_joins_a_system_row_with_the_device_the_capture_saw() {
        let console = [0x28, 0x6f, 0xb9, 0x01, 0x02, 0x03];
        let captured_address = Ipv4Addr::new(192, 168, 18, 17);
        let table_address = Ipv4Addr::new(192, 168, 18, 18);
        let datagram = Datagram {
            hardware: Some(console),
            local: captured_address.into(),
            ..Datagram::sample(GOOGLE.into())
        };
        let sniffer = TestEngine::new(Arc::new(Computer::offline()))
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
        assert!(settle_within(
            &sniffer.changes,
            &sniffer.capture,
            Duration::from_secs(1),
            |capturing| capturing.npcap().is_some()
        ));
        assert!(sniffer.capture.has_sent(Command::start()));
        assert!(until(&sniffer.changes, Duration::from_secs(1), || {
            sniffer
                .capture
                .read(|capturing| capturing.devices().count() == 1)
        }));
        let adapter = CaptureAdapter {
            name: "\\Device\\NPF_{8EAF1B11-C398-4664-A300-6F4B82485CE5}".to_owned(),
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
        assert!(sniffer.stop().is_ok());
    }

    #[test]
    fn a_sighting_holds_a_public_ipv6_peer_without_details_of_the_ipv4_lists() {
        let scratch = Scratch::new();
        let computer = Computer::offline();
        let sniffer = TestEngine::new(Arc::new(computer))
            .capturing(two_pcs())
            .keeping(&scratch)
            .build()
            .expect("the services start");
        assert!(settle_within(
            &sniffer.changes,
            &sniffer.capture,
            Duration::from_secs(1),
            |capturing| capturing.npcap().is_some()
        ));
        assert!(sniffer.capture.has_sent(Command::start()));
        assert!(until(&sniffer.changes, Duration::from_secs(1), || {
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
        assert!(row.place.is_none());
        assert!(row.hostname.is_none());
        assert!(row.label.is_none());
        assert!(row.session.is_none());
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
        assert!(sniffer.stop().is_ok());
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
        assert!(capture.stop().is_ok());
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
        let folders = Folders::under(
            &scratch.path().join("Roaming"),
            &scratch.path().join("Local"),
        );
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
        assert!(storage.stop().is_ok());
        let again = StorageOnly::open(Ok(folders)).expect("the storage starts again");
        assert_eq!(label(&again), Some("Friend".to_owned()));
        assert!(again.stop().is_ok());
    }

    struct HeldPinger {
        started: mpsc::Sender<()>,
        gate: Mutex<mpsc::Receiver<()>>,
    }

    impl Pinger for HeldPinger {
        fn ping(&self, _target: IpAddr, _timeout: Duration) -> Option<Duration> {
            let _ = self.started.send(());
            let _ = self
                .gate
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .recv();
            None
        }
    }

    #[test]
    fn a_stop_names_a_service_thread_still_running_at_its_deadline() {
        let (started, is_started) = mpsc::channel();
        let (gate, is_open) = mpsc::channel();
        let sniffer = TestEngine::new(Arc::new(Computer::offline()))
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
        let sniffer = TestEngine::new(Arc::new(Computer::offline()))
            .capturing(one_pc())
            .keeping(&scratch)
            .build()
            .expect("the services start");
        assert!(sniffer.capture.has_sent(Command::start()));
        assert!(until(&sniffer.changes, PATIENCE, || {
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
        let watching = Watching::new(&computer);
        let sniffer = TestEngine::new(Arc::new(computer))
            .capturing(one_pc())
            .watching(watching.clone())
            .resolving(Fake::default())
            .build()
            .expect("the services start");
        assert!(until(&sniffer.changes, Duration::from_secs(1), || {
            watching.count() == 2
        }));
        let (reply, _) =
            crate::service::Reply::channel(LookUpAnswer::Refused(LookUpRefusal::Stopped));
        assert!(
            sniffer
                .lookups
                .has_sent(LookupCommand::LookUp(GOOGLE.into(), reply))
        );
        assert!(until(&sniffer.changes, Duration::from_secs(1), || {
            sniffer
                .lookups
                .read(|lookups| lookups.answers(GOOGLE).is_some())
        }));
        assert!(watching.has_rung(Reach::Offline));
        assert!(until(&sniffer.changes, Duration::from_secs(1), || {
            sniffer.lookups.read(|lookups| {
                lookups
                    .answers(GOOGLE)
                    .is_some_and(|answers| answers.hostname == Lookup::Offline)
            })
        }));
        assert!(sniffer.stop().is_ok());
    }

    #[test]
    fn downloads_the_due_lists_as_soon_as_the_network_watch_registers() {
        let scratch = Scratch::new();
        let folders = Folders::under(
            &scratch.path().join("Roaming"),
            &scratch.path().join("Local"),
        );
        let computer = Computer::new();
        let watching = Watching::new(&computer);
        let sniffer = TestEngine::new(Arc::new(computer))
            .capturing(one_pc())
            .with_folders(Ok(folders))
            .watching(watching)
            .resolving(Fake::default())
            .build()
            .expect("the services start");
        assert!(until(&sniffer.changes, Duration::from_secs(5), || sniffer
            .lists
            .read(|lists| lists.statuses().iter().any(|status| status.key
                == "cloudflare"
                && status.records == Some(4)))));
        assert!(sniffer.stop().is_ok());
    }

    #[test]
    fn keeps_every_kind_of_data_in_the_one_scratch_root_across_a_restart() {
        let scratch = Scratch::new();
        let root = scratch.path().to_path_buf();
        let folders = Folders::under(&root.join("Roaming"), &root.join("Local"));
        let computer = Computer::new();
        let fake = Fake::answering(&[
            ("8.8.8.8.in-addr.arpa", names(&["dns.google"])),
            ("dns.google", addresses(&[GOOGLE.into()])),
        ]);
        let parts = || {
            TestEngine::new(Arc::new(computer.clone()))
                .capturing(one_pc())
                .with_folders(Ok(folders.clone()))
                .watching(OneList(computer.clone()))
                .resolving(fake.clone())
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
        assert!(until(&sniffer.changes, Duration::from_secs(10), || sniffer
            .lists
            .read(Lists::is_idle)));
        assert!(sniffer.stop().is_ok());
        for file in [
            "Sniffer.sqlite",
            "History.sqlite",
            "Cache/lists/cloudflare",
            "Cache/lookups/hostname-8.8.8.8",
        ] {
            let path = root.join("Local").join("Sniffer").join(file);
            assert!(path.is_file(), "{}", path.display());
        }
        let asked = fake.asked().len();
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
        assert!(until(&again.changes, Duration::from_secs(10), || {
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
        assert_eq!(fake.asked().len(), asked);
        assert!(again.stop().is_ok());
    }
}
