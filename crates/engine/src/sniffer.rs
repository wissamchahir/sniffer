use std::net::IpAddr;
use std::sync::Mutex;
use std::time::Duration;

use crate::adapter::{CaptureAdapter, Choice};
use crate::alerts::{AlertSettings, Tracker};
use crate::analysis::NetworkOwners;
use crate::arp;
use crate::capturing::{
    Adapters, CaptureService, Capturing, Command, Handled, PauseAnswer, ResumeAnswer, Snapshot,
};
use crate::devices::{self, Device, Neighbourhood, Neighbours};
use crate::folders::{FolderError, Folders};
use crate::hiding::{self, HideError, Outcome, Rule, RuleId, Target};
use crate::line::{LineService, LineState};
use crate::lists::{Lists, ListsService, Report};
use crate::local_time::{PeerTime, ZoneClock};
use crate::location::{Locations, Place};
use crate::lookups::{Answers, LookupProblem, LookupService};
use crate::mirroring::Mirroring;
use crate::processes::ProcessName;
use crate::recorder::{Recording, RecordingError};
#[cfg(all(test, windows))]
use crate::service::Service;
use crate::service::{
    self, Changes, Doorbell, FinishError, Handle, Moment, Reply, StartError, Stopped, Waited, start,
};
use crate::session::{Owner, Owners, SessionService};
use crate::setting::Setting;
use crate::storage::{
    AddressList, Command as StorageCommand, Counts, Edit, Export, ExportFailure, ImportReport,
    ListName, NotebookFile, PeerHistory, PeerNotes, Problem, Query, StorageService, Stored, ask,
};
use crate::watching::DeviceChoice;

mod assemble;
mod readiness;
mod waiting;

#[cfg(test)]
use assemble::Wiring;
pub use assemble::{Parts, SessionParts};
use waiting::wait_for_answer;

#[cfg(any(test, feature = "test-support"))]
pub use readiness::waiting_for;
pub use readiness::{CAPTURE_PATIENCE, Need, Readiness, Why};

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

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StopError {
    Save(Problem),
    Service(Stopped),
    StillRunning(String),
}

impl Sniffer {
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
        let changes = Changes::default().logging(&folders);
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

    pub fn labels(&self) -> Result<Vec<(IpAddr, String)>, Problem> {
        self.storage.read(Stored::labels)
    }

    #[must_use]
    pub fn alert_settings(&self) -> AlertSettings {
        self.storage.read(Stored::alerts)
    }

    #[must_use]
    pub fn setting(&self, setting: Setting) -> String {
        self.storage.read(|stored| stored.setting(setting))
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
mod tests;
