mod assemble;
mod readiness;
mod waiting;

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, HashMap};
use std::io::{self, Write};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use crate::adapter::{CaptureAdapter, Choice};
use crate::alerts::{Alert, AlertKind, AlertSettings, SHORTEST_LEAVING_SILENCE, Tracker};
use crate::arp;
use crate::capture::STATISTICS_INTERVAL;
use crate::capturing::{
    Adapters, CaptureService, Capturing, Command, Handled, PauseAnswer, ResumeAnswer, Snapshot,
    StartAnswer, StartRefusal,
};
use crate::charts::{Charts, Packets, Shown, Timeline};
use crate::check::{self, Evidence, assess, in_use};
use crate::devices::{self, Device, DeviceChoice, Devices, Neighbourhood, Neighbours};
use crate::folders::{FolderError, Folders};
use crate::formats::{FormatChoices, Formats, Locale};
use crate::hiding::{
    self, HideError, Outcome, Rule, RuleBook, RuleId, SortedPeers, Target, Warning,
};
use crate::http::HttpsAddress;
use crate::line::{Monitor, Quality};
use crate::lists::{self, Lists, ListsService, Observed, Report, Sources, TrialAnswer};
use crate::local_time::{PeerTime, ZoneClock};
use crate::location::{Locations, Place};
use crate::lock::Recovered as _;
use crate::lookups::{
    self, AnswerSet, Answers, LookUpAnswer, LookUpRefusal, LookupInputs, LookupProblem,
    LookupService,
};
use crate::mirroring::Mirroring;
use crate::peers::Peers;
use crate::processes::ProcessName;
use crate::recorder::{self, Recording, RecordingError};
use crate::service::{
    self, Changes, Doorbell, FinishError, Handle, Moment, Reply, Service, StartError, Stopped,
    Waited, start,
};
use crate::session::{Numbers, Owner, Owners, Session, SessionService};
use crate::setting::{PlaceColumns, Setting, WindowWord};
use crate::sightings::{
    Listed, LookedUp, Measured, Notebook, Remembered, RowContext, SessionSighting, Sighting,
    Sightings, give_rate_factors, listings, owned_texts, sourced_maps,
};
use crate::special::Registry;
use crate::storage::{
    AddressList, Attention, Command as StorageCommand, Counts, Edit, Export, ExportFailure,
    ImportMode, ImportReport, ListName, NotebookFile, PeerHistory, PeerNotes, PeerSummary, Pending,
    Problem, SavedList, StorageService, Stored, ask, send,
};
#[cfg(any(test, feature = "testing"))]
use crate::testing::Rings;
use crate::uplink::Survey;

pub use assemble::Parts;
use assemble::{Starter, Wiring, start_capturing};
use waiting::wait_for_answer;

#[cfg(any(test, feature = "testing"))]
pub use readiness::waiting_for;
pub use readiness::{CAPTURE_PATIENCE, Need, Readiness, Why};
use readiness::{Check, Wait, Waiting, check_of, ended, has_caught_up, is_looked_up, met};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answered {
    pub answers: Answers,
    pub place: Option<Place>,
    pub problem: Option<LookupProblem>,
    pub owner: Owner,
}

#[derive(Debug)]
pub struct Sniffer {
    changes: Changes,
    capture: Handle<CaptureService>,
    storage: Handle<StorageService>,
    lookups: Handle<LookupService>,
    lists: Handle<ListsService>,
    line: Handle<Monitor>,
    session: Option<Handle<SessionService>>,
    neighbours: Box<dyn Neighbours>,
    survey: Box<dyn Survey>,
    owners: Arc<dyn Owners>,
    zones: Box<dyn ZoneClock>,
    formats: Formats,
    alerts: Mutex<Tracker>,
    remembered: Mutex<Remembered>,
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
        create: impl FnOnce(&str) -> io::Result<Box<dyn Write + Send>>,
    ) -> Result<Recording, RecordingError> {
        recorder::start(&self.capture, &self.changes, path, create)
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
    pub fn has_changed_within(&self, longest: Duration) -> bool {
        self.changes.has_changed_within(longest)
    }

    #[must_use]
    pub fn now(&self) -> Moment {
        self.changes.now()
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
        self.wait_for(PauseAnswer::Stopped, Command::Pause)
    }

    #[must_use]
    pub fn resume(&self) -> Waited<ResumeAnswer> {
        self.wait_for(ResumeAnswer::Stopped, Command::Resume)
    }

    #[must_use]
    pub fn stop_capture(&self) -> bool {
        self.capture.has_sent(Command::Stop)
    }

    fn wait_for<Answer>(
        &self,
        lost: Answer,
        command: impl FnOnce(Reply<Answer>) -> Command,
    ) -> Waited<Answer>
    where
        Answer: Send + 'static,
    {
        let (reply, answer) = Reply::channel(lost);
        self.capture.has_sent(command(reply));
        wait_for_answer(&answer, &self.changes.clock(), None, &|| false)
    }

    #[must_use]
    pub fn capture(&self) -> Snapshot {
        self.capture.read(Capturing::snapshot)
    }

    #[must_use]
    pub fn charts(&self) -> Charts {
        let now = self.now().instant;
        Charts {
            packets: self.capture.read(|capturing| capturing.packet_seconds(now)),
            players: self
                .session
                .as_ref()
                .map(|handle| handle.read(|session| session.player_seconds(now))),
        }
    }

    #[must_use]
    pub fn peer_seconds(&self, address: IpAddr) -> Option<Timeline<Packets>> {
        self.capture.read(|capturing| {
            capturing
                .peers()
                .get(address)
                .map(|peer| peer.seconds.kept())
        })
    }

    #[must_use]
    pub fn busiest_received(&self, rows: &[(IpAddr, Shown)], seconds: usize) -> u32 {
        self.capture.read(|capturing| {
            let peers = capturing.peers();
            rows.iter()
                .filter_map(|&(address, shown)| {
                    peers
                        .get(address)
                        .map(|peer| peer.seconds.busiest_received(shown, seconds))
                })
                .max()
                .unwrap_or_default()
        })
    }

    #[must_use]
    pub fn peer_count(&self) -> usize {
        self.capture.read(|capturing| capturing.peers().count())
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
            place: self.lists.read(|lists| lists.locations().place(address)),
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
    pub fn columns(&self) -> PlaceColumns {
        self.storage.read(Stored::columns)
    }

    #[must_use]
    pub fn is_loading_cities(&self) -> bool {
        self.lists.read(Lists::is_loading_cities)
    }

    #[must_use]
    pub fn line(&self) -> Quality {
        self.line.read(Quality::clone)
    }

    #[must_use]
    pub fn formats(&self) -> Formats {
        self.formats.with(self.storage.read(Stored::format_choices))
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

    pub fn everyone(&self) -> Pending<Vec<PeerSummary>> {
        send(&self.storage, StorageCommand::Everyone)
    }

    pub fn history(&self, peer: IpAddr) -> Result<Option<PeerHistory>, Problem> {
        ask(&self.storage, |reply| StorageCommand::History(peer, reply))
    }

    pub fn sessions_before(&self, peer: IpAddr) -> Result<u64, Problem> {
        ask(&self.storage, |reply| {
            StorageCommand::SessionsBefore(peer, reply)
        })
    }

    pub fn notes(&self, peer: IpAddr) -> Result<PeerNotes, Problem> {
        self.storage.read(|stored| stored.notes(peer))
    }

    pub fn notebook_file(&self) -> Result<NotebookFile, Problem> {
        self.storage.read(Stored::file)
    }

    pub fn saved_lists(&self) -> Result<Vec<SavedList>, Problem> {
        self.storage.read(Stored::saved_lists)
    }

    pub fn list_attention(&self) -> Result<BTreeMap<String, Attention>, Problem> {
        self.storage.read(Stored::list_attention)
    }

    pub fn edit(&self, edit: Edit) -> Pending<()> {
        send(&self.storage, |reply| StorageCommand::Edit(edit, reply))
    }

    pub fn edit_together(&self, edits: Vec<Edit>) -> Pending<()> {
        send(&self.storage, |reply| {
            StorageCommand::EditTogether(edits, reply)
        })
    }

    pub fn undo(&self) -> Pending<()> {
        send(&self.storage, StorageCommand::Undo)
    }

    pub fn check_import(
        &self,
        file: &NotebookFile,
        mode: ImportMode,
    ) -> Result<ImportReport, Problem> {
        self.storage.read(|stored| stored.check_import(file, mode))
    }

    pub fn import(&self, file: NotebookFile, mode: ImportMode) -> Pending<ImportReport> {
        send(&self.storage, |reply| StorageCommand::Import {
            file,
            mode,
            reply,
        })
    }

    pub fn export(&self) -> Result<Export, ExportFailure> {
        let file = self
            .storage
            .read(Stored::file)
            .map_err(ExportFailure::Notebook)?;
        file.export().map_err(ExportFailure::Refused)
    }

    #[must_use]
    pub fn mirroring(&self) -> Mirroring {
        self.storage.read(Stored::mirroring)
    }

    #[must_use]
    pub fn device_choice(&self) -> DeviceChoice {
        self.storage.read(Stored::device_choice)
    }

    #[must_use]
    pub fn is_lookups_enabled(&self) -> bool {
        self.storage.read(Stored::is_lookups_enabled)
    }

    #[must_use]
    pub fn alert_settings(&self) -> AlertSettings {
        self.storage.read(Stored::alerts)
    }

    #[must_use]
    pub fn window_choices(&self) -> BTreeMap<WindowWord, WindowWord> {
        self.storage.read(Stored::window_choices)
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

    #[must_use]
    pub fn warnings(&self, targets: &[Target]) -> Vec<Warning> {
        let locations = self.lists.read(Lists::locations);
        hiding::warnings(targets, &locations)
    }

    pub fn turn_rule_off(&self, id: RuleId) -> Result<(), Problem> {
        ask(&self.storage, |reply| {
            StorageCommand::TurnRuleOff(id, reply)
        })
    }

    pub fn remove_rule(&self, id: RuleId) -> Result<(), Problem> {
        ask(&self.storage, |reply| StorageCommand::RemoveRule(id, reply))
    }

    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn capture_handle(&self) -> &Handle<CaptureService> {
        &self.capture
    }

    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn storage_handle(&self) -> &Handle<StorageService> {
        &self.storage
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
        stop_error(
            storage.read(|stored| stored.final_save_problem.clone()),
            outcomes,
        )
    }

    #[must_use]
    pub fn alerts(&self, sightings: &Sightings) -> Vec<Alert> {
        let settings = self.storage.read(Stored::alerts);
        if !settings.has_any() {
            return Vec::new();
        }
        let mut tracker = self.alerts.lock().recovered();
        let mut alerts = self.peer_alerts(&mut tracker, settings, &sightings.rows);
        if settings.is_enabled(AlertKind::NewDevice) {
            alerts.extend(self.device_alerts(&mut tracker));
        }
        if settings.is_enabled(AlertKind::LineLoss) {
            alerts.extend(self.line_alerts(&mut tracker));
        }
        alerts
    }

    fn peer_alerts(
        &self,
        tracker: &mut Tracker,
        settings: AlertSettings,
        rows: &[Sighting],
    ) -> Vec<Alert> {
        let is_new = settings.is_enabled(AlertKind::NewPeer);
        let is_listed = settings.is_enabled(AlertKind::ListedPeer);
        let mut alerts = Vec::new();
        if is_new || is_listed {
            for address in tracker.new_peers(rows) {
                if is_new {
                    alerts.push(Alert::NewPeer { address });
                }
                if is_listed {
                    alerts.extend(
                        self.lists_of(address)
                            .map(|lists| Alert::ListedPeer { address, lists }),
                    );
                }
            }
        }
        if settings.is_enabled(AlertKind::ListedRejoin) {
            for address in tracker.rejoined(rows) {
                alerts.extend(self.rejoin_alert(address));
            }
        }
        alerts
    }

    fn lists_of(&self, address: IpAddr) -> Option<Vec<String>> {
        let lists = self.storage.read(|stored| stored.lists.unmuted_of(address));
        if lists.is_empty() {
            return None;
        }
        Some(lists.into_iter().collect())
    }

    fn rejoin_alert(&self, address: IpAddr) -> Option<Alert> {
        let away = self
            .session
            .as_ref()?
            .read(|model| model.peer(address)?.away())
            .filter(|away| *away >= SHORTEST_LEAVING_SILENCE)?;
        let lists = self.lists_of(address)?;
        Some(Alert::ListedRejoin {
            address,
            lists,
            away,
        })
    }

    fn device_alerts(&self, tracker: &mut Tracker) -> Vec<Alert> {
        let adapter = self.capture.read(|capturing| {
            capturing
                .state()
                .run()
                .map(|run| run.adapter.clone())
                .filter(|adapter| !adapter.origin.is_this_computer())
        });
        let Some(present_adapter) = adapter else {
            return Vec::new();
        };
        let neighbourhood = self.neighbours(&present_adapter);
        tracker
            .new_devices(&neighbourhood)
            .into_iter()
            .map(|neighbour| Alert::NewDevice {
                hardware: neighbour.hardware,
                addresses: neighbour.addresses.clone(),
                maker: neighbour.maker.as_ref().map(|maker| maker.value.clone()),
            })
            .collect()
    }

    fn line_alerts(&self, tracker: &mut Tracker) -> Vec<Alert> {
        self.line.read(|line| {
            tracker
                .line_losses(line)
                .into_iter()
                .map(|at| Alert::LineLoss {
                    target: line.target,
                    at,
                    lost: line.lost,
                    sent: line.sent,
                })
                .collect()
        })
    }

    #[must_use]
    pub fn check(&self) -> check::Check {
        let capture = self.capture();
        let neighbourhood = in_use(&capture)
            .filter(|adapter| !adapter.origin.is_this_computer())
            .map(|adapter| self.neighbours(adapter));
        let sightings = capture.state.run().map(|_| self.sightings());
        let adapters = self.adapters();
        assess(&Evidence {
            capture,
            adapters,
            neighbourhood,
            sightings,
            uplink: self.survey.read(),
        })
    }

    #[must_use]
    pub fn sightings(&self) -> Sightings {
        let book = self.storage.read(|stored| stored.rules.clone());
        let (peers, devices) = self
            .capture
            .read(|capturing| (capturing.peers().clone(), capturing.devices().clone()));
        let addresses: Vec<IpAddr> = peers.iter().map(|peer| peer.address).collect();
        self.join(&book, &addresses, &peers, &devices)
    }

    #[must_use]
    pub fn sightings_of(&self, addresses: &[IpAddr]) -> Sightings {
        self.join(
            &RuleBook::default(),
            addresses,
            &Peers::default(),
            &Devices::default(),
        )
    }

    #[must_use]
    pub fn table_time(&self) -> SystemTime {
        self.capture
            .read(Capturing::paused_at)
            .unwrap_or_else(|| self.now().wall)
    }

    fn join(
        &self,
        book: &RuleBook,
        addresses: &[IpAddr],
        peers: &Peers,
        devices: &Devices,
    ) -> Sightings {
        let LookedUp {
            answers,
            hostnames,
            registrations,
        } = self.answered(addresses);
        let Listed {
            observed: mut observed_peers,
            located,
            devices: listed_devices,
        } = self.listed(addresses, &answers, devices);
        located.fill(&mut observed_peers, peers);
        let Notebook {
            labels,
            notes,
            problems,
        } = self.notebook(addresses);
        let session = self.sessions(addresses);
        let measured = self.session.as_ref().map(|handle| Measured {
            lobby: handle.read(Session::lobby),
        });
        let mut context = RowContext {
            located,
            hostnames,
            registrations,
            labels,
            notes,
            session,
            peers,
        };
        let rows = self.rows(book, observed_peers, &mut context);
        Sightings {
            rows,
            devices: listed_devices,
            measured,
            problems,
        }
    }

    fn rows(
        &self,
        book: &RuleBook,
        observed_peers: Vec<Observed>,
        context: &mut RowContext<'_>,
    ) -> Vec<Sighting> {
        let SortedPeers { shown, hidden } = book.sort(observed_peers);
        let mut rows: Vec<Sighting> = shown
            .into_iter()
            .map(|observed| (observed, None))
            .chain(
                hidden
                    .into_iter()
                    .map(|(observed, rule)| (observed, Some(rule))),
            )
            .map(|(observed, hidden_by)| {
                let owner = self.owner_of(observed.address);
                context.sighting(observed, hidden_by, owner)
            })
            .collect();
        give_rate_factors(&mut rows, self.table_time());
        rows
    }

    fn answered(&self, addresses: &[IpAddr]) -> LookedUp {
        self.lookups
            .read(|lookups| sourced_maps(addresses, lookups))
    }

    fn listed(&self, addresses: &[IpAddr], answered: &AnswerSet, devices: &Devices) -> Listed {
        self.lists.read_revised(|lists, revision| {
            let mut remembered = self.remembered.lock().recovered();
            listings(
                lists,
                revision,
                &mut remembered,
                addresses,
                answered,
                devices,
            )
        })
    }

    fn notebook(&self, addresses: &[IpAddr]) -> Notebook {
        self.storage.read(|stored| {
            let labels = owned_texts(addresses, |address| stored.label(address));
            let notes = owned_texts(addresses, |address| stored.note(address));
            let problems: Vec<Problem> = stored
                .notebook_problem
                .iter()
                .chain(&stored.history_problem)
                .chain(&stored.warnings)
                .cloned()
                .collect();
            Notebook {
                labels,
                notes,
                problems,
            }
        })
    }

    fn sessions(&self, addresses: &[IpAddr]) -> Option<HashMap<IpAddr, SessionSighting>> {
        self.session.as_ref().map(|handle| {
            handle.read(|model| {
                addresses
                    .iter()
                    .filter_map(|address| {
                        let member = model.peer(*address)?;
                        Some((*address, SessionSighting::of(member)))
                    })
                    .collect()
            })
        })
    }

    pub fn assemble(parts: Parts, numbers: Option<Numbers>) -> Result<Self, StartError> {
        let Parts {
            capture: capture_system,
            folders,
            network,
            lookups: lookup_system,
            lists: lists_system,
            line: line_system,
            neighbours,
            survey,
            zones,
            locale,
            owners,
            clock,
        } = parts;
        let changes = Changes::with_clock(clock).logging(&folders);
        let wiring = Arc::new(Wiring::default());
        let special = Arc::new(Registry::built_in());
        let capture = start_capturing(&changes, capture_system, Arc::clone(&special))?;
        let starter = Starter {
            changes: &changes,
            capture: &capture,
            wiring: &wiring,
        };
        let (storage, events) = starter.start_storage(folders.clone())?;
        let line = starter.start_line(storage.read(Stored::line_target), line_system)?;
        let started_lookups = starter.start_lookups(LookupInputs {
            system: lookup_system,
            network: Arc::clone(&network),
            folders: folders.clone(),
            special: Arc::clone(&special),
            is_enabled: storage.read(Stored::is_lookups_enabled),
        })?;
        let started_lists = starter.start_lists(
            Sources {
                system: lists_system,
                network,
                folders,
            },
            special,
            storage.read(Stored::columns).needs_cities(),
        )?;
        let session = numbers
            .map(|loaded| starter.start_session(loaded, Arc::clone(&owners), events))
            .transpose()?;
        Ok(Self {
            changes,
            capture,
            storage,
            lookups: started_lookups,
            lists: started_lists,
            line,
            session,
            neighbours,
            survey,
            owners,
            zones,
            formats: Formats::new(FormatChoices::default(), locale),
            alerts: Mutex::default(),
            remembered: Mutex::default(),
        })
    }

    #[must_use]
    pub fn ready(
        &self,
        needs: &[Need],
        deadline: Option<Instant>,
        is_interrupted: &dyn Fn() -> bool,
    ) -> Readiness {
        let mut ordered: Vec<&Need> = needs.iter().collect();
        ordered.sort_by_key(|need| need.rank());
        ordered
            .into_iter()
            .map(|need| {
                let _waiting = Waiting::on(need);
                self.meet(&Wait {
                    need,
                    deadline: self.bound(need, deadline),
                    is_interrupted,
                })
            })
            .find(|readiness| *readiness != Readiness::Ready)
            .unwrap_or(Readiness::Ready)
    }

    fn bound(&self, need: &Need, deadline: Option<Instant>) -> Option<Instant> {
        if !need.is_capture() {
            return deadline;
        }
        let patience = self.changes.now().instant.checked_add(CAPTURE_PATIENCE);
        match (deadline, patience) {
            (Some(present_deadline), Some(present_patience)) => {
                Some(present_deadline.min(present_patience))
            }
            (remaining_deadline, remaining_patience) => remaining_deadline.or(remaining_patience),
        }
    }

    fn meet(&self, wait: &Wait<'_>) -> Readiness {
        match wait.need {
            Need::Started(choice) => self.start(choice.as_ref(), wait),
            Need::Settled(choice) => self.until(wait, || self.settled(choice.as_ref())),
            Need::Failed => self.until(wait, || {
                check_of(&self.capture, |capturing| {
                    capturing.state().failure().is_some()
                })
            }),
            Need::Notebook => self.storage.read(Stored::readable).map_or_else(
                |problem| Readiness::Stopped(Why::Notebook(problem)),
                |()| Readiness::Ready,
            ),
            Need::Lists => self.until(wait, || check_of(&self.lists, Lists::is_loaded)),
            Need::Refreshed => self.until(wait, || check_of(&self.lists, Lists::is_idle)),
            Need::Tried { key, from } => self.try_list(key, from, wait),
            Need::Addresses(addresses) => self.look_up(addresses, wait),
        }
    }

    fn start(&self, choice: Option<&Choice>, wait: &Wait<'_>) -> Readiness {
        if let Some(present_choice) = choice {
            self.capture
                .has_sent(Command::Choose(present_choice.clone()));
        }
        self.ask(
            &self.capture,
            &StartAnswer::Refused(StartRefusal::Stopped),
            Command::Start,
            wait,
        )
        .err()
        .unwrap_or(Readiness::Ready)
    }

    fn try_list(&self, key: &str, from: &HttpsAddress, wait: &Wait<'_>) -> Readiness {
        self.ask(
            &self.lists,
            &TrialAnswer::Stopped,
            |reply| lists::Command::Try {
                key: key.to_owned(),
                from: from.clone(),
                reply,
            },
            wait,
        )
        .err()
        .unwrap_or(Readiness::Ready)
    }

    fn look_up(&self, addresses: &[IpAddr], wait: &Wait<'_>) -> Readiness {
        let mut waiting = Vec::new();
        for address in addresses {
            let answered = self.ask(
                &self.lookups,
                &LookUpAnswer::Refused(LookUpRefusal::Stopped),
                |reply| lookups::Command::LookUp(*address, reply),
                wait,
            );
            match answered {
                Ok(LookUpAnswer::Refused(LookUpRefusal::NotPublic)) => {}
                Ok(_) => waiting.push(*address),
                Err(readiness) => return readiness,
            }
        }
        self.until(wait, || {
            check_of(&self.lookups, |lookups| is_looked_up(lookups, &waiting))
        })
    }

    fn ask<S, T>(
        &self,
        service: &Handle<S>,
        lost: &T,
        command: impl FnOnce(Reply<T>) -> S::Command,
        wait: &Wait<'_>,
    ) -> Result<T, Readiness>
    where
        S: Service,
        T: Clone + PartialEq + Send + 'static,
    {
        let (reply, answer) = Reply::channel(lost.clone());
        service.has_sent(command(reply));
        match wait_for_answer(
            &answer,
            &self.changes.clock(),
            wait.deadline,
            wait.is_interrupted,
        ) {
            Waited::Ready(ready_answer) if ready_answer != *lost => Ok(ready_answer),
            Waited::Ready(_) | Waited::Stopped(_) => {
                Err(self.until(wait, || ended(service).unwrap_or(Check::Waiting)))
            }
            Waited::Late => Err(Readiness::Late(wait.need.clone())),
            Waited::Interrupted => Err(Readiness::Interrupted),
        }
    }

    fn settled(&self, choice: Option<&Choice>) -> Check {
        if let Some(stopped) = ended(&self.capture)
            .or_else(|| self.session.as_ref().and_then(ended))
            .or_else(|| ended(&self.line))
        {
            return stopped;
        }
        let Settlement {
            is_settled,
            feeds,
            runs,
        } = self.capture.read(|capturing: &Capturing| Settlement {
            is_settled: capturing.is_settled()
                && choice.is_none_or(|present_choice| capturing.choice() == present_choice),
            feeds: capturing.feeds_sent(),
            runs: capturing.runs_sent(),
        });
        let has_session_drained = self
            .session
            .as_ref()
            .is_none_or(|session| has_caught_up(session, Session::feeds_seen, feeds));
        let has_line_drained = has_caught_up(&self.line, Quality::runs_seen, runs);
        met(is_settled && has_session_drained && has_line_drained)
    }

    fn until(&self, wait: &Wait<'_>, check: impl Fn() -> Check) -> Readiness {
        loop {
            let current_check = check();
            if matches!(current_check, Check::Met) {
                return Readiness::Ready;
            }
            if (wait.is_interrupted)() {
                return Readiness::Interrupted;
            }
            if let Check::Stopped(why) = current_check {
                return Readiness::Stopped(why);
            }
            let now = self.changes.now().instant;
            if wait.deadline.is_some_and(|deadline| now >= deadline) {
                return Readiness::Late(wait.need.clone());
            }
            match wait.deadline {
                Some(deadline) => self.changes.wait(
                    deadline
                        .saturating_duration_since(now)
                        .min(STATISTICS_INTERVAL),
                ),
                None => {
                    let _ignored = self.changes.has_woken_within(STATISTICS_INTERVAL);
                }
            }
        }
    }
}

struct Settlement {
    is_settled: bool,
    feeds: u64,
    runs: u64,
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

#[cfg(test)]
impl Sniffer {
    pub(crate) fn session_handle(&self) -> Option<&Handle<SessionService>> {
        self.session.as_ref()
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

#[cfg(any(test, feature = "testing"))]
impl Rings for Sniffer {
    fn has_rung_within(&self, longest: Duration) -> bool {
        self.changes.has_woken_within(longest)
    }
}

#[derive(Debug)]
pub struct StorageOnly {
    storage: Handle<StorageService>,
}

impl StorageOnly {
    pub fn open(folders: Result<Folders, FolderError>) -> Result<Self, StartError> {
        let changes = Changes::default().logging(&folders);
        let storage = start(Stored::default(), &changes, move |publisher, _mailbox| {
            StorageService::new(publisher, folders)
        })?;
        Ok(Self { storage })
    }

    pub fn edit(&self, edit: Edit) -> Result<(), Problem> {
        ask(&self.storage, |reply| StorageCommand::Edit(edit, reply))
    }

    pub fn everyone(&self) -> Result<Vec<PeerSummary>, Problem> {
        ask(&self.storage, StorageCommand::Everyone)
    }

    pub fn history(&self, peer: IpAddr) -> Result<Option<PeerHistory>, Problem> {
        ask(&self.storage, |reply| StorageCommand::History(peer, reply))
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

    #[must_use]
    pub fn format_choices(&self) -> FormatChoices {
        self.storage.read(Stored::format_choices)
    }

    #[must_use]
    pub fn formats(&self, locale: Arc<dyn Locale>) -> Formats {
        Formats::new(self.format_choices(), locale)
    }

    pub fn export(&self) -> Result<Export, ExportFailure> {
        let file = self
            .storage
            .read(Stored::file)
            .map_err(ExportFailure::Notebook)?;
        file.export().map_err(ExportFailure::Refused)
    }

    pub fn import(&self, file: NotebookFile, mode: ImportMode) -> Result<ImportReport, Problem> {
        ask(&self.storage, |reply| StorageCommand::Import {
            file,
            mode,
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
        mode: ImportMode,
    ) -> Result<ImportReport, Problem> {
        self.storage.read(|stored| stored.check_import(file, mode))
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
        let outcome = self.storage.finish();
        stop_error(
            saved.read(|stored| stored.final_save_problem.clone()),
            vec![outcome],
        )
    }
}

#[cfg(all(test, windows))]
fn queue<S>(handle: &Handle<S>) -> Queue
where
    S: Service,
{
    Queue {
        backlog: handle.backlog(),
        left_behind: handle.left_behind(),
    }
}

fn stop_error(
    saved: Option<Problem>,
    outcomes: Vec<Result<(), FinishError>>,
) -> Result<(), StopError> {
    let still_running = outcomes.iter().find_map(|outcome| match outcome {
        Err(FinishError::StillRunning(thread)) => Some(thread.clone()),
        Ok(()) | Err(FinishError::Stopped(_)) => None,
    });
    let stopped = outcomes
        .into_iter()
        .filter_map(Result::err)
        .filter_map(|error| match error {
            FinishError::Stopped(stopped) => Some(stopped),
            FinishError::StillRunning(_) => None,
        })
        .min_by_key(|stopped| stopped.order);
    match (saved, still_running, stopped) {
        (Some(problem), _, _) => Err(StopError::Save(problem)),
        (None, Some(thread), _) => Err(StopError::StillRunning(thread)),
        (None, None, Some(present_stopped)) => Err(StopError::Service(present_stopped)),
        (None, None, None) => Ok(()),
    }
}
