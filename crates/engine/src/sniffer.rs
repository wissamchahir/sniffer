use std::collections::HashMap;
use std::io::{self, Write};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::adapter::{CaptureAdapter, Choice, Origin};
use crate::alerts::{Alert, AlertKind, AlertSettings, Tracker};
use crate::arp;
use crate::capture::STATISTICS_INTERVAL;
use crate::capturing::{
    Adapters, CaptureService, Capturing, Command, Handled, PauseAnswer, ResumeAnswer, Snapshot,
    StartAnswer, StartRefusal,
};
use crate::check::{self, Evidence, assess, in_use};
use crate::devices::{self, Device, Devices, Neighbourhood, Neighbours};
use crate::folders::{FolderError, Folders};
use crate::hiding::{self, HideError, Outcome, Rule, RuleBook, RuleId, SortedPeers, Target};
use crate::http::HttpsAddress;
use crate::line::{Monitor, Quality};
use crate::lists::details::Located;
use crate::lists::{self, Lists, ListsService, Observed, Report, TrialAnswer};
use crate::local_time::{PeerTime, ZoneClock};
use crate::location::{Locations, Place};
use crate::lock::Recovered as _;
use crate::lookups::{
    self, AnswerSet, Answers, LookUpAnswer, LookUpRefusal, LookupProblem, LookupService,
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
use crate::setting::Setting;
use crate::sightings::{
    DeviceSighting, Placings, SessionSighting, Sighting, Sightings, SourcedHostnames,
    SourcedRegistrations, TrafficSighting, classification_source, give_rate_factors, listings,
    organization_of, sourced_maps,
};
use crate::special::Registry;
use crate::storage::{
    AddressList, Command as StorageCommand, Counts, Edit, Export, ExportFailure, ImportReport,
    ListName, NotebookFile, PeerHistory, PeerNotes, PeerSummary, Problem, StorageService, Stored,
    ask,
};
use crate::test_support::Rings;
use crate::watching::DeviceChoice;

mod assemble;
mod readiness;
mod waiting;

pub use assemble::Parts;
use assemble::{
    LookupInputs, Wiring, start_capturing, start_line, start_lists, start_lookups, start_session,
    start_storage,
};
use waiting::wait_for_answer;

#[cfg(any(test, feature = "testing"))]
pub use readiness::waiting_for;
pub use readiness::{CAPTURE_PATIENCE, Need, Readiness, Why};
use readiness::{Check, Wait, Waiting, ended, has_caught_up, is_looked_up, met};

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
    owners: Arc<dyn Owners>,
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
    pub fn line(&self) -> Quality {
        self.line.read(Quality::clone)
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

    pub fn everyone(&self) -> Result<Vec<PeerSummary>, Problem> {
        ask(&self.storage, StorageCommand::Everyone)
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

    pub(crate) fn line_handle(&self) -> &Handle<Monitor> {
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
        stop_error(
            storage.read(|stored| stored.final_save_problem.clone()),
            outcomes,
        )
    }

    #[must_use]
    pub fn alerts(&self, sightings: &Sightings) -> Vec<Alert> {
        let settings = self.storage_handle().read(Stored::alerts);
        if !settings.has_any() {
            return Vec::new();
        }
        let mut tracker = self.alert_tracker().lock().recovered();
        let mut alerts = Vec::new();
        if settings.is_enabled(AlertKind::NewPeer) || settings.is_enabled(AlertKind::ListedPeer) {
            for address in tracker.new_peers(&sightings.rows) {
                if settings.is_enabled(AlertKind::NewPeer) {
                    alerts.push(Alert::NewPeer { address });
                }
                if settings.is_enabled(AlertKind::ListedPeer) {
                    let lists = self
                        .storage_handle()
                        .read(|stored| stored.lists.of(address));
                    if !lists.is_empty() {
                        alerts.push(Alert::ListedPeer {
                            address,
                            lists: lists.into_iter().collect(),
                        });
                    }
                }
            }
        }
        if settings.is_enabled(AlertKind::NewDevice) {
            alerts.extend(self.device_alerts(&mut tracker));
        }
        if settings.is_enabled(AlertKind::LineLoss) {
            alerts.extend(self.line_alerts(&mut tracker));
        }
        alerts
    }

    fn device_alerts(&self, tracker: &mut Tracker) -> Vec<Alert> {
        let adapter = self.capture_handle().read(|capturing| {
            capturing
                .state()
                .run()
                .map(|run| run.adapter.clone())
                .filter(|adapter| adapter.origin != Origin::ThisComputer)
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
        self.line_handle().read(|line| {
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
            .filter(|adapter| adapter.origin != Origin::ThisComputer)
            .map(|adapter| self.neighbours(adapter));
        let sightings = capture.state.run().map(|_| self.sightings());
        let adapters = self.adapters();
        assess(&Evidence {
            capture,
            adapters,
            neighbourhood,
            sightings,
        })
    }

    #[must_use]
    pub fn sightings(&self) -> Sightings {
        let book = self.storage_handle().read(|stored| stored.rules.clone());
        let (peers, devices) = self
            .capture_handle()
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

    fn join(
        &self,
        book: &RuleBook,
        addresses: &[IpAddr],
        peers: &Peers,
        devices: &Devices,
    ) -> Sightings {
        let (answered, hostnames, registrations) = self.answered(addresses);
        let (mut observed_peers, mut located, listed_devices) =
            self.listed(addresses, &answered, devices);
        for peer in &mut observed_peers {
            peer.country = located.country_code(peer.address);
            peer.ports = peers
                .get(peer.address)
                .map_or_else(Vec::new, |found| found.flow.remote_ports.all().collect());
        }
        let (labels, notes, problems) = self.labels_and_notes(addresses);
        let session = self.sessions(addresses);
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
                let address = observed.address;
                let Located {
                    country,
                    place,
                    network,
                    is_tunnel,
                } = located.take(address);
                let registration = registrations.get(&address);
                let hostname = hostnames.get(&address);
                let classification_source =
                    classification_source(&observed, &hostnames, &registrations);
                let (organization, organization_source) = organization_of(registration);
                Sighting {
                    address,
                    traffic: peers.get(address).map(|peer| TrafficSighting {
                        sent: peer.flow.sent,
                        received: peer.flow.received,
                        sent_rates: peer.flow.sent_rates,
                        received_rates: peer.flow.received_rates,
                        remote_ports: peer.flow.remote_ports,
                        local_ports: peer.flow.local_ports,
                        received_gaps: peer.flow.received_gaps.spread(),
                        last_packet: peer.last_packet,
                    }),
                    country_source: country
                        .as_ref()
                        .map(|present_country| present_country.source),
                    country: country.map(|present_country| present_country.value),
                    place_source: place.as_ref().map(|present_place| present_place.source),
                    place: place.map(|present_place| present_place.value),
                    network_source: network
                        .as_ref()
                        .map(|present_network| present_network.source),
                    network: network.map(|present_network| present_network.value),
                    classification: observed.classification,
                    classification_source,
                    is_tunnel,
                    owner: self.owner_of(address),
                    organization,
                    organization_source,
                    hostname: hostname.map(|present_hostname| present_hostname.value.clone()),
                    hostname_source: hostname.map(|present_hostname| present_hostname.source),
                    label: labels.get(&address).cloned(),
                    note: notes.get(&address).cloned(),
                    seen_before: None,
                    hidden_by: hidden_by.cloned(),
                    session: session
                        .as_ref()
                        .and_then(|present_session| present_session.get(&address))
                        .copied(),
                    process: peers.process(address).cloned(),
                    rate_factors: None,
                }
            })
            .collect();
        give_rate_factors(&mut rows, self.now().wall);
        Sightings {
            rows,
            devices: listed_devices,
            is_measured: session.is_some(),
            problems,
        }
    }

    fn answered(
        &self,
        addresses: &[IpAddr],
    ) -> (AnswerSet, SourcedHostnames, SourcedRegistrations) {
        self.lookups_handle()
            .read(|lookups| sourced_maps(addresses, lookups))
    }

    fn listed(
        &self,
        addresses: &[IpAddr],
        answered: &AnswerSet,
        devices: &Devices,
    ) -> (Vec<Observed>, Placings, Vec<DeviceSighting>) {
        self.lists_handle()
            .read(|lists| listings(lists, addresses, answered, devices))
    }

    fn labels_and_notes(
        &self,
        addresses: &[IpAddr],
    ) -> (
        HashMap<IpAddr, String>,
        HashMap<IpAddr, String>,
        Vec<Problem>,
    ) {
        self.storage_handle().read(|stored| {
            let labels: HashMap<IpAddr, String> = addresses
                .iter()
                .filter_map(|address| {
                    let label = stored.label(*address)?;
                    Some((*address, label.to_owned()))
                })
                .collect();
            let notes: HashMap<IpAddr, String> = addresses
                .iter()
                .filter_map(|address| {
                    let note = stored.note(*address)?;
                    Some((*address, note.to_owned()))
                })
                .collect();
            let problems: Vec<Problem> = stored
                .notebook_problem
                .iter()
                .chain(&stored.history_problem)
                .chain(&stored.warnings)
                .cloned()
                .collect();
            (labels, notes, problems)
        })
    }

    fn sessions(&self, addresses: &[IpAddr]) -> Option<HashMap<IpAddr, SessionSighting>> {
        self.session_handle().map(|handle| {
            handle.read(|model| {
                addresses
                    .iter()
                    .filter_map(|address| {
                        let peer = model.peer(*address)?;
                        let times = peer.times;
                        Some((
                            *address,
                            SessionSighting {
                                kind: peer.kind,
                                state: peer.state,
                                rejoins: u32::try_from(times.rejoins).unwrap_or(u32::MAX),
                                first_seen: times.first_seen,
                                last_seen: times.last_seen,
                                last_rejoin: times.last_rejoin,
                                stayed: times.stayed,
                            },
                        ))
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
        let started_lookups = lookups?;
        let lists = start_lists(
            &changes,
            &capture,
            lists_system,
            network,
            folders,
            Arc::clone(&special),
            &wiring,
        );
        let started_lists = lists?;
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
            lookups: started_lookups,
            lists: started_lists,
            line,
            session,
            neighbours,
            owners,
            zones,
            alerts: Mutex::default(),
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
        let patience = self
            .changes
            .clock()
            .now()
            .instant
            .checked_add(CAPTURE_PATIENCE);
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
                ended(&self.capture).unwrap_or_else(|| {
                    met(self
                        .capture
                        .read(|capturing| capturing.state().failure().is_some()))
                })
            }),
            Need::Notebook => self.storage.read(Stored::readable).map_or_else(
                |problem| Readiness::Stopped(Why::Notebook(problem)),
                |()| Readiness::Ready,
            ),
            Need::Lists => self.until(wait, || self.lists_are(Lists::is_loaded)),
            Need::Refreshed => self.until(wait, || self.lists_are(Lists::is_idle)),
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
        .map_or_else(|readiness| readiness, |_| Readiness::Ready)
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
        .map_or_else(|readiness| readiness, |_| Readiness::Ready)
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
            ended(&self.lookups).unwrap_or_else(|| {
                met(self.lookups.read(|lookups| is_looked_up(lookups, &waiting)))
            })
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
        let (is_settled, feeds, runs) = self.capture.read(|capturing: &Capturing| {
            (
                capturing.is_settled()
                    && choice.is_none_or(|present_choice| capturing.choice() == present_choice),
                capturing.feeds_sent(),
                capturing.runs_sent(),
            )
        });
        let has_session_drained = self
            .session
            .as_ref()
            .is_none_or(|session| has_caught_up(session, Session::feeds_seen, feeds));
        let has_line_drained = has_caught_up(&self.line, Quality::runs_seen, runs);
        met(is_settled && has_session_drained && has_line_drained)
    }

    fn lists_are(&self, is_ready: impl Fn(&Lists) -> bool) -> Check {
        ended(&self.lists).unwrap_or_else(|| met(self.lists.read(is_ready)))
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
            let now = self.changes.clock().now().instant;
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
fn queue<S>(handle: &Handle<S>) -> Queue
where
    S: Service,
{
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

#[cfg(any(test, feature = "testing"))]
impl Rings for Sniffer {
    fn has_rung_within(&self, longest: Duration) -> bool {
        self.changes.has_woken_within(longest)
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

#[derive(Debug)]
pub struct StorageOnly {
    storage: Handle<StorageService>,
}

impl StorageOnly {
    pub fn open(folders: Result<Folders, FolderError>) -> Result<Self, StartError> {
        let changes = Changes::default().logging(&folders);
        let storage = start(Stored::default(), &changes, move |publisher, _mailbox| {
            StorageService::new(publisher, folders)
        });
        let started_storage = storage?;
        Ok(Self {
            storage: started_storage,
        })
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
        let outcome = self.storage.finish();
        stop_error(
            saved.read(|stored| stored.final_save_problem.clone()),
            vec![outcome],
        )
    }
}

#[cfg(test)]
mod tests;
