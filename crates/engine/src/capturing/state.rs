use std::fmt;
use std::num::ParseIntError;
use std::str::FromStr;

use crate::adapter::{Adapter, CaptureAdapter, Choice, ListFailure, Origin};
use crate::arp::{self, Claim};
use crate::capture::{CaptureEnd, CaptureEvent, CaptureFailure, Statistics};
use crate::datagram::{Datagram, Syn, Unread};
use crate::devices::Devices;
use crate::log::LogEntry;
use crate::message::Message;
use crate::mirroring::Mirroring;
use crate::npcap::{Npcap, NpcapProblem};
use crate::peers::{Admission, PacketsBeforeConsoleSent, Peers, Roster};
use crate::processes::ProcessName;
use crate::recording::{Opening, RunLifecycle, RunStatistics};
use crate::service::Cause;
use crate::watching::{DeviceChoice, DeviceMatch};

use super::discovery::{Discovery, Listing, Source, StartRefusal};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Runs {
    last: u64,
    list_start: Option<RunNumber>,
}

impl Runs {
    fn next(&mut self, is_new_list: bool) -> RunNumber {
        self.last = self.last.saturating_add(1);
        let number = RunNumber(self.last);
        if is_new_list {
            self.list_start = Some(number);
        }
        number
    }

    fn began_list(&self, number: RunNumber) -> bool {
        self.list_start == Some(number)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RunNumber(pub(crate) u64);

impl RunNumber {
    #[must_use]
    pub const fn of(number: u64) -> Self {
        Self(number)
    }
}

impl fmt::Display for RunNumber {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.0)
    }
}

impl FromStr for RunNumber {
    type Err = ParseIntError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        text.parse::<u64>().map(Self)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Run {
    pub number: RunNumber,
    pub adapter: CaptureAdapter,
}

impl Run {
    #[must_use]
    pub fn opening(&self) -> Opening {
        Opening {
            run: self.number,
            origin: self.adapter.origin,
            network: self.adapter.network,
            adapter: self.adapter.id(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PauseReason {
    Adapter,
    Process,
    You,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CaptureState {
    Stopped,
    Capturing {
        run: Run,
        statistics: Option<Statistics>,
    },
    Paused {
        run: Run,
        reason: PauseReason,
    },
    Failed {
        run: Run,
        reason: CaptureFailure,
    },
}

impl CaptureState {
    #[must_use]
    pub fn run(&self) -> Option<&Run> {
        match self {
            Self::Stopped => None,
            Self::Capturing { run, .. } | Self::Paused { run, .. } | Self::Failed { run, .. } => {
                Some(run)
            }
        }
    }

    #[must_use]
    pub fn pause_reason(&self) -> Option<PauseReason> {
        match self {
            Self::Paused { reason, .. } => Some(*reason),
            Self::Stopped | Self::Capturing { .. } | Self::Failed { .. } => None,
        }
    }

    #[must_use]
    pub fn live_run(&self) -> Option<&Run> {
        match self {
            Self::Capturing { run, .. } => Some(run),
            Self::Stopped | Self::Paused { .. } | Self::Failed { .. } => None,
        }
    }

    #[must_use]
    pub fn statistics(&self) -> Option<Statistics> {
        match self {
            Self::Capturing { statistics, .. } => *statistics,
            Self::Stopped | Self::Paused { .. } | Self::Failed { .. } => None,
        }
    }

    #[must_use]
    pub fn failure(&self) -> Option<&CaptureFailure> {
        match self {
            Self::Failed { reason, .. } => Some(reason),
            Self::Stopped | Self::Capturing { .. } | Self::Paused { .. } => None,
        }
    }

    #[must_use]
    pub fn is_over(&self) -> bool {
        matches!(self, Self::Stopped | Self::Failed { .. })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Closing {
    pub run: RunNumber,
    pub statistics: Option<Statistics>,
}

impl Closing {
    pub(crate) fn run_statistics(&self) -> Option<RunStatistics> {
        Some(RunStatistics {
            run: self.run,
            statistics: self.statistics?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Feed {
    Started(Run),
    Resumed(Run),
    Datagram(Datagram),
    Paused(Closing),
    Closed(Closing),
}

impl Feed {
    #[must_use]
    pub fn is_run_letter(&self) -> bool {
        !matches!(self, Self::Datagram(_))
    }

    #[must_use]
    pub fn run_lifecycle(&self) -> Option<RunLifecycle> {
        match self {
            Self::Started(_) => Some(RunLifecycle::Started),
            Self::Resumed(_) => Some(RunLifecycle::Resumed),
            Self::Paused(_) => Some(RunLifecycle::Paused),
            Self::Closed(_) => Some(RunLifecycle::Closed),
            Self::Datagram(_) => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Transition {
    Opened { run: Run, is_new_list: bool },
    Paused(Closing),
    Closed(Closing),
}

impl Transition {
    pub(super) fn feed(&self) -> Feed {
        match self {
            Self::Opened {
                run,
                is_new_list: true,
            } => Feed::Started(run.clone()),
            Self::Opened {
                run,
                is_new_list: false,
            } => Feed::Resumed(run.clone()),
            Self::Paused(closing) => Feed::Paused(closing.clone()),
            Self::Closed(closing) => Feed::Closed(closing.clone()),
        }
    }

    pub(super) fn entry(&self) -> LogEntry<'static> {
        match self {
            Self::Opened {
                run,
                is_new_list: true,
            } => LogEntry::Run(run.number, RunLifecycle::Started),
            Self::Opened { run, .. } => LogEntry::Run(run.number, RunLifecycle::Resumed),
            Self::Paused(closing) => LogEntry::Run(closing.run, RunLifecycle::Paused),
            Self::Closed(closing) => LogEntry::Run(closing.run, RunLifecycle::Closed),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StartAnswer {
    Started(Run),
    Refused(StartRefusal),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PauseAnswer {
    Paused(RunNumber),
    AlreadyPaused(RunNumber),
    NotCapturing,
    Stopped,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResumeAnswer {
    Resumed(Run),
    NotPaused,
    NoAdapter,
    Stopped,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Capturing {
    discovery: Discovery,
    state: CaptureState,
    roster: Roster,
    arp: arp::Watch,
    device_choice: DeviceChoice,
    mirroring: Mirroring,
    other_devices: u64,
    can_tell_devices_apart: bool,
    unread_ipv6: u64,
    unread_teredo: u64,
    runs: Runs,
    feeds_sent: u64,
    runs_sent: u64,
    process_choice: Option<ProcessName>,
    other_processes: u64,
    process_failure: Option<Message>,
}

impl Default for Capturing {
    fn default() -> Self {
        Self {
            discovery: Discovery::default(),
            state: CaptureState::Stopped,
            roster: Roster::default(),
            arp: arp::Watch::default(),
            device_choice: DeviceChoice::default(),
            mirroring: Mirroring::default(),
            other_devices: 0,
            can_tell_devices_apart: true,
            unread_ipv6: 0,
            unread_teredo: 0,
            runs: Runs::default(),
            feeds_sent: 0,
            runs_sent: 0,
            process_choice: None,
            other_processes: 0,
            process_failure: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub npcap: Option<Result<Npcap, NpcapProblem>>,
    pub source: Source,
    pub is_following_adapters: bool,
    pub address_watch_failure: Option<Cause>,
    pub offer: Option<CaptureAdapter>,
    pub state: CaptureState,
    pub peer_count: usize,
    pub device_choice: DeviceChoice,
    pub mirroring: Mirroring,
    pub other_devices: u64,
    pub can_tell_devices_apart: bool,
    pub packets_before_console_sent: u64,
    pub addresses_before_console_sent: usize,
    pub left_out: u64,
    pub unread_ipv6: u64,
    pub unread_teredo: u64,
    pub choice: Choice,
    pub start_refusal: Option<StartRefusal>,
    pub process_choice: Option<ProcessName>,
    pub other_processes: u64,
    pub process_failure: Option<Message>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Adapters {
    pub listed: Vec<Adapter>,
    pub automatic: Option<CaptureAdapter>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Handled {
    pub kept: u64,
    pub before_console_sent: u64,
    pub left_out: u64,
}

impl Handled {
    #[must_use]
    pub fn total(&self) -> u64 {
        self.kept
            .saturating_add(self.before_console_sent)
            .saturating_add(self.left_out)
    }
}

impl Snapshot {
    #[must_use]
    pub fn is_npcap_ready(&self) -> bool {
        is_npcap_ready(self.npcap.as_ref())
    }

    #[must_use]
    pub fn can_start(&self) -> bool {
        self.start_refusal.is_none()
    }

    #[must_use]
    pub fn has_ended(&self) -> bool {
        has_ended(&self.state, self.npcap.as_ref(), &self.source)
    }
}

fn is_npcap_ready(npcap: Option<&Result<Npcap, NpcapProblem>>) -> bool {
    matches!(npcap, Some(Ok(_)))
}

fn has_ended(
    state: &CaptureState,
    npcap: Option<&Result<Npcap, NpcapProblem>>,
    source: &Source,
) -> bool {
    state.is_over() && (state.failure().is_some() || !is_npcap_ready(npcap) || !source.is_found())
}

impl Capturing {
    #[must_use]
    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            npcap: self.npcap(),
            source: self.source(),
            is_following_adapters: self.is_following_adapters(),
            address_watch_failure: self.address_watch_failure().cloned(),
            offer: self.offer(),
            state: self.state().clone(),
            peer_count: self.peers().count(),
            device_choice: self.device_choice,
            mirroring: self.mirroring,
            other_devices: self.other_devices,
            can_tell_devices_apart: self.can_tell_devices_apart,
            packets_before_console_sent: self.packets_before_console_sent().packets(),
            addresses_before_console_sent: self.packets_before_console_sent().addresses(),
            left_out: self.left_out(),
            unread_ipv6: self.unread_ipv6(),
            unread_teredo: self.unread_teredo(),
            choice: self.choice().clone(),
            start_refusal: self.start_refusal(),
            process_choice: self.process_choice.clone(),
            other_processes: self.other_processes,
            process_failure: self.process_failure.clone(),
        }
    }

    #[must_use]
    pub fn listed_adapters(&self) -> Adapters {
        Adapters {
            listed: self.adapters().to_vec(),
            automatic: self.automatic(),
        }
    }

    #[must_use]
    pub fn handled(&self) -> Handled {
        Handled {
            kept: self.peers().iter().fold(0_u64, |total, peer| {
                total
                    .saturating_add(peer.sent.packets)
                    .saturating_add(peer.received.packets)
            }),
            before_console_sent: self.packets_before_console_sent().packets(),
            left_out: self.left_out(),
        }
    }

    #[must_use]
    pub fn npcap(&self) -> Option<Result<Npcap, NpcapProblem>> {
        self.discovery.npcap()
    }

    #[must_use]
    pub fn state(&self) -> &CaptureState {
        &self.state
    }

    #[must_use]
    pub fn peers(&self) -> &Peers {
        self.roster.peers()
    }

    #[must_use]
    pub fn device_choice(&self) -> DeviceChoice {
        self.device_choice
    }

    #[must_use]
    pub fn other_devices(&self) -> u64 {
        self.other_devices
    }

    #[must_use]
    pub fn can_tell_devices_apart(&self) -> bool {
        self.can_tell_devices_apart
    }

    #[must_use]
    pub fn arp_warnings(&self) -> &[arp::Warning] {
        self.arp.warnings()
    }

    #[must_use]
    pub fn devices(&self) -> &Devices {
        self.roster.devices()
    }

    #[must_use]
    pub fn packets_before_console_sent(&self) -> &PacketsBeforeConsoleSent {
        self.roster.packets_before_console_sent()
    }

    #[must_use]
    pub fn left_out(&self) -> u64 {
        self.roster.left_out()
    }

    #[must_use]
    pub fn unread_ipv6(&self) -> u64 {
        self.unread_ipv6
    }

    #[must_use]
    pub fn unread_teredo(&self) -> u64 {
        self.unread_teredo
    }

    #[must_use]
    pub fn feeds_sent(&self) -> u64 {
        self.feeds_sent
    }

    pub(super) fn sent_feed(&mut self) {
        self.feeds_sent = self.feeds_sent.saturating_add(1);
    }

    pub(crate) fn runs_sent(&self) -> u64 {
        self.runs_sent
    }

    pub(super) fn sent_runs(&mut self, count: usize) {
        let count = count as u64;
        self.feeds_sent = self.feeds_sent.saturating_add(count);
        self.runs_sent = self.runs_sent.saturating_add(count);
    }

    #[must_use]
    pub fn is_following_adapters(&self) -> bool {
        self.discovery.is_following_adapters()
    }

    #[must_use]
    pub fn address_watch_failure(&self) -> Option<&Cause> {
        self.discovery.watch_failure()
    }

    pub(crate) fn address_watch_failed(&mut self, cause: Cause) {
        self.discovery.watch_failed(cause);
    }

    #[must_use]
    pub fn choice(&self) -> &Choice {
        self.discovery.choice()
    }

    #[must_use]
    pub fn adapters(&self) -> &[Adapter] {
        self.discovery.adapters()
    }

    #[must_use]
    pub fn automatic(&self) -> Option<CaptureAdapter> {
        self.discovery.automatic()
    }

    #[must_use]
    pub fn source(&self) -> Source {
        self.discovery.source()
    }

    #[must_use]
    pub fn can_start(&self) -> bool {
        self.discovery.startable().is_ok()
    }

    #[must_use]
    pub fn is_settled(&self) -> bool {
        self.discovery.is_settled()
    }

    #[must_use]
    pub fn start_refusal(&self) -> Option<StartRefusal> {
        self.discovery.startable().err()
    }

    #[must_use]
    pub fn offer(&self) -> Option<CaptureAdapter> {
        let (CaptureState::Capturing { run, .. } | CaptureState::Paused { run, .. }) = &self.state
        else {
            return None;
        };
        let listing = self.discovery.listing()?;
        (run.adapter.origin == Origin::ThisComputer)
            .then(|| listing.console())
            .flatten()
    }

    pub(crate) fn choose(&mut self, choice: Choice) {
        self.discovery.choose(choice);
    }

    pub(crate) fn choose_device(&mut self, choice: DeviceChoice) {
        self.device_choice = choice;
    }

    pub(crate) fn choose_mirroring(&mut self, mirroring: Mirroring) {
        self.mirroring = mirroring;
    }

    #[must_use]
    pub fn mirroring(&self) -> Mirroring {
        self.mirroring
    }

    pub(crate) fn choose_process(&mut self, choice: Option<ProcessName>) {
        self.process_choice = choice;
    }

    #[must_use]
    pub fn process_choice(&self) -> Option<&ProcessName> {
        self.process_choice.as_ref()
    }

    pub(crate) fn is_on_this_computer(&self) -> bool {
        self.state
            .run()
            .is_some_and(|run| run.adapter.origin == Origin::ThisComputer)
    }

    pub(crate) fn read_processes(&mut self, failure: Option<Message>) {
        self.process_failure = failure;
    }

    pub(crate) fn follow_process(&mut self, is_running: bool) -> Vec<Transition> {
        if self.process_choice.is_none() || !self.is_on_this_computer() {
            return Vec::new();
        }
        match &self.state {
            CaptureState::Capturing { run, statistics } if !is_running => {
                let closing = Closing {
                    run: run.number,
                    statistics: *statistics,
                };
                self.state = CaptureState::Paused {
                    run: run.clone(),
                    reason: PauseReason::Process,
                };
                vec![Transition::Paused(closing)]
            }
            CaptureState::Paused {
                run,
                reason: PauseReason::Process,
            } if is_running => {
                let adapter = run.adapter.clone();
                let next = self.next_run(adapter, false);
                self.state = CaptureState::Capturing {
                    run: next.clone(),
                    statistics: None,
                };
                vec![Transition::Opened {
                    run: next,
                    is_new_list: false,
                }]
            }
            CaptureState::Capturing { .. }
            | CaptureState::Paused { .. }
            | CaptureState::Failed { .. }
            | CaptureState::Stopped => Vec::new(),
        }
    }

    pub(crate) fn follow_adapters(&mut self, is_following: bool) {
        self.discovery.follow_adapters(is_following);
    }

    #[cfg(test)]
    pub(crate) fn hold_peers(&mut self, limit: usize) {
        self.roster = Roster::holding(limit);
    }

    pub(crate) fn detected(&mut self, detection: Result<Npcap, NpcapProblem>) {
        self.discovery.detected(detection);
    }

    fn closing(&self) -> Option<Closing> {
        match &self.state {
            CaptureState::Stopped => None,
            CaptureState::Failed {
                run,
                reason: CaptureFailure::Unopened(_),
            } if self.runs.began_list(run.number) => None,
            CaptureState::Capturing { run, statistics } => Some(Closing {
                run: run.number,
                statistics: *statistics,
            }),
            CaptureState::Paused { run, .. } | CaptureState::Failed { run, .. } => Some(Closing {
                run: run.number,
                statistics: None,
            }),
        }
    }

    fn close(&mut self) -> Vec<Transition> {
        let closing = self.closing();
        self.state = CaptureState::Stopped;
        closing.into_iter().map(Transition::Closed).collect()
    }

    #[cfg(test)]
    pub(crate) fn start(&mut self) -> Vec<Transition> {
        self.start_run().1
    }

    pub(crate) fn start_run(&mut self) -> (StartAnswer, Vec<Transition>) {
        let adapter = match self.discovery.startable() {
            Ok(adapter) => adapter,
            Err(refusal) => return (StartAnswer::Refused(refusal), Vec::new()),
        };
        let mut transitions = self.close();
        self.roster = Roster::default();
        self.arp = arp::Watch::default();
        self.other_devices = 0;
        self.can_tell_devices_apart = true;
        self.unread_ipv6 = 0;
        self.unread_teredo = 0;
        self.other_processes = 0;
        let run = self.next_run(adapter, true);
        self.state = CaptureState::Capturing {
            run: run.clone(),
            statistics: None,
        };
        transitions.push(Transition::Opened {
            run: run.clone(),
            is_new_list: true,
        });
        (StartAnswer::Started(run), transitions)
    }

    pub(crate) fn stop(&mut self) -> Vec<Transition> {
        self.close()
    }

    pub(crate) fn pause(&mut self) -> (PauseAnswer, Vec<Transition>) {
        match &self.state {
            CaptureState::Capturing { run, statistics } => {
                let closing = Closing {
                    run: run.number,
                    statistics: *statistics,
                };
                let number = run.number;
                self.state = CaptureState::Paused {
                    run: run.clone(),
                    reason: PauseReason::You,
                };
                (
                    PauseAnswer::Paused(number),
                    vec![Transition::Paused(closing)],
                )
            }
            CaptureState::Paused { run, reason } => {
                let number = run.number;
                if matches!(reason, PauseReason::Adapter | PauseReason::Process) {
                    self.state = CaptureState::Paused {
                        run: run.clone(),
                        reason: PauseReason::You,
                    };
                    (PauseAnswer::Paused(number), Vec::new())
                } else {
                    (PauseAnswer::AlreadyPaused(number), Vec::new())
                }
            }
            CaptureState::Stopped | CaptureState::Failed { .. } => {
                (PauseAnswer::NotCapturing, Vec::new())
            }
        }
    }

    pub(crate) fn resume(
        &mut self,
        listing: Option<Result<Listing, ListFailure>>,
    ) -> (ResumeAnswer, Vec<Transition>) {
        let CaptureState::Paused { run, .. } = &self.state else {
            return (ResumeAnswer::NotPaused, Vec::new());
        };
        let held = run.clone();
        let adapter = match listing {
            Some(Ok(listing)) => match listing.find(&held.adapter) {
                Some(adapter) => adapter,
                None => return (ResumeAnswer::NoAdapter, Vec::new()),
            },
            Some(Err(_)) | None => held.adapter.clone(),
        };
        let next = self.next_run(adapter, false);
        self.state = CaptureState::Capturing {
            run: next.clone(),
            statistics: None,
        };
        (
            ResumeAnswer::Resumed(next.clone()),
            vec![Transition::Opened {
                run: next,
                is_new_list: false,
            }],
        )
    }

    pub(crate) fn listed(&mut self, listing: Result<Listing, ListFailure>) -> Vec<Transition> {
        let Some(listing) = self.discovery.listed(listing) else {
            return Vec::new();
        };
        let mut transitions = Vec::new();
        match &self.state {
            CaptureState::Capturing { run, statistics } if !listing.is_holding(&run.adapter) => {
                let closing = Closing {
                    run: run.number,
                    statistics: *statistics,
                };
                let held = run.clone();
                if let Some(adapter) = listing.find(&held.adapter) {
                    let next = self.next_run(adapter, false);
                    self.state = CaptureState::Capturing {
                        run: next.clone(),
                        statistics: None,
                    };
                    transitions.push(Transition::Paused(closing));
                    transitions.push(Transition::Opened {
                        run: next,
                        is_new_list: false,
                    });
                } else {
                    self.state = CaptureState::Paused {
                        run: held,
                        reason: PauseReason::Adapter,
                    };
                    transitions.push(Transition::Paused(closing));
                }
            }
            CaptureState::Failed { run, reason } if !listing.is_holding(&run.adapter) => {
                let held = run.clone();
                let is_new_list = matches!(reason, CaptureFailure::Unopened(_))
                    && self.runs.began_list(held.number);
                match listing.find(&held.adapter) {
                    Some(adapter) => {
                        let next = self.next_run(adapter, is_new_list);
                        self.state = CaptureState::Capturing {
                            run: next.clone(),
                            statistics: None,
                        };
                        transitions.push(Transition::Opened {
                            run: next,
                            is_new_list,
                        });
                    }
                    None if is_new_list => {}
                    None => {
                        self.state = CaptureState::Paused {
                            run: held,
                            reason: PauseReason::Adapter,
                        }
                    }
                }
            }
            CaptureState::Paused { run, reason } => {
                let held = run.clone();
                if *reason == PauseReason::Adapter
                    && let Some(adapter) = listing.find(&held.adapter)
                {
                    let next = self.next_run(adapter, false);
                    self.state = CaptureState::Capturing {
                        run: next.clone(),
                        statistics: None,
                    };
                    transitions.push(Transition::Opened {
                        run: next,
                        is_new_list: false,
                    });
                }
            }
            CaptureState::Capturing { .. }
            | CaptureState::Failed { .. }
            | CaptureState::Stopped => {}
        }
        transitions
    }

    #[cfg(test)]
    pub(crate) fn captured(
        &mut self,
        number: RunNumber,
        event: &CaptureEvent,
    ) -> Option<Admission> {
        self.captured_from(number, event, None)
    }

    pub(crate) fn captured_from(
        &mut self,
        number: RunNumber,
        event: &CaptureEvent,
        owner: Option<&ProcessName>,
    ) -> Option<Admission> {
        let CaptureState::Capturing { run, statistics } = &mut self.state else {
            return None;
        };
        if run.number != number {
            return None;
        }
        match event {
            CaptureEvent::Datagram(datagram) => {
                if let Some(claim) = Claim::sent_by(datagram) {
                    self.arp.record(claim);
                }
                match self.device_choice.admit(datagram) {
                    DeviceMatch::Counted => {
                        if let Some(chosen) = &self.process_choice
                            && run.adapter.origin == Origin::ThisComputer
                            && !owner.is_some_and(|owner| owner.is_named(chosen))
                        {
                            self.other_processes = self.other_processes.saturating_add(1);
                            return None;
                        }
                        let admission = self.roster.record(*datagram);
                        if let (Some(owner), Admission::Kept { .. }) = (owner, admission) {
                            self.roster.name_process(datagram.remote, owner);
                        }
                        Some(admission)
                    }
                    DeviceMatch::OtherDevice => {
                        self.other_devices = self.other_devices.saturating_add(1);
                        None
                    }
                    DeviceMatch::NoHardware => {
                        self.can_tell_devices_apart = false;
                        None
                    }
                }
            }
            CaptureEvent::Arp(claim) => {
                self.arp.record(*claim);
                None
            }
            CaptureEvent::Unread(unread) => {
                match unread {
                    Unread::Ipv6 => self.unread_ipv6 = self.unread_ipv6.saturating_add(1),
                    Unread::Teredo => self.unread_teredo = self.unread_teredo.saturating_add(1),
                }
                None
            }
            CaptureEvent::Statistics(latest) => {
                *statistics = Some(*latest);
                None
            }
            CaptureEvent::Syn(_) | CaptureEvent::Idle | CaptureEvent::Ended(_) => None,
        }
    }

    pub(crate) fn admits_syn(&self, number: RunNumber, syn: &Syn) -> bool {
        matches!(&self.state, CaptureState::Capturing { run, .. } if run.number == number)
            && self.device_choice.admit_hardware(syn.local_hardware) == DeviceMatch::Counted
            && self.roster.peers().get(syn.remote).is_some()
    }

    pub(crate) fn end(
        &mut self,
        number: RunNumber,
        end: CaptureEnd,
        listing: Option<Result<Listing, ListFailure>>,
    ) -> Vec<Transition> {
        let CaptureState::Capturing { run, statistics } = &self.state else {
            return Vec::new();
        };
        if run.number != number {
            return Vec::new();
        }
        let (reason, is_closed) = match end {
            CaptureEnd::Failed(CaptureFailure::Unopened(reason)) => (
                CaptureFailure::Unopened(reason),
                self.runs.began_list(number),
            ),
            CaptureEnd::Failed(failure) => (failure, false),
            CaptureEnd::Finished | CaptureEnd::Stopped => (CaptureFailure::EndedOnItsOwn, false),
        };
        let closing = Closing {
            run: number,
            statistics: *statistics,
        };
        self.state = CaptureState::Failed {
            run: run.clone(),
            reason,
        };
        let mut transitions = vec![if is_closed {
            Transition::Closed(closing)
        } else {
            Transition::Paused(closing)
        }];
        if let Some(listing) = listing {
            transitions.extend(self.listed(listing));
        }
        transitions
    }

    fn next_run(&mut self, adapter: CaptureAdapter, is_new_list: bool) -> Run {
        Run {
            number: self.runs.next(is_new_list),
            adapter,
        }
    }
}

#[cfg(test)]
mod tests;
