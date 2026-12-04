#[cfg(test)]
mod tests;

use std::mem;
use std::time::{Instant, SystemTime};

use crate::adapter::{Adapter, CaptureAdapter, Choice, ListFailure, Origin};
use crate::arp::{self, Claim};
use crate::capture::{Conclusion, Fault, Observation};
use crate::charts::{Packets, SESSION_SECONDS, Second, Series, Timeline};
use crate::clock::Clock;
use crate::datagram::{Datagram, Syn, Unread};
use crate::devices::{DeviceChoice, DeviceMatch, Devices};
use crate::message::Message;
use crate::mirroring::Mirroring;
use crate::npcap::{Defect, Npcap};
use crate::peers::{Admission, PacketsBeforeConsoleSent, Peers, Roster};
use crate::processes::ProcessName;
use crate::service::{Cause, Moment};

use super::discovery::{Discovery, Listing, Source, StartRefusal};
use super::run::{
    CaptureState, Closing, PauseAnswer, PauseReason, ResumeAnswer, Run, RunList, RunNumber, Runs,
    StartAnswer, Transition,
};
use super::snapshot::{Adapters, Handled, Snapshot};

#[derive(Clone, Debug, PartialEq, Eq)]
struct RunTally {
    roster: Roster,
    arp: arp::Watch,
    other_devices: u64,
    can_tell_devices_apart: bool,
    unread_ipv6: u64,
    unread_teredo: u64,
    other_processes: u64,
    clock: Clock,
    packets: Series<Packets, SESSION_SECONDS>,
}

impl Default for RunTally {
    fn default() -> Self {
        Self {
            roster: Roster::default(),
            arp: arp::Watch::default(),
            other_devices: 0,
            can_tell_devices_apart: true,
            unread_ipv6: 0,
            unread_teredo: 0,
            other_processes: 0,
            clock: Clock::default(),
            packets: Series::default(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Capturing {
    discovery: Discovery,
    state: CaptureState,
    tally: RunTally,
    device_choice: DeviceChoice,
    mirroring: Mirroring,
    runs: Runs,
    feeds_sent: u64,
    runs_sent: u64,
    process_choice: Option<ProcessName>,
    process_failure: Option<Message>,
    paused_at: Option<SystemTime>,
}

impl Default for Capturing {
    fn default() -> Self {
        Self {
            discovery: Discovery::default(),
            state: CaptureState::Stopped,
            tally: RunTally::default(),
            device_choice: DeviceChoice::default(),
            mirroring: Mirroring::default(),
            runs: Runs::default(),
            feeds_sent: 0,
            runs_sent: 0,
            process_choice: None,
            process_failure: None,
            paused_at: None,
        }
    }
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
            other_devices: self.tally.other_devices,
            can_tell_devices_apart: self.tally.can_tell_devices_apart,
            packets_before_console_sent: self.packets_before_console_sent().packets(),
            addresses_before_console_sent: self.packets_before_console_sent().addresses(),
            left_out: self.left_out(),
            unread_ipv6: self.unread_ipv6(),
            unread_teredo: self.unread_teredo(),
            choice: self.choice().clone(),
            start_refusal: self.start_refusal(),
            process_choice: self.process_choice.clone(),
            other_processes: self.tally.other_processes,
            process_failure: self.process_failure.clone(),
            paused_at: self.paused_at,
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
                total.saturating_add(peer.flow.packets())
            }),
            before_console_sent: self.packets_before_console_sent().packets(),
            left_out: self.left_out(),
        }
    }

    #[must_use]
    pub fn npcap(&self) -> Option<Result<Npcap, Defect>> {
        self.discovery.npcap()
    }

    #[must_use]
    pub fn state(&self) -> &CaptureState {
        &self.state
    }

    #[must_use]
    pub fn peers(&self) -> &Peers {
        self.tally.roster.peers()
    }

    #[must_use]
    pub fn device_choice(&self) -> DeviceChoice {
        self.device_choice
    }

    #[must_use]
    pub fn other_devices(&self) -> u64 {
        self.tally.other_devices
    }

    #[must_use]
    pub fn can_tell_devices_apart(&self) -> bool {
        self.tally.can_tell_devices_apart
    }

    #[must_use]
    pub fn arp_warnings(&self) -> &[arp::Warning] {
        self.tally.arp.warnings()
    }

    #[must_use]
    pub fn devices(&self) -> &Devices {
        self.tally.roster.devices()
    }

    #[must_use]
    pub fn packets_before_console_sent(&self) -> &PacketsBeforeConsoleSent {
        self.tally.roster.packets_before_console_sent()
    }

    #[must_use]
    pub fn left_out(&self) -> u64 {
        self.tally.roster.left_out()
    }

    #[must_use]
    pub fn unread_ipv6(&self) -> u64 {
        self.tally.unread_ipv6
    }

    #[must_use]
    pub fn unread_teredo(&self) -> u64 {
        self.tally.unread_teredo
    }

    #[must_use]
    pub fn feeds_sent(&self) -> u64 {
        self.feeds_sent
    }

    #[must_use]
    pub fn paused_at(&self) -> Option<SystemTime> {
        self.paused_at
    }

    pub(super) fn keep_time(&mut self, now: Moment) {
        if matches!(self.state, CaptureState::Paused { .. }) {
            self.paused_at.get_or_insert(now.wall);
        } else {
            self.paused_at = None;
        }
        if matches!(self.state, CaptureState::Capturing { .. }) {
            self.tally.clock.resume(now.instant);
        } else {
            let reading = self.tally.clock.reading_at(now.instant);
            self.tally.clock.freeze(reading);
        }
    }

    #[must_use]
    pub fn packet_seconds(&self, now: Instant) -> Timeline<Packets> {
        self.tally
            .packets
            .until(self.second_at(now), Packets::default())
    }

    pub(crate) fn second_at(&self, now: Instant) -> Second {
        Second::of(self.tally.clock.reading_at(now))
    }

    pub(super) fn sent_feed(&mut self) {
        self.feeds_sent = self.feeds_sent.saturating_add(1);
    }

    pub(crate) fn runs_sent(&self) -> u64 {
        self.runs_sent
    }

    pub(super) fn sent_runs(&mut self, count: usize) {
        let run_count = u64::try_from(count).unwrap_or(u64::MAX);
        self.feeds_sent = self.feeds_sent.saturating_add(run_count);
        self.runs_sent = self.runs_sent.saturating_add(run_count);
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
        run.adapter
            .origin
            .is_this_computer()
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
            .is_some_and(|run| run.adapter.origin.is_this_computer())
    }

    pub(crate) fn read_processes(&mut self, failure: Option<Message>) {
        self.process_failure = failure;
    }

    pub(crate) fn follow_process(&mut self, is_running: bool) -> Vec<Transition> {
        if self.process_choice.is_none() || !self.is_on_this_computer() {
            return Vec::new();
        }
        match &self.state {
            CaptureState::Capturing { .. } if !is_running => {
                self.pause_for(PauseReason::Process).into_iter().collect()
            }
            CaptureState::Paused {
                run,
                reason: PauseReason::Process,
            } if is_running => {
                let adapter = run.adapter.clone();
                vec![self.open(adapter, RunList::Same)]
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
        self.tally.roster = Roster::holding(limit);
    }

    pub(crate) fn detected(&mut self, detection: Result<Npcap, Defect>) {
        self.discovery.detected(detection);
    }

    fn closing(&self) -> Option<Closing> {
        match &self.state {
            CaptureState::Stopped => None,
            CaptureState::Failed {
                run,
                reason: Fault::Unopened(_),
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
        self.tally = RunTally::default();
        let run = self.capture_on(adapter, RunList::New);
        transitions.push(Transition::Opened {
            run: run.clone(),
            list: RunList::New,
        });
        (StartAnswer::Started(run), transitions)
    }

    pub(crate) fn stop(&mut self) -> Vec<Transition> {
        self.close()
    }

    pub(crate) fn pause(&mut self) -> (PauseAnswer, Vec<Transition>) {
        match &mut self.state {
            CaptureState::Capturing { run, .. } => {
                let number = run.number;
                (
                    PauseAnswer::Paused(number),
                    self.pause_for(PauseReason::You).into_iter().collect(),
                )
            }
            CaptureState::Paused { run, reason } => {
                let number = run.number;
                if matches!(reason, PauseReason::Adapter | PauseReason::Process) {
                    *reason = PauseReason::You;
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
        let adapter = match listing {
            Some(Ok(adapter_listing)) => match adapter_listing.find(&run.adapter) {
                Some(adapter) => adapter,
                None => return (ResumeAnswer::NoAdapter, Vec::new()),
            },
            Some(Err(_)) | None => run.adapter.clone(),
        };
        let resumed_run = self.capture_on(adapter, RunList::Same);
        (
            ResumeAnswer::Resumed(resumed_run.clone()),
            vec![Transition::Opened {
                run: resumed_run,
                list: RunList::Same,
            }],
        )
    }

    pub(crate) fn listed(&mut self, outcome: Result<Listing, ListFailure>) -> Vec<Transition> {
        self.discovery.listed(outcome);
        let Some(current_listing) = self.discovery.listing().cloned() else {
            return Vec::new();
        };
        let mut transitions = Vec::new();
        match &self.state {
            CaptureState::Capturing { run, .. } if !current_listing.is_holding(&run.adapter) => {
                let found = current_listing.find(&run.adapter);
                transitions.extend(self.pause_for(PauseReason::Adapter));
                if let Some(adapter) = found {
                    transitions.push(self.open(adapter, RunList::Same));
                }
            }
            CaptureState::Failed { run, reason } if !current_listing.is_holding(&run.adapter) => {
                let list =
                    if matches!(reason, Fault::Unopened(_)) && self.runs.began_list(run.number) {
                        RunList::New
                    } else {
                        RunList::Same
                    };
                match current_listing.find(&run.adapter) {
                    Some(adapter) => transitions.push(self.open(adapter, list)),
                    None if list == RunList::New => {}
                    None => {
                        self.state = CaptureState::Paused {
                            run: run.clone(),
                            reason: PauseReason::Adapter,
                        }
                    }
                }
            }
            CaptureState::Paused { run, reason } => {
                if *reason == PauseReason::Adapter
                    && let Some(adapter) = current_listing.find(&run.adapter)
                {
                    transitions.push(self.open(adapter, RunList::Same));
                }
            }
            CaptureState::Capturing { .. }
            | CaptureState::Failed { .. }
            | CaptureState::Stopped => {}
        }
        transitions
    }

    #[cfg(test)]
    pub(crate) fn captured(&mut self, number: RunNumber, event: &Observation) -> Option<Admission> {
        self.captured_from(number, event, None, Instant::now())
    }

    pub(crate) fn is_changed_by(&self, number: RunNumber, event: &Observation) -> bool {
        match event {
            Observation::Idle => false,
            Observation::Statistics(latest) => !matches!(
                &self.state,
                CaptureState::Capturing { run, statistics }
                    if run.number == number && statistics.as_ref() == Some(latest)
            ),
            Observation::Datagram(_)
            | Observation::Arp(_)
            | Observation::Unread(_)
            | Observation::Syn(_)
            | Observation::Ended(_) => true,
        }
    }

    pub(crate) fn captured_from(
        &mut self,
        number: RunNumber,
        event: &Observation,
        owner: Option<&ProcessName>,
        now: Instant,
    ) -> Option<Admission> {
        let CaptureState::Capturing { run, statistics } = &mut self.state else {
            return None;
        };
        if run.number != number {
            return None;
        }
        match event {
            Observation::Datagram(datagram) => {
                let origin = run.adapter.origin;
                self.admit_datagram(origin, datagram, owner, now)
            }
            Observation::Arp(claim) => {
                self.tally.arp.record(*claim);
                None
            }
            Observation::Unread(unread) => {
                match unread {
                    Unread::Ipv6 => {
                        self.tally.unread_ipv6 = self.tally.unread_ipv6.saturating_add(1);
                    }
                    Unread::Teredo => {
                        self.tally.unread_teredo = self.tally.unread_teredo.saturating_add(1);
                    }
                }
                None
            }
            Observation::Statistics(latest) => {
                *statistics = Some(*latest);
                None
            }
            Observation::Syn(_) | Observation::Idle | Observation::Ended(_) => None,
        }
    }

    fn admit_datagram(
        &mut self,
        origin: Origin,
        datagram: &Datagram,
        owner: Option<&ProcessName>,
        now: Instant,
    ) -> Option<Admission> {
        if let Some(claim) = Claim::sent_by(datagram) {
            self.tally.arp.record(claim);
        }
        match self.device_choice.admit(datagram) {
            DeviceMatch::Counted => {}
            DeviceMatch::OtherDevice => {
                self.tally.other_devices = self.tally.other_devices.saturating_add(1);
                return None;
            }
            DeviceMatch::NoHardware => {
                self.tally.can_tell_devices_apart = false;
                return None;
            }
        }
        let is_other_process = self.process_choice.as_ref().is_some_and(|chosen| {
            origin.is_this_computer()
                && !owner.is_some_and(|process_owner| process_owner.is_named(chosen))
        });
        if is_other_process {
            self.tally.other_processes = self.tally.other_processes.saturating_add(1);
            return None;
        }
        let admission = self.tally.roster.record(*datagram);
        if let Admission::Kept { .. } = admission {
            let second = Second::of(self.tally.clock.heard(datagram.time, now));
            self.tally.roster.count_second(datagram, second);
            self.tally
                .packets
                .change(second, Packets::default(), |packets| {
                    packets.count(datagram.direction);
                });
        }
        if let (Some(process_owner), Admission::Kept { .. }) = (owner, admission) {
            self.tally
                .roster
                .name_process(datagram.remote, process_owner);
        }
        Some(admission)
    }

    pub(crate) fn admits_syn(&self, number: RunNumber, syn: &Syn) -> bool {
        matches!(&self.state, CaptureState::Capturing { run, .. } if run.number == number)
            && self.device_choice.admit_hardware(syn.local_hardware) == DeviceMatch::Counted
            && self.tally.roster.peers().get(syn.remote).is_some()
    }

    pub(crate) fn end(
        &mut self,
        number: RunNumber,
        end: Conclusion,
        listing: Option<Result<Listing, ListFailure>>,
    ) -> Vec<Transition> {
        let CaptureState::Capturing { run, statistics } = &self.state else {
            return Vec::new();
        };
        if run.number != number {
            return Vec::new();
        }
        let (reason, is_closed) = match end {
            Conclusion::Failed(Fault::Unopened(reason)) => {
                (Fault::Unopened(reason), self.runs.began_list(number))
            }
            Conclusion::Failed(failure) => (failure, false),
            Conclusion::Finished | Conclusion::Stopped => (Fault::EndedOnItsOwn, false),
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
        if let Some(listing_result) = listing {
            transitions.extend(self.listed(listing_result));
        }
        transitions
    }

    fn open(&mut self, adapter: CaptureAdapter, list: RunList) -> Transition {
        Transition::Opened {
            run: self.capture_on(adapter, list),
            list,
        }
    }

    fn capture_on(&mut self, adapter: CaptureAdapter, list: RunList) -> Run {
        let run = Run {
            number: self.runs.next(list),
            adapter,
        };
        self.state = CaptureState::Capturing {
            run: run.clone(),
            statistics: None,
        };
        run
    }

    fn pause_for(&mut self, reason: PauseReason) -> Option<Transition> {
        match mem::replace(&mut self.state, CaptureState::Stopped) {
            CaptureState::Capturing { run, statistics } => {
                let closing = Closing {
                    run: run.number,
                    statistics,
                };
                self.state = CaptureState::Paused { run, reason };
                Some(Transition::Paused(closing))
            }
            other @ (CaptureState::Stopped
            | CaptureState::Paused { .. }
            | CaptureState::Failed { .. }) => {
                self.state = other;
                None
            }
        }
    }
}
