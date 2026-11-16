use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::iter;
use std::net::IpAddr;
use std::time::{Duration, Instant, SystemTime};

use crate::capturing::Feed;
use crate::database::{Database, DatabaseError, DatabaseRefusal};
use crate::datagram::Datagram;
use crate::gaps::Gaps;
use crate::peers::Traffic;
use crate::ports::PortTrail;
use crate::rates::Rates;
use crate::service::Moment;

mod join_columns;
mod query;
mod seen;
mod table;

use self::query::{JoinNumber, SniffNumber};
use self::table::write_run;
pub use query::{PeerHistory, StoredJoin};
pub(crate) use query::{everyone, peer, sessions_before};
pub use seen::SeenCounts;
#[cfg(test)]
use table::{LAYOUT_1, LAYOUT_2, LAYOUT_3, LAYOUT_4, LAYOUT_5, LAYOUT_6};
pub(crate) use table::{LAYOUTS, TABLES, add_missing_gap_columns};

pub(super) const SAVE_INTERVAL: Duration = Duration::from_secs(5);

pub(super) fn counted(count: i64) -> Result<u64, DatabaseError> {
    u64::try_from(count).map_err(|_| DatabaseError::refused(DatabaseRefusal::CountBelowZero))
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) enum Health {
    #[default]
    Clean,
    Unsaved {
        since: Instant,
    },
    Failing {
        since: Instant,
        error: DatabaseError,
    },
}

impl Health {
    pub(crate) fn error(&self) -> Option<&DatabaseError> {
        match self {
            Self::Failing { error, .. } => Some(error),
            Self::Clean | Self::Unsaved { .. } => None,
        }
    }

    fn due(&self) -> Option<Instant> {
        match self {
            Self::Clean => None,
            Self::Unsaved { since } | Self::Failing { since, .. } => {
                since.checked_add(SAVE_INTERVAL)
            }
        }
    }

    fn mark_unsaved(&mut self, now: Moment) {
        if matches!(self, Self::Clean) {
            *self = Self::Unsaved { since: now.instant };
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum JoinKind {
    First,
    Rejoin,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum JoinState {
    Unsaved,
    Saved(JoinNumber),
    Changed(JoinNumber),
}

impl JoinState {
    fn is_dirty(self) -> bool {
        !matches!(self, Self::Saved(_))
    }

    fn number(self) -> Option<JoinNumber> {
        match self {
            Self::Unsaved => None,
            Self::Saved(number) | Self::Changed(number) => Some(number),
        }
    }

    fn changed(self) -> Self {
        match self {
            Self::Unsaved => Self::Unsaved,
            Self::Saved(number) | Self::Changed(number) => Self::Changed(number),
        }
    }
}

struct OpenJoin {
    state: JoinState,
    kind: JoinKind,
    first: SystemTime,
    last: SystemTime,
    sent: Traffic,
    received: Traffic,
    sent_rates: Rates,
    received_rates: Rates,
    gaps: Gaps,
    remote_ports: PortTrail,
    local_ports: PortTrail,
}

impl OpenJoin {
    fn starting(datagram: &Datagram) -> Self {
        Self {
            state: JoinState::Unsaved,
            kind: JoinKind::First,
            first: datagram.time,
            last: datagram.time,
            sent: Traffic::default(),
            received: Traffic::default(),
            sent_rates: Rates::default(),
            received_rates: Rates::default(),
            gaps: Gaps::default(),
            remote_ports: PortTrail::of(datagram.ports.remote),
            local_ports: PortTrail::of(datagram.ports.local),
        }
    }

    fn rejoining(datagram: &Datagram) -> Self {
        Self {
            kind: JoinKind::Rejoin,
            ..Self::starting(datagram)
        }
    }

    fn finish_rates(&mut self, now: SystemTime) {
        let is_finished = self.sent_rates.finish(now) | self.received_rates.finish(now);
        if is_finished {
            self.state = self.state.changed();
        }
    }
}

struct Joins {
    latest: OpenJoin,
    earlier: Vec<OpenJoin>,
}

impl Joins {
    fn starting(datagram: &Datagram) -> Self {
        Self {
            latest: OpenJoin::starting(datagram),
            earlier: Vec::new(),
        }
    }

    fn is_dirty(&self) -> bool {
        self.latest.state.is_dirty() || self.earlier.iter().any(|open| open.state.is_dirty())
    }

    fn each(&self) -> impl Iterator<Item = &OpenJoin> {
        self.earlier.iter().chain(iter::once(&self.latest))
    }

    fn each_mut(&mut self) -> impl Iterator<Item = &mut OpenJoin> {
        self.earlier.iter_mut().chain(iter::once(&mut self.latest))
    }

    fn at_mut(&mut self, index: usize) -> Option<&mut OpenJoin> {
        if index == self.earlier.len() {
            Some(&mut self.latest)
        } else {
            self.earlier.get_mut(index)
        }
    }
}

struct StoredRun {
    number: Option<SniffNumber>,
    joins: BTreeMap<IpAddr, Joins>,
}

impl StoredRun {
    fn new() -> Self {
        Self {
            number: None,
            joins: BTreeMap::new(),
        }
    }

    fn is_dirty(&self) -> bool {
        self.joins.values().any(Joins::is_dirty)
    }
}

enum Pending {
    Open(StoredRun),
    Closed(StoredRun),
}

impl Pending {
    fn is_dirty(&self) -> bool {
        match self {
            Self::Open(run) | Self::Closed(run) => run.is_dirty(),
        }
    }
}

#[derive(Default)]
pub(crate) struct HistoryRecorder {
    pending: Vec<Pending>,
    health: Health,
}

impl HistoryRecorder {
    pub(crate) fn health(&self) -> &Health {
        &self.health
    }

    pub(crate) fn current_number(&self) -> Option<SniffNumber> {
        match self.pending.last() {
            Some(Pending::Open(run)) => run.number,
            Some(Pending::Closed(_)) | None => None,
        }
    }

    pub(crate) fn due(&self) -> Option<Instant> {
        self.health.due()
    }

    pub(crate) fn feed(&mut self, feed: &Feed, history: &Database, now: Moment) {
        match feed {
            Feed::Started(_) => {
                self.end_run(now);
                self.pending.push(Pending::Open(StoredRun::new()));
                let _ = self.save(history, now);
            }
            Feed::Resumed(_) => {
                if !matches!(self.pending.last(), Some(Pending::Open(_))) {
                    self.pending.push(Pending::Open(StoredRun::new()));
                }
            }
            Feed::Datagram(datagram) => self.heard(*datagram, false, now),
            Feed::Paused(_) => {
                let _ = self.save(history, now);
            }
            Feed::Closed(_) => {
                self.end_run(now);
                let _ = self.save(history, now);
            }
        }
    }

    fn open_mut(&mut self) -> Option<&mut StoredRun> {
        match self.pending.last_mut() {
            Some(Pending::Open(run)) => Some(run),
            Some(Pending::Closed(_)) | None => None,
        }
    }

    fn end_run(&mut self, now: Moment) {
        self.finish_rates(now.wall);
        match self.pending.pop() {
            Some(Pending::Open(run)) if run.is_dirty() => {
                self.pending.push(Pending::Closed(run));
            }
            Some(Pending::Open(_)) | None => {}
            Some(closed @ Pending::Closed(_)) => self.pending.push(closed),
        }
    }

    fn finish_rates(&mut self, now: SystemTime) {
        for pending in &mut self.pending {
            let run = match pending {
                Pending::Open(run) | Pending::Closed(run) => run,
            };
            for joins in run.joins.values_mut() {
                for open in joins.each_mut() {
                    open.finish_rates(now);
                }
            }
        }
    }

    pub(crate) fn heard(&mut self, datagram: Datagram, is_join_start: bool, now: Moment) {
        self.heard_at(datagram.remote, datagram, is_join_start, now);
    }

    fn heard_at(&mut self, remote: IpAddr, datagram: Datagram, is_join_start: bool, now: Moment) {
        let Some(run) = self.open_mut() else {
            return;
        };
        let (joins, is_join_start) = match run.joins.entry(remote) {
            Entry::Occupied(occupied) => (occupied.into_mut(), is_join_start),
            Entry::Vacant(vacant) => (vacant.insert(Joins::starting(&datagram)), false),
        };
        if is_join_start {
            let started = OpenJoin::rejoining(&datagram);
            joins
                .earlier
                .push(std::mem::replace(&mut joins.latest, started));
        }
        let open = &mut joins.latest;
        let traffic = datagram.direction.pick(&mut open.sent, &mut open.received);
        traffic.add(datagram.bytes);
        let rates = datagram
            .direction
            .pick(&mut open.sent_rates, &mut open.received_rates);
        rates.add(datagram.time, datagram.bytes);
        if datagram.direction.is_received() {
            open.gaps.add(datagram.time);
        }
        open.remote_ports.add(datagram.ports.remote);
        open.local_ports.add(datagram.ports.local);
        open.first = open.first.min(datagram.time);
        open.last = open.last.max(datagram.time);
        open.state = open.state.changed();
        self.health.mark_unsaved(now);
    }

    pub(crate) fn save(&mut self, history: &Database, now: Moment) -> Result<(), DatabaseError> {
        self.finish_rates(now.wall);
        if !self.pending.iter().any(Pending::is_dirty) {
            self.health = Health::Clean;
            return Ok(());
        }
        let mut failure = None;
        let mut kept = Vec::with_capacity(self.pending.len());
        for mut pending in self.pending.drain(..) {
            if !pending.is_dirty() {
                kept.push(pending);
                continue;
            }
            let is_open = matches!(pending, Pending::Open(_));
            let run = match &mut pending {
                Pending::Open(run) | Pending::Closed(run) => run,
            };
            match history.transaction(|history| write_run(history, run, now.wall)) {
                Ok(written) => {
                    run.number = Some(written.number);
                    for saved in &written.joins {
                        if let Some(open) = run
                            .joins
                            .get_mut(&saved.peer)
                            .and_then(|joins| joins.at_mut(saved.index))
                        {
                            open.state = JoinState::Saved(saved.number);
                        }
                    }
                    if is_open {
                        kept.push(pending);
                    }
                }
                Err(error) => {
                    failure.get_or_insert(error);
                    kept.push(pending);
                }
            }
        }
        self.pending = kept;
        if let Some(error) = failure {
            self.health = Health::Failing {
                since: now.instant,
                error: error.clone(),
            };
            Err(error)
        } else {
            self.health = Health::Clean;
            Ok(())
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
