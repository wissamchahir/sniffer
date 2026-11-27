mod join_columns;
mod query;
mod seen;
mod table;

#[cfg(test)]
pub(crate) mod tests;

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::iter;
use std::mem;
use std::net::IpAddr;
use std::time::{Duration, Instant, SystemTime};

use crate::capturing::Feed;
use crate::datagram::Datagram;
use crate::peers::Flow;
use crate::service::Moment;
use crate::session::Stay;
use crate::storage::database::{Database, DatabaseError, DatabaseRefusal};

use self::query::JoinNumber;
use self::table::{WrittenRun, write_run};
pub use query::{PeerHistory, PeerSummary, SniffNumber, StoredJoin};
pub(crate) use query::{everyone, peer, sessions_before};
pub use seen::SeenCounts;
#[cfg(test)]
use table::{LAYOUT_1, LAYOUT_2, LAYOUT_3, LAYOUT_4, LAYOUT_5, LAYOUT_6};
pub(crate) use table::{LAYOUTS, TABLES, add_missing_gap_columns};

pub(super) const SAVE_INTERVAL: Duration = Duration::from_secs(5);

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
        self.number().map_or(Self::Unsaved, Self::Changed)
    }
}

#[derive(Debug)]
struct OpenJoin {
    state: JoinState,
    kind: JoinKind,
    first: SystemTime,
    last: SystemTime,
    flow: Flow,
}

impl OpenJoin {
    fn starting(datagram: &Datagram) -> Self {
        Self {
            state: JoinState::Unsaved,
            kind: JoinKind::First,
            first: datagram.time,
            last: datagram.time,
            flow: Flow::starting(datagram),
        }
    }

    fn rejoining(datagram: &Datagram) -> Self {
        Self {
            kind: JoinKind::Rejoin,
            ..Self::starting(datagram)
        }
    }

    fn hear(&mut self, datagram: &Datagram) {
        self.flow.add(datagram);
        self.first = self.first.min(datagram.time);
        self.last = self.last.max(datagram.time);
        self.state = self.state.changed();
    }

    fn finish_rates(&mut self, now: SystemTime) {
        if self.flow.finish_rates(now) {
            self.state = self.state.changed();
        }
    }
}

#[derive(Debug)]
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

#[derive(Debug)]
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

    fn mark_saved(&mut self, written: &WrittenRun) {
        self.number = Some(written.number);
        for saved in &written.joins {
            if let Some(open) = self
                .joins
                .get_mut(&saved.peer)
                .and_then(|joins| joins.at_mut(saved.index))
            {
                open.state = JoinState::Saved(saved.number);
            }
        }
    }
}

#[derive(Debug)]
enum Pending {
    Open(StoredRun),
    Closed(StoredRun),
}

impl Pending {
    fn run(&self) -> &StoredRun {
        match self {
            Self::Open(run) | Self::Closed(run) => run,
        }
    }

    fn run_mut(&mut self) -> &mut StoredRun {
        match self {
            Self::Open(run) | Self::Closed(run) => run,
        }
    }

    fn is_dirty(&self) -> bool {
        self.run().is_dirty()
    }
}

#[derive(Debug, Default)]
pub(crate) struct HistoryRecorder {
    pending: Vec<Pending>,
    health: Health,
}

impl HistoryRecorder {
    pub(crate) fn health(&self) -> &Health {
        &self.health
    }

    pub(crate) fn current_number(&self) -> Option<SniffNumber> {
        let run = self.open()?;
        run.number
    }

    pub(crate) fn due(&self) -> Option<Instant> {
        self.health.due()
    }

    pub(crate) fn feed(&mut self, feed: &Feed, history: &Database, now: Moment) {
        match feed {
            Feed::Started(_) => {
                self.end_run(now);
                self.pending.push(Pending::Open(StoredRun::new()));
                drop(self.save(history, now));
            }
            Feed::Resumed(_) => {
                if self.open().is_none() {
                    self.pending.push(Pending::Open(StoredRun::new()));
                }
            }
            Feed::Datagram(datagram) => self.heard(*datagram, Stay::Kept, now),
            Feed::Paused(_) => {
                drop(self.save(history, now));
            }
            Feed::Closed(_) => {
                self.end_run(now);
                drop(self.save(history, now));
            }
        }
    }

    fn open(&self) -> Option<&StoredRun> {
        match self.pending.last() {
            Some(Pending::Open(run)) => Some(run),
            Some(Pending::Closed(_)) | None => None,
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
            for joins in pending.run_mut().joins.values_mut() {
                for open in joins.each_mut() {
                    open.finish_rates(now);
                }
            }
        }
    }

    pub(crate) fn heard(&mut self, datagram: Datagram, stay: Stay, now: Moment) {
        self.heard_at(datagram.remote, datagram, stay, now);
    }

    fn heard_at(&mut self, remote: IpAddr, datagram: Datagram, stay: Stay, now: Moment) {
        let Some(run) = self.open_mut() else {
            return;
        };
        let (joins, is_join_start_in_run) = match (run.joins.entry(remote), stay) {
            (_, Stay::Outside) => return,
            (Entry::Occupied(occupied), _) => (occupied.into_mut(), stay == Stay::Started),
            (Entry::Vacant(vacant), _) => (vacant.insert(Joins::starting(&datagram)), false),
        };
        if is_join_start_in_run {
            let started = OpenJoin::rejoining(&datagram);
            joins.earlier.push(mem::replace(&mut joins.latest, started));
        }
        joins.latest.hear(&datagram);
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
            let run = pending.run_mut();
            match history
                .transaction(|transaction_history| write_run(transaction_history, run, now.wall))
            {
                Ok(written) => {
                    run.mark_saved(&written);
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

pub(super) fn counted(count: i64) -> Result<u64, DatabaseError> {
    u64::try_from(count)
        .ok()
        .ok_or_else(|| DatabaseError::refused(DatabaseRefusal::CountBelowZero))
}
