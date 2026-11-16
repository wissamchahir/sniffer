use std::sync::Arc;
#[cfg(test)]
use std::sync::atomic::AtomicUsize;
#[cfg(test)]
use std::sync::atomic::Ordering;
use std::time::SystemTime;

use super::catalogue::{CATALOGUE, CatalogueEntry, GEONAMES, ListKind};
use super::failure::Failure;
use super::ledger::{Ledger, LedgerProblem};
use super::refresh;
use super::refresh::{Existing, Index, Refreshed};
use super::schedule::{ListsService, Trial, Watching};
use super::upkeep::{Memory, Stamp, file_name};
use crate::StaticText;
use crate::cache::{FileName, LISTS_SHELF, Shelf};
use crate::folders::{FolderError, Folders};
use crate::location::Locations;
use crate::service::Moment;
use crate::source::{Source, built_at};
use crate::special::Registry;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Age {
    NotDownloadedYet,
    BuiltIn,
    Updated(SystemTime),
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ListsProblem {
    Unwatched,
    Folder(FolderError),
    Ledger(LedgerProblem),
    Unreadable(Failure),
    Many(Vec<ListsProblem>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListStatus {
    pub key: &'static str,
    pub owner: &'static str,
    pub records: Option<usize>,
    pub age: Age,
    pub is_stale: bool,
    pub is_fetching: bool,
    pub error: Option<Failure>,
    pub credit: Option<&'static str>,
}

#[derive(Clone, Default)]
pub(super) struct Upkeep {
    memory: Memory,
    pub(super) is_stale: bool,
    pub(super) is_fetching: bool,
}

#[derive(Clone)]
pub(crate) struct Shelved {
    entry: &'static CatalogueEntry,
    state: ShelvedState,
}

#[derive(Clone)]
enum ShelvedState {
    Empty(Upkeep),
    Held {
        index: Arc<Index>,
        built: Option<SystemTime>,
        upkeep: Upkeep,
    },
}

impl Default for ShelvedState {
    fn default() -> Self {
        Self::Empty(Upkeep::default())
    }
}

impl Shelved {
    pub(super) fn new(entry: &'static CatalogueEntry) -> Self {
        Self {
            entry,
            state: ShelvedState::default(),
        }
    }

    pub(super) fn entry(&self) -> &'static CatalogueEntry {
        self.entry
    }

    fn upkeep(&self) -> &Upkeep {
        match &self.state {
            ShelvedState::Empty(upkeep) | ShelvedState::Held { upkeep, .. } => upkeep,
        }
    }

    pub(super) fn upkeep_mut(&mut self) -> &mut Upkeep {
        match &mut self.state {
            ShelvedState::Empty(upkeep) | ShelvedState::Held { upkeep, .. } => upkeep,
        }
    }

    pub(super) fn memory(&self) -> &Memory {
        &self.upkeep().memory
    }

    pub(super) fn memory_mut(&mut self) -> &mut Memory {
        &mut self.upkeep_mut().memory
    }

    pub(super) fn index(&self) -> Option<&Index> {
        match &self.state {
            ShelvedState::Empty(_) => None,
            ShelvedState::Held { index, .. } => Some(index),
        }
    }

    pub(super) fn records(&self) -> Option<usize> {
        match &self.state {
            ShelvedState::Empty(_) => None,
            ShelvedState::Held { index, .. } => Some(index.records()),
        }
    }

    pub(super) fn built(&self) -> Option<SystemTime> {
        match &self.state {
            ShelvedState::Empty(_) => None,
            ShelvedState::Held { built, .. } => *built,
        }
    }

    pub(super) fn is_stale(&self) -> bool {
        self.upkeep().is_stale
    }

    pub(super) fn existing(&self) -> Existing<'_> {
        Existing {
            validators: self.memory().validators(),
            records: self.records().unwrap_or(0),
            built: self.built(),
            stamp: self.memory().stamp(),
        }
    }

    #[cfg(test)]
    pub(super) fn holding(
        entry: &'static CatalogueEntry,
        index: Option<Index>,
        is_stale: bool,
    ) -> Self {
        Self::holding_at(entry, index, is_stale, None)
    }

    #[cfg(test)]
    pub(super) fn holding_at(
        entry: &'static CatalogueEntry,
        index: Option<Index>,
        is_stale: bool,
        confirmed: Option<SystemTime>,
    ) -> Self {
        let mut shelved = Self::new(entry);
        if let Some(index) = index {
            shelved.hold(Arc::new(index));
        }
        shelved.upkeep_mut().is_stale = is_stale;
        if let Some(confirmed) = confirmed {
            shelved.memory_mut().succeeded(confirmed);
        }
        shelved
    }

    pub(super) fn hold(&mut self, index: Arc<Index>) {
        let built = index.built();
        let upkeep = std::mem::take(self.upkeep_mut());
        self.state = ShelvedState::Held {
            index,
            built,
            upkeep,
        };
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub statuses: Vec<ListStatus>,
    pub problem: Option<ListsProblem>,
    pub trial: Option<Trial>,
}

#[derive(Clone)]
pub struct Lists {
    pub(super) shelved: Vec<Shelved>,
    built_in: Locations,
    pub(super) is_idle: bool,
    pub(super) problem: Option<ListsProblem>,
    pub(super) trial: Option<Trial>,
    #[cfg(test)]
    snapshots: Arc<AtomicUsize>,
}

impl Default for Lists {
    fn default() -> Self {
        Self {
            shelved: Vec::new(),
            built_in: Locations::built_in(),
            is_idle: false,
            problem: None,
            trial: None,
            #[cfg(test)]
            snapshots: Arc::default(),
        }
    }
}

#[cfg(test)]
impl Lists {
    pub(super) fn holding(shelved: Vec<Shelved>) -> Self {
        Self {
            shelved,
            ..Self::default()
        }
    }

    pub(crate) fn snapshot_count(&self) -> usize {
        self.snapshots.load(Ordering::Acquire)
    }
}

impl Lists {
    #[must_use]
    pub fn is_idle(&self) -> bool {
        self.is_idle
    }

    #[must_use]
    pub fn locations(&self) -> Locations {
        #[cfg(test)]
        self.snapshots.fetch_add(1, Ordering::AcqRel);
        let mut locations = self.built_in.clone();
        for shelved in &self.shelved {
            if let Some(index) = shelved.index() {
                index.install(shelved.entry().key, &mut locations);
            }
        }
        locations
    }

    pub(super) fn found<'lists, T>(
        &'lists self,
        pick: impl Fn(&'lists Index) -> Option<T>,
    ) -> Option<(T, &'lists Shelved)> {
        self.shelved.iter().find_map(|shelved| {
            shelved
                .index()
                .and_then(&pick)
                .map(|found| (found, shelved))
        })
    }

    pub(super) fn held(&self, is_wanted: impl Fn(&ListKind) -> bool) -> Option<&Shelved> {
        self.shelved
            .iter()
            .find(|shelved| is_wanted(&shelved.entry().kind))
    }

    pub(crate) fn source_of(&self, is_wanted: impl Fn(&ListKind) -> bool) -> Option<Source> {
        if let Some(shelved) = self.held(&is_wanted) {
            return list_source(shelved);
        }
        CATALOGUE
            .iter()
            .find(|entry| entry.is_built_in && is_wanted(&entry.kind))
            .map(|entry| Source::list(entry, built_at()))
    }

    pub(super) fn row(&self, key: &str) -> Option<&Shelved> {
        self.shelved
            .iter()
            .find(|shelved| shelved.entry().key == key)
    }

    pub(super) fn row_mut(&mut self, key: &str) -> Option<&mut Shelved> {
        self.shelved
            .iter_mut()
            .find(|shelved| shelved.entry().key == key)
    }

    #[must_use]
    pub fn is_loaded(&self) -> bool {
        !self.shelved.is_empty()
    }

    #[must_use]
    pub fn trial(&self) -> Option<&Trial> {
        self.trial.as_ref()
    }

    #[must_use]
    pub fn problem(&self) -> Option<&ListsProblem> {
        self.problem.as_ref()
    }

    #[must_use]
    pub fn report(&self) -> Report {
        Report {
            statuses: self.statuses(),
            problem: self.problem.clone(),
            trial: self.trial.clone(),
        }
    }

    #[must_use]
    pub fn statuses(&self) -> Vec<ListStatus> {
        self.shelved
            .iter()
            .map(|shelved| {
                let entry = shelved.entry();
                let upkeep = shelved.upkeep();
                ListStatus {
                    key: entry.key,
                    owner: entry.owner,
                    records: shelved.records(),
                    age: age(shelved),
                    is_stale: upkeep.is_stale,
                    is_fetching: upkeep.is_fetching,
                    error: upkeep.memory.error().cloned(),
                    credit: entry.credit.map(|credit| credit.text),
                }
            })
            .collect()
    }
}

#[must_use]
pub fn credits() -> Vec<(StaticText<'static>, StaticText<'static>)> {
    CATALOGUE
        .iter()
        .filter_map(|entry| entry.credit)
        .chain([GEONAMES])
        .fold(Vec::new(), |mut credits, credit| {
            if !credits.iter().any(|&(owner, _)| owner == credit.owner) {
                credits.push((credit.owner, credit.text));
            }
            credits
        })
}

pub(super) fn age(shelved: &Shelved) -> Age {
    if let ShelvedState::Held { upkeep, .. } = &shelved.state
        && let Some(confirmed) = upkeep.memory.confirmed()
    {
        return Age::Updated(confirmed);
    }
    if shelved.entry.is_built_in {
        return Age::BuiltIn;
    }
    if matches!(shelved.state, ShelvedState::Held { .. }) {
        return Age::Unknown;
    }
    Age::NotDownloadedYet
}

pub(crate) fn list_source(shelved: &Shelved) -> Option<Source> {
    let as_of = match age(shelved) {
        Age::Updated(at) => at,
        Age::BuiltIn => built_at(),
        Age::NotDownloadedYet | Age::Unknown => return None,
    };
    Some(Source::list(shelved.entry(), as_of))
}

pub(super) struct ListCache {
    pub(super) shelf: Shelf,
    pub(super) ledger: Ledger,
}

impl ListCache {
    pub(super) fn open(folders: &Folders) -> Result<Self, FolderError> {
        let shelf = folders.cache(LISTS_SHELF)?;
        let ledger = Ledger::new();
        shelf.sweep();
        Ok(Self { shelf, ledger })
    }
}

impl ListsService {
    pub(super) fn load(&mut self, place: &mut ListCache, now: Moment) {
        let mut problems = Vec::new();
        let mut memories = match load_ledger(place, &mut problems) {
            Some(memories) => {
                sweep(place, &memories);
                memories
            }
            None => Vec::new(),
        };
        let lists = shelve(place, &mut memories, &mut problems);
        self.publish(lists, now, &problems);
    }

    fn publish(&mut self, shelved: Vec<Shelved>, now: Moment, problems: &[ListsProblem]) {
        let special = Arc::clone(&self.special);
        self.lists.update(|published| {
            published.shelved = shelved
                .into_iter()
                .map(|mut shelved| {
                    if let Some(index) = shelved.index() {
                        install_special(&special, index);
                    }
                    let is_stale = shelved.entry().every.is_stale(shelved.memory(), now.wall);
                    shelved.upkeep_mut().is_stale = is_stale;
                    shelved
                })
                .collect();
        });
        if let Some(problem) = problem(problems) {
            self.publish_problem(Some(problem));
        }
    }

    pub(super) fn publish_problem(&mut self, problem: Option<ListsProblem>) {
        let watch = matches!(self.watching, Watching::Unwatched).then_some(ListsProblem::Unwatched);
        let problem = match (watch, problem) {
            (Some(watch), Some(problem)) => Some(ListsProblem::Many(vec![watch, problem])),
            (Some(watch), None) => Some(watch),
            (None, problem) => problem,
        };
        let _ = self.lists.update_if(
            |lists| lists.problem != problem,
            |lists| lists.problem.clone_from(&problem),
        );
    }
}

pub(super) fn retiring(
    entry: &CatalogueEntry,
    held: Option<&Stamp>,
    result: &Result<Refreshed, Failure>,
) -> Option<FileName> {
    let Ok(Refreshed::Changed {
        stamp: Some(stamp), ..
    }) = result
    else {
        return None;
    };
    let held = held?;
    if held == stamp {
        return None;
    }
    file_name(entry, Some(held))
}

pub(super) fn record(
    shelved: &mut Shelved,
    result: Result<Refreshed, Failure>,
    special: &Registry,
    now: SystemTime,
) {
    shelved.upkeep_mut().is_fetching = false;
    match result {
        Ok(Refreshed::Unchanged) => shelved.memory_mut().succeeded(now),
        Ok(Refreshed::Changed {
            index,
            validators,
            stamp,
        }) => {
            install_special(special, &index);
            shelved.hold(Arc::new(index));
            let memory = shelved.memory_mut();
            memory.refreshed(validators, stamp, now);
        }
        Err(Failure::Stopped) => shelved.memory_mut().stopped(),
        Err(failure) => {
            let every = shelved.entry().every;
            shelved.memory_mut().failed(&failure, every, now);
        }
    }
    let every = shelved.entry().every;
    let is_stale = every.is_stale(shelved.memory(), now);
    shelved.upkeep_mut().is_stale = is_stale;
}

pub(super) fn problem(problems: &[ListsProblem]) -> Option<ListsProblem> {
    match problems {
        [] => None,
        [problem] => Some(problem.clone()),
        many => Some(ListsProblem::Many(many.to_vec())),
    }
}

fn load_ledger(
    place: &mut ListCache,
    problems: &mut Vec<ListsProblem>,
) -> Option<Vec<(String, Memory)>> {
    let cache = &place.shelf;
    match place.ledger.load(cache) {
        Ok(memories) => Some(memories),
        Err(problem) => {
            problems.push(ListsProblem::Ledger(problem));
            None
        }
    }
}

fn sweep(place: &mut ListCache, memories: &[(String, Memory)]) {
    let named: Vec<FileName> = CATALOGUE
        .iter()
        .filter_map(|entry| {
            let stamp = memories
                .iter()
                .find(|(key, _)| key == entry.key)
                .and_then(|(_, memory)| memory.stamp());
            file_name(entry, stamp)
        })
        .collect();
    if place.ledger.is_holding()
        && let Ok(files) = place.shelf.names()
    {
        for file in files {
            if !place.ledger.has_file(&file) && !named.contains(&file) {
                let _ = place.shelf.remove(&file);
            }
        }
    }
}

fn shelve(
    place: &ListCache,
    memories: &mut Vec<(String, Memory)>,
    problems: &mut Vec<ListsProblem>,
) -> Vec<Shelved> {
    let cache = &place.shelf;
    CATALOGUE
        .iter()
        .map(|entry| {
            let memory = memories
                .iter()
                .position(|(key, _)| key == entry.key)
                .map_or_default(|position| memories.swap_remove(position).1);
            let (index, memory) = match refresh::load(entry, cache, memory.stamp()) {
                Ok(Some(index)) => (Some(index), memory),
                Ok(None) => (None, memory.without_index()),
                Err(problem) => {
                    problems.push(ListsProblem::Unreadable(problem.clone()));
                    (None, memory.without_index().with_error(problem))
                }
            };
            let mut shelved = Shelved::new(entry);
            *shelved.memory_mut() = memory;
            if let Some(index) = index {
                shelved.hold(Arc::new(index));
            }
            shelved
        })
        .collect()
}

fn install_special(special: &Registry, index: &Index) {
    if let Some(blocks) = index.special() {
        special.install(blocks);
    }
}
