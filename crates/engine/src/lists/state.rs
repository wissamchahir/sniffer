use std::mem;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::SystemTime;

use super::catalogue::{self, CATALOGUE, GEONAMES, ListKind, Role};
use super::details::Located;
use super::failure::Failure;
use super::index::Category;
use super::ip_types::{
    Answer, Check, Classification, Evidence, IpType, LookupAnswers, Matched, Names, PRECEDENCE,
    RegisteredFacts, Typing, is_special, reading, registered,
};
use super::ledger::{Ledger, LedgerProblem};
use super::observed::Observed;
use super::refresh;
use super::refresh::{Existing, Index, Refreshed};
use super::schedule::{ListsService, Trial};
use super::tables::{NetworkTable, NetworkTables};
use super::upkeep::{Memory, Stamp, file_name};
use crate::StaticText;
use crate::cache::{FileName, LISTS_SHELF, Shelf};
use crate::folders::{FolderError, Folders};
use crate::location::{AsNumber, Locations, Origin, Zone, ZoneCities};
use crate::lookups::Family;
use crate::service::Service;
use crate::source::{Source, Sourced, built_at};
use crate::special::{PublicAddress, Registry};

const LOCALLY_ADMINISTERED: u8 = 0b10;
const MULTICAST: u8 = 0b1;
const NOT_MAKERS: [&str; 2] = ["IEEE Registration Authority", "Private"];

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

#[derive(Clone, Debug, Default)]
pub(super) struct Upkeep {
    memory: Memory,
    pub(super) is_stale: bool,
    pub(super) is_fetching: bool,
}

#[derive(Clone, Debug)]
pub(crate) struct Shelved {
    entry: &'static catalogue::Entry,
    state: ShelvedState,
}

#[derive(Clone, Debug)]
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
    pub(super) fn new(entry: &'static catalogue::Entry) -> Self {
        Self {
            entry,
            state: ShelvedState::default(),
        }
    }

    pub(super) fn entry(&self) -> &'static catalogue::Entry {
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

    pub(super) fn stamp(&self) -> Option<&Stamp> {
        self.memory().stamp()
    }

    pub(super) fn existing(&self) -> Existing<'_> {
        Existing {
            validators: self.memory().validators(),
            records: self.records().unwrap_or(0),
            built: self.built(),
            stamp: self.stamp(),
        }
    }

    #[cfg(test)]
    pub(super) fn holding(
        entry: &'static catalogue::Entry,
        index: Option<Index>,
        is_stale: bool,
    ) -> Self {
        Self::holding_at(entry, index, is_stale, None)
    }

    #[cfg(test)]
    pub(super) fn holding_at(
        entry: &'static catalogue::Entry,
        index: Option<Index>,
        is_stale: bool,
        confirmed: Option<SystemTime>,
    ) -> Self {
        let mut shelved = Self::new(entry);
        if let Some(held_index) = index {
            shelved.hold(Arc::new(held_index));
        }
        shelved.upkeep_mut().is_stale = is_stale;
        if let Some(confirmed_at) = confirmed {
            shelved.memory_mut().succeeded(confirmed_at);
        }
        shelved
    }

    pub(super) fn hold(&mut self, index: Arc<Index>) {
        let built = index.built();
        let upkeep = mem::take(self.upkeep_mut());
        self.state = ShelvedState::Held {
            index,
            built,
            upkeep,
        };
    }

    pub(super) fn restale(&mut self, now: SystemTime) {
        let every = self.entry().every;
        let is_stale = every.is_stale(self.memory(), now);
        self.upkeep_mut().is_stale = is_stale;
    }

    pub(super) fn record(
        &mut self,
        refresh_outcome: Result<Refreshed, Failure>,
        special: &Registry,
        now: SystemTime,
    ) {
        self.upkeep_mut().is_fetching = false;
        match refresh_outcome {
            Ok(Refreshed::Unchanged) => self.memory_mut().succeeded(now),
            Ok(Refreshed::Changed {
                index,
                validators,
                stamp,
            }) => {
                install_special(special, &index);
                self.hold(Arc::new(index));
                let memory = self.memory_mut();
                memory.refreshed(validators, stamp, now);
            }
            Err(Failure::Stopped) => self.memory_mut().stopped(),
            Err(failure) => {
                let every = self.entry().every;
                self.memory_mut().failed(&failure, every, now);
            }
        }
        self.restale(now);
    }

    pub(super) fn age(&self) -> Age {
        if let ShelvedState::Held { upkeep, .. } = &self.state
            && let Some(confirmed) = upkeep.memory.confirmed()
        {
            return Age::Updated(confirmed);
        }
        if self.entry.is_built_in {
            return Age::BuiltIn;
        }
        if matches!(self.state, ShelvedState::Held { .. }) {
            return Age::Unknown;
        }
        Age::NotDownloadedYet
    }

    pub(crate) fn list_source(&self) -> Option<Source> {
        let as_of = match self.age() {
            Age::Updated(at) => at,
            Age::BuiltIn => built_at(),
            Age::NotDownloadedYet | Age::Unknown => return None,
        };
        Some(Source::list(self.entry(), as_of))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub statuses: Vec<ListStatus>,
    pub problem: Option<ListsProblem>,
    pub trial: Option<Trial>,
}

#[derive(Clone, Debug)]
pub struct Lists {
    pub(super) shelved: Vec<Shelved>,
    built_in: Locations,
    pub(super) is_idle: bool,
    pub(super) problem: Option<ListsProblem>,
    pub(super) trial: Option<Trial>,
    pub(super) should_load_cities: bool,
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
            should_load_cities: false,
            #[cfg(test)]
            snapshots: Arc::default(),
        }
    }
}

struct Hearing<'lookups> {
    address: IpAddr,
    lookups: &'lookups dyn LookupAnswers,
    names: Option<Names>,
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
    pub(super) fn memories(&self) -> impl Iterator<Item = (&'static catalogue::Entry, &Memory)> {
        self.shelved
            .iter()
            .map(|shelved| (shelved.entry(), shelved.memory()))
    }

    pub(super) fn wanted_memories(
        &self,
    ) -> impl Iterator<Item = (&'static catalogue::Entry, &Memory)> {
        self.memories()
            .filter(|(entry, _)| self.should_load_cities || !matches!(entry.kind, ListKind::Cities))
    }

    #[must_use]
    pub fn is_loading_cities(&self) -> bool {
        self.should_load_cities
            && !self.shelved.iter().any(|shelved| {
                matches!(shelved.entry().kind, ListKind::Cities) && shelved.index().is_some()
            })
    }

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
            return shelved.list_source();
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

    #[cfg(test)]
    #[must_use]
    pub fn trial(&self) -> Option<&Trial> {
        self.trial.as_ref()
    }

    #[cfg(test)]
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
                    records: shelved.records().or_else(|| built_in_records(entry)),
                    age: shelved.age(),
                    is_stale: upkeep.is_stale,
                    is_fetching: upkeep.is_fetching,
                    error: upkeep.memory.error().filter(|_| entry.is_served).cloned(),
                    credit: entry.credit.map(|credit| credit.text),
                }
            })
            .collect()
    }

    #[must_use]
    pub fn located(&self, address: impl Into<IpAddr>) -> Located {
        self.located_in(&self.locations(), address)
    }

    #[must_use]
    pub fn located_in(&self, locations: &Locations, address: impl Into<IpAddr>) -> Located {
        let ip_address = address.into();
        Located {
            is_tunnel: locations.is_tunnel(ip_address),
            country: locations
                .country(ip_address)
                .and_then(|(country, origin)| self.sourced(country, origin)),
            place: locations
                .placed(ip_address)
                .and_then(|(place, origin)| self.sourced(place, origin)),
            network: locations.network(ip_address).and_then(|network| {
                self.source_of(ListKind::is_networks).map(|source| Sourced {
                    value: network,
                    source,
                })
            }),
        }
    }

    fn sourced<T>(&self, value: T, origin: Origin) -> Option<Sourced<T>> {
        let source = match origin {
            Origin::Geofeed(key) => self.row(key).and_then(Shelved::list_source),
            Origin::Cities => self.source_of(|kind| matches!(kind, ListKind::Cities)),
            Origin::Countries => self.source_of(|kind| matches!(kind, ListKind::Countries)),
        }?;
        Some(Sourced { value, source })
    }

    #[must_use]
    pub fn maker(&self, hardware: [u8; 6]) -> Option<String> {
        self.sourced_maker(hardware).map(Sourced::into_value)
    }

    #[must_use]
    pub fn sourced_maker(&self, hardware: [u8; 6]) -> Option<Sourced<String>> {
        let [first, ..] = hardware;
        if first & (LOCALLY_ADMINISTERED | MULTICAST) != 0 {
            return None;
        }
        let (maker, shelved) = self.found(|index| {
            index
                .maker(hardware)
                .filter(|maker| {
                    !NOT_MAKERS
                        .iter()
                        .any(|name| maker.eq_ignore_ascii_case(name))
                })
                .map(str::to_owned)
        })?;
        Some(Sourced {
            value: maker,
            source: shelved.list_source()?,
        })
    }

    #[must_use]
    pub fn zone(&self, address: impl Into<IpAddr>) -> Option<Sourced<Zone>> {
        let zone = self.locations().zone(address.into())?;
        Some(Sourced {
            value: zone,
            source: ZoneCities::built_in()?.source(),
        })
    }

    #[cfg(test)]
    pub(crate) fn network(&self, address: impl Into<IpAddr>) -> Option<AsNumber> {
        self.locations().network_number(address)
    }

    #[cfg(test)]
    pub(crate) fn classify_on(
        &self,
        address: impl Into<IpAddr>,
        network: Option<AsNumber>,
        lookups: &dyn LookupAnswers,
    ) -> Classification<'static> {
        self.classify_with_source(&self.locations(), address, network, lookups)
            .0
    }

    pub(crate) fn classify_with_source(
        &self,
        locations: &Locations,
        address: impl Into<IpAddr>,
        network: Option<AsNumber>,
        lookups: &dyn LookupAnswers,
    ) -> (Classification<'static>, Option<Source>) {
        let ip_address = address.into();
        let public = locations.public(ip_address);
        let mut hearing = Hearing {
            address: ip_address,
            lookups,
            names: None,
        };
        self.settled(&mut hearing, public, network)
            .unwrap_or_else(|| (self.decide(&mut hearing), None))
    }

    fn settled(
        &self,
        hearing: &mut Hearing<'_>,
        public: Option<PublicAddress>,
        network: Option<AsNumber>,
    ) -> Option<(Classification<'static>, Option<Source>)> {
        let address = hearing.address;
        PRECEDENCE.iter().find_map(|row| match row.check {
            Check::Local => public.is_none().then(|| {
                let family = Family::of(address);
                (
                    Classification::Known(self.local(family)),
                    self.source_of(|kind| is_special(kind, family)),
                )
            }),
            Check::Listed(role) => self
                .listed(address, role, row.ip_type, network)
                .map(|(typing, source)| (Classification::Known(typing), source)),
            Check::Company(table) => self.company(network, table, row.ip_type).map(|typing| {
                (
                    Classification::Known(typing),
                    self.source_of(ListKind::is_networks),
                )
            }),
            Check::Mobile => self.mobile(hearing),
            Check::RegisteredHosting => {
                self.registered_typing(hearing, self.registered_hosting(network))
            }
            Check::RegisteredEducation => {
                self.registered_typing(hearing, self.registered_education(network))
            }
            Check::RegisteredIsp => self.registered_typing(hearing, self.registered_isp(network)),
        })
    }

    fn mobile(
        &self,
        hearing: &mut Hearing<'_>,
    ) -> Option<(Classification<'static>, Option<Source>)> {
        let heard_names = self.heard_names(hearing);
        (heard_names.mobile == Evidence::Yes && heard_names.fixed != Evidence::Yes).then(|| {
            let typing = Typing {
                ip_type: IpType::Mobile,
                matched: if heard_names.named_mobile == Evidence::Yes {
                    Matched::Hostname
                } else {
                    Matched::Registration
                },
                is_stale: false,
            };
            (heard_names.decided(typing), None)
        })
    }

    fn registered_typing(
        &self,
        hearing: &mut Hearing<'_>,
        found: Option<(Typing<'static>, Option<Source>)>,
    ) -> Option<(Classification<'static>, Option<Source>)> {
        let heard_names = self.heard_names(hearing);
        found.map(|(typing, source)| (heard_names.decided(typing), source))
    }

    fn decide(&self, hearing: &mut Hearing<'_>) -> Classification<'static> {
        let heard_names = self.heard_names(hearing);
        heard_names.decided(Typing {
            ip_type: IpType::Unknown,
            matched: Matched::Nothing,
            is_stale: self.is_network_list_stale(),
        })
    }

    fn heard_names(&self, hearing: &mut Hearing<'_>) -> Names {
        let (address, lookups) = (hearing.address, hearing.lookups);
        *hearing
            .names
            .get_or_insert_with(|| self.names(address, lookups))
    }

    fn names(&self, address: IpAddr, lookups: &dyn LookupAnswers) -> Names {
        let tables = self.tables();
        let hostname = lookups.hostname(address);
        let named = |says: fn(&NetworkTables, &str) -> bool| {
            reading(hostname, |answered_hostname| {
                answered_hostname.is_verified && says(tables, answered_hostname.name)
            })
        };
        let fixed = named(NetworkTables::is_a_fixed_line_name);
        let named_mobile = named(NetworkTables::is_a_mobile_line_name);
        let registered_mobile = reading(lookups.registered(address), |registered| {
            registered
                .name
                .iter()
                .chain(&registered.remarks)
                .any(|text| tables.has_a_mobile_network(text))
        });
        Names {
            fixed,
            named_mobile,
            mobile: named_mobile.or(registered_mobile),
        }
    }

    fn local(&self, family: Family) -> Typing<'static> {
        let held = self.held(|kind| is_special(kind, family));
        let matched = CATALOGUE
            .iter()
            .find(|entry| is_special(&entry.kind, family))
            .map_or(Matched::Nothing, |entry| Matched::List(entry.owner));
        Typing {
            ip_type: IpType::Local,
            matched,
            is_stale: held.is_some_and(Shelved::is_stale),
        }
    }

    fn listed(
        &self,
        address: IpAddr,
        wanted: Role,
        ip_type: IpType,
        network: Option<AsNumber>,
    ) -> Option<(Typing<'static>, Option<Source>)> {
        if wanted == Role::Satellite
            && network.is_some_and(|present_network| {
                !self
                    .tables()
                    .has_network(NetworkTable::SatelliteFeed, present_network.number())
            })
        {
            return None;
        }
        self.shelved.iter().find_map(|shelved| {
            let entry = shelved.entry();
            let ListKind::Addresses { role, .. } = &entry.kind else {
                return None;
            };
            if *role != wanted {
                return None;
            }
            let blocks = shelved.index().and_then(Index::blocks)?;
            blocks.has_address(address).then(|| {
                (
                    Typing {
                        ip_type,
                        matched: Matched::List(entry.owner),
                        is_stale: shelved.is_stale(),
                    },
                    shelved.list_source(),
                )
            })
        })
    }

    fn company(
        &self,
        network: Option<AsNumber>,
        table: NetworkTable,
        ip_type: IpType,
    ) -> Option<Typing<'static>> {
        let present_network = network?;
        let name = self.tables().company(table, present_network.number())?;
        Some(Typing {
            ip_type,
            matched: Matched::Company {
                name: Arc::clone(name),
                network: present_network,
            },
            is_stale: self
                .shelved
                .iter()
                .filter(|shelved| {
                    matches!(shelved.entry().kind, ListKind::Networks | ListKind::Tables)
                })
                .any(Shelved::is_stale),
        })
    }

    fn registered_hosting(
        &self,
        network: Option<AsNumber>,
    ) -> Option<(Typing<'static>, Option<Source>)> {
        let present_network = network?;
        let facts = self.registered_facts(present_network);
        let (Category::Hosting, shelved) = facts.category? else {
            return None;
        };
        let (highest, share_shelved) = facts.share?;
        let highest_count = highest.unwrap_or_default();
        let is_flagged = facts.flagged.is_some();
        let tables = self.tables();
        if highest_count >= tables.hosting_share_cap()
            && !(is_flagged && highest_count <= tables.flagged_hosting_share_cap())
        {
            return None;
        }
        let is_stale = self.is_registered_stale(shelved)
            || share_shelved.is_stale()
            || facts
                .flagged
                .is_some_and(|((), flagged_shelved)| flagged_shelved.is_stale());
        Some(registered(
            IpType::Hosting,
            shelved,
            present_network,
            is_stale,
        ))
    }

    fn registered_education(
        &self,
        network: Option<AsNumber>,
    ) -> Option<(Typing<'static>, Option<Source>)> {
        let filtered_network = network.filter(|present_network| {
            !self
                .tables()
                .has_network(NetworkTable::NotEducation, present_network.number())
        })?;
        let (Category::Education, shelved) = self.registered_facts(filtered_network).category?
        else {
            return None;
        };
        Some(registered(
            IpType::Education,
            shelved,
            filtered_network,
            self.is_registered_stale(shelved),
        ))
    }

    fn registered_isp(
        &self,
        network: Option<AsNumber>,
    ) -> Option<(Typing<'static>, Option<Source>)> {
        let present_network = network?;
        let facts = self.registered_facts(present_network);
        let ((Some((Some(_), shelved)), _) | (_, Some((Category::Isp, shelved)))) =
            (facts.share, facts.category)
        else {
            return None;
        };
        Some(registered(
            IpType::Isp,
            shelved,
            present_network,
            self.is_registered_stale(shelved),
        ))
    }

    fn registered_facts(&self, network: AsNumber) -> RegisteredFacts<'_> {
        RegisteredFacts {
            category: self.found(|index| index.category(network).copied()),
            share: self.found(|index| index.shares().map(|shares| shares.of(&network).copied())),
            flagged: self.found(|index| index.has_network(network).then_some(())),
        }
    }

    fn tables(&self) -> &NetworkTables {
        match self.found(Index::tables) {
            Some((tables, _)) => tables,
            None => NetworkTables::built_in(),
        }
    }

    fn is_registered_stale(&self, shelved: &Shelved) -> bool {
        self.is_network_list_stale() || shelved.is_stale()
    }

    fn is_network_list_stale(&self) -> bool {
        self.held(ListKind::is_networks)
            .is_some_and(Shelved::is_stale)
    }

    #[must_use]
    pub fn observe(&self, address: impl Into<IpAddr>, lookups: &dyn LookupAnswers) -> Observed {
        self.observe_in(&self.locations(), address, lookups)
    }

    #[must_use]
    pub fn observe_in(
        &self,
        locations: &Locations,
        address: impl Into<IpAddr>,
        lookups: &dyn LookupAnswers,
    ) -> Observed {
        let ip_address = address.into();
        let network = locations.network_number(ip_address);
        let (classification, classification_source) =
            self.classify_with_source(locations, ip_address, network, lookups);
        Observed {
            address: ip_address,
            network,
            organization: match lookups.registered(ip_address) {
                Answer::Found(registered) => registered.organization().map(str::to_owned),
                Answer::Waiting | Answer::Offline | Answer::Nothing => None,
            },
            country: None,
            ports: Vec::new(),
            classification,
            classification_source,
        }
    }
}

#[derive(Debug)]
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

    pub(super) fn load_ledger(&mut self) -> Result<Vec<(String, Memory)>, ListsProblem> {
        let cache = &self.shelf;
        self.ledger.load(cache).map_err(ListsProblem::Ledger)
    }

    pub(super) fn sweep(&self, memories: &[(String, Memory)]) {
        if self.ledger.is_holding()
            && let Ok(files) = self.shelf.names()
        {
            for file in self.orphans(memories, files) {
                drop(self.shelf.remove(&file));
            }
        }
    }

    fn orphans(&self, memories: &[(String, Memory)], files: Vec<FileName>) -> Vec<FileName> {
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
        files
            .into_iter()
            .filter(|file| !self.ledger.has_file(file) && !named.contains(file))
            .collect()
    }

    pub(super) fn shelve(&self, memories: &mut Vec<(String, Memory)>) -> Shelving {
        let mut problems = Vec::new();
        let remembered: Vec<(&'static catalogue::Entry, Memory)> = CATALOGUE
            .iter()
            .map(|entry| {
                let memory = memories
                    .iter()
                    .position(|(key, _)| key == entry.key)
                    .map_or_default(|position| memories.swap_remove(position).1);
                (entry, memory)
            })
            .collect();
        let loads = loaded_together(&self.shelf, &remembered);
        let shelved = remembered
            .into_iter()
            .zip(loads)
            .map(|((entry, memory), load)| {
                let (index, loaded_memory) = match load {
                    Ok(Some(index)) => (Some(index), memory),
                    Ok(None) => (None, memory.without_index()),
                    Err(problem) => {
                        problems.push(ListsProblem::Unreadable(problem.clone()));
                        (None, memory.without_index().with_error(problem))
                    }
                };
                let mut shelved = Shelved::new(entry);
                *shelved.memory_mut() = loaded_memory;
                if let Some(loaded_index) = index {
                    shelved.hold(Arc::new(loaded_index));
                }
                shelved
            })
            .collect();
        Shelving { shelved, problems }
    }
}

pub(super) struct Shelving {
    pub(super) shelved: Vec<Shelved>,
    pub(super) problems: Vec<ListsProblem>,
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

fn built_in_records(entry: &catalogue::Entry) -> Option<usize> {
    (entry.is_built_in && !entry.is_served && matches!(entry.kind, ListKind::Tables))
        .then(|| NetworkTables::built_in().records())
}

pub(super) fn retiring(
    entry: &catalogue::Entry,
    held: Option<&Stamp>,
    refresh_outcome: &Result<Refreshed, Failure>,
) -> Option<FileName> {
    let Ok(Refreshed::Changed {
        stamp: Some(stamp), ..
    }) = refresh_outcome
    else {
        return None;
    };
    let present_held = held?;
    if present_held == stamp {
        return None;
    }
    file_name(entry, Some(present_held))
}

pub(super) fn problem(problems: &[ListsProblem]) -> Option<ListsProblem> {
    match problems {
        [] => None,
        [problem] => Some(problem.clone()),
        many => Some(ListsProblem::Many(many.to_vec())),
    }
}

fn loaded_together(
    cache: &Shelf,
    remembered: &[(&'static catalogue::Entry, Memory)],
) -> Vec<Result<Option<Index>, Failure>> {
    let loads: Vec<OnceLock<Result<Option<Index>, Failure>>> =
        remembered.iter().map(|_| OnceLock::new()).collect();
    let next = AtomicUsize::new(0);
    let work = || {
        loop {
            let position = next.fetch_add(1, Ordering::Relaxed);
            let Some(((entry, memory), load)) = remembered.get(position).zip(loads.get(position))
            else {
                break;
            };
            drop(load.set(refresh::load(entry, cache, memory.stamp())));
        }
    };
    let helpers = thread::available_parallelism()
        .map_or(0, |count| count.get().saturating_sub(1))
        .min(remembered.len());
    thread::scope(|scope| {
        for _ in 0..helpers {
            drop(
                thread::Builder::new()
                    .name(<ListsService as Service>::THREAD.to_owned())
                    .spawn_scoped(scope, work),
            );
        }
        work();
    });
    loads
        .into_iter()
        .map(|load| load.into_inner().unwrap_or(Ok(None)))
        .collect()
}

pub(super) fn install_special(special: &Registry, index: &Index) {
    if let Some(blocks) = index.special() {
        special.install(blocks);
    }
}
