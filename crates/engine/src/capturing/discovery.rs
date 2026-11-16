use std::net::IpAddr;

use crate::adapter::{
    self, Absence, Adapter, AdapterId, CaptureAdapter, Choice, ListFailure, Origin, choose, chosen,
    find,
};
use crate::npcap::{Npcap, NpcapProblem};
use crate::service::Cause;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    Unchecked,
    Found(CaptureAdapter),
    Absent(Absence),
    Unlisted(ListFailure),
}

impl Source {
    #[must_use]
    pub fn is_listed(&self) -> bool {
        matches!(self, Self::Found(_) | Self::Absent(_))
    }

    #[must_use]
    pub fn is_found(&self) -> bool {
        matches!(self, Self::Found(_))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StartRefusal {
    Stopped,
    Unchecked,
    Npcap(NpcapProblem),
    NoAutomaticAdapter,
    UnknownAdapter(AdapterId),
    AdapterWithoutAddress(AdapterId),
    Unlisted(ListFailure),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Listing {
    adapters: Vec<Adapter>,
    internet_address: Option<IpAddr>,
}

impl Listing {
    pub(crate) fn new(adapters: Vec<Adapter>, internet_address: Option<IpAddr>) -> Self {
        Self {
            adapters,
            internet_address,
        }
    }

    pub(super) fn is_holding(&self, adapter: &CaptureAdapter) -> bool {
        match adapter.origin {
            Origin::ThisComputer | Origin::Chosen => {
                find(&self.adapters, adapter, self.internet_address).is_some_and(|found| {
                    found.name == adapter.name && found.network == adapter.network
                })
            }
            Origin::Console(_) => adapter.is_listed(&self.adapters),
        }
    }

    pub(super) fn find(&self, adapter: &CaptureAdapter) -> Option<CaptureAdapter> {
        find(&self.adapters, adapter, self.internet_address)
    }

    pub(super) fn adapters(&self) -> &[Adapter] {
        &self.adapters
    }

    pub(super) fn automatic(&self) -> Option<CaptureAdapter> {
        choose(&self.adapters, self.internet_address)
    }

    pub(super) fn chosen(&self, id: &AdapterId) -> Result<CaptureAdapter, Absence> {
        chosen(&self.adapters, id)
    }

    pub(super) fn console(&self) -> Option<CaptureAdapter> {
        adapter::console(&self.adapters)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Environment {
    Unchecked,
    Broken(NpcapProblem),
    Detected(Npcap),
    Listed { npcap: Npcap, listing: Listing },
    Unlisted { npcap: Npcap, reason: ListFailure },
}

impl Environment {
    fn npcap(&self) -> Option<Result<Npcap, NpcapProblem>> {
        match self {
            Self::Unchecked => None,
            Self::Broken(problem) => Some(Err(*problem)),
            Self::Detected(npcap) | Self::Listed { npcap, .. } | Self::Unlisted { npcap, .. } => {
                Some(Ok(*npcap))
            }
        }
    }

    fn listing(&self) -> Option<&Listing> {
        match self {
            Self::Listed { listing, .. } => Some(listing),
            Self::Unchecked | Self::Broken(_) | Self::Detected(_) | Self::Unlisted { .. } => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum AdapterWatch {
    Unwatched,
    Watching { failure: Option<Cause> },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Discovery {
    environment: Environment,
    watch: AdapterWatch,
    choice: Choice,
}

impl Default for Discovery {
    fn default() -> Self {
        Self {
            environment: Environment::Unchecked,
            watch: AdapterWatch::Unwatched,
            choice: Choice::Automatic,
        }
    }
}

impl Discovery {
    pub(super) fn npcap(&self) -> Option<Result<Npcap, NpcapProblem>> {
        self.environment.npcap()
    }

    pub(super) fn is_settled(&self) -> bool {
        !matches!(
            &self.environment,
            Environment::Unchecked | Environment::Detected(_)
        )
    }

    pub(super) fn source(&self) -> Source {
        match &self.environment {
            Environment::Listed { listing, .. } => match &self.choice {
                Choice::Automatic => listing
                    .automatic()
                    .map_or(Source::Absent(Absence::NoAdapter), Source::Found),
                Choice::Chosen(id) => match listing.chosen(id) {
                    Ok(adapter) => Source::Found(adapter),
                    Err(absence) => Source::Absent(absence),
                },
            },
            Environment::Unlisted { reason, .. } => Source::Unlisted(reason.clone()),
            Environment::Unchecked | Environment::Broken(_) | Environment::Detected(_) => {
                Source::Unchecked
            }
        }
    }

    pub(super) fn startable(&self) -> Result<CaptureAdapter, StartRefusal> {
        match self.source() {
            Source::Found(adapter) => Ok(adapter),
            Source::Absent(absence) => Err(match absence {
                Absence::NoAdapter => StartRefusal::NoAutomaticAdapter,
                Absence::UnknownAdapter(id) => StartRefusal::UnknownAdapter(id),
                Absence::NoAddress(id) => StartRefusal::AdapterWithoutAddress(id),
            }),
            Source::Unlisted(reason) => Err(StartRefusal::Unlisted(reason)),
            Source::Unchecked => Err(match self.environment.npcap() {
                Some(Err(problem)) => StartRefusal::Npcap(problem),
                _ => StartRefusal::Unchecked,
            }),
        }
    }

    pub(super) fn adapters(&self) -> &[Adapter] {
        self.environment.listing().map_or(&[], Listing::adapters)
    }

    pub(super) fn automatic(&self) -> Option<CaptureAdapter> {
        self.environment.listing().and_then(Listing::automatic)
    }

    pub(super) fn listing(&self) -> Option<&Listing> {
        self.environment.listing()
    }

    pub(super) fn is_following_adapters(&self) -> bool {
        matches!(self.watch, AdapterWatch::Watching { .. })
    }

    pub(super) fn watch_failure(&self) -> Option<&Cause> {
        match &self.watch {
            AdapterWatch::Unwatched => None,
            AdapterWatch::Watching { failure } => failure.as_ref(),
        }
    }

    pub(super) fn watch_failed(&mut self, cause: Cause) {
        if let AdapterWatch::Watching { failure } = &mut self.watch {
            failure.get_or_insert(cause);
        }
    }

    pub(super) fn choice(&self) -> &Choice {
        &self.choice
    }

    pub(super) fn choose(&mut self, choice: Choice) {
        self.choice = choice;
    }

    pub(super) fn follow_adapters(&mut self, is_following: bool) {
        if !is_following {
            self.watch = AdapterWatch::Unwatched;
        } else if !self.is_following_adapters() {
            self.watch = AdapterWatch::Watching { failure: None };
        }
    }

    pub(super) fn detected(&mut self, detection: Result<Npcap, NpcapProblem>) {
        self.environment = match detection {
            Ok(npcap) => Environment::Detected(npcap),
            Err(problem) => Environment::Broken(problem),
        };
    }

    pub(super) fn listed(&mut self, listing: Result<Listing, ListFailure>) -> Option<Listing> {
        let Some(Ok(npcap)) = self.environment.npcap() else {
            return None;
        };
        match listing {
            Ok(listing) => {
                self.environment = Environment::Listed {
                    npcap,
                    listing: listing.clone(),
                };
                Some(listing)
            }
            Err(reason) => {
                self.environment = Environment::Unlisted { npcap, reason };
                None
            }
        }
    }
}

#[cfg(test)]
mod tests;
