use std::path::Path;
use std::sync::Arc;
use std::time::SystemTime;

use super::super::catalogue::{CatalogueEntry, ListKind};
use super::super::failure::{Failure, SavedFailure};
use super::super::formats::{self, ParseError};
use super::super::index::{Blocks, Categories, Category, Makers, Networks, Shares};
use super::super::tables::NetworkTables;
use super::super::upkeep::{Stamp, file_name};
use super::failures::unreadable;
use crate::cache::Shelf;
use crate::location::{AsNumber, Cities, Locations, MaxMindDatabase, MaxMindLayout};
use crate::message::Message;
use crate::special::SpecialBlocks;

pub(crate) enum Index {
    Blocks(Blocks),
    Categories(Categories),
    Networks(Networks),
    Shares(Shares),
    Makers(Makers),
    Special(SpecialBlocks),
    Database(Arc<MaxMindDatabase>),
    Cities(Arc<Cities>),
    Tables(NetworkTables),
}

impl Index {
    pub(crate) fn records(&self) -> usize {
        match self {
            Self::Blocks(blocks) => blocks.records(),
            Self::Categories(categories) => categories.records(),
            Self::Networks(networks) => networks.records(),
            Self::Shares(shares) => shares.records(),
            Self::Makers(makers) => makers.records(),
            Self::Special(blocks) => blocks.records(),
            Self::Database(database) => database.records(),
            Self::Cities(cities) => cities.records(),
            Self::Tables(tables) => tables.records(),
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        match self {
            Self::Database(database) => database.is_empty(),
            Self::Cities(cities) => cities.is_empty(),
            Self::Blocks(_)
            | Self::Categories(_)
            | Self::Networks(_)
            | Self::Shares(_)
            | Self::Makers(_)
            | Self::Special(_)
            | Self::Tables(_) => self.records() == 0,
        }
    }

    pub(crate) fn walked(self) -> Result<Self, ParseError> {
        let walked = match &self {
            Self::Database(database) => database.walked(),
            Self::Cities(cities) => cities.walked(),
            Self::Blocks(_)
            | Self::Categories(_)
            | Self::Networks(_)
            | Self::Shares(_)
            | Self::Makers(_)
            | Self::Special(_)
            | Self::Tables(_) => return Ok(self),
        };
        match walked {
            Ok(_) => Ok(self),
            Err(error) => Err(ParseError::GeoIp(error)),
        }
    }

    pub(crate) fn settled(self, path: &Path) -> Self {
        match self {
            Self::Cities(cities) => Self::Cities(cities.remapped(path).map_or(cities, Arc::new)),
            Self::Blocks(_)
            | Self::Categories(_)
            | Self::Networks(_)
            | Self::Shares(_)
            | Self::Makers(_)
            | Self::Special(_)
            | Self::Database(_)
            | Self::Tables(_) => self,
        }
    }

    pub(crate) fn built(&self) -> Option<SystemTime> {
        match self {
            Self::Database(database) => database.built(),
            Self::Cities(cities) => cities.built(),
            Self::Blocks(_)
            | Self::Categories(_)
            | Self::Networks(_)
            | Self::Shares(_)
            | Self::Makers(_)
            | Self::Special(_)
            | Self::Tables(_) => None,
        }
    }

    pub(crate) fn blocks(&self) -> Option<&Blocks> {
        match self {
            Self::Blocks(blocks) => Some(blocks),
            Self::Categories(_)
            | Self::Networks(_)
            | Self::Shares(_)
            | Self::Makers(_)
            | Self::Special(_)
            | Self::Database(_)
            | Self::Cities(_)
            | Self::Tables(_) => None,
        }
    }

    pub(crate) fn categories(&self) -> Option<&Categories> {
        match self {
            Self::Categories(categories) => Some(categories),
            Self::Blocks(_)
            | Self::Networks(_)
            | Self::Shares(_)
            | Self::Makers(_)
            | Self::Special(_)
            | Self::Database(_)
            | Self::Cities(_)
            | Self::Tables(_) => None,
        }
    }

    pub(crate) fn category(&self, network: AsNumber) -> Option<&Category> {
        match self {
            Self::Categories(categories) => categories.of(&network),
            Self::Blocks(_)
            | Self::Networks(_)
            | Self::Shares(_)
            | Self::Makers(_)
            | Self::Special(_)
            | Self::Database(_)
            | Self::Cities(_)
            | Self::Tables(_) => None,
        }
    }

    pub(crate) fn shares(&self) -> Option<&Shares> {
        match self {
            Self::Shares(shares) => Some(shares),
            Self::Blocks(_)
            | Self::Categories(_)
            | Self::Networks(_)
            | Self::Makers(_)
            | Self::Special(_)
            | Self::Database(_)
            | Self::Cities(_)
            | Self::Tables(_) => None,
        }
    }

    pub(crate) fn has_network(&self, network: AsNumber) -> bool {
        match self {
            Self::Networks(networks) => networks.of(&network).is_some(),
            Self::Blocks(_)
            | Self::Categories(_)
            | Self::Shares(_)
            | Self::Makers(_)
            | Self::Special(_)
            | Self::Database(_)
            | Self::Cities(_)
            | Self::Tables(_) => false,
        }
    }

    pub(crate) fn maker(&self, hardware: [u8; 6]) -> Option<&str> {
        match self {
            Self::Makers(makers) => makers.of(hardware),
            Self::Blocks(_)
            | Self::Categories(_)
            | Self::Networks(_)
            | Self::Shares(_)
            | Self::Special(_)
            | Self::Database(_)
            | Self::Cities(_)
            | Self::Tables(_) => None,
        }
    }

    pub(crate) fn special(&self) -> Option<&SpecialBlocks> {
        match self {
            Self::Special(blocks) => Some(blocks),
            Self::Blocks(_)
            | Self::Categories(_)
            | Self::Networks(_)
            | Self::Shares(_)
            | Self::Makers(_)
            | Self::Database(_)
            | Self::Cities(_)
            | Self::Tables(_) => None,
        }
    }

    pub(crate) fn tables(&self) -> Option<&NetworkTables> {
        match self {
            Self::Tables(tables) => Some(tables),
            Self::Blocks(_)
            | Self::Categories(_)
            | Self::Networks(_)
            | Self::Shares(_)
            | Self::Makers(_)
            | Self::Special(_)
            | Self::Database(_)
            | Self::Cities(_) => None,
        }
    }

    pub(crate) fn install(&self, key: &'static str, locations: &mut Locations) {
        match self {
            Self::Database(database) => match database.layout() {
                MaxMindLayout::Countries => locations.set_countries(Arc::clone(database)),
                MaxMindLayout::Networks => locations.set_networks(Arc::clone(database)),
            },
            Self::Cities(cities) => locations.set_cities(Arc::clone(cities)),
            Self::Special(blocks) => locations.set_special(blocks.clone()),
            Self::Blocks(blocks) => {
                if let Some(geofeed) = blocks.geofeed() {
                    locations.add_geofeed(key, Arc::clone(geofeed));
                }
            }
            Self::Categories(_)
            | Self::Networks(_)
            | Self::Shares(_)
            | Self::Makers(_)
            | Self::Tables(_) => {}
        }
    }
}

impl ListKind {
    pub(crate) fn parse(&self, download: Vec<u8>) -> Result<Index, ParseError> {
        match self {
            Self::Addresses { format, .. } => {
                formats::addresses(format, &download).map(Index::Blocks)
            }
            Self::Categories => formats::categories(&download).map(Index::Categories),
            Self::HostingNetworks => formats::hosting_networks(&download).map(Index::Networks),
            Self::Shares => formats::shares(&download).map(Index::Shares),
            Self::Makers { size } => formats::makers(&download, *size).map(Index::Makers),
            Self::Special { family } => SpecialBlocks::parse(formats::text(&download)?, *family)
                .map(Index::Special)
                .ok_or(ParseError::NoRegistryRows),
            Self::Countries => database(download, MaxMindLayout::Countries),
            Self::Networks => database(download, MaxMindLayout::Networks),
            Self::Cities => Cities::open(download)
                .map(|cities| Index::Cities(Arc::new(cities)))
                .map_err(ParseError::GeoIp),
            Self::Tables => NetworkTables::parse(&download).map(Index::Tables),
        }
    }
}

fn database(download: Vec<u8>, layout: MaxMindLayout) -> Result<Index, ParseError> {
    let database = MaxMindDatabase::open(download, layout).map_err(ParseError::GeoIp)?;
    Ok(Index::Database(Arc::new(database)))
}

pub(crate) fn load(
    entry: &CatalogueEntry,
    shelf: &Shelf,
    stamp: Option<&Stamp>,
) -> Result<Option<Index>, Failure> {
    let Some(name) = file_name(entry, stamp) else {
        return Ok(None);
    };
    let index = if matches!(entry.kind, ListKind::Cities) {
        let Some(path) = shelf.found(&name, entry.ceiling()).map_err(|error| {
            unreadable(entry, SavedFailure::File(Message::new(error.to_string())))
        })?
        else {
            return Ok(None);
        };
        Cities::mapped(&path)
            .map(|cities| Index::Cities(Arc::new(cities)))
            .map_err(|error| unreadable(entry, SavedFailure::Unparsed(ParseError::GeoIp(error))))?
    } else {
        let Some(download) = shelf.read(&name, entry.ceiling()).map_err(|error| {
            unreadable(entry, SavedFailure::File(Message::new(error.to_string())))
        })?
        else {
            return Ok(None);
        };
        entry
            .kind
            .parse(download)
            .map_err(|error| unreadable(entry, SavedFailure::Unparsed(error)))?
    };
    if index.is_empty() {
        return Err(unreadable(entry, SavedFailure::Empty));
    }
    Ok(Some(index))
}

#[cfg(test)]
mod tests;
