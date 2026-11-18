use std::io;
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
use crate::location::{AsNumber, Cities, GeoIpError, Locations, MaxMindDatabase, MaxMindLayout};
use crate::message::Message;
use crate::special::SpecialBlocks;

#[derive(Debug)]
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

trait Geo {
    fn has_no_record(&self) -> bool;
    fn walk_records(&self) -> Result<usize, GeoIpError>;
    fn build_time(&self) -> Option<SystemTime>;
}

impl Geo for MaxMindDatabase {
    fn has_no_record(&self) -> bool {
        self.is_empty()
    }

    fn walk_records(&self) -> Result<usize, GeoIpError> {
        self.walked()
    }

    fn build_time(&self) -> Option<SystemTime> {
        self.built()
    }
}

impl Geo for Cities {
    fn has_no_record(&self) -> bool {
        self.is_empty()
    }

    fn walk_records(&self) -> Result<usize, GeoIpError> {
        self.walked()
    }

    fn build_time(&self) -> Option<SystemTime> {
        self.built()
    }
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

    fn geo(&self) -> Option<&dyn Geo> {
        match self {
            Self::Database(database) => Some(database.as_ref()),
            Self::Cities(cities) => Some(cities.as_ref()),
            Self::Blocks(_)
            | Self::Categories(_)
            | Self::Networks(_)
            | Self::Shares(_)
            | Self::Makers(_)
            | Self::Special(_)
            | Self::Tables(_) => None,
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.geo()
            .map_or_else(|| self.records() == 0, Geo::has_no_record)
    }

    pub(crate) fn walked(self) -> Result<Self, ParseError> {
        match self.geo().map(Geo::walk_records) {
            Some(Err(error)) => Err(ParseError::GeoIp(error)),
            Some(Ok(_)) | None => Ok(self),
        }
    }

    pub(crate) fn settled(self, path: &Path) -> Self {
        match self {
            Self::Cities(cities) => Self::Cities(cities.remapped(path).map_or(cities, Arc::new)),
            Self::Database(database) => {
                Self::Database(database.remapped(path).map_or(database, Arc::new))
            }
            Self::Blocks(_)
            | Self::Categories(_)
            | Self::Networks(_)
            | Self::Shares(_)
            | Self::Makers(_)
            | Self::Special(_)
            | Self::Tables(_) => self,
        }
    }

    pub(crate) fn built(&self) -> Option<SystemTime> {
        self.geo().and_then(Geo::build_time)
    }

    pub(crate) fn blocks(&self) -> Option<&Blocks> {
        if let Self::Blocks(blocks) = self {
            Some(blocks)
        } else {
            None
        }
    }

    pub(crate) fn categories(&self) -> Option<&Categories> {
        if let Self::Categories(categories) = self {
            Some(categories)
        } else {
            None
        }
    }

    pub(crate) fn category(&self, network: AsNumber) -> Option<&Category> {
        self.categories()?.of(&network)
    }

    pub(crate) fn shares(&self) -> Option<&Shares> {
        if let Self::Shares(shares) = self {
            Some(shares)
        } else {
            None
        }
    }

    pub(crate) fn has_network(&self, network: AsNumber) -> bool {
        if let Self::Networks(networks) = self {
            networks.of(&network).is_some()
        } else {
            false
        }
    }

    pub(crate) fn maker(&self, hardware: [u8; 6]) -> Option<&str> {
        if let Self::Makers(makers) = self {
            makers.of(hardware)
        } else {
            None
        }
    }

    pub(crate) fn special(&self) -> Option<&SpecialBlocks> {
        if let Self::Special(blocks) = self {
            Some(blocks)
        } else {
            None
        }
    }

    pub(crate) fn tables(&self) -> Option<&NetworkTables> {
        if let Self::Tables(tables) = self {
            Some(tables)
        } else {
            None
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

#[derive(Clone, Copy)]
enum Mapping {
    Database(MaxMindLayout),
    Cities,
}

impl Mapping {
    fn open(self, path: &Path) -> Result<Index, ParseError> {
        match self {
            Self::Database(layout) => MaxMindDatabase::mapped(path, layout)
                .map(|database| Index::Database(Arc::new(database))),
            Self::Cities => Cities::mapped(path).map(|cities| Index::Cities(Arc::new(cities))),
        }
        .map_err(ParseError::GeoIp)
    }
}

impl ListKind {
    pub(crate) fn is_networks(&self) -> bool {
        matches!(self, Self::Networks)
    }

    fn mapping(&self) -> Option<Mapping> {
        match self {
            Self::Countries => Some(Mapping::Database(MaxMindLayout::Countries)),
            Self::Networks => Some(Mapping::Database(MaxMindLayout::Networks)),
            Self::Cities => Some(Mapping::Cities),
            Self::Addresses { .. }
            | Self::Categories
            | Self::HostingNetworks
            | Self::Shares
            | Self::Makers { .. }
            | Self::Special { .. }
            | Self::Tables => None,
        }
    }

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
    let unread =
        |error: io::Error| unreadable(entry, SavedFailure::File(Message::new(error.to_string())));
    let index = if let Some(mapping) = entry.kind.mapping() {
        let Some(path) = shelf.found(&name, entry.ceiling()).map_err(unread)? else {
            return Ok(None);
        };
        mapping
            .open(&path)
            .map_err(|error| unreadable(entry, SavedFailure::Unparsed(error)))?
    } else {
        let Some(download) = shelf.read(&name, entry.ceiling()).map_err(unread)? else {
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
