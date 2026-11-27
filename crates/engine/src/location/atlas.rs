use std::net::IpAddr;
use std::sync::Arc;

use ipnetwork::{IpNetwork, Ipv4Network, Ipv6Network};

use super::geofeed::{Geofeed, Stated};
#[cfg(test)]
use super::reader::BuiltIn;
use super::reader::{Cities, MaxMindDatabase, MaxMindLayout};
use crate::block::Subnet;
use crate::location::{AsNumber, Country, Location, NetworkName, Place, Zone};
use crate::special::{PublicAddress, SpecialBlocks};

#[derive(Clone, Debug, Default)]
pub struct Locations {
    countries: Option<Arc<MaxMindDatabase>>,
    networks: Option<Arc<MaxMindDatabase>>,
    cities: Option<Arc<Cities>>,
    geofeeds: Vec<(&'static str, Arc<Geofeed>)>,
    special: Option<SpecialBlocks>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Origin {
    Geofeed(&'static str),
    Cities,
    Countries,
}

impl Locations {
    #[must_use]
    pub fn built_in() -> Self {
        Self {
            countries: Some(Arc::new(MaxMindDatabase::built_in(
                MaxMindLayout::Countries,
            ))),
            networks: Some(Arc::new(MaxMindDatabase::built_in(MaxMindLayout::Networks))),
            cities: None,
            geofeeds: Vec::new(),
            special: Some(SpecialBlocks::built_in()),
        }
    }

    #[cfg(test)]
    pub(super) fn built_from(countries: &'static BuiltIn, networks: &'static BuiltIn) -> Self {
        Self {
            countries: Some(Arc::new(MaxMindDatabase::of(
                countries,
                MaxMindLayout::Countries,
            ))),
            networks: Some(Arc::new(MaxMindDatabase::of(
                networks,
                MaxMindLayout::Networks,
            ))),
            ..Self::built_in()
        }
    }

    pub(crate) fn set_countries(&mut self, database: Arc<MaxMindDatabase>) {
        self.countries = Some(database);
    }

    pub(crate) fn set_networks(&mut self, database: Arc<MaxMindDatabase>) {
        self.networks = Some(database);
    }

    pub(crate) fn set_cities(&mut self, cities: Arc<Cities>) {
        self.cities = Some(cities);
    }

    pub(crate) fn add_geofeed(&mut self, key: &'static str, geofeed: Arc<Geofeed>) {
        self.geofeeds.push((key, geofeed));
    }

    pub(crate) fn set_special(&mut self, special: SpecialBlocks) {
        match self.special.as_mut() {
            Some(held) => held.replace(&special),
            None => self.special = Some(special),
        }
    }

    #[must_use]
    pub fn locate(&self, address: impl Into<IpAddr>) -> Location {
        let converted_address = address.into();
        Location {
            country: self.country(converted_address).map(|(country, _)| country),
            network: self.network(converted_address),
        }
    }

    pub(crate) fn network(&self, address: IpAddr) -> Option<NetworkName> {
        self.networks.as_ref()?.network(address)
    }

    pub(crate) fn country(&self, address: IpAddr) -> Option<(Country, Origin)> {
        if let Some((key, stated)) = self.stated(address) {
            return Some((stated.country.clone(), Origin::Geofeed(key)));
        }
        if let Some(country) = self
            .cities
            .as_ref()
            .and_then(|cities| cities.country(address))
        {
            return Some((country, Origin::Cities));
        }
        let country = self.countries.as_ref()?.country(address)?;
        Some((country, Origin::Countries))
    }

    #[must_use]
    pub fn place(&self, address: impl Into<IpAddr>) -> Option<Place> {
        self.placed(address.into()).map(|(place, _)| place)
    }

    pub(crate) fn placed(&self, address: IpAddr) -> Option<(Place, Origin)> {
        if let Some((key, stated)) = self.stated(address) {
            let place = Place {
                region: None,
                city: Some(stated.city.clone()?),
            };
            return Some((place, Origin::Geofeed(key)));
        }
        let place = self.cities.as_ref()?.place(address)?;
        Some((place, Origin::Cities))
    }

    pub(crate) fn zone(&self, address: IpAddr) -> Option<Zone> {
        if self.stated(address).is_some() {
            return None;
        }
        self.cities.as_ref()?.zone(address)
    }

    fn stated(&self, address: IpAddr) -> Option<(&'static str, &Stated)> {
        self.geofeeds
            .iter()
            .find_map(|(key, geofeed)| Some((*key, geofeed.stated(address)?)))
    }

    #[must_use]
    pub fn is_public(&self, address: impl Into<IpAddr>) -> bool {
        self.special
            .as_ref()
            .is_some_and(|special| special.is_public(address))
    }

    #[must_use]
    pub fn is_tunnel(&self, address: impl Into<IpAddr>) -> bool {
        self.special
            .as_ref()
            .is_some_and(|special| special.is_tunnel(address))
    }

    #[must_use]
    pub fn public(&self, address: impl Into<IpAddr>) -> Option<PublicAddress> {
        PublicAddress::parse_in(self.special.as_ref()?, address)
    }

    pub(crate) fn networks_within(&self, block: Subnet) -> Vec<AsNumber> {
        let ip_network = match block.first_address() {
            IpAddr::V4(first) => Ipv4Network::new(first, block.prefix_length())
                .ok()
                .map(IpNetwork::V4),
            IpAddr::V6(first) => Ipv6Network::new(first, block.prefix_length())
                .ok()
                .map(IpNetwork::V6),
        };
        self.networks
            .as_ref()
            .zip(ip_network)
            .map_or_default(|(database, zipped_ip_network)| database.within(zipped_ip_network))
    }

    pub(crate) fn network_number(&self, address: impl Into<IpAddr>) -> Option<AsNumber> {
        self.networks.as_ref()?.network_number(address.into())
    }
}
