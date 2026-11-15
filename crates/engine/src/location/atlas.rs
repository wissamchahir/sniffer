use std::net::IpAddr;
use std::sync::Arc;

use ipnetwork::{IpNetwork, Ipv4Network, Ipv6Network};

use super::reader::{Cities, MaxMindDatabase, MaxMindLayout};
use crate::block::AddressBlock;
use crate::location::{AsNumber, Location, Place};
use crate::special::{PublicAddress, SpecialBlocks};

#[derive(Clone, Default)]
pub struct Locations {
    countries: Option<Arc<MaxMindDatabase>>,
    networks: Option<Arc<MaxMindDatabase>>,
    cities: Option<Arc<Cities>>,
    special: Option<SpecialBlocks>,
}

impl Locations {
    #[must_use]
    pub fn built_in() -> Self {
        Self {
            countries: MaxMindDatabase::built_in(MaxMindLayout::Countries).map(Arc::new),
            networks: MaxMindDatabase::built_in(MaxMindLayout::Networks).map(Arc::new),
            cities: None,
            special: Some(SpecialBlocks::built_in()),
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

    pub(crate) fn set_special(&mut self, special: SpecialBlocks) {
        match self.special.as_mut() {
            Some(held) => held.replace(&special),
            None => self.special = Some(special),
        }
    }

    #[must_use]
    pub fn locate(&self, address: impl Into<IpAddr>) -> Location {
        let address = address.into();
        Location {
            country: self
                .countries
                .as_ref()
                .and_then(|database| database.country(address)),
            network: self
                .networks
                .as_ref()
                .and_then(|database| database.network(address)),
        }
    }

    #[must_use]
    pub fn place(&self, address: impl Into<IpAddr>) -> Option<Place> {
        let address = address.into();
        let placed = self.cities.as_ref()?.place(address)?;
        let shown = self.countries.as_ref()?.country(address)?;
        (placed.country == Some(shown)).then_some(placed.place)
    }

    #[must_use]
    pub fn is_public(&self, address: impl Into<IpAddr>) -> bool {
        self.special
            .as_ref()
            .is_some_and(|special| special.is_public(address))
    }

    #[must_use]
    pub fn public(&self, address: impl Into<IpAddr>) -> Option<PublicAddress> {
        PublicAddress::parse_in(self.special.as_ref()?, address)
    }

    pub(crate) fn networks_within(&self, block: AddressBlock) -> Vec<AsNumber> {
        let cidr = match block.first_address() {
            IpAddr::V4(first) => Ipv4Network::new(first, block.prefix_length())
                .ok()
                .map(IpNetwork::V4),
            IpAddr::V6(first) => Ipv6Network::new(first, block.prefix_length())
                .ok()
                .map(IpNetwork::V6),
        };
        self.networks
            .as_ref()
            .zip(cidr)
            .map(|(database, cidr)| database.within(cidr))
            .unwrap_or_default()
    }

    pub(crate) fn network_number(&self, address: impl Into<IpAddr>) -> Option<AsNumber> {
        self.networks.as_ref()?.network_number(address.into())
    }
}
