use std::net::IpAddr;
use std::sync::Arc;

use ipnetwork::{IpNetwork, Ipv4Network};

use super::reader::{
    Cities, MaxMindDatabase, MaxMindLayout, autonomous_system, country, network, networks_in,
};
use crate::block::AddressBlock;
use crate::location::{AsNumber, Location, Place};
use crate::special::SpecialBlocks;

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
            Some(held) => held.replace_ipv4(&special),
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
                .and_then(|database| country(&database.reader, address)),
            network: self
                .networks
                .as_ref()
                .and_then(|database| network(&database.reader, address)),
        }
    }

    #[must_use]
    pub fn place(&self, address: impl Into<IpAddr>) -> Option<Place> {
        self.cities.as_ref()?.place(address.into())
    }

    #[must_use]
    pub fn is_public(&self, address: impl Into<IpAddr>) -> bool {
        self.special
            .as_ref()
            .is_some_and(|special| special.is_public(address))
    }

    pub(crate) fn networks_within(&self, block: AddressBlock) -> Vec<AsNumber> {
        let IpAddr::V4(first) = block.first_address() else {
            return Vec::new();
        };
        let cidr = Ipv4Network::new(first, block.prefix_length())
            .ok()
            .map(IpNetwork::V4);
        self.networks
            .as_ref()
            .zip(cidr)
            .map(|(database, cidr)| networks_in(&database.reader, cidr))
            .unwrap_or_default()
    }

    pub(crate) fn network_number(&self, address: impl Into<IpAddr>) -> Option<AsNumber> {
        let database = self.networks.as_ref()?;
        autonomous_system(&database.reader, address.into())?
            .autonomous_system_number
            .map(AsNumber)
    }
}
