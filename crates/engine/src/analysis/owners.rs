use std::net::IpAddr;

use crate::lists::tables::{NetworkTable, NetworkTables};
use crate::location::{AsNumber, Location, Locations};
use crate::session::{Owner, Owners};

const OWNERS: [(NetworkTable, Owner); 2] = [
    (NetworkTable::GameCompany, Owner::Company),
    (NetworkTable::PartyHost, Owner::PartyHost),
];

fn owner_of(network: AsNumber) -> Owner {
    OWNERS
        .iter()
        .find(|(table, _)| NetworkTables::built_in().has_network(*table, network.number()))
        .map_or(Owner::Unlisted, |(_, owner)| *owner)
}

#[must_use]
pub fn owner(location: &Location) -> Owner {
    location
        .network
        .as_ref()
        .map_or(Owner::Unlisted, |network| owner_of(network.number))
}

#[derive(Debug)]
pub struct NetworkOwners {
    locations: Locations,
}

impl NetworkOwners {
    #[must_use]
    pub fn built_in() -> Self {
        Self {
            locations: Locations::built_in(),
        }
    }
}

impl Owners for NetworkOwners {
    fn owner(&self, address: IpAddr) -> Owner {
        self.locations
            .network_number(address)
            .map_or(Owner::Unlisted, owner_of)
    }
}
