use std::net::IpAddr;

use crate::company::{MICROSOFT_NETWORKS, ROCKSTAR_NETWORKS, SONY_NETWORKS};
use crate::location::{AsNumber, Location, Locations};
use crate::session::{Owner, Owners};

const COMPANIES: [(&[u32], Owner); 3] = [
    (ROCKSTAR_NETWORKS, Owner::Company),
    (SONY_NETWORKS, Owner::PartyHost),
    (MICROSOFT_NETWORKS, Owner::PartyHost),
];

fn owner_of(network: AsNumber) -> Owner {
    COMPANIES
        .iter()
        .find(|(networks, _)| networks.contains(&network.number()))
        .map_or(Owner::Unlisted, |(_, owner)| *owner)
}

#[must_use]
pub fn owner(location: &Location) -> Owner {
    location
        .network
        .as_ref()
        .map_or(Owner::Unlisted, |network| owner_of(network.number))
}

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
