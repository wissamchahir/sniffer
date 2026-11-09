use crate::company::{MICROSOFT_NETWORKS, ROCKSTAR_NETWORKS, SONY_NETWORKS};
use crate::location::Location;
use crate::session::Owner;

const COMPANIES: [(&[u32], Owner); 3] = [
    (ROCKSTAR_NETWORKS, Owner::Company),
    (SONY_NETWORKS, Owner::PartyHost),
    (MICROSOFT_NETWORKS, Owner::PartyHost),
];

#[must_use]
pub fn owner(location: &Location) -> Owner {
    location
        .network
        .as_ref()
        .and_then(|network| {
            COMPANIES
                .iter()
                .find(|(networks, _)| networks.contains(&network.number.number()))
        })
        .map_or(Owner::Unlisted, |(_, owner)| *owner)
}
