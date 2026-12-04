use super::{Approved, Refusal, Target, Warning};
use crate::lists::ip_types::{self, CompanyNetwork};
use crate::location::Locations;

pub(crate) fn approve(
    targets: Vec<Target>,
    confirmations: &[Target],
    locations: &Locations,
) -> Result<Vec<Approved>, Refusal> {
    refuse_stray(confirmations, &targets)?;
    let mut confirmed = Vec::with_capacity(confirmations.len());
    let mut approved = Vec::with_capacity(targets.len());
    for target in targets {
        let networks = game_networks_hidden_by(&target, locations);
        if !networks.is_empty() {
            if !confirmations.contains(&target) {
                return Err(Refusal::Unconfirmed { target, networks });
            }
            confirmed.push(target.clone());
        }
        approved.push(Approved { target });
    }
    refuse_stray(confirmations, &confirmed)?;
    Ok(approved)
}

pub(crate) fn warnings(targets: &[Target], locations: &Locations) -> Vec<Warning> {
    targets
        .iter()
        .filter_map(|target| {
            let networks = game_networks_hidden_by(target, locations);
            (!networks.is_empty()).then(|| Warning {
                target: target.clone(),
                networks,
            })
        })
        .collect()
}

fn refuse_stray(confirmations: &[Target], known: &[Target]) -> Result<(), Refusal> {
    match confirmations
        .iter()
        .find(|confirmation| !known.contains(confirmation))
    {
        Some(stray) => Err(Refusal::Stray(stray.clone())),
        None => Ok(()),
    }
}

fn game_networks_hidden_by(target: &Target, locations: &Locations) -> Vec<CompanyNetwork> {
    let within = target.networks_within(locations);
    ip_types::game_networks()
        .filter(|company_network| target.is_hiding_company_network(company_network, &within))
        .collect()
}
