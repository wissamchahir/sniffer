use std::net::IpAddr;

use super::filter::fold_case;
use super::{Approved, Proposal, RuleBook, Target, Warned};
use crate::lists::ip_types::{self, CompanyNetwork, IpType};
use crate::location::{AsNumber, Locations};

impl RuleBook {
    #[must_use]
    pub fn propose(target: Target, note: Option<String>, locations: &Locations) -> Proposal {
        let approved = Approved { target, note };
        let inside: Vec<AsNumber> = match &approved.target {
            Target::Block(block) => locations.networks_within(*block),
            Target::Address(IpAddr::V4(address)) => {
                locations.network_number(*address).into_iter().collect()
            }
            _ => Vec::new(),
        };
        let networks: Vec<CompanyNetwork> = ip_types::game_networks()
            .filter(|company_network| match &approved.target {
                Target::Network(hidden) => hidden == &company_network.network,
                Target::Block(_) | Target::Address(_) => inside.contains(&company_network.network),
                Target::Organization(name) => has_company_name(name, &company_network.company),
                Target::Type(ip_type) => *ip_type == IpType::GameServer,
            })
            .collect();
        if networks.is_empty() {
            Proposal::Clear(approved)
        } else {
            Proposal::Warn(Warned { networks, approved })
        }
    }
}

fn has_company_name(organization: &str, company: &str) -> bool {
    fold_case(organization).contains(&fold_case(company))
}
