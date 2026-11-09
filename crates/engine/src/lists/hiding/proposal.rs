use super::{Approved, Proposal, RuleBook, Target, Warned};
use crate::lists::ip_types::{self, CompanyNetwork};
use crate::location::Locations;

impl RuleBook {
    #[must_use]
    pub fn propose(target: Target, note: Option<String>, locations: &Locations) -> Proposal {
        let approved = Approved { target, note };
        let within = approved.target.networks_within(locations);
        let networks: Vec<CompanyNetwork> = ip_types::game_networks()
            .filter(|company_network| approved.target.concerns(company_network, &within))
            .collect();
        if networks.is_empty() {
            Proposal::Clear(approved)
        } else {
            Proposal::Warn(Warned { networks, approved })
        }
    }
}
