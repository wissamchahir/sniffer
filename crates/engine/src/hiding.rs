use std::net::IpAddr;

use crate::VariantArray;
use crate::block::AddressBlock;
use crate::lists::Observed;
use crate::lists::ip_types::{Classification, CompanyNetwork, IpType};
use crate::location::{AsNumber, Country, Locations};
use crate::storage::Problem;

mod filter;
mod kind;
mod proposal;

pub use kind::RuleKind;
pub(crate) use proposal::approve;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    Address(IpAddr),
    Block(AddressBlock),
    Network(AsNumber),
    Organization(String),
    Type(IpType),
    Country(Country),
    Port {
        port: u16,
        protocol: Option<Protocol>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, VariantArray)]
pub enum Protocol {
    Udp,
    Tcp,
}

impl Protocol {
    pub const SEEN: Self = Self::Udp;

    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Udp => "udp",
            Self::Tcp => "tcp",
        }
    }

    #[must_use]
    pub fn named(name: &str) -> Option<Self> {
        Self::VARIANTS
            .iter()
            .copied()
            .find(|protocol| protocol.name().eq_ignore_ascii_case(name))
    }
}

impl Target {
    fn networks_within(&self, locations: &Locations) -> Vec<AsNumber> {
        match self {
            Self::Block(block) => locations.networks_within(*block),
            Self::Address(address) => locations.network_number(*address).into_iter().collect(),
            Self::Network(_)
            | Self::Organization(_)
            | Self::Type(_)
            | Self::Country(_)
            | Self::Port { .. } => Vec::new(),
        }
    }

    fn is_hiding_company_network(
        &self,
        company_network: &CompanyNetwork,
        within: &[AsNumber],
    ) -> bool {
        match self {
            Self::Network(network) => network == &company_network.network,
            Self::Block(_) | Self::Address(_) => within.contains(&company_network.network),
            Self::Organization(organization) => {
                has_company_name(organization, &company_network.company)
            }
            Self::Type(ip_type) => *ip_type == IpType::GameServer,
            Self::Country(_) | Self::Port { .. } => false,
        }
    }

    fn is_hiding(&self, peer: &Observed) -> bool {
        match self {
            Self::Address(address) => *address == peer.address,
            Self::Block(block) => block.has_address(peer.address),
            Self::Network(network) => peer.network == Some(*network),
            Self::Organization(organization) => peer
                .organization
                .as_deref()
                .is_some_and(|found| fold_case(found) == fold_case(organization)),
            Self::Type(ip_type) => matches!(
                &peer.classification,
                Classification::Known(typing) if typing.ip_type == *ip_type
            ),
            Self::Country(country) => peer.country.as_ref() == Some(&country.code),
            Self::Port { port, protocol } => {
                protocol.is_none_or(|protocol| protocol == Protocol::SEEN)
                    && peer.ports.contains(port)
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RuleId(pub u64);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    pub id: RuleId,
    pub target: Target,
    pub is_on: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Approved {
    target: Target,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    Unconfirmed {
        target: Target,
        networks: Vec<CompanyNetwork>,
    },
    Stray(Target),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    AlreadyOn(RuleId),
    TurnedOn(RuleId),
    Added(RuleId),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HideError {
    Refused(Refusal),
    Unsaved(Problem),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    Keep(RuleId),
    TurnOn(RuleId),
    Add(Target),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SortedPeers<'book> {
    pub shown: Vec<Observed>,
    pub hidden: Vec<(Observed, &'book Rule)>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RuleBook {
    rules: Vec<Rule>,
}

impl RuleBook {
    #[must_use]
    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    pub(crate) fn plan(&self, approved: Vec<Approved>) -> Vec<Step> {
        let mut steps: Vec<Step> = Vec::with_capacity(approved.len());
        for Approved { target } in approved {
            let step = match self.rules.iter().find(|rule| rule.target == target) {
                Some(rule) if rule.is_on => Step::Keep(rule.id),
                Some(rule) => Step::TurnOn(rule.id),
                None => Step::Add(target),
            };
            if !steps.contains(&step) {
                steps.push(step);
            }
        }
        steps
    }

    pub(crate) fn from_rules(rules: Vec<Rule>) -> Self {
        Self { rules }
    }

    pub(crate) fn insert(&mut self, rule: Rule) {
        self.rules.push(rule);
    }

    pub(crate) fn update(&mut self, rule: &Rule) {
        if let Some(found) = self.rules.iter_mut().find(|found| found.id == rule.id) {
            found.is_on = rule.is_on;
        }
    }

    pub(crate) fn remove(&mut self, id: RuleId) {
        self.rules.retain(|rule| rule.id != id);
    }
}

fn has_company_name(organization: &str, company: &str) -> bool {
    fold_case(organization).contains(&fold_case(company))
}

fn fold_case(text: &str) -> String {
    text.to_lowercase()
}

#[cfg(test)]
mod tests;
