use super::{Observed, RuleBook, SortedPeers, Target};
use crate::lists::ip_types::Classification;

impl RuleBook {
    #[must_use]
    pub fn sort(&self, peers: impl IntoIterator<Item = Observed>) -> SortedPeers<'_> {
        let mut sorted = SortedPeers {
            shown: Vec::new(),
            hidden: Vec::new(),
        };
        for peer in peers {
            match self
                .rules
                .iter()
                .find(|rule| rule.is_on && matches(&rule.target, &peer))
            {
                Some(rule) => sorted.hidden.push((peer, rule)),
                None => sorted.shown.push(peer),
            }
        }
        sorted
    }
}

fn matches(target: &Target, peer: &Observed) -> bool {
    match target {
        Target::Address(address) => *address == peer.address,
        Target::Block(block) => block.contains(peer.address),
        Target::Network(network) => peer.network == Some(*network),
        Target::Organization(organization) => peer
            .organization
            .as_deref()
            .is_some_and(|found| fold_case(found) == fold_case(organization)),
        Target::Type(ip_type) => matches!(
            peer.classification,
            Classification::Known(typing) if typing.ip_type == *ip_type
        ),
    }
}

pub(super) fn fold_case(text: &str) -> String {
    text.to_lowercase()
}
