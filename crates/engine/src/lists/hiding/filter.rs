use super::{Observed, RuleBook, SortedPeers};

impl RuleBook {
    #[must_use]
    pub fn sort(&self, peers: impl IntoIterator<Item = Observed>) -> SortedPeers<'_> {
        let peers = peers.into_iter();
        let mut sorted = SortedPeers {
            shown: Vec::with_capacity(peers.size_hint().0),
            hidden: Vec::new(),
        };
        for peer in peers {
            match self
                .rules
                .iter()
                .find(|rule| rule.is_on && rule.target.is_hiding(&peer))
            {
                Some(rule) => sorted.hidden.push((peer, rule)),
                None => sorted.shown.push(peer),
            }
        }
        sorted
    }
}
