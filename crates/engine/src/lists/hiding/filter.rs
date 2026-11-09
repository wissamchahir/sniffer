use super::{Observed, RuleBook, SortedPeers};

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
                .find(|rule| rule.is_on && rule.target.is_hiding(&peer))
            {
                Some(rule) => sorted.hidden.push((peer, rule)),
                None => sorted.shown.push(peer),
            }
        }
        sorted
    }
}
