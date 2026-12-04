use sniffer_engine::sightings::{Sighting, Sightings};
use sniffer_engine::storage::{Attention, Edit, ListName, Mark, NotebookFile};
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::time::SystemTime;

#[cfg(test)]
mod tests;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Arrival {
    pub(crate) peer: IpAddr,
    pub(crate) at: SystemTime,
}

#[derive(Debug, Default)]
pub(crate) struct Arrivals {
    known: HashMap<IpAddr, SystemTime>,
}

impl Arrivals {
    pub(crate) fn fresh(&mut self, sightings: &Sightings) -> Vec<Arrival> {
        sightings
            .rows
            .iter()
            .filter_map(|sighting| {
                let peer = sighting.address;
                let at = arrival(sighting)?;
                let is_fresh = self.known.insert(peer, at) != Some(at);
                is_fresh.then_some(Arrival { peer, at })
            })
            .collect()
    }

    pub(crate) fn latest(&self, notebook: &NotebookFile, list: &str) -> Option<SystemTime> {
        notebook
            .lists
            .iter()
            .filter(|(_, lists)| lists.contains(list))
            .filter_map(|(peer, _)| self.known.get(peer).copied())
            .max()
    }
}

pub(crate) fn marks(
    arrivals: &[Arrival],
    notebook: &NotebookFile,
    attention: &BTreeMap<String, Attention>,
    open: Option<&str>,
) -> Vec<Edit> {
    attention
        .iter()
        .filter_map(|(name, held)| {
            let latest = arrivals
                .iter()
                .filter(|arrival| {
                    notebook
                        .lists
                        .get(&arrival.peer)
                        .is_some_and(|lists| lists.contains(name))
                })
                .map(|arrival| arrival.at)
                .filter(|at| held.seen_through.is_none_or(|seen| *at > seen))
                .max()?;
            let list = ListName::parse(name).ok()?;
            if open == Some(name.as_str()) {
                Some(Edit::MarkList {
                    list,
                    mark: Mark::Seen {
                        through: Some(latest),
                    },
                })
            } else {
                (!held.is_unseen).then_some(Edit::MarkList {
                    list,
                    mark: Mark::Unseen,
                })
            }
        })
        .collect()
}

pub(crate) fn seen(held: Attention, latest: Option<SystemTime>) -> Option<Mark> {
    let is_behind = latest.is_some_and(|at| held.seen_through.is_none_or(|seen| at > seen));
    (held.is_unseen || is_behind).then_some(Mark::Seen { through: latest })
}

fn arrival(sighting: &Sighting) -> Option<SystemTime> {
    match &sighting.session {
        Some(session) => Some(session.last_rejoin.unwrap_or(session.first_seen)),
        None => sighting
            .traffic
            .as_ref()
            .map(|traffic| traffic.first_packet),
    }
}
