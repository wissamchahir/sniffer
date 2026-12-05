use crate::peers::Sort;
use crate::sidebar::Place;
use std::collections::BTreeMap;
use std::net::IpAddr;

#[cfg(test)]
mod tests;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Held {
    place: Place,
    sort: Option<Sort>,
    positions: BTreeMap<IpAddr, usize>,
}

impl Held {
    pub(crate) fn of(place: Place, sort: Option<Sort>, order: &[IpAddr]) -> Self {
        Self {
            place,
            sort,
            positions: order
                .iter()
                .enumerate()
                .map(|(position, address)| (*address, position))
                .collect(),
        }
    }

    pub(crate) fn is_for(&self, place: &Place, sort: Option<Sort>) -> bool {
        self.place == *place && self.sort == sort
    }

    pub(crate) fn arrange(
        &self,
        mut rows: Vec<usize>,
        address_of: impl Fn(usize) -> Option<IpAddr>,
    ) -> Vec<usize> {
        rows.sort_by_cached_key(|row| {
            address_of(*row)
                .and_then(|address| self.positions.get(&address).copied())
                .unwrap_or(usize::MAX)
        });
        rows
    }
}
