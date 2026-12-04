use crate::wording;
use sniffer_engine::sightings::Sighting;
use sniffer_engine::storage::NotebookFile;
use std::net::IpAddr;

#[cfg(test)]
mod tests;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Query(String);

impl Query {
    pub(crate) fn new(typed: &str) -> Self {
        Self(typed.trim().to_lowercase())
    }

    pub(crate) fn text(&self) -> &str {
        &self.0
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn matches(
        &self,
        address: IpAddr,
        sighting: Option<&Sighting>,
        notebook: Option<&NotebookFile>,
    ) -> bool {
        if self.is_empty() {
            return true;
        }
        let written = notebook.into_iter().flat_map(|known| {
            known
                .labels
                .get(&address)
                .into_iter()
                .chain(known.notes.get(&address))
                .chain(known.lists.get(&address).into_iter().flatten())
                .cloned()
        });
        let found = sighting.into_iter().flat_map(|known| {
            let country = known
                .country
                .as_ref()
                .map(|country| format!("{} {}", country.name().unwrap_or_default(), country.code));
            [
                known.label.clone(),
                known.note.clone(),
                country,
                known.network.as_ref().map(wording::network),
            ]
            .into_iter()
            .flatten()
        });
        [address.to_string()]
            .into_iter()
            .chain(written)
            .chain(found)
            .any(|text| text.to_lowercase().contains(&self.0))
    }
}
