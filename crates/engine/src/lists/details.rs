mod makers;
mod places;

#[cfg(test)]
use std::sync::Arc;

#[cfg(test)]
use super::Lists;
#[cfg(test)]
use super::Shelved;
#[cfg(test)]
use super::catalogue::CATALOGUE;
#[cfg(test)]
use super::refresh::parse;

#[cfg(test)]
pub(crate) fn holding(kept: &[(&str, &[u8])]) -> Lists {
    Lists {
        shelved: CATALOGUE
            .iter()
            .map(|entry| {
                let mut shelved = Shelved::default();
                if let Some(index) = kept
                    .iter()
                    .find(|(key, _)| *key == entry.key)
                    .and_then(|(_, bytes)| parse(&entry.kind, bytes.to_vec()).ok())
                {
                    shelved.hold(Arc::new(index));
                }
                shelved
            })
            .collect(),
        ..Lists::default()
    }
}
