mod makers;
mod places;

#[cfg(test)]
use super::Lists;
#[cfg(test)]
use super::Shelved;
#[cfg(test)]
use super::catalogue::CATALOGUE;

#[cfg(test)]
pub(crate) fn holding(kept: &[(&str, &[u8])]) -> Lists {
    Lists::holding(
        CATALOGUE
            .iter()
            .map(|entry| {
                let index = kept
                    .iter()
                    .find(|(key, _)| *key == entry.key)
                    .and_then(|(_, bytes)| entry.kind.parse(bytes.to_vec()).ok());
                Shelved::holding(entry, index, false)
            })
            .collect(),
    )
}
