mod located;
mod makers;
#[cfg(test)]
mod places;
mod zones;

pub use self::located::Located;

#[cfg(test)]
use super::Lists;
#[cfg(test)]
use super::Shelved;
#[cfg(test)]
use super::catalogue::CATALOGUE;
#[cfg(test)]
use std::time::SystemTime;

#[cfg(test)]
pub(crate) fn holding(kept: &[(&str, &[u8])]) -> Lists {
    holding_at(kept, None)
}

#[cfg(test)]
pub(crate) fn holding_at(kept: &[(&str, &[u8])], confirmed: Option<SystemTime>) -> Lists {
    Lists::holding(
        CATALOGUE
            .iter()
            .map(|entry| {
                let index = kept
                    .iter()
                    .find(|(key, _)| *key == entry.key)
                    .and_then(|(_, bytes)| entry.kind.parse(bytes.to_vec()).ok());
                Shelved::holding_at(entry, index, false, confirmed)
            })
            .collect(),
    )
}
