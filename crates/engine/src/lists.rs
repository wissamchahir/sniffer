pub(crate) mod catalogue;
pub(crate) mod csv;
pub mod details;
mod failure;
mod formats;
mod index;
pub mod ip_types;
#[cfg(any(test, feature = "test-support"))]
mod known_digests;
mod ledger;
mod month;
mod observed;
mod refresh;
mod schedule;
mod state;
pub(crate) mod tables;
#[cfg(test)]
pub(crate) mod tests;
mod upkeep;
#[cfg(windows)]
mod windows;
mod worker;

pub const AS_PREFIX: &str = "AS";
pub const AS_PREFIX_LOWERCASE: &str = "as";
pub const SHA_256_BYTES: usize = 32;

#[cfg(feature = "fuzzing")]
#[must_use]
pub(crate) fn reads_list(download: &[u8]) -> usize {
    use crate::json::Part::{Any, Each, Key};
    use crate::lists::index::AssignmentSize;
    use crate::lookups::Family;

    const CEILING: u64 = 8 * 1024 * 1024;
    const PIA_PATHS: &[&[crate::json::Part<'_>]] =
        &[&[Key("regions"), Each, Key("servers"), Any, Each, Key("ip")]];
    const AZURE_PATHS: &[&[crate::json::Part<'_>]] = &[&[
        Key("values"),
        Each,
        Key("properties"),
        Key("addressPrefixes"),
        Each,
    ]];

    let unpacked = refresh::unpack(download, CEILING);
    let body = unpacked.as_deref().unwrap_or(download);
    let pia = formats::AddressFormat::Json {
        paths: PIA_PATHS,
        after: formats::After::Signature,
    };
    let azure = formats::AddressFormat::Json {
        paths: AZURE_PATHS,
        after: formats::After::Nothing,
    };
    let mut records: usize = 0;
    for format in [
        &formats::AddressFormat::Lines,
        &formats::AddressFormat::Geofeed,
        &pia,
        &azure,
    ] {
        if let Ok(blocks) = formats::addresses(format, body) {
            records = records.saturating_add(blocks.records());
        }
    }
    if let Ok(categories) = formats::categories(body) {
        records = records.saturating_add(categories.records());
    }
    if let Ok(networks) = formats::hosting_networks(body) {
        records = records.saturating_add(networks.records());
    }
    if let Ok(shares) = formats::shares(body) {
        records = records.saturating_add(shares.records());
    }
    for size in [
        AssignmentSize::Large,
        AssignmentSize::Medium,
        AssignmentSize::Small,
    ] {
        if let Ok(makers) = formats::makers(body, size) {
            records = records.saturating_add(makers.records());
        }
    }
    let _ = formats::checksum(body);
    if let Ok(text) = formats::text(body) {
        if formats::link(text, "https://download.microsoft.com/", ".json").is_ok() {
            records = records.saturating_add(1);
        }
        for family in [Family::Ipv4, Family::Ipv6] {
            if let Some(special) = crate::special::SpecialBlocks::parse(text, family) {
                records = records.saturating_add(special.records());
            }
        }
    }
    records
}

#[cfg(windows)]
pub use windows::WindowsLists;

pub use self::failure::{Failure, FailureKind, SavedFailure};
pub use self::formats::ParseError;
#[cfg(any(test, feature = "test-support"))]
pub use self::known_digests::KnownDigests;
pub use self::ledger::{LedgerProblem, UnreadLedger};
pub use self::observed::Observed;
#[cfg(test)]
pub(crate) use self::schedule::Settings;
pub use self::schedule::{Command, Event, ListsService, Sources, Trial, TrialAnswer};
pub(crate) use self::state::Shelved;
pub use self::state::{Age, ListStatus, Lists, ListsProblem, Report, credits};

pub trait ListsSystem: Send + Sync + 'static {
    fn sha256(&self, bytes: &[u8]) -> Option<[u8; SHA_256_BYTES]>;
}
