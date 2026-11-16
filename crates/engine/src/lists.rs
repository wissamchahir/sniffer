use std::fmt::Debug;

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
    const CEILING: catalogue::Bytes = catalogue::Bytes::of(8 * 1024 * 1024);

    let unpacked = refresh::unpack(download, CEILING);
    let body = unpacked.as_deref().unwrap_or(download);
    let mut records = catalogue::CATALOGUE
        .iter()
        .filter_map(|entry| entry.kind.parse(body.to_vec()).ok())
        .fold(0_usize, |records, index| {
            records.saturating_add(index.records())
        });
    let _ = formats::checksum(body);
    if let Ok(text) = formats::text(body)
        && formats::link(
            text,
            catalogue::CatalogueLink {
                starts: "https://download.microsoft.com/",
                ends: ".json",
            },
        )
        .is_ok()
    {
        records = records.saturating_add(1);
    }
    records
}

#[cfg(windows)]
pub use windows::WindowsHasher;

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

pub trait Hasher: Debug + Send + Sync + 'static {
    fn sha256(&self, bytes: &[u8]) -> Option<[u8; SHA_256_BYTES]>;
}
