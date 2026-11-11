pub(crate) mod catalogue;
pub(crate) mod csv;
pub mod details;
mod failure;
mod formats;
pub mod hiding;
mod index;
pub mod ip_types;
mod ledger;
mod month;
mod names;
mod refresh;
mod schedule;
mod state;
#[cfg(test)]
pub(crate) mod tests;
mod upkeep;
#[cfg(windows)]
mod windows;
mod worker;

pub const AS_PREFIX: &str = "AS";
pub const AS_PREFIX_LOWERCASE: &str = "as";
pub const SHA_256_BYTES: usize = 32;

#[cfg(windows)]
pub use windows::WindowsLists;

pub use self::failure::Failure;
pub use self::formats::ParseError;
pub use self::ledger::LedgerProblem;
#[cfg(test)]
pub(crate) use self::schedule::Settings;
pub use self::schedule::{Command, Event, ListsService, Sources, Trial, TrialAnswer};
pub(crate) use self::state::Shelved;
pub use self::state::{Age, ListStatus, Lists, ListsProblem, credits};

pub trait ListsSystem: Send + Sync + 'static {
    fn sha256(&self, bytes: &[u8]) -> Option<[u8; SHA_256_BYTES]>;
}
