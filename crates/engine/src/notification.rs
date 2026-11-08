#[cfg(windows)]
mod windows;

#[cfg(windows)]
pub(crate) use windows::{AddressChanges, ConnectivityChanges, Outcome, QUERY_TIMEOUT, query};
