#[cfg(windows)]
mod windows;

#[cfg(windows)]
pub(crate) use windows::{AddressChanges, ConnectivityChanges, DnsOutcome, QUERY_TIMEOUT, query};
