#[cfg(windows)]
mod windows;

#[cfg(windows)]
pub(crate) use windows::{
    AddressChanges, ConnectivityChanges, Deadlines, DnsOutcome, QUERY_TIMEOUT, query,
};
