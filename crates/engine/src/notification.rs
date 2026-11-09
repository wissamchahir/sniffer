#[cfg(windows)]
mod windows;

#[cfg(windows)]
pub(crate) use windows::{AddressChanges, ConnectivityChanges, QUERY_TIMEOUT, ToastOutcome, query};
