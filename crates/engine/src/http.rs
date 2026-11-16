#[cfg(windows)]
mod windows;

mod address;
mod client;
mod date;
mod headers;
mod validators;

pub(crate) use address::HostName;
pub use address::{AddressError, HttpsAddress};
pub use client::{
    Accept, Ceiling, Conditional, Exchange, FetchError, Fetched, Http, Incoming, Outgoing, Request,
    Unreached,
};
pub(crate) use client::{NOT_FOUND, PLATFORM_PATIENCE, TOO_MANY_REQUESTS};
pub use headers::{Header, Headers};
pub use validators::{EntityTag, LastModified, RetryAfter, Validators};
#[cfg(windows)]
pub use windows::WindowsExchange;

#[cfg(test)]
mod tests;
