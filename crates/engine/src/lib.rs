#![expect(
    clippy::missing_errors_doc,
    reason = "Sniffer has no doc comments, so each error type says what can fail"
)]

pub(crate) type StaticText<'text> = &'text str;

pub mod adapter;
pub mod analysis;
pub mod block;
pub mod cache;
pub mod capture;
pub mod capturing;
mod company;
pub mod connectivity;
mod database;
pub mod datagram;
pub mod devices;
pub mod folders;
pub mod http;
pub mod json;
pub mod lists;
pub mod location;
pub mod lookups;
pub mod message;
mod microseconds;
pub mod network;
mod notification;
pub mod npcap;
pub mod peers;
pub mod recorder;
pub mod recording;
mod replacement;
mod retry;
pub mod service;
pub mod session;
pub mod sightings;
pub mod sniffer;
pub mod special;
pub mod storage;
mod teredo;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
pub mod text;
pub mod time;
