pub mod adapter;
pub mod alerts;
pub mod analysis;
#[cfg(windows)]
pub mod apartment;
pub mod arp;
pub mod block;
mod cache;
pub mod capture;
pub mod capturing;
pub mod charts;
pub mod check;
mod clock;
mod connectivity;
pub mod datagram;
pub mod devices;
pub mod effects;
pub mod export;
pub mod folders;
#[cfg(feature = "fuzzing")]
pub mod fuzzing;
mod games;
mod gaps;
pub mod hiding;
pub mod hops;
pub mod http;
mod json;
mod libpcap;
pub mod line;
pub mod lists;
pub mod local_time;
pub mod location;
pub mod lock;
pub mod log;
pub mod lookups;
pub mod message;
pub mod microseconds;
pub mod mirroring;
pub mod network;
mod notification;
pub mod npcap;
pub mod peers;
pub mod ping;
mod platforms;
pub mod ports;
pub mod processes;
pub mod rates;
pub mod recorder;
pub mod recording;
mod replacing;
pub mod replay;
mod retry;
pub mod service;
pub mod session;
pub mod setting;
pub mod sightings;
mod sizes;
pub mod sniffer;
pub mod source;
pub mod special;
pub mod storage;
mod teredo;
#[cfg(any(test, feature = "testing"))]
pub mod testing;
pub mod text;
mod time;
pub mod times;
pub mod toast;
pub mod uplink;
pub mod watch;

pub use connectivity::Reach;
pub use sizes::Sizes;
pub use strum::VariantArray;

pub(crate) type StaticText<'text> = &'text str;

#[cfg(test)]
mod tests;
