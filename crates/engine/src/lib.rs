#![expect(
    clippy::missing_errors_doc,
    reason = "Sniffer has no doc comments, so each error type says what can fail"
)]

pub(crate) type StaticText<'text> = &'text str;

pub mod adapter;
pub mod analysis;
pub mod block;
mod cache;
pub mod capture;
pub mod capturing;
mod company;
pub mod connectivity;
mod database;
pub mod datagram;
pub mod devices;
pub mod export;
pub mod folders;
pub mod gaps;
pub mod http;
mod json;
pub mod line;
pub mod lists;
pub mod location;
pub mod lookups;
pub mod message;
mod microseconds;
pub mod network;
mod notification;
pub mod npcap;
pub mod peers;
pub mod ports;
pub mod rates;
pub mod recorder;
pub mod recording;
mod replacement;
mod replacing;
mod retry;
pub mod service;
pub mod session;
pub mod sightings;
pub mod sizes;
pub mod sniffer;
pub mod source;
pub mod special;
pub mod storage;
mod teredo;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
pub mod text;
pub mod time;
pub mod times;
pub mod watching;

#[cfg(test)]
mod tests {
    #[test]
    fn keeps_the_cache_and_json_modules_private() {
        let declarations: Vec<&str> = include_str!("lib.rs").lines().map(str::trim).collect();
        assert!(declarations.contains(&"mod cache;"));
        assert!(declarations.contains(&"mod json;"));
        assert!(!declarations.contains(&"pub mod cache;"));
        assert!(!declarations.contains(&"pub mod json;"));
    }
}
