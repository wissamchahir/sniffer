#![expect(
    clippy::missing_errors_doc,
    reason = "Sniffer has no doc comments, so each error type says what can fail"
)]

pub mod adapter;
pub mod block;
pub mod capture;
pub mod capturing;
pub mod datagram;
pub mod location;
pub mod npcap;
pub mod peers;
pub mod service;
pub mod sniffer;
pub mod special;
