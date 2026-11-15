#![deny(unreachable_pub)]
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
mod connectivity;
mod database;
pub mod datagram;
pub mod devices;
pub mod export;
pub mod folders;
#[cfg(feature = "fuzzing")]
pub mod fuzzing;
mod gaps;
pub mod hiding;
pub mod http;
mod json;
mod libpcap;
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
mod sizes;
pub mod sniffer;
pub mod source;
pub mod special;
pub mod storage;
mod teredo;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
pub mod text;
mod time;
pub mod times;
pub mod watching;

#[cfg(test)]
mod tests {
    const SOURCES: [(&str, &str); 9] = [
        ("capture.rs", include_str!("capture.rs")),
        ("http.rs", include_str!("http.rs")),
        ("http/windows.rs", include_str!("http/windows.rs")),
        ("line.rs", include_str!("line.rs")),
        ("lookups/registry.rs", include_str!("lookups/registry.rs")),
        ("peers.rs", include_str!("peers.rs")),
        ("recording.rs", include_str!("recording.rs")),
        ("storage/notebook.rs", include_str!("storage/notebook.rs")),
        (
            "storage/notebook_file.rs",
            include_str!("storage/notebook_file.rs"),
        ),
    ];

    fn production(name: &str) -> &'static str {
        SOURCES
            .iter()
            .find(|entry| entry.0 == name)
            .map(|(_, source)| *source)
            .expect("the source is listed")
            .split("#[cfg(test)]")
            .next()
            .expect("production code starts the file")
    }

    #[test]
    fn keeps_the_modules_the_app_never_uses_private() {
        let declarations: Vec<&str> = include_str!("lib.rs").lines().map(str::trim).collect();
        for module in ["cache", "connectivity", "gaps", "json", "sizes", "time"] {
            assert!(declarations.contains(&format!("mod {module};").as_str()));
            assert!(!declarations.contains(&format!("pub mod {module};").as_str()));
        }
    }

    #[test]
    fn flags_every_unreachable_public_item() {
        assert!(include_str!("lib.rs").starts_with("#![deny(unreachable_pub)]"));
    }

    #[test]
    fn each_shared_number_is_written_once() {
        let shared: [(&[&str], &str); 4] = [
            (&["peers.rs", "storage/notebook_file.rs"], "20_000"),
            (&["recording.rs", "storage/notebook.rs"], "16_384"),
            (&["capture.rs", "line.rs"], "from_secs(1)"),
            (
                &["http.rs", "http/windows.rs", "lookups/registry.rs"],
                "from_secs(30)",
            ),
        ];
        for (names, literal) in shared {
            let mut written = Vec::new();
            for &name in names {
                for (position, line) in production(name).lines().enumerate() {
                    if line.contains(literal) {
                        written.push(format!("{name}:{}", position + 1));
                    }
                }
            }
            assert_eq!(
                written.len(),
                1,
                "{literal} is written once, but at {written:?}"
            );
        }
    }
}
