pub use strum::VariantArray;

pub(crate) type StaticText<'text> = &'text str;

pub mod adapter;
pub mod alerts;
pub mod analysis;
pub mod arp;
pub mod block;
mod cache;
pub mod capture;
pub mod capturing;
pub mod check;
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
pub mod ports;
pub mod processes;
pub mod rates;
pub mod recorder;
pub mod recording;
mod replacing;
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
pub mod test_support;
pub mod text;
mod time;
pub mod times;
pub mod watch;
pub mod watching;

#[cfg(test)]
mod tests {
    use crate::test_support::{SourceFile, source_files};

    const SOURCES: [(&str, &str); 9] = [
        ("capture.rs", include_str!("capture.rs")),
        ("http/client.rs", include_str!("http/client.rs")),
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
    fn each_shared_number_is_written_once() {
        let shared: [(&[&str], &str); 4] = [
            (&["peers.rs", "storage/notebook_file.rs"], "20_000"),
            (&["recording.rs", "storage/notebook.rs"], "0x4000"),
            (&["capture.rs", "line.rs"], "from_secs(1)"),
            (
                &["http/client.rs", "http/windows.rs", "lookups/registry.rs"],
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

    fn production_files() -> Vec<SourceFile> {
        source_files(env!("CARGO_MANIFEST_DIR"))
            .expect("the sources read")
            .into_iter()
            .filter(|file| !file.is_test_code())
            .collect()
    }

    fn before_its_tests(source: &str) -> &str {
        source
            .find("#[cfg(test)]\nmod tests {")
            .or_else(|| source.find("#[cfg(test)]\npub(crate) mod tests {"))
            .map_or(source, |end| source.get(..end).unwrap_or(source))
    }

    fn displayed_types(source: &str) -> Vec<String> {
        let production = before_its_tests(source);
        production
            .lines()
            .filter(|line| line.trim_start().starts_with("impl"))
            .filter_map(|line| line.split_once("Display for "))
            .filter_map(|(_, rest)| {
                rest.split(['<', ' ', '{'])
                    .next()
                    .filter(|name| !name.is_empty())
                    .map(str::to_owned)
            })
            .collect()
    }

    #[test]
    fn displays_only_the_values_a_file_or_a_format_holds() {
        let mut displayed: Vec<String> = production_files()
            .iter()
            .flat_map(|file| displayed_types(&file.text))
            .collect();
        displayed.sort();
        assert_eq!(
            displayed,
            [
                "AdapterId",
                "AsNumber",
                "Choice",
                "DeviceChoice",
                "Entry",
                "Hardware",
                "HardwareAddress",
                "HeaderFields",
                "HexProblem",
                "HttpsAddress",
                "InterfaceAddress",
                "LogEntry",
                "MeasuredValue",
                "Measurement",
                "Microseconds",
                "Mirroring",
                "Note",
                "Opening",
                "Origin",
                "Provider",
                "RunNumber",
                "SniffNumber",
                "Subnet",
                "Time",
                "Version",
            ]
        );
    }

    #[test]
    fn finds_each_displayed_type_in_production_code_only() {
        let source = "impl fmt::Display for Shown {\n}\nimpl<T> std::fmt::Display for Wrapped<T> {\n}\nfn display_for() {}\n#[cfg(test)]\nmod tests {\n    impl fmt::Display for Hidden {}\n}\n";
        assert_eq!(displayed_types(source), ["Shown", "Wrapped"]);
    }

    fn worded_reasons(source: &str) -> Vec<String> {
        let production = before_its_tests(source);
        let mut found = Vec::new();
        for maker in ["Message::new(", "io::Error::other(", "io::Error::new("] {
            for (start, _) in production.match_indices(maker) {
                let argument = production
                    .get(start.saturating_add(maker.len())..)
                    .unwrap_or_default()
                    .split([')', ';'])
                    .next()
                    .unwrap_or_default();
                let Some((_, quoted)) = argument.split_once('"') else {
                    continue;
                };
                let literal = quoted.split('"').next().unwrap_or_default();
                let mut outside = String::new();
                let mut depth = 0_u32;
                for character in literal.chars() {
                    match character {
                        '{' => depth = depth.saturating_add(1),
                        '}' => depth = depth.saturating_sub(1),
                        _ if depth == 0 => outside.push(character),
                        _ => {}
                    }
                }
                if outside.chars().any(char::is_alphabetic) {
                    found.push(literal.to_owned());
                }
            }
        }
        found
    }

    #[test]
    fn builds_no_error_or_message_from_words_of_its_own() {
        let found: Vec<String> = production_files()
            .iter()
            .flat_map(|file| {
                worded_reasons(&file.text)
                    .into_iter()
                    .map(move |literal| format!("{}: {literal}", file.path))
            })
            .collect();
        assert_eq!(found, Vec::<String>::new());
    }

    #[test]
    fn finds_a_worded_reason_but_not_a_format_or_a_test() {
        let source = "fn made() {\n    Message::new(\"the disk said no\");\n    io::Error::other(format!(\"{count} left\"));\n    Message::new(format!(\"{ITEM}{line}\"));\n    Message::new(error.to_string());\n}\n#[cfg(test)]\nmod tests {\n    io::Error::other(\"a test reason\");\n}\n";
        assert_eq!(worded_reasons(source), ["the disk said no", "{count} left"]);
    }
}
