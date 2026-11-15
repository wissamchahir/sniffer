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
pub mod microseconds;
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
pub mod watch;
pub mod watching;

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};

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

    fn production_files(folder: &Path, files: &mut Vec<PathBuf>) {
        let mut entries: Vec<PathBuf> = fs::read_dir(folder)
            .expect("the source folder lists")
            .map(|entry| entry.expect("a source folder entry reads").path())
            .collect();
        entries.sort();
        for path in entries {
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or_default();
            if path.is_dir() {
                if name != "tests" && name != "test_support" {
                    production_files(&path, files);
                }
            } else if path.extension().is_some_and(|extension| extension == "rs")
                && !["tests.rs", "test_support.rs"].contains(&name)
            {
                files.push(path);
            }
        }
    }

    fn displayed_types(source: &str) -> Vec<String> {
        let production = source
            .find("#[cfg(test)]\nmod tests {")
            .or_else(|| source.find("#[cfg(test)]\npub(crate) mod tests {"))
            .map_or(source, |end| source.get(..end).unwrap_or(source));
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
        let mut files = Vec::new();
        production_files(
            &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
            &mut files,
        );
        let mut displayed: Vec<String> = files
            .iter()
            .flat_map(|path| {
                displayed_types(&fs::read_to_string(path).expect("a source file reads"))
            })
            .collect();
        displayed.sort();
        assert_eq!(
            displayed,
            [
                "AdapterId",
                "AddressBlock",
                "AsNumber",
                "Average",
                "Choice",
                "DeviceChoice",
                "Entry",
                "Hardware",
                "HexProblem",
                "HttpsAddress",
                "InterfaceAddress",
                "ListSource",
                "MeasuredValue",
                "Measurement",
                "Microseconds",
                "Note",
                "NpcapVersion",
                "Opening",
                "Origin",
                "RunNumber",
                "SniffNumber",
                "Time",
                "WrittenReport",
            ]
        );
    }

    #[test]
    fn finds_each_displayed_type_in_production_code_only() {
        let source = "impl fmt::Display for Shown {\n}\nimpl<T> std::fmt::Display for Wrapped<T> {\n}\nfn display_for() {}\n#[cfg(test)]\nmod tests {\n    impl fmt::Display for Hidden {}\n}\n";
        assert_eq!(displayed_types(source), ["Shown", "Wrapped"]);
    }

    fn worded_reasons(source: &str) -> Vec<String> {
        let production = source
            .find("#[cfg(test)]\nmod tests {")
            .or_else(|| source.find("#[cfg(test)]\npub(crate) mod tests {"))
            .map_or(source, |end| source.get(..end).unwrap_or(source));
        let mut found = Vec::new();
        for maker in ["Message::new(", "io::Error::other(", "io::Error::new("] {
            for (start, _) in production.match_indices(maker) {
                let argument = production
                    .get(start + maker.len()..)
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
                        '{' => depth += 1,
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
        let mut files = Vec::new();
        production_files(
            &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
            &mut files,
        );
        let found: Vec<String> = files
            .iter()
            .flat_map(|path| {
                let source = fs::read_to_string(path).expect("a source file reads");
                worded_reasons(&source)
                    .into_iter()
                    .map(move |literal| format!("{}: {literal}", path.display()))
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
