use crate::test_support::{SourceFile, source_files};

const TEST_MODULE: &str = "#[cfg(test)]\nmod tests;\n";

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
    let source = SOURCES
        .iter()
        .find(|entry| entry.0 == name)
        .map(|(_, source)| *source)
        .expect("the source is listed");
    let end = source
        .match_indices("#[cfg(test)]")
        .map(|(position, _)| position)
        .find(|position| {
            !source
                .get(*position..)
                .is_some_and(|rest| rest.starts_with(TEST_MODULE))
        })
        .unwrap_or(source.len());
    source.get(..end).unwrap_or(source)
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
    ["Message::new(", "io::Error::other(", "io::Error::new("]
        .into_iter()
        .flat_map(|maker| {
            production
                .match_indices(maker)
                .map(move |(start, _)| argument_after(production, start, maker))
        })
        .filter_map(|argument| argument.split_once('"'))
        .map(|(_, quoted)| quoted.split('"').next().unwrap_or_default())
        .filter(|literal| {
            text_outside_braces(literal)
                .chars()
                .any(char::is_alphabetic)
        })
        .map(str::to_owned)
        .collect()
}

fn argument_after<'text>(production: &'text str, start: usize, maker: &str) -> &'text str {
    production
        .get(start.saturating_add(maker.len())..)
        .unwrap_or_default()
        .split([')', ';'])
        .next()
        .unwrap_or_default()
}

fn text_outside_braces(literal: &str) -> String {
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
    outside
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
