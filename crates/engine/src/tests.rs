use crate::testing::{SourceFile, source_files};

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

const FAILURE_ENDINGS: [&str; 10] = [
    "Error",
    "Failure",
    "Problem",
    "Refusal",
    "Trouble",
    "Fault",
    "Unopened",
    "Unreached",
    "Cause",
    "Stopped",
];

const TEXT_TYPES: [&str; 4] = ["String", "&str", "&'static str", "Box<str>"];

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
    let source = "fn made() {\n    Message::new(\"the disk said no\");\n    io::Error::other(format!(\"{count} left\"));\n    Message::new(format!(\"{ITEM}{line}\"));\n    Message::of_io(&error);\n}\n#[cfg(test)]\nmod tests {\n    io::Error::other(\"a test reason\");\n}\n";
    assert_eq!(worded_reasons(source), ["the disk said no", "{count} left"]);
}

fn declared_name(line: &str) -> Option<&str> {
    let trimmed = line.trim_start();
    if !trimmed.starts_with("pub") {
        return None;
    }
    let (_, rest) = trimmed
        .split_once(" enum ")
        .or_else(|| trimmed.split_once(" struct "))?;
    rest.split(|character: char| !character.is_alphanumeric() && character != '_')
        .next()
        .filter(|name| !name.is_empty())
}

fn holds_text(line: &str) -> bool {
    TEXT_TYPES.iter().any(|text_type| {
        line.match_indices(text_type).any(|(start, _)| {
            let before = line.get(..start).and_then(|head| head.chars().last());
            let after = line
                .get(start.saturating_add(text_type.len())..)
                .and_then(|tail| tail.chars().next());
            !before.is_some_and(char::is_alphanumeric) && !after.is_some_and(char::is_alphanumeric)
        })
    })
}

fn texts_in_failures(source: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut open: Option<(&str, i32)> = None;
    for line in before_its_tests(source).lines() {
        let opened = open.or_else(|| {
            declared_name(line)
                .filter(|name| FAILURE_ENDINGS.iter().any(|ending| name.ends_with(ending)))
                .map(|name| (name, 0_i32))
        });
        let Some((name, depth)) = opened else {
            continue;
        };
        if holds_text(line) {
            found.push(format!("{name}: {}", line.trim()));
        }
        let opens = i32::try_from(line.matches(['{', '(']).count()).unwrap_or(i32::MAX);
        let closes = i32::try_from(line.matches(['}', ')']).count()).unwrap_or(i32::MAX);
        let next = depth.saturating_add(opens).saturating_sub(closes);
        open = (next > 0_i32).then_some((name, next));
    }
    found
}

#[test]
fn holds_text_in_a_failure_only_where_it_names_a_value() {
    let mut found: Vec<String> = production_files()
        .iter()
        .flat_map(|file| texts_in_failures(&file.text))
        .collect();
    found.sort();
    assert_eq!(
        found,
        [
            "Error: NoExport(&'static str),",
            "Error: PcapError(String),",
            "Failure: Address(String),",
            "Failure: NoFileName(String),",
            "Failure: NoTrial(String),",
            "Failure: NotAFileName(String),",
            "Failure: NotPublished(String),",
            "Failure: UnknownList(String),",
            "Failure: list: String,",
            "FinishError: StillRunning(String),",
            "ListFailure: adapter: String,",
            "ParseError: BadTableRow { list: String, row: usize },",
            "ParseError: BlockTooWide { block: String, widest: u8 },",
            "ParseError: NoPageFile { starts: String, ends: String },",
            "ParseError: NoTableCap(String),",
            "ParseError: NotAnAddress(String),",
            "ParseError: TwoPageFiles { first: String, second: String },",
            "Problem: Corrupt { file: String, kept_as: String },",
            "ProblemFailure: Foreign(String),",
            "RecordingError: StillRunning(String),",
            "RecordingError: path: String,",
            "StartError: pub thread: String,",
            "StopError: StillRunning(String),",
            "Stopped: pub thread: String,",
            "Unopened: Foreign(String),",
        ]
    );
}

#[test]
fn finds_text_in_a_failure_but_not_in_another_type_or_a_test() {
    let source = "pub enum LoadFailure {\n    Said(String),\n    Gone { path: &'static str, count: usize },\n    Coded(Message),\n}\npub(crate) struct StartError(pub Box<str>);\npub struct Label {\n    text: String,\n}\npub enum Kind {\n    Named(StringKind),\n}\n#[cfg(test)]\nmod tests {\n    pub enum TestFailure {\n        Said(String),\n    }\n}\n";
    assert_eq!(
        texts_in_failures(source),
        [
            "LoadFailure: Said(String),",
            "LoadFailure: Gone { path: &'static str, count: usize },",
            "StartError: pub(crate) struct StartError(pub Box<str>);",
        ]
    );
}

fn bare_text_results(source: &str) -> Vec<String> {
    let production = before_its_tests(source);
    production
        .match_indices("Result<")
        .filter_map(|(start, opening)| {
            let inner_start = start.saturating_add(opening.len());
            let inner = production.get(inner_start..)?;
            let mut depth = 0_u32;
            let mut last_comma = None;
            for (offset, character) in inner.char_indices() {
                match character {
                    '<' | '(' => depth = depth.saturating_add(1),
                    '>' | ')' if depth == 0 => {
                        let error = inner.get(last_comma?..offset)?.trim();
                        return TEXT_TYPES.contains(&error).then(|| error.to_owned());
                    }
                    '>' | ')' => depth = depth.saturating_sub(1),
                    ',' if depth == 0 => last_comma = Some(offset.saturating_add(1)),
                    _ => {}
                }
            }
            None
        })
        .collect()
}

#[test]
fn fails_with_a_type_and_never_with_bare_text() {
    let found: Vec<String> = production_files()
        .iter()
        .flat_map(|file| {
            bare_text_results(&file.text)
                .into_iter()
                .map(move |error| format!("{}: Result<_, {error}>", file.path))
        })
        .collect();
    assert_eq!(found, Vec::<String>::new());
}

#[test]
fn finds_a_bare_text_failure_but_not_text_inside_an_answer() {
    let source = "fn open() -> Result<Handle, String> {}\nfn name() -> Result<BTreeMap<IpAddr, String>, ImportFailure> {}\nfn read() -> io::Result<String> {}\nfn said() -> Result<(), &'static str> {}\n#[cfg(test)]\nmod tests {\n    fn made() -> Result<(), String> {}\n}\n";
    assert_eq!(bare_text_results(source), ["String", "&'static str"]);
}

fn io_sentences(source: &str) -> Vec<String> {
    let production = before_its_tests(source);
    let maker = "Message::new(";
    production
        .match_indices(maker)
        .map(|(start, _)| argument_after(production, start, maker))
        .filter(|argument| argument.contains("io::Error") || argument.contains("ErrorKind"))
        .map(str::to_owned)
        .collect()
}

#[test]
fn keeps_the_code_of_every_io_error_instead_of_its_sentence() {
    let found: Vec<String> = production_files()
        .iter()
        .flat_map(|file| {
            io_sentences(&file.text)
                .into_iter()
                .map(move |argument| format!("{}: {argument}", file.path))
        })
        .collect();
    assert_eq!(found, Vec::<String>::new());
}

#[test]
fn finds_an_io_errors_sentence_but_not_its_code_or_a_test() {
    let source = "fn made() {\n    Message::new(io::Error::last_os_error().to_string());\n    Message::new(io::Error::from(io::ErrorKind::OutOfMemory).to_string());\n    Message::of_io(&io::Error::last_os_error());\n    Message::new(name);\n}\n#[cfg(test)]\nmod tests {\n    Message::new(io::Error::other(\"a test\").to_string());\n}\n";
    assert_eq!(
        io_sentences(source),
        [
            "io::Error::last_os_error(",
            "io::Error::from(io::ErrorKind::OutOfMemory"
        ]
    );
}
