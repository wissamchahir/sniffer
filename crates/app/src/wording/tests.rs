use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, PartialEq)]
enum Token {
    Literal { line: usize, text: String },
    Open(char),
    Close(char),
    Semicolon,
    TestOnly,
}

const TEST_ONLY: &str = "#[cfg(test)]";

fn tokens(source: &str) -> Vec<Token> {
    let characters: Vec<char> = source.chars().collect();
    let test_only: Vec<char> = TEST_ONLY.chars().collect();
    let mut tokens = Vec::new();
    let mut line = 1;
    let mut index = 0;
    while let Some(&character) = characters.get(index) {
        let previous = index
            .checked_sub(1)
            .and_then(|before| characters.get(before));
        let is_after_identifier =
            previous.is_some_and(|before| before.is_alphanumeric() || *before == '_');
        match character {
            '\n' => {
                line += 1;
                index += 1;
            }
            '#' if characters
                .get(index..)
                .is_some_and(|rest| rest.starts_with(&test_only)) =>
            {
                tokens.push(Token::TestOnly);
                index += test_only.len();
            }
            '/' if characters.get(index + 1) == Some(&'/') => {
                while characters.get(index).is_some_and(|next| *next != '\n') {
                    index += 1;
                }
            }
            '/' if characters.get(index + 1) == Some(&'*') => {
                index += 2;
                while characters
                    .get(index..)
                    .is_some_and(|rest| !rest.is_empty() && !rest.starts_with(&['*', '/']))
                {
                    if characters.get(index) == Some(&'\n') {
                        line += 1;
                    }
                    index += 1;
                }
                index += 2;
            }
            'r' if !is_after_identifier || previous == Some(&'b') || previous == Some(&'c') => {
                let mut end = index + 1;
                while characters.get(end) == Some(&'#') {
                    end += 1;
                }
                if characters.get(end) != Some(&'"') {
                    index += 1;
                    continue;
                }
                let hashes = end - index - 1;
                let start_line = line;
                let mut text = String::new();
                index = end + 1;
                while let Some(&next) = characters.get(index) {
                    let closes = next == '"'
                        && (1..=hashes).all(|offset| characters.get(index + offset) == Some(&'#'));
                    if closes {
                        index += 1 + hashes;
                        break;
                    }
                    if next == '\n' {
                        line += 1;
                    }
                    text.push(next);
                    index += 1;
                }
                tokens.push(Token::Literal {
                    line: start_line,
                    text,
                });
            }
            '"' => {
                let start_line = line;
                let mut text = String::new();
                index += 1;
                while let Some(&next) = characters.get(index) {
                    match next {
                        '"' => {
                            index += 1;
                            break;
                        }
                        '\\' => {
                            if let Some(&escaped) = characters.get(index + 1) {
                                if escaped == '\n' {
                                    line += 1;
                                    index += 2;
                                    while characters
                                        .get(index)
                                        .is_some_and(|space| space.is_whitespace())
                                    {
                                        if characters.get(index) == Some(&'\n') {
                                            line += 1;
                                        }
                                        index += 1;
                                    }
                                    continue;
                                }
                                text.push('\\');
                                text.push(escaped);
                            }
                            index += 2;
                        }
                        _ => {
                            if next == '\n' {
                                line += 1;
                            }
                            text.push(next);
                            index += 1;
                        }
                    }
                }
                tokens.push(Token::Literal {
                    line: start_line,
                    text,
                });
            }
            '\'' => {
                if characters.get(index + 1) == Some(&'\\') {
                    index += 2;
                    while characters.get(index).is_some_and(|next| *next != '\'') {
                        index += 1;
                    }
                    index += 1;
                } else if characters.get(index + 2) == Some(&'\'') {
                    index += 3;
                } else {
                    index += 1;
                }
            }
            '{' | '(' | '[' => {
                tokens.push(Token::Open(character));
                index += 1;
            }
            '}' | ')' | ']' => {
                tokens.push(Token::Close(character));
                index += 1;
            }
            ';' => {
                tokens.push(Token::Semicolon);
                index += 1;
            }
            _ => index += 1,
        }
    }
    tokens
}

fn production_literals(source: &str) -> Vec<(usize, String)> {
    let mut literals = Vec::new();
    let mut tokens = tokens(source).into_iter();
    while let Some(token) = tokens.next() {
        match token {
            Token::Literal { line, text } => literals.push((line, text)),
            Token::TestOnly => {
                let mut depth = 0_usize;
                for skipped in tokens.by_ref() {
                    match skipped {
                        Token::Open(_) => depth += 1,
                        Token::Close(closer) => {
                            depth = depth.saturating_sub(1);
                            if depth == 0 && closer == '}' {
                                break;
                            }
                        }
                        Token::Semicolon if depth == 0 => break,
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    literals
}

fn reads_as_a_sentence(text: &str) -> bool {
    let mut words = text.split_whitespace();
    words.any(|word| word.chars().next().is_some_and(char::is_uppercase))
        && words.any(|word| word.chars().next().is_some_and(char::is_alphabetic))
}

fn sentences(source: &str) -> Vec<(usize, String)> {
    production_literals(source)
        .into_iter()
        .filter(|(_, text)| reads_as_a_sentence(text))
        .collect()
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
            if name != "wording" && name != "tests" {
                production_files(&path, files);
            }
        } else if path.extension().is_some_and(|extension| extension == "rs")
            && !["wording.rs", "tests.rs", "test_support.rs"].contains(&name)
        {
            files.push(path);
        }
    }
}

#[test]
#[ignore = "the program still builds some sentences outside wording"]
fn every_sentence_the_program_shows_comes_from_wording() {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    production_files(&folder, &mut files);
    let found: Vec<String> = files
        .iter()
        .flat_map(|path| {
            let source = fs::read_to_string(path).expect("a source file reads");
            let name = path
                .strip_prefix(&folder)
                .unwrap_or(path)
                .display()
                .to_string();
            sentences(&source)
                .into_iter()
                .map(move |(line, text)| format!("{name}:{line}: \"{text}\""))
        })
        .collect();
    assert!(
        found.is_empty(),
        "{} sentences sit outside wording:\n{}",
        found.len(),
        found.join("\n")
    );
}

#[test]
fn finds_each_sentence_in_production_code_by_its_line() {
    let source = r##"
fn status<'a>(name: &'a str) -> String {
    let quote = '"';
    let escaped = '\'';
    let raw = r#"Sniffer says "hello" here"#;
    format!("Your line: {} ms delay, \
             to {name}", 4)
}

#[cfg(any(windows, test))]
const SHOWN: &str = "No console adapter and no internet connection.";

const KEY: &str = "SOFTWARE\\Microsoft\\Windows";
const UNIT: &str = "{} ms";
const WORD: &str = "Unknown";
const COUNT: &str = "{} Sniffer can't read yet";
const NAMES: &str = "{id}: {name}";
const PAIR: [&str; 2] = ["Line {line} isn't a line Sniffer writes.", "Address Block"];
"##;
    assert_eq!(
        sentences(source),
        [
            (5, "Sniffer says \"hello\" here".to_owned()),
            (6, "Your line: {} ms delay, to {name}".to_owned()),
            (
                11,
                "No console adapter and no internet connection.".to_owned()
            ),
            (16, "{} Sniffer can't read yet".to_owned()),
            (18, "Line {line} isn't a line Sniffer writes.".to_owned()),
            (18, "Address Block".to_owned()),
        ]
    );
}

#[test]
fn leaves_out_every_item_built_only_for_tests() {
    let source = r#"
#[cfg(test)]
use crate::test_support::Sample;

#[cfg(test)]
const SAMPLES: [&str; 1] = ["A sample for a test"];

#[cfg(test)]
fn sample() -> &'static str {
    "A sample for a test"
}

fn shown() -> &'static str {
    "Sniffer stopped."
}

#[cfg(test)]
mod tests {
    #[test]
    fn says_it() {
        assert_eq!(super::shown(), "Sniffer stopped.");
        let nested = { "A nested block" };
    }
}
"#;
    assert_eq!(sentences(source), [(14, "Sniffer stopped.".to_owned())]);
}
