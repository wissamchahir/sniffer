use sniffer_engine::test_support::source_files;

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
    let mut line = 1_usize;
    let mut index = 0;
    while let Some(&character) = characters.get(index) {
        let previous = index
            .checked_sub(1)
            .and_then(|before| characters.get(before));
        let is_after_identifier =
            previous.is_some_and(|before| before.is_alphanumeric() || *before == '_');
        match character {
            '\n' => {
                line = line.saturating_add(1);
                index = index.saturating_add(1);
            }
            '#' if characters
                .get(index..)
                .is_some_and(|rest| rest.starts_with(&test_only)) =>
            {
                tokens.push(Token::TestOnly);
                index = index.saturating_add(test_only.len());
            }
            '/' if characters.get(index.saturating_add(1)) == Some(&'/') => {
                while characters.get(index).is_some_and(|next| *next != '\n') {
                    index = index.saturating_add(1);
                }
            }
            '/' if characters.get(index.saturating_add(1)) == Some(&'*') => {
                index = index.saturating_add(2);
                while characters
                    .get(index..)
                    .is_some_and(|rest| !rest.is_empty() && !rest.starts_with(&['*', '/']))
                {
                    if characters.get(index) == Some(&'\n') {
                        line = line.saturating_add(1);
                    }
                    index = index.saturating_add(1);
                }
                index = index.saturating_add(2);
            }
            'r' if !is_after_identifier || previous == Some(&'b') || previous == Some(&'c') => {
                let mut end = index.saturating_add(1);
                while characters.get(end) == Some(&'#') {
                    end = end.saturating_add(1);
                }
                if characters.get(end) != Some(&'"') {
                    index = index.saturating_add(1);
                    continue;
                }
                let hashes = end.saturating_sub(index).saturating_sub(1);
                let start_line = line;
                let mut text = String::new();
                index = end.saturating_add(1);
                while let Some(&next) = characters.get(index) {
                    let closes = next == '"'
                        && (1..=hashes).all(|offset| {
                            characters.get(index.saturating_add(offset)) == Some(&'#')
                        });
                    if closes {
                        index = index.saturating_add(hashes).saturating_add(1);
                        break;
                    }
                    if next == '\n' {
                        line = line.saturating_add(1);
                    }
                    text.push(next);
                    index = index.saturating_add(1);
                }
                tokens.push(Token::Literal {
                    line: start_line,
                    text,
                });
            }
            '"' => {
                let start_line = line;
                let mut text = String::new();
                index = index.saturating_add(1);
                while let Some(&next) = characters.get(index) {
                    match next {
                        '"' => {
                            index = index.saturating_add(1);
                            break;
                        }
                        '\\' => {
                            if let Some(&escaped) = characters.get(index.saturating_add(1)) {
                                if escaped == '\n' {
                                    line = line.saturating_add(1);
                                    index = index.saturating_add(2);
                                    while characters
                                        .get(index)
                                        .is_some_and(|space| space.is_whitespace())
                                    {
                                        if characters.get(index) == Some(&'\n') {
                                            line = line.saturating_add(1);
                                        }
                                        index = index.saturating_add(1);
                                    }
                                    continue;
                                }
                                text.push('\\');
                                text.push(escaped);
                            }
                            index = index.saturating_add(2);
                        }
                        _ => {
                            if next == '\n' {
                                line = line.saturating_add(1);
                            }
                            text.push(next);
                            index = index.saturating_add(1);
                        }
                    }
                }
                tokens.push(Token::Literal {
                    line: start_line,
                    text,
                });
            }
            '\'' => {
                if characters.get(index.saturating_add(1)) == Some(&'\\') {
                    index = index.saturating_add(2);
                    while characters.get(index).is_some_and(|next| *next != '\'') {
                        index = index.saturating_add(1);
                    }
                    index = index.saturating_add(1);
                } else if characters.get(index.saturating_add(2)) == Some(&'\'') {
                    index = index.saturating_add(3);
                } else {
                    index = index.saturating_add(1);
                }
            }
            '{' | '(' | '[' => {
                tokens.push(Token::Open(character));
                index = index.saturating_add(1);
            }
            '}' | ')' | ']' => {
                tokens.push(Token::Close(character));
                index = index.saturating_add(1);
            }
            ';' => {
                tokens.push(Token::Semicolon);
                index = index.saturating_add(1);
            }
            _ => index = index.saturating_add(1),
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
                        Token::Open(_) => depth = depth.saturating_add(1),
                        Token::Close(closer) => {
                            depth = depth.saturating_sub(1);
                            if depth == 0 && closer == '}' {
                                break;
                            }
                        }
                        Token::Semicolon if depth == 0 => break,
                        Token::Literal { .. } | Token::Semicolon | Token::TestOnly => {}
                    }
                }
            }
            Token::Open(_) | Token::Close(_) | Token::Semicolon => {}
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

#[test]
fn every_sentence_the_program_shows_comes_from_wording() {
    let files = source_files(env!("CARGO_MANIFEST_DIR")).expect("the sources read");
    let found: Vec<String> = files
        .iter()
        .filter(|file| {
            !file.is_test_code() && file.path != "wording.rs" && !file.path.starts_with("wording/")
        })
        .flat_map(|file| {
            sentences(&file.text)
                .into_iter()
                .map(move |(line, text)| format!("{}:{line}: \"{text}\"", file.path))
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
