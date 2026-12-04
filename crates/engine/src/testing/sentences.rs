const TEST_ONLY: &str = "#[cfg(test)]";

#[derive(Debug, PartialEq)]
enum Token {
    Literal { line: usize, text: String },
    Open(char),
    Close(char),
    Semicolon,
    TestOnly,
}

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

#[must_use]
pub fn sentences(source: &str) -> Vec<(usize, String)> {
    production_literals(source)
        .into_iter()
        .filter(|(_, text)| reads_as_a_sentence(text))
        .collect()
}

#[cfg(test)]
mod tests;
