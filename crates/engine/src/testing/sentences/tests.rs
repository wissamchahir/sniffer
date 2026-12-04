use super::sentences;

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
use crate::testing::Sample;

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
