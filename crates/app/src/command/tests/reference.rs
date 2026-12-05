use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use sniffer_engine::VariantArray as _;
use sniffer_engine::alerts::AlertKind;
use sniffer_engine::hiding::{RuleKind, Target};
use sniffer_engine::ping::{DEFAULT_COUNT, DEFAULT_MAXIMUM_HOPS, DEFAULT_TIMEOUT};
use sniffer_engine::testing::{json_paths, source_files};

use super::super::{CommandFailure, CommandOption, Shortfall, Subcommand, commands};
use crate::alerts;
use crate::command::tests::run_without_engine;
use crate::json::JSON_FLAG;
use crate::wording;

const COMMAND_HEADING: &str = "### `sniffer ";
const FENCE: &str = "```";
const JSON_FENCE: &str = "```json";
const JSON_LINES_FENCE: &str = "```jsonl";
const ERRORS_HEADING: &str = "## Errors";
const SAVED_COLUMNS: &str = "address,country,";

fn reference() -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/development/json-output.md");
    fs::read_to_string(path).expect("the JSON output page reads")
}

fn cells(line: &str) -> Vec<String> {
    line.trim()
        .trim_matches('|')
        .split('|')
        .map(|cell| cell.trim().trim_matches('`').to_owned())
        .collect()
}

fn is_table_body(line: &str) -> bool {
    line.starts_with('|') && !line.starts_with("| -")
}

fn samples(reference: &str) -> BTreeMap<String, Vec<String>> {
    let mut found: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut current: Option<String> = None;
    let mut json: Option<(bool, Vec<String>)> = None;
    for line in reference.lines() {
        if line.starts_with(FENCE) {
            if let (Some((_, values)), Some(name)) = (json.take(), &current) {
                found.entry(name.clone()).or_default().extend(values);
            }
            if line == JSON_FENCE {
                json = Some((false, vec![String::new()]));
            } else if line == JSON_LINES_FENCE {
                json = Some((true, Vec::new()));
            }
            continue;
        }
        if let Some((is_lines, values)) = &mut json {
            match values.last_mut() {
                Some(value) if !*is_lines => value.push_str(line),
                _ => values.push(line.to_owned()),
            }
            continue;
        }
        if line.starts_with("## ") || line.starts_with("### ") {
            current = line
                .strip_prefix(COMMAND_HEADING)
                .and_then(|rest| rest.strip_suffix('`'))
                .map(str::to_owned);
        }
    }
    found
}

fn command(name: &str) -> &'static Subcommand {
    commands()
        .find(|command| command.name == name)
        .expect("a registered command")
}

fn option<'command>(name: &str, flag: &str) -> &'command CommandOption {
    command(name)
        .text
        .options
        .iter()
        .find(|option| option.flag == flag)
        .expect("a registered option")
}

#[test]
fn every_option_is_in_its_usage_and_every_example_uses_registered_options() {
    for command in commands() {
        for option in command.text.options {
            let is_hide_rule = option.flag.starts_with("--hide-");
            let shown = if is_hide_rule {
                "--hide-KIND"
            } else {
                option.flag
            };
            assert!(
                command.text.usage.contains(shown),
                "{} usage lacks {}",
                command.name,
                option.flag
            );
        }
        let registered = flags(command.text.options);
        for example in command.text.examples {
            assert!(
                example.starts_with(&format!("sniffer {} ", command.name))
                    || *example == format!("sniffer {}", command.name),
                "{example} is not an example of {}",
                command.name
            );
            for word in example
                .split_whitespace()
                .filter(|word| word.starts_with("--"))
            {
                assert!(
                    registered.contains(&word),
                    "{example} uses {word}, which {} lacks",
                    command.name
                );
            }
            let words: Vec<&str> = example.split_whitespace().collect();
            for pair in words.windows(2) {
                if let [option, value] = pair
                    && let Some(kind) = RuleKind::of_option(option)
                {
                    assert!(
                        Target::parse(kind, value).is_some(),
                        "{example} gives {option} {value}, which it refuses"
                    );
                }
            }
        }
        assert!(
            !command.text.examples.is_empty(),
            "{} has no example",
            command.name
        );
    }
}

#[test]
fn the_hide_options_are_the_engine_s_rule_options() {
    let registered = flags(command("types").text.options);
    for &kind in RuleKind::VARIANTS {
        assert!(registered.contains(&kind.option()), "{}", kind.option());
    }
    let hiding: Vec<&str> = registered
        .into_iter()
        .filter(|flag| flag.starts_with("--hide-"))
        .collect();
    assert_eq!(hiding.len(), RuleKind::VARIANTS.len(), "{hiding:?}");
}

#[test]
fn the_alert_switches_are_the_alert_options() {
    let registered: Vec<&str> = flags(command("alerts").text.options)
        .into_iter()
        .filter(|&flag| flag != JSON_FLAG)
        .collect();
    assert_eq!(registered.len(), AlertKind::VARIANTS.len());
    for &kind in AlertKind::VARIANTS {
        let flag = alerts::flag(kind);
        assert!(registered.contains(&flag), "{flag}");
    }
}

#[test]
fn the_label_and_note_options_take_the_same_flags() {
    assert_eq!(
        flags(command("label").text.options),
        flags(command("note").text.options)
    );
}

#[test]
fn the_defaults_the_options_name_are_the_engine_s() {
    let default = |name: &str, flag: &str| option(name, flag).default.map(str::to_owned);
    assert_eq!(default("ping", "--count"), Some(DEFAULT_COUNT.to_string()));
    assert_eq!(
        default("ping", "--timeout"),
        Some(DEFAULT_TIMEOUT.as_millis().to_string())
    );
    assert_eq!(
        default("traceroute", "--timeout"),
        Some(DEFAULT_TIMEOUT.as_millis().to_string())
    );
    assert_eq!(
        default("traceroute", "--hops"),
        Some(DEFAULT_MAXIMUM_HOPS.to_string())
    );
}

#[test]
fn help_with_a_command_prints_its_usage_options_and_examples() {
    let outcome = run_without_engine(&["help", "watch"]);
    assert_eq!(outcome.code, 0);
    let watch = command("watch");
    assert_eq!(
        outcome.output,
        format!(
            "{}\n",
            wording::command_help(
                watch.text.usage,
                watch.text.summary,
                watch.text.options,
                watch.text.examples
            )
        )
    );
    let lines: Vec<&str> = outcome.output.lines().collect();
    assert_eq!(lines.first(), Some(&watch.text.usage));
    assert_eq!(lines.get(1), Some(&""));
    assert_eq!(lines.get(2), Some(&watch.text.summary));
    assert_eq!(lines.get(3), Some(&""));
    assert_eq!(lines.get(4), Some(&"Options:"));
    let options_line = lines.iter().position(|line| *line == "Options:");
    let examples_line = lines.iter().position(|line| *line == "Examples:");
    assert!(options_line < examples_line);
    assert!(examples_line.is_some());
    assert_eq!(
        examples_line.and_then(|index| lines.get(index.checked_sub(1)?)),
        Some(&"")
    );
    for option in watch.text.options {
        assert!(
            lines
                .iter()
                .any(|line| line.trim_start().starts_with(option.flag)
                    && line.ends_with(option.does)),
            "{}",
            option.flag
        );
    }
    for example in watch.text.examples {
        assert!(
            lines.contains(&format!("  {example}").as_str()),
            "{example}"
        );
    }
}

#[test]
fn help_with_an_unknown_command_lists_the_commands_and_exits_with_2() {
    let outcome = run_without_engine(&["help", "nope"]);
    assert_eq!(outcome.code, 2);
    assert!(outcome.errors.starts_with("Unknown command nope."));
}

#[test]
fn help_with_a_command_and_more_is_refused() {
    let outcome = run_without_engine(&["help", "watch", "--for", "1"]);
    assert_eq!(outcome.code, 2);
}

fn paths(lines: &[&str]) -> Option<BTreeSet<String>> {
    lines.iter().try_fold(BTreeSet::new(), |mut paths, line| {
        paths.extend(json_paths(line)?);
        Some(paths)
    })
}

pub(crate) fn assert_documented(name: &str, output: &str) {
    assert_documented_with_rows(name, output, &[]);
}

pub(crate) fn assert_documented_with_rows(name: &str, output: &str, rows: &[&str]) {
    let lines: Vec<&str> = output.lines().collect();
    assert!(!lines.is_empty(), "{name} --json printed nothing");
    let printed = paths(&lines).unwrap_or_else(|| panic!("{name} --json printed {output}"));
    let reference = reference();
    let documented = samples(&reference);
    let sample: Vec<&str> = documented
        .get(name)
        .map_or_default(|values| values.iter().map(String::as_str).collect());
    let mut named = paths(&sample).unwrap_or_else(|| panic!("{name}'s JSON sample doesn't parse"));
    let columns = reference
        .lines()
        .find(|line| line.starts_with(SAVED_COLUMNS))
        .unwrap_or_default()
        .split(',');
    for row in rows {
        assert!(named.contains(*row), "{name}'s JSON sample lacks {row}");
        named.extend(columns.clone().map(|column| format!("{row}.{column}")));
    }
    let unnamed: Vec<&String> = printed.difference(&named).collect();
    assert!(
        unnamed.is_empty(),
        "{name} --json prints keys its section doesn't name: {unnamed:?}"
    );
}

#[test]
fn every_command_that_takes_json_has_a_sample_that_parses() {
    let documented = samples(&reference());
    for command in commands() {
        let is_json = flags(command.text.options).contains(&JSON_FLAG);
        let sample: Vec<&str> = documented
            .get(command.name)
            .map_or_default(|values| values.iter().map(String::as_str).collect());
        assert_eq!(
            is_json,
            !sample.is_empty(),
            "{} takes --json but has no JSON sample, or has one but doesn't take it",
            command.name
        );
        assert!(
            paths(&sample).is_some(),
            "{}'s JSON sample doesn't parse",
            command.name
        );
        if is_json {
            assert!(
                command
                    .text
                    .examples
                    .iter()
                    .any(|example| example.split_whitespace().any(|word| word == JSON_FLAG)),
                "{} has no --json example",
                command.name
            );
        }
    }
}

fn error_codes(reference: &str) -> Vec<Vec<String>> {
    reference
        .lines()
        .skip_while(|line| *line != ERRORS_HEADING)
        .skip(1)
        .take_while(|line| !line.starts_with("## "))
        .filter(|line| is_table_body(line))
        .skip(1)
        .map(cells)
        .collect()
}

#[test]
fn the_error_table_names_every_failure_code_and_its_exit_code() {
    let failures = [
        CommandFailure::Usage(String::new()),
        CommandFailure::Unable(String::new()),
        CommandFailure::ServiceStopped(String::new()),
        CommandFailure::NotebookProblem(String::new()),
        CommandFailure::Late(String::new()),
        CommandFailure::Ambiguous(String::new()),
        CommandFailure::Interrupted,
        CommandFailure::Reported(Shortfall::Findings(0)),
    ];
    let documented: Vec<(String, String)> = error_codes(&reference())
        .into_iter()
        .filter_map(|row| Some((row.first()?.clone(), row.get(1)?.clone())))
        .collect();
    let registered: Vec<(String, String)> = failures
        .iter()
        .map(|failure| (failure.name().to_owned(), failure.exit_code().to_string()))
        .collect();
    assert_eq!(documented, registered);
}

#[test]
fn every_command_that_takes_json_has_a_test_that_checks_its_keys() {
    let files = source_files(env!("CARGO_MANIFEST_DIR")).expect("the sources read");
    let joined: String = files
        .iter()
        .flat_map(|file| file.text.split_whitespace())
        .collect();
    for command in commands() {
        if !flags(command.text.options).contains(&JSON_FLAG) {
            continue;
        }
        let checked = [
            format!("assert_documented(\"{}\",", command.name),
            format!("assert_documented_with_rows(\"{}\",", command.name),
        ];
        assert!(
            checked.iter().any(|call| joined.contains(call.as_str())),
            "no test checks the keys {} --json prints",
            command.name
        );
    }
}

fn flags(options: &[CommandOption]) -> Vec<&'static str> {
    options.iter().map(|option| option.flag).collect()
}
