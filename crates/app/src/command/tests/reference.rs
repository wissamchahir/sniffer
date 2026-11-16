use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use sniffer_engine::VariantArray;
use sniffer_engine::alerts::AlertKind;
use sniffer_engine::hiding::RuleKind;
use sniffer_engine::ping::{DEFAULT_COUNT, DEFAULT_MAXIMUM_HOPS, DEFAULT_TIMEOUT};

use super::super::{CommandOption, Subcommand, commands, flags};
use crate::command::tests::run_without_engine;
use crate::wording::{self, OPTION_HEADINGS, option_cells};

const COMMAND_HEADING: &str = "### `sniffer ";
const USAGE_PREFIX: &str = "Usage: `";
const OPTIONS_HEADING: &str = "#### Options";
const EXAMPLES_HEADING: &str = "#### Examples";
const COMMANDS_HEADING: &str = "## Commands";
const FENCE: &str = "```";
const ESCAPED_BAR: &str = "\\|";
const BAR_STAND_IN: &str = "\u{1}";

#[derive(Default)]
struct Section {
    usage: Option<String>,
    rows: Vec<Vec<String>>,
    examples: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Part {
    Prose,
    Options,
    Examples,
}

fn reference() -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/reference/command-line.md");
    fs::read_to_string(path).expect("the command line reference reads")
}

fn cells(line: &str) -> Vec<String> {
    line.trim()
        .trim_matches('|')
        .replace(ESCAPED_BAR, BAR_STAND_IN)
        .split('|')
        .map(|cell| cell.trim().trim_matches('`').replace(BAR_STAND_IN, "|"))
        .collect()
}

fn is_table_body(line: &str) -> bool {
    line.starts_with('|') && !line.starts_with("| -")
}

fn sections(reference: &str) -> (BTreeMap<String, Section>, Vec<String>) {
    let mut found: BTreeMap<String, Section> = BTreeMap::new();
    let mut listed = Vec::new();
    let mut current: Option<String> = None;
    let mut is_listing = false;
    let mut part = Part::Prose;
    let mut is_fenced = false;
    for line in reference.lines() {
        if line.starts_with(FENCE) {
            is_fenced = !is_fenced;
            continue;
        }
        if is_fenced {
            if let (Part::Examples, Some(name)) = (part, &current) {
                found
                    .entry(name.clone())
                    .or_default()
                    .examples
                    .push(line.to_owned());
            }
            continue;
        }
        if line.starts_with("## ") || line.starts_with("### ") {
            is_listing = line == COMMANDS_HEADING;
            part = Part::Prose;
            current = line
                .strip_prefix(COMMAND_HEADING)
                .and_then(|rest| rest.strip_suffix('`'))
                .map(str::to_owned);
            if let Some(name) = &current {
                found.entry(name.clone()).or_default();
            }
        } else if line == OPTIONS_HEADING {
            part = Part::Options;
        } else if line == EXAMPLES_HEADING {
            part = Part::Examples;
        } else if is_listing && is_table_body(line) {
            listed.extend(
                cells(line)
                    .into_iter()
                    .next()
                    .filter(|usage| usage.starts_with("sniffer ")),
            );
        } else if let Some(name) = &current {
            let section = found.entry(name.clone()).or_default();
            if let Some(usage) = line
                .strip_prefix(USAGE_PREFIX)
                .and_then(|rest| rest.strip_suffix('`'))
            {
                section.usage = Some(usage.to_owned());
            } else if part == Part::Options && is_table_body(line) {
                section.rows.push(cells(line));
            }
        }
    }
    (found, listed)
}

fn registry_rows(options: &[CommandOption]) -> Vec<Vec<String>> {
    let headings = OPTION_HEADINGS.iter().map(|heading| (*heading).to_owned());
    let rows: Vec<Vec<String>> = options.iter().map(option_cells).collect();
    if rows.is_empty() {
        return rows;
    }
    std::iter::once(headings.collect()).chain(rows).collect()
}

fn differences(reference: &str) -> Vec<String> {
    let (documented, listed) = sections(reference);
    let mut found = Vec::new();
    for command in commands() {
        let Some(section) = documented.get(command.name) else {
            found.push(format!("{} has no section", command.name));
            continue;
        };
        if section.usage.as_deref() != Some(command.usage) {
            found.push(format!(
                "{} usage is {:?}, not {:?}",
                command.name, section.usage, command.usage
            ));
        }
        if section.rows != registry_rows(command.options) {
            found.push(format!(
                "{} options are {:?}, not {:?}",
                command.name,
                section.rows,
                registry_rows(command.options)
            ));
        }
        if section.examples != command.examples {
            found.push(format!(
                "{} examples are {:?}, not {:?}",
                command.name, section.examples, command.examples
            ));
        }
        if !listed.iter().any(|usage| usage == command.usage) {
            found.push(format!("{} is not in the Commands table", command.name));
        }
    }
    for name in documented.keys() {
        if !commands().any(|command| command.name == name) {
            found.push(format!("{name} is documented but not a command"));
        }
    }
    for usage in &listed {
        if !commands().any(|command| command.usage == usage) {
            found.push(format!(
                "{usage} is in the Commands table but not a command"
            ));
        }
    }
    found
}

#[test]
fn the_reference_matches_every_command_usage_option_and_example() {
    assert_eq!(differences(&reference()), Vec::<String>::new());
}

#[test]
fn the_reference_check_fails_on_a_changed_option_name() {
    let changed = reference().replacen("| `--adapter` ", "| `--adaptor` ", 1);
    assert!(
        differences(&changed)
            .iter()
            .any(|difference| difference.contains("--adaptor"))
    );
}

#[test]
fn the_reference_check_fails_on_a_changed_usage_line() {
    let changed = reference().replacen("Usage: `sniffer watch ", "Usage: `sniffer watch --x ", 1);
    assert!(
        differences(&changed)
            .iter()
            .any(|difference| difference.starts_with("watch usage"))
    );
}

#[test]
fn the_reference_check_fails_on_a_missing_command() {
    let changed = reference().replacen("### `sniffer rules`", "### Rules", 1);
    assert!(
        differences(&changed)
            .iter()
            .any(|difference| difference == "rules has no section")
    );
}

fn command(name: &str) -> &'static Subcommand {
    commands()
        .find(|command| command.name == name)
        .expect("a registered command")
}

fn option<'command>(name: &str, flag: &str) -> &'command CommandOption {
    command(name)
        .options
        .iter()
        .find(|option| option.flag == flag)
        .expect("a registered option")
}

#[test]
fn every_option_is_in_its_usage_and_every_example_uses_registered_options() {
    for command in commands() {
        for option in command.options {
            let is_hide_rule = option.flag.starts_with("--hide-");
            let shown = if is_hide_rule {
                "--hide-KIND"
            } else {
                option.flag
            };
            assert!(
                command.usage.contains(shown),
                "{} usage lacks {}",
                command.name,
                option.flag
            );
        }
        let registered = flags(command.options);
        for example in command.examples {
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
        }
        assert!(
            !command.examples.is_empty(),
            "{} has no example",
            command.name
        );
    }
}

#[test]
fn the_hide_options_are_the_engine_s_rule_options() {
    let registered = flags(command("types").options);
    for &kind in RuleKind::VARIANTS {
        assert!(registered.contains(&kind.option()), "{}", kind.option());
    }
}

#[test]
fn the_alert_switches_are_the_alert_options() {
    let registered = flags(command("alerts").options);
    assert_eq!(registered.len(), AlertKind::VARIANTS.len());
    for &kind in AlertKind::VARIANTS {
        let flag = crate::alerts::flag(kind);
        assert!(registered.contains(&flag), "{flag}");
    }
}

#[test]
fn the_label_and_note_options_take_the_same_flags() {
    assert_eq!(
        flags(command("label").options),
        flags(command("note").options)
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
            wording::command_help(watch.usage, watch.summary, watch.options, watch.examples)
        )
    );
    let lines: Vec<&str> = outcome.output.lines().collect();
    assert_eq!(lines.first(), Some(&watch.usage));
    assert!(lines.contains(&"Options:"));
    assert!(lines.contains(&"Examples:"));
    for option in watch.options {
        assert!(
            lines
                .iter()
                .any(|line| line.trim_start().starts_with(option.flag)
                    && line.ends_with(option.does)),
            "{}",
            option.flag
        );
    }
    for example in watch.examples {
        assert!(
            lines.contains(&format!("  {example}").as_str()),
            "{example}"
        );
    }
}

#[test]
fn help_with_a_command_that_takes_no_options_prints_no_options_table() {
    let outcome = run_without_engine(&["help", "adapters"]);
    assert_eq!(outcome.code, 0);
    assert!(!outcome.output.contains("Options:"));
    assert!(outcome.output.contains("Examples:\n  sniffer adapters\n"));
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
