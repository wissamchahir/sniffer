use super::{powershell, quoted};
use crate::command::commands;
use crate::test_support::run_without_engine;
use crate::wording;

#[test]
fn the_script_holds_every_command_and_option_of_the_registry() {
    let script = powershell();
    for command in commands() {
        assert!(
            script.contains(&format!("        '{}' = [ordered]@{{\n", command.name)),
            "{} is missing",
            command.name
        );
        for option in command.text.options {
            assert!(
                script.contains(&format!("            '{}' = ", option.flag)),
                "{} {} is missing",
                command.name,
                option.flag
            );
        }
    }
}

#[test]
fn the_script_holds_the_values_each_option_knows_and_marks_the_rest() {
    let script = powershell();
    assert!(script.contains("'--adapter' = @('automatic')\n"));
    assert!(script.contains("'--device' = @('all')\n"));
    assert!(script.contains("'--mirror' = @('on', 'off')\n"));
    assert!(script.contains("'--new-peer' = @('on', 'off')\n"));
    assert!(script.contains("'--for' = @()\n"));
    assert!(script.contains("'--json' = $null\n"));
}

#[test]
fn every_option_that_takes_on_or_off_lists_it() {
    let mut on_or_off = Vec::new();
    for command in commands() {
        for option in command.text.options {
            if option.takes == Some("on or off") {
                assert_eq!(option.values, ["on", "off"], "{}", option.flag);
                on_or_off.push(format!("{} {}", command.name, option.flag));
            }
        }
    }
    on_or_off.sort();
    assert_eq!(
        on_or_off,
        [
            "alerts --line-loss",
            "alerts --listed-peer",
            "alerts --new-device",
            "alerts --new-peer",
            "choose --mirror",
        ]
    );
}

#[test]
fn every_option_that_ends_with_or_automatic_lists_it() {
    let mut automatic = Vec::new();
    for command in commands() {
        for option in command.text.options {
            if option.does.ends_with("or automatic") {
                assert_eq!(option.values, ["automatic"], "{}", option.flag);
                automatic.push(format!("{} {}", command.name, option.flag));
            }
        }
    }
    automatic.sort();
    assert_eq!(
        automatic,
        [
            "check --adapter",
            "choose --adapter",
            "devices --adapter",
            "record --adapter",
            "status --adapter",
            "types --adapter",
            "watch --adapter",
        ]
    );
}

#[test]
fn a_quote_in_a_name_is_doubled() {
    assert_eq!(quoted("it's"), "'it''s'");
}

#[test]
fn completion_powershell_prints_the_script_and_exits_with_0() {
    let outcome = run_without_engine(&["completion", "powershell"]);
    assert_eq!(outcome.code, 0);
    assert_eq!(outcome.output, powershell());
    assert!(
        outcome
            .output
            .starts_with("Register-ArgumentCompleter -Native -CommandName 'sniffer'")
    );
    assert_eq!(outcome.errors, "");
}

#[test]
fn help_names_the_completion_command_and_its_example() {
    let outcome = run_without_engine(&["help", "completion"]);
    assert_eq!(outcome.code, 0);
    assert!(
        outcome
            .output
            .starts_with(wording::COMPLETION_COMMAND.usage)
    );
    assert!(
        outcome
            .output
            .contains(wording::COMPLETION_COMMAND.examples[0])
    );
}

#[test]
fn completion_with_another_shell_or_none_is_refused_with_its_usage() {
    for arguments in [
        &["completion"][..],
        &["completion", "bash"],
        &["completion", "powershell", "bash"],
    ] {
        let outcome = run_without_engine(arguments);
        assert_eq!(outcome.code, 2, "{arguments:?}");
        assert_eq!(
            outcome.errors,
            format!(
                "{}\nUsage: {}\n",
                wording::COMPLETION_ARGUMENTS,
                wording::COMPLETION_COMMAND.usage
            ),
            "{arguments:?}"
        );
    }
}

#[cfg(windows)]
mod pwsh {
    use std::fs;
    use std::process::Command;

    use sniffer_engine::test_support::Scratch;

    use super::powershell;

    fn completions(input: &str) -> Vec<String> {
        let scratch = Scratch::new();
        let file = scratch.path().join("complete.ps1");
        let script = format!(
            "{}\n(TabExpansion2 -inputScript '{input}' -cursorColumn {}).CompletionMatches | ForEach-Object {{ $_.CompletionText }}\n",
            powershell(),
            input.len()
        );
        fs::write(&file, script).expect("the script is written");
        let output = Command::new("pwsh")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
            ])
            .arg("-File")
            .arg(&file)
            .output()
            .expect("pwsh runs");
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stdout)
            .expect("pwsh prints text")
            .lines()
            .map(str::to_owned)
            .collect()
    }

    #[test]
    fn pwsh_completes_a_command_from_its_first_letters() {
        assert_eq!(completions("sniffer wa"), ["watch"]);
    }

    #[test]
    fn pwsh_completes_an_option_of_the_command_before_it() {
        assert_eq!(completions("sniffer watch --ad"), ["--adapter"]);
    }

    #[test]
    fn pwsh_completes_the_values_an_option_knows() {
        assert_eq!(completions("sniffer choose --mirror "), ["on", "off"]);
        assert_eq!(completions("sniffer choose --adapter au"), ["automatic"]);
    }

    #[test]
    fn pwsh_offers_no_option_after_an_option_that_takes_an_unknown_value() {
        assert!(!completions("sniffer watch --for ").contains(&"--adapter".to_owned()));
    }
}
