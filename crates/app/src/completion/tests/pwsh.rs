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
