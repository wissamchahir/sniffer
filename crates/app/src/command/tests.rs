pub(crate) mod reference;

use std::collections::HashSet;
use std::ffi::OsString;
use std::io::{self, Write};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use proptest::prelude::*;
use sniffer_engine::folders::Folders;
use sniffer_engine::hiding::Target;
use sniffer_engine::lock::Recovered as _;
use sniffer_engine::message::Message;
use sniffer_engine::network::ScriptedNetwork;
use sniffer_engine::service::{Cause, StartError, StartFailure, Stopped};
use sniffer_engine::sniffer::{Parts, StopError};
use sniffer_engine::storage::{DatabaseFailure, Problem, ProblemFailure};
use sniffer_engine::testing::{PATIENCE, hold_storage_until_asked_to_stop};

use super::{
    CommandFailure, CommandOption, FLAG_PREFIX, FOR_FLAG, Format, Shortfall, commands, deadline_at,
    main, options, options_and_one_word, positional, run, unable_to_start, with_engine,
    with_pinging, with_storage,
};
use crate::testing::{
    self, Listens, Moment, Opening, Outcome, Scratch, TestCapture, fixed, run_without_engine, wi_fi,
};
use crate::wording::{self, HELP_COMMAND};

const HELP_LINE: &str = "  sniffer help";

struct Releasing {
    written: Vec<u8>,
    release: Option<mpsc::Sender<()>>,
}

impl Write for Releasing {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.written.extend_from_slice(bytes);
        drop(self.release.take());
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.written.flush()
    }
}

struct ReportingErrors {
    written: Arc<Mutex<Vec<u8>>>,
    expected: &'static [u8],
    reported: Option<mpsc::Sender<()>>,
}

impl Write for ReportingErrors {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let mut written = self.written.lock().recovered();
        written.extend_from_slice(bytes);
        if written.ends_with(self.expected)
            && let Some(reported) = self.reported.take()
        {
            reported.send(()).unwrap_or_default();
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn help_lists_every_command_with_its_usage() {
    let outcome = run_without_engine(&["help"]);
    assert_eq!(outcome.code, 0);
    assert!(outcome.output.starts_with("Commands:\n"));
    assert!(
        outcome
            .output
            .lines()
            .any(|line| line.starts_with(HELP_LINE)
                && line.ends_with(&format!("  {}", HELP_COMMAND.summary)))
    );
    for command in commands() {
        assert!(
            outcome
                .output
                .lines()
                .any(|line| line.trim_start().starts_with(command.text.usage)
                    && line.ends_with(command.text.summary)),
            "{} is missing from help",
            command.name
        );
    }
    assert_eq!(outcome.errors, "");
}

#[test]
fn about_names_the_license_and_credits_each_list_that_asks() {
    let outcome = run_without_engine(&["about"]);
    assert_eq!(outcome.code, 0);
    assert!(outcome.output.starts_with(&format!(
        "Sniffer {}\nCopyright (C) 2026 Wissam Chahir\n\nSniffer is free software under the GNU General Public License, version 3 only, and comes with no warranty.\nThe license is at https://www.gnu.org/licenses/gpl-3.0.html.\n\nCredits\n\n",
        env!("CARGO_PKG_VERSION")
    )));
    assert!(
        outcome.output.contains(
            "\nDB-IP:\nIP Geolocation by DB-IP, https://db-ip.com, under CC BY 4.0, https://creativecommons.org/licenses/by/4.0/.\n"
        )
    );
    assert!(outcome.output.contains(
        "\nGeoNames:\nTime zones by GeoNames, https://www.geonames.org, under CC BY 4.0, https://creativecommons.org/licenses/by/4.0/."
    ));
    assert!(!outcome.output.contains("APNIC"));
    assert!(outcome.output.contains("\nbrianhama:\nMIT License\n"));
    assert!(
        outcome
            .output
            .contains("\ngluetun:\nMIT License\n\nCopyright (c) 2026 Quentin McGaw\n")
    );
    assert_eq!(outcome.errors, "");
}

#[test]
fn help_with_json_lists_every_command_as_one_object() {
    let outcome = run_without_engine(&["help", "--json"]);
    assert_eq!(outcome.code, 0);
    assert!(outcome.output.starts_with(
        "{\"commands\":[{\"name\":\"help\",\"usage\":\"sniffer help [COMMAND] [--json]\",\"summary\":"
    ));
    assert_eq!(outcome.output.lines().count(), 1);
    for command in commands() {
        assert!(
            outcome
                .output
                .contains(&format!("{{\"name\":\"{}\",", command.name)),
            "{}",
            command.name
        );
    }
    reference::assert_documented("help", &outcome.output);
    let watch = run_without_engine(&["help", "watch", "--json"]);
    assert_eq!(watch.code, 0);
    assert!(watch.output.contains(
        "{\"option\":\"--for\",\"takes\":\"N\",\"default\":null,\"does\":\"Stops after this many whole seconds, and runs until you press Ctrl+C without it\"}"
    ));
    assert!(watch.output.contains("\"examples\":[\"sniffer watch\","));
    reference::assert_documented("help", &watch.output);
}

#[test]
fn about_with_json_names_the_version_license_and_every_credit() {
    let outcome = run_without_engine(&["about", "--json"]);
    assert_eq!(outcome.code, 0);
    assert!(outcome.output.starts_with(&format!(
        "{{\"version\":\"{}\",\"copyright\":\"Copyright (C) 2026 Wissam Chahir\",\"license\":\"GPL-3.0-only\",\"license_url\":\"https://www.gnu.org/licenses/gpl-3.0.html\",\"credits\":[{{\"owner\":",
        env!("CARGO_PKG_VERSION")
    )));
    assert!(outcome.output.contains(
        "{\"owner\":\"DB-IP\",\"credit\":\"IP Geolocation by DB-IP, https://db-ip.com, under CC BY 4.0, https://creativecommons.org/licenses/by/4.0/.\"}"
    ));
    assert!(outcome.output.ends_with("}]}\n"));
    reference::assert_documented("about", &outcome.output);
}

#[test]
fn a_failure_with_json_writes_its_code_and_message_as_one_object() {
    let outcome = run_without_engine(&["help", "--for", "10", "--json"]);
    assert_eq!(outcome.code, 2);
    assert_eq!(outcome.output, "");
    assert_eq!(
        outcome.errors,
        "{\"error\":{\"code\":\"usage\",\"message\":\"Unknown option --for.\\u000aUsage: sniffer help [COMMAND] [--json]\"}}\n"
    );
    let unknown = run_without_engine(&["sniff", "--json"]);
    assert_eq!(unknown.code, 2);
    assert!(
        unknown
            .errors
            .starts_with("{\"error\":{\"code\":\"usage\",\"message\":\"Unknown command sniff.")
    );
    let twice = run_without_engine(&["about", "--json", "--json"]);
    assert_eq!(twice.code, 2);
    assert_eq!(
        twice.errors,
        "{\"error\":{\"code\":\"usage\",\"message\":\"--json is given twice.\\u000aUsage: sniffer about [--json]\"}}\n"
    );
    let unread = run_main(&[
        OsString::from("about"),
        unreadable_argument(),
        OsString::from("--json"),
    ]);
    assert_eq!(unread.code, 1);
    assert_eq!(
        unread.errors,
        "{\"error\":{\"code\":\"unable\",\"message\":\"Sniffer couldn't read argument 2 because it isn't text.\"}}\n"
    );
}

#[test]
fn a_failure_with_json_names_each_readiness_answer() {
    let failures = [
        (
            CommandFailure::Interrupted,
            "interrupted",
            "You stopped Sniffer before it was ready.",
            "",
        ),
        (
            CommandFailure::Reported(Shortfall::Findings(2)),
            "reported",
            "Sniffer's check found 2 problems. Fix what it lists, and then run sniffer check again.",
            "",
        ),
        (
            CommandFailure::Late("Sniffer's lists service didn't answer in time.".to_owned()),
            "late",
            "Sniffer's lists service didn't answer in time.",
            "Sniffer's lists service didn't answer in time.\n",
        ),
    ];
    for (failure, code, message, expected_text) in failures {
        let mut errors = Vec::new();
        assert_eq!(super::write_failure(&failure, &mut errors, Format::Json), 1);
        assert_eq!(
            String::from_utf8(errors).expect("the errors are text"),
            format!("{{\"error\":{{\"code\":\"{code}\",\"message\":\"{message}\"}}}}\n")
        );
        let mut text = Vec::new();
        super::write_failure(&failure, &mut text, Format::Text);
        assert_eq!(
            String::from_utf8(text).expect("the errors are text"),
            expected_text
        );
    }
}

#[test]
fn runs_help_when_no_command_is_given() {
    let outcome = run_without_engine(&[]);
    assert_eq!(outcome.code, 0);
    assert_eq!(outcome.output, run_without_engine(&["help"]).output);
}

#[cfg(unix)]
fn unreadable_argument() -> OsString {
    use std::os::unix::ffi::OsStringExt as _;
    OsString::from_vec(vec![0xFF])
}

#[cfg(windows)]
fn unreadable_argument() -> OsString {
    use std::os::windows::ffi::OsStringExt as _;
    OsString::from_wide(&[0xD800])
}

fn run_main(arguments: &[OsString]) -> Outcome {
    let host = testing::host();
    let (mut output, mut errors) = (Vec::new(), Vec::new());
    let code = main(arguments.iter().cloned(), &mut output, &mut errors, &host);
    Outcome {
        code,
        output: String::from_utf8(output).expect("the output is text"),
        errors: String::from_utf8(errors).expect("the errors are text"),
    }
}

#[test]
fn runs_the_arguments_it_can_read() {
    let outcome = run_main(&[OsString::from("help")]);
    assert_eq!(outcome.code, 0);
    assert!(outcome.output.starts_with("Commands:\n"));
    assert_eq!(outcome.errors, "");
}

#[test]
fn refuses_an_argument_it_cannot_read() {
    let outcome = run_main(&[OsString::from("record"), unreadable_argument()]);
    assert_eq!(outcome.code, 1);
    assert_eq!(outcome.output, "");
    assert_eq!(
        outcome.errors,
        "Sniffer couldn't read argument 2 because it isn't text.\n"
    );
}

#[test]
fn refuses_an_unknown_command_with_the_list_of_commands() {
    let outcome = run_without_engine(&["sniff"]);
    assert_eq!(outcome.code, 2);
    assert_eq!(outcome.output, "");
    assert!(
        outcome
            .errors
            .starts_with("Unknown command sniff.\n\nCommands:\n")
    );
    assert!(outcome.errors.contains(HELP_LINE));
}

#[test]
fn refuses_an_option_a_command_does_not_take_with_its_usage() {
    let outcome = run_without_engine(&["help", "--for", "10"]);
    assert_eq!(outcome.code, 2);
    assert_eq!(outcome.output, "");
    assert_eq!(
        outcome.errors,
        "Unknown option --for.\nUsage: sniffer help [COMMAND] [--json]\n"
    );
}

#[test]
fn every_command_has_its_own_name() {
    let mut names = HashSet::new();
    for command in commands() {
        assert!(
            names.insert(command.name),
            "two commands are named {}",
            command.name
        );
    }
}

fn given(arguments: &[&str]) -> Vec<String> {
    arguments
        .iter()
        .map(|&argument| argument.to_owned())
        .collect()
}

#[test]
fn reads_each_option_with_its_value_in_any_order() {
    let arguments = given(&["--for", "10", "--adapter", "{D2C4A6E8}"]);
    let found =
        options(&arguments, &valued(&["--adapter", "--for"])).expect("the options are known");
    assert_eq!(found.get("--adapter"), Some("{D2C4A6E8}"));
    assert_eq!(found.get("--for"), Some("10"));
}

#[test]
fn reads_the_first_argument_that_is_not_an_option() {
    let arguments = given(&["evening.recording", "--for", "10"]);
    let (first, rest) = positional(&arguments).expect("a first argument");
    assert_eq!(first, "evening.recording");
    assert_eq!(rest, given(&["--for", "10"]));
    assert_eq!(positional(&given(&["--for", "10"])), None);
    assert_eq!(positional(&[]), None);
}

#[test]
fn keeps_the_options_in_the_order_they_are_given() {
    let arguments = given(&["--hide-block", "8.8.8.0/24", "--hide-type", "hosting"]);
    let found = options(&arguments, &valued(&["--hide-block", "--hide-type"]))
        .expect("the options are known");
    assert_eq!(
        found.iter().collect::<Vec<_>>(),
        [("--hide-block", "8.8.8.0/24"), ("--hide-type", "hosting")]
    );
}

fn valued(flags: &[&'static str]) -> Vec<CommandOption> {
    flags
        .iter()
        .map(|flag| CommandOption::new(flag, Some("VALUE"), None, "does"))
        .collect()
}

fn registered() -> impl Iterator<Item = &'static CommandOption> {
    commands().flat_map(|command| command.text.options.iter())
}

fn valued_flags() -> Vec<&'static str> {
    registered()
        .filter(|option| option.takes.is_some())
        .map(|option| option.flag)
        .collect()
}

#[test]
fn reads_every_flag_each_command_names_as_its_table_says() {
    for option in registered() {
        let flag = option.flag;
        assert!(flag.starts_with(FLAG_PREFIX), "{flag}");
        let table = [CommandOption::new(flag, option.takes, None, "does")];
        if option.takes.is_some() {
            let arguments = given(&[flag, "value"]);
            let found = options(&arguments, &table).expect("the flag is known");
            assert_eq!(found.get(flag), Some("value"), "{flag}");
            assert!(!found.is_given(flag), "{flag}");
        } else {
            let arguments = given(&[flag]);
            let found = options(&arguments, &table).expect("the switch is known");
            assert!(found.is_given(flag), "{flag}");
            assert_eq!(found.get(flag), None, "{flag}");
        }
    }
    assert!(
        valued_flags().contains(&FOR_FLAG),
        "a valued flag is registered"
    );
    assert!(
        registered().any(|option| option.takes.is_none() && option.flag == "--follow"),
        "a switch is registered"
    );
}

#[test]
fn reads_a_switch_without_taking_the_next_word_as_its_value() {
    let table = [
        CommandOption::new("--check", None, None, "does"),
        CommandOption::new("--for", Some("N"), None, "does"),
    ];
    let arguments = given(&["--check", "--for", "5"]);
    let found = options(&arguments, &table).expect("the options are known");
    assert!(found.is_given("--check"));
    assert!(!found.is_given("--for"));
    assert_eq!(found.get("--for"), Some("5"));
    assert_eq!(
        options(&given(&["--check", "5"]), &table),
        Err(CommandFailure::Usage("Unknown option 5.".to_owned()))
    );
    assert_eq!(
        options(&given(&["--for", "--check"]), &table),
        Err(CommandFailure::Usage("--for needs a value.".to_owned()))
    );
    assert_eq!(
        options(&given(&["--check", "--for", "5", "--check"]), &table),
        Err(CommandFailure::Usage("--check is given twice.".to_owned()))
    );
}

#[test]
fn reads_one_word_anywhere_and_refuses_a_second_where_it_stands() {
    let table = [
        CommandOption::new("--replace", None, None, "does"),
        CommandOption::new("--check", None, None, "does"),
    ];
    let read = |words: &[&str]| {
        let arguments = given(words);
        options_and_one_word(&arguments, &table, "One file.")
            .map(|(found, word)| (found.is_given("--replace"), word.map(str::to_owned)))
    };
    assert_eq!(
        read(&["--replace", "a.json"]),
        Ok((true, Some("a.json".to_owned())))
    );
    assert_eq!(
        read(&["a.json", "--check"]),
        Ok((false, Some("a.json".to_owned())))
    );
    assert_eq!(read(&["--check"]), Ok((false, None)));
    assert_eq!(
        read(&["a.json", "b.json", "--nope"]),
        Err(CommandFailure::Usage("One file.".to_owned()))
    );
    assert_eq!(
        read(&["a.json", "--nope", "b.json"]),
        Err(CommandFailure::Usage("Unknown option --nope.".to_owned()))
    );
}

#[test]
fn refuses_an_option_without_its_value() {
    let arguments = given(&["--for"]);
    assert_eq!(
        options(&arguments, &valued(&["--for"])),
        Err(CommandFailure::Usage("--for needs a value.".to_owned()))
    );
}

#[test]
fn refuses_an_option_as_the_value_of_another() {
    let arguments = given(&["--adapter", "--for", "10"]);
    assert_eq!(
        options(&arguments, &valued(&["--adapter", "--for"])),
        Err(CommandFailure::Usage("--adapter needs a value.".to_owned()))
    );
    let valueless_arguments = given(&["--adapter", "--for"]);
    assert_eq!(
        options(&valueless_arguments, &valued(&["--adapter"])),
        Err(CommandFailure::Usage("--adapter needs a value.".to_owned()))
    );
}

#[test]
fn refuses_an_option_given_twice() {
    let arguments = given(&["--for", "10", "--for", "20"]);
    assert_eq!(
        options(&arguments, &valued(&["--for"])),
        Err(CommandFailure::Usage("--for is given twice.".to_owned()))
    );
}

#[test]
fn fails_when_its_output_is_closed() {
    let (mut closed, mut errors): (&mut [u8], _) = (&mut [], Vec::new());
    let host = testing::host();
    let code = run(&given(&["help"]), &mut closed, &mut errors, &host);
    assert_eq!(code, 1);
    assert_eq!(
        String::from_utf8(errors).expect("the errors are text"),
        "Sniffer couldn't write its output: failed to write whole buffer\n"
    );
}

#[test]
fn refuses_a_deadline_no_instant_can_hold() {
    assert_eq!(
        deadline_at(Instant::now(), Duration::MAX),
        Err(CommandFailure::Usage(
            "--for is longer than Sniffer can wait.".to_owned()
        ))
    );
}

#[test]
fn an_engine_command_that_succeeded_fails_when_a_service_stopped() {
    let folder = Scratch::new();
    let folders = folder.folders();
    let address = "203.0.113.7";
    let peer = address.parse().expect("an address");
    let storage = testing::TestEngine::default()
        .capturing(TestCapture::with(
            vec![wi_fi()],
            Opening::Delivers(Vec::new()),
        ))
        .with_folders(Ok(folders.clone()))
        .watching(ScriptedNetwork::offline())
        .build()
        .expect("the engine opens");
    storage
        .hide(vec![Target::Address(peer)], &[])
        .expect("a saved rule");
    assert_eq!(storage.stop(), Ok(()));
    let (release, gate) = mpsc::channel();
    let gate_slot = Mutex::new(Some(gate));
    let parts = move || {
        testing::TestEngine::default()
            .capturing(TestCapture {
                npcap: None,
                should_panic_on_detection: true,
                gate: Some(Arc::new(Mutex::new(
                    gate_slot
                        .lock()
                        .expect("the gate")
                        .take()
                        .expect("one Sniffer"),
                ))),
                ..TestCapture::with(vec![wi_fi()], Opening::Panics)
            })
            .with_folders(Ok(folders.clone()))
            .watching(ScriptedNetwork::offline())
            .parts()
    };
    let host = testing::host().assembling(&parts);
    let mut output = Releasing {
        written: Vec::new(),
        release: Some(release),
    };
    let mut errors = Vec::new();
    let code = run(
        &given(&["unhide", "address", address]),
        &mut output,
        &mut errors,
        &host,
    );
    assert_eq!(code, 1);
    output.flush().expect("the output flushes");
    assert_eq!(
        String::from_utf8(output.written).expect("the output is text"),
        format!("The rule for address {address} hides no peer from now on.\n")
    );
    assert_eq!(
        String::from_utf8(errors).expect("the errors are text"),
        "Sniffer's capturing service stopped: this PC's Npcap check fails\n"
    );
}

#[test]
fn a_failed_command_reports_before_a_blocked_service_can_stop() {
    let folder = Scratch::new();
    let folders = folder.folders();
    let expected =
        "192.168.1.1 is not a public IP address.\nUsage: sniffer details ADDRESS [--json]\n";
    let (release, gate) = mpsc::channel();
    let shared_gate = Arc::new(Mutex::new(gate));
    let written = Arc::new(Mutex::new(Vec::new()));
    let (signalled, is_signalled) = mpsc::channel();
    let written_in_thread = Arc::clone(&written);
    let command = thread::spawn(move || {
        let parts = move || {
            testing::TestEngine::default()
                .capturing(TestCapture {
                    gate: Some(Arc::clone(&shared_gate)),
                    ..TestCapture::with(vec![wi_fi()], Opening::Panics)
                })
                .with_folders(Ok(folders.clone()))
                .watching(ScriptedNetwork::offline())
                .parts()
        };
        let host = testing::host().assembling(&parts);
        let mut output = Vec::new();
        let mut errors = ReportingErrors {
            written: written_in_thread,
            expected: expected.as_bytes(),
            reported: Some(signalled),
        };
        run(
            &given(&["details", "192.168.1.1"]),
            &mut output,
            &mut errors,
            &host,
        )
    });
    is_signalled
        .recv_timeout(PATIENCE)
        .expect("the failure is written while the capture is held");
    assert_eq!(
        String::from_utf8(written.lock().recovered().clone()).expect("the errors are text"),
        expected
    );
    drop(release);
    assert_eq!(command.join().expect("the command ends"), 2);
}

#[test]
fn a_failed_command_waits_for_a_last_save_still_running_when_it_stops() {
    let folder = Scratch::new();
    let folders = folder.folders();
    let engine = move || {
        testing::TestEngine::default()
            .capturing(TestCapture::with(
                vec![wi_fi()],
                Opening::Delivers(Vec::new()),
            ))
            .with_folders(Ok(folders.clone()))
            .watching(ScriptedNetwork::offline())
    };
    let parts = || engine().parts();
    let host = testing::host().assembling(&parts);
    let mut finished = None;
    let outcome = with_engine(&host, |sniffer| {
        let held = hold_storage_until_asked_to_stop(sniffer);
        held.started
            .recv_timeout(PATIENCE)
            .expect("the storage thread takes the query");
        finished = Some(held.finished);
        Err::<(), CommandFailure>(CommandFailure::Unable("the work failed.".to_owned()))
    });
    assert_eq!(
        outcome,
        Err(CommandFailure::Unable("the work failed.".to_owned()))
    );
    drop(host);
    assert_eq!(
        finished.expect("the work held the storage").try_recv(),
        Ok(()),
        "the last save finished by the time the failed command's stop returned"
    );
    let second = engine().build().expect("the storage was let go");
    assert_eq!(second.stop(), Ok(()));
}

fn failing_capture_parts(folders: Folders, gate: mpsc::Receiver<()>) -> impl Fn() -> Parts + use<> {
    let gate_slot = Mutex::new(Some(gate));
    move || {
        testing::TestEngine::default()
            .capturing(TestCapture {
                npcap: None,
                should_panic_on_detection: true,
                gate: Some(Arc::new(Mutex::new(
                    gate_slot.lock().recovered().take().expect("one Sniffer"),
                ))),
                ..TestCapture::with(vec![wi_fi()], Opening::Panics)
            })
            .with_folders(Ok(folders.clone()))
            .watching(ScriptedNetwork::offline())
            .parts()
    }
}

#[test]
fn says_why_the_last_save_failed_after_a_failed_command() {
    let host = testing::host();
    *host.unstopped.lock().recovered() = Some(StopError::Save(Problem::Failed(
        ProblemFailure::Refused(DatabaseFailure::Said(Message::new("disk I/O error"))),
    )));
    let mut errors = Vec::new();
    let code = run(
        &given(&["help", "--for", "10"]),
        &mut Vec::new(),
        &mut errors,
        &host,
    );
    assert_eq!(code, 2);
    assert_eq!(
        String::from_utf8(errors).expect("the errors are text"),
        "Unknown option --for.\nUsage: sniffer help [COMMAND] [--json]\nSniffer couldn't use its storage: disk I/O error\n"
    );
}

#[test]
fn leaves_out_a_stopped_service_after_the_failure_it_caused() {
    let host = testing::host();
    *host.unstopped.lock().recovered() = Some(StopError::Service(Stopped {
        thread: "lists".to_owned(),
        cause: Cause::Unsaid,
        order: 0,
    }));
    let mut errors = Vec::new();
    let code = run(
        &given(&["help", "--for", "10", "--json"]),
        &mut Vec::new(),
        &mut errors,
        &host,
    );
    assert_eq!(code, 2);
    assert_eq!(
        String::from_utf8(errors).expect("the errors are text"),
        "{\"error\":{\"code\":\"usage\",\"message\":\"Unknown option --for.\\u000aUsage: sniffer help [COMMAND] [--json]\"}}\n"
    );
}

#[test]
fn keeps_why_the_engine_could_not_stop_after_a_silent_failure() {
    let folder = Scratch::new();
    let (release, gate) = mpsc::channel();
    let parts = failing_capture_parts(folder.folders(), gate);
    let host = testing::host().assembling(&parts);
    let interrupted = with_engine(&host, |_| {
        drop(release);
        Err::<(), _>(CommandFailure::Interrupted)
    });
    assert_eq!(interrupted, Err(CommandFailure::Interrupted));
    let why = host.unstopped().expect("the stop failed");
    assert_eq!(
        wording::stop_error(&why),
        "Sniffer's capturing service stopped: this PC's Npcap check fails"
    );
    assert_eq!(host.unstopped(), None);
}

fn offline_parts(folder: &Scratch) -> impl Fn() -> Parts + use<> {
    let folders = folder.folders();
    move || {
        testing::TestEngine::default()
            .capturing(TestCapture::with(
                vec![wi_fi()],
                Opening::Delivers(Vec::new()),
            ))
            .with_folders(Ok(folders.clone()))
            .watching(ScriptedNetwork::offline())
            .parts()
    }
}

#[test]
fn listens_for_ctrl_c_while_an_engine_works_and_stops_once_it_stopped() {
    let folder = Scratch::new();
    let parts = offline_parts(&folder);
    let listens = Listens::default();
    let host = testing::host().assembling(&parts).listening_to(&listens);
    let outcome = with_engine(&host, |_| Ok(listens.moments()));
    assert_eq!(outcome, Ok(vec![Moment::Listening]));
    assert_eq!(listens.moments(), [Moment::Listening, Moment::Stopped]);
    let interrupted = with_engine(&host, |_| Err::<(), _>(CommandFailure::Interrupted));
    assert_eq!(interrupted, Err(CommandFailure::Interrupted));
    assert_eq!(
        listens.moments(),
        [
            Moment::Listening,
            Moment::Stopped,
            Moment::Listening,
            Moment::Stopped
        ]
    );
}

#[test]
fn keeps_listening_until_a_failed_command_stops_its_engine() {
    let folder = Scratch::new();
    let parts = offline_parts(&folder);
    let listens = Listens::default();
    let host = testing::host().assembling(&parts).listening_to(&listens);
    let failed = with_engine(&host, |_| {
        Err::<(), _>(CommandFailure::Unable("the work failed.".to_owned()))
    });
    assert_eq!(
        failed,
        Err(CommandFailure::Unable("the work failed.".to_owned()))
    );
    assert_eq!(listens.moments(), [Moment::Listening]);
    host.stop_pending();
    assert_eq!(listens.moments(), [Moment::Listening, Moment::Stopped]);
    drop(host);
    assert_eq!(listens.moments(), [Moment::Listening, Moment::Stopped]);
}

#[test]
fn listens_while_it_pings_and_never_for_storage_alone() {
    let folder = Scratch::new();
    let parts = offline_parts(&folder);
    let listens = Listens::default();
    let host = testing::host().assembling(&parts).listening_to(&listens);
    let pinged = with_pinging(&host, |_| {
        Err::<(), _>(CommandFailure::Unable("the ping failed.".to_owned()))
    });
    assert_eq!(
        pinged,
        Err(CommandFailure::Unable("the ping failed.".to_owned()))
    );
    assert_eq!(listens.moments(), [Moment::Listening, Moment::Stopped]);
    assert_eq!(with_storage(&host, |_| Ok(())), Ok(()));
    assert_eq!(listens.moments(), [Moment::Listening, Moment::Stopped]);
}

#[test]
fn says_which_thread_could_not_start() {
    let error = StartError {
        thread: "capturing".to_owned(),
        failure: StartFailure::Thread(Message::new(
            "Resource temporarily unavailable (os error 35)",
        )),
    };
    assert_eq!(
        unable_to_start(&error),
        CommandFailure::Unable(
            "Sniffer couldn't start its capturing thread: Resource temporarily unavailable (os error 35)".to_owned()
        )
    );
}

proptest! {
    #![proptest_config(fixed(256))]

    #[test]
    fn reads_back_every_option_it_is_given(
        flag in prop::sample::select(valued_flags()),
        value in "[a-z0-9._][a-z0-9._-]{0,11}",
    ) {
        let arguments = given(&[flag, &value]);
        let found = options(&arguments, &valued(&[flag])).expect("a known option");
        prop_assert_eq!(found.get(flag), Some(value.as_str()));
        let fields: Vec<(&str, &str)> = found.iter().collect();
        prop_assert_eq!(fields, [(flag, value.as_str())]);
    }

    #[test]
    fn reads_every_whole_number_of_seconds(seconds in 0_u64..=1_000_000_000) {
        let arguments = given(&[FOR_FLAG, &seconds.to_string()]);
        let found = options(&arguments, &valued(&[FOR_FLAG])).expect("a known option");
        prop_assert_eq!(super::seconds(&found), Ok(Some(Duration::from_secs(seconds))));
    }

    #[test]
    fn refuses_text_that_is_no_whole_second_count(text in any::<String>()) {
        prop_assume!(!text.starts_with("--"));
        let arguments = given(&[FOR_FLAG, &text]);
        let found = options(&arguments, &valued(&[FOR_FLAG])).expect("a known option");
        if text.parse::<u64>().is_err() {
            prop_assert!(
                matches!(super::seconds(&found), Err(CommandFailure::Usage(_))),
                "{}",
                text
            );
        }
    }
}

#[test]
fn record_refuses_json_as_an_unknown_option() {
    let outcome = run_without_engine(&["record", "evening.recording", "--json"]);
    assert_eq!(outcome.code, 2);
    assert!(
        outcome
            .errors
            .starts_with("{\"error\":{\"code\":\"usage\",\"message\":\"Unknown option --json."),
        "{}",
        outcome.errors
    );
}

#[test]
fn no_refusal_echoes_a_control_character_the_user_typed() {
    let hostile = "\u{1b}[2J";
    let flag = format!("--{hostile}");
    let attempts: Vec<Vec<&str>> = vec![
        vec![hostile],
        vec!["help", hostile],
        vec!["help", &flag],
        vec!["about", &flag],
        vec!["watch", "--for", hostile],
        vec!["watch", "--columns", hostile],
        vec!["watch", "--save", hostile],
        vec!["watch", "--adapter"],
        vec!["ping", hostile],
        vec!["ping", "--peer", hostile],
        vec!["ping", "127.0.0.1", "--count", hostile],
        vec!["traceroute", hostile],
        vec!["choose", "--device", hostile],
        vec!["choose", "--mirror", hostile],
        vec!["alerts", "--new-peer", hostile],
        vec!["details", hostile],
        vec!["type", hostile],
        vec!["unhide", hostile, "x"],
        vec!["unhide", "port", hostile],
        vec!["types", "--for", "1", "--hide-port", hostile],
        vec!["types", "--for", "1", "--confirm", hostile],
        vec!["lists", "--try", "x", "--from", hostile],
        vec!["set", hostile, "x"],
        vec!["set", "lookups.enabled", hostile],
    ];
    for arguments in attempts {
        let outcome = run_without_engine(&arguments);
        assert!(
            !outcome.errors.contains('\u{1b}'),
            "{arguments:?} echoed {:?}",
            outcome.errors.lines().next()
        );
    }
}
