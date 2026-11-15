use std::ffi::OsString;
use std::io::{self, BufRead, Write};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use sniffer_engine::adapter::Choice;
use sniffer_engine::service::StartError;
use sniffer_engine::sniffer::{Parts, SessionParts, Sniffer, StopError, StorageOnly};

#[cfg(all(windows, not(test)))]
use crate::interrupt;
use crate::{capture, devices, lists, lookups, recording, storage, wording};

type StaticText<'text> = &'text str;

pub(crate) trait Pacer: Sync {
    fn now(&self) -> Instant;

    fn wait(&self, sniffer: &Sniffer, duration: Duration);
}

pub(crate) struct RealPacer;

impl Pacer for RealPacer {
    fn now(&self) -> Instant {
        Instant::now()
    }

    fn wait(&self, sniffer: &Sniffer, duration: Duration) {
        sniffer.wait(duration);
    }
}

pub(crate) const REAL_PACER: RealPacer = RealPacer;

pub(crate) struct Host<'host> {
    pub(crate) parts: &'host dyn Fn() -> Parts,
    pub(crate) clock: &'host dyn Fn() -> SystemTime,
    pub(crate) pacer: &'host dyn Pacer,
    pub(crate) typed: &'host Mutex<Option<Box<dyn BufRead + Send>>>,
    pub(crate) create: &'host dyn Fn(&str) -> io::Result<Box<dyn Write + Send>>,
    pub(crate) link: &'host dyn Fn(&str, &str) -> io::Result<()>,
    pub(crate) is_interrupted: &'host (dyn Fn() -> bool + Sync),
    pub(crate) pending_stop: Mutex<Option<Sniffer>>,
}

impl Host<'_> {
    fn stop_pending(&self) {
        let mut pending = self
            .pending_stop
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(sniffer) = pending.take() {
            let _ = sniffer.stop();
            #[cfg(all(windows, not(test)))]
            interrupt::stop_listening();
        }
    }
}

impl Drop for Host<'_> {
    fn drop(&mut self) {
        self.stop_pending();
    }
}

pub(crate) type SubcommandRun =
    fn(&[String], &mut dyn Write, &Host<'_>) -> Result<(), CommandFailure>;

pub(crate) struct Subcommand {
    pub(crate) name: StaticText<'static>,
    pub(crate) usage: StaticText<'static>,
    pub(crate) summary: StaticText<'static>,
    pub(crate) run: SubcommandRun,
}

pub(crate) const FLAG_PREFIX: &str = "--";
pub(crate) const ADAPTER_FLAG: &str = "--adapter";
pub(crate) const DEVICE_FLAG: &str = "--device";
pub(crate) const FOR_FLAG: &str = "--for";
pub(crate) const NUMBERS_FLAG: &str = "--numbers";
pub(crate) const SAVE_FLAG: &str = "--save";
pub(crate) const TRY_FLAG: &str = "--try";
pub(crate) const FROM_FLAG: &str = "--from";
pub(crate) const CONFIRM_FLAG: &str = "--confirm";
pub(crate) const PEER_FLAG: &str = "--peer";
pub(crate) const TEXT_FLAG: &str = "--text";
pub(crate) const ADD_FLAG: &str = "--add";
pub(crate) const REMOVE_FLAG: &str = "--remove";
pub(crate) const REPLACE_FLAG: &str = "--replace";
#[cfg(test)]
pub(crate) const ALL_FLAGS: [&str; 12] = [
    ADAPTER_FLAG,
    DEVICE_FLAG,
    FOR_FLAG,
    NUMBERS_FLAG,
    SAVE_FLAG,
    TRY_FLAG,
    FROM_FLAG,
    CONFIRM_FLAG,
    PEER_FLAG,
    TEXT_FLAG,
    ADD_FLAG,
    REMOVE_FLAG,
];

const GROUPS: &[&[Subcommand]] = &[
    COMMANDS,
    capture::COMMANDS,
    devices::COMMANDS,
    storage::COMMANDS,
    recording::COMMANDS,
    lookups::COMMANDS,
    lists::COMMANDS,
];

const COMMANDS: &[Subcommand] = &[
    Subcommand {
        name: "help",
        usage: "sniffer help",
        summary: "Lists every command with its usage",
        run: help,
    },
    Subcommand {
        name: "about",
        usage: "sniffer about",
        summary: "Prints Sniffer's version, its copyright holder and license, and credits the data it reads",
        run: about,
    },
];

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum CommandFailure {
    Usage(String),
    Unable(String),
    Reported,
}

impl CommandFailure {
    fn code(&self) -> u8 {
        match self {
            Self::Usage(_) => 2,
            Self::Unable(_) | Self::Reported => 1,
        }
    }
}

pub(crate) fn unwritable(error: &io::Error) -> CommandFailure {
    CommandFailure::Unable(format!("Sniffer couldn't write its output: {error}"))
}

pub(crate) fn unable_to_start(error: &StartError) -> CommandFailure {
    CommandFailure::Unable(format!(
        "Sniffer couldn't start its {} thread: {}",
        error.thread,
        wording::start_failure(&error.failure)
    ))
}

pub(crate) fn with_engine<T>(
    host: &Host<'_>,
    work: impl FnOnce(&mut Sniffer) -> Result<T, CommandFailure>,
) -> Result<T, CommandFailure> {
    with_session(host, None, work)
}

pub(crate) fn with_session<T>(
    host: &Host<'_>,
    session: Option<SessionParts>,
    work: impl FnOnce(&mut Sniffer) -> Result<T, CommandFailure>,
) -> Result<T, CommandFailure> {
    let mut sniffer =
        Sniffer::assemble((host.parts)(), session).map_err(|error| unable_to_start(&error))?;
    #[cfg(all(windows, not(test)))]
    interrupt::listen(&sniffer.doorbell());
    let outcome = work(&mut sniffer);
    let is_failure_to_report = matches!(
        &outcome,
        Err(CommandFailure::Usage(_) | CommandFailure::Unable(_))
    );
    let stopped = if is_failure_to_report {
        *host
            .pending_stop
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(sniffer);
        Ok(())
    } else {
        sniffer.stop()
    };
    #[cfg(all(windows, not(test)))]
    if !is_failure_to_report {
        interrupt::stop_listening();
    }
    finished(outcome, stopped)
}

pub(crate) fn with_storage<T>(
    host: &Host<'_>,
    work: impl FnOnce(&StorageOnly) -> Result<T, CommandFailure>,
) -> Result<T, CommandFailure> {
    let Parts { folders, .. } = (host.parts)();
    let storage = StorageOnly::open(folders).map_err(|error| unable_to_start(&error))?;
    finished(work(&storage), storage.stop())
}

fn finished<T>(
    outcome: Result<T, CommandFailure>,
    stopped: Result<(), StopError>,
) -> Result<T, CommandFailure> {
    match (outcome, stopped) {
        (Ok(result), Ok(())) => Ok(result),
        (Ok(_), Err(why)) => Err(CommandFailure::Unable(wording::stop_error(&why))),
        (Err(failure), _) => Err(failure),
    }
}

pub(crate) fn main(
    arguments: impl IntoIterator<Item = OsString>,
    output: &mut dyn Write,
    errors: &mut dyn Write,
    host: &Host<'_>,
) -> u8 {
    let mut texts = Vec::new();
    for (position, argument) in arguments.into_iter().enumerate() {
        match argument.into_string() {
            Ok(text) => texts.push(text),
            Err(_) => {
                return write_failure(
                    &CommandFailure::Unable(format!(
                        "Sniffer couldn't read argument {}, since it isn't text.",
                        position + 1
                    )),
                    errors,
                );
            }
        }
    }
    run(&texts, output, errors, host)
}

pub(crate) fn run(
    arguments: &[String],
    output: &mut dyn Write,
    errors: &mut dyn Write,
    host: &Host<'_>,
) -> u8 {
    match dispatch(arguments, output, host) {
        Ok(()) => 0,
        Err(failure) => {
            let code = write_failure(&failure, errors);
            host.stop_pending();
            code
        }
    }
}

fn write_failure(failure: &CommandFailure, errors: &mut dyn Write) -> u8 {
    if let CommandFailure::Usage(message) | CommandFailure::Unable(message) = failure {
        let _ = writeln!(errors, "{message}");
    }
    failure.code()
}

fn dispatch(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let Some((name, rest)) = arguments.split_first() else {
        return help(&[], output, host);
    };
    let command = commands()
        .find(|command| command.name == name)
        .ok_or_else(|| {
            CommandFailure::Usage(format!("Unknown command {name}.\n\n{}", listing()))
        })?;
    (command.run)(rest, output, host).map_err(|failure| match failure {
        CommandFailure::Usage(problem) => {
            CommandFailure::Usage(format!("{problem}\nUsage: {}", command.usage))
        }
        CommandFailure::Unable(_) | CommandFailure::Reported => failure,
    })
}

fn commands() -> impl Iterator<Item = &'static Subcommand> {
    GROUPS.iter().flat_map(|group| group.iter())
}

fn listing() -> String {
    let width = commands()
        .map(|command| command.usage.len())
        .fold(0, usize::max);
    let lines: Vec<String> = commands()
        .map(|command| format!("  {:width$}  {}", command.usage, command.summary))
        .collect();
    format!("Commands:\n{}", lines.join("\n"))
}

pub(crate) fn positional(arguments: &[String]) -> Option<(&str, &[String])> {
    let (first, rest) = arguments.split_first()?;
    (!first.starts_with(FLAG_PREFIX)).then_some((first.as_str(), rest))
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Options<'given>(Vec<(&'given str, &'given str)>);

impl<'given> Options<'given> {
    pub(crate) fn get(&self, name: &str) -> Option<&'given str> {
        self.0
            .iter()
            .find(|(given, _)| *given == name)
            .map(|(_, argument)| *argument)
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = (&'given str, &'given str)> + '_ {
        self.0.iter().copied()
    }
}

pub(crate) fn options<'given>(
    arguments: &'given [String],
    names: &[&str],
) -> Result<Options<'given>, CommandFailure> {
    let mut given = Options(Vec::new());
    let mut rest = arguments.iter().map(String::as_str);
    while let Some(name) = rest.next() {
        if !names.contains(&name) {
            return Err(CommandFailure::Usage(format!("Unknown option {name}.")));
        }
        let argument = rest
            .next()
            .filter(|argument| !argument.starts_with(FLAG_PREFIX))
            .ok_or_else(|| CommandFailure::Usage(format!("{name} needs a value.")))?;
        if given.get(name).is_some() {
            return Err(CommandFailure::Usage(format!("{name} is given twice.")));
        }
        given.0.push((name, argument));
    }
    Ok(given)
}

pub(crate) fn seconds(options: &Options<'_>) -> Result<Option<Duration>, CommandFailure> {
    options
        .get(FOR_FLAG)
        .map(|seconds| {
            let duration = seconds.parse().map(Duration::from_secs).map_err(|_| {
                CommandFailure::Usage(format!(
                    "{FOR_FLAG} takes a whole number of seconds, not {seconds}."
                ))
            })?;
            if Instant::now().checked_add(duration).is_none() {
                return Err(CommandFailure::Usage(format!(
                    "{FOR_FLAG} takes a number of seconds Sniffer can wait, not {seconds}."
                )));
            }
            Ok(duration)
        })
        .transpose()
}

pub(crate) fn deadline_after(duration: Duration) -> Result<Instant, CommandFailure> {
    deadline_at(Instant::now(), duration)
}

pub(crate) fn deadline_at(now: Instant, duration: Duration) -> Result<Instant, CommandFailure> {
    now.checked_add(duration).ok_or_else(|| {
        CommandFailure::Usage(format!("{FOR_FLAG} is longer than Sniffer can wait."))
    })
}

pub(crate) fn adapter_choice(options: &Options<'_>) -> Option<Choice> {
    options.get(ADAPTER_FLAG).map(Choice::parse)
}

fn help(
    arguments: &[String],
    output: &mut dyn Write,
    _host: &Host<'_>,
) -> Result<(), CommandFailure> {
    options(arguments, &[])?;
    writeln!(output, "{}", listing()).map_err(|error| unwritable(&error))
}

fn about(
    arguments: &[String],
    output: &mut dyn Write,
    _host: &Host<'_>,
) -> Result<(), CommandFailure> {
    options(arguments, &[])?;
    let text = format!(
        "Sniffer {}\nCopyright (C) 2026 Wissam Chahir\n\nSniffer is free software under the GNU General Public License, version 3 only, and comes with no warranty.\nThe license is at https://www.gnu.org/licenses/gpl-3.0.html.\n\nCredits\n\n{}",
        env!("CARGO_PKG_VERSION"),
        wording::credits()
    );
    writeln!(output, "{text}").map_err(|error| unwritable(&error))
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::HashSet;
    use std::ffi::OsString;
    use std::io::{self, Write};
    use std::sync::{Arc, Mutex, mpsc};
    use std::thread;
    use std::time::Duration;

    use sniffer_engine::hiding::Target;
    use sniffer_engine::sniffer::{Parts, Sniffer};

    use sniffer_engine::message::Message;
    use sniffer_engine::service::{Sink, StartError, StartFailure};
    use sniffer_engine::storage::{
        Command as StorageCommand, PeerHistory, Problem, Query, StorageReply,
    };

    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    use super::{
        ALL_FLAGS, CommandFailure, FLAG_PREFIX, FOR_FLAG, Host, commands, deadline_after, main,
        options, positional, run, unable_to_start, with_engine,
    };
    use crate::capture::tests::{Opening, Scratch, TestCapture, wi_fi};
    use crate::recording;

    pub(crate) struct Outcome {
        pub(crate) code: u8,
        pub(crate) output: String,
        pub(crate) errors: String,
    }

    const PATIENCE: Duration = sniffer_engine::test_support::PATIENCE;

    pub(crate) use sniffer_engine::test_support::clock as now;

    pub(crate) fn run_creating(
        arguments: &[&str],
        parts: impl Fn() -> Parts + Send + 'static,
        typed: &str,
        create: fn(&str) -> io::Result<Box<dyn Write + Send>>,
    ) -> Outcome {
        run_creating_with(
            arguments,
            parts,
            typed,
            create,
            recording::link,
            is_never_interrupted,
        )
    }

    fn is_never_interrupted() -> bool {
        false
    }

    pub(crate) fn run_creating_with(
        arguments: &[&str],
        parts: impl Fn() -> Parts + Send + 'static,
        typed: &str,
        create: fn(&str) -> io::Result<Box<dyn Write + Send>>,
        link: fn(&str, &str) -> io::Result<()>,
        is_interrupted: impl Fn() -> bool + Send + Sync + 'static,
    ) -> Outcome {
        let arguments: Vec<String> = arguments
            .iter()
            .map(|&argument| argument.to_owned())
            .collect();
        let (sender, receiver) = mpsc::channel();
        let typed = typed.to_owned();
        thread::spawn(move || {
            let (mut output, mut errors) = (Vec::new(), Vec::new());
            let pacer = &crate::command::REAL_PACER;
            let host = Host {
                parts: &parts,
                clock: &now,
                pacer,
                typed: &Mutex::new(Some(Box::new(io::Cursor::new(typed)))),
                create: &create,
                link: &link,
                is_interrupted: &is_interrupted,
                pending_stop: Mutex::new(None),
            };
            let code = run(&arguments, &mut output, &mut errors, &host);
            let _ = sender.send(Outcome {
                code,
                output: String::from_utf8(output).expect("the output is text"),
                errors: String::from_utf8(errors).expect("the errors are text"),
            });
        });
        receiver
            .recv_timeout(PATIENCE)
            .expect("the command ends in time")
    }

    pub(crate) fn run_without_engine(arguments: &[&str]) -> Outcome {
        run_creating(arguments, || unreachable!(), "", recording::create)
    }

    pub(crate) fn run_without_engine_creating(
        arguments: &[&str],
        create: fn(&str) -> io::Result<Box<dyn Write + Send>>,
    ) -> Outcome {
        let parts = || -> Parts { unreachable!("no engine") };
        run_creating(arguments, parts, "", create)
    }

    pub(crate) fn run_without_engine_linking(
        arguments: &[&str],
        link: fn(&str, &str) -> io::Result<()>,
    ) -> Outcome {
        let parts = || -> Parts { unreachable!("no engine") };
        run_creating_with(
            arguments,
            parts,
            "",
            recording::create,
            link,
            is_never_interrupted,
        )
    }

    const HELP_LINE: &str = "  sniffer help";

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
                    && line.ends_with("  Lists every command with its usage"))
        );
        for command in commands() {
            assert!(
                outcome
                    .output
                    .lines()
                    .any(|line| line.trim_start().starts_with(command.usage)
                        && line.ends_with(command.summary)),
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
            "\nAPNIC:\nUsers per network by APNIC, https://stats.labs.apnic.net/aspop/. (C) APNIC Pty/Ltd. Re-use with attribution permitted.\n"
        ));
        assert!(outcome.output.contains("\nbrianhama:\nMIT License\n"));
        assert!(
            outcome
                .output
                .contains("\ngluetun:\nMIT License\n\nCopyright (c) 2026 Quentin McGaw\n")
        );
        assert_eq!(outcome.errors, "");
    }

    #[test]
    fn runs_help_when_no_command_is_given() {
        let outcome = run_without_engine(&[]);
        assert_eq!(outcome.code, 0);
        assert_eq!(outcome.output, run_without_engine(&["help"]).output);
    }

    #[cfg(unix)]
    fn unreadable_argument() -> OsString {
        use std::os::unix::ffi::OsStringExt;
        OsString::from_vec(vec![0xff])
    }

    #[cfg(windows)]
    fn unreadable_argument() -> OsString {
        use std::os::windows::ffi::OsStringExt;
        OsString::from_wide(&[0xD800])
    }

    fn run_main(arguments: &[OsString]) -> Outcome {
        let parts = || -> Parts { unreachable!("no engine") };
        let typed = Mutex::new(None);
        let host = Host {
            parts: &parts,
            clock: &now,
            pacer: &crate::command::REAL_PACER,
            typed: &typed,
            create: &recording::create,
            link: &crate::recording::link,
            is_interrupted: &is_never_interrupted,
            pending_stop: Mutex::new(None),
        };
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
            "Sniffer couldn't read argument 2, since it isn't text.\n"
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
            "Unknown option --for.\nUsage: sniffer help\n"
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
        let found = options(&arguments, &["--adapter", "--for"]).expect("the options are known");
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
        let found =
            options(&arguments, &["--hide-block", "--hide-type"]).expect("the options are known");
        assert_eq!(
            found.iter().collect::<Vec<_>>(),
            [("--hide-block", "8.8.8.0/24"), ("--hide-type", "hosting")]
        );
    }

    #[test]
    fn reads_every_flag_it_names() {
        for flag in ALL_FLAGS {
            assert!(flag.starts_with(FLAG_PREFIX), "{flag}");
            let arguments = given(&[flag, "value"]);
            let found = options(&arguments, &[flag]).expect("the flag is known");
            assert_eq!(found.get(flag), Some("value"), "{flag}");
        }
    }

    #[test]
    fn refuses_an_option_without_its_value() {
        let arguments = given(&["--for"]);
        assert_eq!(
            options(&arguments, &["--for"]),
            Err(CommandFailure::Usage("--for needs a value.".to_owned()))
        );
    }

    #[test]
    fn refuses_an_option_as_the_value_of_another() {
        let arguments = given(&["--adapter", "--for", "10"]);
        assert_eq!(
            options(&arguments, &["--adapter", "--for"]),
            Err(CommandFailure::Usage("--adapter needs a value.".to_owned()))
        );
        let arguments = given(&["--adapter", "--for"]);
        assert_eq!(
            options(&arguments, &["--adapter"]),
            Err(CommandFailure::Usage("--adapter needs a value.".to_owned()))
        );
    }

    #[test]
    fn refuses_an_option_given_twice() {
        let arguments = given(&["--for", "10", "--for", "20"]);
        assert_eq!(
            options(&arguments, &["--for"]),
            Err(CommandFailure::Usage("--for is given twice.".to_owned()))
        );
    }

    #[test]
    fn fails_when_its_output_is_closed() {
        let (mut closed, mut errors): (&mut [u8], _) = (&mut [], Vec::new());
        let parts = || unreachable!("no engine");
        let host = Host {
            parts: &parts,
            clock: &now,
            pacer: &crate::command::REAL_PACER,
            typed: &Mutex::new(None),
            create: &recording::create,
            link: &crate::recording::link,
            is_interrupted: &is_never_interrupted,
            pending_stop: Mutex::new(None),
        };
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
            deadline_after(Duration::MAX),
            Err(CommandFailure::Usage(
                "--for is longer than Sniffer can wait.".to_owned()
            ))
        );
    }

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
            let mut written = self
                .written
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            written.extend_from_slice(bytes);
            if written.ends_with(self.expected)
                && let Some(reported) = self.reported.take()
            {
                let _ = reported.send(());
            }
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn an_engine_command_that_succeeded_fails_when_a_service_stopped() {
        let folder = Scratch::new();
        let folders = folder.folders();
        let address = "203.0.113.7";
        let peer = address.parse().expect("an address");
        let storage = Sniffer::assemble(
            Parts {
                capture: Box::new(TestCapture::with(
                    vec![wi_fi()],
                    Opening::Delivers(Vec::new()),
                )),
                folders: Ok(folders.clone()),
                lookups: Box::new(crate::test_support::UnpluggedLookups),
                neighbours: Box::new(sniffer_engine::devices::NoNeighbours),
                lists: Arc::new(crate::lists::tests::Served),
                network: Arc::new(crate::lists::tests::Unplugged),
                line: Box::new(crate::test_support::SteadyPinger),
            },
            None,
        )
        .expect("the engine opens");
        storage
            .hide(vec![Target::Address(peer)], &[])
            .expect("a saved rule");
        assert!(storage.stop().is_ok());
        let (release, gate) = mpsc::channel();
        let gate = Mutex::new(Some(gate));
        let parts = move || Parts {
            capture: Box::new(TestCapture {
                npcap: None,
                should_panic_on_detection: true,
                gate: Some(Arc::new(Mutex::new(
                    gate.lock().expect("the gate").take().expect("one Sniffer"),
                ))),
                ..TestCapture::with(vec![wi_fi()], Opening::Panics)
            }),
            folders: Ok(folders.clone()),
            lookups: Box::new(crate::test_support::UnpluggedLookups),
            neighbours: Box::new(sniffer_engine::devices::NoNeighbours),
            lists: Arc::new(crate::lists::tests::Served),
            network: Arc::new(crate::lists::tests::Unplugged),
            line: Box::new(crate::test_support::SteadyPinger),
        };
        let host = Host {
            parts: &parts,
            clock: &now,
            pacer: &crate::command::REAL_PACER,
            typed: &Mutex::new(None),
            create: &recording::create,
            link: &crate::recording::link,
            is_interrupted: &is_never_interrupted,
            pending_stop: Mutex::new(None),
        };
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
        let expected = "192.168.1.1 is not a public IP address.\nUsage: sniffer details ADDRESS\n";
        let (release, gate) = mpsc::channel();
        let gate = Arc::new(Mutex::new(gate));
        let written = Arc::new(Mutex::new(Vec::new()));
        let (signalled, is_signalled) = mpsc::channel();
        let written_in_thread = Arc::clone(&written);
        let command = thread::spawn(move || {
            let parts = move || Parts {
                capture: Box::new(TestCapture {
                    gate: Some(Arc::clone(&gate)),
                    ..TestCapture::with(vec![wi_fi()], Opening::Panics)
                }),
                folders: Ok(folders.clone()),
                lookups: Box::new(crate::test_support::UnpluggedLookups),
                neighbours: Box::new(sniffer_engine::devices::NoNeighbours),
                lists: Arc::new(crate::lists::tests::Served),
                network: Arc::new(crate::lists::tests::Unplugged),
                line: Box::new(crate::test_support::SteadyPinger),
            };
            let host = Host {
                parts: &parts,
                clock: &now,
                pacer: &crate::command::REAL_PACER,
                typed: &Mutex::new(None),
                create: &recording::create,
                link: &recording::link,
                is_interrupted: &is_never_interrupted,
                pending_stop: Mutex::new(None),
            };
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
            String::from_utf8(
                written
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone()
            )
            .expect("the errors are text"),
            expected
        );
        drop(release);
        assert_eq!(command.join().expect("the command ends"), 2);
    }

    #[test]
    fn a_failed_command_waits_for_a_last_save_that_takes_longer_than_a_second() {
        let folder = Scratch::new();
        let folders = folder.folders();
        let parts = move || Parts {
            capture: Box::new(TestCapture::with(
                vec![wi_fi()],
                Opening::Delivers(Vec::new()),
            )),
            folders: Ok(folders.clone()),
            lookups: Box::new(crate::test_support::UnpluggedLookups),
            neighbours: Box::new(sniffer_engine::devices::NoNeighbours),
            lists: Arc::new(crate::lists::tests::Served),
            network: Arc::new(crate::lists::tests::Unplugged),
            line: Box::new(crate::test_support::SteadyPinger),
        };
        let (started, is_started) = mpsc::channel();
        let (finished, is_finished) = mpsc::channel();
        let host = Host {
            parts: &parts,
            clock: &now,
            pacer: &crate::command::REAL_PACER,
            typed: &Mutex::new(None),
            create: &recording::create,
            link: &recording::link,
            is_interrupted: &is_never_interrupted,
            pending_stop: Mutex::new(None),
        };
        let outcome = with_engine(&host, |sniffer| {
            let busy = StorageReply::to(Sink::new(move |_: Result<Vec<PeerHistory>, Problem>| {
                let _ = started.send(());
                thread::sleep(Duration::from_secs(2));
                let _ = finished.send(());
                true
            }));
            sniffer
                .storage_commands()
                .has_sent(StorageCommand::History(Query::Everyone, busy));
            is_started
                .recv_timeout(PATIENCE)
                .expect("the storage thread takes the query");
            Err::<(), CommandFailure>(CommandFailure::Unable("the work failed.".to_owned()))
        });
        assert_eq!(
            outcome,
            Err(CommandFailure::Unable("the work failed.".to_owned()))
        );
        drop(host);
        assert!(
            is_finished.try_recv().is_ok(),
            "the last save finished by the time the failed command's stop returned"
        );
        let second = Sniffer::assemble(parts(), None).expect("the storage was let go");
        assert!(second.stop().is_ok());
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

    fn fixed(cases: u32) -> ProptestConfig {
        ProptestConfig {
            cases,
            rng_seed: RngSeed::Fixed(0),
            failure_persistence: None,
            ..ProptestConfig::default()
        }
    }

    proptest! {
        #![proptest_config(fixed(256))]

        #[test]
        fn reads_back_every_option_it_is_given(
            flag in prop::sample::select(ALL_FLAGS.to_vec()),
            value in "[a-z0-9._][a-z0-9._-]{0,11}",
        ) {
            let arguments = given(&[flag, &value]);
            let found = options(&arguments, &[flag]).expect("a known option");
            prop_assert_eq!(found.get(flag), Some(value.as_str()));
            let fields: Vec<(&str, &str)> = found.iter().collect();
            prop_assert_eq!(fields, [(flag, value.as_str())]);
        }

        #[test]
        fn reads_every_whole_number_of_seconds(seconds in 0_u64..=1_000_000_000) {
            let arguments = given(&[FOR_FLAG, &seconds.to_string()]);
            let found = options(&arguments, &[FOR_FLAG]).expect("a known option");
            prop_assert_eq!(super::seconds(&found), Ok(Some(Duration::from_secs(seconds))));
        }

        #[test]
        fn refuses_text_that_is_no_whole_second_count(text in any::<String>()) {
            prop_assume!(!text.starts_with("--"));
            let arguments = given(&[FOR_FLAG, &text]);
            let found = options(&arguments, &[FOR_FLAG]).expect("a known option");
            if text.parse::<u64>().is_err() {
                prop_assert!(super::seconds(&found).is_err(), "{}", text);
            }
        }
    }
}
