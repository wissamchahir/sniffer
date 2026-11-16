use std::ffi::OsString;
use std::io::{self, BufRead, Write};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use sniffer_engine::adapter::Choice;
use sniffer_engine::lock::Recovered;
use sniffer_engine::ping::PingOnly;
use sniffer_engine::processes::ProcessName;
use sniffer_engine::service::StartError;
use sniffer_engine::sniffer::{Parts, SessionParts, Sniffer, StopError, StorageOnly};

#[cfg(all(windows, not(test)))]
use crate::interrupt;
use crate::toast::{Notice, Refusal};
use crate::{
    alerts, capture, check, devices, lists, lookups, ping, recording, storage, traceroute, wording,
};

type StaticText<'text> = &'text str;

pub(crate) struct Host<'host> {
    pub(crate) parts: &'host dyn Fn() -> Parts,
    pub(crate) typed: &'host Mutex<Option<Box<dyn BufRead + Send>>>,
    pub(crate) create: &'host dyn Fn(&str) -> io::Result<Box<dyn Write + Send>>,
    pub(crate) link: &'host dyn Fn(&str, &str) -> io::Result<()>,
    pub(crate) is_interrupted: &'host (dyn Fn() -> bool + Sync),
    pub(crate) notify: &'host (dyn Fn(&Notice) -> Result<(), Refusal> + Sync),
    pub(crate) pending_stop: Mutex<Option<Sniffer>>,
}

impl Host<'_> {
    fn stop_pending(&self) {
        let mut pending = self.pending_stop.lock().recovered();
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

pub(crate) struct CommandOption {
    pub(crate) flag: StaticText<'static>,
    pub(crate) takes: Option<StaticText<'static>>,
    pub(crate) default: Option<StaticText<'static>>,
    pub(crate) does: StaticText<'static>,
}

impl CommandOption {
    pub(crate) const fn new(
        flag: StaticText<'static>,
        takes: Option<StaticText<'static>>,
        default: Option<StaticText<'static>>,
        does: StaticText<'static>,
    ) -> Self {
        Self {
            flag,
            takes,
            default,
            does,
        }
    }
}

pub(crate) fn flags(options: &[CommandOption]) -> Vec<&'static str> {
    options.iter().map(|option| option.flag).collect()
}

pub(crate) struct Subcommand {
    pub(crate) name: StaticText<'static>,
    pub(crate) usage: StaticText<'static>,
    pub(crate) summary: StaticText<'static>,
    pub(crate) options: &'static [CommandOption],
    pub(crate) examples: &'static [StaticText<'static>],
    pub(crate) run: SubcommandRun,
}

pub(crate) const FLAG_PREFIX: &str = "--";
pub(crate) const ADAPTER_FLAG: &str = "--adapter";
pub(crate) const DEVICE_FLAG: &str = "--device";
pub(crate) const MIRROR_FLAG: &str = "--mirror";
pub(crate) const FOR_FLAG: &str = "--for";
pub(crate) const NUMBERS_FLAG: &str = "--numbers";
pub(crate) const SAVE_FLAG: &str = "--save";
pub(crate) const PROCESS_FLAG: &str = "--process";
pub(crate) const TRY_FLAG: &str = "--try";
pub(crate) const FROM_FLAG: &str = "--from";
pub(crate) const CONFIRM_FLAG: &str = "--confirm";
pub(crate) const PEER_FLAG: &str = "--peer";
pub(crate) const TEXT_FLAG: &str = "--text";
pub(crate) const ADD_FLAG: &str = "--add";
pub(crate) const REMOVE_FLAG: &str = "--remove";
pub(crate) const REPLACE_FLAG: &str = "--replace";
pub(crate) const CHECK_FLAG: &str = "--check";
pub(crate) const COUNT_FLAG: &str = "--count";
pub(crate) const TIMEOUT_FLAG: &str = "--timeout";
pub(crate) const HOPS_FLAG: &str = "--hops";
pub(crate) const NEW_PEER_FLAG: &str = "--new-peer";
pub(crate) const LISTED_PEER_FLAG: &str = "--listed-peer";
pub(crate) const NEW_DEVICE_FLAG: &str = "--new-device";
pub(crate) const LINE_LOSS_FLAG: &str = "--line-loss";
#[cfg(test)]
pub(crate) const ALL_FLAGS: [&str; 21] = [
    ADAPTER_FLAG,
    DEVICE_FLAG,
    MIRROR_FLAG,
    FOR_FLAG,
    NUMBERS_FLAG,
    SAVE_FLAG,
    PROCESS_FLAG,
    TRY_FLAG,
    FROM_FLAG,
    CONFIRM_FLAG,
    PEER_FLAG,
    TEXT_FLAG,
    ADD_FLAG,
    REMOVE_FLAG,
    COUNT_FLAG,
    TIMEOUT_FLAG,
    HOPS_FLAG,
    NEW_PEER_FLAG,
    LISTED_PEER_FLAG,
    NEW_DEVICE_FLAG,
    LINE_LOSS_FLAG,
];

const GROUPS: &[&[Subcommand]] = &[
    COMMANDS,
    alerts::COMMANDS,
    capture::COMMANDS,
    check::COMMANDS,
    devices::COMMANDS,
    storage::COMMANDS,
    recording::COMMANDS,
    lookups::COMMANDS,
    lists::COMMANDS,
    ping::COMMANDS,
    traceroute::COMMANDS,
];

const COMMANDS: &[Subcommand] = &[
    Subcommand {
        name: "help",
        usage: wording::HELP_USAGE,
        summary: wording::HELP_SUMMARY,
        options: wording::NO_OPTIONS,
        examples: wording::HELP_EXAMPLES,
        run: help,
    },
    Subcommand {
        name: "about",
        usage: wording::ABOUT_USAGE,
        summary: wording::ABOUT_SUMMARY,
        options: wording::NO_OPTIONS,
        examples: wording::ABOUT_EXAMPLES,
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
    CommandFailure::Unable(wording::unwritable(error))
}

pub(crate) fn unable_to_start(error: &StartError) -> CommandFailure {
    CommandFailure::Unable(wording::unable_to_start(error))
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
        *host.pending_stop.lock().recovered() = Some(sniffer);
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

pub(crate) fn with_pinging<T>(
    host: &Host<'_>,
    work: impl FnOnce(&PingOnly) -> Result<T, CommandFailure>,
) -> Result<T, CommandFailure> {
    let Parts { line, clock, .. } = (host.parts)();
    let pinging = PingOnly::open(line, clock);
    #[cfg(all(windows, not(test)))]
    interrupt::listen(&pinging.doorbell());
    let outcome = work(&pinging);
    #[cfg(all(windows, not(test)))]
    interrupt::stop_listening();
    outcome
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
                    &CommandFailure::Unable(wording::not_text(position + 1)),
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
    let command = find(name)?;
    (command.run)(rest, output, host).map_err(|failure| match failure {
        CommandFailure::Usage(problem) => {
            CommandFailure::Usage(wording::with_usage(&problem, command.usage))
        }
        CommandFailure::Unable(_) | CommandFailure::Reported => failure,
    })
}

fn commands() -> impl Iterator<Item = &'static Subcommand> {
    GROUPS.iter().flat_map(|group| group.iter())
}

fn find(name: &str) -> Result<&'static Subcommand, CommandFailure> {
    commands()
        .find(|command| command.name == name)
        .ok_or_else(|| CommandFailure::Usage(wording::unknown_command(name, &listing())))
}

fn listing() -> String {
    let width = commands()
        .map(|command| command.usage.len())
        .fold(0, usize::max);
    let lines: Vec<String> = commands()
        .map(|command| format!("  {:width$}  {}", command.usage, command.summary))
        .collect();
    format!("{}\n{}", wording::COMMANDS_HEADING, lines.join("\n"))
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
            return Err(CommandFailure::Usage(wording::unknown_option(name)));
        }
        let argument = rest
            .next()
            .filter(|argument| !argument.starts_with(FLAG_PREFIX))
            .ok_or_else(|| CommandFailure::Usage(wording::no_value(name)))?;
        if given.get(name).is_some() {
            return Err(CommandFailure::Usage(wording::given_twice(name)));
        }
        given.0.push((name, argument));
    }
    Ok(given)
}

pub(crate) fn process_choice(options: &Options<'_>) -> Result<Option<ProcessName>, CommandFailure> {
    options
        .get(PROCESS_FLAG)
        .map(|given| {
            ProcessName::new(given)
                .ok_or_else(|| CommandFailure::Usage(wording::NO_PROCESS_NAME.to_owned()))
        })
        .transpose()
}

pub(crate) fn seconds(options: &Options<'_>) -> Result<Option<Duration>, CommandFailure> {
    options
        .get(FOR_FLAG)
        .map(|seconds| {
            let duration = seconds
                .parse()
                .map(Duration::from_secs)
                .map_err(|_| CommandFailure::Usage(wording::not_whole_seconds(seconds)))?;
            if Instant::now().checked_add(duration).is_none() {
                return Err(CommandFailure::Usage(wording::not_waitable_seconds(
                    seconds,
                )));
            }
            Ok(duration)
        })
        .transpose()
}

pub(crate) fn deadline_at(now: Instant, duration: Duration) -> Result<Instant, CommandFailure> {
    now.checked_add(duration)
        .ok_or_else(|| CommandFailure::Usage(wording::too_long()))
}

pub(crate) fn adapter_choice(options: &Options<'_>) -> Option<Choice> {
    options.get(ADAPTER_FLAG).map(Choice::parse)
}

fn help(
    arguments: &[String],
    output: &mut dyn Write,
    _host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let text = if let Some((name, rest)) = positional(arguments) {
        options(rest, &[])?;
        let command = find(name)?;
        wording::command_help(
            command.usage,
            command.summary,
            command.options,
            command.examples,
        )
    } else {
        options(arguments, &[])?;
        listing()
    };
    writeln!(output, "{text}").map_err(|error| unwritable(&error))
}

fn about(
    arguments: &[String],
    output: &mut dyn Write,
    _host: &Host<'_>,
) -> Result<(), CommandFailure> {
    options(arguments, &[])?;
    let text = wording::about(env!("CARGO_PKG_VERSION"), &wording::credits());
    writeln!(output, "{text}").map_err(|error| unwritable(&error))
}

#[cfg(test)]
pub(crate) mod tests {
    mod reference;

    use std::collections::HashSet;
    use std::ffi::OsString;
    use std::io::{self, Write};
    use std::sync::{Arc, Mutex, mpsc};
    use std::thread;
    use std::time::Duration;

    use sniffer_engine::hiding::Target;
    use sniffer_engine::lock::Recovered;
    use sniffer_engine::sniffer::{Parts, Sniffer};

    use sniffer_engine::message::Message;
    use sniffer_engine::service::{StartError, StartFailure};

    use crate::toast::{Notice, Refusal};

    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    use super::{
        ALL_FLAGS, CommandFailure, FLAG_PREFIX, FOR_FLAG, commands, deadline_at, main, options,
        positional, run, unable_to_start, with_engine,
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
            crate::test_support::is_never_interrupted,
        )
    }

    pub(crate) fn run_creating_with(
        arguments: &[&str],
        parts: impl Fn() -> Parts + Send + 'static,
        typed: &str,
        create: fn(&str) -> io::Result<Box<dyn Write + Send>>,
        link: fn(&str, &str) -> io::Result<()>,
        is_interrupted: impl Fn() -> bool + Send + Sync + 'static,
    ) -> Outcome {
        run_notifying(
            arguments,
            parts,
            typed,
            create,
            link,
            is_interrupted,
            crate::test_support::accepts_notice,
        )
    }

    pub(crate) fn run_notifying(
        arguments: &[&str],
        parts: impl Fn() -> Parts + Send + 'static,
        typed: &str,
        create: fn(&str) -> io::Result<Box<dyn Write + Send>>,
        link: fn(&str, &str) -> io::Result<()>,
        is_interrupted: impl Fn() -> bool + Send + Sync + 'static,
        notify: impl Fn(&Notice) -> Result<(), Refusal> + Send + Sync + 'static,
    ) -> Outcome {
        let arguments: Vec<String> = arguments
            .iter()
            .map(|&argument| argument.to_owned())
            .collect();
        let (sender, receiver) = mpsc::channel();
        let typed = typed.to_owned();
        thread::spawn(move || {
            let (mut output, mut errors) = (Vec::new(), Vec::new());
            let typed = crate::test_support::TypedLines::new(&typed);
            let is_interrupted_once_read = || {
                typed.wait_once_taken();
                is_interrupted()
            };
            let host = crate::test_support::host()
                .assembling(&parts)
                .typing(&typed.typed)
                .creating(&create)
                .linking(&link)
                .interrupted_by(&is_interrupted_once_read)
                .notifying(&notify);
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
            crate::test_support::is_never_interrupted,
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
                    && line.ends_with(&format!("  {}", crate::wording::HELP_SUMMARY)))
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
        let host = crate::test_support::host();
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
            "Unknown option --for.\nUsage: sniffer help [COMMAND]\n"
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
        let host = crate::test_support::host();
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
            deadline_at(std::time::Instant::now(), Duration::MAX),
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
            let mut written = self.written.lock().recovered();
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
            crate::test_support::stepped()
                .capturing(TestCapture::with(
                    vec![wi_fi()],
                    Opening::Delivers(Vec::new()),
                ))
                .with_folders(Ok(folders.clone()))
                .watching(sniffer_engine::network::ScriptedNetwork::offline())
                .parts(),
            None,
        )
        .expect("the engine opens");
        storage
            .hide(vec![Target::Address(peer)], &[])
            .expect("a saved rule");
        assert_eq!(storage.stop(), Ok(()));
        let (release, gate) = mpsc::channel();
        let gate = Mutex::new(Some(gate));
        let parts = move || {
            crate::test_support::stepped()
                .capturing(TestCapture {
                    npcap: None,
                    should_panic_on_detection: true,
                    gate: Some(Arc::new(Mutex::new(
                        gate.lock().expect("the gate").take().expect("one Sniffer"),
                    ))),
                    ..TestCapture::with(vec![wi_fi()], Opening::Panics)
                })
                .with_folders(Ok(folders.clone()))
                .watching(sniffer_engine::network::ScriptedNetwork::offline())
                .parts()
        };
        let host = crate::test_support::host().assembling(&parts);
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
            let parts = move || {
                crate::test_support::stepped()
                    .capturing(TestCapture {
                        gate: Some(Arc::clone(&gate)),
                        ..TestCapture::with(vec![wi_fi()], Opening::Panics)
                    })
                    .with_folders(Ok(folders.clone()))
                    .watching(sniffer_engine::network::ScriptedNetwork::offline())
                    .parts()
            };
            let host = crate::test_support::host().assembling(&parts);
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
        let parts = move || {
            crate::test_support::stepped()
                .capturing(TestCapture::with(
                    vec![wi_fi()],
                    Opening::Delivers(Vec::new()),
                ))
                .with_folders(Ok(folders.clone()))
                .watching(sniffer_engine::network::ScriptedNetwork::offline())
                .parts()
        };
        let host = crate::test_support::host().assembling(&parts);
        let mut finished = None;
        let outcome = with_engine(&host, |sniffer| {
            let held = sniffer_engine::test_support::hold_storage_until_asked_to_stop(sniffer);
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
        let second = Sniffer::assemble(parts(), None).expect("the storage was let go");
        assert_eq!(second.stop(), Ok(()));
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
                prop_assert!(
                    matches!(super::seconds(&found), Err(CommandFailure::Usage(_))),
                    "{}",
                    text
                );
            }
        }
    }
}
