mod failure;
mod options;
mod shortfall;
#[cfg(test)]
pub(crate) mod tests;

use std::ffi::{OsStr, OsString};
use std::io::{self, BufRead, Write};
use std::sync::Mutex;

use sniffer_engine::formats;
use sniffer_engine::lists::credits;
use sniffer_engine::lock::Recovered as _;
use sniffer_engine::ping::Prober;
use sniffer_engine::service::{Doorbell, StartError};
use sniffer_engine::session::Numbers;
use sniffer_engine::sniffer::{Parts, Sniffer, StopError, StorageOnly};
use sniffer_engine::storage::{SaveFailure, SavedFile};

use crate::json::{JSON_FLAG, Json};
use crate::{
    alerts, capture, check, completion, devices, lists, logs, lookups, ping, recording, settings,
    storage, traceroute, wording,
};
use sniffer_engine::toast::{Notice, Refusal};

pub(crate) use failure::{
    CommandFailure, Format, chosen_format, print, rendered, unwritable, write_text,
};
pub(crate) use options::{
    Options, adapter_choice, address_argument, chosen_adapter, deadline_at, options,
    options_and_one_word, positional, process_choice, seconds,
};
pub(crate) use shortfall::{Missing, Shortfall, Unanswered};

pub(crate) const FLAG_PREFIX: &str = "--";
pub(crate) const ADAPTER_FLAG: &str = "--adapter";
pub(crate) const DEVICE_FLAG: &str = "--device";
pub(crate) const MIRROR_FLAG: &str = "--mirror";
pub(crate) const FOR_FLAG: &str = "--for";
pub(crate) const COLUMNS_FLAG: &str = "--columns";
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
pub(crate) const LISTED_REJOIN_FLAG: &str = "--listed-rejoin";
pub(crate) const NEW_DEVICE_FLAG: &str = "--new-device";
pub(crate) const LINE_LOSS_FLAG: &str = "--line-loss";
pub(crate) const FOLLOW_FLAG: &str = "--follow";
const GROUPS: &[&[Subcommand]] = &[
    COMMANDS,
    alerts::COMMANDS,
    capture::COMMANDS,
    check::COMMANDS,
    devices::COMMANDS,
    storage::COMMANDS,
    recording::COMMANDS,
    lookups::COMMANDS,
    settings::COMMANDS,
    lists::COMMANDS,
    ping::COMMANDS,
    traceroute::COMMANDS,
    logs::COMMANDS,
    completion::COMMANDS,
];

const COMMANDS: &[Subcommand] = &[
    Subcommand {
        name: "help",
        text: wording::HELP_COMMAND,
        run: help,
    },
    Subcommand {
        name: "about",
        text: wording::ABOUT_COMMAND,
        run: about,
    },
];

type StaticText<'text> = &'text str;

pub(crate) trait Listener: Sync {
    fn listen(&self, doorbell: &Doorbell);
    fn stop_listening(&self);
}

pub(crate) type Saver = dyn Fn(&SavedFile, &[u8]) -> Result<(), SaveFailure>;

pub(crate) struct Host<'host> {
    pub(crate) parts: &'host dyn Fn() -> Parts,
    pub(crate) typed: &'host dyn Fn() -> Box<dyn BufRead + Send>,
    pub(crate) create: &'host dyn Fn(&str) -> io::Result<Box<dyn Write + Send>>,
    pub(crate) save: &'host Saver,
    pub(crate) is_interrupted: &'host (dyn Fn() -> bool + Sync),
    pub(crate) notify: &'host (dyn Fn(&Notice) -> Result<(), Refusal> + Sync),
    pub(crate) terminal: &'host (dyn Fn() -> Option<usize> + Sync),
    pub(crate) listener: &'host dyn Listener,
    pub(crate) pending_stop: Mutex<Option<Sniffer>>,
    pub(crate) unstopped: Mutex<Option<StopError>>,
}

impl Host<'_> {
    fn stop_pending(&self) {
        let pending = self.pending_stop.lock().recovered().take();
        if let Some(sniffer) = pending {
            let stopped = sniffer.stop();
            self.listener.stop_listening();
            self.keep_unstopped(stopped);
        }
    }

    fn keep_unstopped(&self, stopped: Result<(), StopError>) {
        if let Err(why) = stopped {
            self.unstopped.lock().recovered().get_or_insert(why);
        }
    }

    fn unstopped(&self) -> Option<StopError> {
        self.stop_pending();
        self.unstopped.lock().recovered().take()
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
    pub(crate) values: &'static [StaticText<'static>],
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
            values: &[],
        }
    }

    pub(crate) const fn with_values(self, values: &'static [StaticText<'static>]) -> Self {
        Self { values, ..self }
    }
}

pub(crate) struct CommandText {
    pub(crate) usage: StaticText<'static>,
    pub(crate) summary: StaticText<'static>,
    pub(crate) options: &'static [CommandOption],
    pub(crate) examples: &'static [StaticText<'static>],
}

pub(crate) struct Subcommand {
    pub(crate) name: StaticText<'static>,
    pub(crate) text: CommandText,
    pub(crate) run: SubcommandRun,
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
    session: Option<Numbers>,
    work: impl FnOnce(&mut Sniffer) -> Result<T, CommandFailure>,
) -> Result<T, CommandFailure> {
    let mut sniffer =
        Sniffer::assemble((host.parts)(), session).map_err(|error| unable_to_start(&error))?;
    host.listener.listen(&sniffer.doorbell());
    let outcome = formats::speaking(sniffer.formats(), || work(&mut sniffer));
    let is_failure_to_report = outcome
        .as_ref()
        .is_err_and(|failure| failure.message().is_some());
    let stopped = if is_failure_to_report {
        *host.pending_stop.lock().recovered() = Some(sniffer);
        Ok(())
    } else {
        let stopped = sniffer.stop();
        host.listener.stop_listening();
        stopped
    };
    finished(host, outcome, stopped)
}

pub(crate) fn with_pinging<T>(
    host: &Host<'_>,
    work: impl FnOnce(&Prober) -> Result<T, CommandFailure>,
) -> Result<T, CommandFailure> {
    let Parts { line, clock, .. } = (host.parts)();
    let pinging = Prober::open(line, clock);
    host.listener.listen(&pinging.doorbell());
    let outcome = work(&pinging);
    host.listener.stop_listening();
    outcome
}

pub(crate) fn with_storage<T>(
    host: &Host<'_>,
    work: impl FnOnce(&StorageOnly) -> Result<T, CommandFailure>,
) -> Result<T, CommandFailure> {
    let Parts {
        folders, locale, ..
    } = (host.parts)();
    let storage = StorageOnly::open(folders).map_err(|error| unable_to_start(&error))?;
    let outcome = formats::speaking(storage.formats(locale), || work(&storage));
    finished(host, outcome, storage.stop())
}

fn finished<T>(
    host: &Host<'_>,
    outcome: Result<T, CommandFailure>,
    stopped: Result<(), StopError>,
) -> Result<T, CommandFailure> {
    match (outcome, stopped) {
        (Ok(result), Ok(())) => Ok(result),
        (Ok(_), Err(why)) => Err(CommandFailure::Unable(wording::stop_error(&why))),
        (Err(failure), unstopped) => {
            host.keep_unstopped(unstopped);
            Err(failure)
        }
    }
}

pub(crate) fn main(
    arguments: impl IntoIterator<Item = OsString>,
    output: &mut dyn Write,
    errors: &mut dyn Write,
    host: &Host<'_>,
) -> u8 {
    let collected_arguments: Vec<OsString> = arguments.into_iter().collect();
    let format = failure_format(&collected_arguments);
    let mut texts = Vec::new();
    for (position, argument) in collected_arguments.into_iter().enumerate() {
        match argument.into_string() {
            Ok(text) => texts.push(text),
            Err(_) => {
                return write_failure(
                    &CommandFailure::Unable(wording::not_text(position.saturating_add(1))),
                    errors,
                    format,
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
            let format = failure_format(arguments);
            let code = write_failure(&failure, errors, format);
            if let Some(why) = host
                .unstopped()
                .filter(|why| !matches!(why, StopError::Service(_)))
            {
                write_failure(
                    &CommandFailure::Unable(wording::stop_error(&why)),
                    errors,
                    format,
                );
            }
            code
        }
    }
}

fn failure_format<Argument>(arguments: &[Argument]) -> Format
where
    Argument: AsRef<OsStr>,
{
    if arguments
        .iter()
        .any(|argument| argument.as_ref() == JSON_FLAG)
    {
        Format::Json
    } else {
        Format::Text
    }
}

fn write_failure(failure: &CommandFailure, errors: &mut dyn Write, format: Format) -> u8 {
    match format {
        Format::Json => {
            drop(writeln!(errors, "{}", failure.json()));
        }
        Format::Text => {
            if let Some(message) = failure.message() {
                drop(writeln!(errors, "{message}"));
            }
        }
    }
    failure.exit_code()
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
            CommandFailure::Usage(wording::with_usage(&problem, command.text.usage))
        }
        CommandFailure::Unable(_)
        | CommandFailure::ServiceStopped(_)
        | CommandFailure::NotebookProblem(_)
        | CommandFailure::Late(_)
        | CommandFailure::Ambiguous(_)
        | CommandFailure::Interrupted
        | CommandFailure::Reported(_) => failure,
    })
}

pub(crate) fn commands() -> impl Iterator<Item = &'static Subcommand> {
    GROUPS.iter().flat_map(|group| group.iter())
}

fn find(name: &str) -> Result<&'static Subcommand, CommandFailure> {
    commands()
        .find(|command| command.name == name)
        .ok_or_else(|| CommandFailure::Usage(wording::unknown_command(name, &listing())))
}

fn listing() -> String {
    let width = commands()
        .map(|command| command.text.usage.len())
        .fold(0, usize::max);
    let lines: Vec<String> = commands()
        .map(|command| format!("  {:width$}  {}", command.text.usage, command.text.summary))
        .collect();
    format!("{}\n{}", wording::COMMANDS_HEADING, lines.join("\n"))
}

fn help(
    arguments: &[String],
    output: &mut dyn Write,
    _host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let (format, remaining_arguments) = chosen_format(arguments)?;
    if let Some((name, rest)) = positional(&remaining_arguments) {
        options(rest, wording::JSON_ONLY)?;
        let command = find(name)?;
        print(
            output,
            format,
            || {
                format!(
                    "{}\n",
                    wording::command_help(
                        command.text.usage,
                        command.text.summary,
                        command.text.options,
                        command.text.examples,
                    )
                )
            },
            || command_json(command),
        )
    } else {
        options(&remaining_arguments, wording::JSON_ONLY)?;
        print(
            output,
            format,
            || format!("{}\n", listing()),
            || {
                Json::Object(vec![(
                    "commands",
                    Json::list(commands(), |command| Json::Object(summary_members(command))),
                )])
            },
        )
    }
}

fn summary_members(command: &Subcommand) -> Vec<(&'static str, Json)> {
    vec![
        ("name", Json::text(command.name)),
        ("usage", Json::text(command.text.usage)),
        ("summary", Json::text(command.text.summary)),
    ]
}

fn command_json(command: &Subcommand) -> Json {
    let mut members = summary_members(command);
    members.push((
        "options",
        Json::list(command.text.options, |option| {
            Json::Object(vec![
                ("option", Json::text(option.flag)),
                ("takes", Json::optional(option.takes, Json::text)),
                ("default", Json::optional(option.default, Json::text)),
                ("does", Json::text(option.does)),
            ])
        }),
    ));
    members.push((
        "examples",
        Json::list(command.text.examples, |example| Json::text(*example)),
    ));
    Json::Object(members)
}

fn about(
    arguments: &[String],
    output: &mut dyn Write,
    _host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let (format, remaining_arguments) = chosen_format(arguments)?;
    options(&remaining_arguments, wording::JSON_ONLY)?;
    let version = env!("CARGO_PKG_VERSION");
    print(
        output,
        format,
        || format!("{}\n", wording::about(version, &wording::credits())),
        || {
            Json::Object(vec![
                ("version", Json::text(version)),
                ("copyright", Json::text(wording::COPYRIGHT)),
                ("license", Json::text(env!("CARGO_PKG_LICENSE"))),
                ("license_url", Json::text(wording::LICENSE_ADDRESS)),
                (
                    "credits",
                    Json::list(credits(), |(owner, credit)| {
                        Json::Object(vec![
                            ("owner", Json::text(owner)),
                            ("credit", Json::text(credit.trim_end())),
                        ])
                    }),
                ),
            ])
        },
    )
}
