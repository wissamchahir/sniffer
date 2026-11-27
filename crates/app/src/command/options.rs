use std::net::IpAddr;
use std::str::FromStr;
use std::time::{Duration, Instant};

use sniffer_engine::adapter::Choice;
use sniffer_engine::processes::ProcessName;
use sniffer_engine::sniffer::Sniffer;

use super::{ADAPTER_FLAG, CommandFailure, CommandOption, FLAG_PREFIX, FOR_FLAG, PROCESS_FLAG};
use crate::wording;

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Options<'given> {
    values: Vec<(&'given str, &'given str)>,
    switches: Vec<&'given str>,
}

impl<'given> Options<'given> {
    pub(crate) fn get(&self, name: &str) -> Option<&'given str> {
        self.values
            .iter()
            .find(|(given, _)| *given == name)
            .map(|(_, argument)| *argument)
    }

    pub(crate) fn parsed<T>(
        &self,
        name: &str,
        refused: fn(&str) -> String,
    ) -> Result<Option<T>, CommandFailure>
    where
        T: FromStr,
    {
        self.get(name)
            .map(|given| {
                given
                    .parse()
                    .ok()
                    .ok_or_else(|| CommandFailure::Usage(refused(given)))
            })
            .transpose()
    }

    pub(crate) fn is_given(&self, switch: &str) -> bool {
        self.switches.contains(&switch)
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = (&'given str, &'given str)> + '_ {
        self.values.iter().copied()
    }
}

pub(crate) fn address_argument(given: &str) -> Result<IpAddr, CommandFailure> {
    given
        .parse()
        .ok()
        .ok_or_else(|| CommandFailure::Usage(wording::not_an_ip_address(given)))
}

pub(crate) fn positional(arguments: &[String]) -> Option<(&str, &[String])> {
    let (first, rest) = arguments.split_first()?;
    (!first.starts_with(FLAG_PREFIX)).then_some((first.as_str(), rest))
}

pub(crate) fn options<'given>(
    arguments: &'given [String],
    table: &[CommandOption],
) -> Result<Options<'given>, CommandFailure> {
    read(arguments, table, &mut |word| {
        Err(CommandFailure::Usage(wording::unknown_option(word)))
    })
}

pub(crate) fn options_and_one_word<'given>(
    arguments: &'given [String],
    table: &[CommandOption],
    more_than_one: &str,
) -> Result<(Options<'given>, Option<&'given str>), CommandFailure> {
    let mut found = None;
    let given = read(arguments, table, &mut |word| {
        if found.replace(word).is_some() {
            return Err(CommandFailure::Usage(more_than_one.to_owned()));
        }
        Ok(())
    })?;
    Ok((given, found))
}

fn read<'given>(
    arguments: &'given [String],
    table: &[CommandOption],
    word: &mut dyn FnMut(&'given str) -> Result<(), CommandFailure>,
) -> Result<Options<'given>, CommandFailure> {
    let mut given = Options {
        values: Vec::new(),
        switches: Vec::new(),
    };
    let mut rest = arguments.iter().map(String::as_str);
    while let Some(name) = rest.next() {
        let Some(option) = table.iter().find(|option| option.flag == name) else {
            if name.starts_with(FLAG_PREFIX) {
                return Err(CommandFailure::Usage(wording::unknown_option(name)));
            }
            word(name)?;
            continue;
        };
        if option.takes.is_none() {
            if given.is_given(name) {
                return Err(CommandFailure::Usage(wording::given_twice(name)));
            }
            given.switches.push(name);
            continue;
        }
        let argument = rest
            .next()
            .filter(|argument| !argument.starts_with(FLAG_PREFIX))
            .ok_or_else(|| CommandFailure::Usage(wording::no_value(name)))?;
        if given.get(name).is_some() {
            return Err(CommandFailure::Usage(wording::given_twice(name)));
        }
        given.values.push((name, argument));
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
                .ok()
                .ok_or_else(|| CommandFailure::Usage(wording::not_whole_seconds(seconds)))?;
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

pub(crate) fn chosen_adapter(sniffer: &Sniffer, asked: Option<Choice>) -> Choice {
    match asked {
        Some(choice) => {
            let _ignored = sniffer.choose(choice.clone());
            choice
        }
        None => sniffer.choice(),
    }
}
