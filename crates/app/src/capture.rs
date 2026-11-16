mod adapters;
pub(crate) mod follow;
mod status;
mod watch;

use sniffer_engine::sniffer::Sniffer;

use self::adapters::adapters;
use self::status::status;
use self::watch::watch;
use crate::command::{CommandFailure, Subcommand};
use crate::wording;

pub(crate) const COMMANDS: &[Subcommand] = &[
    Subcommand {
        name: "adapters",
        usage: wording::ADAPTERS_USAGE,
        summary: wording::ADAPTERS_SUMMARY,
        options: wording::NO_OPTIONS,
        examples: wording::ADAPTERS_EXAMPLES,
        run: adapters,
    },
    Subcommand {
        name: "status",
        usage: wording::STATUS_USAGE,
        summary: wording::STATUS_SUMMARY,
        options: wording::STATUS_OPTIONS,
        examples: wording::STATUS_EXAMPLES,
        run: status,
    },
    Subcommand {
        name: "watch",
        usage: wording::WATCH_USAGE,
        summary: wording::WATCH_SUMMARY,
        options: wording::WATCH_OPTIONS,
        examples: wording::WATCH_EXAMPLES,
        run: watch,
    },
];

pub(crate) fn stopped(sniffer: &Sniffer) -> Result<(), CommandFailure> {
    match sniffer.died() {
        Some(stopped) => Err(CommandFailure::Unable(wording::stopped_text(&stopped))),
        None => Ok(()),
    }
}

#[cfg(test)]
pub(crate) mod tests;
