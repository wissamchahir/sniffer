mod adapters;
pub(crate) mod follow;
mod screen;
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
        text: wording::ADAPTERS_COMMAND,
        run: adapters,
    },
    Subcommand {
        name: "status",
        text: wording::STATUS_COMMAND,
        run: status,
    },
    Subcommand {
        name: "watch",
        text: wording::WATCH_COMMAND,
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
