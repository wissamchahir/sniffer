mod choose;
mod history;
mod list;
mod notebook;
mod notes;
mod render;
mod target;

use std::io::Write;
use std::net::IpAddr;

use sniffer_engine::hiding::Rule;
use sniffer_engine::sniffer::{Sniffer, StorageOnly};
use sniffer_engine::storage::{Edit, PeerHistory, Problem, Query};

use self::choose::choose;
use self::history::{history, peer};
use self::list::list;
use self::notebook::{export, import};
use self::notes::{label, note};
use crate::command::{
    CommandFailure, Format, Host, Options, PEER_FLAG, Subcommand, print, with_storage,
};
use crate::json::Json;
use crate::wording;

impl From<Problem> for CommandFailure {
    fn from(problem: Problem) -> Self {
        Self::Unable(wording::storage_problem(&problem))
    }
}

pub(crate) const COMMANDS: &[Subcommand] = &[
    Subcommand {
        name: "label",
        text: wording::LABEL_COMMAND,
        run: label,
    },
    Subcommand {
        name: "note",
        text: wording::NOTE_COMMAND,
        run: note,
    },
    Subcommand {
        name: "list",
        text: wording::LIST_COMMAND,
        run: list,
    },
    Subcommand {
        name: "choose",
        text: wording::CHOOSE_COMMAND,
        run: choose,
    },
    Subcommand {
        name: "peer",
        text: wording::PEER_COMMAND,
        run: peer,
    },
    Subcommand {
        name: "history",
        text: wording::HISTORY_COMMAND,
        run: history,
    },
    Subcommand {
        name: "export",
        text: wording::EXPORT_COMMAND,
        run: export,
    },
    Subcommand {
        name: "import",
        text: wording::IMPORT_COMMAND,
        run: import,
    },
];

pub(crate) fn rules(sniffer: &Sniffer) -> Result<Vec<Rule>, CommandFailure> {
    sniffer.rules().map_err(CommandFailure::from)
}

pub(crate) fn address(options: &Options<'_>) -> Result<IpAddr, CommandFailure> {
    let given = options
        .get(PEER_FLAG)
        .ok_or_else(|| CommandFailure::Usage(wording::no_peer()))?;
    given
        .parse()
        .map_err(|_| CommandFailure::Usage(wording::not_an_address(given)))
}

pub(super) fn save(
    host: &Host<'_>,
    edit: Edit,
    output: &mut dyn Write,
    format: Format,
    done: &str,
    json: Json,
) -> Result<(), CommandFailure> {
    with_storage(host, |storage| {
        storage.edit(edit)?;
        print(output, format, || format!("{done}\n"), || json)
    })
}

pub(crate) fn histories(
    storage: &StorageOnly,
    query: Query,
) -> Result<Vec<PeerHistory>, CommandFailure> {
    storage.history(query).map_err(CommandFailure::from)
}

#[cfg(test)]
mod tests;
