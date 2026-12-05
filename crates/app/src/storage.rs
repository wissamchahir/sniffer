mod choose;
mod history;
mod list;
mod notebook;
mod notes;
mod render;
mod target;

#[cfg(test)]
mod tests;

use std::fs::File;
use std::io::Write;
use std::net::IpAddr;

use sniffer_engine::storage::{Edit, Problem};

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

impl From<Problem> for CommandFailure {
    fn from(problem: Problem) -> Self {
        Self::Unable(wording::storage_problem(&problem))
    }
}

pub(crate) fn address(options: &Options<'_>) -> Result<IpAddr, CommandFailure> {
    options
        .parsed(PEER_FLAG, wording::not_an_address)?
        .ok_or_else(|| CommandFailure::Usage(wording::no_peer()))
}

fn open_to_read(path: &str) -> Result<File, CommandFailure> {
    File::open(path).map_err(|error| CommandFailure::Unable(wording::read_failure(path, error)))
}

pub(super) fn save(
    host: &Host<'_>,
    edit: Edit,
    output: &mut dyn Write,
    format: Format,
    done: impl FnOnce() -> String,
    json: Json,
) -> Result<(), CommandFailure> {
    with_storage(host, |storage| {
        storage.edit(edit)?;
        print(output, format, || format!("{}\n", done()), || json)
    })
}
