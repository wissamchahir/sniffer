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
use sniffer_engine::storage::{Edit, PeerHistory, Query};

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
        usage: wording::LABEL_USAGE,
        summary: wording::LABEL_SUMMARY,
        options: wording::LABEL_OPTIONS,
        examples: wording::LABEL_EXAMPLES,
        run: label,
    },
    Subcommand {
        name: "note",
        usage: wording::NOTE_USAGE,
        summary: wording::NOTE_SUMMARY,
        options: wording::NOTE_OPTIONS,
        examples: wording::NOTE_EXAMPLES,
        run: note,
    },
    Subcommand {
        name: "list",
        usage: wording::LIST_USAGE,
        summary: wording::LIST_SUMMARY,
        options: wording::LIST_OPTIONS,
        examples: wording::LIST_EXAMPLES,
        run: list,
    },
    Subcommand {
        name: "choose",
        usage: wording::CHOOSE_USAGE,
        summary: wording::CHOOSE_SUMMARY,
        options: wording::CHOOSE_OPTIONS,
        examples: wording::CHOOSE_EXAMPLES,
        run: choose,
    },
    Subcommand {
        name: "peer",
        usage: wording::PEER_USAGE,
        summary: wording::PEER_SUMMARY,
        options: wording::PEER_OPTIONS,
        examples: wording::PEER_EXAMPLES,
        run: peer,
    },
    Subcommand {
        name: "history",
        usage: wording::HISTORY_USAGE,
        summary: wording::HISTORY_SUMMARY,
        options: wording::JSON_ONLY,
        examples: wording::HISTORY_EXAMPLES,
        run: history,
    },
    Subcommand {
        name: "export",
        usage: wording::EXPORT_USAGE,
        summary: wording::EXPORT_SUMMARY,
        options: wording::JSON_ONLY,
        examples: wording::EXPORT_EXAMPLES,
        run: export,
    },
    Subcommand {
        name: "import",
        usage: wording::IMPORT_USAGE,
        summary: wording::IMPORT_SUMMARY,
        options: wording::IMPORT_OPTIONS,
        examples: wording::IMPORT_EXAMPLES,
        run: import,
    },
];

pub(crate) fn rules(sniffer: &Sniffer) -> Result<Vec<Rule>, CommandFailure> {
    sniffer
        .rules()
        .map_err(|problem| CommandFailure::Unable(wording::storage_problem(&problem)))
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
        storage
            .edit(edit)
            .map_err(|problem| CommandFailure::Unable(wording::storage_problem(&problem)))?;
        print(output, format, || format!("{done}\n"), || json)
    })
}

pub(crate) fn histories(
    storage: &StorageOnly,
    query: Query,
) -> Result<Vec<PeerHistory>, CommandFailure> {
    storage
        .history(query)
        .map_err(|problem| CommandFailure::Unable(wording::storage_problem(&problem)))
}

#[cfg(test)]
mod tests;
