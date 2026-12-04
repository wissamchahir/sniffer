use std::collections::BTreeSet;
use std::io::Write;

use sniffer_engine::storage::{AddressList, AddressListFailure, Counts, Edit, ListName};

use super::target::resolve;
use super::{open_to_read, save};
use crate::command::{
    ADD_FLAG, CHECK_FLAG, CommandFailure, FROM_FLAG, Format, Host, PEER_FLAG, REMOVE_FLAG,
    chosen_format, options, print, with_storage,
};
use crate::json::Json;
use crate::wording;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Run {
    Check,
    Add,
}

pub(super) fn list(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let (format, remaining_arguments) = chosen_format(arguments)?;
    let options = options(&remaining_arguments, wording::LIST_COMMAND.options)?;
    let run = if options.is_given(CHECK_FLAG) {
        Run::Check
    } else {
        Run::Add
    };
    if options.get(ADD_FLAG).is_some() && options.get(REMOVE_FLAG).is_some() {
        return Err(CommandFailure::Usage(wording::add_and_remove()));
    }
    if let Some(path) = options.get(FROM_FLAG) {
        let Some(list) = options.get(ADD_FLAG) else {
            return Err(CommandFailure::Usage(wording::from_without_add()));
        };
        if options.get(PEER_FLAG).is_some() {
            return Err(CommandFailure::Usage(wording::from_with_peer()));
        }
        let list_name = list_name(list)?;
        return add_from(path, &list_name, run, output, format, host);
    }
    if run == Run::Check {
        return Err(CommandFailure::Usage(wording::check_without_from()));
    }
    let peer = resolve(&options, host)?;
    let (list, is_add) = match (options.get(ADD_FLAG), options.get(REMOVE_FLAG)) {
        (Some(list), None) => (list, true),
        (None, Some(list)) => (list, false),
        _ => {
            return Err(CommandFailure::Usage(wording::neither_add_nor_remove()));
        }
    };
    let list_name = list_name(list)?;
    let json = Json::Object(vec![
        ("peer", Json::address(peer)),
        ("list", Json::text(list)),
        ("is_listed", Json::Flag(is_add)),
    ]);
    let (edit, done) = if is_add {
        (
            Edit::AddToList {
                list: list_name,
                peers: BTreeSet::from([peer]),
            },
            wording::added(peer, list),
        )
    } else {
        (
            Edit::RemoveFromList {
                list: list_name,
                peers: BTreeSet::from([peer]),
            },
            wording::removed(peer, list),
        )
    };
    save(host, edit, output, format, &done, json)
}

fn list_name(list: &str) -> Result<ListName, CommandFailure> {
    ListName::parse(list).map_err(|error| CommandFailure::Unable(wording::edit_error(&error)))
}

fn add_from(
    path: &str,
    list: &ListName,
    run: Run,
    output: &mut dyn Write,
    format: Format,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let file = open_to_read(path)?;
    let addresses = match run {
        Run::Check => AddressList::check(file),
        Run::Add => AddressList::read(file),
    }
    .map_err(|refusal| CommandFailure::Unable(wording::address_list_refused(path, &refusal)))?;
    let counts = with_storage(host, |storage| {
        match run {
            Run::Check if !addresses.refused_lines().is_empty() => Ok(Counts::default()),
            Run::Check => storage.check_add_to_list(list, &addresses),
            Run::Add => storage.add_to_list(list.clone(), addresses.clone()),
        }
        .map_err(CommandFailure::from)
    })?;
    print(
        output,
        format,
        || {
            format!(
                "{}\n",
                wording::added_from(list.text(), &counts, run == Run::Check)
            )
        },
        || {
            Json::Object(vec![
                ("list", Json::text(list.text())),
                ("is_check", Json::Flag(run == Run::Check)),
                ("added", Json::count(counts.added)),
                ("kept", Json::count(counts.kept)),
                ("replaced", Json::count(counts.replaced)),
                (
                    "refused_lines",
                    Json::list(addresses.refused_lines(), |&number| Json::count(number)),
                ),
            ])
        },
    )?;
    if !addresses.refused_lines().is_empty() {
        let lines: Vec<String> = addresses
            .refused_lines()
            .iter()
            .map(|&number| {
                wording::address_list_refused(path, &AddressListFailure::Line { number })
            })
            .collect();
        return Err(CommandFailure::Unable(lines.join("\n")));
    }
    Ok(())
}
