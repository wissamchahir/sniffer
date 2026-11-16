mod render;

use std::fs::File;
use std::io::Write;
use std::net::IpAddr;

use sniffer_engine::adapter::Choice;
use sniffer_engine::hiding::Rule;
use sniffer_engine::mirroring::Mirroring;
use sniffer_engine::sniffer::{Need, Sniffer, StorageOnly};
use sniffer_engine::storage::{
    AddressList, AddressListFailure, Edit, ListName, NonEmptyText, NotebookFile, PeerHistory,
    Query, has_words,
};
use sniffer_engine::watching::DeviceChoice;

use crate::command::{
    ADAPTER_FLAG, ADD_FLAG, CHECK_FLAG, CommandFailure, CommandOption, DEVICE_FLAG, FLAG_PREFIX,
    FROM_FLAG, Host, MIRROR_FLAG, Options, PEER_FLAG, REMOVE_FLAG, REPLACE_FLAG, Subcommand,
    TEXT_FLAG, flags, options, positional, unwritable, with_engine, with_storage,
};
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
        options: wording::NO_OPTIONS,
        examples: wording::HISTORY_EXAMPLES,
        run: history,
    },
    Subcommand {
        name: "export",
        usage: wording::EXPORT_USAGE,
        summary: wording::EXPORT_SUMMARY,
        options: wording::NO_OPTIONS,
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

fn save(
    host: &Host<'_>,
    edit: Edit,
    output: &mut dyn Write,
    done: &str,
) -> Result<(), CommandFailure> {
    with_storage(host, |storage| {
        storage
            .edit(edit)
            .map_err(|problem| CommandFailure::Unable(wording::storage_problem(&problem)))?;
        writeln!(output, "{done}").map_err(|error| unwritable(&error))
    })
}

fn text_of(options: &Options<'_>) -> Option<NonEmptyText> {
    NonEmptyText::parse(options.get(TEXT_FLAG)?)
}

#[derive(Clone, Copy)]
enum TextKind {
    Label,
    Note,
}

impl TextKind {
    fn edit(self, peer: IpAddr, text: Option<NonEmptyText>) -> Edit {
        match self {
            Self::Label => Edit::Label { peer, text },
            Self::Note => Edit::Note { peer, text },
        }
    }

    fn options(self) -> &'static [CommandOption] {
        match self {
            Self::Label => wording::LABEL_OPTIONS,
            Self::Note => wording::NOTE_OPTIONS,
        }
    }

    fn done(self, peer: IpAddr, text: Option<&str>) -> String {
        match self {
            Self::Label => wording::label_saved(peer, text),
            Self::Note => wording::note_saved(peer, text),
        }
    }
}

fn text(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
    kind: TextKind,
) -> Result<(), CommandFailure> {
    let options = options(arguments, &flags(kind.options()))?;
    let peer = address(&options)?;
    let text = text_of(&options);
    let done = kind.done(peer, text.as_ref().map(NonEmptyText::text));
    save(host, kind.edit(peer, text), output, &done)
}

fn label(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    text(arguments, output, host, TextKind::Label)
}

fn note(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    text(arguments, output, host, TextKind::Note)
}

fn list(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let mut rest = Vec::with_capacity(arguments.len());
    let mut is_check = false;
    for argument in arguments {
        if argument == CHECK_FLAG {
            if is_check {
                return Err(CommandFailure::Usage(wording::check_twice()));
            }
            is_check = true;
        } else {
            rest.push(argument.clone());
        }
    }
    let options = options(&rest, &flags(wording::LIST_OPTIONS))?;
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
        return add_from(path, list, is_check, output, host);
    }
    if is_check {
        return Err(CommandFailure::Usage(wording::check_without_from()));
    }
    let peer = address(&options)?;
    let (list, is_add) = match (options.get(ADD_FLAG), options.get(REMOVE_FLAG)) {
        (Some(list), None) => (list, true),
        (None, Some(list)) => (list, false),
        _ => {
            return Err(CommandFailure::Usage(wording::neither_add_nor_remove()));
        }
    };
    let (edit, done) = if is_add {
        (
            Edit::AddToList {
                list: list.to_owned(),
                peer,
            },
            wording::added(peer, list),
        )
    } else {
        (
            Edit::RemoveFromList {
                list: list.to_owned(),
                peer,
            },
            wording::removed(peer, list),
        )
    };
    save(host, edit, output, &done)
}

fn add_from(
    path: &str,
    list: &str,
    is_check: bool,
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let list = ListName::parse(list)
        .map_err(|error| CommandFailure::Unable(wording::edit_error(&error)))?;
    let file = File::open(path)
        .map_err(|error| CommandFailure::Unable(wording::read_failure(path, error)))?;
    let addresses = if is_check {
        AddressList::check(file)
    } else {
        AddressList::read(file)
    }
    .map_err(|refusal| CommandFailure::Unable(wording::address_list_refused(path, &refusal)))?;
    let counts = with_storage(host, |storage| {
        if is_check {
            storage.check_add_to_list(&list, &addresses)
        } else {
            storage.add_to_list(list.clone(), addresses.clone())
        }
        .map_err(|problem| CommandFailure::Unable(wording::storage_problem(&problem)))
    })?;
    writeln!(output, "{}", wording::added_from(list.text(), &counts))
        .map_err(|error| unwritable(&error))?;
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

fn export(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let (path, rest) = positional(arguments)
        .ok_or_else(|| CommandFailure::Usage(wording::NO_EXPORT_FILE.to_owned()))?;
    options(rest, &[])?;
    let export = with_storage(host, |storage| {
        storage
            .export()
            .map_err(|failure| CommandFailure::Unable(wording::export_failure(path, &failure)))
    })?;
    let mut file = (host.create)(path)
        .map_err(|error| CommandFailure::Unable(wording::create_failure(path, error)))?;
    file.write_all(export.text().as_bytes())
        .map_err(|error| CommandFailure::Unable(wording::write_failure(path, error)))?;
    file.flush()
        .map_err(|error| CommandFailure::Unable(wording::write_failure(path, error)))?;
    writeln!(output, "{}", wording::exported(path, export.contents()))
        .map_err(|error| unwritable(&error))
}

fn import(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let mut path = None;
    let mut is_replace = false;
    let mut is_check = false;
    for argument in arguments {
        match argument.as_str() {
            REPLACE_FLAG if !is_replace => is_replace = true,
            REPLACE_FLAG => {
                return Err(CommandFailure::Usage(wording::replace_twice()));
            }
            CHECK_FLAG if !is_check => is_check = true,
            CHECK_FLAG => {
                return Err(CommandFailure::Usage(wording::check_twice()));
            }
            given if given.starts_with(FLAG_PREFIX) => {
                return Err(CommandFailure::Usage(wording::unknown_option(given)));
            }
            given => match path {
                None => path = Some(given),
                Some(_) => {
                    return Err(CommandFailure::Usage(
                        wording::MORE_THAN_ONE_IMPORT_FILE.to_owned(),
                    ));
                }
            },
        }
    }
    let path = path.ok_or_else(|| CommandFailure::Usage(wording::NO_IMPORT_FILE.to_owned()))?;
    let file = File::open(path)
        .map_err(|error| CommandFailure::Unable(wording::read_failure(path, error)))?;
    let notebook = NotebookFile::read_limited(file)
        .map_err(|refusal| CommandFailure::Unable(wording::notebook_refused(path, &refusal)))?;
    let report = with_storage(host, |storage| {
        if is_check {
            storage.check_import(&notebook, is_replace)
        } else {
            storage.import(notebook, is_replace)
        }
        .map_err(|problem| CommandFailure::Unable(wording::storage_problem(&problem)))
    })?;
    writeln!(output, "{}", wording::imported(&report)).map_err(|error| unwritable(&error))
}

fn choose(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let options = options(arguments, &flags(wording::CHOOSE_OPTIONS))?;
    let adapter = options
        .get(ADAPTER_FLAG)
        .filter(|given| has_words(given))
        .map(Choice::parse);
    let device = match options.get(DEVICE_FLAG).filter(|given| has_words(given)) {
        Some(given) => Some(
            DeviceChoice::parse(given)
                .ok_or_else(|| CommandFailure::Usage(wording::not_a_hardware_address(given)))?,
        ),
        None => None,
    };
    let mirroring = match options.get(MIRROR_FLAG).filter(|given| has_words(given)) {
        Some(given) => Some(
            Mirroring::parse(given)
                .ok_or_else(|| CommandFailure::Usage(wording::not_on_or_off(MIRROR_FLAG, given)))?,
        ),
        None => None,
    };
    if adapter.is_none() && device.is_none() && mirroring.is_none() {
        return Err(CommandFailure::Usage(wording::no_choice()));
    }
    let mut done = Vec::new();
    if let Some(choice) = &adapter {
        done.push(wording::adapter_chosen(choice));
    }
    if let Some(choice) = device {
        done.push(wording::device_chosen(choice));
    }
    if let Some(choice) = mirroring {
        done.push(wording::mirroring_chosen(choice));
    }
    with_storage(host, |storage| {
        if let Some(choice) = adapter {
            storage
                .edit(Edit::Choose(choice))
                .map_err(|problem| CommandFailure::Unable(wording::storage_problem(&problem)))?;
        }
        if let Some(choice) = device {
            storage
                .edit(Edit::ChooseDevice(choice))
                .map_err(|problem| CommandFailure::Unable(wording::storage_problem(&problem)))?;
        }
        if let Some(choice) = mirroring {
            storage
                .edit(Edit::ChooseMirroring(choice))
                .map_err(|problem| CommandFailure::Unable(wording::storage_problem(&problem)))?;
        }
        for line in done {
            writeln!(output, "{line}").map_err(|error| unwritable(&error))?;
        }
        Ok(())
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

fn peer(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let options = options(arguments, &flags(wording::PEER_OPTIONS))?;
    let peer = address(&options)?;
    let text = with_engine(host, |sniffer| {
        let notes = sniffer
            .notes(peer)
            .map_err(|problem| CommandFailure::Unable(wording::storage_problem(&problem)))?;
        let found = sniffer
            .history(Query::Peer(peer))
            .map_err(|problem| CommandFailure::Unable(wording::storage_problem(&problem)))?
            .pop();
        crate::waiting::ready(sniffer, host, &[Need::Lists, Need::Addresses(vec![peer])])?;
        let sightings = sniffer.sightings_of(&[peer]);
        let peer_time = sniffer.local_time(peer);
        let details = sightings
            .rows
            .first()
            .map_or_default(|row| crate::sightings::peer_details(row, peer_time.as_ref()));
        Ok(render::peer(peer, &notes, found, &details))
    })?;
    writeln!(output, "{text}").map_err(|error| unwritable(&error))
}

fn history(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    options(arguments, &[])?;
    let text = with_storage(host, |storage| {
        let found = histories(storage, Query::Everyone)?;
        Ok(render::history(&found))
    })?;
    writeln!(output, "{text}").map_err(|error| unwritable(&error))
}

#[cfg(test)]
mod tests;
