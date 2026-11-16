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
mod tests {
    use std::io::{self, ErrorKind, Write};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, SystemTime};

    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    use sniffer_engine::capture::CaptureEvent;
    use sniffer_engine::datagram::{Datagram, Direction};
    use sniffer_engine::hiding::RuleId;

    use sniffer_engine::sniffer::{Parts, Sniffer};

    use sniffer_engine::test_support::{Scratch, WI_FI_ID};

    use crate::capture::tests::{Opening, TestCapture, wi_fi};
    use crate::command::tests::{Outcome, run_creating};
    use crate::command::{CommandFailure, PEER_FLAG, options, with_engine};
    use crate::storage::address;
    use crate::wording;

    fn run(scratch: &Scratch, arguments: &[&str]) -> Outcome {
        run_on(scratch, arguments, Vec::new())
    }

    fn parts_of(scratch: &Scratch) -> impl Fn() -> Parts + Send + 'static {
        let folders = scratch.folders();
        move || {
            crate::test_support::stepped()
                .watching(sniffer_engine::network::ScriptedNetwork::offline())
                .capturing(TestCapture::with(
                    vec![wi_fi()],
                    Opening::Delivers(Vec::new()),
                ))
                .with_folders(Ok(folders.clone()))
                .parts()
        }
    }

    fn run_on(scratch: &Scratch, arguments: &[&str], events: Vec<CaptureEvent>) -> Outcome {
        let folders = scratch.folders();
        run_creating(
            arguments,
            move || {
                crate::test_support::stepped()
                    .watching(sniffer_engine::network::ScriptedNetwork::offline())
                    .capturing(TestCapture::with(
                        vec![wi_fi()],
                        Opening::Delivers(events.clone()),
                    ))
                    .with_folders(Ok(folders.clone()))
                    .parts()
            },
            "",
            crate::recording::create,
        )
    }

    fn said(outcome: &Outcome) -> (u8, &str, &str) {
        (
            outcome.code,
            outcome.output.as_str(),
            outcome.errors.as_str(),
        )
    }

    fn assert_peer(outcome: &Outcome, address: &str, lines: &[&str]) {
        assert_eq!(outcome.code, 0, "{}", outcome.errors);
        assert_eq!(outcome.errors, "");
        assert_eq!(outcome.output.lines().next(), Some(address));
        for line in lines {
            assert!(
                outcome.output.lines().any(|found| found == *line),
                "{line}\n{}",
                outcome.output
            );
        }
        assert!(
            outcome
                .output
                .lines()
                .any(|line| line.starts_with("IP type: Local, IANA, from IANA iana, ")),
            "{}",
            outcome.output
        );
    }

    const SONY: [u8; 6] = [0x28, 0x6f, 0xb9, 0x01, 0x02, 0x03];
    const PHONE: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];

    fn from_device(remote: &str, hardware: [u8; 6], direction: Direction) -> CaptureEvent {
        CaptureEvent::Datagram(Datagram {
            hardware: Some(hardware),
            local_hardware: Some(hardware),
            direction,
            bytes: 48,
            time: SystemTime::UNIX_EPOCH + Duration::from_secs(1_762_524_985),
            ..Datagram::sample(remote.parse().expect("an address"))
        })
    }

    fn watch_parts(
        scratch: &Scratch,
        events: Vec<CaptureEvent>,
    ) -> impl Fn() -> Parts + Send + 'static {
        let folders = scratch.folders();
        move || {
            crate::test_support::stepped()
                .watching(crate::lists::tests::served_network())
                .capturing(TestCapture::with(
                    vec![wi_fi()],
                    Opening::Delivers(events.clone()),
                ))
                .with_folders(Ok(folders.clone()))
                .parts()
        }
    }

    #[test]
    fn a_notebook_command_starts_only_the_storage_service() {
        let scratch = Scratch::new();
        let notebook = scratch.path().join("notebook.json");
        std::fs::write(
            &notebook,
            r#"{"format":"sniffer-notebook","version":1,"labels":{},"notes":{},"lists":{}}"#,
        )
        .expect("a notebook file");
        let notebook = notebook.to_str().expect("a text path").to_owned();
        let exported = scratch.path().join("exported.json");
        let exported = exported.to_str().expect("a text path").to_owned();
        let touched = Arc::new(AtomicBool::new(false));
        let is_touched = Arc::clone(&touched);
        let parts = move || {
            let mut computer = TestCapture::with(vec![wi_fi()], Opening::Panics);
            computer.touched = Arc::clone(&is_touched);
            crate::test_support::engine(computer).parts()
        };
        for arguments in [
            &["label", "--peer", "203.0.113.7", "--text", "Friend"][..],
            &["note", "--peer", "203.0.113.7", "--text", "Friend"],
            &["list", "--peer", "203.0.113.7", "--add", "Friends"],
            &["history"],
            &["export", &exported],
            &["import", &notebook],
        ] {
            let outcome = run_creating(arguments, parts.clone(), "", crate::recording::create);
            assert_eq!(outcome.code, 0, "{}{}", outcome.output, outcome.errors);
        }
        assert!(
            !touched.load(Ordering::Relaxed),
            "a notebook command started the capture service"
        );
    }

    #[test]
    fn saves_a_label_note_and_lists_that_peer_prints_after_a_restart() {
        let scratch = Scratch::new();
        assert_eq!(
            said(&run(
                &scratch,
                &["label", "--peer", "203.0.113.7", "--text", "Friend"]
            )),
            (0, "Saved 203.0.113.7's label, Friend.\n", "")
        );
        assert_eq!(
            said(&run(
                &scratch,
                &["note", "--peer", "203.0.113.7", "--text", "Plays evenings"]
            )),
            (0, "Saved 203.0.113.7's note.\n", "")
        );
        assert_eq!(
            said(&run(
                &scratch,
                &["list", "--peer", "203.0.113.7", "--add", "Friends"]
            )),
            (0, "Added 203.0.113.7 to Friends.\n", "")
        );
        assert_eq!(
            said(&run(
                &scratch,
                &["list", "--peer", "203.0.113.7", "--add", "Watch"]
            )),
            (0, "Added 203.0.113.7 to Watch.\n", "")
        );
        assert_eq!(
            said(&run(
                &scratch,
                &["list", "--peer", "203.0.113.7", "--remove", "Watch"]
            )),
            (0, "Took 203.0.113.7 off Watch.\n", "")
        );
        assert_peer(
            &run(&scratch, &["peer", "--peer", "203.0.113.7"]),
            "203.0.113.7",
            &[
                "Label: Friend",
                "Note: Plays evenings",
                "Lists: Friends",
                "Never seen.",
            ],
        );
        assert_eq!(
            said(&run(&scratch, &["label", "--peer", "203.0.113.7"])),
            (0, "Cleared 203.0.113.7's label.\n", "")
        );
        assert_eq!(
            said(&run(&scratch, &["note", "--peer", "203.0.113.7"])),
            (0, "Cleared 203.0.113.7's note.\n", "")
        );
        assert_eq!(
            said(&run(
                &scratch,
                &["list", "--peer", "203.0.113.7", "--remove", "Friends"]
            )),
            (0, "Took 203.0.113.7 off Friends.\n", "")
        );
        assert_peer(
            &run(&scratch, &["peer", "--peer", "203.0.113.7"]),
            "203.0.113.7",
            &["Label: none", "Note: none", "Lists: none", "Never seen."],
        );
    }

    #[test]
    fn exports_a_notebook_refuses_an_existing_file_and_reports_what_it_holds() {
        let scratch = Scratch::new();
        for arguments in [
            &["label", "--peer", "203.0.113.7", "--text", "Friend"][..],
            &["note", "--peer", "203.0.113.7", "--text", "Met"],
            &["list", "--peer", "203.0.113.7", "--add", "Friends"],
            &["list", "--peer", "2001:4860:4860::8888", "--add", "Watch"],
        ] {
            let outcome = run(&scratch, arguments);
            assert_eq!(outcome.code, 0, "{}{}", outcome.output, outcome.errors);
        }
        let path = scratch.path().join("notebook.json");
        let path = path.to_str().expect("a text path");
        assert_eq!(
            said(&run(&scratch, &["export", path])),
            (
                0,
                format!("Exported 1 label, 1 note and 2 list entries to {path}.\n").as_str(),
                ""
            )
        );
        assert!(std::path::Path::new(path).is_file());
        let existing = run(&scratch, &["export", path]);
        assert_eq!(existing.code, 1);
        assert_eq!(existing.output, "");
        assert!(
            existing
                .errors
                .starts_with(&format!("Sniffer couldn't create {path}: ")),
            "{}",
            existing.errors
        );
    }

    #[test]
    fn import_prints_added_kept_and_replaced_and_replace_wins() {
        let scratch = Scratch::new();
        for arguments in [
            &["label", "--peer", "203.0.113.7", "--text", "Own"][..],
            &["note", "--peer", "203.0.113.7", "--text", "Own note"],
            &["list", "--peer", "203.0.113.7", "--add", "Friends"],
        ] {
            assert_eq!(run(&scratch, arguments).code, 0);
        }
        let path = scratch.path().join("notebook.json");
        std::fs::write(
            &path,
            r#"{"format":"sniffer-notebook","version":1,"labels":{"203.0.113.7":"File","198.51.100.20":"New"},"notes":{"203.0.113.7":"File note"},"lists":{"203.0.113.7":["Friends","Watch"]}}"#,
        )
        .expect("a notebook file");
        let path = path.to_str().expect("a text path");
        assert_eq!(
            said(&run(&scratch, &["import", path])),
            (
                0,
                "Labels: 1 added, 1 kept, 0 replaced.\nNotes: 0 added, 1 kept, 0 replaced.\nList entries: 1 added, 1 kept, 0 replaced.\n",
                ""
            )
        );
        assert_peer(
            &run(&scratch, &["peer", "--peer", "203.0.113.7"]),
            "203.0.113.7",
            &[
                "Label: Own",
                "Note: Own note",
                "Lists: Friends, Watch",
                "Never seen.",
            ],
        );
        assert_peer(
            &run(&scratch, &["peer", "--peer", "198.51.100.20"]),
            "198.51.100.20",
            &["Label: New", "Note: none", "Lists: none", "Never seen."],
        );
        assert_eq!(
            said(&run(&scratch, &["import", path, "--replace"])),
            (
                0,
                "Labels: 0 added, 1 kept, 1 replaced.\nNotes: 0 added, 0 kept, 1 replaced.\nList entries: 0 added, 2 kept, 0 replaced.\n",
                ""
            )
        );
        assert_peer(
            &run(&scratch, &["peer", "--peer", "203.0.113.7"]),
            "203.0.113.7",
            &[
                "Label: File",
                "Note: File note",
                "Lists: Friends, Watch",
                "Never seen.",
            ],
        );
    }

    #[test]
    fn a_file_with_one_bad_entry_is_refused_and_changes_nothing() {
        let scratch = Scratch::new();
        let path = scratch.path().join("notebook.json");
        std::fs::write(
            &path,
            r#"{"format":"sniffer-notebook","version":1,"labels":{"198.51.100.20":"Good","203.0.113.7.8":"Bad"},"notes":{},"lists":{}}"#,
        )
        .expect("a notebook file");
        let path = path.to_str().expect("a text path");
        assert_eq!(
            said(&run(&scratch, &["import", path])),
            (
                1,
                "",
                format!(
                    "Sniffer couldn't read {path}: entry 203.0.113.7.8 isn't an IPv4 or IPv6 address\n"
                )
                .as_str()
            )
        );
        assert_peer(
            &run(&scratch, &["peer", "--peer", "198.51.100.20"]),
            "198.51.100.20",
            &["Label: none", "Note: none", "Lists: none", "Never seen."],
        );
    }

    #[test]
    fn a_refused_notebook_cannot_send_an_escape_sequence_to_the_terminal() {
        let scratch = Scratch::new();
        let path = scratch.path().join("notebook.json");
        for file in [
            r#"{"format":"sniffer-notebook","version":1,"labels":{"\u001b[2J\u001b]0;owned\u0007":"Bad"},"notes":{},"lists":{}}"#,
            r#"{"format":"\u001b[2J\u001b]0;owned\u0007","version":1,"labels":{},"notes":{},"lists":{}}"#,
            r#"{"format":"sniffer-notebook","version":"\u001b[2J","labels":{},"notes":{},"lists":{}}"#,
        ] {
            std::fs::write(&path, file).expect("a notebook file");
            let outcome = run(&scratch, &["import", path.to_str().expect("a text path")]);
            assert_eq!(outcome.code, 1);
            assert!(
                !outcome
                    .errors
                    .chars()
                    .any(|character| character == '\u{1b}' || character == '\u{7}'),
                "{:?}",
                outcome.errors
            );
        }
    }

    #[test]
    fn list_from_adds_every_address_and_names_a_bad_line() {
        let scratch = Scratch::new();
        let path = scratch.path().join("addresses.txt");
        std::fs::write(&path, "203.0.113.7\n\n2001:4860:4860::8888\r\n").expect("an address list");
        let path = path.to_str().expect("a text path");
        assert_eq!(
            said(&run(
                &scratch,
                &["list", "--add", "Friends", "--from", path]
            )),
            (0, "Added to Friends: 2 added, 0 kept, 0 replaced.\n", "")
        );
        assert_peer(
            &run(&scratch, &["peer", "--peer", "203.0.113.7"]),
            "203.0.113.7",
            &["Label: none", "Note: none", "Lists: Friends", "Never seen."],
        );
        assert_eq!(
            said(&run(&scratch, &["peer", "--peer", "2001:4860:4860::8888"])),
            (
                0,
                "2001:4860:4860::8888\nLabel: none\nNote: none\nLists: Friends\nNever seen.\n",
                ""
            )
        );
        std::fs::write(path, "198.51.100.20\nnot-an-address\n").expect("a bad list");
        assert_eq!(
            said(&run(&scratch, &["list", "--add", "Watch", "--from", path])),
            (
                1,
                "",
                format!("Sniffer couldn't read {path}: line 2 isn't an IPv4 or IPv6 address\n")
                    .as_str()
            )
        );
        assert_peer(
            &run(&scratch, &["peer", "--peer", "203.0.113.7"]),
            "203.0.113.7",
            &["Label: none", "Note: none", "Lists: Friends", "Never seen."],
        );
    }

    #[test]
    fn check_reports_what_import_and_list_from_would_do_and_refuses_a_bad_line_without_changing_the_notebook()
     {
        let scratch = Scratch::new();
        for arguments in [
            &["label", "--peer", "203.0.113.7", "--text", "Own"][..],
            &["note", "--peer", "203.0.113.7", "--text", "Own note"],
            &["list", "--peer", "203.0.113.7", "--add", "Friends"],
        ] {
            assert_eq!(run(&scratch, arguments).code, 0);
        }
        let notebook = scratch.path().join("notebook.json");
        std::fs::write(
            &notebook,
            r#"{"format":"sniffer-notebook","version":1,"labels":{"203.0.113.7":"File","198.51.100.20":"New"},"notes":{"203.0.113.7":"File note"},"lists":{"203.0.113.7":["Friends","Watch"]}}"#,
        )
        .expect("a notebook file");
        let notebook = notebook.to_str().expect("a text path");
        assert_eq!(
            said(&run(&scratch, &["import", notebook, "--check"])),
            (
                0,
                "Labels: 1 added, 1 kept, 0 replaced.\nNotes: 0 added, 1 kept, 0 replaced.\nList entries: 1 added, 1 kept, 0 replaced.\n",
                ""
            )
        );
        assert_eq!(
            said(&run(
                &scratch,
                &["import", notebook, "--replace", "--check"]
            )),
            (
                0,
                "Labels: 1 added, 0 kept, 1 replaced.\nNotes: 0 added, 0 kept, 1 replaced.\nList entries: 1 added, 1 kept, 0 replaced.\n",
                ""
            )
        );
        let addresses = scratch.path().join("addresses.txt");
        std::fs::write(&addresses, "203.0.113.7\n198.51.100.20\n").expect("an address list");
        let addresses = addresses.to_str().expect("a text path");
        assert_eq!(
            said(&run(
                &scratch,
                &["list", "--add", "Friends", "--from", addresses, "--check"]
            )),
            (0, "Added to Friends: 1 added, 1 kept, 0 replaced.\n", "")
        );
        std::fs::write(
            addresses,
            "203.0.113.7\nnot-an-address\n198.51.100.20\nstill-bad\n",
        )
        .expect("a list with bad lines");
        assert_eq!(
            said(&run(
                &scratch,
                &["list", "--add", "Friends", "--from", addresses, "--check"]
            )),
            (
                1,
                "Added to Friends: 1 added, 1 kept, 0 replaced.\n",
                format!(
                    "Sniffer couldn't read {addresses}: line 2 isn't an IPv4 or IPv6 address\n\
                     Sniffer couldn't read {addresses}: line 4 isn't an IPv4 or IPv6 address\n"
                )
                .as_str()
            )
        );
        assert_peer(
            &run(&scratch, &["peer", "--peer", "203.0.113.7"]),
            "203.0.113.7",
            &[
                "Label: Own",
                "Note: Own note",
                "Lists: Friends",
                "Never seen.",
            ],
        );
        assert_peer(
            &run(&scratch, &["peer", "--peer", "198.51.100.20"]),
            "198.51.100.20",
            &["Label: none", "Note: none", "Lists: none", "Never seen."],
        );
    }

    struct Unwritable;

    impl Write for Unwritable {
        fn write(&mut self, _bytes: &[u8]) -> io::Result<usize> {
            Err(io::Error::from(ErrorKind::PermissionDenied))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    struct Unflushed;

    impl Write for Unflushed {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::from(ErrorKind::PermissionDenied))
        }
    }

    #[expect(
        clippy::unnecessary_wraps,
        reason = "a command creates its file through a fallible function"
    )]
    fn unwritable(_path: &str) -> io::Result<Box<dyn Write + Send>> {
        Ok(Box::new(Unwritable))
    }

    #[expect(
        clippy::unnecessary_wraps,
        reason = "a command creates its file through a fallible function"
    )]
    fn unflushed(_path: &str) -> io::Result<Box<dyn Write + Send>> {
        Ok(Box::new(Unflushed))
    }

    type Creator = fn(&str) -> io::Result<Box<dyn Write + Send>>;

    #[test]
    fn says_why_an_export_file_cannot_be_written() {
        let scratch = Scratch::new();
        assert_eq!(Unwritable.flush().map_err(|error| error.kind()), Ok(()));
        let creators: [(Creator, &str); 2] = [(unwritable, "writes"), (unflushed, "flushes")];
        for (create, word) in creators {
            let outcome =
                run_creating(&["export", "notebook.json"], parts_of(&scratch), "", create);
            assert_eq!(outcome.code, 1, "{word}");
            assert_eq!(outcome.output, "");
            assert!(
                outcome
                    .errors
                    .starts_with("Sniffer couldn't write notebook.json: "),
                "{}",
                outcome.errors
            );
        }
    }

    #[test]
    fn refuses_a_missing_file_and_each_bad_command_line() {
        let scratch = Scratch::new();
        let missing = scratch.path().join("nowhere.json");
        let missing = missing.to_str().expect("a text path");
        let imported = run(&scratch, &["import", missing]);
        assert_eq!(imported.code, 1);
        assert!(
            imported
                .errors
                .starts_with(&format!("Sniffer couldn't read {missing}: ")),
            "{}",
            imported.errors
        );
        let missing = scratch.path().join("nowhere.txt");
        let missing = missing.to_str().expect("a text path");
        let listed = run(&scratch, &["list", "--add", "Friends", "--from", missing]);
        assert_eq!(listed.code, 1);
        assert!(
            listed
                .errors
                .starts_with(&format!("Sniffer couldn't read {missing}: ")),
            "{}",
            listed.errors
        );
        let addresses = scratch.path().join("addresses.txt");
        std::fs::write(&addresses, "203.0.113.7\n").expect("an address list");
        let addresses = addresses.to_str().expect("a text path");
        for (arguments, sentence) in [
            (&["import"][..], "Give the file to import."),
            (&["import", "a.json", "b.json"], "Give one file to import."),
            (
                &["import", "a.json", "--replace", "--replace"],
                "--replace is given twice.",
            ),
            (
                &["import", "a.json", "--check", "--check"],
                "--check is given twice.",
            ),
            (&["import", "a.json", "--nope"], "Unknown option --nope."),
            (&["export"], "Give the file to export to."),
            (&["list", "--from", addresses], "--from needs --add LIST."),
            (
                &[
                    "list",
                    "--peer",
                    "203.0.113.7",
                    "--add",
                    "Friends",
                    "--from",
                    addresses,
                ],
                "Give --from with --add, not --peer.",
            ),
            (
                &["list", "--peer", "203.0.113.7"],
                "Give --add or --remove.",
            ),
            (
                &[
                    "list",
                    "--peer",
                    "203.0.113.7",
                    "--add",
                    "Friends",
                    "--check",
                ],
                "--check needs --add LIST --from FILE.",
            ),
            (
                &[
                    "list", "--add", "Friends", "--from", addresses, "--check", "--check",
                ],
                "--check is given twice.",
            ),
        ] {
            let outcome = run(&scratch, arguments);
            assert_eq!(outcome.code, 2, "{}{}", outcome.output, outcome.errors);
            assert!(
                outcome.errors.starts_with(&format!("{sentence}\nUsage: ")),
                "{}",
                outcome.errors
            );
        }
        let empty = scratch.path().join("empty.txt");
        std::fs::write(&empty, "203.0.113.7\n").expect("an address list");
        let empty = empty.to_str().expect("a text path");
        assert_eq!(
            said(&run(&scratch, &["list", "--add", " ", "--from", empty])),
            (1, "", "A list needs a name.\n")
        );
    }

    #[test]
    fn refuses_a_list_name_before_it_reads_the_file() {
        let scratch = Scratch::new();
        let missing = scratch.path().join("missing.txt");
        let missing = missing.to_str().expect("a text path");
        assert_eq!(
            said(&run(&scratch, &["list", "--add", " ", "--from", missing])),
            (1, "", "A list needs a name.\n")
        );
    }

    #[test]
    fn saves_an_ipv6_peers_label_and_lists() {
        let scratch = Scratch::new();
        let peer = "2001:4860:4860::8888";
        assert_eq!(
            said(&run(
                &scratch,
                &["label", "--peer", peer, "--text", "Friend"]
            )),
            (0, "Saved 2001:4860:4860::8888's label, Friend.\n", "")
        );
        assert_eq!(
            said(&run(
                &scratch,
                &["list", "--peer", peer, "--add", "Friends"]
            )),
            (0, "Added 2001:4860:4860::8888 to Friends.\n", "")
        );
        assert_eq!(
            said(&run(&scratch, &["peer", "--peer", peer])),
            (
                0,
                "2001:4860:4860::8888\nLabel: Friend\nNote: none\nLists: Friends\nNever seen.\n",
                ""
            )
        );
    }

    #[test]
    fn refuses_a_missing_or_wrong_peer_and_a_list_without_one_action() {
        let scratch = Scratch::new();
        assert_eq!(
            said(&run(&scratch, &["label", "--text", "Friend"])),
            (
                2,
                "",
                "--peer is needed.\nUsage: sniffer label --peer ADDRESS [--text TEXT]\n"
            )
        );
        assert_eq!(
            said(&run(&scratch, &["note", "--peer", "example.com"])),
            (
                2,
                "",
                "--peer takes an IP address, not example.com.\nUsage: sniffer note --peer ADDRESS [--text TEXT]\n"
            )
        );
        assert_eq!(
            said(&run(
                &scratch,
                &[
                    "list",
                    "--peer",
                    "203.0.113.7",
                    "--add",
                    "A",
                    "--remove",
                    "B"
                ]
            )),
            (
                2,
                "",
                "Give --add or --remove, not both.\nUsage: sniffer list (--peer ADDRESS --add LIST | --peer ADDRESS --remove LIST | --add LIST --from FILE [--check])\n"
            )
        );
        assert_eq!(
            said(&run(
                &scratch,
                &["list", "--peer", "203.0.113.7", "--add", " "]
            )),
            (1, "", "A list needs a name.\n")
        );
        assert_eq!(
            said(&run(&scratch, &["choose"])),
            (
                2,
                "",
                "--adapter, --device or --mirror is needed.\nUsage: sniffer choose (--adapter (ID | automatic) | --device (HARDWARE | all) | --mirror (on | off))\n"
            )
        );
        assert_eq!(
            said(&run(&scratch, &["choose", "--device", "not-a-device"])),
            (
                2,
                "",
                "--device takes a hardware address, not not-a-device.\nUsage: sniffer choose (--adapter (ID | automatic) | --device (HARDWARE | all) | --mirror (on | off))\n"
            )
        );
    }

    #[test]
    fn status_and_watch_capture_on_the_remembered_adapter() {
        let scratch = Scratch::new();
        assert_eq!(
            said(&run(&scratch, &["choose", "--adapter", "{0000-MISSING}"])),
            (
                0,
                "Sniffer will capture on the adapter {0000-MISSING}.\n",
                ""
            )
        );
        let remembered = run(&scratch, &["status"]);
        assert_eq!(
            remembered.output,
            run(&scratch, &["status", "--adapter", "{0000-MISSING}"]).output
        );
        assert_ne!(remembered.code, 0);
        assert_eq!(
            said(&run(&scratch, &["choose", "--adapter", "Automatic"])),
            (0, "Sniffer will capture on Automatic's adapter.\n", "")
        );
        let fresh = Scratch::new();
        assert_eq!(
            run(&scratch, &["status"]).output,
            run(&fresh, &["status"]).output
        );
        let chosen = run(&scratch, &["choose", "--adapter", WI_FI_ID]);
        assert_eq!(chosen.code, 0);
        assert_eq!(
            chosen.output,
            format!("Sniffer will capture on the adapter {WI_FI_ID}.\n")
        );
        assert_eq!(chosen.errors, "");
        let watched = run_on(&scratch, &["watch", "--for", "1"], Vec::new());
        assert_eq!(watched.code, 0, "{}", watched.errors);
        assert!(
            watched
                .output
                .contains("Adapter: Intel(R) Wi-Fi 6 AX201 160MHz, Your choice, 192.168.1.0/24\n"),
            "{}",
            watched.output
        );
    }

    #[test]
    fn remembers_switch_mirroring_and_shows_it_in_watch_after_a_restart() {
        let scratch = Scratch::new();
        let prepared = run_creating(
            &["lists"],
            watch_parts(&scratch, Vec::new()),
            "",
            crate::recording::create,
        );
        assert_eq!(prepared.code, 0, "{}", prepared.errors);
        let refused = run_creating(
            &["choose", "--mirror", "maybe"],
            watch_parts(&scratch, Vec::new()),
            "",
            crate::recording::create,
        );
        assert_eq!(
            said(&refused),
            (
                2,
                "",
                "--mirror takes on or off, not maybe.\nUsage: sniffer choose (--adapter (ID | automatic) | --device (HARDWARE | all) | --mirror (on | off))\n"
            )
        );
        let chosen = run_creating(
            &["choose", "--mirror", "on"],
            watch_parts(&scratch, Vec::new()),
            "",
            crate::recording::create,
        );
        assert_eq!(
            said(&chosen),
            (
                0,
                "Sniffer will open the adapter in promiscuous mode, to hear what a switch mirrors to it.\n",
                ""
            )
        );
        let watched = run_creating(
            &["watch", "--for", "1"],
            watch_parts(&scratch, Vec::new()),
            "",
            crate::recording::create,
        );
        assert_eq!(watched.code, 0, "{}", watched.errors);
        assert!(
            watched
                .output
                .contains("\nMirroring: on, so the adapter hears"),
            "{}",
            watched.output
        );
        let off = run_creating(
            &["choose", "--mirror", "OFF"],
            watch_parts(&scratch, Vec::new()),
            "",
            crate::recording::create,
        );
        assert_eq!(
            said(&off),
            (
                0,
                "Sniffer will open the adapter without promiscuous mode.\n",
                ""
            )
        );
        let watched = run_creating(
            &["watch", "--for", "1"],
            watch_parts(&scratch, Vec::new()),
            "",
            crate::recording::create,
        );
        assert_eq!(watched.code, 0, "{}", watched.errors);
        assert!(!watched.output.contains("Mirroring"), "{}", watched.output);
    }

    #[test]
    fn remembers_the_device_to_watch_and_names_it_after_a_restart() {
        let scratch = Scratch::new();
        let prepared = run_creating(
            &["lists"],
            watch_parts(&scratch, Vec::new()),
            "",
            crate::recording::create,
        );
        assert_eq!(prepared.code, 0, "{}", prepared.errors);
        let chosen = run_creating(
            &["choose", "--device", "28-6f-b9-01-02-03"],
            watch_parts(&scratch, Vec::new()),
            "",
            crate::recording::create,
        );
        assert_eq!(
            said(&chosen),
            (
                0,
                "Sniffer will count only the packets of 28:6F:B9:01:02:03.\n",
                ""
            )
        );
        let watched = run_creating(
            &["watch", "--for", "1"],
            watch_parts(&scratch, Vec::new()),
            "",
            crate::recording::create,
        );
        assert_eq!(watched.code, 0, "{}", watched.errors);
        assert!(
            watched
                .output
                .contains("Watching 28:6F:B9:01:02:03, Nokia Shanghai Bell Co., Ltd.\n"),
            "{}",
            watched.output
        );
        let all = run_creating(
            &["choose", "--device", "ALL"],
            watch_parts(&scratch, Vec::new()),
            "",
            crate::recording::create,
        );
        assert_eq!(
            said(&all),
            (0, "Sniffer will count every device's packets.\n", "")
        );
        let watched = run_creating(
            &["watch", "--for", "1"],
            watch_parts(&scratch, Vec::new()),
            "",
            crate::recording::create,
        );
        assert_eq!(watched.code, 0, "{}", watched.errors);
        assert!(!watched.output.contains("Watching"), "{}", watched.output);
    }

    fn hostile_registry() -> sniffer_engine::network::ScriptedNetwork {
        let pages = sniffer_engine::test_support::ServedPages::default();
        pages.serve_containing(
            "oui.csv",
            sniffer_engine::test_support::Page::answering(
                200,
                b"Registry,Assignment,Organization Name,Organization Address\r\nMA-L,286FB9,Evil\x1b[2J\x1b]0;owned\x07 Corp,Nowhere\r\n",
            ),
        );
        sniffer_engine::network::ScriptedNetwork::serving(pages)
    }

    #[test]
    fn the_watching_line_cannot_send_an_escape_sequence_to_the_terminal() {
        let scratch = Scratch::new();
        let folders = scratch.folders();
        let parts = move || {
            crate::test_support::stepped()
                .watching(hostile_registry())
                .capturing(TestCapture::with(
                    vec![wi_fi()],
                    Opening::Delivers(Vec::new()),
                ))
                .with_folders(Ok(folders.clone()))
                .parts()
        };
        let run = |arguments: &[&str]| {
            run_creating(arguments, parts.clone(), "", crate::recording::create)
        };
        assert_eq!(run(&["lists"]).code, 0);
        assert_eq!(run(&["choose", "--device", "28-6f-b9-01-02-03"]).code, 0);
        let watched = run(&["watch", "--for", "1"]);
        assert_eq!(watched.code, 0, "{}", watched.errors);
        assert!(
            watched.output.contains("Watching 28:6F:B9:01:02:03, Evil"),
            "{:?}",
            watched.output
        );
        assert!(
            !watched
                .output
                .chars()
                .any(|character| character == '\u{1b}' || character == '\u{7}'),
            "{:?}",
            watched.output
        );
    }

    #[test]
    fn listens_to_every_form_of_a_hardware_address() {
        let scratch = Scratch::new();
        for given in [
            "28:6F:B9:01:02:03",
            "28-fc-b9-01-02-03",
            "28fc.b901.0203",
            "28fcb9010203",
        ] {
            let expected = if given.contains("fc") {
                "28:FC:B9:01:02:03"
            } else {
                "28:6F:B9:01:02:03"
            };
            assert_eq!(
                said(&run(&scratch, &["choose", "--device", given])),
                (
                    0,
                    format!("Sniffer will count only the packets of {expected}.\n").as_str(),
                    ""
                ),
                "{given}"
            );
        }
    }

    #[test]
    fn leaves_another_devices_peers_out_of_the_watch_and_history() {
        let scratch = Scratch::new();
        assert_eq!(
            run(&scratch, &["choose", "--device", "28:6F:B9:01:02:03"]).code,
            0
        );
        let watched = run_on(
            &scratch,
            &["watch", "--for", "1"],
            vec![
                from_device("74.125.250.129", SONY, Direction::Sent),
                from_device("203.0.113.9", PHONE, Direction::Sent),
            ],
        );
        assert_eq!(watched.code, 0, "{}", watched.errors);
        assert!(
            watched.output.contains("74.125.250.129"),
            "{}",
            watched.output
        );
        assert!(
            !watched.output.contains("203.0.113.9"),
            "{}",
            watched.output
        );
        assert!(
            watched
                .output
                .contains("1 packet from other devices left out"),
            "{}",
            watched.output
        );
        let history = run(&scratch, &["history"]);
        assert_eq!(history.code, 0, "{}", history.errors);
        assert!(
            history.output.contains("74.125.250.129"),
            "{}",
            history.output
        );
        assert!(
            !history.output.contains("203.0.113.9"),
            "{}",
            history.output
        );
    }

    #[test]
    fn says_when_the_adapter_cannot_tell_devices_apart() {
        let scratch = Scratch::new();
        assert_eq!(
            run(&scratch, &["choose", "--device", "28:6F:B9:01:02:03"]).code,
            0
        );
        let event = CaptureEvent::Datagram(Datagram {
            hardware: None,
            local_hardware: None,
            time: SystemTime::UNIX_EPOCH + Duration::from_secs(1_762_524_985),
            ..Datagram::sample("74.125.250.129".parse().expect("an address"))
        });
        let watched = run_on(&scratch, &["watch", "--for", "1"], vec![event]);
        assert_eq!(watched.code, 0, "{}", watched.errors);
        assert!(
            watched.output.contains(
                "This adapter's packets carry no hardware address, so Sniffer can't tell the devices apart.\n"
            ),
            "{}",
            watched.output
        );
        assert!(watched.output.contains("0 peers"), "{}", watched.output);
    }

    #[test]
    fn watch_records_history_and_shows_labels() {
        let scratch = Scratch::new();
        assert_eq!(
            said(&run(&scratch, &["history"])),
            (0, "Your history is empty.\n", "")
        );
        assert_eq!(
            run(
                &scratch,
                &["label", "--peer", "74.125.250.129", "--text", "Google"]
            )
            .code,
            0
        );
        let event = |direction, bytes| {
            CaptureEvent::Datagram(Datagram {
                direction,
                bytes,
                time: SystemTime::UNIX_EPOCH + Duration::from_secs(1_762_524_985),
                ..Datagram::sample("74.125.250.129".parse().expect("an address"))
            })
        };
        let watched = run_on(
            &scratch,
            &["watch", "--for", "1"],
            vec![event(Direction::Sent, 48), event(Direction::Received, 60)],
        );
        assert_eq!(watched.code, 0, "{}{}", watched.output, watched.errors);
        assert!(
            watched
                .output
                .contains("Google  Never              Unmeasured  Unknown\n"),
            "{}",
            watched.output
        );
        assert!(!watched.output.contains("Label: "), "{}", watched.output);
        assert_eq!(
            said(&run(&scratch, &["history"])),
            (
                0,
                "74.125.250.129 Seen in 1 sniff, 1 join, 0 rejoins, first 2025-11-07 14:16:25 UTC, last 2025-11-07 14:16:25 UTC\n",
                ""
            )
        );
        let peer = run(&scratch, &["peer", "--peer", "74.125.250.129"]);
        for line in [
            "  Sniff 1, from 2025-11-07 14:16:25 UTC to 2025-11-07 14:16:25 UTC, sent 48 B, 1 packet, received 60 B, 1 packet\n",
            "  Peer ports: first 3074, last 3074, between none, 0 changes\n",
            "  Console ports: first 3074, last 3074, between none, 0 changes\n",
            "  Highest sent: 1 packet/s at 2025-11-07 14:16:25 UTC, 48 B/s at 2025-11-07 14:16:25 UTC\n",
            "  Highest received: 1 packet/s at 2025-11-07 14:16:25 UTC, 60 B/s at 2025-11-07 14:16:25 UTC\n",
            "    Sent packet sizes: 48 B smallest, 48.0 B average, 48 B largest\n",
            "    Received packet sizes: 60 B smallest, 60.0 B average, 60 B largest\n",
        ] {
            assert!(peer.output.contains(line), "{}", peer.output);
        }
    }

    #[test]
    fn peer_prints_packet_sizes_and_none_for_a_direction_without_packets() {
        let scratch = Scratch::new();
        let event = |bytes| {
            CaptureEvent::Datagram(Datagram {
                direction: Direction::Sent,
                bytes,
                time: SystemTime::UNIX_EPOCH + Duration::from_secs(1_762_524_985),
                ..Datagram::sample("74.125.250.129".parse().expect("an address"))
            })
        };
        let watched = run_on(
            &scratch,
            &["watch", "--for", "1"],
            vec![event(48), event(60), event(112)],
        );
        assert_eq!(watched.code, 0, "{}{}", watched.output, watched.errors);
        let peer = run(&scratch, &["peer", "--peer", "74.125.250.129"]);
        for line in [
            "    Sent packet sizes: 48 B smallest, 73.3 B average, 112 B largest\n",
            "    Received packet sizes: none\n",
        ] {
            assert!(peer.output.contains(line), "{}", peer.output);
        }
    }

    #[test]
    fn peer_prints_how_many_sessions_it_shared_in_each_period() {
        let scratch = Scratch::new();
        let peer = "74.125.250.129";
        let event = CaptureEvent::Datagram(Datagram {
            bytes: 48,
            time: sniffer_engine::test_support::clock() - Duration::from_secs(3_600),
            ..Datagram::sample(peer.parse().expect("an address"))
        });
        let watched = run_on(&scratch, &["watch", "--for", "1"], vec![event]);
        assert_eq!(watched.code, 0, "{}", watched.errors);
        let printed = run(&scratch, &["peer", "--peer", peer]);
        assert_eq!(printed.code, 0, "{}", printed.errors);
        assert!(
            printed.output.contains(
                "Seen in 1 session in the last 24 hours, 1 in 7 days, 1 in 30 days, 1 in 365 days, 1 in all\n"
            ),
            "{}",
            printed.output
        );
    }

    #[test]
    fn peer_prints_last_session_beside_all_time() {
        let scratch = Scratch::new();
        let report = scratch.path().join("report.md");
        std::fs::write(&report, REPORT).expect("the report is written");
        let address = "74.125.250.129";
        let base = SystemTime::UNIX_EPOCH + Duration::from_secs(1_762_524_985);
        let event = |seconds: u64, direction| {
            CaptureEvent::Datagram(Datagram {
                direction,
                bytes: 48,
                time: base + Duration::from_secs(seconds),
                ..Datagram::sample(address.parse().expect("an address"))
            })
        };
        let watched = run_on(
            &scratch,
            &[
                "watch",
                "--for",
                "1",
                "--numbers",
                &report.to_string_lossy(),
            ],
            vec![
                event(0, Direction::Sent),
                event(10, Direction::Received),
                event(70, Direction::Sent),
                event(80, Direction::Received),
            ],
        );
        assert_eq!(watched.code, 0, "{}{}", watched.output, watched.errors);
        let watched = run_on(
            &scratch,
            &[
                "watch",
                "--for",
                "1",
                "--numbers",
                &report.to_string_lossy(),
            ],
            vec![event(100, Direction::Sent), event(110, Direction::Received)],
        );
        assert_eq!(watched.code, 0, "{}{}", watched.output, watched.errors);
        let peer = run(&scratch, &["peer", "--peer", address]);
        assert_eq!(peer.code, 0, "{}", peer.errors);
        let header = peer
            .output
            .lines()
            .find(|line| line.contains("Last session"))
            .expect("a header");
        assert!(header.contains("All time"), "{header}");
        let rejoins = peer
            .output
            .lines()
            .find(|line| line.starts_with("Rejoins"))
            .expect("a Rejoins line");
        assert_eq!(
            rejoins.split_whitespace().collect::<Vec<_>>(),
            ["Rejoins", "0", "1"]
        );
        let first = format!(
            "{}  {}",
            wording::utc(base + Duration::from_secs(100)),
            wording::utc(base)
        );
        let first_seen = peer
            .output
            .lines()
            .find(|line| line.starts_with("First seen"))
            .expect("a First seen line");
        assert!(first_seen.contains(&first), "{first_seen}");
        let last = format!(
            "{}  {}",
            wording::utc(base + Duration::from_secs(110)),
            wording::utc(base + Duration::from_secs(110))
        );
        let last_seen = peer
            .output
            .lines()
            .find(|line| line.starts_with("Last seen"))
            .expect("a Last seen line");
        assert!(last_seen.contains(&last), "{last_seen}");
        let rejoin = peer
            .output
            .lines()
            .find(|line| line.starts_with("Last rejoin"))
            .expect("a Last rejoin line");
        assert!(rejoin.contains("Never"), "{rejoin}");
        assert!(
            rejoin.contains(&wording::utc(base + Duration::from_secs(70))),
            "{rejoin}"
        );
        let stayed = peer
            .output
            .lines()
            .find(|line| line.starts_with("Time stayed"))
            .expect("a Time stayed line");
        assert!(stayed.contains("10 seconds"), "{stayed}");
        assert!(stayed.contains("30 seconds"), "{stayed}");
    }

    #[test]
    fn watch_shows_a_returning_peers_seen_before_and_note_on_its_row() {
        let scratch = Scratch::new();
        let peer = "74.125.250.129";
        let base = SystemTime::UNIX_EPOCH + Duration::from_secs(1_762_524_985);
        let event = |seconds: u64| {
            CaptureEvent::Datagram(Datagram {
                bytes: 48,
                time: base + Duration::from_secs(seconds),
                ..Datagram::sample(peer.parse().expect("an address"))
            })
        };
        let first = run_on(&scratch, &["watch", "--for", "1"], vec![event(0)]);
        assert_eq!(first.code, 0, "{}{}", first.output, first.errors);
        let noted = run(
            &scratch,
            &["note", "--peer", peer, "--text", "modder from Tuesday"],
        );
        assert_eq!(noted.code, 0, "{}", noted.errors);
        let second = run_on(&scratch, &["watch", "--for", "1"], vec![event(120)]);
        assert_eq!(second.code, 0, "{}{}", second.output, second.errors);
        let header = second
            .output
            .lines()
            .find(|line| line.contains("Seen before"))
            .expect("a Seen before header");
        assert!(header.contains("Note"), "{header}");
        assert!(
            second.output.lines().any(|line| {
                line.contains(peer)
                    && line.contains("1 time")
                    && line.contains("modder from Tuesday")
            }),
            "{}",
            second.output
        );
    }

    #[test]
    fn peer_prints_its_only_session_under_last_session_after_a_newer_sniff() {
        let scratch = Scratch::new();
        let address = "74.125.250.129";
        let later = "203.0.113.9";
        let base = SystemTime::UNIX_EPOCH + Duration::from_secs(1_762_524_985);
        let event = |remote: &str, seconds: u64| {
            CaptureEvent::Datagram(Datagram {
                bytes: 48,
                time: base + Duration::from_secs(seconds),
                ..Datagram::sample(remote.parse().expect("an address"))
            })
        };
        let watched = run_on(
            &scratch,
            &["watch", "--for", "1"],
            vec![event(address, 0), event(address, 10)],
        );
        assert_eq!(watched.code, 0, "{}{}", watched.output, watched.errors);
        let watched = run_on(&scratch, &["watch", "--for", "1"], vec![event(later, 100)]);
        assert_eq!(watched.code, 0, "{}{}", watched.output, watched.errors);
        let newer = run(&scratch, &["peer", "--peer", later]);
        assert_eq!(newer.code, 0, "{}", newer.errors);
        assert!(
            newer
                .output
                .lines()
                .any(|line| line.starts_with("  Sniff 2,")),
            "{}",
            newer.output
        );
        let printed = run(&scratch, &["peer", "--peer", address]);
        assert_eq!(printed.code, 0, "{}", printed.errors);
        let header = printed
            .output
            .lines()
            .find(|line| line.contains("Last session"))
            .expect("a Last session header");
        assert!(header.contains("All time"), "{header}");
        let first_seen = printed
            .output
            .lines()
            .find(|line| line.starts_with("First seen"))
            .expect("a First seen line");
        let at_base = format!("{}  {}", wording::utc(base), wording::utc(base));
        assert!(first_seen.contains(&at_base), "{first_seen}");
        let last_seen = printed
            .output
            .lines()
            .find(|line| line.starts_with("Last seen"))
            .expect("a Last seen line");
        let at_last = base + Duration::from_secs(10);
        let at_last = format!("{}  {}", wording::utc(at_last), wording::utc(at_last));
        assert!(last_seen.contains(&at_last), "{last_seen}");
        let rejoins = printed
            .output
            .lines()
            .find(|line| line.starts_with("Rejoins"))
            .expect("a Rejoins line");
        assert_eq!(
            rejoins.split_whitespace().collect::<Vec<_>>(),
            ["Rejoins", "0", "0"]
        );
        assert!(
            printed
                .output
                .lines()
                .any(|line| line.starts_with("  Sniff 1,")),
            "{}",
            printed.output
        );
        assert!(!printed.output.contains("Sniff 2,"), "{}", printed.output);
    }

    const REPORT: &str = "## Session numbers\n\n\
        - Recording: synthetic.recording, 60 s, 900 packets\n\
        - Quiet after: 30 s, from 9 gaps, of a test, chosen to stay active\n\
        - Left after: 50 s, from 3 silences, of a test, longer than quiet\n\
        - Packets to show: 2 packets, from 4 addresses, of a test, both ways\n\
        - Stream gap: 1 s, from 9 gaps, of a test, relay\n\
        - Stream lasts: 5 s, from 9 bursts, of a test, relay\n\
        - Together within: 2 s, from 3 players, of a test, relay\n\
        - Together count: 3 peers, from 1 switch, of a test, relay\n\
        - Voice smallest: not measured, no party chat\n\
        - Voice largest: not measured, no party chat\n\
        - Relaying above: not measured, no peer relay\n";

    #[test]
    fn peer_prints_the_time_between_the_packets_it_received() {
        let scratch = Scratch::new();
        let peer = "74.125.250.129";
        let base = SystemTime::UNIX_EPOCH + Duration::from_secs(1_762_524_985);
        let received = |millis| {
            CaptureEvent::Datagram(Datagram {
                direction: Direction::Received,
                bytes: 60,
                time: base + Duration::from_millis(millis),
                ..Datagram::sample(peer.parse().expect("an address"))
            })
        };
        let events = vec![
            CaptureEvent::Datagram(Datagram {
                direction: Direction::Sent,
                bytes: 48,
                time: base + Duration::from_millis(1_000),
                ..Datagram::sample(peer.parse().expect("an address"))
            }),
            received(1_010),
            received(1_020),
            received(1_015),
            received(1_025),
            received(1_035),
        ];
        let watched = run_on(&scratch, &["watch", "--for", "1"], events);
        assert_eq!(watched.code, 0, "{}", watched.errors);
        let printed = run(&scratch, &["peer", "--peer", peer]);
        assert_eq!(printed.code, 0, "{}", printed.errors);
        assert!(
            printed.output.contains(
                "  Time between packets: 10 ms median, 0 to 10 ms middle half, 0 ms smallest, 10 ms largest, over the last 4\n"
            ),
            "{}",
            printed.output
        );
    }

    #[test]
    fn peer_prints_the_source_and_date_of_each_value_a_list_gave() {
        let scratch = Scratch::new();
        let printed = run(&scratch, &["peer", "--peer", "74.125.250.129"]);
        assert_eq!(printed.code, 0, "{}", printed.errors);
        for line in [
            "Country: US, from ip-location-db user-country, ",
            "Network: Google LLC (AS15169), from ip-location-db origin-asn, ",
        ] {
            assert!(
                printed.output.lines().any(|found| found.starts_with(line)),
                "{line}\n{}",
                printed.output
            );
        }
    }

    #[test]
    fn watch_leaves_a_hidden_peer_out_and_names_its_rule() {
        let scratch = Scratch::new();
        let google = "74.125.250.129";
        assert_eq!(
            run(&scratch, &["label", "--peer", google, "--text", "Google"]).code,
            0
        );
        let hiding = run(
            &scratch,
            &["types", "--for", "1", "--hide-address", "198.51.100.7"],
        );
        assert_eq!(hiding.code, 0, "{}", hiding.errors);
        assert_eq!(
            run(
                &scratch,
                &["label", "--peer", "198.51.100.7", "--text", "Hidden"]
            )
            .code,
            0
        );
        let event = |remote: &str| {
            CaptureEvent::Datagram(Datagram {
                bytes: 48,
                time: SystemTime::UNIX_EPOCH + Duration::from_secs(1_762_524_985),
                ..Datagram::sample(remote.parse().expect("an address"))
            })
        };
        let watched = run_on(
            &scratch,
            &["watch", "--for", "1"],
            vec![event(google), event("198.51.100.7")],
        );
        assert_eq!(watched.code, 0, "{}{}", watched.output, watched.errors);
        assert!(watched.output.contains("\n2 peers\n"), "{}", watched.output);
        for line in [
            "  Type                   Owner     Organization  Label   Seen before  Note  Session     Stayed\n",
            "  Unknown (provisional)  Unlisted  Unknown       Google  Never              Unmeasured  Unknown\n",
            "1 hidden\n",
            "198.51.100.7     Local, IANA, hidden by rule 1: address 198.51.100.7\n",
        ] {
            assert!(watched.output.contains(line), "{}", watched.output);
        }
        assert!(
            !watched.output.contains("Label: 198.51.100.7"),
            "{}",
            watched.output
        );
        assert!(
            !watched.output.contains("198.51.100.7     Unknown"),
            "{}",
            watched.output
        );
    }

    #[test]
    fn unhide_removes_the_kept_rule_it_names() {
        let scratch = Scratch::new();
        for address in ["198.51.100.1", "198.51.100.2"] {
            let hiding = run(
                &scratch,
                &["types", "--for", "1", "--hide-address", address],
            );
            assert_eq!(hiding.code, 0, "{}", hiding.errors);
        }
        for address in ["198.51.100.1", "198.51.100.2"] {
            assert_eq!(
                said(&run(&scratch, &["unhide", "address", address])),
                (
                    0,
                    format!("The rule for address {address} hides no peer from now on.\n").as_str(),
                    ""
                )
            );
        }
        assert_eq!(
            said(&run(&scratch, &["unhide", "address", "198.51.100.2"])),
            (1, "", "No kept hide rule hides address 198.51.100.2.\n")
        );
        for (hiding, named) in [
            (
                &[
                    "--hide-type",
                    "game-server",
                    "--confirm",
                    "type:game-server",
                ][..],
                "Game server",
            ),
            (&["--hide-type", "hosting"], "hosting"),
        ] {
            let hidden = run(&scratch, &[&["types", "--for", "1"][..], hiding].concat());
            assert_eq!(hidden.code, 0, "{}", hidden.errors);
            assert_eq!(run(&scratch, &["unhide", "type", named]).code, 0);
        }
        for wrong in [
            &["unhide", "colour", "red"][..],
            &["unhide", "address", "nowhere"],
            &["unhide", "address"],
        ] {
            assert_eq!(run(&scratch, wrong).code, 2);
        }
    }

    #[test]
    fn a_command_that_fails_lets_go_of_the_storage_before_it_returns() {
        let scratch = Scratch::new();
        let parts = || {
            crate::test_support::stepped()
                .watching(sniffer_engine::network::ScriptedNetwork::offline())
                .capturing(TestCapture::with(
                    vec![wi_fi()],
                    Opening::Delivers(Vec::new()),
                ))
                .with_folders(Ok(scratch.folders()))
                .parts()
        };
        let host = crate::test_support::host().assembling(&parts);
        let outcome = with_engine(&host, |sniffer| {
            sniffer_engine::test_support::hold_storage_until_asked_to_stop(sniffer)
                .started
                .recv_timeout(sniffer_engine::test_support::PATIENCE)
                .expect("the storage thread takes the query");
            Err::<(), CommandFailure>(CommandFailure::Unable("the work failed.".to_owned()))
        });
        assert_eq!(
            outcome,
            Err(CommandFailure::Unable("the work failed.".to_owned()))
        );
        drop(host);
        let second = Sniffer::assemble(parts(), None).expect("the storage was let go");
        assert_eq!(second.stop(), Ok(()));
    }

    #[test]
    fn types_switches_a_switched_off_rule_back_on_and_keeps_its_number() {
        let scratch = Scratch::new();
        let hidden = "198.51.100.9";
        let hiding = ["types", "--for", "1", "--hide-address", hidden];
        let added = run(&scratch, &hiding);
        assert_eq!(added.code, 0, "{}", added.errors);
        let sniffer = Sniffer::assemble(
            crate::test_support::stepped()
                .watching(sniffer_engine::network::ScriptedNetwork::offline())
                .capturing(TestCapture::with(
                    vec![wi_fi()],
                    Opening::Delivers(Vec::new()),
                ))
                .with_folders(Ok(scratch.folders()))
                .parts(),
            None,
        )
        .expect("the engine opens");
        sniffer.turn_rule_off(RuleId(1)).expect("the rule exists");
        assert_eq!(sniffer.stop(), Ok(()));
        let event = CaptureEvent::Datagram(Datagram {
            bytes: 48,
            time: SystemTime::UNIX_EPOCH + Duration::from_secs(1_762_524_985),
            ..Datagram::sample(hidden.parse().expect("an address"))
        });
        let restored = run_on(&scratch, &hiding, vec![event]);
        assert_eq!(restored.code, 0, "{}", restored.errors);
        assert!(
            restored.output.contains("1 hidden\n")
                && restored
                    .output
                    .contains(&format!("hidden by rule 1: address {hidden}\n")),
            "{}",
            restored.output
        );
    }

    #[test]
    fn says_when_another_sniffer_holds_the_storage() {
        let scratch = Scratch::new();
        let holder = Sniffer::assemble(
            crate::test_support::stepped()
                .watching(sniffer_engine::network::ScriptedNetwork::offline())
                .capturing(TestCapture::with(
                    vec![wi_fi()],
                    Opening::Delivers(Vec::new()),
                ))
                .with_folders(Ok(scratch.folders()))
                .parts(),
            None,
        )
        .expect("the first Sniffer starts");
        let held = "Another Sniffer is using your storage. Close it and try again.\n";
        assert_eq!(
            said(&run(
                &scratch,
                &["label", "--peer", "203.0.113.7", "--text", "x"]
            )),
            (1, "", held)
        );
        assert_eq!(
            said(&run(&scratch, &["peer", "--peer", "203.0.113.7"])),
            (1, "", held)
        );
        assert_eq!(said(&run(&scratch, &["history"])), (1, "", held));
        assert_eq!(
            said(&run(&scratch, &["unhide", "address", "203.0.113.7"])),
            (1, "", held)
        );
        let watched = run(&scratch, &["watch", "--for", "1"]);
        assert_eq!(said(&watched), (1, "", held));
        let typed = run(&scratch, &["types", "--for", "1"]);
        assert_eq!(said(&typed), (1, "", held));
        assert_eq!(holder.stop(), Ok(()));
    }

    #[test]
    fn watch_ends_saying_why_when_its_output_closes() {
        let parts = || {
            crate::test_support::engine(TestCapture::with(
                vec![wi_fi()],
                Opening::Delivers(Vec::new()),
            ))
            .parts()
        };
        let host = crate::test_support::host().assembling(&parts);
        let (mut closed, mut errors): (&mut [u8], _) = (&mut [], Vec::new());
        let arguments = ["watch".to_owned(), "--for".to_owned(), "1".to_owned()];
        let code = crate::command::run(&arguments, &mut closed, &mut errors, &host);
        assert_eq!(code, 1);
        assert_eq!(
            String::from_utf8(errors).expect("the errors are text"),
            "Sniffer couldn't write its output: failed to write whole buffer\n"
        );
    }

    #[test]
    fn empty_text_clears_and_odd_text_prints_on_one_line() {
        let scratch = Scratch::new();
        assert_eq!(
            run(
                &scratch,
                &["label", "--peer", "203.0.113.7", "--text", "Friend"]
            )
            .code,
            0
        );
        assert_eq!(
            said(&run(
                &scratch,
                &["label", "--peer", "203.0.113.7", "--text", "   "]
            )),
            (0, "Cleared 203.0.113.7's label.\n", "")
        );
        assert_eq!(
            said(&run(
                &scratch,
                &["label", "--peer", "203.0.113.7", "--text", ""]
            )),
            (0, "Cleared 203.0.113.7's label.\n", "")
        );
        assert_eq!(
            said(&run(
                &scratch,
                &["note", "--peer", "203.0.113.7", "--text", ""]
            )),
            (0, "Cleared 203.0.113.7's note.\n", "")
        );
        assert_eq!(
            said(&run(&scratch, &["choose", "--adapter", " "])),
            (
                2,
                "",
                "--adapter, --device or --mirror is needed.\nUsage: sniffer choose (--adapter (ID | automatic) | --device (HARDWARE | all) | --mirror (on | off))\n"
            )
        );
        assert_eq!(
            said(&run(
                &scratch,
                &["list", "--peer", "203.0.113.7", "--remove", " "]
            )),
            (1, "", "A list needs a name.\n")
        );
        assert_eq!(
            said(&run(
                &scratch,
                &["list", "--peer", "203.0.113.7", "--remove", "Never"]
            )),
            (1, "", "That peer isn't on that list.\n")
        );
        assert_eq!(
            run(
                &scratch,
                &["label", "--peer", "203.0.113.7", "--text", "a\nLabel: Fake"]
            )
            .code,
            0
        );
        assert_eq!(
            run(
                &scratch,
                &["list", "--peer", "203.0.113.7", "--add", "Odd\tList"]
            )
            .code,
            0
        );
        assert_peer(
            &run(&scratch, &["peer", "--peer", "203.0.113.7"]),
            "203.0.113.7",
            &[
                "Label: a\\nLabel: Fake",
                "Note: none",
                "Lists: Odd\\tList",
                "Never seen.",
            ],
        );
    }

    #[test]
    fn a_label_echoes_on_one_line_and_keeps_its_quotes() {
        let scratch = Scratch::new();
        assert_eq!(
            said(&run(
                &scratch,
                &["label", "--peer", "203.0.113.7", "--text", "Bob's \"x\""]
            )),
            (0, "Saved 203.0.113.7's label, Bob's \"x\".\n", "")
        );
        assert_eq!(
            said(&run(
                &scratch,
                &["label", "--peer", "203.0.113.7", "--text", "a\nLabel: Fake"]
            )),
            (0, "Saved 203.0.113.7's label, a\\nLabel: Fake.\n", "")
        );
        assert_peer(
            &run(&scratch, &["peer", "--peer", "203.0.113.7"]),
            "203.0.113.7",
            &[
                "Label: a\\nLabel: Fake",
                "Note: none",
                "Lists: none",
                "Never seen.",
            ],
        );
    }

    #[test]
    fn a_list_name_echoes_on_one_line_with_its_tab_and_newline_escaped() {
        let scratch = Scratch::new();
        let list = "Odd\tList\nName\u{1b}[31m";
        assert_eq!(
            said(&run(
                &scratch,
                &["list", "--peer", "203.0.113.7", "--add", list]
            )),
            (
                0,
                "Added 203.0.113.7 to Odd\\tList\\nName\\u{1b}[31m.\n",
                ""
            )
        );
        assert_eq!(
            said(&run(
                &scratch,
                &["list", "--peer", "203.0.113.7", "--remove", list]
            )),
            (
                0,
                "Took 203.0.113.7 off Odd\\tList\\nName\\u{1b}[31m.\n",
                ""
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
        fn reads_back_every_peer_it_is_given(ipv4 in any::<u32>(), ipv6 in any::<u128>()) {
            for peer in [
                IpAddr::V4(Ipv4Addr::from_bits(ipv4)),
                IpAddr::V6(Ipv6Addr::from_bits(ipv6)),
            ] {
                let arguments = vec![PEER_FLAG.to_owned(), peer.to_string()];
                let found = options(&arguments, &[PEER_FLAG]).expect("a known option");
                prop_assert_eq!(address(&found), Ok(peer));
            }
        }

        #[test]
        fn reads_any_text_as_a_peer_or_refuses_it(text in any::<String>()) {
            prop_assume!(!text.starts_with("--"));
            let arguments = vec![PEER_FLAG.to_owned(), text.clone()];
            let found = options(&arguments, &[PEER_FLAG]).expect("a known option");
            if text.parse::<IpAddr>().is_err() {
                prop_assert!(
                    matches!(address(&found), Err(CommandFailure::Usage(_))),
                    "{}",
                    text
                );
            }
        }
    }
}
