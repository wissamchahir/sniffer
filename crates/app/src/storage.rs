mod render;

use std::collections::BTreeSet;
use std::fs::File;
use std::io::Write;
use std::net::IpAddr;

use sniffer_engine::adapter::Choice;
use sniffer_engine::lists::hiding::Rule;
use sniffer_engine::sniffer::{Sniffer, StorageOnly};
use sniffer_engine::storage::{
    AddressList, Edit, ImportFailure, LONGEST_FILE, NonEmptyText, NotebookFile, PeerHistory, Query,
    check_list_name, has_words,
};
use sniffer_engine::watching::DeviceChoice;

use crate::command::{
    ADAPTER_FLAG, ADD_FLAG, CommandFailure, DEVICE_FLAG, FLAG_PREFIX, FROM_FLAG, Host, Options,
    PEER_FLAG, REMOVE_FLAG, REPLACE_FLAG, Subcommand, TEXT_FLAG, options, positional, unwritable,
    with_engine, with_storage,
};
use crate::wording;

pub(crate) const COMMANDS: &[Subcommand] = &[
    Subcommand {
        name: "label",
        usage: "sniffer label --peer ADDRESS [--text TEXT]",
        summary: "Saves a peer's label, or clears it without --text",
        run: label,
    },
    Subcommand {
        name: "note",
        usage: "sniffer note --peer ADDRESS [--text TEXT]",
        summary: "Saves a peer's note, or clears it without --text",
        run: note,
    },
    Subcommand {
        name: "list",
        usage: "sniffer list (--peer ADDRESS --add LIST | --peer ADDRESS --remove LIST | --add LIST --from FILE)",
        summary: "Adds a peer to one of your lists, takes it off, or adds every address in a file",
        run: list,
    },
    Subcommand {
        name: "choose",
        usage: "sniffer choose (--adapter (ID | automatic) | --device (HARDWARE | all))",
        summary: "Remembers the adapter and the device that watch and status count without flags",
        run: choose,
    },
    Subcommand {
        name: "peer",
        usage: "sniffer peer --peer ADDRESS",
        summary: "Prints a peer's label, note, lists, source-dated details, history, packet sizes and time between packets",
        run: peer,
    },
    Subcommand {
        name: "history",
        usage: "sniffer history",
        summary: "Lists every peer in your history, with its sniffs and joins",
        run: history,
    },
    Subcommand {
        name: "export",
        usage: "sniffer export FILE",
        summary: "Writes your labels, notes and lists to one new file",
        run: export,
    },
    Subcommand {
        name: "import",
        usage: "sniffer import FILE [--replace]",
        summary: "Merges a notebook file into yours, or lets the file win with --replace",
        run: import,
    },
];

pub(crate) fn rules(sniffer: &Sniffer) -> Result<Vec<Rule>, CommandFailure> {
    sniffer
        .rules()
        .map_err(|problem| CommandFailure::Unable(wording::storage_problem(&problem)))
}

fn address(options: &Options<'_>) -> Result<IpAddr, CommandFailure> {
    let given = options
        .get(PEER_FLAG)
        .ok_or_else(|| CommandFailure::Usage(format!("{PEER_FLAG} is needed.")))?;
    given.parse().map_err(|_| {
        CommandFailure::Usage(format!("{PEER_FLAG} takes an IP address, not {given}."))
    })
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

    fn done(self, peer: IpAddr, text: Option<&str>) -> String {
        match self {
            Self::Label => render::label(peer, text),
            Self::Note => render::note(peer, text),
        }
    }
}

fn text(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
    kind: TextKind,
) -> Result<(), CommandFailure> {
    let options = options(arguments, &[PEER_FLAG, TEXT_FLAG])?;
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
    let options = options(arguments, &[PEER_FLAG, ADD_FLAG, REMOVE_FLAG, FROM_FLAG])?;
    if options.get(ADD_FLAG).is_some() && options.get(REMOVE_FLAG).is_some() {
        return Err(CommandFailure::Usage(format!(
            "Give {ADD_FLAG} or {REMOVE_FLAG}, not both."
        )));
    }
    if let Some(path) = options.get(FROM_FLAG) {
        let Some(list) = options.get(ADD_FLAG) else {
            return Err(CommandFailure::Usage(format!(
                "{FROM_FLAG} needs {ADD_FLAG} LIST."
            )));
        };
        if options.get(PEER_FLAG).is_some() {
            return Err(CommandFailure::Usage(format!(
                "Give {FROM_FLAG} with {ADD_FLAG}, not {PEER_FLAG}."
            )));
        }
        return add_from(path, list, output, host);
    }
    let peer = address(&options)?;
    let (list, is_add) = match (options.get(ADD_FLAG), options.get(REMOVE_FLAG)) {
        (Some(list), None) => (list, true),
        (None, Some(list)) => (list, false),
        _ => {
            return Err(CommandFailure::Usage(format!(
                "Give {ADD_FLAG} or {REMOVE_FLAG}."
            )));
        }
    };
    let (edit, done) = if is_add {
        (
            Edit::AddToList {
                list: list.to_owned(),
                peer,
            },
            render::added(peer, list),
        )
    } else {
        (
            Edit::RemoveFromList {
                list: list.to_owned(),
                peer,
            },
            render::removed(peer, list),
        )
    };
    save(host, edit, output, &done)
}

fn check_name(list: &str) -> Result<(), CommandFailure> {
    check_list_name(list).map_err(|error| CommandFailure::Unable(wording::edit_error(&error)))
}

fn add_from(
    path: &str,
    list: &str,
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    check_name(list)?;
    let file = File::open(path).map_err(|error| {
        CommandFailure::Unable(format!("Sniffer couldn't read {path}: {error}"))
    })?;
    let addresses = AddressList::read(file).map_err(|refusal| {
        CommandFailure::Unable(format!(
            "Sniffer couldn't read {path}: {}",
            wording::address_list_failure(&refusal)
        ))
    })?;
    let notebook = NotebookFile {
        lists: addresses
            .addresses()
            .iter()
            .map(|peer| (*peer, BTreeSet::from([list.to_owned()])))
            .collect(),
        ..NotebookFile::default()
    };
    let report = with_storage(host, |storage| {
        storage
            .import(notebook, false)
            .map_err(|problem| CommandFailure::Unable(wording::storage_problem(&problem)))
    })?;
    writeln!(output, "{}", render::added_from(list, &report.lists))
        .map_err(|error| unwritable(&error))
}

fn export_text(path: &str, notebook: &NotebookFile) -> Result<String, CommandFailure> {
    let text = notebook.write();
    let refusal = if text.len() > LONGEST_FILE {
        Some(ImportFailure::TooBig {
            longest: LONGEST_FILE,
        })
    } else {
        NotebookFile::read(text.as_bytes()).err()
    };
    match refusal {
        Some(refusal) => Err(CommandFailure::Unable(format!(
            "Sniffer couldn't export {path}: {}",
            wording::import_failure(&refusal)
        ))),
        None => Ok(text),
    }
}

fn export(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let (path, rest) = positional(arguments)
        .ok_or_else(|| CommandFailure::Usage("Give the file to export to.".to_owned()))?;
    options(rest, &[])?;
    let notebook = with_storage(host, |storage| {
        storage
            .export()
            .map_err(|problem| CommandFailure::Unable(wording::storage_problem(&problem)))
    })?;
    let labels = notebook.labels.len();
    let notes = notebook.notes.len();
    let lists = notebook
        .lists
        .values()
        .fold(0_usize, |total, names| total.saturating_add(names.len()));
    let text = export_text(path, &notebook)?;
    let mut file = (host.create)(path).map_err(|error| {
        CommandFailure::Unable(format!("Sniffer couldn't create {path}: {error}"))
    })?;
    file.write_all(text.as_bytes()).map_err(|error| {
        CommandFailure::Unable(format!("Sniffer couldn't write {path}: {error}"))
    })?;
    file.flush().map_err(|error| {
        CommandFailure::Unable(format!("Sniffer couldn't write {path}: {error}"))
    })?;
    writeln!(output, "{}", render::exported(path, labels, notes, lists))
        .map_err(|error| unwritable(&error))
}

fn import(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let mut path = None;
    let mut is_replace = false;
    for argument in arguments {
        match argument.as_str() {
            REPLACE_FLAG if !is_replace => is_replace = true,
            REPLACE_FLAG => {
                return Err(CommandFailure::Usage(format!(
                    "{REPLACE_FLAG} is given twice."
                )));
            }
            given if given.starts_with(FLAG_PREFIX) => {
                return Err(CommandFailure::Usage(format!("Unknown option {given}.")));
            }
            given => match path {
                None => path = Some(given),
                Some(_) => {
                    return Err(CommandFailure::Usage("Give one file to import.".to_owned()));
                }
            },
        }
    }
    let path = path.ok_or_else(|| CommandFailure::Usage("Give the file to import.".to_owned()))?;
    let file = File::open(path).map_err(|error| {
        CommandFailure::Unable(format!("Sniffer couldn't read {path}: {error}"))
    })?;
    let notebook = NotebookFile::read_limited(file).map_err(|refusal| {
        CommandFailure::Unable(format!(
            "Sniffer couldn't read {path}: {}",
            wording::import_failure(&refusal)
        ))
    })?;
    let report = with_storage(host, |storage| {
        storage
            .import(notebook, is_replace)
            .map_err(|problem| CommandFailure::Unable(wording::storage_problem(&problem)))
    })?;
    writeln!(output, "{}", render::imported(&report)).map_err(|error| unwritable(&error))
}

fn choose(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let options = options(arguments, &[ADAPTER_FLAG, DEVICE_FLAG])?;
    let adapter = options
        .get(ADAPTER_FLAG)
        .filter(|given| has_words(given))
        .map(Choice::parse);
    let device = match options.get(DEVICE_FLAG).filter(|given| has_words(given)) {
        Some(given) => Some(DeviceChoice::parse(given).ok_or_else(|| {
            CommandFailure::Usage(format!(
                "{DEVICE_FLAG} takes a hardware address, not {given}."
            ))
        })?),
        None => None,
    };
    if adapter.is_none() && device.is_none() {
        return Err(CommandFailure::Usage(format!(
            "{ADAPTER_FLAG} or {DEVICE_FLAG} is needed."
        )));
    }
    let mut done = Vec::new();
    if let Some(choice) = &adapter {
        done.push(render::chosen(choice));
    }
    if let Some(choice) = device {
        done.push(render::device_chosen(choice));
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
        for line in done {
            writeln!(output, "{line}").map_err(|error| unwritable(&error))?;
        }
        Ok(())
    })
}

fn histories(storage: &StorageOnly, query: Query) -> Result<Vec<PeerHistory>, CommandFailure> {
    storage
        .history(query)
        .map_err(|problem| CommandFailure::Unable(wording::storage_problem(&problem)))
}

fn peer(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let options = options(arguments, &[PEER_FLAG])?;
    let peer = address(&options)?;
    let text = with_engine(host, |sniffer| {
        let notes = sniffer
            .notes(peer)
            .map_err(|problem| CommandFailure::Unable(wording::storage_problem(&problem)))?;
        let found = sniffer
            .history(Query::Peer(peer))
            .map_err(|problem| CommandFailure::Unable(wording::storage_problem(&problem)))?
            .pop();
        crate::lists::wait_loaded(sniffer, host)?;
        crate::lookups::settle(sniffer, host, [peer])?;
        let sightings = sniffer.sightings_of(&[peer]);
        let details = sightings
            .rows
            .first()
            .map(crate::sightings::peer_details)
            .unwrap_or_default();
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
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, SystemTime};

    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    use sniffer_engine::capture::CaptureEvent;
    use sniffer_engine::datagram::{Datagram, Direction};
    use sniffer_engine::folders::Folders;
    use sniffer_engine::lists::hiding::RuleId;
    use sniffer_engine::service::Sink;
    use sniffer_engine::sniffer::{Parts, Sniffer};
    use sniffer_engine::storage::{
        Command as StorageCommand, LONGEST_FILE, LONGEST_NOTE, NotebookFile, Problem, Query,
        StorageReply,
    };
    use sniffer_engine::test_support::{Scratch, WI_FI_ID};

    use crate::capture::tests::{IntoParts, Opening, TestCapture, wi_fi};
    use crate::command::tests::{Outcome, run_creating};
    use crate::command::{CommandFailure, Host, PEER_FLAG, options, with_engine};
    use crate::storage::{address, export_text};
    use crate::wording;

    fn run(scratch: &Scratch, arguments: &[&str]) -> Outcome {
        run_on(scratch, arguments, Vec::new())
    }

    fn parts_of(scratch: &Scratch) -> impl Fn() -> Parts + Send + 'static {
        let folders = scratch.folders();
        move || Parts {
            neighbours: Box::new(sniffer_engine::devices::NoNeighbours),
            lists: Arc::new(crate::lists::tests::Served),
            network: Arc::new(crate::lists::tests::Unplugged),
            lookups: Box::new(crate::test_support::UnpluggedLookups),
            capture: Box::new(TestCapture::with(
                vec![wi_fi()],
                Opening::Delivers(Vec::new()),
            )),
            folders: Ok(folders.clone()),
            line: Box::new(crate::test_support::SteadyPinger),
        }
    }

    fn run_on(scratch: &Scratch, arguments: &[&str], events: Vec<CaptureEvent>) -> Outcome {
        let folders = scratch.folders();
        run_creating(
            arguments,
            move || Parts {
                neighbours: Box::new(sniffer_engine::devices::NoNeighbours),
                lists: Arc::new(crate::lists::tests::Served),
                network: Arc::new(crate::lists::tests::Unplugged),
                lookups: Box::new(crate::test_support::UnpluggedLookups),
                capture: Box::new(TestCapture::with(
                    vec![wi_fi()],
                    Opening::Delivers(events.clone()),
                )),
                folders: Ok(folders.clone()),
                line: Box::new(crate::test_support::SteadyPinger),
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

    fn is_never_interrupted() -> bool {
        false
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
        move || Parts {
            neighbours: Box::new(sniffer_engine::devices::NoNeighbours),
            lists: Arc::new(crate::lists::tests::Served),
            network: Arc::new(crate::lists::tests::Served),
            lookups: Box::new(crate::test_support::UnpluggedLookups),
            capture: Box::new(TestCapture::with(
                vec![wi_fi()],
                Opening::Delivers(events.clone()),
            )),
            folders: Ok(folders.clone()),
            line: Box::new(crate::test_support::SteadyPinger),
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
            computer.parts()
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
    fn exports_a_notebook_exactly_as_long_as_the_longest_file() {
        let notebook = |lengths: &[usize]| NotebookFile {
            notes: lengths
                .iter()
                .zip(0..)
                .map(|(length, number): (&usize, u32)| {
                    (
                        IpAddr::V4(Ipv4Addr::from(0x0B00_0000 + number)),
                        "a".repeat(*length),
                    )
                })
                .collect(),
            ..NotebookFile::default()
        };
        let mut lengths = vec![LONGEST_NOTE; 4_097];
        let mut excess = notebook(&lengths).write().len() - LONGEST_FILE;
        for length in &mut lengths {
            let cut = excess.min(LONGEST_NOTE - 1);
            *length -= cut;
            excess -= cut;
        }
        assert_eq!(excess, 0);
        let exact = notebook(&lengths);
        let text = export_text("notebook.json", &exact).expect("a file of the longest length");
        assert_eq!(text.len(), LONGEST_FILE);
    }

    #[test]
    fn refuses_to_export_a_notebook_a_later_import_would_refuse() {
        let too_big = NotebookFile {
            notes: (0..4_097_u32)
                .map(|number| {
                    (
                        IpAddr::V4(Ipv4Addr::from(0x0B00_0000 + number)),
                        "a".repeat(LONGEST_NOTE),
                    )
                })
                .collect(),
            ..NotebookFile::default()
        };
        assert_eq!(
            export_text("notebook.json", &too_big),
            Err(CommandFailure::Unable(format!(
                "Sniffer couldn't export notebook.json: it is larger than {LONGEST_FILE} bytes"
            )))
        );
        let too_long = NotebookFile {
            notes: [(
                IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)),
                "a".repeat(LONGEST_NOTE + 1),
            )]
            .into(),
            ..NotebookFile::default()
        };
        assert_eq!(
            export_text("notebook.json", &too_long),
            Err(CommandFailure::Unable(
                "Sniffer couldn't export notebook.json: entry 203.0.113.7 has a note longer than 16384 bytes"
                    .to_owned()
            ))
        );
        let within_limits = NotebookFile {
            labels: [(
                IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)),
                "Friend".to_owned(),
            )]
            .into(),
            ..NotebookFile::default()
        };
        let text =
            export_text("notebook.json", &within_limits).expect("a notebook within the limits");
        assert_eq!(
            NotebookFile::read(text.as_bytes()).map(|file| file.labels.len()),
            Ok(1)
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
        assert!(Unwritable.flush().is_ok());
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
                "Give --add or --remove, not both.\nUsage: sniffer list (--peer ADDRESS --add LIST | --peer ADDRESS --remove LIST | --add LIST --from FILE)\n"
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
                "--adapter or --device is needed.\nUsage: sniffer choose (--adapter (ID | automatic) | --device (HARDWARE | all))\n"
            )
        );
        assert_eq!(
            said(&run(&scratch, &["choose", "--device", "not-a-device"])),
            (
                2,
                "",
                "--device takes a hardware address, not not-a-device.\nUsage: sniffer choose (--adapter (ID | automatic) | --device (HARDWARE | all))\n"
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

    struct HostileRegistry;

    impl sniffer_engine::network::Network for HostileRegistry {
        fn exchange(&self) -> Result<Box<dyn sniffer_engine::http::Exchange>, String> {
            let pages = sniffer_engine::test_support::ServedPages::default();
            pages.serve_containing(
                "oui.csv",
                sniffer_engine::test_support::Page::answering(
                    200,
                    b"Registry,Assignment,Organization Name,Organization Address\r\nMA-L,286FB9,Evil\x1b[2J\x1b]0;owned\x07 Corp,Nowhere\r\n",
                ),
            );
            Ok(Box::new(pages))
        }

        fn watch_reach(
            &self,
            changes: Sink<sniffer_engine::test_support::Reach>,
        ) -> Option<Box<dyn Send>> {
            changes.has_delivered(sniffer_engine::test_support::Reach::Internet);
            Some(Box::new(()))
        }
    }

    #[test]
    fn the_watching_line_cannot_send_an_escape_sequence_to_the_terminal() {
        let scratch = Scratch::new();
        let folders = scratch.folders();
        let parts = move || Parts {
            neighbours: Box::new(sniffer_engine::devices::NoNeighbours),
            lists: Arc::new(crate::lists::tests::Served),
            network: Arc::new(HostileRegistry),
            lookups: Box::new(crate::test_support::UnpluggedLookups),
            capture: Box::new(TestCapture::with(
                vec![wi_fi()],
                Opening::Delivers(Vec::new()),
            )),
            folders: Ok(folders.clone()),
            line: Box::new(crate::test_support::SteadyPinger),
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
            watched.output.contains("Google  Unmeasured  Unknown\n"),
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
            time: SystemTime::now() - Duration::from_secs(3_600),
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
            "  Type                   Organization  Label   Session     Stayed\n",
            "  Unknown (provisional)  Unknown       Google  Unmeasured  Unknown\n",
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
        let folder = scratch.path().to_path_buf();
        let parts = || Parts {
            neighbours: Box::new(sniffer_engine::devices::NoNeighbours),
            lists: Arc::new(crate::lists::tests::Served),
            network: Arc::new(crate::lists::tests::Unplugged),
            lookups: Box::new(crate::test_support::UnpluggedLookups),
            capture: Box::new(TestCapture::with(
                vec![wi_fi()],
                Opening::Delivers(Vec::new()),
            )),
            folders: Ok(Folders::under(
                &folder.join("Roaming"),
                &folder.join("Local"),
            )),
            line: Box::new(crate::test_support::SteadyPinger),
        };
        let host = Host {
            parts: &parts,
            clock: &crate::command::tests::now,
            pacer: &crate::command::REAL_PACER,
            typed: &std::sync::Mutex::new(None),
            create: &crate::recording::create,
            link: &crate::recording::link,
            is_interrupted: &is_never_interrupted,
            pending_stop: Mutex::new(None),
        };
        let (started, is_started) = std::sync::mpsc::channel();
        let outcome = with_engine(&host, |sniffer| {
            let busy = StorageReply::to(Sink::new(
                move |_: Result<Vec<super::PeerHistory>, Problem>| {
                    let _ = started.send(());
                    std::thread::sleep(Duration::from_secs(1));
                    true
                },
            ));
            sniffer
                .storage_commands()
                .has_sent(StorageCommand::History(Query::Everyone, busy));
            is_started
                .recv_timeout(Duration::from_secs(5))
                .expect("the storage thread takes the query");
            Err::<(), CommandFailure>(CommandFailure::Unable("the work failed.".to_owned()))
        });
        assert_eq!(
            outcome,
            Err(CommandFailure::Unable("the work failed.".to_owned()))
        );
        drop(host);
        let second = Sniffer::assemble(parts(), None).expect("the storage was let go");
        assert!(second.stop().is_ok());
    }

    #[test]
    fn types_switches_a_switched_off_rule_back_on_and_keeps_its_number() {
        let scratch = Scratch::new();
        let hidden = "198.51.100.9";
        let hiding = ["types", "--for", "1", "--hide-address", hidden];
        let added = run(&scratch, &hiding);
        assert_eq!(added.code, 0, "{}", added.errors);
        let folder = scratch.path().to_path_buf();
        let sniffer = Sniffer::assemble(
            Parts {
                neighbours: Box::new(sniffer_engine::devices::NoNeighbours),
                lists: Arc::new(crate::lists::tests::Served),
                network: Arc::new(crate::lists::tests::Unplugged),
                lookups: Box::new(crate::test_support::UnpluggedLookups),
                capture: Box::new(TestCapture::with(
                    vec![wi_fi()],
                    Opening::Delivers(Vec::new()),
                )),
                folders: Ok(Folders::under(
                    &folder.join("Roaming"),
                    &folder.join("Local"),
                )),
                line: Box::new(crate::test_support::SteadyPinger),
            },
            None,
        )
        .expect("the engine opens");
        sniffer.turn_rule_off(RuleId(1)).expect("the rule exists");
        assert!(sniffer.stop().is_ok());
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
        let folder = scratch.path().to_path_buf();
        let holder = Sniffer::assemble(
            Parts {
                neighbours: Box::new(sniffer_engine::devices::NoNeighbours),
                lists: Arc::new(crate::lists::tests::Served),
                network: Arc::new(crate::lists::tests::Unplugged),
                lookups: Box::new(crate::test_support::UnpluggedLookups),
                capture: Box::new(TestCapture::with(
                    vec![wi_fi()],
                    Opening::Delivers(Vec::new()),
                )),
                folders: Ok(Folders::under(
                    &folder.join("Roaming"),
                    &folder.join("Local"),
                )),
                line: Box::new(crate::test_support::SteadyPinger),
            },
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
        assert!(holder.stop().is_ok());
    }

    #[test]
    fn watch_ends_saying_why_when_its_output_closes() {
        let parts = || TestCapture::with(vec![wi_fi()], Opening::Delivers(Vec::new())).parts();
        let host = Host {
            parts: &parts,
            clock: &crate::command::tests::now,
            pacer: &crate::command::REAL_PACER,
            typed: &std::sync::Mutex::new(None),
            create: &crate::recording::create,
            link: &crate::recording::link,
            is_interrupted: &is_never_interrupted,
            pending_stop: Mutex::new(None),
        };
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
                "--adapter or --device is needed.\nUsage: sniffer choose (--adapter (ID | automatic) | --device (HARDWARE | all))\n"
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
                prop_assert!(address(&found).is_err(), "{}", text);
            }
        }
    }
}
