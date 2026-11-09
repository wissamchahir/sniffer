use std::io::Write;
use std::net::IpAddr;

use sniffer_engine::adapter::Choice;
use sniffer_engine::sniffer::StorageOnly;
use sniffer_engine::storage::{
    Command as StorageCommand, Edit, NonEmptyText, PeerHistory, PeerNotes, Query, ask, has_words,
};

use crate::command::{
    ADAPTER_FLAG, ADD_FLAG, CommandFailure, Host, Options, PEER_FLAG, REMOVE_FLAG, Subcommand,
    TEXT_FLAG, options, unwritable, with_storage,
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
        usage: "sniffer list --peer ADDRESS (--add LIST | --remove LIST)",
        summary: "Adds a peer to one of your lists, or takes it off",
        run: list,
    },
    Subcommand {
        name: "choose",
        usage: "sniffer choose --adapter (ID | automatic)",
        summary: "Remembers the adapter that watch and status capture on without --adapter",
        run: choose,
    },
    Subcommand {
        name: "peer",
        usage: "sniffer peer --peer ADDRESS",
        summary: "Prints a peer's label, note, lists and history",
        run: peer,
    },
    Subcommand {
        name: "history",
        usage: "sniffer history",
        summary: "Lists every peer in your history, with its sniffs and joins",
        run: history,
    },
];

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
        ask(&storage.storage, |reply| StorageCommand::Edit(edit, reply))
            .map_err(|problem| CommandFailure::Unable(problem.to_string()))?;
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
        match (self, text) {
            (Self::Label, Some(text)) => {
                format!("Saved {peer}'s label, {}.", wording::shown(text))
            }
            (Self::Label, None) => format!("Cleared {peer}'s label."),
            (Self::Note, Some(_)) => format!("Saved {peer}'s note."),
            (Self::Note, None) => format!("Cleared {peer}'s note."),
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
    let options = options(arguments, &[PEER_FLAG, ADD_FLAG, REMOVE_FLAG])?;
    let peer = address(&options)?;
    let (edit, done) = match (options.get(ADD_FLAG), options.get(REMOVE_FLAG)) {
        (Some(list), None) => (
            Edit::AddToList {
                list: (*list).to_owned(),
                peer,
            },
            format!("Added {peer} to {}.", wording::shown(list)),
        ),
        (None, Some(list)) => (
            Edit::RemoveFromList {
                list: (*list).to_owned(),
                peer,
            },
            format!("Took {peer} off {}.", wording::shown(list)),
        ),
        _ => {
            return Err(CommandFailure::Usage(format!(
                "Give {ADD_FLAG} or {REMOVE_FLAG}, not both."
            )));
        }
    };
    save(host, edit, output, &done)
}

fn choose(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let options = options(arguments, &[ADAPTER_FLAG])?;
    let given = options
        .get(ADAPTER_FLAG)
        .filter(|given| has_words(given))
        .ok_or_else(|| CommandFailure::Usage(format!("{ADAPTER_FLAG} is needed.")))?;
    let choice = Choice::parse(given);
    let done = match &choice {
        Choice::Automatic => "Sniffer will capture on Automatic's adapter.".to_owned(),
        Choice::Chosen(id) => format!("Sniffer will capture on the adapter {id}."),
    };
    save(host, Edit::Choose(choice), output, &done)
}

fn histories(storage: &StorageOnly, query: Query) -> Result<Vec<PeerHistory>, CommandFailure> {
    ask(&storage.storage, |reply| {
        StorageCommand::History(query, reply)
    })
    .map_err(|problem| CommandFailure::Unable(problem.to_string()))
}

fn notes_of(peer: IpAddr, notes: &PeerNotes) -> Vec<String> {
    let mut lines = vec![peer.to_string()];
    lines.push(format!(
        "Label: {}",
        notes
            .label
            .as_ref()
            .map_or_else(|| "none".to_owned(), |label| wording::shown(&label.text))
    ));
    lines.push(format!(
        "Note: {}",
        notes
            .note
            .as_ref()
            .map_or_else(|| "none".to_owned(), |note| wording::shown(&note.text))
    ));
    let lists: Vec<String> = notes
        .lists
        .iter()
        .map(|list| wording::shown(list))
        .collect();
    lines.push(format!(
        "Lists: {}",
        if lists.is_empty() {
            "none".to_owned()
        } else {
            lists.join(", ")
        }
    ));
    lines
}

fn history_of(found: Option<PeerHistory>) -> Vec<String> {
    match found {
        None => vec!["Never seen.".to_owned()],
        Some(found) => {
            let mut lines = vec![found.summary()];
            lines.extend(found.joins.iter().map(|join| {
                format!(
                    "  Sniff {}, from {} to {}, sent {}, received {}",
                    join.sniff,
                    wording::utc(join.first),
                    wording::utc(join.last),
                    wording::traffic(join.sent),
                    wording::traffic(join.received)
                )
            }));
            lines
        }
    }
}

fn peer(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let options = options(arguments, &[PEER_FLAG])?;
    let peer = address(&options)?;
    let text = with_storage(host, |storage| {
        let (notes, unavailable) = storage
            .storage
            .read(|stored| (stored.notes(peer), stored.notebook_problem.clone()));
        if let Some(problem) = unavailable {
            return Err(CommandFailure::Unable(problem.to_string()));
        }
        let mut lines = notes_of(peer, &notes);
        lines.extend(history_of(histories(storage, Query::Peer(peer))?.pop()));
        Ok(lines.join("\n"))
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
        Ok(if found.is_empty() {
            "Your history is empty.".to_owned()
        } else {
            found
                .iter()
                .map(|found| format!("{} {}", found.address, found.summary()))
                .collect::<Vec<_>>()
                .join("\n")
        })
    })?;
    writeln!(output, "{text}").map_err(|error| unwritable(&error))
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, SystemTime};
    use std::{env, fs, process};

    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    use sniffer_engine::capture::CaptureEvent;
    use sniffer_engine::datagram::{AddressReading, Datagram, Direction};
    use sniffer_engine::folders::Folders;
    use sniffer_engine::lists::hiding::{RuleBook, RuleId};
    use sniffer_engine::service::Sink;
    use sniffer_engine::sniffer::{Parts, Sniffer};
    use sniffer_engine::storage::{Problem, StorageReply, StoredRules};
    use sniffer_engine::test_support::WI_FI_ID;

    use crate::capture::tests::{IntoParts, Opening, TestCapture, wi_fi};
    use crate::command::tests::{Outcome, run_creating};
    use crate::command::{CommandFailure, Host, PEER_FLAG, options, with_engine};
    use crate::storage::address;

    struct Scratch(PathBuf);

    impl Scratch {
        fn new(test: &str) -> Self {
            let folder =
                env::temp_dir().join(format!("sniffer-app-storage-{test}-{}", process::id()));
            let _ = fs::remove_dir_all(&folder);
            Self(folder)
        }

        fn run(&self, arguments: &[&str]) -> Outcome {
            self.run_on(arguments, Vec::new())
        }

        fn run_on(&self, arguments: &[&str], events: Vec<CaptureEvent>) -> Outcome {
            let folder = self.0.clone();
            run_creating(
                arguments,
                move || Parts {
                    lists: Arc::new(crate::lists::tests::Unplugged),
                    network: Arc::new(crate::lists::tests::Unplugged),
                    lookups: Box::new(crate::test_support::UnpluggedLookups),
                    capture: Box::new(TestCapture::with(
                        vec![wi_fi()],
                        Opening::Delivers(events.clone()),
                    )),
                    folders: Ok(Folders::under(
                        &folder.join("Roaming"),
                        &folder.join("Local"),
                    )),
                },
                "",
                crate::recording::create,
            )
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn said(outcome: &Outcome) -> (u8, &str, &str) {
        (
            outcome.code,
            outcome.output.as_str(),
            outcome.errors.as_str(),
        )
    }

    fn is_never_interrupted() -> bool {
        false
    }

    #[test]
    fn a_notebook_command_starts_only_the_storage_service() {
        let touched = Arc::new(AtomicBool::new(false));
        let is_touched = Arc::clone(&touched);
        let parts = move || {
            let mut computer = TestCapture::with(vec![wi_fi()], Opening::Panics);
            computer.touched = Arc::clone(&is_touched);
            computer.parts()
        };
        for arguments in [
            &["label", "--peer", "203.0.113.7", "--text", "Friend"][..],
            &["peer", "--peer", "203.0.113.7"],
            &["history"],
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
        let scratch = Scratch::new("notes");
        assert_eq!(
            said(&scratch.run(&["label", "--peer", "203.0.113.7", "--text", "Friend"])),
            (0, "Saved 203.0.113.7's label, Friend.\n", "")
        );
        assert_eq!(
            said(&scratch.run(&["note", "--peer", "203.0.113.7", "--text", "Plays evenings"])),
            (0, "Saved 203.0.113.7's note.\n", "")
        );
        assert_eq!(
            said(&scratch.run(&["list", "--peer", "203.0.113.7", "--add", "Friends"])),
            (0, "Added 203.0.113.7 to Friends.\n", "")
        );
        assert_eq!(
            said(&scratch.run(&["list", "--peer", "203.0.113.7", "--add", "Watch"])),
            (0, "Added 203.0.113.7 to Watch.\n", "")
        );
        assert_eq!(
            said(&scratch.run(&["list", "--peer", "203.0.113.7", "--remove", "Watch"])),
            (0, "Took 203.0.113.7 off Watch.\n", "")
        );
        assert_eq!(
            said(&scratch.run(&["peer", "--peer", "203.0.113.7"])),
            (
                0,
                "203.0.113.7\nLabel: Friend\nNote: Plays evenings\nLists: Friends\nNever seen.\n",
                ""
            )
        );
        assert_eq!(
            said(&scratch.run(&["label", "--peer", "203.0.113.7"])),
            (0, "Cleared 203.0.113.7's label.\n", "")
        );
        assert_eq!(
            said(&scratch.run(&["note", "--peer", "203.0.113.7"])),
            (0, "Cleared 203.0.113.7's note.\n", "")
        );
        assert_eq!(
            said(&scratch.run(&["list", "--peer", "203.0.113.7", "--remove", "Friends"])),
            (0, "Took 203.0.113.7 off Friends.\n", "")
        );
        assert_eq!(
            said(&scratch.run(&["peer", "--peer", "203.0.113.7"])),
            (
                0,
                "203.0.113.7\nLabel: none\nNote: none\nLists: none\nNever seen.\n",
                ""
            )
        );
    }

    #[test]
    fn saves_an_ipv6_peers_label_and_lists() {
        let scratch = Scratch::new("ipv6-notes");
        let peer = "2001:4860:4860::8888";
        assert_eq!(
            said(&scratch.run(&["label", "--peer", peer, "--text", "Friend"])),
            (0, "Saved 2001:4860:4860::8888's label, Friend.\n", "")
        );
        assert_eq!(
            said(&scratch.run(&["list", "--peer", peer, "--add", "Friends"])),
            (0, "Added 2001:4860:4860::8888 to Friends.\n", "")
        );
        assert_eq!(
            said(&scratch.run(&["peer", "--peer", peer])),
            (
                0,
                "2001:4860:4860::8888\nLabel: Friend\nNote: none\nLists: Friends\nNever seen.\n",
                ""
            )
        );
    }

    #[test]
    fn refuses_a_missing_or_wrong_peer_and_a_list_without_one_action() {
        let scratch = Scratch::new("refusals");
        assert_eq!(
            said(&scratch.run(&["label", "--text", "Friend"])),
            (
                2,
                "",
                "--peer is needed.\nUsage: sniffer label --peer ADDRESS [--text TEXT]\n"
            )
        );
        assert_eq!(
            said(&scratch.run(&["note", "--peer", "example.com"])),
            (
                2,
                "",
                "--peer takes an IP address, not example.com.\nUsage: sniffer note --peer ADDRESS [--text TEXT]\n"
            )
        );
        assert_eq!(
            said(&scratch.run(&[
                "list",
                "--peer",
                "203.0.113.7",
                "--add",
                "A",
                "--remove",
                "B"
            ])),
            (
                2,
                "",
                "Give --add or --remove, not both.\nUsage: sniffer list --peer ADDRESS (--add LIST | --remove LIST)\n"
            )
        );
        assert_eq!(
            said(&scratch.run(&["list", "--peer", "203.0.113.7", "--add", " "])),
            (1, "", "A list needs a name.\n")
        );
        assert_eq!(
            said(&scratch.run(&["choose"])),
            (
                2,
                "",
                "--adapter is needed.\nUsage: sniffer choose --adapter (ID | automatic)\n"
            )
        );
    }

    #[test]
    fn status_and_watch_capture_on_the_remembered_adapter() {
        let scratch = Scratch::new("choice");
        assert_eq!(
            said(&scratch.run(&["choose", "--adapter", "{0000-MISSING}"])),
            (
                0,
                "Sniffer will capture on the adapter {0000-MISSING}.\n",
                ""
            )
        );
        let remembered = scratch.run(&["status"]);
        assert_eq!(
            remembered.output,
            scratch
                .run(&["status", "--adapter", "{0000-MISSING}"])
                .output
        );
        assert_ne!(remembered.code, 0);
        assert_eq!(
            said(&scratch.run(&["choose", "--adapter", "Automatic"])),
            (0, "Sniffer will capture on Automatic's adapter.\n", "")
        );
        let fresh = Scratch::new("choice-fresh");
        assert_eq!(
            scratch.run(&["status"]).output,
            fresh.run(&["status"]).output
        );
        let chosen = scratch.run(&["choose", "--adapter", WI_FI_ID]);
        assert_eq!(chosen.code, 0);
        assert_eq!(
            chosen.output,
            format!("Sniffer will capture on the adapter {WI_FI_ID}.\n")
        );
        assert_eq!(chosen.errors, "");
        let watched = scratch.run_on(&["watch", "--for", "1"], Vec::new());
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
    fn watch_records_history_and_shows_labels() {
        let scratch = Scratch::new("history");
        assert_eq!(
            said(&scratch.run(&["history"])),
            (0, "Your history is empty.\n", "")
        );
        assert_eq!(
            scratch
                .run(&["label", "--peer", "74.125.250.129", "--text", "Google"])
                .code,
            0
        );
        let event = |direction, bytes| {
            CaptureEvent::Datagram(Datagram {
                ports: sniffer_engine::datagram::Ports {
                    local: 3074,
                    remote: 3074,
                },
                remote: "74.125.250.129".parse().expect("an address"),
                reading: AddressReading::Ipv4Header,
                local: "192.168.1.17".parse().expect("an address"),
                hardware: None,
                direction,
                bytes,
                time: SystemTime::UNIX_EPOCH + Duration::from_secs(1_762_524_985),
            })
        };
        let watched = scratch.run_on(
            &["watch", "--for", "1"],
            vec![event(Direction::Sent, 48), event(Direction::Received, 60)],
        );
        assert_eq!(watched.code, 0, "{}{}", watched.output, watched.errors);
        assert!(
            watched.output.contains("Google  Unmeasured\n"),
            "{}",
            watched.output
        );
        assert!(!watched.output.contains("Label: "), "{}", watched.output);
        assert_eq!(
            said(&scratch.run(&["history"])),
            (
                0,
                "74.125.250.129 Seen in 1 sniff, 1 join, 0 rejoins, first 2025-11-07 14:16:25 UTC, last 2025-11-07 14:16:25 UTC\n",
                ""
            )
        );
        let peer = scratch.run(&["peer", "--peer", "74.125.250.129"]);
        assert!(
            peer.output.ends_with("  Sniff 1, from 2025-11-07 14:16:25 UTC to 2025-11-07 14:16:25 UTC, sent 48 B, 1 packet, received 60 B, 1 packet\n"),
            "{}",
            peer.output
        );
    }

    #[test]
    fn watch_leaves_a_hidden_peer_out_and_names_its_rule() {
        let scratch = Scratch::new("joined");
        let google = "74.125.250.129";
        assert_eq!(
            scratch
                .run(&["label", "--peer", google, "--text", "Google"])
                .code,
            0
        );
        let hiding = scratch.run(&["types", "--for", "1", "--hide-address", "198.51.100.7"]);
        assert_eq!(hiding.code, 0, "{}", hiding.errors);
        assert_eq!(
            scratch
                .run(&["label", "--peer", "198.51.100.7", "--text", "Hidden"])
                .code,
            0
        );
        let event = |remote: &str| {
            CaptureEvent::Datagram(Datagram {
                ports: sniffer_engine::datagram::Ports {
                    local: 3074,
                    remote: 3074,
                },
                remote: remote.parse().expect("an address"),
                reading: AddressReading::Ipv4Header,
                local: "192.168.1.17".parse().expect("an address"),
                hardware: None,
                direction: Direction::Sent,
                bytes: 48,
                time: SystemTime::UNIX_EPOCH + Duration::from_secs(1_762_524_985),
            })
        };
        let watched = scratch.run_on(
            &["watch", "--for", "1"],
            vec![event(google), event("198.51.100.7")],
        );
        assert_eq!(watched.code, 0, "{}{}", watched.output, watched.errors);
        assert!(watched.output.contains("\n2 peers\n"), "{}", watched.output);
        for line in [
            "  Type                   Organization  Label   Session\n",
            "  Unknown (provisional)  Unknown       Google  Unmeasured\n",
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
        let scratch = Scratch::new("unhide");
        for address in ["198.51.100.1", "198.51.100.2"] {
            let hiding = scratch.run(&["types", "--for", "1", "--hide-address", address]);
            assert_eq!(hiding.code, 0, "{}", hiding.errors);
        }
        for address in ["198.51.100.1", "198.51.100.2"] {
            assert_eq!(
                said(&scratch.run(&["unhide", "address", address])),
                (
                    0,
                    format!("The rule for address {address} hides no peer from now on.\n").as_str(),
                    ""
                )
            );
        }
        assert_eq!(
            said(&scratch.run(&["unhide", "address", "198.51.100.2"])),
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
            let hidden = scratch.run(&[&["types", "--for", "1"][..], hiding].concat());
            assert_eq!(hidden.code, 0, "{}", hidden.errors);
            assert_eq!(scratch.run(&["unhide", "type", named]).code, 0);
        }
        for wrong in [
            &["unhide", "colour", "red"][..],
            &["unhide", "address", "nowhere"],
            &["unhide", "address"],
        ] {
            assert_eq!(scratch.run(wrong).code, 2);
        }
    }

    #[test]
    fn a_command_that_fails_lets_go_of_the_storage_before_it_returns() {
        let scratch = Scratch::new("failing");
        let folder = scratch.0.clone();
        let parts = || Parts {
            lists: Arc::new(crate::lists::tests::Unplugged),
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
        };
        let host = Host {
            parts: &parts,
            clock: &crate::command::tests::now,
            typed: &std::sync::Mutex::new(None),
            create: &crate::recording::create,
            is_interrupted: &is_never_interrupted,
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
                .storage
                .has_sent(super::StorageCommand::History(super::Query::Everyone, busy));
            is_started
                .recv_timeout(Duration::from_secs(5))
                .expect("the storage thread takes the query");
            Err::<(), CommandFailure>(CommandFailure::Unable("the work failed.".to_owned()))
        });
        assert_eq!(
            outcome,
            Err(CommandFailure::Unable("the work failed.".to_owned()))
        );
        let second = Sniffer::assemble(parts(), None).expect("the storage was let go");
        assert!(second.stop().is_ok());
    }

    #[test]
    fn types_switches_a_switched_off_rule_back_on_and_keeps_its_number() {
        let scratch = Scratch::new("restore-rule");
        let hidden = "198.51.100.9";
        let hiding = ["types", "--for", "1", "--hide-address", hidden];
        let added = scratch.run(&hiding);
        assert_eq!(added.code, 0, "{}", added.errors);
        let folder = scratch.0.clone();
        let sniffer = Sniffer::assemble(
            Parts {
                lists: Arc::new(crate::lists::tests::Unplugged),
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
            },
            None,
        )
        .expect("the engine opens");
        let mut book = RuleBook::open(Box::new(
            StoredRules::open(&sniffer.storage).expect("a notebook"),
        ))
        .expect("a book");
        book.turn_off(RuleId(1)).expect("the rule exists");
        assert!(sniffer.stop().is_ok());
        let event = CaptureEvent::Datagram(Datagram {
            ports: sniffer_engine::datagram::Ports {
                local: 3074,
                remote: 3074,
            },
            remote: hidden.parse().expect("an address"),
            reading: AddressReading::Ipv4Header,
            local: "192.168.1.17".parse().expect("an address"),
            hardware: None,
            direction: Direction::Sent,
            bytes: 48,
            time: SystemTime::UNIX_EPOCH + Duration::from_secs(1_762_524_985),
        });
        let restored = scratch.run_on(&hiding, vec![event]);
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
        let scratch = Scratch::new("held");
        let folder = scratch.0.clone();
        let holder = Sniffer::assemble(
            Parts {
                lists: Arc::new(crate::lists::tests::Unplugged),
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
            },
            None,
        )
        .expect("the first Sniffer starts");
        let held = "Another Sniffer is using your storage. Close it and try again.\n";
        assert_eq!(
            said(&scratch.run(&["label", "--peer", "203.0.113.7", "--text", "x"])),
            (1, "", held)
        );
        assert_eq!(
            said(&scratch.run(&["peer", "--peer", "203.0.113.7"])),
            (1, "", held)
        );
        assert_eq!(said(&scratch.run(&["history"])), (1, "", held));
        assert_eq!(
            said(&scratch.run(&["unhide", "address", "203.0.113.7"])),
            (1, "", held)
        );
        let watched = scratch.run(&["watch", "--for", "1"]);
        assert_eq!(said(&watched), (1, "", held));
        let typed = scratch.run(&["types", "--for", "1"]);
        assert_eq!(said(&typed), (1, "", held));
        assert!(holder.stop().is_ok());
    }

    #[test]
    fn watch_ends_saying_why_when_its_output_closes() {
        let parts = || TestCapture::with(vec![wi_fi()], Opening::Delivers(Vec::new())).parts();
        let host = Host {
            parts: &parts,
            clock: &crate::command::tests::now,
            typed: &std::sync::Mutex::new(None),
            create: &crate::recording::create,
            is_interrupted: &is_never_interrupted,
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
        let scratch = Scratch::new("odd-text");
        assert_eq!(
            scratch
                .run(&["label", "--peer", "203.0.113.7", "--text", "Friend"])
                .code,
            0
        );
        assert_eq!(
            said(&scratch.run(&["label", "--peer", "203.0.113.7", "--text", "   "])),
            (0, "Cleared 203.0.113.7's label.\n", "")
        );
        assert_eq!(
            said(&scratch.run(&["label", "--peer", "203.0.113.7", "--text", ""])),
            (0, "Cleared 203.0.113.7's label.\n", "")
        );
        assert_eq!(
            said(&scratch.run(&["note", "--peer", "203.0.113.7", "--text", ""])),
            (0, "Cleared 203.0.113.7's note.\n", "")
        );
        assert_eq!(
            said(&scratch.run(&["choose", "--adapter", " "])),
            (
                2,
                "",
                "--adapter is needed.\nUsage: sniffer choose --adapter (ID | automatic)\n"
            )
        );
        assert_eq!(
            said(&scratch.run(&["list", "--peer", "203.0.113.7", "--remove", " "])),
            (1, "", "A list needs a name.\n")
        );
        assert_eq!(
            said(&scratch.run(&["list", "--peer", "203.0.113.7", "--remove", "Never"])),
            (1, "", "That peer isn't on that list.\n")
        );
        assert_eq!(
            scratch
                .run(&["label", "--peer", "203.0.113.7", "--text", "a\nLabel: Fake"])
                .code,
            0
        );
        assert_eq!(
            scratch
                .run(&["list", "--peer", "203.0.113.7", "--add", "Odd\tList"])
                .code,
            0
        );
        assert_eq!(
            said(&scratch.run(&["peer", "--peer", "203.0.113.7"])),
            (
                0,
                "203.0.113.7\nLabel: a\\nLabel: Fake\nNote: none\nLists: Odd\\tList\nNever seen.\n",
                ""
            )
        );
    }

    #[test]
    fn a_label_echoes_on_one_line_and_keeps_its_quotes() {
        let scratch = Scratch::new("label-echo");
        assert_eq!(
            said(&scratch.run(&["label", "--peer", "203.0.113.7", "--text", "Bob's \"x\""])),
            (0, "Saved 203.0.113.7's label, Bob's \"x\".\n", "")
        );
        assert_eq!(
            said(&scratch.run(&["label", "--peer", "203.0.113.7", "--text", "a\nLabel: Fake"])),
            (0, "Saved 203.0.113.7's label, a\\nLabel: Fake.\n", "")
        );
        assert_eq!(
            said(&scratch.run(&["peer", "--peer", "203.0.113.7"])),
            (
                0,
                "203.0.113.7\nLabel: a\\nLabel: Fake\nNote: none\nLists: none\nNever seen.\n",
                ""
            )
        );
    }

    #[test]
    fn a_list_name_echoes_on_one_line_with_its_tab_and_newline_escaped() {
        let scratch = Scratch::new("list-echo");
        let list = "Odd\tList\nName\u{1b}[31m";
        assert_eq!(
            said(&scratch.run(&["list", "--peer", "203.0.113.7", "--add", list])),
            (
                0,
                "Added 203.0.113.7 to Odd\\tList\\nName\\u{1b}[31m.\n",
                ""
            )
        );
        assert_eq!(
            said(&scratch.run(&["list", "--peer", "203.0.113.7", "--remove", list])),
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
