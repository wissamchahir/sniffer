use std::collections::HashMap;
use std::fmt::Write as _;
use std::io::Write;
use std::net::Ipv4Addr;
use std::time::{Duration, SystemTime};

use sniffer_engine::adapter::{AdapterId, Choice};
use sniffer_engine::peers::Traffic;
use sniffer_engine::sniffer::StorageOnly;
use sniffer_engine::storage::{
    Command as StorageCommand, Edit, PeerHistory, Query, Stored, ask, has_words,
};

use crate::command::{Command, Failure, Host, options, unwritable, with_storage};

pub(crate) const COMMANDS: &[Command<'static>] = &[
    Command {
        name: "label",
        usage: "sniffer label --peer ADDRESS [--text TEXT]",
        summary: "Saves a peer's label, or clears it without --text",
        run: label,
    },
    Command {
        name: "note",
        usage: "sniffer note --peer ADDRESS [--text TEXT]",
        summary: "Saves a peer's note, or clears it without --text",
        run: note,
    },
    Command {
        name: "list",
        usage: "sniffer list --peer ADDRESS (--add LIST | --remove LIST)",
        summary: "Adds a peer to one of your lists, or takes it off",
        run: list,
    },
    Command {
        name: "choose",
        usage: "sniffer choose --adapter (ID | automatic)",
        summary: "Remembers the adapter that watch and status capture on without --adapter",
        run: choose,
    },
    Command {
        name: "peer",
        usage: "sniffer peer --peer ADDRESS",
        summary: "Prints a peer's label, note, lists and history",
        run: peer,
    },
    Command {
        name: "history",
        usage: "sniffer history",
        summary: "Lists every peer in your history, with its sniffs and joins",
        run: history,
    },
];

fn address(options: &HashMap<&str, &str>) -> Result<Ipv4Addr, Failure> {
    let given = options
        .get("--peer")
        .ok_or_else(|| Failure::Usage("--peer is needed.".to_owned()))?;
    given
        .parse()
        .map_err(|_| Failure::Usage(format!("--peer takes an IPv4 address, not {given}.")))
}

fn save(host: &Host<'_>, edit: Edit, output: &mut dyn Write, done: &str) -> Result<(), Failure> {
    with_storage(host, |storage| {
        ask(&storage.storage, |reply| StorageCommand::Edit(edit, reply))
            .map_err(|problem| Failure::Unable(problem.to_string()))?;
        writeln!(output, "{done}").map_err(|error| unwritable(&error))
    })
}

fn text_of(options: &HashMap<&str, &str>) -> Option<String> {
    let text = options.get("--text")?;
    has_words(text).then(|| (*text).to_owned())
}

fn label(arguments: &[String], output: &mut dyn Write, host: &Host<'_>) -> Result<(), Failure> {
    let options = options(arguments, &["--peer", "--text"])?;
    let peer = address(&options)?;
    let text = text_of(&options);
    let done = match &text {
        Some(text) => format!("Saved {peer}'s label, {text}."),
        None => format!("Cleared {peer}'s label."),
    };
    save(host, Edit::Label { peer, text }, output, &done)
}

fn note(arguments: &[String], output: &mut dyn Write, host: &Host<'_>) -> Result<(), Failure> {
    let options = options(arguments, &["--peer", "--text"])?;
    let peer = address(&options)?;
    let text = text_of(&options);
    let done = match &text {
        Some(_) => format!("Saved {peer}'s note."),
        None => format!("Cleared {peer}'s note."),
    };
    save(host, Edit::Note { peer, text }, output, &done)
}

fn list(arguments: &[String], output: &mut dyn Write, host: &Host<'_>) -> Result<(), Failure> {
    let options = options(arguments, &["--peer", "--add", "--remove"])?;
    let peer = address(&options)?;
    let (edit, done) = match (options.get("--add"), options.get("--remove")) {
        (Some(list), None) => (
            Edit::AddToList {
                list: (*list).to_owned(),
                peer,
            },
            format!("Added {peer} to {list}."),
        ),
        (None, Some(list)) => (
            Edit::RemoveFromList {
                list: (*list).to_owned(),
                peer,
            },
            format!("Took {peer} off {list}."),
        ),
        _ => {
            return Err(Failure::Usage(
                "Give --add or --remove, not both.".to_owned(),
            ));
        }
    };
    save(host, edit, output, &done)
}

fn choose(arguments: &[String], output: &mut dyn Write, host: &Host<'_>) -> Result<(), Failure> {
    let options = options(arguments, &["--adapter"])?;
    let given = options
        .get("--adapter")
        .filter(|given| has_words(given))
        .ok_or_else(|| Failure::Usage("--adapter is needed.".to_owned()))?;
    let (choice, done) = if given.eq_ignore_ascii_case("automatic") {
        (
            Choice::Automatic,
            "Sniffer will capture on Automatic's adapter.".to_owned(),
        )
    } else {
        let id = AdapterId::of(given);
        let done = format!("Sniffer will capture on the adapter {id}.");
        (Choice::Named(id), done)
    };
    save(host, Edit::Choose(choice), output, &done)
}

fn histories(storage: &StorageOnly, query: Query) -> Result<Vec<PeerHistory>, Failure> {
    ask(&storage.storage, |reply| {
        StorageCommand::History(query, reply)
    })
    .map_err(|problem| Failure::Unable(problem.to_string()))
}

fn peer(arguments: &[String], output: &mut dyn Write, host: &Host<'_>) -> Result<(), Failure> {
    let options = options(arguments, &["--peer"])?;
    let peer = address(&options)?;
    let text = with_storage(host, |storage| {
        let (notes, unavailable) = storage.storage.read(|stored| {
            (
                stored.notebook.peer(peer).cloned().unwrap_or_default(),
                stored.unavailable.clone(),
            )
        });
        if let Some(problem) = unavailable {
            return Err(Failure::Unable(problem.to_string()));
        }
        let mut lines = vec![peer.to_string()];
        lines.push(format!(
            "Label: {}",
            notes
                .label
                .map_or_else(|| "none".to_owned(), |label| shown(&label.text))
        ));
        lines.push(format!(
            "Note: {}",
            notes
                .note
                .map_or_else(|| "none".to_owned(), |note| shown(&note.text))
        ));
        let lists: Vec<String> = notes.lists.iter().map(|list| shown(list)).collect();
        lines.push(format!(
            "Lists: {}",
            if lists.is_empty() {
                "none".to_owned()
            } else {
                lists.join(", ")
            }
        ));
        match histories(storage, Query::Peer(peer))?.pop() {
            None => lines.push("Never seen.".to_owned()),
            Some(found) => {
                lines.push(summary(&found));
                lines.extend(found.joins.iter().map(|join| {
                    format!(
                        "  Sniff {}, from {} to {}, sent {}, received {}",
                        join.sniff,
                        utc(join.first),
                        utc(join.last),
                        counts(join.sent),
                        counts(join.received)
                    )
                }));
            }
        }
        Ok(lines.join("\n"))
    })?;
    writeln!(output, "{text}").map_err(|error| unwritable(&error))
}

fn history(arguments: &[String], output: &mut dyn Write, host: &Host<'_>) -> Result<(), Failure> {
    options(arguments, &[])?;
    let text = with_storage(host, |storage| {
        let found = histories(storage, Query::Everyone)?;
        Ok(if found.is_empty() {
            "Your history is empty.".to_owned()
        } else {
            found
                .iter()
                .map(|found| format!("{} {}", found.address, summary(found)))
                .collect::<Vec<_>>()
                .join("\n")
        })
    })?;
    writeln!(output, "{text}").map_err(|error| unwritable(&error))
}

pub(crate) fn shown(text: &str) -> String {
    text.escape_debug().to_string()
}

fn summary(found: &PeerHistory) -> String {
    format!(
        "Seen in {} sniffs, {} joins, {} rejoins, first {}, last {}",
        found.sniffs,
        found.join_count,
        found.rejoins(),
        utc(found.first_seen),
        utc(found.last_seen)
    )
}

fn counts(traffic: Traffic) -> String {
    format!("{} packets, {} bytes", traffic.packets, traffic.bytes)
}

pub(crate) fn lines(addresses: &[Ipv4Addr], stored: &Stored) -> String {
    let mut problems = String::new();
    for problem in stored
        .unavailable
        .iter()
        .chain(&stored.history)
        .chain(&stored.warnings)
    {
        let _ = writeln!(problems, "Storage: {problem}");
    }
    let labels: String = addresses
        .iter()
        .filter_map(|address| {
            let label = stored.notebook.peer(*address)?.label.as_ref()?;
            Some(format!("Label: {address} is {}\n", shown(&label.text)))
        })
        .collect();
    problems + &labels
}

fn utc(time: SystemTime) -> String {
    let seconds = time
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs();
    let days = seconds / 86_400;
    let rest = seconds % 86_400;
    let (year, month, day) = civil(days);
    format!(
        "{year}-{month:02}-{day:02} {:02}:{:02}:{:02} UTC",
        rest / 3_600,
        rest % 3_600 / 60,
        rest % 60
    )
}

fn civil(days: u64) -> (u64, u64, u64) {
    let shifted = days + 719_468;
    let era = shifted / 146_097;
    let day_of_era = shifted % 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, SystemTime};
    use std::{env, fs, process};

    use sniffer_engine::capture::CaptureEvent;
    use sniffer_engine::datagram::{Datagram, Direction};
    use sniffer_engine::folders::Folders;
    use sniffer_engine::lists::hiding::{RuleBook, RuleId};
    use sniffer_engine::service::Sink;
    use sniffer_engine::sniffer::Parts;
    use sniffer_engine::storage::{Problem, Reply, Stored, StoredRules};

    use super::{lines, utc};
    use crate::capture::tests::{Opening, Pc, wi_fi};
    use crate::command::tests::{Outcome, run_with};
    use crate::command::{Failure, Host, with_engine};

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
            run_with(arguments, move || Parts {
                lists: Arc::new(crate::lists::tests::Unplugged),
                lookups: Box::new(sniffer_engine::lookups::Unplugged),
                capture: Box::new(Pc::with(vec![wi_fi()], Opening::Delivers(events.clone()))),
                folders: Ok(Folders::under(
                    &folder.join("Roaming"),
                    &folder.join("Local"),
                )),
            })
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
            let mut pc = Pc::with(vec![wi_fi()], Opening::Panics);
            pc.touched = Arc::clone(&is_touched);
            pc.parts()
        };
        for arguments in [
            &["label", "--peer", "203.0.113.7", "--text", "Friend"][..],
            &["peer", "--peer", "203.0.113.7"],
            &["history"],
        ] {
            let outcome = run_with(arguments, parts.clone());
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
                "--peer takes an IPv4 address, not example.com.\nUsage: sniffer note --peer ADDRESS [--text TEXT]\n"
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
            watched.output.contains("Label: 74.125.250.129 is Google\n"),
            "{}",
            watched.output
        );
        assert_eq!(
            said(&scratch.run(&["history"])),
            (
                0,
                "74.125.250.129 Seen in 1 sniffs, 1 joins, 0 rejoins, first 2025-11-07 14:16:25 UTC, last 2025-11-07 14:16:25 UTC\n",
                ""
            )
        );
        let peer = scratch.run(&["peer", "--peer", "74.125.250.129"]);
        assert!(
            peer.output.ends_with("  Sniff 1, from 2025-11-07 14:16:25 UTC to 2025-11-07 14:16:25 UTC, sent 1 packets, 48 bytes, received 1 packets, 60 bytes\n"),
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
            lookups: Box::new(sniffer_engine::lookups::Unplugged),
            capture: Box::new(Pc::with(vec![wi_fi()], Opening::Delivers(Vec::new()))),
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
        let view = std::cell::RefCell::new(None);
        let outcome = with_engine(&host, |sniffer| {
            *view.borrow_mut() = Some(sniffer.storage.view());
            let busy = Reply::to(Sink::new(
                move |_: Result<Vec<super::PeerHistory>, Problem>| {
                    let _ = started.send(());
                    std::thread::sleep(Duration::from_secs(1));
                    true
                },
            ));
            sniffer
                .storage
                .send(super::StorageCommand::History(super::Query::Everyone, busy));
            is_started
                .recv_timeout(Duration::from_secs(5))
                .expect("the storage thread takes the query");
            Err::<(), Failure>(Failure::Unable("the work failed.".to_owned()))
        });
        let view = view.into_inner().expect("the engine opened");
        assert!(!view.is_live());
        assert_eq!(outcome, Err(Failure::Unable("the work failed.".to_owned())));
    }

    #[test]
    fn types_switches_a_switched_off_rule_back_on_and_keeps_its_number() {
        let scratch = Scratch::new("restore-rule");
        let hidden = "198.51.100.9";
        let hiding = ["types", "--for", "1", "--hide-address", hidden];
        let added = scratch.run(&hiding);
        assert_eq!(added.code, 0, "{}", added.errors);
        let folder = scratch.0.clone();
        let sniffer = sniffer_engine::sniffer::Sniffer::assemble(
            Parts {
                lists: Arc::new(crate::lists::tests::Unplugged),
                lookups: Box::new(sniffer_engine::lookups::Unplugged),
                capture: Box::new(Pc::with(vec![wi_fi()], Opening::Delivers(Vec::new()))),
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
        book.switch(RuleId(1), false).expect("the rule exists");
        assert!(sniffer.stop().is_ok());
        let event = CaptureEvent::Datagram(Datagram {
            ports: sniffer_engine::datagram::Ports {
                local: 3074,
                remote: 3074,
            },
            remote: hidden.parse().expect("an address"),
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
    fn shows_a_storage_problem_the_engine_set_aside() {
        let mut stored = Stored::default();
        assert_eq!(lines(&[], &stored), "");
        stored.warnings.push(Problem::Corrupt {
            file: "Sniffer.sqlite".to_owned(),
            kept_as: "Sniffer.sqlite.corrupt".to_owned(),
        });
        assert_eq!(
            lines(&[], &stored),
            "Storage: Sniffer couldn't read Sniffer.sqlite, so it kept it as Sniffer.sqlite.corrupt and started a new one.\n"
        );
        stored.unavailable = Some(Problem::Held);
        assert_eq!(
            lines(&[], &stored),
            "Storage: Another Sniffer is using your storage. Close it and try again.\n\
             Storage: Sniffer couldn't read Sniffer.sqlite, so it kept it as Sniffer.sqlite.corrupt and started a new one.\n"
        );
    }

    #[test]
    fn says_when_another_sniffer_holds_the_storage() {
        let scratch = Scratch::new("held");
        let folder = scratch.0.clone();
        let holder = sniffer_engine::sniffer::Sniffer::assemble(
            Parts {
                lists: Arc::new(crate::lists::tests::Unplugged),
                lookups: Box::new(sniffer_engine::lookups::Unplugged),
                capture: Box::new(Pc::with(vec![wi_fi()], Opening::Delivers(Vec::new()))),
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
    fn shows_every_storage_problem_not_just_the_first() {
        let stored = Stored {
            unavailable: Some(Problem::Held),
            history: Some(Problem::Failed("disk I/O error".to_owned())),
            ..Stored::default()
        };
        assert_eq!(
            lines(&[], &stored),
            "Storage: Another Sniffer is using your storage. Close it and try again.\nStorage: Sniffer couldn't use its storage: disk I/O error\n"
        );
    }

    #[test]
    fn writes_times_in_utc_on_the_gregorian_calendar() {
        let at = |seconds| utc(SystemTime::UNIX_EPOCH + Duration::from_secs(seconds));
        assert_eq!(at(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(at(951_782_400), "2000-02-29 00:00:00 UTC");
        assert_eq!(at(1_709_251_199), "2024-02-29 23:59:59 UTC");
        assert_eq!(at(1_762_527_385), "2025-11-07 14:56:25 UTC");
        assert_eq!(at(4_107_542_399), "2100-02-28 23:59:59 UTC");
        assert_eq!(at(4_107_542_400), "2100-03-01 00:00:00 UTC");
        assert_eq!(at(13_574_606_400), "2400-02-29 12:00:00 UTC");
        assert_eq!(at(13_606_185_600), "2401-03-01 00:00:00 UTC");
        assert_eq!(
            utc(SystemTime::UNIX_EPOCH - Duration::from_secs(1)),
            "1970-01-01 00:00:00 UTC"
        );
    }

    #[test]
    fn watch_ends_saying_why_when_its_output_closes() {
        let parts = || Pc::with(vec![wi_fi()], Opening::Delivers(Vec::new())).parts();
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
}
