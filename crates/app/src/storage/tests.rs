use std::fs;
use std::io::{self, ErrorKind};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::Range;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime};

use crate::testing::fixed;
use proptest::prelude::*;

use sniffer_engine::capture::Observation;
use sniffer_engine::datagram::{Datagram, Direction, Ports};
use sniffer_engine::hiding::RuleId;
use sniffer_engine::storage::{LONGEST_LIST_NAME, SavedFile, VERSION};

use sniffer_engine::sniffer::Parts;

use sniffer_engine::export;
use sniffer_engine::folders::FolderError;
use sniffer_engine::message::Message;
use sniffer_engine::network::ScriptedNetwork;
use sniffer_engine::sightings::Sightings;
use sniffer_engine::testing::{
    PATIENCE, Page, Scratch, ServedPages, TestEngine, WI_FI_ID, after_epoch, clock,
    hold_storage_until_asked_to_stop, json_paths,
};

use crate::command::tests::reference;
use crate::command::{self, CommandFailure, PEER_FLAG, options, with_engine};
use crate::storage::address;
use crate::testing::{self, Opening, TestCapture, wi_fi};
use crate::testing::{NUMBERS_REPORT, Outcome, run_creating};
use crate::wording;

const SONY: [u8; 6] = [0x28, 0x6F, 0xB9, 0x01, 0x02, 0x03];
const PHONE: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];

const SQLITE_USER_VERSION_BYTES: Range<usize> = 60..64;

const HEARD_AT_SECONDS: u64 = 1_762_524_985;

const OLDER_PEER: &str = "74.125.250.129";
const NEWER_PEER: &str = "74.125.250.130";

fn heard_at() -> SystemTime {
    after_epoch(Duration::from_secs(HEARD_AT_SECONDS))
}

fn run(scratch: &Scratch, arguments: &[&str]) -> Outcome {
    run_on(scratch, arguments, Vec::new())
}

fn run_cleanly(scratch: &Scratch, arguments: &[&str]) -> Outcome {
    let outcome = run(scratch, arguments);
    assert_eq!(outcome.code, 0, "{arguments:?}: {}", outcome.errors);
    outcome
}

fn own_label_note_and_list_for_a_peer(scratch: &Scratch) {
    for arguments in [
        &["label", "--peer", "203.0.113.7", "--text", "Own"][..],
        &["note", "--peer", "203.0.113.7", "--text", "Own note"],
        &["list", "--peer", "203.0.113.7", "--add", "Friends"],
    ] {
        run_cleanly(scratch, arguments);
    }
}

fn engine_of(scratch: &Scratch) -> TestEngine {
    TestEngine::default()
        .watching(ScriptedNetwork::offline())
        .capturing(TestCapture::with(
            vec![wi_fi()],
            Opening::Delivers(Vec::new()),
        ))
        .keeping(scratch)
}

fn parts_of(scratch: &Scratch) -> impl Fn() -> Parts + Send + 'static {
    let kept = scratch.clone();
    move || engine_of(&kept).parts()
}

fn run_on(scratch: &Scratch, arguments: &[&str], events: Vec<Observation>) -> Outcome {
    let folders = scratch.folders();
    run_creating(
        arguments,
        move || {
            TestEngine::default()
                .watching(ScriptedNetwork::offline())
                .capturing(TestCapture::with(
                    vec![wi_fi()],
                    Opening::Delivers(events.clone()),
                ))
                .with_folders(Ok(folders.clone()))
                .parts()
        },
        "",
    )
}

fn said(outcome: &Outcome) -> (u8, &str, &str) {
    (
        outcome.code,
        outcome.output.as_str(),
        outcome.errors.as_str(),
    )
}

fn without_country(outcome: &Outcome) -> (u8, String, &str) {
    let mut output = String::new();
    for line in outcome
        .output
        .lines()
        .filter(|line| !line.starts_with("Country: "))
    {
        output.push_str(line);
        output.push('\n');
    }
    (outcome.code, output, outcome.errors.as_str())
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

fn from_device(remote: &str, hardware: [u8; 6]) -> Observation {
    Observation::Datagram(Datagram {
        sender_hardware: Some(hardware),
        local_hardware: Some(hardware),
        direction: Direction::Sent,
        bytes: 48,
        time: heard_at(),
        ..Datagram::sample(remote.parse().expect("an address"))
    })
}

fn watch_parts(scratch: &Scratch, events: Vec<Observation>) -> impl Fn() -> Parts + Send + 'static {
    let folders = scratch.folders();
    move || {
        TestEngine::default()
            .watching(testing::served_network())
            .capturing(TestCapture::with(
                vec![wi_fi()],
                Opening::Delivers(events.clone()),
            ))
            .with_folders(Ok(folders.clone()))
            .parts()
    }
}

fn run_watching(scratch: &Scratch, arguments: &[&str]) -> Outcome {
    run_creating(arguments, watch_parts(scratch, Vec::new()), "")
}

#[test]
fn a_notebook_command_starts_only_the_storage_service() {
    let scratch = Scratch::new();
    let notebook = scratch.path().join("notebook.json");
    fs::write(
        &notebook,
        r#"{"format":"sniffer-notebook","version":1,"labels":{},"notes":{},"lists":{}}"#,
    )
    .expect("a notebook file");
    let notebook_text = notebook.to_str().expect("a text path").to_owned();
    let exported = scratch.path().join("exported.json");
    let exported_text = exported.to_str().expect("a text path").to_owned();
    let touched = Arc::new(AtomicBool::new(false));
    let is_touched = Arc::clone(&touched);
    let parts = move || {
        let mut computer = TestCapture::with(vec![wi_fi()], Opening::Panics);
        computer.touched = Arc::clone(&is_touched);
        testing::engine(computer).parts()
    };
    for arguments in [
        &["label", "--peer", "203.0.113.7", "--text", "Friend"][..],
        &["note", "--peer", "203.0.113.7", "--text", "Friend"],
        &["list", "--peer", "203.0.113.7", "--add", "Friends"],
        &["history"],
        &["export", &exported_text],
        &["import", &notebook_text],
    ] {
        let outcome = run_creating(arguments, parts.clone(), "");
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
fn exports_a_notebook_and_reports_what_it_holds() {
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
    let path_text = path.to_str().expect("a text path");
    assert_eq!(
        said(&run(&scratch, &["export", path_text])),
        (
            0,
            format!("Exported 1 label, 1 note, 2 lists and 2 list entries to {path_text}.\n")
                .as_str(),
            ""
        )
    );
    assert!(Path::new(path_text).is_file());
}

#[test]
fn refuses_to_export_over_an_existing_file() {
    let scratch = Scratch::new();
    let path = scratch.path().join("notebook.json");
    fs::write(&path, "kept").expect("an existing file");
    let path_text = path.to_str().expect("a text path");
    let existing = run(&scratch, &["export", path_text]);
    assert_eq!(existing.code, 1);
    assert_eq!(existing.output, "");
    assert_eq!(
        existing.errors,
        format!(
            "Sniffer couldn't create {path_text}: the file already exists, so name a file that doesn't exist yet\n"
        )
    );
    assert_eq!(fs::read_to_string(&path).ok(), Some("kept".to_owned()));
}

#[test]
fn each_notebook_edit_prints_one_json_object_with_json() {
    use crate::command::tests::reference::assert_documented;
    let scratch = Scratch::new();
    let edited = |arguments: &[&str], json: &str| {
        let outcome = run(&scratch, arguments);
        assert_eq!(said(&outcome), (0, json, ""), "{arguments:?}");
        outcome.output
    };
    assert_documented(
        "label",
        &edited(
            &[
                "label",
                "--peer",
                "203.0.113.7",
                "--text",
                "Friend",
                "--json",
            ],
            "{\"peer\":\"203.0.113.7\",\"label\":\"Friend\"}\n",
        ),
    );
    assert_documented(
        "note",
        &edited(
            &["note", "--peer", "203.0.113.7", "--json"],
            "{\"peer\":\"203.0.113.7\",\"note\":null}\n",
        ),
    );
    assert_documented(
        "list",
        &edited(
            &[
                "list",
                "--peer",
                "203.0.113.7",
                "--add",
                "Friends",
                "--json",
            ],
            "{\"peer\":\"203.0.113.7\",\"list\":\"Friends\",\"is_listed\":true}\n",
        ),
    );
    assert_documented(
        "choose",
        &edited(
            &[
                "choose",
                "--adapter",
                "automatic",
                "--mirror",
                "on",
                "--json",
            ],
            "{\"adapter\":\"automatic\",\"device\":null,\"mirroring\":\"on\"}\n",
        ),
    );
    edited(
        &["choose", "--device", "a4-fc-77-01-02-03", "--json"],
        "{\"adapter\":null,\"device\":\"A4:FC:77:01:02:03\",\"mirroring\":null}\n",
    );
    let path = scratch.path().join("notebook.json");
    let path_text = path.to_str().expect("a text path");
    let exported = run(&scratch, &["export", path_text, "--json"]);
    assert_eq!(
        said(&exported),
        (
            0,
            format!(
                "{{\"file\":{},\"labels\":1,\"notes\":0,\"lists\":1,\"list_entries\":1}}\n",
                export::json_text(path_text)
            )
            .as_str(),
            ""
        )
    );
    assert_documented("export", &exported.output);
    let imported = run(&scratch, &["import", path_text, "--check", "--json"]);
    assert_eq!(
        said(&imported),
        (
            0,
            "{\"is_check\":true,\"is_replace\":false,\"labels\":{\"added\":0,\"kept\":1,\"replaced\":0},\"notes\":{\"added\":0,\"kept\":0,\"replaced\":0},\"lists\":{\"added\":0,\"kept\":1,\"replaced\":0},\"list_entries\":{\"added\":0,\"kept\":1,\"replaced\":0}}\n",
            ""
        )
    );
    assert_documented("import", &imported.output);
    let addresses = scratch.path().join("addresses.txt");
    fs::write(&addresses, "198.51.100.20\nnot-an-address\n203.0.113.7\n").expect("an address list");
    let addresses_text = addresses.to_str().expect("a text path");
    let checked = run(
        &scratch,
        &[
            "list",
            "--add",
            "Friends",
            "--from",
            addresses_text,
            "--check",
            "--json",
        ],
    );
    assert_eq!(
        said(&checked),
        (
            1,
            "{\"list\":\"Friends\",\"is_check\":true,\"added\":0,\"kept\":0,\"replaced\":0,\"refused_lines\":[2]}\n",
            format!(
                "{{\"error\":{{\"code\":\"unable\",\"message\":{}}}}}\n",
                export::json_text(&format!(
                    "Sniffer couldn't read {addresses_text}: line 2 isn't an IPv4 or IPv6 address"
                ))
            )
            .as_str()
        )
    );
    assert_documented("list", &checked.output);
    let removed = run(
        &scratch,
        &[
            "list",
            "--json",
            "--peer",
            "203.0.113.7",
            "--remove",
            "Friends",
        ],
    );
    assert_eq!(
        said(&removed),
        (
            0,
            "{\"peer\":\"203.0.113.7\",\"list\":\"Friends\",\"is_listed\":false}\n",
            ""
        )
    );
}

#[test]
fn import_prints_added_kept_and_replaced_and_replace_wins() {
    let scratch = Scratch::new();
    own_label_note_and_list_for_a_peer(&scratch);
    let path = scratch.path().join("notebook.json");
    fs::write(
        &path,
        r#"{"format":"sniffer-notebook","version":1,"labels":{"203.0.113.7":"File","198.51.100.20":"New"},"notes":{"203.0.113.7":"File note"},"lists":{"203.0.113.7":["Friends","Watch"]}}"#,
    )
    .expect("a notebook file");
    let path_text = path.to_str().expect("a text path");
    assert_eq!(
        said(&run(&scratch, &["import", path_text])),
        (
            0,
            "Labels: 1 added, 1 kept, 0 replaced.\nNotes: 0 added, 1 kept, 0 replaced.\nLists: 0 added, 0 kept, 0 replaced.\nList entries: 1 added, 1 kept, 0 replaced.\n",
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
        said(&run(&scratch, &["import", path_text, "--replace"])),
        (
            0,
            "Labels: 0 added, 1 kept, 1 replaced.\nNotes: 0 added, 0 kept, 1 replaced.\nLists: 0 added, 0 kept, 0 replaced.\nList entries: 0 added, 2 kept, 0 replaced.\n",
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
fn import_with_replace_prints_json_that_says_so() {
    let scratch = Scratch::new();
    own_label_note_and_list_for_a_peer(&scratch);
    let path = scratch.path().join("notebook.json");
    fs::write(
        &path,
        r#"{"format":"sniffer-notebook","version":1,"labels":{"203.0.113.7":"File"},"notes":{},"lists":{}}"#,
    )
    .expect("a notebook file");
    let path_text = path.to_str().expect("a text path");
    assert_eq!(
        said(&run(
            &scratch,
            &["import", path_text, "--replace", "--json"]
        )),
        (
            0,
            "{\"is_check\":false,\"is_replace\":true,\"labels\":{\"added\":0,\"kept\":0,\"replaced\":1},\"notes\":{\"added\":0,\"kept\":0,\"replaced\":0},\"lists\":{\"added\":0,\"kept\":0,\"replaced\":0},\"list_entries\":{\"added\":0,\"kept\":0,\"replaced\":0}}\n",
            ""
        )
    );
}

#[test]
fn list_from_without_check_prints_json_that_says_so() {
    let scratch = Scratch::new();
    let path = scratch.path().join("addresses.txt");
    fs::write(&path, "203.0.113.7\n").expect("an address list");
    let path_text = path.to_str().expect("a text path");
    assert_eq!(
        said(&run(
            &scratch,
            &["list", "--add", "Friends", "--from", path_text, "--json"]
        )),
        (
            0,
            "{\"list\":\"Friends\",\"is_check\":false,\"added\":1,\"kept\":0,\"replaced\":0,\"refused_lines\":[]}\n",
            ""
        )
    );
}

#[test]
fn a_file_with_one_bad_entry_is_refused_and_changes_nothing() {
    let scratch = Scratch::new();
    let path = scratch.path().join("notebook.json");
    fs::write(
        &path,
        r#"{"format":"sniffer-notebook","version":1,"labels":{"198.51.100.20":"Good","203.0.113.7.8":"Bad"},"notes":{},"lists":{}}"#,
    )
    .expect("a notebook file");
    let path_text = path.to_str().expect("a text path");
    assert_eq!(
        said(&run(&scratch, &["import", path_text])),
        (
            1,
            "",
            format!(
                "Sniffer couldn't read {path_text}: entry 203.0.113.7.8 isn't an IPv4 or IPv6 address\n"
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
fn a_notebook_file_one_version_newer_is_refused_and_changes_nothing() {
    let scratch = Scratch::new();
    let path = scratch.path().join("notebook.json");
    let text = format!(
        r#"{{"format":"sniffer-notebook","version":{},"labels":{{"198.51.100.20":"Good"}},"notes":{{}},"lists":{{}}}}"#,
        VERSION + 1
    );
    fs::write(&path, &text).expect("a notebook file");
    let path_text = path.to_str().expect("a text path");
    for arguments in [
        &["import", path_text][..],
        &["import", path_text, "--replace"],
        &["import", path_text, "--check"],
    ] {
        assert_eq!(
            said(&run(&scratch, arguments)),
            (
                1,
                "",
                format!(
                    "Sniffer couldn't read {path_text}: its version {} is newer than {VERSION}\n",
                    VERSION + 1
                )
                .as_str()
            ),
            "{arguments:?}"
        );
    }
    assert_eq!(fs::read_to_string(path_text).ok(), Some(text));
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
        fs::write(&path, file).expect("a notebook file");
        let outcome = run(&scratch, &["import", path.to_str().expect("a text path")]);
        assert_eq!(outcome.code, 1, "{file}");
        assert!(
            !outcome
                .errors
                .chars()
                .any(|character| character == '\u{1b}' || character == '\u{7}'),
            "{file}: {:?}",
            outcome.errors
        );
    }
}

#[test]
fn list_from_adds_every_address_and_names_a_bad_line() {
    let scratch = Scratch::new();
    let path = scratch.path().join("addresses.txt");
    fs::write(&path, "203.0.113.7\n\n2001:4860:4860::8888\r\n").expect("an address list");
    let path_text = path.to_str().expect("a text path");
    assert_eq!(
        said(&run(
            &scratch,
            &["list", "--add", "Friends", "--from", path_text]
        )),
        (0, "Added to Friends: 2 added, 0 kept, 0 replaced.\n", "")
    );
    assert_peer(
        &run(&scratch, &["peer", "--peer", "203.0.113.7"]),
        "203.0.113.7",
        &["Label: none", "Note: none", "Lists: Friends", "Never seen."],
    );
    assert_eq!(
        without_country(&run(&scratch, &["peer", "--peer", "2001:4860:4860::8888"])),
        (
            0,
            "2001:4860:4860::8888\nLabel: none\nNote: none\nLists: Friends\nNever seen.\n"
                .to_owned(),
            ""
        )
    );
    fs::write(path_text, "198.51.100.20\nnot-an-address\n").expect("a bad list");
    assert_eq!(
        said(&run(
            &scratch,
            &["list", "--add", "Watch", "--from", path_text]
        )),
        (
            1,
            "",
            format!("Sniffer couldn't read {path_text}: line 2 isn't an IPv4 or IPv6 address\n")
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
    own_label_note_and_list_for_a_peer(&scratch);
    let notebook = scratch.path().join("notebook.json");
    fs::write(
        &notebook,
        r#"{"format":"sniffer-notebook","version":1,"labels":{"203.0.113.7":"File","198.51.100.20":"New"},"notes":{"203.0.113.7":"File note"},"lists":{"203.0.113.7":["Friends","Watch"]}}"#,
    )
    .expect("a notebook file");
    let notebook_text = notebook.to_str().expect("a text path");
    assert_eq!(
        said(&run(&scratch, &["import", notebook_text, "--check"])),
        (
            0,
            "Labels: would add 1, keep 1 and replace 0.\nNotes: would add 0, keep 1 and replace 0.\nLists: would add 0, keep 0 and replace 0.\nList entries: would add 1, keep 1 and replace 0.\n",
            ""
        )
    );
    assert_eq!(
        said(&run(
            &scratch,
            &["import", notebook_text, "--replace", "--check"]
        )),
        (
            0,
            "Labels: would add 1, keep 0 and replace 1.\nNotes: would add 0, keep 0 and replace 1.\nLists: would add 0, keep 0 and replace 0.\nList entries: would add 1, keep 1 and replace 0.\n",
            ""
        )
    );
    let addresses = scratch.path().join("addresses.txt");
    fs::write(&addresses, "203.0.113.7\n198.51.100.20\n").expect("an address list");
    let addresses_text = addresses.to_str().expect("a text path");
    assert_eq!(
        said(&run(
            &scratch,
            &[
                "list",
                "--add",
                "Friends",
                "--from",
                addresses_text,
                "--check"
            ]
        )),
        (0, "For Friends: would add 1, keep 1 and replace 0.\n", "")
    );
    fs::write(
        addresses_text,
        "203.0.113.7\nnot-an-address\n198.51.100.20\nstill-bad\n",
    )
    .expect("a list with bad lines");
    assert_eq!(
        said(&run(
            &scratch,
            &[
                "list",
                "--add",
                "Friends",
                "--from",
                addresses_text,
                "--check"
            ]
        )),
        (
            1,
            "For Friends: would add 0, keep 0 and replace 0.\n",
            format!(
                "Sniffer couldn't read {addresses_text}: line 2 isn't an IPv4 or IPv6 address\n\
                 Sniffer couldn't read {addresses_text}: line 4 isn't an IPv4 or IPv6 address\n"
            )
            .as_str()
        )
    );
    assert_eq!(
        run(
            &scratch,
            &["list", "--add", "Friends", "--from", addresses_text]
        )
        .code,
        1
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

#[test]
fn leaves_no_export_file_when_its_write_fails_so_the_next_export_succeeds() {
    let scratch = Scratch::new();
    let path = scratch.path().join("notebook.json");
    let path_text = path.to_str().expect("a text path");
    let parts = parts_of(&scratch);
    let host = testing::host()
        .assembling(&parts)
        .saving(&SavedFile::save_cut_short);
    let (mut output, mut errors) = (Vec::new(), Vec::new());
    let arguments = ["export".to_owned(), path_text.to_owned()];
    assert_eq!(command::run(&arguments, &mut output, &mut errors, &host), 1);
    assert_eq!(output, Vec::<u8>::new());
    assert_eq!(
        String::from_utf8(errors).ok(),
        Some(format!(
            "Sniffer couldn't write {path_text}: {}\n",
            io::Error::from(ErrorKind::StorageFull)
        ))
    );
    let left: Vec<String> = fs::read_dir(scratch.path())
        .expect("the scratch folder reads")
        .filter_map(|entry| Some(entry.ok()?.file_name().to_string_lossy().into_owned()))
        .filter(|name| name.starts_with("notebook.json"))
        .collect();
    assert_eq!(left, Vec::<String>::new());
    let retried = run(&scratch, &["export", path_text]);
    assert_eq!(retried.code, 0, "{}", retried.errors);
    assert!(
        fs::read_to_string(&path)
            .expect("the exported notebook")
            .starts_with("{\"format\":\"sniffer-notebook\""),
    );
}

#[test]
fn refuses_a_missing_file_and_each_bad_command_line() {
    let scratch = Scratch::new();
    let missing = scratch.path().join("nowhere.json");
    let missing_text = missing.to_str().expect("a text path");
    let imported = run(&scratch, &["import", missing_text]);
    assert_eq!(imported.code, 1);
    assert!(
        imported
            .errors
            .starts_with(&format!("Sniffer couldn't read {missing_text}: ")),
        "{}",
        imported.errors
    );
    let missing_list_path = scratch.path().join("nowhere.txt");
    let missing_list_text = missing_list_path.to_str().expect("a text path");
    let listed = run(
        &scratch,
        &["list", "--add", "Friends", "--from", missing_list_text],
    );
    assert_eq!(listed.code, 1);
    assert!(
        listed
            .errors
            .starts_with(&format!("Sniffer couldn't read {missing_list_text}: ")),
        "{}",
        listed.errors
    );
    let addresses = scratch.path().join("addresses.txt");
    fs::write(&addresses, "203.0.113.7\n").expect("an address list");
    let addresses_text = addresses.to_str().expect("a text path");
    for (arguments, sentence) in [
        (&["import"][..], "import takes one file to read."),
        (
            &["import", "a.json", "b.json"],
            "import takes one file to read.",
        ),
        (
            &["import", "a.json", "--replace", "--replace"],
            "--replace is given twice.",
        ),
        (
            &["import", "a.json", "--check", "--check"],
            "--check is given twice.",
        ),
        (&["import", "a.json", "--nope"], "Unknown option --nope."),
        (&["export"], "export takes one file to write to."),
        (
            &["list", "--from", addresses_text],
            "--from needs --add LIST.",
        ),
        (
            &[
                "list",
                "--peer",
                "203.0.113.7",
                "--add",
                "Friends",
                "--from",
                addresses_text,
            ],
            "list takes --from with --add, not with --peer.",
        ),
        (
            &["list", "--peer", "203.0.113.7"],
            "list takes --add or --remove.",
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
                "list",
                "--add",
                "Friends",
                "--from",
                addresses_text,
                "--check",
                "--check",
            ],
            "--check is given twice.",
        ),
    ] {
        let outcome = run(&scratch, arguments);
        assert_eq!(
            outcome.code, 2,
            "{arguments:?}: {}{}",
            outcome.output, outcome.errors
        );
        assert!(
            outcome.errors.starts_with(&format!("{sentence}\nUsage: ")),
            "{arguments:?}: {}",
            outcome.errors
        );
    }
    let empty = scratch.path().join("empty.txt");
    fs::write(&empty, "203.0.113.7\n").expect("an address list");
    let empty_text = empty.to_str().expect("a text path");
    assert_eq!(
        said(&run(
            &scratch,
            &["list", "--add", " ", "--from", empty_text]
        )),
        (1, "", "A list needs a name.\n")
    );
}

#[test]
fn reads_check_where_it_stands_like_every_other_option() {
    let scratch = Scratch::new();
    let addresses = scratch.path().join("addresses.txt");
    fs::write(&addresses, "203.0.113.7\n").expect("an address list");
    let addresses_text = addresses.to_str().expect("a text path");
    for (arguments, sentence) in [
        (
            &[
                "list",
                "--add",
                "--check",
                "Friends",
                "--from",
                addresses_text,
            ][..],
            "--add needs a value.",
        ),
        (
            &["list", "--nope", "--check", "--check"],
            "Unknown option --nope.",
        ),
    ] {
        let outcome = run(&scratch, arguments);
        assert_eq!(
            outcome.code, 2,
            "{arguments:?}: {}{}",
            outcome.output, outcome.errors
        );
        assert!(
            outcome.errors.starts_with(&format!("{sentence}\nUsage: ")),
            "{arguments:?}: {}",
            outcome.errors
        );
    }
}

#[test]
fn refuses_a_list_name_before_it_reads_the_file() {
    let scratch = Scratch::new();
    let missing = scratch.path().join("missing.txt");
    let missing_text = missing.to_str().expect("a text path");
    assert_eq!(
        said(&run(
            &scratch,
            &["list", "--add", " ", "--from", missing_text]
        )),
        (1, "", "A list needs a name.\n")
    );
}

#[test]
fn refuses_a_blank_list_name_without_opening_the_notebook() {
    for flag in ["--add", "--remove"] {
        let refused = run_creating(
            &["list", "--peer", "203.0.113.7", flag, " "],
            || {
                TestEngine::default()
                    .with_folders(Err(FolderError::Windows(Message::new(
                        "Element not found.",
                    ))))
                    .parts()
            },
            "",
        );
        assert_eq!(said(&refused), (1, "", "A list needs a name.\n"), "{flag}");
    }
}

#[test]
fn refuses_a_list_name_longer_than_it_keeps_when_adding_or_removing_a_peer() {
    let scratch = Scratch::new();
    let long_name = "a".repeat(LONGEST_LIST_NAME + 1);
    for flag in ["--add", "--remove"] {
        assert_eq!(
            said(&run(
                &scratch,
                &["list", "--peer", "203.0.113.7", flag, &long_name]
            )),
            (1, "", "A list name holds at most 256 bytes.\n"),
            "{flag}"
        );
    }
}

#[test]
fn adds_a_peer_to_a_list_whose_name_is_as_long_as_it_keeps() {
    let scratch = Scratch::new();
    let longest_name = "a".repeat(LONGEST_LIST_NAME);
    assert_eq!(
        said(&run(
            &scratch,
            &["list", "--peer", "203.0.113.7", "--add", &longest_name]
        )),
        (
            0,
            format!("Added 203.0.113.7 to {longest_name}.\n").as_str(),
            ""
        )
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
        without_country(&run(&scratch, &["peer", "--peer", peer])),
        (
            0,
            "2001:4860:4860::8888\nLabel: Friend\nNote: none\nLists: Friends\nNever seen.\n"
                .to_owned(),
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
            "This command needs --peer PEER.\nUsage: sniffer label --peer PEER [--text TEXT] [--json]\n"
        )
    );
    assert_eq!(
        said(&run(&scratch, &["note", "--peer", "example.com"])),
        (
            2,
            "",
            "--peer takes an IP address, one of your labels or a row number from sniffer history, not example.com.\nUsage: sniffer note --peer PEER [--text TEXT] [--json]\n"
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
            "list takes --add or --remove, not both.\nUsage: sniffer list (--peer PEER --add LIST | --peer PEER --remove LIST | --add LIST --from FILE [--check]) [--json]\n"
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
            "choose needs --adapter, --device or --mirror.\nUsage: sniffer choose (--adapter (ID | automatic) | --device (HARDWARE | all) | --mirror (on | off)) [--json]\n"
        )
    );
    assert_eq!(
        said(&run(&scratch, &["choose", "--device", "not-a-device"])),
        (
            2,
            "",
            "--device takes a hardware address, not not-a-device.\nUsage: sniffer choose (--adapter (ID | automatic) | --device (HARDWARE | all) | --mirror (on | off)) [--json]\n"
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
fn refuses_a_mirror_word_other_than_on_or_off() {
    let scratch = Scratch::new();
    assert_eq!(
        said(&run(&scratch, &["choose", "--mirror", "maybe"])),
        (
            2,
            "",
            "--mirror takes on or off, not maybe.\nUsage: sniffer choose (--adapter (ID | automatic) | --device (HARDWARE | all) | --mirror (on | off)) [--json]\n"
        )
    );
}

#[test]
fn remembers_switch_mirroring_and_shows_it_in_watch_after_a_restart() {
    let scratch = Scratch::new();
    let prepared = run_watching(&scratch, &["lists"]);
    assert_eq!(prepared.code, 0, "{}", prepared.errors);
    let chosen = run_watching(&scratch, &["choose", "--mirror", "on"]);
    assert_eq!(
        said(&chosen),
        (
            0,
            "Sniffer will open the adapter in promiscuous mode, to hear what a switch mirrors to it.\n",
            ""
        )
    );
    let watched = run_watching(&scratch, &["watch", "--for", "1"]);
    assert_eq!(watched.code, 0, "{}", watched.errors);
    assert!(
        watched
            .output
            .contains("\nMirroring: on, so the adapter hears"),
        "{}",
        watched.output
    );
    let off = run_watching(&scratch, &["choose", "--mirror", "OFF"]);
    assert_eq!(
        said(&off),
        (
            0,
            "Sniffer will open the adapter without promiscuous mode.\n",
            ""
        )
    );
    let quiet_watched = run_watching(&scratch, &["watch", "--for", "1"]);
    assert_eq!(quiet_watched.code, 0, "{}", quiet_watched.errors);
    assert!(
        !quiet_watched.output.contains("Mirroring"),
        "{}",
        quiet_watched.output
    );
}

#[test]
fn remembers_the_device_to_watch_and_names_it_after_a_restart() {
    let scratch = Scratch::new();
    let prepared = run_watching(&scratch, &["lists"]);
    assert_eq!(prepared.code, 0, "{}", prepared.errors);
    let chosen = run_watching(&scratch, &["choose", "--device", "28-6f-b9-01-02-03"]);
    assert_eq!(
        said(&chosen),
        (
            0,
            "Sniffer will count only the packets of 28:6F:B9:01:02:03.\n",
            ""
        )
    );
    let watched = run_watching(&scratch, &["watch", "--for", "1"]);
    assert_eq!(watched.code, 0, "{}", watched.errors);
    assert!(
        watched
            .output
            .contains("Watching 28:6F:B9:01:02:03, Nokia Shanghai Bell Co., Ltd.\n"),
        "{}",
        watched.output
    );
    let all = run_watching(&scratch, &["choose", "--device", "ALL"]);
    assert_eq!(
        said(&all),
        (0, "Sniffer will count every device's packets.\n", "")
    );
    let quiet_watched = run_watching(&scratch, &["watch", "--for", "1"]);
    assert_eq!(quiet_watched.code, 0, "{}", quiet_watched.errors);
    assert!(
        !quiet_watched.output.contains("Watching"),
        "{}",
        quiet_watched.output
    );
}

fn hostile_registry() -> ScriptedNetwork {
    let pages = ServedPages::default();
    pages.serve_containing(
        "oui.csv",
        Page::answering(
            200,
            b"Registry,Assignment,Organization Name,Organization Address\r\nMA-L,286FB9,Evil\x1b[2J\x1b]0;owned\x07 Corp,Nowhere\r\n",
        ),
    );
    ScriptedNetwork::serving(pages)
}

#[test]
fn the_watching_line_cannot_send_an_escape_sequence_to_the_terminal() {
    let scratch = Scratch::new();
    let folders = scratch.folders();
    let parts = move || {
        TestEngine::default()
            .watching(hostile_registry())
            .capturing(TestCapture::with(
                vec![wi_fi()],
                Opening::Delivers(Vec::new()),
            ))
            .with_folders(Ok(folders.clone()))
            .parts()
    };
    let run = |arguments: &[&str]| run_creating(arguments, parts.clone(), "");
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
    for (given, expected) in [
        ("28:6F:B9:01:02:03", "28:6F:B9:01:02:03"),
        ("28-fc-b9-01-02-03", "28:FC:B9:01:02:03"),
        ("28fc.b901.0203", "28:FC:B9:01:02:03"),
        ("28fcb9010203", "28:FC:B9:01:02:03"),
    ] {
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
            from_device("74.125.250.129", SONY),
            from_device("203.0.113.9", PHONE),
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
    let event = Observation::Datagram(Datagram {
        sender_hardware: None,
        local_hardware: None,
        time: heard_at(),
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
fn peer_json_writes_every_traffic_field_of_a_stored_session() {
    let scratch = Scratch::new();
    let start = heard_at();
    let event = |direction, bytes, milliseconds, remote| {
        Observation::Datagram(Datagram {
            direction,
            bytes,
            time: start + Duration::from_millis(milliseconds),
            ports: Ports {
                local: 3074,
                remote,
            },
            ..Datagram::sample("74.125.250.129".parse().expect("an address"))
        })
    };
    let watched = run_on(
        &scratch,
        &["watch", "--for", "1"],
        vec![
            event(Direction::Sent, 48, 0, 3074),
            event(Direction::Received, 60, 0, 3074),
            event(Direction::Received, 70, 10, 3075),
            event(Direction::Sent, 52, 20, 3076),
            event(Direction::Received, 80, 30, 3076),
        ],
    );
    assert_eq!(watched.code, 0, "{}{}", watched.output, watched.errors);
    let peer = run(&scratch, &["peer", "--peer", "74.125.250.129", "--json"]);
    assert_eq!(peer.code, 0, "{}", peer.errors);
    assert!(
        peer.output.ends_with(
            "\"sessions\":[{\"sniff\":1,\"session_first_seen\":\"2025-11-07T14:16:25Z\",\"session_last_seen\":\"2025-11-07T14:16:25.03Z\",\"sent_bytes\":100,\"sent_packets\":2,\"sent_smallest_packet\":48,\"sent_largest_packet\":52,\"sent_packets_peak\":2,\"sent_packets_peak_bytes\":100,\"sent_packets_peak_at\":\"2025-11-07T14:16:25Z\",\"sent_bytes_peak_packets\":2,\"sent_bytes_peak\":100,\"sent_bytes_peak_at\":\"2025-11-07T14:16:25Z\",\"received_bytes\":210,\"received_packets\":3,\"received_smallest_packet\":60,\"received_largest_packet\":80,\"received_packets_peak\":3,\"received_packets_peak_bytes\":210,\"received_packets_peak_at\":\"2025-11-07T14:16:25Z\",\"received_bytes_peak_packets\":3,\"received_bytes_peak\":210,\"received_bytes_peak_at\":\"2025-11-07T14:16:25Z\",\"remote_ports_first\":3074,\"remote_ports_last\":3076,\"remote_ports_between\":\"3075\",\"remote_ports_has_more\":false,\"remote_ports_changes\":2,\"local_ports_first\":3074,\"local_ports_last\":3074,\"local_ports_between\":\"\",\"local_ports_has_more\":false,\"local_ports_changes\":0,\"received_gap_count\":2,\"received_gap_smallest\":10000,\"received_gap_lower_quartile\":10000,\"received_gap_median\":10000,\"received_gap_upper_quartile\":20000,\"received_gap_largest\":20000}]}}\n",
        ),
        "{}",
        peer.output
    );
}

fn heard_from_google(direction: Direction, bytes: u16) -> Observation {
    Observation::Datagram(Datagram {
        direction,
        bytes,
        time: heard_at(),
        ..Datagram::sample("74.125.250.129".parse().expect("an address"))
    })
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
    let watched = run_on(
        &scratch,
        &["watch", "--columns", "all", "--for", "1"],
        vec![
            heard_from_google(Direction::Sent, 48),
            heard_from_google(Direction::Received, 60),
        ],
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
            "1. 74.125.250.129 Seen in 1 sniff, 1 join, 0 rejoins, first 2025-11-07 14:16, last 2025-11-07 14:16\n",
            ""
        )
    );
    let peer = run(&scratch, &["peer", "--peer", "74.125.250.129"]);
    for line in [
        "  Sniff 1, from 2025-11-07 14:16 to 2025-11-07 14:16, sent 48 B, 1 packet, received 60 B, 1 packet\n",
        "  Peer ports: first 3074, last 3074, between none, 0 changes\n",
        "  Console ports: first 3074, last 3074, between none, 0 changes\n",
        "  Highest sent: 1 packet/s at 2025-11-07 14:16, 48 B/s at 2025-11-07 14:16\n",
        "  Highest received: 1 packet/s at 2025-11-07 14:16, 60 B/s at 2025-11-07 14:16\n",
        "    Sent packet sizes: 48 B smallest, 48.0 B average, 48 B largest\n",
        "    Received packet sizes: 60 B smallest, 60.0 B average, 60 B largest\n",
    ] {
        assert!(peer.output.contains(line), "{line}\n{}", peer.output);
    }
    for (setting, value) in [
        ("formats.dates", "weekday"),
        ("formats.clock", "12-hour"),
        ("formats.numbers", "point-comma"),
        ("formats.zone", "utc"),
    ] {
        assert_eq!(run(&scratch, &["set", setting, value]).code, 0, "{setting}");
    }
    assert_eq!(
        said(&run(&scratch, &["history"])),
        (
            0,
            "1. 74.125.250.129 Seen in 1 sniff, 1 join, 0 rejoins, first Friday, 7 November 2025 2:16 PM UTC, last Friday, 7 November 2025 2:16 PM UTC\n",
            ""
        )
    );
    let reformatted = run(&scratch, &["peer", "--peer", "74.125.250.129"]);
    assert!(
        reformatted
            .output
            .contains("    Sent packet sizes: 48 B smallest, 48,0 B average, 48 B largest\n"),
        "{}",
        reformatted.output
    );
    let history = run(&scratch, &["history", "--json"]);
    assert_eq!(
        said(&history),
        (
            0,
            "{\"peers\":[{\"row\":1,\"address\":\"74.125.250.129\",\"first_seen\":\"2025-11-07T14:16:25Z\",\"last_seen\":\"2025-11-07T14:16:25Z\",\"sniffs\":1,\"joins\":1,\"rejoins\":0}]}\n",
            ""
        )
    );
    reference::assert_documented("history", &history.output);
}

#[test]
fn peer_json_prints_one_documented_line_with_the_column_names_of_watch_save() {
    let scratch = Scratch::new();
    run_cleanly(
        &scratch,
        &["label", "--peer", "74.125.250.129", "--text", "Google"],
    );
    let watched = run_on(
        &scratch,
        &["watch", "--columns", "all", "--for", "1"],
        vec![
            heard_from_google(Direction::Sent, 48),
            heard_from_google(Direction::Received, 60),
        ],
    );
    assert_eq!(watched.code, 0, "{}{}", watched.output, watched.errors);
    let peer_json = run(&scratch, &["peer", "--peer", "74.125.250.129", "--json"]);
    assert_eq!(peer_json.code, 0, "{}", peer_json.errors);
    for part in [
        "{\"address\":\"74.125.250.129\",\"label\":\"Google\",\"note\":null,\"lists\":[],",
        "\"sighting\":{\"address\":\"74.125.250.129\",\"country\":\"US\",",
        "\"label\":\"Google\",\"owner\":",
        "\"history\":{\"first_seen\":\"2025-11-07T14:16:25Z\",\"last_seen\":\"2025-11-07T14:16:25Z\",\"sniffs\":1,\"joins\":1,\"rejoins\":0,",
        "\"sessions\":[{\"sniff\":1,\"session_first_seen\":\"2025-11-07T14:16:25Z\",\"session_last_seen\":\"2025-11-07T14:16:25Z\",\"sent_bytes\":48,\"sent_packets\":1,\"sent_smallest_packet\":48,\"sent_largest_packet\":48,\"sent_packets_peak\":1,\"sent_packets_peak_bytes\":48,\"sent_packets_peak_at\":\"2025-11-07T14:16:25Z\",",
        "\"remote_ports_first\":3074,\"remote_ports_last\":3074,\"remote_ports_between\":\"\",\"remote_ports_has_more\":false,\"remote_ports_changes\":0,",
    ] {
        assert!(
            peer_json.output.contains(part),
            "{part}\n{}",
            peer_json.output
        );
    }
    assert_eq!(peer_json.output.lines().count(), 1);
    reference::assert_documented_with_rows("peer", &peer_json.output, &["sighting"]);
    let columns = export::csv(&Sightings::default(), clock());
    let column_names: Vec<&str> = columns.trim_end().split(',').collect();
    let paths = json_paths(&peer_json.output).expect("the peer prints JSON");
    for key in paths
        .iter()
        .filter_map(|path| path.strip_prefix("history.sessions."))
    {
        assert!(
            key == "sniff" || column_names.contains(&key),
            "{key} is no name watch --save uses"
        );
    }
}

fn two_peers_in_history(scratch: &Scratch) {
    let heard = |remote: &str, seconds: u64| {
        [Direction::Sent, Direction::Received].map(|direction| {
            Observation::Datagram(Datagram {
                direction,
                bytes: 60,
                time: after_epoch(Duration::from_secs(
                    HEARD_AT_SECONDS.saturating_add(seconds),
                )),
                ..Datagram::sample(remote.parse().expect("an address"))
            })
        })
    };
    let watched = run_on(
        scratch,
        &["watch", "--columns", "all", "--for", "1"],
        [heard(OLDER_PEER, 0), heard(NEWER_PEER, 10)].concat(),
    );
    assert_eq!(watched.code, 0, "{}{}", watched.output, watched.errors);
    let history = run(scratch, &["history"]);
    let addresses: Vec<&str> = history
        .output
        .lines()
        .filter_map(|line| line.split(' ').nth(1))
        .collect();
    assert_eq!(addresses, [NEWER_PEER, OLDER_PEER]);
}

fn exported(scratch: &Scratch, name: &str) -> String {
    let path = scratch.path().join(name);
    let path_text = path.to_str().expect("a text path");
    assert_eq!(run(scratch, &["export", path_text]).code, 0);
    fs::read_to_string(path_text).expect("an exported notebook")
}

#[test]
fn names_a_peer_by_address_by_label_in_any_case_or_by_its_row_in_history() {
    let scratch = Scratch::new();
    two_peers_in_history(&scratch);
    for (arguments, saved) in [
        (
            &["label", "--peer", OLDER_PEER, "--text", "Friend"][..],
            format!("Saved {OLDER_PEER}'s label, Friend.\n"),
        ),
        (
            &["note", "--peer", "fRiEnD", "--text", "By label"],
            format!("Saved {OLDER_PEER}'s note.\n"),
        ),
        (
            &["note", "--peer", "1", "--text", "By row"],
            format!("Saved {NEWER_PEER}'s note.\n"),
        ),
        (
            &["list", "--peer", "2", "--add", "Friends"],
            format!("Added {OLDER_PEER} to Friends.\n"),
        ),
        (
            &["label", "--peer", "2", "--text", "Row two"],
            format!("Saved {OLDER_PEER}'s label, Row two.\n"),
        ),
    ] {
        assert_eq!(said(&run(&scratch, arguments)), (0, saved.as_str(), ""));
    }
    let by_label = run(&scratch, &["peer", "--peer", "row TWO"]);
    assert_eq!(by_label.code, 0, "{}", by_label.errors);
    let lines: Vec<&str> = by_label.output.lines().take(4).collect();
    assert_eq!(
        lines,
        [
            OLDER_PEER,
            "Label: Row two",
            "Note: By label",
            "Lists: Friends"
        ]
    );
    let by_row = run(&scratch, &["peer", "--peer", "1"]);
    assert_eq!(by_row.code, 0, "{}", by_row.errors);
    let row_lines: Vec<&str> = by_row.output.lines().take(3).collect();
    assert_eq!(row_lines, [NEWER_PEER, "Label: none", "Note: By row"]);
}

#[test]
fn a_label_that_is_a_number_wins_over_the_row_of_that_number() {
    let scratch = Scratch::new();
    two_peers_in_history(&scratch);
    assert_eq!(
        run(&scratch, &["label", "--peer", NEWER_PEER, "--text", "2"]).code,
        0
    );
    assert_eq!(
        said(&run(&scratch, &["note", "--peer", "2", "--text", "Hi"])),
        (0, format!("Saved {NEWER_PEER}'s note.\n").as_str(), "")
    );
}

#[test]
fn a_label_two_peers_share_stops_the_command_with_exit_3_and_changes_nothing() {
    let scratch = Scratch::new();
    two_peers_in_history(&scratch);
    for peer in [OLDER_PEER, NEWER_PEER] {
        run_cleanly(&scratch, &["label", "--peer", peer, "--text", "Rival"]);
    }
    let before = exported(&scratch, "before.json");
    let sentence = format!(
        "More than one peer has the label rival, so nothing changed: {OLDER_PEER}, {NEWER_PEER}. Give one of their addresses.\n"
    );
    let refused = run(&scratch, &["label", "--peer", "rival", "--text", "Other"]);
    assert_eq!(said(&refused), (3, "", sentence.as_str()));
    assert_eq!(
        run(&scratch, &["label", "--peer", "RIVAL", "--text", "Other"]).code,
        3
    );
    for arguments in [
        &["note", "--peer", "rival", "--text", "x"][..],
        &["list", "--peer", "rival", "--add", "Friends"],
        &["peer", "--peer", "rival"],
    ] {
        assert_eq!(run(&scratch, arguments).code, 3, "{arguments:?}");
    }
    let json = run(&scratch, &["label", "--peer", "rival", "--json"]);
    assert_eq!(json.code, 3);
    assert_eq!(
        json.errors,
        format!(
            "{{\"error\":{{\"code\":\"ambiguous_peer\",\"message\":\"{}\"}}}}\n",
            sentence.trim_end()
        )
    );
    assert_eq!(exported(&scratch, "after.json"), before);
}

#[test]
fn refuses_text_that_is_no_address_label_or_row() {
    let scratch = Scratch::new();
    two_peers_in_history(&scratch);
    for given in ["nobody", "0", "3", "-1"] {
        let outcome = run(&scratch, &["note", "--peer", given, "--text", "x"]);
        assert_eq!(
            said(&outcome),
            (
                2,
                "",
                format!(
                    "--peer takes an IP address, one of your labels or a row number from sniffer history, not {given}.\nUsage: sniffer note --peer PEER [--text TEXT] [--json]\n"
                )
                .as_str()
            )
        );
    }
}

#[test]
fn says_why_a_label_cannot_be_read_when_the_notebook_is_newer() {
    let scratch = Scratch::new();
    assert_eq!(
        run(
            &scratch,
            &["label", "--peer", OLDER_PEER, "--text", "Friend"]
        )
        .code,
        0
    );
    let file = scratch.folders().local().join("Sniffer.sqlite");
    let mut bytes = fs::read(&file).expect("a notebook");
    let header = bytes.get_mut(SQLITE_USER_VERSION_BYTES).expect("a header");
    let current = u32::from_be_bytes(<[u8; 4]>::try_from(&*header).expect("four bytes"));
    header.copy_from_slice(&current.saturating_add(1).to_be_bytes());
    fs::write(&file, bytes).expect("a newer notebook");
    let refused = run(&scratch, &["note", "--peer", "friend", "--text", "x"]);
    assert_eq!(refused.code, 1, "{}", refused.errors);
    assert!(refused.errors.contains("newer"), "{}", refused.errors);
}

#[test]
fn peer_prints_packet_sizes_and_none_for_a_direction_without_packets() {
    let scratch = Scratch::new();
    let event = |bytes| {
        Observation::Datagram(Datagram {
            direction: Direction::Sent,
            bytes,
            time: heard_at(),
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
        assert!(peer.output.contains(line), "{line}\n{}", peer.output);
    }
}

#[test]
fn peer_prints_how_many_sessions_it_shared_in_each_period() {
    let scratch = Scratch::new();
    let peer = "74.125.250.129";
    let event = Observation::Datagram(Datagram {
        bytes: 48,
        time: clock() - Duration::from_secs(3_600),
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
    fs::write(&report, NUMBERS_REPORT).expect("the report is written");
    let address = "74.125.250.129";
    let base = heard_at();
    let sized = |seconds: u64, direction, bytes| {
        Observation::Datagram(Datagram {
            direction,
            bytes,
            time: base + Duration::from_secs(seconds),
            ..Datagram::sample(address.parse().expect("an address"))
        })
    };
    let event = |seconds: u64, direction| sized(seconds, direction, 48);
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
            event(5, Direction::Received),
            event(6, Direction::Sent),
            event(10, Direction::Received),
            sized(25, Direction::Received, 67),
            event(70, Direction::Sent),
            event(70, Direction::Received),
            event(80, Direction::Received),
        ],
    );
    assert_eq!(watched.code, 0, "{}{}", watched.output, watched.errors);
    let peers_watched = run_on(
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
    assert_eq!(
        peers_watched.code, 0,
        "{}{}",
        peers_watched.output, peers_watched.errors
    );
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
        wording::date_time(base + Duration::from_secs(100)),
        wording::date_time(base)
    );
    let first_seen = peer
        .output
        .lines()
        .find(|line| line.starts_with("First seen"))
        .expect("a First seen line");
    assert!(first_seen.contains(&first), "{first_seen}");
    let last = format!(
        "{}  {}",
        wording::date_time(base + Duration::from_secs(110)),
        wording::date_time(base + Duration::from_secs(110))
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
        rejoin.contains(&wording::date_time(base + Duration::from_secs(70))),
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
    let base = heard_at();
    let event = |seconds: u64| {
        Observation::Datagram(Datagram {
            bytes: 48,
            time: base + Duration::from_secs(seconds),
            ..Datagram::sample(peer.parse().expect("an address"))
        })
    };
    let first = run_on(
        &scratch,
        &["watch", "--columns", "all", "--for", "1"],
        vec![event(0)],
    );
    assert_eq!(first.code, 0, "{}{}", first.output, first.errors);
    let noted = run(
        &scratch,
        &["note", "--peer", peer, "--text", "modder from Tuesday"],
    );
    assert_eq!(noted.code, 0, "{}", noted.errors);
    let second = run_on(
        &scratch,
        &["watch", "--columns", "all", "--for", "1"],
        vec![event(120)],
    );
    assert_eq!(second.code, 0, "{}{}", second.output, second.errors);
    let header = second
        .output
        .lines()
        .find(|line| line.contains("Seen before"))
        .expect("a Seen before header");
    assert!(header.contains("Note"), "{header}");
    assert!(
        second.output.lines().any(|line| {
            line.contains(peer) && line.contains("1 time") && line.contains("modder from Tuesday")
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
    let base = heard_at();
    let event = |remote: &str, seconds: u64| {
        Observation::Datagram(Datagram {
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
    let later_watched = run_on(&scratch, &["watch", "--for", "1"], vec![event(later, 100)]);
    assert_eq!(
        later_watched.code, 0,
        "{}{}",
        later_watched.output, later_watched.errors
    );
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
    let at_base = format!("{}  {}", wording::date_time(base), wording::date_time(base));
    assert!(first_seen.contains(&at_base), "{first_seen}");
    let last_seen = printed
        .output
        .lines()
        .find(|line| line.starts_with("Last seen"))
        .expect("a Last seen line");
    let last_time = base + Duration::from_secs(10);
    let at_last = format!(
        "{}  {}",
        wording::date_time(last_time),
        wording::date_time(last_time)
    );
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

#[test]
fn peer_prints_the_time_between_the_packets_it_received() {
    let scratch = Scratch::new();
    let peer = "74.125.250.129";
    let base = heard_at();
    let received = |millis| {
        Observation::Datagram(Datagram {
            direction: Direction::Received,
            bytes: 60,
            time: base + Duration::from_millis(millis),
            ..Datagram::sample(peer.parse().expect("an address"))
        })
    };
    let events = vec![
        Observation::Datagram(Datagram {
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
        "Country: United States, from DB-IP dbip-country-lite, ",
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
fn peer_names_the_built_in_country_of_two_home_lines_with_no_city_file() {
    let scratch = Scratch::new();
    for (peer, line) in [
        (
            "165.120.0.1",
            "Country: United Kingdom, from DB-IP dbip-country-lite, ",
        ),
        (
            "90.94.0.1",
            "Country: Spain, from DB-IP dbip-country-lite, ",
        ),
    ] {
        let printed = run(&scratch, &["peer", "--peer", peer]);
        assert_eq!(printed.code, 0, "{}", printed.errors);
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
        Observation::Datagram(Datagram {
            bytes: 48,
            time: heard_at(),
            ..Datagram::sample(remote.parse().expect("an address"))
        })
    };
    let watched = run_on(
        &scratch,
        &["watch", "--columns", "all", "--for", "1"],
        vec![event(google), event("198.51.100.7")],
    );
    assert_eq!(watched.code, 0, "{}{}", watched.output, watched.errors);
    assert!(watched.output.contains("\n2 peers\n"), "{}", watched.output);
    for line in [
        "  Type                     Owner     Organization  Label   Seen before  Note  Session     Stayed\n",
        "  Hosting, Google AS15169  Unlisted  Unknown       Google  Never              Unmeasured  Unknown\n",
        "1 hidden\n",
        "198.51.100.7     Local, IANA, hidden by rule 1: address 198.51.100.7\n",
    ] {
        assert!(watched.output.contains(line), "{line}\n{}", watched.output);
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
        let unhidden = run(&scratch, &["unhide", "type", named]);
        assert_eq!(unhidden.code, 0, "{named}: {}", unhidden.errors);
    }
    for wrong in [
        &["unhide", "colour", "red"][..],
        &["unhide", "address", "nowhere"],
        &["unhide", "address"],
    ] {
        assert_eq!(run(&scratch, wrong).code, 2, "{wrong:?}");
    }
}

#[test]
fn a_command_that_fails_lets_go_of_the_storage_before_it_returns() {
    let scratch = Scratch::new();
    let parts = parts_of(&scratch);
    let host = testing::host().assembling(&parts);
    let outcome = with_engine(&host, |sniffer| {
        hold_storage_until_asked_to_stop(sniffer)
            .started
            .recv_timeout(PATIENCE)
            .expect("the storage thread takes the query");
        Err::<(), CommandFailure>(CommandFailure::Unable("the work failed.".to_owned()))
    });
    assert_eq!(
        outcome,
        Err(CommandFailure::Unable("the work failed.".to_owned()))
    );
    drop(host);
    let second = engine_of(&scratch).build().expect("the storage was let go");
    assert_eq!(second.stop(), Ok(()));
}

#[test]
fn types_switches_a_switched_off_rule_back_on_and_keeps_its_number() {
    let scratch = Scratch::new();
    let hidden = "198.51.100.9";
    let hiding = ["types", "--for", "1", "--hide-address", hidden];
    let added = run(&scratch, &hiding);
    assert_eq!(added.code, 0, "{}", added.errors);
    let sniffer = engine_of(&scratch).build().expect("the engine opens");
    sniffer.turn_rule_off(RuleId(1)).expect("the rule exists");
    assert_eq!(sniffer.stop(), Ok(()));
    let event = Observation::Datagram(Datagram {
        bytes: 48,
        time: heard_at(),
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
    let holder = engine_of(&scratch)
        .build()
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
        testing::engine(TestCapture::with(
            vec![wi_fi()],
            Opening::Delivers(Vec::new()),
        ))
        .parts()
    };
    let host = testing::host().assembling(&parts);
    let (mut closed, mut errors): (&mut [u8], _) = (&mut [], Vec::new());
    let arguments = ["watch".to_owned(), "--for".to_owned(), "1".to_owned()];
    let code = command::run(&arguments, &mut closed, &mut errors, &host);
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
            "choose needs --adapter, --device or --mirror.\nUsage: sniffer choose (--adapter (ID | automatic) | --device (HARDWARE | all) | --mirror (on | off)) [--json]\n"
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
fn refuses_to_take_a_peer_off_a_list_it_is_not_on() {
    let scratch = Scratch::new();
    assert_eq!(
        said(&run(
            &scratch,
            &["list", "--peer", "203.0.113.7", "--remove", "Never"]
        )),
        (1, "", "That peer isn't on that list.\n")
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

proptest! {
    #![proptest_config(fixed(256))]

    #[test]
    fn reads_back_every_peer_it_is_given(ipv4 in any::<u32>(), ipv6 in any::<u128>()) {
        for peer in [
            IpAddr::V4(Ipv4Addr::from_bits(ipv4)),
            IpAddr::V6(Ipv6Addr::from_bits(ipv6)),
        ] {
            let arguments = vec![PEER_FLAG.to_owned(), peer.to_string()];
            let found = options(&arguments, wording::PEER_COMMAND.options).expect("a known option");
            prop_assert_eq!(address(&found), Ok(peer));
        }
    }

    #[test]
    fn reads_any_text_as_a_peer_or_refuses_it(text in any::<String>()) {
        prop_assume!(!text.starts_with("--"));
        let arguments = vec![PEER_FLAG.to_owned(), text.clone()];
        let found = options(&arguments, wording::PEER_COMMAND.options).expect("a known option");
        match text.parse::<IpAddr>() {
            Ok(peer) => prop_assert_eq!(address(&found), Ok(peer), "{}", text),
            Err(_) => prop_assert!(
                matches!(address(&found), Err(CommandFailure::Usage(_))),
                "{}",
                text
            ),
        }
    }
}

#[test]
fn peer_ends_its_text_in_one_newline() {
    let scratch = Scratch::new();
    let outcome = run(&scratch, &["peer", "--peer", "203.0.113.7"]);
    assert_eq!(
        outcome.output.split_once("IP type: ").map(|(head, _)| head),
        Some("203.0.113.7\nLabel: none\nNote: none\nLists: none\n")
    );
    assert!(
        outcome.output.ends_with("\nNever seen.\n"),
        "{}",
        outcome.output
    );
}

#[test]
fn hide_addresses_covers_peers_in_every_line_and_own_addresses_only_with_both_on() {
    const COVERED: &str = "\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}";
    let scratch = Scratch::new();
    let watched = run_on(
        &scratch,
        &["watch", "--for", "1"],
        vec![
            heard_from_google(Direction::Sent, 48),
            heard_from_google(Direction::Received, 60),
        ],
    );
    assert_eq!(watched.code, 0, "{}", watched.errors);
    assert_eq!(
        run(&scratch, &["set", "privacy.addresses", "hidden"]).code,
        0
    );
    assert_eq!(
        said(&run(
            &scratch,
            &["label", "--peer", OLDER_PEER, "--text", "Google"]
        )),
        (
            0,
            format!("Saved {COVERED}'s label, Google.\n").as_str(),
            ""
        )
    );
    assert_eq!(
        said(&run(
            &scratch,
            &["list", "--peer", OLDER_PEER, "--add", "Watch"]
        )),
        (0, format!("Added {COVERED} to Watch.\n").as_str(), "")
    );
    let history = run(&scratch, &["history"]).output;
    assert!(
        history.starts_with(&format!("1. {COVERED} Seen in 1 sniff")),
        "{history}"
    );
    let peer = run(&scratch, &["peer", "--peer", OLDER_PEER]).output;
    assert!(peer.starts_with(&format!("{COVERED}\n")), "{peer}");
    let again = run_on(
        &scratch,
        &["watch", "--for", "1"],
        vec![
            heard_from_google(Direction::Sent, 48),
            heard_from_google(Direction::Received, 60),
        ],
    );
    assert!(again.output.contains(COVERED), "{}", again.output);
    let table = scratch.path().join("table.csv");
    let saved = run_on(
        &scratch,
        &["watch", "--for", "1", "--save", &table.to_string_lossy()],
        vec![
            heard_from_google(Direction::Sent, 48),
            heard_from_google(Direction::Received, 60),
        ],
    );
    assert_eq!(saved.code, 0, "{}", saved.errors);
    let written = fs::read_to_string(&table).expect("the table file");
    assert!(written.contains(COVERED), "{written}");
    assert!(!written.contains(OLDER_PEER), "{written}");
    for outcome in [&history, &peer, &again.output] {
        assert!(!outcome.contains(OLDER_PEER), "{outcome}");
    }
    let adapters = run_on(&scratch, &["adapters"], Vec::new()).output;
    assert!(adapters.contains("192.168.1.17/24"), "{adapters}");
    assert_eq!(
        run(&scratch, &["set", "privacy.own-addresses", "hidden"]).code,
        0
    );
    let covered = run_on(&scratch, &["adapters"], Vec::new()).output;
    assert!(covered.contains(&format!("{COVERED}/24")), "{covered}");
    assert!(!covered.contains("192.168.1.17"), "{covered}");
    assert_eq!(
        run(&scratch, &["set", "privacy.addresses", "shown"]).code,
        0
    );
    let shown = run_on(&scratch, &["adapters"], Vec::new()).output;
    assert!(shown.contains("192.168.1.17/24"), "{shown}");
    assert_eq!(
        said(&run(
            &scratch,
            &["list", "--peer", OLDER_PEER, "--remove", "Watch"]
        )),
        (0, format!("Took {OLDER_PEER} off Watch.\n").as_str(), "")
    );
}
