use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};

use sniffer_engine::VariantArray as _;
use sniffer_engine::alerts::AlertKind;
use sniffer_engine::capture::Observation;
use sniffer_engine::datagram::Datagram;
use sniffer_engine::devices::{NeighbourRow, NeighbourState};
use sniffer_engine::folders::Folders;
use sniffer_engine::line::DEFAULT_TARGET;
use sniffer_engine::lock::Recovered as _;
use sniffer_engine::message::Message;
use sniffer_engine::sniffer::Parts;
use sniffer_engine::storage::refuse_setting;
use sniffer_engine::testing::{
    CONSOLE, FRIEND, GOOGLE, STEADY_DELAY, ScriptedNeighbours, ScriptedPinger, reply_after,
};

use crate::command::tests::reference;
use crate::testing::{
    self, Opening, Outcome, Scratch, TestCapture, hotspot, run_creating, run_notifying, wi_fi,
};
use sniffer_engine::toast::{Blocker, Notice, Refusal, Step};

const NONE_ON: &str = "Alert          State  Tells you when\n\
    new-peer       off    a new peer appears\n\
    listed-peer    off    a peer on one of your lists joins\n\
    listed-rejoin  off    a peer on one of your lists leaves the session and comes back\n\
    new-device     off    a new device appears on the console's network\n\
    line-loss      off    your line starts losing packets\n";

const CONSOLE_HARDWARE: [u8; 6] = [0x28, 0x6F, 0xB9, 0x01, 0x02, 0x03];
const PHONE_HARDWARE: [u8; 6] = [0xB2, 0xE8, 0x59, 0x76, 0x0C, 0x90];
const PHONE: Ipv4Addr = Ipv4Addr::new(192, 168, 137, 31);

fn run(scratch: &Scratch, arguments: &[&str]) -> Outcome {
    let folders = scratch.folders();
    run_creating(
        arguments,
        move || {
            testing::TestEngine::default()
                .with_folders(Ok(folders.clone()))
                .parts()
        },
        "",
    )
}

#[test]
fn names_each_alert_flag_after_the_word_its_kind_saves_under() {
    for &kind in AlertKind::VARIANTS {
        assert_eq!(super::flag(kind), format!("--{}", kind.word()));
    }
}

#[test]
fn lists_every_alert_off_until_you_turn_one_on() {
    let scratch = Scratch::new();
    let outcome = run(&scratch, &["alerts"]);
    assert_eq!(
        (
            outcome.code,
            outcome.output.as_str(),
            outcome.errors.as_str()
        ),
        (0, NONE_ON, "")
    );
}

#[test]
fn lists_or_switches_alerts_as_one_json_object() {
    let scratch = Scratch::new();
    let switched = run(&scratch, &["alerts", "--line-loss", "on", "--json"]);
    assert_eq!(
        (
            switched.code,
            switched.output.as_str(),
            switched.errors.as_str()
        ),
        (
            0,
            "{\"alerts\":[{\"name\":\"line-loss\",\"is_on\":true}]}\n",
            ""
        )
    );
    let listed = run(&scratch, &["alerts", "--json"]);
    assert_eq!(
        listed.output,
        "{\"alerts\":[{\"name\":\"new-peer\",\"is_on\":false},{\"name\":\"listed-peer\",\"is_on\":false},{\"name\":\"listed-rejoin\",\"is_on\":false},{\"name\":\"new-device\",\"is_on\":false},{\"name\":\"line-loss\",\"is_on\":true}]}\n"
    );
    reference::assert_documented("alerts", &listed.output);
}

#[test]
fn turns_alerts_on_and_off_and_remembers_them_in_the_notebook() {
    let scratch = Scratch::new();
    let on = run(
        &scratch,
        &["alerts", "--listed-peer", "on", "--line-loss", "ON"],
    );
    assert_eq!(
        (on.code, on.output.as_str(), on.errors.as_str()),
        (
            0,
            "Sniffer will tell you when a peer on one of your lists joins.\n\
             Sniffer will tell you when your line starts losing packets.\n",
            ""
        )
    );
    let listed = run(&scratch, &["alerts"]);
    assert_eq!(
        listed.output,
        NONE_ON
            .replace("listed-peer    off", "listed-peer    on ")
            .replace("line-loss      off", "line-loss      on ")
    );
    let off = run(&scratch, &["alerts", "--line-loss", "off"]);
    assert_eq!(
        (off.code, off.output.as_str()),
        (
            0,
            "Sniffer won't tell you when your line starts losing packets.\n"
        )
    );
    assert_eq!(
        run(&scratch, &["alerts"]).output,
        NONE_ON.replace("listed-peer    off", "listed-peer    on ")
    );
}

#[test]
fn refuses_a_word_other_than_on_or_off_and_saves_nothing() {
    let scratch = Scratch::new();
    let refused = run(
        &scratch,
        &["alerts", "--new-device", "on", "--new-peer", "maybe"],
    );
    assert_eq!(
        (
            refused.code,
            refused.output.as_str(),
            refused.errors.as_str()
        ),
        (
            2,
            "",
            "--new-peer takes on or off, not maybe.\nUsage: sniffer alerts [--new-peer (on | off)] [--listed-peer (on | off)] [--listed-rejoin (on | off)] [--new-device (on | off)] [--line-loss (on | off)] [--json]\n"
        )
    );
    assert_eq!(run(&scratch, &["alerts"]).output, NONE_ON);
}

#[test]
fn an_alert_set_that_cannot_save_every_switch_saves_none() {
    let scratch = Scratch::new();
    assert_eq!(
        refuse_setting(&scratch.folders(), "alert-line-loss"),
        Ok(())
    );
    let refused = run(
        &scratch,
        &["alerts", "--listed-peer", "on", "--line-loss", "on"],
    );
    assert_eq!(
        (
            refused.code,
            refused.output.as_str(),
            refused.errors.as_str()
        ),
        (
            1,
            "",
            "Sniffer couldn't use its storage: the disk said no\n"
        )
    );
    assert_eq!(run(&scratch, &["alerts"]).output, NONE_ON);
}

#[test]
fn refuses_an_alert_it_does_not_have() {
    let scratch = Scratch::new();
    let refused = run(&scratch, &["alerts", "--new-player", "on"]);
    assert_eq!((refused.code, refused.output.as_str()), (2, ""));
    assert!(
        refused
            .errors
            .starts_with("Unknown option --new-player.\nUsage: sniffer alerts "),
        "{}",
        refused.errors
    );
}

fn peer(remote: Ipv4Addr) -> Observation {
    Observation::Datagram(Datagram::sample(remote.into()))
}

fn row(hardware: [u8; 6], address: Ipv4Addr) -> NeighbourRow {
    NeighbourRow {
        hardware,
        addresses: vec![address.into()],
        state: NeighbourState::Usable,
    }
}

fn watching(
    folders: Folders,
    capture: TestCapture,
    neighbours: ScriptedNeighbours,
    pinger: ScriptedPinger,
) -> impl Fn() -> Parts + Send + 'static {
    move || {
        testing::TestEngine::default()
            .capturing(capture.clone())
            .naming(neighbours.clone())
            .pinging(pinger.clone())
            .with_folders(Ok(folders.clone()))
            .parts()
    }
}

fn watched(parts: impl Fn() -> Parts + Send + 'static) -> Vec<String> {
    let outcome = run_creating(&["watch", "--for", "2"], parts, "");
    assert_eq!(outcome.code, 0, "{}", outcome.errors);
    outcome
        .output
        .lines()
        .filter(|line| line.starts_with("Alert: "))
        .map(str::to_owned)
        .collect()
}

#[test]
fn watch_prints_a_line_for_each_peer_alert_that_is_on_and_none_while_every_alert_is_off() {
    let scratch = Scratch::new();
    let events = vec![peer(GOOGLE), peer(FRIEND)];
    let parts = |folders: Folders| {
        watching(
            folders,
            TestCapture::with(vec![wi_fi()], Opening::Delivers(events.clone())),
            ScriptedNeighbours::default(),
            ScriptedPinger::default(),
        )
    };
    assert_eq!(watched(parts(scratch.folders())), Vec::<String>::new());
    turned_on(&scratch);
    assert_eq!(
        watched(parts(scratch.folders())),
        [
            "Alert: new peer 8.8.8.8.",
            "Alert: new peer 203.0.113.7.",
            "Alert: 203.0.113.7 joined, and is on your list Avoid.",
        ]
    );
}

#[test]
fn watch_prints_a_new_device_and_a_line_loss_once_in_the_frame_that_first_sees_them() {
    let scratch = Scratch::new();
    let on = run(
        &scratch,
        &["alerts", "--new-device", "on", "--line-loss", "on"],
    );
    assert_eq!(on.code, 0, "{}", on.errors);
    let neighbours = ScriptedNeighbours::showing(vec![row(CONSOLE_HARDWARE, CONSOLE)]).then(vec![
        row(CONSOLE_HARDWARE, CONSOLE),
        row(PHONE_HARDWARE, PHONE),
    ]);
    let parts = watching(
        scratch.folders(),
        TestCapture::with(vec![hotspot()], Opening::Delivers(vec![peer(GOOGLE)])),
        neighbours,
        ScriptedPinger::replying([
            reply_after(DEFAULT_TARGET, Some(STEADY_DELAY)),
            reply_after(DEFAULT_TARGET, None),
        ]),
    );
    assert_eq!(
        watched(parts),
        [
            "Alert: new device B2:E8:59:76:0C:90 at 192.168.137.31.",
            "Alert: your line lost an echo to 1.1.1.1, 1 of 2 lost.",
        ]
    );
}

fn notified(
    parts: impl Fn() -> Parts + Send + 'static,
    answer: Result<(), Refusal>,
) -> (Vec<Notice>, String) {
    notified_with(&["watch", "--for", "2"], parts, answer)
}

fn notified_with(
    arguments: &[&str],
    parts: impl Fn() -> Parts + Send + 'static,
    answer: Result<(), Refusal>,
) -> (Vec<Notice>, String) {
    let sent = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&sent);
    let outcome = run_notifying(
        arguments,
        parts,
        "",
        testing::is_never_interrupted,
        move |notice: &Notice| {
            recorded.lock().recovered().push(notice.clone());
            answer.clone()
        },
    );
    assert_eq!(outcome.code, 0, "{}", outcome.errors);
    let notices = sent.lock().recovered().clone();
    (notices, outcome.output)
}

fn peers_watched(scratch: &Scratch) -> impl Fn() -> Parts + Send + 'static {
    watching(
        scratch.folders(),
        TestCapture::with(
            vec![wi_fi()],
            Opening::Delivers(vec![peer(GOOGLE), peer(FRIEND)]),
        ),
        ScriptedNeighbours::default(),
        ScriptedPinger::default(),
    )
}

fn turned_on(scratch: &Scratch) {
    let on = run(
        scratch,
        &["alerts", "--new-peer", "on", "--listed-peer", "on"],
    );
    assert_eq!(on.code, 0, "{}", on.errors);
    let listed = run(
        scratch,
        &["list", "--peer", "203.0.113.7", "--add", "Avoid"],
    );
    assert_eq!(listed.code, 0, "{}", listed.errors);
}

#[test]
fn watch_raises_one_notification_for_each_kind_of_alert_in_a_frame() {
    let scratch = Scratch::new();
    turned_on(&scratch);
    let (notices, output) = notified(peers_watched(&scratch), Ok(()));
    assert_eq!(
        notices,
        [
            Notice {
                title: "2 new peers".to_owned(),
                body: "8.8.8.8, 203.0.113.7".to_owned(),
            },
            Notice {
                title: "Listed peer joined".to_owned(),
                body: "203.0.113.7 (Avoid)".to_owned(),
            },
        ]
    );
    assert!(!output.contains("Windows isn\u{2019}t showing"), "{output}");
    assert!(!output.contains("Windows wouldn\u{2019}t show"), "{output}");
}

#[test]
fn watch_raises_the_same_notifications_when_it_prints_json() {
    let scratch = Scratch::new();
    turned_on(&scratch);
    let (notices, output) = notified_with(
        &["watch", "--for", "2", "--json"],
        peers_watched(&scratch),
        Ok(()),
    );
    assert_eq!(
        notices
            .iter()
            .map(|notice| notice.title.as_str())
            .collect::<Vec<_>>(),
        ["2 new peers", "Listed peer joined"]
    );
    assert!(output.starts_with('{'), "{output}");
}

#[test]
fn watch_raises_no_notification_while_every_alert_is_off() {
    let scratch = Scratch::new();
    let (notices, output) = notified(peers_watched(&scratch), Ok(()));
    assert_eq!(notices, []);
    assert!(!output.contains("Alert"), "{output}");
}

#[test]
fn watch_says_once_why_windows_would_not_show_the_notifications() {
    let scratch = Scratch::new();
    turned_on(&scratch);
    let (notices, output) = notified(
        peers_watched(&scratch),
        Err(Refusal::Off(Blocker::YourAccount)),
    );
    assert_eq!(notices.len(), 2);
    let sentence = "Windows isn\u{2019}t showing notifications for your account. Turn them on in Settings > System > Notifications.";
    assert_eq!(output.lines().filter(|line| *line == sentence).count(), 1);
    assert_eq!(
        output
            .lines()
            .filter(|line| line.starts_with("Alert: "))
            .count(),
        3
    );
}

#[test]
fn watch_ends_each_alert_and_each_refusal_with_a_newline() {
    let scratch = Scratch::new();
    turned_on(&scratch);
    let (_, output) = notified(
        peers_watched(&scratch),
        Err(Refusal::Off(Blocker::YourAccount)),
    );
    for expected in [
        "Alert: new peer 8.8.8.8.\nAlert: new peer 203.0.113.7.\nAlert: 203.0.113.7 joined, and is on your list Avoid.\n",
        "Notifications.\n",
    ] {
        assert!(output.contains(expected), "{expected}\n{output}");
    }
}

#[test]
fn watch_says_what_windows_answered_when_a_notification_failed() {
    let scratch = Scratch::new();
    turned_on(&scratch);
    let (_, output) = notified(
        peers_watched(&scratch),
        Err(Refusal::Failed {
            step: Step::Send,
            why: Message::new("Element not found."),
        }),
    );
    assert_eq!(
        output
            .lines()
            .filter(|line| *line
                == "Windows wouldn\u{2019}t show the notification, sending it: Element not found.")
            .count(),
        1,
        "{output}"
    );
}
