use std::net::Ipv4Addr;
use std::time::Instant;

use sniffer_engine::adapter::{Adapter, ListFailure, NetmaskProblem};
use sniffer_engine::capture::{Fault, NpcapError, Observation, STATISTICS_INTERVAL};
use sniffer_engine::datagram::{Datagram, Direction, Unread};
use sniffer_engine::devices::{NeighbourRow, NeighbourState};
use sniffer_engine::message::Message;
use sniffer_engine::npcap::Defect;
use sniffer_engine::sniffer::Parts;
use sniffer_engine::test_support::{
    INTERNET_PEER, Scratch, ScriptedNeighbours, ScriptedSurvey, outdated_npcap,
};
use sniffer_engine::uplink::{Capability, Signal, Tethering, Uplink};

use crate::command::tests::reference;
use crate::recording;
use crate::test_support::{
    self, Opening, Outcome, TestCapture, WI_FI_ID, fresh, hotspot, kept, now, run_creating, wi_fi,
};

const UNTYPED_PEER: Ipv4Addr = Ipv4Addr::new(9, 9, 9, 9);
const HEADING: &str = "Checked Npcap, the adapters and console sharing.\n";
const CAPTURED: &str =
    "Checked Npcap, the adapters and console sharing, and a capture of 1 second.\n";
const ADD_FOR: &str = "Add --for N to capture N seconds and check the console and the peers too.\n";
const TURN_ON: &str = "for a console on Wi-Fi, turn on Mobile hotspot in Windows: \
        Settings, Network and internet, Mobile hotspot (ms-settings:network-mobilehotspot); \
        for a console on a cable, turn on Internet Connection Sharing in Windows: \
        Network Connections, the adapter with internet, Properties, Sharing. \
        Sniffer never changes either.";
const NO_ADAPTER_REPORTED: &str =
    "Windows reports no Mobile hotspot or Internet Connection Sharing adapter";
const DOWNLOAD: &str = "https://npcap.com/#download";
const HOTSPOT_SETTING: &str =
    "Settings, Network and internet, Mobile hotspot (ms-settings:network-mobilehotspot)";
const HOTSPOT_NAME: &str = "Microsoft Wi-Fi Direct Virtual Adapter #2 (Mobile hotspot)";
const CONSOLE: [u8; 6] = [0x28, 0x6F, 0xB9, 0x01, 0x02, 0x03];
const OTHER_DEVICE: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];

fn connected() -> ScriptedNeighbours {
    ScriptedNeighbours::showing(vec![NeighbourRow {
        hardware: CONSOLE,
        addresses: vec![Ipv4Addr::new(192, 168, 137, 23).into()],
        state: NeighbourState::Usable,
    }])
}

fn check_with(
    arguments: &[&str],
    neighbours: ScriptedNeighbours,
    computer: impl Fn() -> TestCapture + Send + 'static,
) -> Outcome {
    let full_arguments: Vec<&str> = ["check"].iter().chain(arguments).copied().collect();
    run_creating(
        &full_arguments,
        move || {
            test_support::engine(computer())
                .naming(neighbours.clone())
                .parts()
        },
        "",
        recording::create,
    )
}

fn check_reading(
    arguments: &[&str],
    uplink: Uplink,
    computer: impl Fn() -> TestCapture + Send + 'static,
) -> Outcome {
    let full_arguments: Vec<&str> = ["check"].iter().chain(arguments).copied().collect();
    run_creating(
        &full_arguments,
        move || {
            test_support::engine(computer())
                .naming(connected())
                .surveying(ScriptedSurvey::showing(uplink.clone()))
                .parts()
        },
        "",
        recording::create,
    )
}

fn check(arguments: &[&str], computer: impl Fn() -> TestCapture + Send + 'static) -> Outcome {
    check_with(arguments, connected(), computer)
}

fn check_kept(arguments: &[&str], parts: impl Fn() -> Parts + Send + 'static) -> Outcome {
    let full_arguments: Vec<&str> = ["check"].iter().chain(arguments).copied().collect();
    run_creating(&full_arguments, parts, "", recording::create)
}

fn problem(number: usize, title: &str, why: &str, remedy: &str) -> String {
    format!("\n{number}. {title}\n   {why}\n   What to do: {remedy}\n")
}

fn sent(remote: Ipv4Addr, hardware: [u8; 6]) -> Observation {
    Observation::Datagram(Datagram {
        local: Ipv4Addr::new(192, 168, 137, 23).into(),
        sender_hardware: Some(hardware),
        local_hardware: Some(hardware),
        time: now(),
        ..Datagram::sample(remote.into())
    })
}

fn on_the_hotspot(events: Vec<Observation>) -> impl Fn() -> TestCapture + Send + 'static {
    move || TestCapture::with(vec![wi_fi(), hotspot()], Opening::Delivers(events.clone()))
}

#[test]
fn finds_nothing_wrong_while_the_console_has_its_adapter_and_a_device() {
    let outcome = check(&[], || {
        TestCapture::with(vec![wi_fi(), hotspot()], Opening::Panics)
    });
    assert_eq!(outcome.code, 0);
    assert_eq!(
        outcome.output,
        format!("{HEADING}Nothing wrong found.\n{ADD_FOR}")
    );
    assert_eq!(outcome.errors, "");
}

#[test]
fn says_sharing_is_off_and_where_to_turn_it_on() {
    let outcome = check(&[], || TestCapture::with(vec![wi_fi()], Opening::Panics));
    assert_eq!(outcome.code, 1);
    assert_eq!(
        outcome.output,
        format!(
            "{HEADING}1 problem found.\n{ADD_FOR}{}",
            problem(
                1,
                "Console sharing is off",
                &format!(
                    "{NO_ADAPTER_REPORTED}, so Sniffer would capture this PC's own traffic, \
                         never a console's."
                ),
                TURN_ON
            )
        )
    );
    assert_eq!(outcome.errors, "");
}

#[test]
fn says_sharing_is_off_and_there_is_no_internet_to_share() {
    let outcome = check(&[], || TestCapture {
        internet_address: None,
        ..TestCapture::with(vec![wi_fi()], Opening::Panics)
    });
    assert_eq!(outcome.code, 1);
    assert_eq!(
        outcome.output,
        format!(
            "{HEADING}1 problem found.\n{ADD_FOR}{}",
            problem(
                1,
                "Console sharing is off, and this PC has no internet connection",
                &format!(
                    "{NO_ADAPTER_REPORTED}, and no adapter reaches the internet, \
                         so Sniffer has nothing to capture on."
                ),
                &format!("connect this PC to the internet, then {TURN_ON}")
            )
        )
    );
}

#[test]
fn says_what_to_do_about_each_npcap_problem() {
    let too_old = outdated_npcap().expect_err("1.85 is below the least Sniffer accepts");
    for (npcap, title, why, remedy) in [
        (
            Defect::Missing,
            "Npcap is missing".to_owned(),
            "Sniffer captures through Npcap, and Windows has none.",
            format!(
                "install it from {DOWNLOAD}, then run Sniffer again. \
                     Npcap's license doesn't let Sniffer install it for you."
            ),
        ),
        (
            too_old,
            "Npcap 1.85 is too old".to_owned(),
            "Sniffer needs Npcap 1.86 or newer.",
            format!("install the newest Npcap from {DOWNLOAD} over this one."),
        ),
        (
            Defect::Broken,
            "Npcap is installed, but Sniffer can't load it".to_owned(),
            "Its driver service or its library is missing or broken.",
            format!("run FixInstall.bat in Npcap's folder, or reinstall Npcap from {DOWNLOAD}."),
        ),
    ] {
        let outcome = check(&[], move || {
            TestCapture::with(vec![wi_fi()], Opening::Panics).refusing(npcap)
        });
        assert_eq!(outcome.code, 1, "{title}");
        assert_eq!(
            outcome.output,
            format!(
                "{HEADING}1 problem found.\n{ADD_FOR}{}",
                problem(1, &title, why, &remedy)
            ),
            "{title}"
        );
    }
}

#[test]
fn says_no_capture_ran_when_npcap_stops_it() {
    let outcome = check(&["--for", "1"], || {
        TestCapture::with(vec![wi_fi()], Opening::Panics).refusing(Defect::Missing)
    });
    assert_eq!(outcome.code, 1);
    assert_eq!(
        outcome.output,
        format!(
            "{CAPTURED}1 problem found.\nNo capture ran, so the peers weren't checked.\n{}",
            problem(
                1,
                "Npcap is missing",
                "Sniffer captures through Npcap, and Windows has none.",
                &format!(
                    "install it from {DOWNLOAD}, then run Sniffer again. \
                         Npcap's license doesn't let Sniffer install it for you."
                )
            )
        )
    );
}

fn unlistable(failure: ListFailure) -> TestCapture {
    let computer = TestCapture::with(Vec::new(), Opening::Panics);
    *computer.shared.adapters.lock().expect("the adapters") = Err(failure);
    computer
}

#[test]
fn says_what_to_do_when_the_adapters_cannot_be_listed() {
    let reinstall =
        format!("run sniffer check again, and if it stays, reinstall Npcap from {DOWNLOAD}.");
    let netmask = ListFailure::ConsoleNetmask {
        adapter: "{3C5D6B5A-9E26-4C28-8A3B-0F6D2A1E7B44}".to_owned(),
        host: Ipv4Addr::new(192, 168, 137, 1),
        problem: NetmaskProblem::Missing,
    };
    for (failure, why, remedy) in [
        (
            ListFailure::NotLoaded,
            "Sniffer couldn't list the network adapters: Sniffer hasn't loaded Npcap yet"
                .to_owned(),
            reinstall.clone(),
        ),
        (
            ListFailure::Npcap(NpcapError::Said(Message::new(
                "PacketGetAdapterNames failed",
            ))),
            "Sniffer couldn't list the network adapters: libpcap error: \
                 PacketGetAdapterNames failed"
                .to_owned(),
            reinstall,
        ),
        (
            netmask,
            "Sniffer couldn't list the network adapters: the console adapter \
                 {3C5D6B5A-9E26-4C28-8A3B-0F6D2A1E7B44} has the address 192.168.137.1, \
                 which has no netmask, so Sniffer can't tell the console's traffic from this PC's."
                .to_owned(),
            "check the adapter's IPv4 settings in Windows, then run Sniffer again.".to_owned(),
        ),
    ] {
        let outcome = check(&[], move || unlistable(failure.clone()));
        assert_eq!(outcome.code, 1, "{why}");
        assert_eq!(
            outcome.output,
            format!(
                "{HEADING}1 problem found.\n{ADD_FOR}{}",
                problem(1, "The network adapters can't be listed", &why, &remedy)
            ),
            "{why}"
        );
    }
}

#[test]
fn says_when_the_adapter_you_chose_is_not_there() {
    let outcome = check(
        &["--adapter", "{00000000-0000-0000-0000-000000000000}"],
        || TestCapture::with(vec![wi_fi()], Opening::Panics),
    );
    assert_eq!(outcome.code, 1);
    assert_eq!(
        outcome.output,
        format!(
            "{HEADING}1 problem found.\n{ADD_FOR}{}",
            problem(
                1,
                "The adapter you chose isn't there",
                "No adapter has the ID {00000000-0000-0000-0000-000000000000}.",
                "run sniffer adapters to see every adapter, then sniffer choose --adapter ID, \
                     or sniffer choose --adapter automatic to go back to Automatic."
            )
        )
    );
}

#[test]
fn says_when_the_adapter_you_chose_has_no_ipv4_address() {
    let bluetooth = Adapter {
        name: "\\Device\\NPF_{1F2E3D4C-5B6A-4798-8A9B-0C1D2E3F4A5B}".to_owned(),
        description: "Bluetooth Device (Personal Area Network)".to_owned(),
        addresses: Vec::new(),
    };
    let outcome = check(
        &["--adapter", "{1f2e3d4c-5b6a-4798-8a9b-0c1d2e3f4a5b}"],
        move || TestCapture::with(vec![wi_fi(), bluetooth.clone()], Opening::Panics),
    );
    assert_eq!(outcome.code, 1);
    assert_eq!(
        outcome.output,
        format!(
            "{HEADING}1 problem found.\n{ADD_FOR}{}",
            problem(
                1,
                "The adapter you chose has no IPv4 address",
                "The adapter {1F2E3D4C-5B6A-4798-8A9B-0C1D2E3F4A5B} has no IPv4 address, \
                     so Sniffer can't capture on it.",
                "pick an adapter with an IPv4 address from sniffer adapters, \
                     or run sniffer choose --adapter automatic."
            )
        )
    );
}

#[test]
fn says_when_the_adapter_you_chose_is_not_the_one_the_console_joins() {
    let outcome = check(&["--adapter", WI_FI_ID], || {
        TestCapture::with(vec![wi_fi(), hotspot()], Opening::Panics)
    });
    assert_eq!(outcome.code, 1);
    assert_eq!(
        outcome.output,
        format!(
            "{HEADING}1 problem found.\n{ADD_FOR}{}",
            problem(
                1,
                "The adapter you chose isn't the console's",
                "You chose Intel(R) Wi-Fi 6 AX201 160MHz, but Microsoft Wi-Fi Direct Virtual \
                     Adapter #2 is the adapter the console joins, with Mobile hotspot.",
                "run sniffer choose --adapter automatic to capture on the console's adapter, \
                     or sniffer choose --adapter {3C5D6B5A-9E26-4C28-8A3B-0F6D2A1E7B44} to name it."
            )
        )
    );
}

#[test]
fn says_when_windows_lists_no_device_on_the_console_adapter() {
    let outcome = check_with(&[], ScriptedNeighbours::default(), || {
        TestCapture::with(vec![wi_fi(), hotspot()], Opening::Panics)
    });
    assert_eq!(outcome.code, 1);
    assert_eq!(
        outcome.output,
        format!(
            "{HEADING}1 problem found.\n{ADD_FOR}{}",
            problem(
                1,
                "Windows lists no device on the console's adapter",
                &format!(
                    "Windows names no device on {HOTSPOT_NAME}, in its neighbour table \
                         or among the Mobile hotspot's clients."
                ),
                &format!(
                    "connect the console to the hotspot's Wi-Fi network, \
                         whose name is under {HOTSPOT_SETTING}, then run sniffer check again."
                )
            )
        )
    );
}

#[test]
fn refuses_an_option_check_does_not_take() {
    let outcome = check(&["--device", "all"], || {
        TestCapture::with(Vec::new(), Opening::Panics)
    });
    assert_eq!(outcome.code, 2);
    assert!(
        outcome.errors.starts_with("Unknown option --device."),
        "{}",
        outcome.errors
    );
}

#[test]
fn refuses_a_capture_time_that_is_not_whole_seconds() {
    let outcome = check(&["--for", "soon"], || {
        TestCapture::with(Vec::new(), Opening::Panics)
    });
    assert_eq!(outcome.code, 2);
    assert!(
        outcome
            .errors
            .starts_with("--for takes a whole number of seconds, not soon."),
        "{}",
        outcome.errors
    );
}

#[test]
fn says_which_peers_show_when_nothing_is_wrong() {
    let outcome = check(
        &["--for", "1"],
        on_the_hotspot(vec![sent(UNTYPED_PEER, CONSOLE)]),
    );
    assert_eq!(outcome.code, 0, "{}", outcome.output);
    assert_eq!(
        outcome.output,
        format!("{CAPTURED}Nothing wrong found.\n1 peer shows that isn't a known server.\n")
    );
}

#[test]
fn says_no_console_sent_when_windows_names_a_device_that_did_not() {
    let outcome = check(&["--for", "1"], on_the_hotspot(Vec::new()));
    assert_eq!(outcome.code, 1);
    assert_eq!(
        outcome.output,
        format!(
            "{CAPTURED}1 problem found.\nNo players show.\n{}",
            problem(
                1,
                "No console sent a packet Sniffer keeps",
                &format!(
                    "No device on {HOTSPOT_NAME} sent a game packet while Sniffer captured. \
                         Windows names 1 device: 28:6F:B9:01:02:03."
                ),
                "start an online game on the console, then run sniffer check --for N again."
            )
        )
    );
}

#[test]
fn says_how_to_join_when_windows_names_no_device_and_none_sent() {
    let outcome = check_with(
        &["--for", "1"],
        ScriptedNeighbours::default(),
        on_the_hotspot(Vec::new()),
    );
    assert_eq!(outcome.code, 1);
    assert_eq!(
        outcome.output,
        format!(
            "{CAPTURED}1 problem found.\nNo players show.\n{}",
            problem(
                1,
                "No console sent a packet Sniffer keeps",
                &format!("No device on {HOTSPOT_NAME} sent a game packet while Sniffer captured."),
                &format!(
                    "connect the console to the hotspot's Wi-Fi network, whose name is under \
                         {HOTSPOT_SETTING}, and start an online game on it, \
                         then run sniffer check --for N again."
                )
            )
        )
    );
}

#[test]
fn says_how_many_teredo_and_ipv6_packets_it_cannot_turn_into_a_peer() {
    let outcome = check(
        &["--for", "1"],
        on_the_hotspot(vec![
            Observation::Unread(Unread::Teredo),
            Observation::Unread(Unread::Ipv6),
            Observation::Unread(Unread::Ipv6),
        ]),
    );
    assert_eq!(outcome.code, 1);
    assert_eq!(
        outcome.output,
        format!(
            "{CAPTURED}1 problem found.\nNo players show.\n{}",
            problem(
                1,
                "Sniffer sees traffic it can't turn into a peer",
                "1 Teredo packet and 2 IPv6 packets crossed the adapter, \
                     and Sniffer can't name a peer for them yet.",
                "check the console's NAT type in its network settings: Mobile hotspot and \
                     Internet Connection Sharing put the console behind this PC's network address \
                     translation, which can make the NAT type stricter, and a stricter type sends \
                     the game through a relay or Teredo more often."
            )
        )
    );
}

#[test]
fn says_which_rule_hides_every_peer() {
    let root = fresh();
    let events = vec![sent(INTERNET_PEER, CONSOLE)];
    let hidden = check_kept_types(&root, events.clone());
    assert_eq!(hidden.code, 0, "{}", hidden.errors);
    let outcome = check_kept(
        &["--for", "1"],
        kept(root, vec![wi_fi(), hotspot()], events),
    );
    assert_eq!(outcome.code, 1);
    assert_eq!(
        outcome.output,
        format!(
            "{CAPTURED}1 problem found.\nNo players show.\n{}",
            problem(
                1,
                "Your hide rules hide every peer",
                "Sniffer kept 1 peer, and your rules hide every one: \
                     rule 1 (address 74.125.250.129) hides 1 peer.",
                "remove the rules you don't want, with sniffer unhide address 74.125.250.129."
            )
        )
    );
}

fn check_kept_types(root: &Scratch, events: Vec<Observation>) -> Outcome {
    run_creating(
        &["types", "--for", "1", "--hide-address", "74.125.250.129"],
        kept(root.clone(), vec![wi_fi(), hotspot()], events),
        "",
        recording::create,
    )
}

#[test]
fn says_when_every_peer_shown_is_a_server_by_type() {
    let root = fresh();
    let listed = run_creating(
        &["lists"],
        kept(root.clone(), Vec::new(), Vec::new()),
        "",
        recording::create,
    );
    assert_eq!(listed.code, 0, "{}", listed.errors);
    let cloudflare = sent(Ipv4Addr::new(173, 245, 48, 1), CONSOLE);
    let outcome = check_kept(
        &["--for", "1"],
        kept(root, vec![wi_fi(), hotspot()], vec![cloudflare]),
    );
    assert_eq!(outcome.code, 1);
    assert_eq!(
        outcome.output,
        format!(
            "{CAPTURED}1 problem found.\nNo players show.\n{}",
            problem(
                1,
                "Every peer is a server",
                "1 peer shown, all servers or relays by type: 1 Hosting.",
                "if the game is peer to peer, a relay carries its players when a direct link \
                     fails, often because of NAT, so check the console's NAT type in its network \
                     settings; a game that runs on servers shows no players at all."
            )
        )
    );
}

#[test]
fn says_when_a_chosen_device_leaves_out_every_other_devices_packets() {
    let root = fresh();
    let chosen = run_creating(
        &["choose", "--device", "28:6F:B9:01:02:03"],
        kept(root.clone(), Vec::new(), Vec::new()),
        "",
        recording::create,
    );
    assert_eq!(chosen.code, 0, "{}", chosen.errors);
    let outcome = check_kept(
        &["--for", "1"],
        kept(
            root,
            vec![wi_fi(), hotspot()],
            vec![sent(INTERNET_PEER, OTHER_DEVICE)],
        ),
    );
    assert_eq!(outcome.code, 1);
    assert_eq!(
        outcome.output,
        format!(
            "{CAPTURED}1 problem found.\nNo players show.\n{}",
            problem(
                1,
                "You chose to count one device only",
                "You chose the device 28:6F:B9:01:02:03. \
                     1 packet came from other devices, and Sniffer leaves them out.",
                "run sniffer choose --device all to count every device again."
            )
        )
    );
}

fn choosing_a_device_that_sent_nothing() -> (Scratch, Vec<Observation>) {
    let root = fresh();
    let chosen = run_creating(
        &["choose", "--device", "28:6F:B9:01:02:03"],
        kept(root.clone(), Vec::new(), Vec::new()),
        "",
        recording::create,
    );
    assert_eq!(chosen.code, 0, "{}", chosen.errors);
    let listed = run_creating(
        &["lists"],
        kept(root.clone(), Vec::new(), Vec::new()),
        "",
        recording::create,
    );
    assert_eq!(listed.code, 0, "{}", listed.errors);
    (root, vec![sent(INTERNET_PEER, OTHER_DEVICE); 20_000])
}

#[test]
fn ends_the_check_with_the_capture_when_a_chosen_device_leaves_out_every_packet() {
    let (root, every_packet) = choosing_a_device_that_sent_nothing();
    let check_started = Instant::now();
    let outcome = check_kept(
        &["--for", "20"],
        kept(root, vec![wi_fi(), hotspot()], every_packet),
    );
    let checked = check_started.elapsed();
    assert_eq!(outcome.code, 1);
    assert!(
        outcome
            .output
            .contains("20000 packets came from other devices"),
        "{}",
        outcome.output
    );
    assert!(checked < STATISTICS_INTERVAL * 2, "{checked:?}");
}

#[test]
fn ends_the_watch_with_the_capture_when_a_chosen_device_leaves_out_every_packet() {
    let (root, every_packet) = choosing_a_device_that_sent_nothing();
    let watch_started = Instant::now();
    let watched = run_creating(
        &["watch", "--for", "20"],
        kept(root, vec![wi_fi(), hotspot()], every_packet),
        "",
        recording::create,
    );
    let watching = watch_started.elapsed();
    assert_eq!(watched.code, 0, "{}", watched.errors);
    assert!(
        watched
            .output
            .contains("20,000 packets from other devices left out"),
        "{}",
        watched.output
    );
    assert!(watching < STATISTICS_INTERVAL * 2, "{watching:?}");
}

#[test]
fn says_why_the_capture_stopped() {
    let outcome = check(&["--for", "1"], || {
        TestCapture::with(
            vec![wi_fi(), hotspot()],
            Opening::Fails(Fault::UnreadableLink(0)),
        )
    });
    assert_eq!(outcome.code, 1);
    assert_eq!(
        outcome.output,
        format!(
            "{CAPTURED}1 problem found.\nNo players show.\n{}",
            problem(
                1,
                "The capture stopped",
                "Reason: Sniffer can't read this adapter's packets, whose link type is 0",
                "pick another adapter: run sniffer adapters, then sniffer choose --adapter ID."
            )
        )
    );
}

#[test]
fn prints_each_problem_as_json_with_its_kind() {
    let outcome = check(&["--json"], || {
        TestCapture::with(vec![wi_fi()], Opening::Panics)
    });
    assert_eq!(outcome.code, 1);
    assert_eq!(
        outcome.output,
        "{\"capture_seconds\":null,\"peers_shown\":null,\"wifi_signal\":null,\"problems\":[{\"kind\":\"sharing_off\",\"title\":\"Console sharing is off\",\"why\":\"Windows reports no Mobile hotspot or Internet Connection Sharing adapter, so Sniffer would capture this PC's own traffic, never a console's.\",\"what_to_do\":\"for a console on Wi-Fi, turn on Mobile hotspot in Windows: Settings, Network and internet, Mobile hotspot (ms-settings:network-mobilehotspot); for a console on a cable, turn on Internet Connection Sharing in Windows: Network Connections, the adapter with internet, Properties, Sharing. Sniffer never changes either.\"}]}\n"
    );
    assert_eq!(
        outcome.errors,
        "{\"error\":{\"code\":\"reported\",\"message\":\"Sniffer couldn't do all of it, and its output says what went wrong.\"}}\n"
    );
    reference::assert_documented("check", &outcome.output);
}

#[test]
fn says_why_mobile_hotspot_can_not_start_in_text_and_json() {
    let uplink = Uplink {
        hotspot: Tethering::Read {
            capability: Capability::GroupPolicy,
            is_timeout_on: false,
        },
        signal: Signal::Absent,
    };
    let why = format!(
        "{NO_ADAPTER_REPORTED}, so Sniffer would capture this PC's own traffic, never a \
         console's. Mobile hotspot can't start: a group policy on this PC turns it off."
    );
    let remedy = "ask whoever manages this PC to allow Mobile hotspot; for a console on a cable, \
                  turn on Internet Connection Sharing in Windows: Network Connections, the \
                  adapter with internet, Properties, Sharing. Sniffer never changes either.";
    let text = check_reading(&[], uplink.clone(), || {
        TestCapture::with(vec![wi_fi()], Opening::Panics)
    });
    assert_eq!(text.code, 1);
    assert_eq!(
        text.output,
        format!(
            "{HEADING}1 problem found.\n{ADD_FOR}{}",
            problem(1, "Console sharing is off", &why, remedy)
        )
    );
    let json = check_reading(&["--json"], uplink, || {
        TestCapture::with(vec![wi_fi()], Opening::Panics)
    });
    assert_eq!(why_in_json(&json.output), why);
}

#[test]
fn shows_the_wi_fi_signal_in_text_and_json_beside_a_working_setup() {
    let uplink = Uplink {
        hotspot: Tethering::NoInternet,
        signal: Signal::Percent(72),
    };
    let text = check_reading(&[], uplink.clone(), || {
        TestCapture::with(vec![wi_fi(), hotspot()], Opening::Panics)
    });
    assert_eq!(text.code, 0);
    assert_eq!(
        text.output,
        format!(
            "{HEADING}Nothing wrong found.\nWi-Fi signal: 72%, the signal quality of the \
             adapter that reaches the internet, from Windows' Native Wi-Fi API \
             (WlanQueryInterface).\n{ADD_FOR}"
        )
    );
    let json = check_reading(&["--json"], uplink, || {
        TestCapture::with(vec![wi_fi(), hotspot()], Opening::Panics)
    });
    assert_eq!(
        json.output,
        "{\"capture_seconds\":null,\"peers_shown\":null,\"wifi_signal\":{\"percent\":72,\"source\":\"Windows' Native Wi-Fi API (WlanQueryInterface)\",\"problem\":null},\"problems\":[]}\n"
    );
    reference::assert_documented("check", &json.output);
}

#[test]
fn says_in_json_why_the_wi_fi_signal_is_missing() {
    let uplink = Uplink {
        hotspot: Tethering::NoInternet,
        signal: Signal::NeedsLocation,
    };
    let json = check_reading(&["--json"], uplink, || {
        TestCapture::with(vec![wi_fi(), hotspot()], Opening::Panics)
    });
    assert_eq!(
        json.output,
        "{\"capture_seconds\":null,\"peers_shown\":null,\"wifi_signal\":{\"percent\":null,\"source\":\"Windows' Native Wi-Fi API (WlanQueryInterface)\",\"problem\":\"Windows won't give the signal while location access is off: Settings, Privacy & security, Location (ms-settings:privacy-location)\"},\"problems\":[]}\n"
    );
}

fn received_from(remote: Ipv4Addr) -> Observation {
    Observation::Datagram(Datagram {
        direction: Direction::Received,
        ..Datagram::sample(remote.into())
    })
}

fn why_in_text(output: &str) -> &str {
    output
        .lines()
        .skip_while(|line| !line.starts_with("1. "))
        .nth(1)
        .map_or("", str::trim)
}

fn why_in_json(output: &str) -> &str {
    output
        .split_once("\"why\":\"")
        .and_then(|(_, rest)| rest.split_once("\",\"what_to_do\""))
        .map_or("", |(why, _)| why)
}

#[test]
fn words_the_packets_before_any_device_sent_the_same_in_text_and_json() {
    let events = vec![received_from(INTERNET_PEER), received_from(INTERNET_PEER)];
    let text = check(&["--for", "1"], on_the_hotspot(events.clone()));
    let json = check(&["--for", "1", "--json"], on_the_hotspot(events));
    assert_eq!(text.code, 1);
    assert_eq!(json.code, 1);
    let why = why_in_text(&text.output);
    assert!(
        why.ends_with("2 packets came from internet addresses no device had sent to yet."),
        "{why}"
    );
    assert_eq!(why_in_json(&json.output), why);
}
