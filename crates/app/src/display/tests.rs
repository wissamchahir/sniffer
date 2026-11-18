use std::net::Ipv4Addr;

use sniffer_engine::adapter::{Absence, CaptureAdapter, Choice, Origin};
use sniffer_engine::block::Subnet;
use sniffer_engine::capturing::{CaptureState, PauseReason, Run, RunNumber, Snapshot, Source};
use sniffer_engine::message::Message;
use sniffer_engine::mirroring::Mirroring;
use sniffer_engine::npcap::{CaptureAccess, Defect, Npcap, Version};
use sniffer_engine::peers::PEER_LIMIT;
use sniffer_engine::processes::ProcessName;
use sniffer_engine::service::Cause;
use sniffer_engine::test_support::outdated_npcap;
use sniffer_engine::watching::DeviceChoice;

use super::capture;

const ADMINISTRATORS: Npcap = Npcap {
    version: Version::MINIMUM,
    access: CaptureAccess::Administrators,
};

fn stopped(npcap: Option<Result<Npcap, Defect>>, source: Source) -> Snapshot {
    Snapshot {
        npcap,
        source,
        is_following_adapters: true,
        address_watch_failure: None,
        offer: None,
        state: CaptureState::Stopped,
        peer_count: 0,
        device_choice: DeviceChoice::AllDevices,
        mirroring: Mirroring::Off,
        other_devices: 0,
        can_tell_devices_apart: true,
        packets_before_console_sent: 0,
        addresses_before_console_sent: 0,
        left_out: 0,
        unread_ipv6: 0,
        unread_teredo: 0,
        choice: Choice::Automatic,
        start_refusal: None,
        process_choice: None,
        other_processes: 0,
        process_failure: None,
        paused_at: None,
    }
}

#[test]
fn says_when_the_peer_table_is_full_and_how_many_packets_it_left_out() {
    let mut snapshot = stopped(
        Some(Ok(Npcap {
            version: Version::MINIMUM,
            access: CaptureAccess::StandardUser,
        })),
        Source::Unchecked,
    );
    snapshot.packets_before_console_sent = 7;
    snapshot.addresses_before_console_sent = 2;
    snapshot.left_out = 3;
    let text = capture(&snapshot, PEER_LIMIT);
    assert_eq!(
        text.lines().find(|line| line.starts_with("20000 peers")),
        Some(
            "20000 peers, the most Sniffer keeps, 7 packets from 2 addresses before your console sent to them, 3 packets to new addresses left out"
        )
    );
    snapshot.left_out = 1;
    assert!(capture(&snapshot, PEER_LIMIT).contains(", 1 packet to a new address left out\n"));
}

#[test]
fn names_the_cause_of_a_failed_address_watch() {
    let mut snapshot = stopped(Some(Ok(ADMINISTRATORS)), Source::Unchecked);
    assert!(!capture(&snapshot, 0).contains("Following address changes failed"));
    snapshot.address_watch_failure =
        Some(Cause::Said(Message::new("an address change that panics")));
    assert!(capture(&snapshot, 0).contains(
        "Following address changes failed: an address change that panics. Sniffer keeps capturing.\n"
    ));
    snapshot.address_watch_failure = Some(Cause::Unsaid);
    assert!(capture(&snapshot, 0).contains(
        "Following address changes failed: it didn't say why. Sniffer keeps capturing.\n"
    ));
}

#[test]
fn says_how_many_packets_came_from_how_many_addresses_before_the_console_sent() {
    let mut snapshot = stopped(Some(Ok(ADMINISTRATORS)), Source::Unchecked);
    snapshot.packets_before_console_sent = 7;
    snapshot.addresses_before_console_sent = 2;
    assert!(
        capture(&snapshot, 0)
            .contains(", 7 packets from 2 addresses before your console sent to them\n")
    );
    snapshot.packets_before_console_sent = 1;
    snapshot.addresses_before_console_sent = 1;
    assert!(
        capture(&snapshot, 0)
            .contains(", 1 packet from 1 address before your console sent to it\n")
    );
    snapshot.packets_before_console_sent = 0;
    snapshot.addresses_before_console_sent = 0;
    assert!(!capture(&snapshot, 0).contains("before your console sent"));
}

#[test]
fn says_how_many_packets_came_from_other_devices_only_when_there_are_some() {
    let mut snapshot = stopped(Some(Ok(ADMINISTRATORS)), Source::Unchecked);
    snapshot.other_devices = 1_204;
    assert!(capture(&snapshot, 0).contains(", 1,204 packets from other devices left out\n"));
    snapshot.other_devices = 1;
    assert!(capture(&snapshot, 0).contains(", 1 packet from other devices left out\n"));
    snapshot.other_devices = 0;
    assert!(!capture(&snapshot, 0).contains("from other devices left out"));
}

#[test]
fn says_how_many_packets_it_cannot_read_only_when_there_are_some() {
    let mut snapshot = stopped(Some(Ok(ADMINISTRATORS)), Source::Unchecked);
    snapshot.unread_ipv6 = 1;
    snapshot.unread_teredo = 120;
    let text_with_both_kinds = capture(&snapshot, 0);
    assert!(
        text_with_both_kinds.contains(
            "\n0 peers, 1 IPv6 packet Sniffer can't read yet, \
             120 Teredo packets Sniffer can't read yet\n"
        ),
        "{text_with_both_kinds}"
    );
    snapshot.unread_ipv6 = 120;
    snapshot.unread_teredo = 0;
    let later_text = capture(&snapshot, 0);
    assert!(
        later_text.contains("\n0 peers, 120 IPv6 packets Sniffer can't read yet\n"),
        "{later_text}"
    );
}

#[test]
fn says_to_update_an_old_npcap() {
    let outdated = outdated_npcap();
    assert_eq!(
        capture(&stopped(Some(outdated), Source::Unchecked), 0),
        "Npcap 1.85 is too old. Sniffer needs Npcap 1.86 or newer, so install the newest Npcap from https://npcap.com/#download over this one.\n"
    );
}

#[test]
fn points_to_the_repair_of_a_broken_npcap() {
    assert_eq!(
        capture(&stopped(Some(Err(Defect::Broken)), Source::Unchecked), 0),
        "Npcap is installed, but Sniffer can't load it. Repair it with FixInstall.bat in Npcap's folder, or reinstall it from https://npcap.com/#download.\n"
    );
}

#[test]
fn says_each_capture_start_asks_for_administrator_approval() {
    let snapshot = stopped(Some(Ok(ADMINISTRATORS)), Source::Absent(Absence::NoAdapter));
    assert!(
        capture(&snapshot, 0)
            .starts_with("Npcap 1.86, each capture start asks for administrator approval\n")
    );
}

#[test]
fn says_what_it_is_still_checking() {
    assert_eq!(
        capture(&stopped(None, Source::Unchecked), 0),
        "Sniffer is checking Npcap.\n"
    );
    assert_eq!(
        capture(&stopped(Some(Ok(ADMINISTRATORS)), Source::Unchecked), 0),
        "Npcap 1.86, each capture start asks for administrator approval\nSniffer is listing the network adapters.\nStopped\n0 peers\n"
    );
}

#[test]
fn names_an_adapter_without_a_description_by_its_windows_id() {
    let address = Ipv4Addr::new(10, 0, 0, 2);
    let adapter = CaptureAdapter {
        name: "\\Device\\NPF_{6D1A0C4E-55F1-4E0B-9F3E-2B7A3C8D9E10}".to_owned(),
        description: String::new(),
        network: Subnet::new(address, 8).expect("a /8 block"),
        origin: Origin::Chosen,
    };
    let snapshot = stopped(Some(Ok(ADMINISTRATORS)), Source::Found(adapter));
    assert!(capture(&snapshot, 0).ends_with(
        "Adapter: {6D1A0C4E-55F1-4E0B-9F3E-2B7A3C8D9E10}, Your choice, 10.0.0.0/8\nStopped\n0 peers\n"
    ));
}

#[test]
fn says_mirroring_is_on_only_when_it_is() {
    let address = Ipv4Addr::new(10, 0, 0, 2);
    let adapter = CaptureAdapter {
        name: "\\Device\\NPF_{6D1A0C4E-55F1-4E0B-9F3E-2B7A3C8D9E10}".to_owned(),
        description: String::new(),
        network: Subnet::new(address, 8).expect("a /8 block"),
        origin: Origin::Chosen,
    };
    let mut snapshot = stopped(Some(Ok(ADMINISTRATORS)), Source::Found(adapter));
    assert!(!capture(&snapshot, 0).contains("Mirroring"));
    snapshot.mirroring = Mirroring::On;
    assert!(capture(&snapshot, 0).ends_with(
        "Adapter: {6D1A0C4E-55F1-4E0B-9F3E-2B7A3C8D9E10}, Your choice, 10.0.0.0/8\nMirroring: on, so the adapter hears the devices a switch mirrors to it, not only this PC.\nStopped\n0 peers\n"
    ));
}

#[test]
fn says_when_you_paused_the_capture() {
    let address = Ipv4Addr::new(10, 0, 0, 2);
    let mut snapshot = stopped(Some(Ok(ADMINISTRATORS)), Source::Unchecked);
    snapshot.state = CaptureState::Paused {
        run: Run {
            number: RunNumber::of(3),
            adapter: CaptureAdapter {
                name: "\\Device\\NPF_{6D1A0C4E-55F1-4E0B-9F3E-2B7A3C8D9E10}".to_owned(),
                description: String::new(),
                network: Subnet::new(address, 8).expect("a /8 block"),
                origin: Origin::Chosen,
            },
        },
        reason: PauseReason::You,
    };
    assert!(capture(&snapshot, 0).ends_with("Paused by you, run 3\n0 peers\n"));
}

fn run_on(origin: Origin) -> Run {
    let address = Ipv4Addr::new(192, 168, 1, 17);
    Run {
        number: RunNumber::of(2),
        adapter: CaptureAdapter {
            name: "\\Device\\NPF_{6D1A0C4E-55F1-4E0B-9F3E-2B7A3C8D9E10}".to_owned(),
            description: "Wi-Fi".to_owned(),
            network: Subnet::new(address, 24).expect("a /24 block"),
            origin,
        },
    }
}

#[test]
fn says_which_process_it_waits_for_what_it_left_out_and_why_it_cannot_read_processes() {
    let mut snapshot = stopped(Some(Ok(ADMINISTRATORS)), Source::Unchecked);
    snapshot.process_choice = ProcessName::new("cs2.exe");
    snapshot.other_processes = 1_200;
    snapshot.process_failure = Some(Message::new("Access is denied."));
    snapshot.state = CaptureState::Paused {
        run: run_on(Origin::ThisComputer),
        reason: PauseReason::Process,
    };
    assert!(capture(&snapshot, 0).ends_with(
        "Watching only cs2.exe's traffic\n\
         Sniffer couldn't read which process owns each port: Access is denied.\n\
         Paused, run 2: cs2.exe isn't running, and Sniffer goes on when it starts\n\
         0 peers, 1,200 packets from other processes left out\n"
    ));
    snapshot.process_failure = None;
    snapshot.state = CaptureState::Capturing {
        run: run_on(Origin::Chosen),
        statistics: None,
    };
    assert!(capture(&snapshot, 0).ends_with(
        "Only this PC's own traffic names a process, so Sniffer counts every packet here, not only cs2.exe's\n\
         Capturing, run 2\n0 peers, 1,200 packets from other processes left out\n"
    ));
    snapshot.process_choice = None;
    snapshot.state = CaptureState::Paused {
        run: run_on(Origin::ThisComputer),
        reason: PauseReason::Process,
    };
    assert!(capture(&snapshot, 0).contains("Paused, run 2: the process isn't running\n"));
}
