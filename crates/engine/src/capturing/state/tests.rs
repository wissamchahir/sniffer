mod charts;

use std::net::{IpAddr, Ipv4Addr};
use std::time::Instant;

use crate::VariantArray as _;
use crate::adapter::{CaptureAdapter, Choice, ListFailure, Origin};
use crate::block::Subnet;
use crate::capture::NpcapError;
use crate::capture::{Conclusion, Fault, Observation, Statistics, Unopened};
use crate::datagram::{Datagram, Direction, Syn, Unread};
use crate::devices::DeviceChoice;
use crate::message::Message;
use crate::peers::{Admission, PEER_LIMIT};

use super::Source;
use crate::capturing::Capturing;
use crate::capturing::fixture::{
    HOME, HOTSPOT, IDLE, OTHER_HOTSPOT, PLAYER, SHARED, WIFI, adapter, computer_adapters, datagram,
    from, listing, named, npcap, ready, run_of, running,
};
use crate::capturing::run::{
    CaptureState, Closing, PauseAnswer, PauseReason, ResumeAnswer, Run, RunList, RunNumber,
    Transition,
};
use crate::capturing::snapshot::{Handled, Snapshot};
use crate::npcap::Defect;
use crate::processes::ProcessName;

#[test]
fn opens_a_run_with_the_adapter_that_captured_it() {
    let network = Subnet::new(Ipv4Addr::new(192, 168, 1, 0), 24).expect("a block");
    let run = Run {
        number: RunNumber::of(4),
        adapter: CaptureAdapter {
            name: WIFI.to_owned(),
            description: "Intel(R) Wi-Fi 6 AX201 160MHz".to_owned(),
            network,
            origin: Origin::Chosen,
        },
    };
    let opening = run.opening();
    assert_eq!(opening.run, RunNumber::of(4));
    assert_eq!(opening.origin, Origin::Chosen);
    assert_eq!(opening.network, network);
    assert_eq!(
        opening.adapter.to_string(),
        "{D2C4A6E8-1B3D-4F5A-9C7E-0A2B4C6D8E1F}"
    );
}

#[test]
fn answers_which_run_an_open_and_a_finished_capture_hold() {
    let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
    assert!(capturing.state().is_over());
    assert_eq!(capturing.state().run(), None);
    assert_eq!(capturing.state().pause_reason(), None);

    capturing.start();
    let statistics = Statistics {
        received: 10,
        dropped: 3,
    };
    let number = run_of(&capturing);
    capturing.captured(number, &Observation::Statistics(statistics));
    let state = capturing.state();
    assert_eq!(state.live_run(), state.run());
    assert_eq!(state.statistics(), Some(statistics));
    assert_eq!(state.failure(), None);
    assert_eq!(state.pause_reason(), None);
    assert!(!state.is_over());

    let run = state.run().expect("a run").clone();
    let paused = CaptureState::Paused {
        run: run.clone(),
        reason: PauseReason::Adapter,
    };
    assert_eq!(paused.run(), Some(&run));
    assert_eq!(paused.live_run(), None);
    assert_eq!(paused.statistics(), None);
    assert_eq!(paused.pause_reason(), Some(PauseReason::Adapter));
    assert!(!paused.is_over());

    let failed = CaptureState::Failed {
        run: run.clone(),
        reason: Fault::Vanished,
    };
    assert_eq!(failed.run(), Some(&run));
    assert_eq!(failed.live_run(), None);
    assert_eq!(failed.statistics(), None);
    assert_eq!(failed.pause_reason(), None);
    assert_eq!(failed.failure(), Some(&Fault::Vanished));
    assert!(failed.is_over());
}

#[test]
fn stays_on_this_computer_and_offers_a_console_adapter_that_appears() {
    let mut capturing = ready(computer_adapters(HOME, IDLE, IDLE));
    capturing.start();
    assert_eq!(capturing.offer(), None);
    capturing.listed(Ok(listing(computer_adapters(HOME, SHARED, IDLE), HOME)));
    assert_eq!(running(&capturing), Some((RunNumber(1), WIFI.to_owned())));
    assert_eq!(
        capturing.offer().map(|offered| offered.name),
        Some(HOTSPOT.to_owned())
    );
    capturing.start();
    assert_eq!(
        running(&capturing),
        Some((RunNumber(2), HOTSPOT.to_owned()))
    );
    assert_eq!(capturing.offer(), None);
}

fn feed_the_traffic_a_frame_shows(capturing: &mut Capturing, run: RunNumber) {
    for _ in 0_i32..5_i32 {
        capturing.captured(run, &Observation::Unread(Unread::Ipv6));
    }
    for _ in 0_i32..6_i32 {
        capturing.captured(run, &Observation::Unread(Unread::Teredo));
    }
    capturing.captured(run, &datagram(Direction::Received));
    capturing.captured(run, &datagram(Direction::Received));
    capturing.captured(
        run,
        &from(Ipv4Addr::new(74, 125, 250, 131), Direction::Received),
    );
    capturing.captured(run, &datagram(Direction::Sent));
    for _ in 0_i32..4_i32 {
        capturing.captured(
            run,
            &from(Ipv4Addr::new(74, 125, 250, 130), Direction::Sent),
        );
    }
}

fn assert_the_snapshot_of_the_frame(snapshot: Snapshot, run: RunNumber) {
    assert_eq!(snapshot.npcap, Some(Ok(npcap())));
    assert!(matches!(
        &snapshot.source,
        Source::Found(adapter) if adapter.name == HOTSPOT
    ));
    assert!(snapshot.is_following_adapters);
    assert_eq!(
        snapshot.offer.map(|offered| offered.name),
        Some(HOTSPOT.to_owned())
    );
    assert!(matches!(
        &snapshot.state,
        CaptureState::Capturing { run: live, .. } if live.number == run
    ));
    assert_eq!(snapshot.peer_count, 1);
    assert_eq!(snapshot.device_choice, DeviceChoice::AllDevices);
    assert_eq!(snapshot.other_devices, 0);
    assert!(snapshot.can_tell_devices_apart);
    assert_eq!(snapshot.packets_before_console_sent, 3);
    assert_eq!(snapshot.addresses_before_console_sent, 2);
    assert_eq!(snapshot.left_out, 4);
    assert_eq!(snapshot.unread_ipv6, 5);
    assert_eq!(snapshot.unread_teredo, 6);
    assert_eq!(snapshot.choice, Choice::Automatic);
    assert_eq!(snapshot.start_refusal, None);
}

#[test]
fn answers_one_snapshot_of_everything_a_frame_shows() {
    let mut capturing = ready(computer_adapters(HOME, IDLE, IDLE));
    capturing.follow_adapters(true);
    capturing.start();
    capturing.hold_peers(1);
    let run = run_of(&capturing);
    feed_the_traffic_a_frame_shows(&mut capturing, run);
    capturing.listed(Ok(listing(computer_adapters(HOME, SHARED, IDLE), HOME)));
    assert_the_snapshot_of_the_frame(capturing.snapshot(), run);
    assert_eq!(
        capturing.handled(),
        Handled {
            kept: 1,
            before_console_sent: 3,
            left_out: 4,
        }
    );
    assert_eq!(capturing.handled().total(), 8);
    let adapters = capturing.listed_adapters();
    assert_eq!(adapters.listed, computer_adapters(HOME, SHARED, IDLE));
    assert_eq!(
        adapters.automatic.map(|automatic| automatic.name),
        Some(HOTSPOT.to_owned())
    );
}

#[test]
fn counts_the_packets_and_addresses_from_before_the_console_sends() {
    let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
    capturing.start();
    for _ in 0_i32..3_i32 {
        assert_eq!(
            capturing.captured(RunNumber(1), &datagram(Direction::Received)),
            Some(Admission::Unanswered)
        );
    }
    for host in 0..1000_u32 {
        let stranger = Ipv4Addr::from(0x5100_0000 + host);
        assert_eq!(
            capturing.captured(RunNumber(1), &from(stranger, Direction::Received)),
            Some(Admission::Unanswered)
        );
    }
    assert_eq!(capturing.peers().count(), 0);
    let before = capturing.packets_before_console_sent();
    assert_eq!((before.packets(), before.addresses()), (1003, 1001));
    assert_eq!(
        capturing.captured(RunNumber(1), &datagram(Direction::Sent)),
        Some(Admission::Kept { is_new: true })
    );
    assert_eq!(
        capturing.captured(RunNumber(1), &datagram(Direction::Received)),
        Some(Admission::Kept { is_new: false })
    );
    assert_eq!(
        capturing
            .peers()
            .get(Ipv4Addr::from(PLAYER).into())
            .map(|peer| (peer.flow.sent.packets, peer.flow.received.packets)),
        Some((1, 1))
    );
    let after = capturing.packets_before_console_sent();
    assert_eq!((after.packets(), after.addresses()), (1003, 1001));
    capturing.start();
    let restarted = capturing.packets_before_console_sent();
    assert_eq!((restarted.packets(), restarted.addresses()), (0, 0));
}

#[test]
fn bounds_the_addresses_it_counts_before_the_console_sends() {
    let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
    capturing.start();
    let first = 0x5100_0000_u32;
    let limit = u32::try_from(PEER_LIMIT).expect("the limit fits an address count");
    for host in 0..=limit {
        assert_eq!(
            capturing.captured(
                RunNumber(1),
                &from(Ipv4Addr::from(first + host), Direction::Received)
            ),
            Some(Admission::Unanswered)
        );
    }
    let counted = capturing.packets_before_console_sent();
    assert_eq!(
        (counted.packets(), counted.addresses()),
        (u64::from(limit) + 1, PEER_LIMIT)
    );
}

#[test]
fn counts_what_it_cannot_read_and_starts_again_with_a_new_run() {
    let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
    capturing.start();
    assert_eq!(
        capturing.captured(RunNumber(1), &Observation::Unread(Unread::Ipv6)),
        None
    );
    assert_eq!(
        capturing.captured(RunNumber(1), &Observation::Unread(Unread::Teredo)),
        None
    );
    assert_eq!(
        capturing.captured(RunNumber(1), &Observation::Unread(Unread::Teredo)),
        None
    );
    assert_eq!((capturing.unread_ipv6(), capturing.unread_teredo()), (1, 2));
    assert_eq!(capturing.peers().count(), 0);
    capturing.start();
    assert_eq!((capturing.unread_ipv6(), capturing.unread_teredo()), (0, 0));
}

#[test]
fn keeps_no_more_peers_than_its_limit() {
    let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
    capturing.start();
    let first = 0x5100_0000_u32;
    let limit = u32::try_from(PEER_LIMIT).expect("the limit fits an address count");
    for host in 0..limit {
        assert_eq!(
            capturing.captured(
                RunNumber(1),
                &from(Ipv4Addr::from(first + host), Direction::Sent)
            ),
            Some(Admission::Kept { is_new: true })
        );
    }
    assert_eq!(
        capturing.captured(
            RunNumber(1),
            &from(Ipv4Addr::from(first + limit), Direction::Sent)
        ),
        Some(Admission::LeftOut)
    );
    assert_eq!(capturing.peers().count(), PEER_LIMIT);
    let empty = capturing.packets_before_console_sent();
    assert_eq!(
        (empty.packets(), empty.addresses(), capturing.left_out()),
        (0, 0, 1)
    );
    assert_eq!(
        capturing.captured(
            RunNumber(1),
            &from(Ipv4Addr::from(first + limit + 1), Direction::Received)
        ),
        Some(Admission::Unanswered)
    );
    let counted = capturing.packets_before_console_sent();
    assert_eq!(
        (counted.packets(), counted.addresses(), capturing.left_out()),
        (1, 1, 1)
    );
    assert_eq!(
        capturing.captured(
            RunNumber(1),
            &from(Ipv4Addr::from(first + limit), Direction::Received)
        ),
        Some(Admission::Unanswered)
    );
    let replied = capturing.packets_before_console_sent();
    assert_eq!(
        (replied.packets(), replied.addresses(), capturing.left_out()),
        (2, 2, 1)
    );
    assert_eq!(
        capturing.captured(
            RunNumber(1),
            &from(Ipv4Addr::from(first), Direction::Received)
        ),
        Some(Admission::Kept { is_new: false })
    );
    capturing.start();
    assert_eq!(capturing.left_out(), 0);
}

#[test]
fn keeps_each_device_on_this_side_that_sends() {
    let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
    capturing.start();
    let console = Ipv4Addr::new(192, 168, 137, 23);
    let phone = Ipv4Addr::new(192, 168, 137, 50);
    let sony = [0x28, 0x6F, 0xB9, 0x01, 0x02, 0x03];
    let random = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
    for (local, hardware, direction) in [
        (console, sony, Direction::Sent),
        (phone, random, Direction::Sent),
        (console, sony, Direction::Sent),
        (console, sony, Direction::Received),
    ] {
        assert!(matches!(
            capturing.captured(RunNumber(1), &from_device(local, hardware, direction)),
            Some(Admission::Kept { .. })
        ));
    }
    assert_eq!(
        capturing
            .devices()
            .iter()
            .map(|device| (device.address, device.hardware))
            .collect::<Vec<_>>(),
        [(IpAddr::V4(console), sony), (IpAddr::V4(phone), random)]
    );
    assert_eq!(capturing.devices().count(), 2);
    capturing.start();
    assert!(capturing.devices().is_empty());
}

fn from_device(local: Ipv4Addr, hardware: [u8; 6], direction: Direction) -> Observation {
    from_device_to(Ipv4Addr::from(PLAYER), local, hardware, direction)
}

fn from_device_to(
    remote: Ipv4Addr,
    local: Ipv4Addr,
    hardware: [u8; 6],
    direction: Direction,
) -> Observation {
    Observation::Datagram(Datagram {
        local: IpAddr::V4(local),
        sender_hardware: Some(hardware),
        local_hardware: Some(hardware),
        direction,
        bytes: 48,
        ..Datagram::sample(remote.into())
    })
}

#[test]
fn counts_only_the_chosen_devices_packets_in_both_directions() {
    let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
    let console = Ipv4Addr::new(192, 168, 137, 23);
    let phone = Ipv4Addr::new(192, 168, 137, 50);
    let sony = [0x28, 0x6F, 0xB9, 0x01, 0x02, 0x03];
    let random = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
    capturing.choose_device(DeviceChoice::Device(sony));
    capturing.start();
    assert_eq!(
        capturing.captured(
            RunNumber(1),
            &from_device_to(Ipv4Addr::from(PLAYER), console, sony, Direction::Sent)
        ),
        Some(Admission::Kept { is_new: true })
    );
    assert_eq!(
        capturing.captured(
            RunNumber(1),
            &from_device_to(Ipv4Addr::from(PLAYER), console, sony, Direction::Received)
        ),
        Some(Admission::Kept { is_new: false })
    );
    let other = Ipv4Addr::new(74, 125, 250, 130);
    for &direction in Direction::VARIANTS {
        assert_eq!(
            capturing.captured(
                RunNumber(1),
                &from_device_to(other, phone, random, direction)
            ),
            None,
            "{direction:?}"
        );
    }
    assert_eq!(capturing.other_devices(), 2);
    assert_eq!(capturing.peers().count(), 1);
    assert_eq!(capturing.peers().get(other.into()), None);
    assert_eq!(
        capturing
            .devices()
            .iter()
            .map(|device| device.hardware)
            .collect::<Vec<_>>(),
        [sony]
    );
    let without_hardware = Observation::Datagram(Datagram {
        local: IpAddr::V4(phone),
        sender_hardware: None,
        local_hardware: None,
        ..Datagram::sample(other.into())
    });
    assert_eq!(capturing.captured(RunNumber(1), &without_hardware), None);
    assert!(!capturing.can_tell_devices_apart());
    assert_eq!(capturing.other_devices(), 2);
    assert_eq!(capturing.peers().count(), 1);
}

#[test]
fn changes_the_device_without_clearing_the_table() {
    let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
    let console = Ipv4Addr::new(192, 168, 137, 23);
    let phone = Ipv4Addr::new(192, 168, 137, 50);
    let sony = [0x28, 0x6F, 0xB9, 0x01, 0x02, 0x03];
    let random = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
    capturing.start();
    assert_eq!(
        capturing.captured(
            RunNumber(1),
            &from_device_to(Ipv4Addr::from(PLAYER), console, sony, Direction::Sent)
        ),
        Some(Admission::Kept { is_new: true })
    );
    let other = Ipv4Addr::new(74, 125, 250, 130);
    assert_eq!(
        capturing.captured(
            RunNumber(1),
            &from_device_to(other, phone, random, Direction::Sent)
        ),
        Some(Admission::Kept { is_new: true })
    );
    assert_eq!(capturing.peers().count(), 2);
    capturing.choose_device(DeviceChoice::Device(sony));
    assert_eq!(capturing.peers().count(), 2);
    assert_eq!(
        capturing.captured(
            RunNumber(1),
            &from_device_to(other, phone, random, Direction::Sent)
        ),
        None
    );
    assert_eq!(capturing.peers().count(), 2);
    assert_eq!(
        capturing.captured(
            RunNumber(1),
            &from_device_to(Ipv4Addr::from(PLAYER), console, sony, Direction::Received)
        ),
        Some(Admission::Kept { is_new: false })
    );
    assert_eq!(capturing.peers().count(), 2);
    assert_eq!(capturing.other_devices(), 1);
}

#[test]
fn admits_a_syn_only_from_a_peer_of_the_open_run_on_the_chosen_device() {
    let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
    let console = Ipv4Addr::new(192, 168, 137, 23);
    let sony = [0x28, 0x6F, 0xB9, 0x01, 0x02, 0x03];
    let random = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
    let peer = Ipv4Addr::from(PLAYER);
    let stranger = Ipv4Addr::new(74, 125, 250, 130);
    let syn = |remote: Ipv4Addr, local_hardware: Option<[u8; 6]>| Syn {
        local: IpAddr::V4(console),
        local_hardware,
        ..Syn::sample(remote.into())
    };
    capturing.start();
    assert!(!capturing.admits_syn(RunNumber(1), &syn(peer, Some(sony))));
    capturing.captured(
        RunNumber(1),
        &from_device_to(peer, console, sony, Direction::Sent),
    );
    assert!(capturing.admits_syn(RunNumber(1), &syn(peer, Some(sony))));
    assert!(capturing.admits_syn(RunNumber(1), &syn(peer, None)));
    assert!(!capturing.admits_syn(RunNumber(2), &syn(peer, Some(sony))));
    assert!(!capturing.admits_syn(RunNumber(1), &syn(stranger, Some(sony))));
    capturing.choose_device(DeviceChoice::Device(sony));
    assert!(capturing.admits_syn(RunNumber(1), &syn(peer, Some(sony))));
    assert!(!capturing.admits_syn(RunNumber(1), &syn(peer, Some(random))));
    assert!(!capturing.admits_syn(RunNumber(1), &syn(peer, None)));
    assert_eq!(capturing.other_devices(), 0);
    assert!(capturing.can_tell_devices_apart());
    capturing.stop();
    assert!(!capturing.admits_syn(RunNumber(1), &syn(peer, Some(sony))));
}

#[test]
fn starts_the_other_device_count_again_with_a_new_run() {
    let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
    let console = Ipv4Addr::new(192, 168, 137, 23);
    let phone = Ipv4Addr::new(192, 168, 137, 50);
    let sony = [0x28, 0x6F, 0xB9, 0x01, 0x02, 0x03];
    let random = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
    capturing.choose_device(DeviceChoice::Device(sony));
    capturing.start();
    assert_eq!(
        capturing.captured(
            RunNumber(1),
            &from_device_to(Ipv4Addr::from(PLAYER), phone, random, Direction::Sent)
        ),
        None
    );
    assert_eq!(capturing.other_devices(), 1);
    capturing.start();
    assert_eq!(capturing.other_devices(), 0);
    assert!(capturing.can_tell_devices_apart());
    assert_eq!(capturing.device_choice(), DeviceChoice::Device(sony));
    assert_eq!(
        capturing.captured(
            RunNumber(2),
            &from_device_to(Ipv4Addr::from(PLAYER), console, sony, Direction::Sent)
        ),
        Some(Admission::Kept { is_new: true })
    );
}

#[test]
fn starts_the_other_process_count_and_the_hardware_check_again_with_a_new_run() {
    let mut capturing = ready(computer_adapters(HOME, IDLE, IDLE));
    capturing.choose_process(ProcessName::new("cs2"));
    capturing.start();
    assert!(capturing.is_on_this_computer());
    assert_eq!(
        capturing.captured_from(
            RunNumber(1),
            &datagram(Direction::Sent),
            None,
            Instant::now()
        ),
        None
    );
    capturing.choose_device(DeviceChoice::Device([0x28, 0x6F, 0xB9, 0x01, 0x02, 0x03]));
    assert_eq!(
        capturing.captured(RunNumber(1), &datagram(Direction::Sent)),
        None
    );
    assert_eq!(capturing.snapshot().other_processes, 1);
    assert!(!capturing.can_tell_devices_apart());
    capturing.start();
    assert_eq!(capturing.snapshot().other_processes, 0);
    assert!(capturing.can_tell_devices_apart());
}

#[test]
fn pauses_when_the_hotspot_stops_and_keeps_the_peers() {
    let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
    capturing.start();
    assert!(matches!(
        capturing.captured(RunNumber(1), &datagram(Direction::Sent)),
        Some(Admission::Kept { .. })
    ));
    capturing.listed(Ok(listing(computer_adapters(HOME, IDLE, IDLE), HOME)));
    assert!(matches!(
        capturing.state(),
        CaptureState::Paused { run, reason: PauseReason::Adapter } if run.number == RunNumber(1)
    ));
    assert_eq!(capturing.peers().count(), 1);
    assert_eq!(capturing.offer(), None);
}

#[test]
fn resumes_when_the_hotspot_comes_back_on_another_adapter() {
    let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
    capturing.start();
    assert!(matches!(
        capturing.captured(RunNumber(1), &datagram(Direction::Sent)),
        Some(Admission::Kept { .. })
    ));
    capturing.listed(Ok(listing(computer_adapters(HOME, IDLE, IDLE), HOME)));
    capturing.listed(Ok(listing(computer_adapters(HOME, IDLE, IDLE), HOME)));
    assert!(matches!(capturing.state(), CaptureState::Paused { .. }));
    capturing.listed(Ok(listing(computer_adapters(HOME, IDLE, SHARED), HOME)));
    assert_eq!(
        running(&capturing),
        Some((RunNumber(2), OTHER_HOTSPOT.to_owned()))
    );
    assert_eq!(capturing.peers().count(), 1);
}

#[test]
fn follows_this_computer_onto_a_new_network() {
    let mut capturing = ready(computer_adapters(HOME, IDLE, IDLE));
    capturing.start();
    let moved = [10, 0, 0, 5];
    capturing.listed(Ok(listing(computer_adapters(moved, IDLE, IDLE), moved)));
    assert!(matches!(
        capturing.state(),
        CaptureState::Capturing { run, .. }
            if run.number == RunNumber(2)
                && run.adapter.network == Subnet::try_from("10.0.0.0/24").expect("a block")
    ));
}

#[test]
fn follows_this_computer_when_windows_routes_the_internet_through_another_adapter() {
    let mut capturing = ready(computer_adapters(HOME, IDLE, IDLE));
    capturing.start();
    let cable = [192, 168, 1, 20];
    let mut adapters = computer_adapters(HOME, IDLE, IDLE);
    adapters.push(adapter(
        "\\Device\\NPF_{2767E945-4140-4467-88D0-E01EE0481F21}",
        "Intel(R) Ethernet Connection (10) I219-LM",
        cable.into(),
    ));
    let transitions = capturing.listed(Ok(listing(adapters, cable)));
    assert_eq!(
        running(&capturing),
        Some((
            RunNumber(2),
            "\\Device\\NPF_{2767E945-4140-4467-88D0-E01EE0481F21}".to_owned()
        ))
    );
    assert!(matches!(
        transitions.as_slice(),
        [
            Transition::Paused(Closing {
                run: RunNumber(1),
                statistics: None
            }),
            Transition::Opened {
                run: Run {
                    number: RunNumber(2),
                    ..
                },
                list: RunList::Same
            }
        ]
    ));
}

#[test]
fn follows_the_chosen_adapter_onto_a_new_network() {
    let mut capturing = ready(computer_adapters(HOME, IDLE, IDLE));
    capturing.choose(named(WIFI));
    capturing.start();
    let moved = [10, 0, 0, 5];
    capturing.listed(Ok(listing(computer_adapters(moved, IDLE, IDLE), HOME)));
    assert!(matches!(
        capturing.state(),
        CaptureState::Capturing { run, .. }
            if run.number == RunNumber(2)
                && run.adapter.name == WIFI
                && run.adapter.network == Subnet::try_from("10.0.0.0/24").expect("a block")
    ));
}

#[test]
fn a_new_choice_takes_effect_at_the_next_start() {
    let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
    capturing.start();
    capturing.choose(named(WIFI));
    assert_eq!(
        running(&capturing),
        Some((RunNumber(1), HOTSPOT.to_owned()))
    );
    capturing.start();
    assert_eq!(running(&capturing), Some((RunNumber(2), WIFI.to_owned())));
}

#[test]
fn a_failure_on_a_listed_adapter_waits_for_start() {
    let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
    capturing.start();
    capturing.end(
        RunNumber(1),
        Conclusion::Failed(Fault::Npcap(NpcapError::Said(Message::new("read error")))),
        None,
    );
    capturing.listed(Ok(listing(computer_adapters(HOME, SHARED, IDLE), HOME)));
    assert!(matches!(
        capturing.state(),
        CaptureState::Failed { reason, .. } if *reason == Fault::Npcap(NpcapError::Said(Message::new("read error")))
    ));
    capturing.start();
    assert_eq!(
        running(&capturing),
        Some((RunNumber(2), HOTSPOT.to_owned()))
    );
}

#[test]
fn a_failure_whose_adapter_then_vanishes_is_a_pause() {
    let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
    capturing.start();
    capturing.end(
        RunNumber(1),
        Conclusion::Failed(Fault::Npcap(NpcapError::Said(Message::new("read error")))),
        None,
    );
    capturing.listed(Ok(listing(computer_adapters(HOME, IDLE, IDLE), HOME)));
    assert!(matches!(capturing.state(), CaptureState::Paused { .. }));
    capturing.listed(Ok(listing(computer_adapters(HOME, SHARED, IDLE), HOME)));
    assert_eq!(
        running(&capturing),
        Some((RunNumber(2), HOTSPOT.to_owned()))
    );
}

#[test]
fn nothing_from_an_old_run_or_after_stop_changes_anything() {
    let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
    capturing.start();
    capturing.listed(Ok(listing(computer_adapters(HOME, IDLE, IDLE), HOME)));
    assert_eq!(
        capturing.captured(RunNumber(1), &datagram(Direction::Sent)),
        None
    );
    capturing.listed(Ok(listing(computer_adapters(HOME, SHARED, IDLE), HOME)));
    assert_eq!(
        capturing.captured(RunNumber(1), &datagram(Direction::Sent)),
        None
    );
    assert_eq!(
        capturing.end(
            RunNumber(1),
            Conclusion::Failed(Fault::Npcap(NpcapError::Said(Message::new("late")))),
            None,
        ),
        []
    );
    assert_eq!(run_of(&capturing), RunNumber(2));
    capturing.stop();
    assert_eq!(
        capturing.captured(RunNumber(2), &datagram(Direction::Sent)),
        None
    );
    assert_eq!(
        capturing.end(
            RunNumber(2),
            Conclusion::Failed(Fault::Npcap(NpcapError::Said(Message::new("later")))),
            None,
        ),
        []
    );
    assert_eq!(capturing.peers().count(), 0);
    assert_eq!(capturing.state(), &CaptureState::Stopped);
}

#[test]
fn a_capture_that_ends_without_failing_is_a_failure() {
    for end in [Conclusion::Finished, Conclusion::Stopped] {
        let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
        capturing.start();
        capturing.end(RunNumber(1), end.clone(), None);
        assert!(
            matches!(
                capturing.state(),
                CaptureState::Failed { reason, .. } if *reason == Fault::EndedOnItsOwn
            ),
            "{end:?}"
        );
    }
}

#[test]
fn only_new_statistics_and_traffic_change_the_capture() {
    let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
    capturing.start();
    let statistics = Statistics {
        received: 9,
        dropped: 7,
    };
    let number = RunNumber(1);
    assert!(!capturing.is_changed_by(number, &Observation::Idle));
    assert!(capturing.is_changed_by(number, &Observation::Statistics(statistics)));
    capturing.captured(number, &Observation::Statistics(statistics));
    assert!(!capturing.is_changed_by(number, &Observation::Statistics(statistics)));
    assert!(capturing.is_changed_by(RunNumber(2), &Observation::Statistics(statistics)));
    let more = Statistics {
        received: 10,
        ..statistics
    };
    assert!(capturing.is_changed_by(number, &Observation::Statistics(more)));
    assert!(capturing.is_changed_by(
        number,
        &Observation::Datagram(Datagram::sample(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))))
    ));
}

#[test]
fn each_run_starts_its_statistics_again() {
    let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
    capturing.start();
    let statistics = Statistics {
        received: 9,
        dropped: 7,
    };
    assert_eq!(
        capturing.captured(RunNumber(1), &Observation::Statistics(statistics)),
        None
    );
    assert_eq!(capturing.captured(RunNumber(1), &Observation::Idle), None);
    assert!(matches!(
        capturing.state(),
        CaptureState::Capturing { statistics: Some(latest), .. } if *latest == statistics
    ));
    capturing.listed(Ok(listing(computer_adapters(HOME, IDLE, IDLE), HOME)));
    capturing.listed(Ok(listing(computer_adapters(HOME, SHARED, IDLE), HOME)));
    assert!(matches!(
        capturing.state(),
        CaptureState::Capturing {
            statistics: None,
            ..
        }
    ));
}

#[test]
fn start_begins_a_new_list_and_stop_keeps_it() {
    let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
    capturing.start();
    assert!(matches!(
        capturing.captured(RunNumber(1), &datagram(Direction::Sent)),
        Some(Admission::Kept { .. })
    ));
    capturing.stop();
    assert_eq!(capturing.peers().count(), 1);
    capturing.start();
    assert_eq!(capturing.peers().count(), 0);
}

#[test]
fn announces_a_new_list_apart_from_a_carried_on_one() {
    let mut capturing = ready(computer_adapters(HOME, IDLE, IDLE));
    assert!(matches!(
        capturing.start().as_slice(),
        [Transition::Opened {
            run: Run {
                number: RunNumber(1),
                ..
            },
            list: RunList::New
        }]
    ));
    let moved = [10, 0, 0, 5];
    assert!(matches!(
        capturing
            .listed(Ok(listing(computer_adapters(moved, IDLE, IDLE), moved)))
            .as_slice(),
        [
            Transition::Paused(Closing {
                run: RunNumber(1),
                statistics: None
            }),
            Transition::Opened {
                run: Run {
                    number: RunNumber(2),
                    ..
                },
                list: RunList::Same
            }
        ]
    ));
    assert!(matches!(
        capturing.start().as_slice(),
        [
            Transition::Closed(Closing {
                run: RunNumber(2),
                statistics: None
            }),
            Transition::Opened {
                run: Run {
                    number: RunNumber(3),
                    ..
                },
                list: RunList::New
            }
        ]
    ));
    assert!(matches!(
        capturing.captured(RunNumber(3), &datagram(Direction::Sent)),
        Some(Admission::Kept { .. })
    ));
}

#[test]
fn a_failed_open_that_loses_its_adapter_starts_a_new_list_when_it_returns() {
    let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
    capturing.start();
    assert!(matches!(
        capturing
            .end(
                RunNumber(1),
                Conclusion::Failed(Fault::Unopened(
                    Unopened::Thread(Message::new("no thread"),)
                )),
                Some(Ok(listing(computer_adapters(HOME, SHARED, IDLE), HOME))),
            )
            .as_slice(),
        [Transition::Closed(Closing {
            run: RunNumber(1),
            statistics: None
        })]
    ));
    assert_eq!(
        capturing.listed(Ok(listing(computer_adapters(HOME, IDLE, IDLE), HOME))),
        []
    );
    assert!(matches!(capturing.state(), CaptureState::Failed { .. }));
    assert!(matches!(
        capturing
            .listed(Ok(listing(computer_adapters(HOME, IDLE, SHARED), HOME)))
            .as_slice(),
        [Transition::Opened {
            run: Run {
                number: RunNumber(2),
                ..
            },
            list: RunList::New
        }]
    ));
}

#[test]
fn a_capture_end_is_not_a_datagram_and_changes_nothing() {
    let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
    capturing.start();
    assert_eq!(
        capturing.captured(
            RunNumber(1),
            &Observation::Ended(Conclusion::Failed(Fault::Npcap(NpcapError::Said(
                Message::new("read error")
            ))))
        ),
        None
    );
    assert!(matches!(capturing.state(), CaptureState::Capturing { .. }));
}

#[test]
fn announces_a_run_that_fails_to_open_as_started_and_closed() {
    let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
    let mut transitions = capturing.start();
    transitions.extend(capturing.end(
        RunNumber(1),
        Conclusion::Failed(Fault::Unopened(Unopened::Thread(Message::new("no thread")))),
        Some(Ok(listing(computer_adapters(HOME, SHARED, IDLE), HOME))),
    ));
    assert!(
        matches!(
            transitions.as_slice(),
            [
                Transition::Opened {
                    run: Run {
                        number: RunNumber(1),
                        ..
                    },
                    list: RunList::New
                },
                Transition::Closed(Closing {
                    run: RunNumber(1),
                    statistics: None
                })
            ]
        ),
        "{transitions:?}"
    );
}

#[test]
fn a_refused_reopen_pauses_and_keeps_the_list() {
    let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
    capturing.start();
    assert!(matches!(
        capturing.captured(RunNumber(1), &datagram(Direction::Sent)),
        Some(Admission::Kept { .. })
    ));
    capturing.pause();
    let (_, transitions) = capturing.resume(Some(Ok(listing(
        computer_adapters(HOME, SHARED, IDLE),
        HOME,
    ))));
    assert!(matches!(
        transitions.as_slice(),
        [Transition::Opened {
            run: Run {
                number: RunNumber(2),
                ..
            },
            list: RunList::Same
        }]
    ));
    assert_eq!(
        capturing.end(
            RunNumber(2),
            Conclusion::Failed(Fault::Unopened(Unopened::Thread(Message::new("no thread")))),
            Some(Ok(listing(computer_adapters(HOME, SHARED, IDLE), HOME))),
        ),
        [Transition::Paused(Closing {
            run: RunNumber(2),
            statistics: None
        })]
    );
    assert_eq!(
        capturing.listed(Ok(listing(computer_adapters(HOME, IDLE, IDLE), HOME))),
        []
    );
    assert!(matches!(
        capturing
            .listed(Ok(listing(computer_adapters(HOME, IDLE, SHARED), HOME)))
            .as_slice(),
        [Transition::Opened {
            run: Run {
                number: RunNumber(3),
                ..
            },
            list: RunList::Same
        }]
    ));
    assert_eq!(capturing.peers().count(), 1);
}

#[test]
fn a_stop_after_a_refused_reopen_closes_that_run() {
    let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
    capturing.start();
    capturing.pause();
    capturing.resume(Some(Ok(listing(
        computer_adapters(HOME, SHARED, IDLE),
        HOME,
    ))));
    capturing.end(
        RunNumber(2),
        Conclusion::Failed(Fault::Unopened(Unopened::Thread(Message::new("no thread")))),
        Some(Ok(listing(computer_adapters(HOME, SHARED, IDLE), HOME))),
    );
    assert_eq!(
        capturing.stop(),
        [Transition::Closed(Closing {
            run: RunNumber(2),
            statistics: None
        })]
    );
}

#[test]
fn a_failed_open_of_a_reopened_list_closes_it() {
    let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
    capturing.start();
    capturing.end(
        RunNumber(1),
        Conclusion::Failed(Fault::Unopened(Unopened::Thread(Message::new("no thread")))),
        Some(Ok(listing(computer_adapters(HOME, SHARED, IDLE), HOME))),
    );
    capturing.listed(Ok(listing(computer_adapters(HOME, IDLE, IDLE), HOME)));
    assert!(matches!(
        capturing
            .listed(Ok(listing(computer_adapters(HOME, IDLE, SHARED), HOME)))
            .as_slice(),
        [Transition::Opened {
            run: Run {
                number: RunNumber(2),
                ..
            },
            list: RunList::New
        }]
    ));
    assert_eq!(
        capturing.end(
            RunNumber(2),
            Conclusion::Failed(Fault::Unopened(Unopened::Thread(Message::new("no thread")))),
            None,
        ),
        [Transition::Closed(Closing {
            run: RunNumber(2),
            statistics: None
        })]
    );
}

#[test]
fn closes_a_paused_run_when_stopped_or_started_again() {
    let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
    capturing.start();
    assert!(matches!(
        capturing
            .listed(Ok(listing(computer_adapters(HOME, IDLE, IDLE), HOME)))
            .as_slice(),
        [Transition::Paused(Closing {
            run: RunNumber(1),
            statistics: None
        })]
    ));
    let mut stopped = capturing.clone();
    assert!(matches!(
        stopped.stop().as_slice(),
        [Transition::Closed(Closing {
            run: RunNumber(1),
            statistics: None
        })]
    ));
    assert_eq!(
        capturing.listed(Ok(listing(computer_adapters(HOME, IDLE, IDLE), HOME))),
        []
    );
    assert!(matches!(
        capturing.start().as_slice(),
        [
            Transition::Closed(Closing {
                run: RunNumber(1),
                statistics: None
            }),
            Transition::Opened {
                run: Run {
                    number: RunNumber(2),
                    ..
                },
                list: RunList::New
            }
        ]
    ));
}

#[test]
fn a_pause_by_you_keeps_the_peers_and_only_your_resume_opens_a_run() {
    let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
    capturing.start();
    assert!(matches!(
        capturing.captured(RunNumber(1), &datagram(Direction::Sent)),
        Some(Admission::Kept { .. })
    ));
    let (answer, transitions) = capturing.pause();
    assert_eq!(answer, PauseAnswer::Paused(RunNumber(1)));
    assert!(matches!(
        transitions.as_slice(),
        [Transition::Paused(Closing {
            run: RunNumber(1),
            statistics: None
        })]
    ));
    assert!(matches!(
        capturing.state(),
        CaptureState::Paused {
            reason: PauseReason::You,
            ..
        }
    ));
    assert_eq!(capturing.peers().count(), 1);
    assert_eq!(
        capturing.listed(Ok(listing(computer_adapters(HOME, SHARED, IDLE), HOME))),
        []
    );
    assert!(matches!(
        capturing.state(),
        CaptureState::Paused {
            reason: PauseReason::You,
            ..
        }
    ));
    let (resumed_answer, resumed_transitions) = capturing.resume(Some(Ok(listing(
        computer_adapters(HOME, SHARED, IDLE),
        HOME,
    ))));
    assert!(matches!(
        resumed_answer,
        ResumeAnswer::Resumed(Run {
            number: RunNumber(2),
            ..
        })
    ));
    assert!(matches!(
        resumed_transitions.as_slice(),
        [Transition::Opened {
            run: Run {
                number: RunNumber(2),
                ..
            },
            list: RunList::Same
        }]
    ));
    assert_eq!(capturing.peers().count(), 1);
}

#[test]
fn a_pause_by_you_during_an_adapter_pause_keeps_the_capture_paused() {
    let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
    capturing.start();
    capturing.listed(Ok(listing(computer_adapters(HOME, IDLE, IDLE), HOME)));
    assert_eq!(capturing.state().pause_reason(), Some(PauseReason::Adapter));
    assert_eq!(
        capturing.pause(),
        (PauseAnswer::Paused(RunNumber(1)), Vec::new())
    );
    assert_eq!(capturing.state().pause_reason(), Some(PauseReason::You));
    assert_eq!(
        capturing.listed(Ok(listing(computer_adapters(HOME, SHARED, IDLE), HOME))),
        []
    );
    assert_eq!(capturing.state().pause_reason(), Some(PauseReason::You));
    assert_eq!(capturing.state().live_run(), None);
    assert_eq!(capturing.peers().count(), 0);
}

#[test]
fn answers_each_pause_and_resume_that_changes_nothing() {
    let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
    assert_eq!(capturing.pause(), (PauseAnswer::NotCapturing, Vec::new()));
    assert_eq!(
        capturing.resume(None),
        (ResumeAnswer::NotPaused, Vec::new())
    );
    capturing.start();
    assert_eq!(capturing.pause().0, PauseAnswer::Paused(RunNumber(1)));
    assert_eq!(
        capturing.pause().0,
        PauseAnswer::AlreadyPaused(RunNumber(1))
    );
    assert!(matches!(
        capturing.resume(None).0,
        ResumeAnswer::Resumed(Run {
            number: RunNumber(2),
            ..
        })
    ));
    assert_eq!(capturing.resume(None).0, ResumeAnswer::NotPaused);
    capturing.stop();
    assert_eq!(capturing.pause(), (PauseAnswer::NotCapturing, Vec::new()));
    assert_eq!(capturing.resume(None).0, ResumeAnswer::NotPaused);
    let mut failed = ready(computer_adapters(HOME, SHARED, IDLE));
    failed.start();
    failed.end(
        RunNumber(1),
        Conclusion::Failed(Fault::Npcap(NpcapError::Said(Message::new("read error")))),
        None,
    );
    assert_eq!(failed.pause(), (PauseAnswer::NotCapturing, Vec::new()));
    assert_eq!(failed.resume(None).0, ResumeAnswer::NotPaused);
}

#[test]
fn a_resume_after_an_adapter_pause_opens_a_run() {
    let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
    capturing.start();
    capturing.listed(Ok(listing(computer_adapters(HOME, IDLE, IDLE), HOME)));
    let (answer, transitions) = capturing.resume(Some(Ok(listing(
        computer_adapters(HOME, SHARED, IDLE),
        HOME,
    ))));
    assert!(matches!(
        answer,
        ResumeAnswer::Resumed(Run {
            number: RunNumber(2),
            ..
        })
    ));
    assert!(matches!(
        transitions.as_slice(),
        [Transition::Opened {
            run: Run {
                number: RunNumber(2),
                ..
            },
            list: RunList::Same
        }]
    ));
}

#[test]
fn a_resume_with_no_listed_adapter_stays_paused() {
    let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
    capturing.start();
    capturing.listed(Ok(listing(computer_adapters(HOME, IDLE, IDLE), HOME)));
    assert_eq!(
        capturing.resume(Some(Ok(listing(computer_adapters(HOME, IDLE, IDLE), HOME)))),
        (ResumeAnswer::NoAdapter, Vec::new())
    );
    assert_eq!(capturing.state().pause_reason(), Some(PauseReason::Adapter));
}

#[test]
fn a_stop_while_paused_closes_the_named_run_once() {
    let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
    capturing.start();
    capturing.pause();
    assert!(matches!(
        capturing.stop().as_slice(),
        [Transition::Closed(Closing {
            run: RunNumber(1),
            statistics: None
        })]
    ));
    assert_eq!(capturing.state(), &CaptureState::Stopped);
    assert_eq!(capturing.stop(), []);
}

#[test]
fn a_resume_after_a_pause_carries_the_list_on() {
    let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
    capturing.start();
    capturing.listed(Ok(listing(computer_adapters(HOME, IDLE, IDLE), HOME)));
    assert!(matches!(
        capturing
            .listed(Ok(listing(computer_adapters(HOME, SHARED, IDLE), HOME)))
            .as_slice(),
        [Transition::Opened {
            run: Run {
                number: RunNumber(2),
                ..
            },
            list: RunList::Same
        }]
    ));
    let transitions = capturing.end(
        RunNumber(2),
        Conclusion::Failed(Fault::Npcap(NpcapError::Said(Message::new("read error")))),
        None,
    );
    assert!(matches!(
        transitions.as_slice(),
        [Transition::Paused(Closing {
            run: RunNumber(2),
            statistics: None
        })]
    ));
    let mut listed_transitions =
        capturing.listed(Ok(listing(computer_adapters(HOME, IDLE, IDLE), HOME)));
    listed_transitions
        .extend(capturing.listed(Ok(listing(computer_adapters(HOME, SHARED, IDLE), HOME))));
    assert!(matches!(
        listed_transitions.as_slice(),
        [Transition::Opened {
            run: Run {
                number: RunNumber(3),
                ..
            },
            list: RunList::Same
        }]
    ));
}

#[test]
fn a_failure_announces_the_same_whether_its_listing_comes_with_it_or_after() {
    let failure = || Conclusion::Failed(Fault::Npcap(NpcapError::Said(Message::new("read error"))));
    let moved = || Ok(listing(computer_adapters(HOME, IDLE, SHARED), HOME));
    let statistics = Statistics {
        received: 40,
        dropped: 2,
    };
    let started = || {
        let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
        capturing.start();
        capturing.captured(RunNumber(1), &Observation::Statistics(statistics));
        capturing
    };
    let mut together = started();
    let at_once = together.end(RunNumber(1), failure(), Some(moved()));
    let mut apart = started();
    let mut in_turn = apart.end(RunNumber(1), failure(), None);
    in_turn.extend(apart.listed(moved()));
    assert_eq!(at_once, in_turn);
    assert!(
        matches!(
            at_once.as_slice(),
            [
                Transition::Paused(Closing {
                    run: RunNumber(1),
                    statistics: Some(closing),
                }),
                Transition::Opened {
                    run: Run {
                        number: RunNumber(2),
                        adapter,
                    },
                    list: RunList::Same,
                },
            ] if *closing == statistics && adapter.name == OTHER_HOTSPOT
        ),
        "{at_once:?}"
    );
    assert_eq!(together.state(), apart.state());
}

#[test]
fn has_ended_once_it_stopped_with_a_failure_or_with_no_adapter_left_to_capture() {
    let unlisted = || {
        let mut capturing = Capturing::default();
        capturing.detected(Ok(npcap()));
        capturing.listed(Err(ListFailure::Npcap(NpcapError::Said(Message::new(
            "access denied",
        )))));
        capturing
    };
    let unchecked = || {
        let mut capturing = Capturing::default();
        capturing.listed(Ok(listing(computer_adapters(HOME, IDLE, IDLE), HOME)));
        capturing
    };
    let refused = || {
        let mut capturing = Capturing::default();
        capturing.detected(Err(Defect::Missing));
        capturing.listed(Ok(listing(Vec::new(), HOME)));
        capturing
    };
    let failed = || {
        let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
        capturing.start();
        capturing.end(RunNumber(1), Conclusion::Finished, None);
        capturing
    };
    let live = || {
        let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
        capturing.start();
        capturing
    };
    let cases: [(&str, Capturing, bool); 7] = [
        (
            "stopped with an adapter",
            ready(computer_adapters(HOME, IDLE, IDLE)),
            false,
        ),
        ("capturing", live(), false),
        ("no adapter", ready(Vec::new()), true),
        ("unlisted", unlisted(), true),
        ("npcap unchecked", unchecked(), true),
        ("npcap missing", refused(), true),
        ("failed", failed(), true),
    ];
    for (case, capturing, has_ended) in cases {
        assert_eq!(capturing.snapshot().has_ended(), has_ended, "{case}");
    }
}

#[test]
fn says_npcap_is_ready_only_once_it_was_found_fit() {
    let mut capturing = Capturing::default();
    assert!(!capturing.snapshot().is_npcap_ready());
    capturing.detected(Err(Defect::Broken));
    assert!(!capturing.snapshot().is_npcap_ready());
    capturing.detected(Ok(npcap()));
    assert!(capturing.snapshot().is_npcap_ready());
}

#[test]
fn warns_of_an_arp_spoofer_and_forgets_the_warning_when_a_new_run_starts() {
    use crate::arp::Warning;
    use crate::arp::tests::{
        CONSOLE, CONSOLE_HARDWARE, PHONE, PHONE_HARDWARE, ROUTER, ROUTER_HARDWARE, claim,
    };

    let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
    capturing.start();
    let run = run_of(&capturing);
    for event in [
        Observation::Arp(claim(ROUTER, ROUTER_HARDWARE)),
        Observation::Arp(claim(CONSOLE, CONSOLE_HARDWARE)),
        Observation::Arp(claim(PHONE, PHONE_HARDWARE)),
        Observation::Arp(claim(CONSOLE, CONSOLE_HARDWARE)),
    ] {
        assert_eq!(capturing.captured(run, &event), None, "{event:?}");
    }
    assert_eq!(capturing.arp_warnings(), []);
    assert_eq!(
        capturing.captured(run, &Observation::Arp(claim(ROUTER, PHONE_HARDWARE))),
        None
    );
    assert_eq!(
        capturing.arp_warnings(),
        [
            Warning::AddressMoved {
                address: ROUTER,
                was: ROUTER_HARDWARE,
                now: PHONE_HARDWARE,
            },
            Warning::HardwareHoldsTwo {
                hardware: PHONE_HARDWARE,
                was: PHONE,
                now: ROUTER,
            },
        ]
    );
    capturing.start();
    assert_eq!(capturing.arp_warnings(), []);
}

#[test]
fn reads_the_arp_claim_of_each_datagram_the_console_sends_even_one_of_another_device() {
    use crate::arp::Warning;
    use crate::arp::tests::{CONSOLE, CONSOLE_HARDWARE, PHONE_HARDWARE};

    let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
    capturing.start();
    let run = run_of(&capturing);
    capturing.captured(
        run,
        &from_device(CONSOLE, CONSOLE_HARDWARE, Direction::Sent),
    );
    capturing.captured(
        run,
        &from_device(CONSOLE, CONSOLE_HARDWARE, Direction::Received),
    );
    assert_eq!(capturing.arp_warnings(), []);
    capturing.captured(
        run,
        &from_device(CONSOLE, PHONE_HARDWARE, Direction::Received),
    );
    assert_eq!(capturing.arp_warnings(), []);
    capturing.captured(run, &from_device(CONSOLE, PHONE_HARDWARE, Direction::Sent));
    assert_eq!(
        capturing.arp_warnings(),
        [Warning::AddressMoved {
            address: CONSOLE,
            was: CONSOLE_HARDWARE,
            now: PHONE_HARDWARE,
        }]
    );
}
