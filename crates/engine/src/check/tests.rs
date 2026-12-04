use std::net::Ipv4Addr;

use super::{
    Check, DeviceFilter, Evidence, Finding, HidingRule, Players, Servers, UnreadTraffic,
    WrongAdapter, assess,
};
use crate::adapter::{
    Adapter, AdapterId, CaptureAdapter, Choice, Link, ListFailure, Medium, Origin, Sharing,
};
use crate::block::Subnet;
use crate::capture::{Fault, NpcapError, Observation};
use crate::capturing::{Adapters, CaptureState, Capturing, PauseReason, Run, RunNumber, Snapshot};
use crate::datagram::{Datagram, Direction, Unread};
use crate::devices::{
    DeviceChoice, Hotspot, Neighbour, NeighbourProblem, NeighbourRow, NeighbourState, Reading,
};
use crate::hiding::{Rule, RuleId, Target};
use crate::lists::ip_types::{Classification, IpType, Matched, Typing};
use crate::message::Message;
use crate::npcap::Defect;
use crate::session::Owner;
use crate::sightings::{Sighting, Sightings};
use crate::sniffer::{Need, Readiness, Sniffer};
use crate::testing::{
    GOOGLE, HOTSPOT, HOTSPOT_ID, Opening, Scratch, ScriptedNeighbours, ScriptedSurvey, TestCapture,
    TestEngine, WI_FI_DESCRIPTION, WI_FI_ID, adapter, hotspot, outdated_npcap, until, wi_fi,
};
use crate::uplink::{Capability, Signal, Tethering, Uplink};

const QUAD9: Ipv4Addr = Ipv4Addr::new(9, 9, 9, 9);
const LEVEL3: Ipv4Addr = Ipv4Addr::new(4, 2, 2, 2);
const NOWHERE: &str = "{00000000-0000-0000-0000-000000000000}";
const CONSOLE: [u8; 6] = [0x28, 0x6F, 0xB9, 0x01, 0x02, 0x03];
const OTHER_DEVICE: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];

fn connected() -> ScriptedNeighbours {
    ScriptedNeighbours::showing(vec![NeighbourRow {
        hardware: CONSOLE,
        addresses: vec![Ipv4Addr::new(192, 168, 137, 23).into()],
        state: NeighbourState::Usable,
    }])
}

fn engine(capture: TestCapture, neighbours: ScriptedNeighbours, scratch: &Scratch) -> Sniffer {
    TestEngine::default()
        .capturing(capture)
        .keeping(scratch)
        .naming(neighbours)
        .build()
        .expect("the services start")
}

fn checked_with(
    capture: TestCapture,
    choice: Option<Choice>,
    neighbours: ScriptedNeighbours,
) -> Check {
    let scratch = Scratch::new();
    let sniffer = engine(capture, neighbours, &scratch);
    if let Some(selected_choice) = &choice {
        assert!(sniffer.choose(selected_choice.clone()));
    }
    assert_eq!(
        sniffer.ready(&[Need::Settled(choice)], None, &|| false),
        Readiness::Ready
    );
    let check = sniffer.check();
    assert_eq!(sniffer.stop(), Ok(()));
    check
}

fn checked(capture: TestCapture, choice: Option<Choice>) -> Check {
    checked_with(capture, choice, connected())
}

fn has_seen(sniffer: &Sniffer, is_seen: impl Fn(&Snapshot) -> bool) {
    assert!(until(sniffer, || is_seen(&sniffer.capture())));
}

fn captured(
    capture: TestCapture,
    neighbours: ScriptedNeighbours,
    scratch: &Scratch,
    is_seen: impl Fn(&Snapshot) -> bool,
) -> (Sniffer, Check) {
    let sniffer = engine(capture, neighbours, scratch);
    assert_eq!(
        sniffer.ready(
            &[Need::Notebook, Need::Lists, Need::Started(None)],
            None,
            &|| false
        ),
        Readiness::Ready
    );
    has_seen(&sniffer, is_seen);
    let check = sniffer.check();
    (sniffer, check)
}

fn computer(adapters: Vec<Adapter>) -> TestCapture {
    TestCapture::with(adapters, Opening::Panics)
}

fn delivering(events: Vec<Observation>) -> TestCapture {
    TestCapture::with(vec![wi_fi(), hotspot()], Opening::Delivers(events))
}

fn sharing() -> Adapter {
    adapter(
        "\\Device\\NPF_{9A1B2C3D-4E5F-4A6B-8C7D-0E1F2A3B4C5D}",
        "Realtek USB GbE Family Controller",
        HOTSPOT,
    )
}

fn chosen(id: &str) -> Choice {
    Choice::Chosen(AdapterId::of(id))
}

fn peer(remote: Ipv4Addr, local_hardware: Option<[u8; 6]>) -> Observation {
    Observation::Datagram(Datagram {
        sender_hardware: local_hardware,
        local_hardware,
        ..Datagram::sample(remote.into())
    })
}

#[test]
fn says_when_npcap_is_missing_broken_or_too_old() {
    let too_old = outdated_npcap().expect_err("1.85 is below the least Sniffer accepts");
    for problem in [Defect::Missing, Defect::Broken, too_old] {
        let check = checked(computer(vec![wi_fi()]).refusing(problem), None);
        assert_eq!(check.findings, [Finding::Npcap(problem)]);
        assert_eq!(check.players, Players::NotCaptured);
    }
}

#[test]
fn says_when_the_adapters_cannot_be_listed() {
    let failure = ListFailure::Npcap(NpcapError::Said(Message::new(
        "PacketGetAdapterNames failed",
    )));
    let capture = computer(Vec::new());
    *capture.shared.adapters.lock().expect("the adapters") = Err(failure.clone());
    let check = checked(capture, None);
    assert_eq!(check.findings, [Finding::AdaptersUnlisted(failure)]);
}

#[test]
fn says_sharing_is_off_when_only_this_pc_has_an_adapter() {
    let check = checked(computer(vec![wi_fi()]), None);
    assert_eq!(
        check.findings,
        [Finding::SharingOff {
            has_internet: true,
            hotspot: Tethering::NoInternet,
        }]
    );
}

#[test]
fn says_sharing_is_off_and_nothing_reaches_the_internet() {
    let capture = TestCapture {
        internet_address: None,
        ..computer(vec![wi_fi()])
    };
    let check = checked(capture, None);
    assert_eq!(
        check.findings,
        [Finding::SharingOff {
            has_internet: false,
            hotspot: Tethering::NoInternet,
        }]
    );
}

fn checked_uplink(capture: TestCapture, uplink: Uplink) -> Check {
    let scratch = Scratch::new();
    let sniffer = TestEngine::default()
        .capturing(capture)
        .keeping(&scratch)
        .naming(connected())
        .surveying(ScriptedSurvey::showing(uplink))
        .build()
        .expect("the services start");
    assert_eq!(
        sniffer.ready(&[Need::Settled(None)], None, &|| false),
        Readiness::Ready
    );
    let check = sniffer.check();
    assert_eq!(sniffer.stop(), Ok(()));
    check
}

#[test]
fn carries_what_windows_says_about_the_hotspot_into_the_sharing_finding() {
    let hotspot = Tethering::Read {
        capability: Capability::GroupPolicy,
        is_timeout_on: true,
    };
    let uplink = Uplink {
        hotspot: hotspot.clone(),
        signal: Signal::Absent,
    };
    let check = checked_uplink(computer(vec![wi_fi()]), uplink);
    assert_eq!(
        check.findings,
        [Finding::SharingOff {
            has_internet: true,
            hotspot,
        }]
    );
}

#[test]
fn carries_the_wi_fi_signal_whether_or_not_anything_is_wrong() {
    for adapters in [vec![wi_fi()], vec![wi_fi(), hotspot()]] {
        let uplink = Uplink {
            hotspot: Tethering::NoInternet,
            signal: Signal::Percent(72),
        };
        let check = checked_uplink(computer(adapters), uplink);
        assert_eq!(check.signal, Signal::Percent(72));
    }
}

#[test]
fn finds_nothing_wrong_while_mobile_hotspot_or_sharing_has_its_adapter_and_a_device() {
    for adapters in [vec![wi_fi(), hotspot()], vec![wi_fi(), sharing()]] {
        let case = format!("{adapters:?}");
        let check = checked(computer(adapters), None);
        assert_eq!(check.findings, Vec::<Finding>::new(), "{case}");
    }
}

#[test]
fn says_when_the_chosen_adapter_is_not_there() {
    let check = checked(computer(vec![wi_fi()]), Some(chosen(NOWHERE)));
    assert_eq!(
        check.findings,
        [Finding::WrongAdapter(WrongAdapter::Unknown(AdapterId::of(
            NOWHERE
        )))]
    );
}

#[test]
fn says_when_the_chosen_adapter_has_no_ipv4_address() {
    let bluetooth = Adapter {
        link: Link::Unread,
        medium: Medium::Unread,
        name: "\\Device\\NPF_{1F2E3D4C-5B6A-4798-8A9B-0C1D2E3F4A5B}".to_owned(),
        description: "Bluetooth Device (Personal Area Network)".to_owned(),
        addresses: Vec::new(),
    };
    let id = "{1F2E3D4C-5B6A-4798-8A9B-0C1D2E3F4A5B}";
    let check = checked(computer(vec![wi_fi(), bluetooth]), Some(chosen(id)));
    assert_eq!(
        check.findings,
        [Finding::WrongAdapter(WrongAdapter::NoAddress(
            AdapterId::of(id)
        ))]
    );
}

#[test]
fn says_when_the_chosen_adapter_is_not_the_one_the_console_joins() {
    let check = checked(computer(vec![wi_fi(), hotspot()]), Some(chosen(WI_FI_ID)));
    let [Finding::WrongAdapter(WrongAdapter::NotConsole { chosen, console })] =
        check.findings.as_slice()
    else {
        panic!("one finding about the chosen adapter: {:?}", check.findings);
    };
    assert_eq!(chosen.id(), AdapterId::of(WI_FI_ID));
    assert_eq!(chosen.description, WI_FI_DESCRIPTION);
    assert_eq!(chosen.origin, Origin::Chosen);
    assert_eq!(console.id(), AdapterId::of(HOTSPOT_ID));
    assert_eq!(console.origin, Origin::Console(Sharing::MobileHotspot));
}

#[test]
fn finds_nothing_wrong_with_a_chosen_adapter_that_is_the_consoles_or_has_no_console_beside_it() {
    let consoles = checked(computer(vec![wi_fi(), hotspot()]), Some(chosen(HOTSPOT_ID)));
    assert_eq!(consoles.findings, Vec::<Finding>::new());
    let alone = checked(computer(vec![wi_fi()]), Some(chosen(WI_FI_ID)));
    assert_eq!(alone.findings, Vec::<Finding>::new());
}

#[test]
fn finds_nothing_before_it_has_read_npcap_or_the_adapters() {
    let evidence = Evidence {
        capture: Capturing::default().snapshot(),
        adapters: Adapters::default(),
        neighbourhood: None,
        sightings: None,
        uplink: Uplink::default(),
    };
    assert_eq!(assess(&evidence), Check::default());
}

#[test]
fn says_when_windows_lists_no_device_on_the_console_adapter() {
    let check = checked_with(
        computer(vec![wi_fi(), hotspot()]),
        None,
        ScriptedNeighbours::default(),
    );
    let [Finding::NoConsoleSeen(none)] = check.findings.as_slice() else {
        panic!("one finding about the console: {:?}", check.findings);
    };
    assert_eq!(none.adapter.id(), AdapterId::of(HOTSPOT_ID));
    assert_eq!(none.adapter.origin, Origin::Console(Sharing::MobileHotspot));
    assert!(!none.has_captured);
    assert_eq!(none.connected, Vec::<Neighbour>::new());
    assert_eq!(none.problems, Vec::<NeighbourProblem>::new());
    assert_eq!(none.packets_before_console_sent, 0);
}

#[test]
fn keeps_what_windows_could_not_read_beside_a_console_it_did_not_see() {
    let unreadable = ScriptedNeighbours::answering(Reading {
        neighbour_table: Err(Message::new("the table is gone")),
        hotspot: Hotspot::Unreadable(Message::new("no tethering")),
        own_hardware: Vec::new(),
    });
    let check = checked_with(computer(vec![wi_fi(), hotspot()]), None, unreadable);
    let [Finding::NoConsoleSeen(none)] = check.findings.as_slice() else {
        panic!("one finding about the console: {:?}", check.findings);
    };
    assert_eq!(
        none.problems,
        [
            NeighbourProblem::Table(Message::new("the table is gone")),
            NeighbourProblem::Hotspot(Message::new("no tethering")),
        ]
    );
}

#[test]
fn says_no_console_sent_a_packet_it_keeps_while_it_captured() {
    let scratch = Scratch::new();
    let (sniffer, check) = captured(
        delivering(Vec::new()),
        ScriptedNeighbours::default(),
        &scratch,
        |_| true,
    );
    let [Finding::NoConsoleSeen(none)] = check.findings.as_slice() else {
        panic!("one finding about the console: {:?}", check.findings);
    };
    assert!(none.has_captured);
    assert_eq!(check.players, Players::NoneShown);
    assert_eq!(sniffer.stop(), Ok(()));
}

#[test]
fn lists_the_devices_windows_names_when_none_of_them_sent() {
    let scratch = Scratch::new();
    let (sniffer, check) = captured(delivering(Vec::new()), connected(), &scratch, |_| true);
    let [Finding::NoConsoleSeen(none)] = check.findings.as_slice() else {
        panic!("one finding about the console: {:?}", check.findings);
    };
    let [device] = none.connected.as_slice() else {
        panic!("the one device Windows names: {:?}", none.connected);
    };
    assert_eq!(device.hardware, CONSOLE);
    assert!(!device.seen_by.is_captured);
    assert_eq!(sniffer.stop(), Ok(()));
}

#[test]
fn counts_the_packets_that_came_for_a_device_before_it_sent() {
    let scratch = Scratch::new();
    let received = Observation::Datagram(Datagram {
        direction: Direction::Received,
        ..Datagram::sample(GOOGLE.into())
    });
    let (sniffer, check) = captured(
        delivering(vec![received]),
        ScriptedNeighbours::default(),
        &scratch,
        |capture| capture.packets_before_console_sent == 1,
    );
    let [Finding::NoConsoleSeen(none)] = check.findings.as_slice() else {
        panic!("one finding about the console: {:?}", check.findings);
    };
    assert_eq!(none.packets_before_console_sent, 1);
    assert_eq!(sniffer.stop(), Ok(()));
}

#[test]
fn sees_the_console_once_it_sends_and_finds_nothing_wrong() {
    let scratch = Scratch::new();
    let (sniffer, check) = captured(
        delivering(vec![
            peer(QUAD9, Some(CONSOLE)),
            peer(LEVEL3, Some(CONSOLE)),
        ]),
        connected(),
        &scratch,
        |capture| capture.peer_count == 2,
    );
    assert_eq!(check.findings, Vec::<Finding>::new());
    assert_eq!(check.players, Players::Shown(2));
    assert_eq!(sniffer.stop(), Ok(()));
}

#[test]
fn says_how_many_teredo_and_ipv6_packets_it_cannot_turn_into_a_peer() {
    let scratch = Scratch::new();
    let (sniffer, check) = captured(
        delivering(vec![
            Observation::Unread(Unread::Teredo),
            Observation::Unread(Unread::Ipv6),
            Observation::Unread(Unread::Ipv6),
        ]),
        ScriptedNeighbours::default(),
        &scratch,
        |capture| capture.unread_teredo == 1 && capture.unread_ipv6 == 2,
    );
    assert_eq!(
        check.findings,
        [Finding::UnreadTraffic(UnreadTraffic { teredo: 1, ipv6: 2 })]
    );
    assert_eq!(check.players, Players::NoneShown);
    assert_eq!(sniffer.stop(), Ok(()));
}

#[test]
fn says_when_a_chosen_device_leaves_out_the_packets_of_every_other_device() {
    let scratch = Scratch::new();
    let capture = delivering(vec![peer(GOOGLE, Some(OTHER_DEVICE))]);
    let sniffer = engine(capture, ScriptedNeighbours::default(), &scratch);
    assert!(sniffer.choose_device(DeviceChoice::Device(CONSOLE)));
    assert_eq!(
        sniffer.ready(
            &[Need::Notebook, Need::Lists, Need::Started(None)],
            None,
            &|| false
        ),
        Readiness::Ready
    );
    has_seen(&sniffer, |current| current.other_devices == 1);
    let check = sniffer.check();
    assert_eq!(
        check.findings,
        [Finding::DeviceFilter(DeviceFilter {
            hardware: CONSOLE,
            other_packets: 1,
            can_tell_devices_apart: true,
        })]
    );
    assert_eq!(sniffer.stop(), Ok(()));
}

#[test]
fn says_when_a_chosen_device_matches_nothing_because_packets_carry_no_hardware_address() {
    let scratch = Scratch::new();
    let capture = delivering(vec![peer(GOOGLE, None)]);
    let sniffer = engine(capture, ScriptedNeighbours::default(), &scratch);
    assert!(sniffer.choose_device(DeviceChoice::Device(CONSOLE)));
    assert_eq!(
        sniffer.ready(
            &[Need::Notebook, Need::Lists, Need::Started(None)],
            None,
            &|| false
        ),
        Readiness::Ready
    );
    has_seen(&sniffer, |current| !current.can_tell_devices_apart);
    let check = sniffer.check();
    assert_eq!(
        check.findings,
        [Finding::DeviceFilter(DeviceFilter {
            hardware: CONSOLE,
            other_packets: 0,
            can_tell_devices_apart: false,
        })]
    );
    assert_eq!(sniffer.stop(), Ok(()));
}

#[test]
fn says_which_rules_hide_every_peer() {
    let scratch = Scratch::new();
    let other = Ipv4Addr::new(1, 1, 1, 1);
    let sniffer = engine(
        delivering(vec![
            peer(GOOGLE, Some(CONSOLE)),
            peer(other, Some(CONSOLE)),
            peer(Ipv4Addr::new(9, 9, 9, 9), Some(CONSOLE)),
        ]),
        connected(),
        &scratch,
    );
    assert_eq!(
        sniffer.ready(&[Need::Notebook, Need::Lists], None, &|| false),
        Readiness::Ready
    );
    sniffer
        .hide(
            vec![
                Target::Address(GOOGLE.into()),
                Target::Address(other.into()),
                Target::Address(Ipv4Addr::new(9, 9, 9, 9).into()),
            ],
            &[],
        )
        .expect("the hide rules save");
    assert_eq!(
        sniffer.ready(&[Need::Started(None)], None, &|| false),
        Readiness::Ready
    );
    has_seen(&sniffer, |capture| capture.peer_count == 3);
    let check = sniffer.check();
    let rule = |number: u64, address: Ipv4Addr| HidingRule {
        rule: Rule {
            id: RuleId(number),
            target: Target::Address(address.into()),
            is_on: true,
        },
        peers: 1,
    };
    assert_eq!(
        check.findings,
        [Finding::EveryPeerHidden(vec![
            rule(1, GOOGLE),
            rule(2, other),
            rule(3, Ipv4Addr::new(9, 9, 9, 9)),
        ])]
    );
    assert_eq!(check.players, Players::NoneShown);
    assert_eq!(sniffer.stop(), Ok(()));
}

#[test]
fn counts_the_peers_one_rule_hides() {
    let scratch = Scratch::new();
    let sniffer = engine(
        delivering(vec![
            peer(GOOGLE, Some(CONSOLE)),
            peer(Ipv4Addr::new(8, 8, 4, 4), Some(CONSOLE)),
        ]),
        connected(),
        &scratch,
    );
    assert_eq!(
        sniffer.ready(&[Need::Notebook, Need::Lists], None, &|| false),
        Readiness::Ready
    );
    let block = Subnet::try_from("8.8.0.0/16").expect("a block");
    sniffer
        .hide(vec![Target::Block(block)], &[])
        .expect("the hide rule saves");
    assert_eq!(
        sniffer.ready(&[Need::Started(None)], None, &|| false),
        Readiness::Ready
    );
    has_seen(&sniffer, |capture| capture.peer_count == 2);
    let check = sniffer.check();
    let [Finding::EveryPeerHidden(rules)] = check.findings.as_slice() else {
        panic!("one finding about the rules: {:?}", check.findings);
    };
    assert_eq!(rules.len(), 1);
    assert_eq!(rules.first().map(|rule| rule.peers), Some(2));
    assert_eq!(sniffer.stop(), Ok(()));
}

#[test]
fn finds_nothing_wrong_while_a_peer_a_rule_leaves_shown_is_not_a_server() {
    let scratch = Scratch::new();
    let sniffer = engine(
        delivering(vec![
            peer(QUAD9, Some(CONSOLE)),
            peer(LEVEL3, Some(CONSOLE)),
        ]),
        connected(),
        &scratch,
    );
    assert_eq!(
        sniffer.ready(&[Need::Notebook, Need::Lists], None, &|| false),
        Readiness::Ready
    );
    sniffer
        .hide(vec![Target::Address(QUAD9.into())], &[])
        .expect("the hide rule saves");
    assert_eq!(
        sniffer.ready(&[Need::Started(None)], None, &|| false),
        Readiness::Ready
    );
    has_seen(&sniffer, |capture| capture.peer_count == 2);
    let check = sniffer.check();
    assert_eq!(check.findings, Vec::<Finding>::new());
    assert_eq!(check.players, Players::Shown(1));
    assert_eq!(sniffer.stop(), Ok(()));
}

#[test]
fn says_when_the_adapter_went_away_while_it_captured() {
    let scratch = Scratch::new();
    let capture = delivering(Vec::new());
    let sniffer = engine(capture.clone(), connected(), &scratch);
    assert_eq!(
        sniffer.ready(
            &[Need::Notebook, Need::Lists, Need::Started(None)],
            None,
            &|| false
        ),
        Readiness::Ready
    );
    capture.change_adapters(vec![wi_fi()]);
    assert!(until(&sniffer, || {
        sniffer.capture().state.pause_reason() == Some(PauseReason::Adapter)
    }));
    let check = sniffer.check();
    let [Finding::AdapterWentAway(gone)] = check.findings.as_slice() else {
        panic!("one finding about the adapter: {:?}", check.findings);
    };
    assert_eq!(gone.id(), AdapterId::of(HOTSPOT_ID));
    assert_eq!(gone.origin, Origin::Console(Sharing::MobileHotspot));
    assert_eq!(sniffer.stop(), Ok(()));
}

#[test]
fn says_why_the_capture_failed() {
    let scratch = Scratch::new();
    let capture = TestCapture::with(
        vec![wi_fi(), hotspot()],
        Opening::Fails(Fault::UnreadableLink(0)),
    );
    let sniffer = engine(capture, connected(), &scratch);
    assert_eq!(
        sniffer.ready(
            &[
                Need::Notebook,
                Need::Lists,
                Need::Started(None),
                Need::Failed
            ],
            None,
            &|| false
        ),
        Readiness::Ready
    );
    assert!(matches!(
        sniffer.capture().state,
        CaptureState::Failed { .. }
    ));
    let check = sniffer.check();
    assert_eq!(
        check.findings,
        [Finding::CaptureFailed(Fault::UnreadableLink(0))]
    );
    assert_eq!(sniffer.stop(), Ok(()));
}

fn row(
    address: [u8; 4],
    classification: Classification<'static>,
    hidden_by: Option<Rule>,
) -> Sighting {
    Sighting {
        address: Ipv4Addr::from(address).into(),
        traffic: None,
        country: None,
        country_source: None,
        place: None,
        place_source: None,
        network: None,
        network_source: None,
        classification,
        classification_source: None,
        owner: Owner::Unlisted,
        is_tunnel: false,
        organization: None,
        organization_source: None,
        hostname: None,
        hostname_source: None,
        label: None,
        note: None,
        seen_before: None,
        hidden_by,
        session: None,
        process: None,
        rate_factors: None,
    }
}

fn typed(ip_type: IpType) -> Classification<'static> {
    Classification::Known(Typing {
        ip_type,
        matched: Matched::Nothing,
        is_stale: false,
    })
}

fn provisional(ip_type: IpType) -> Classification<'static> {
    Classification::Provisional(Typing {
        ip_type,
        matched: Matched::Nothing,
        is_stale: false,
    })
}

fn hotspot_adapter() -> CaptureAdapter {
    CaptureAdapter {
        name: "\\Device\\NPF_{3C5D6B5A-9E26-4C28-8A3B-0F6D2A1E7B44}".to_owned(),
        description: "Microsoft Wi-Fi Direct Virtual Adapter #2".to_owned(),
        network: Subnet::try_from("192.168.137.0/24").expect("a block"),
        origin: Origin::Console(Sharing::MobileHotspot),
    }
}

fn capturing_with(sightings: Sightings) -> Check {
    let mut capture = Capturing::default().snapshot();
    capture.state = CaptureState::Capturing {
        run: Run {
            number: RunNumber::of(1),
            adapter: hotspot_adapter(),
        },
        statistics: None,
    };
    capture.peer_count = sightings.rows.len();
    assess(&Evidence {
        capture,
        adapters: Adapters::default(),
        neighbourhood: None,
        sightings: Some(sightings),
        uplink: Uplink::default(),
    })
}

fn rows(rows: Vec<Sighting>) -> Sightings {
    Sightings {
        rows,
        ..Sightings::default()
    }
}

#[test]
fn says_when_every_peer_shown_is_a_server_by_type() {
    let hide = Rule {
        id: RuleId(1),
        target: Target::Type(IpType::Isp),
        is_on: true,
    };
    let check = capturing_with(rows(vec![
        row([203, 0, 113, 1], typed(IpType::GameServer), None),
        row([203, 0, 113, 2], typed(IpType::GameServer), None),
        row([203, 0, 113, 3], typed(IpType::Hosting), None),
        row([203, 0, 113, 4], typed(IpType::Relay), None),
        row([203, 0, 113, 5], typed(IpType::Isp), Some(hide)),
    ]));
    assert_eq!(
        check.findings,
        [Finding::OnlyServers(Servers {
            types: vec![
                (IpType::GameServer, 2),
                (IpType::Relay, 1),
                (IpType::Hosting, 1)
            ],
            hidden: 1,
        })]
    );
    assert_eq!(check.players, Players::NoneShown);
}

#[test]
fn shows_a_player_while_one_peer_is_not_a_known_server() {
    for other in [
        typed(IpType::Isp),
        typed(IpType::Mobile),
        typed(IpType::Vpn),
        typed(IpType::Unknown),
        provisional(IpType::Hosting),
    ] {
        let case = format!("{other:?}");
        let check = capturing_with(rows(vec![
            row([203, 0, 113, 1], typed(IpType::GameServer), None),
            row([203, 0, 113, 2], other, None),
        ]));
        assert_eq!(check.findings, Vec::<Finding>::new(), "{case}");
        assert_eq!(check.players, Players::Shown(1), "{case}");
    }
}

#[test]
fn finds_no_peer_to_explain_when_the_capture_kept_none() {
    let check = capturing_with(Sightings::default());
    assert_eq!(check.findings, Vec::<Finding>::new());
    assert_eq!(check.players, Players::NoneShown);
}

#[test]
fn says_nothing_about_peers_when_no_capture_ran() {
    let check = checked(computer(vec![wi_fi(), hotspot()]), None);
    assert_eq!(check.players, Players::NotCaptured);
}
