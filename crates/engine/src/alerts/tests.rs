use std::collections::BTreeSet;
use std::io::Cursor;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, SystemTime};

use super::{
    Alert, AlertKind, AlertSettings, Delivery, SHORTEST_LEAVING_SILENCE, Tracker, Volume, grouped,
    switch_of, switch_word,
};
use crate::VariantArray as _;
use crate::capture::Observation;
use crate::charts::Second;
use crate::datagram::Datagram;
use crate::devices::{Neighbour, NeighbourRow, NeighbourState, Neighbourhood, SeenBy};
use crate::hiding::Target;
use crate::line::{DEFAULT_TARGET, ECHO_INTERVAL, LOG_LIMIT, Quality};
use crate::recording::{self, Entry};
use crate::session::numbers::tests::REPORT;
use crate::session::{EveryAddressUnlisted, Numbers};
use crate::sniffer::{Need, Readiness, Sniffer, StorageOnly};
use crate::storage::{Edit, ListName, SettingValue};
use crate::testing::{
    CONSOLE, FRIEND, GOOGLE, INTERNET_PEER, ManualClock, Opening, STEADY_DELAY, Scratch,
    ScriptedNeighbours, ScriptedPinger, TestCapture, TestEngine, hotspot, reply_after, until,
    wi_fi,
};
use crate::testing::{after_epoch, measurement};

const CONSOLE_HARDWARE: [u8; 6] = [0x28, 0x6F, 0xB9, 0x01, 0x02, 0x03];
const PHONE_HARDWARE: [u8; 6] = [0xB2, 0xE8, 0x59, 0x76, 0x0C, 0x90];
const PHONE: Ipv4Addr = Ipv4Addr::new(192, 168, 137, 31);
const REJOIN: &str = include_str!("../../tests/recordings/rejoin.recording");
const RECONNECT: &str = include_str!("../../tests/recordings/reconnect.recording");
const REJOINER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 21);
const RECONNECTER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 22);
const GOODBYE_BYTES: u16 = 67;

#[test]
fn reads_on_and_off_in_any_case_and_nothing_else() {
    assert_eq!(switch_of("on"), Some(true));
    assert_eq!(switch_of(" ON "), Some(true));
    assert_eq!(switch_of("Off"), Some(false));
    assert_eq!(switch_of("yes"), None);
    assert_eq!(switch_of(""), None);
}

#[test]
fn writes_the_word_it_reads() {
    for is_on in [true, false] {
        assert_eq!(switch_of(switch_word(is_on)), Some(is_on));
    }
    assert_eq!((switch_word(true), switch_word(false)), ("on", "off"));
}

#[test]
fn names_each_kind_by_a_word_that_parses_back_to_it() {
    let words: Vec<&str> = AlertKind::VARIANTS.iter().map(|kind| kind.word()).collect();
    assert_eq!(
        words,
        [
            "new-peer",
            "listed-peer",
            "listed-rejoin",
            "new-device",
            "line-loss"
        ]
    );
    for &kind in AlertKind::VARIANTS {
        assert_eq!(AlertKind::parse(kind.word()), Some(kind));
    }
    assert_eq!(AlertKind::parse("New-Peer"), None);
    assert_eq!(AlertKind::parse("peer"), None);
}

#[test]
fn starts_with_every_kind_off_and_switches_one_without_touching_the_rest() {
    let off = AlertSettings::default();
    assert!(!off.has_any());
    for &kind in AlertKind::VARIANTS {
        assert!(!off.is_enabled(kind), "{kind:?}");
    }
    let one = off.with(AlertKind::NewDevice, true);
    assert!(one.has_any());
    for &kind in AlertKind::VARIANTS {
        assert_eq!(
            one.is_enabled(kind),
            kind == AlertKind::NewDevice,
            "{kind:?}"
        );
    }
    let two = one.with(AlertKind::LineLoss, true);
    assert!(two.is_enabled(AlertKind::NewDevice) && two.is_enabled(AlertKind::LineLoss));
    assert_eq!(two.with(AlertKind::LineLoss, false), one);
    assert_eq!(one.with(AlertKind::NewDevice, false), off);
}

#[test]
fn names_each_delivery_by_a_word_that_parses_back_to_it() {
    let words: Vec<&str> = Delivery::VARIANTS
        .iter()
        .map(|delivery| delivery.word())
        .collect();
    assert_eq!(words, ["mark", "system", "badge", "sound"]);
    for &delivery in Delivery::VARIANTS {
        assert_eq!(Delivery::parse(delivery.word()), Some(delivery));
    }
    assert_eq!(Delivery::parse("Sound"), None);
}

#[test]
fn delivers_every_way_only_once_its_kind_is_on_and_turns_one_way_off_alone() {
    let off = AlertSettings::default();
    for &kind in AlertKind::VARIANTS {
        for &delivery in Delivery::VARIANTS {
            assert!(off.is_delivery_on(kind, delivery), "{kind:?} {delivery:?}");
            assert!(!off.delivers(kind, delivery), "{kind:?} {delivery:?}");
        }
    }
    let on = off.with(AlertKind::LineLoss, true);
    let quiet = on.with_delivery(AlertKind::LineLoss, Delivery::Sound, false);
    for &kind in AlertKind::VARIANTS {
        for &delivery in Delivery::VARIANTS {
            assert_eq!(
                quiet.delivers(kind, delivery),
                kind == AlertKind::LineLoss && delivery != Delivery::Sound,
                "{kind:?} {delivery:?}"
            );
        }
    }
    assert!(quiet.is_enabled(AlertKind::LineLoss));
    assert_eq!(
        quiet.with_delivery(AlertKind::LineLoss, Delivery::Sound, true),
        on
    );
}

#[test]
fn holds_a_volume_from_silent_to_the_sound_file_s_own_level() {
    assert_eq!(AlertSettings::default().volume(), Volume::LOUDEST);
    assert_eq!(Volume::LOUDEST.percent(), 100);
    assert_eq!(Volume::new(101), None);
    assert_eq!(Volume::parse(" 40 ").map(Volume::percent), Some(40));
    assert_eq!(Volume::parse("0").map(Volume::percent), Some(0));
    assert_eq!(Volume::parse("loud"), None);
    assert_eq!(Volume::parse("-1"), None);
    let quieter = Volume::new(25).expect("25 is a volume");
    assert_eq!(
        AlertSettings::default().with_volume(quieter).volume(),
        quieter
    );
}

fn switched_on(scratch: &Scratch, kinds: &[AlertKind], listed: &[(&str, Ipv4Addr)]) {
    let storage = StorageOnly::open(Ok(scratch.folders())).expect("the storage starts");
    for &kind in kinds {
        assert_eq!(
            storage.edit(Edit::from(SettingValue::Alert {
                kind,
                is_enabled: true
            })),
            Ok(())
        );
    }
    for &(list, peer) in listed {
        assert_eq!(
            storage.edit(Edit::AddToList {
                list: ListName::parse(list).expect("a list name"),
                peers: BTreeSet::from([peer.into()])
            }),
            Ok(())
        );
    }
    assert_eq!(storage.stop(), Ok(()));
}

fn engine(scratch: &Scratch, clock: &ManualClock, capture: &TestCapture) -> TestEngine {
    TestEngine::default()
        .on(clock)
        .keeping(scratch)
        .capturing(capture.clone())
}

fn ready(sniffer: &Sniffer) {
    assert_eq!(
        sniffer.ready(
            &[Need::Started(None), Need::Notebook, Need::Lists],
            None,
            &|| false
        ),
        Readiness::Ready
    );
}

fn told(sniffer: &Sniffer) -> Vec<Alert> {
    sniffer.alerts(&sniffer.sightings())
}

fn heard(
    sniffer: &Sniffer,
    capture: &TestCapture,
    clock: &ManualClock,
    remote: Ipv4Addr,
    peers: usize,
) {
    let datagram = Datagram {
        time: clock.start(),
        ..Datagram::sample(remote.into())
    };
    assert!(capture.has_delivered_to_latest(Observation::Datagram(datagram)));
    assert!(until(sniffer, || sniffer.capture().peer_count == peers));
}

fn new_peer(address: Ipv4Addr) -> Alert {
    Alert::NewPeer {
        address: address.into(),
    }
}

fn row(hardware: [u8; 6], address: Ipv4Addr) -> NeighbourRow {
    NeighbourRow {
        hardware,
        addresses: vec![address.into()],
        state: NeighbourState::Usable,
    }
}

fn echoed(sniffer: &Sniffer, clock: &ManualClock, sent: u64) {
    clock.advance(ECHO_INTERVAL);
    assert!(sniffer.has_flushed_line() && sniffer.has_flushed_line());
    assert_eq!(sniffer.line().sent, sent);
}

#[test]
fn tells_each_new_peer_once_as_it_appears() {
    let scratch = Scratch::new();
    switched_on(&scratch, &[AlertKind::NewPeer], &[]);
    let clock = ManualClock::default();
    let capture = TestCapture::opened();
    let sniffer = engine(&scratch, &clock, &capture)
        .build()
        .expect("the services start");
    ready(&sniffer);
    assert_eq!(told(&sniffer), []);
    heard(&sniffer, &capture, &clock, GOOGLE, 1);
    heard(&sniffer, &capture, &clock, INTERNET_PEER, 2);
    assert_eq!(told(&sniffer), [new_peer(GOOGLE), new_peer(INTERNET_PEER)]);
    assert_eq!(told(&sniffer), []);
    heard(&sniffer, &capture, &clock, GOOGLE, 2);
    assert_eq!(told(&sniffer), []);
    heard(&sniffer, &capture, &clock, FRIEND, 3);
    assert_eq!(told(&sniffer), [new_peer(FRIEND)]);
    assert_eq!(sniffer.stop(), Ok(()));
}

#[test]
fn tells_nothing_of_a_peer_while_a_hide_rule_hides_it() {
    let scratch = Scratch::new();
    switched_on(&scratch, &[AlertKind::NewPeer], &[]);
    let clock = ManualClock::default();
    let capture = TestCapture::opened();
    let sniffer = engine(&scratch, &clock, &capture)
        .build()
        .expect("the services start");
    ready(&sniffer);
    sniffer
        .hide(vec![Target::Address(INTERNET_PEER.into())], &[])
        .expect("the hide rule saves");
    heard(&sniffer, &capture, &clock, GOOGLE, 1);
    heard(&sniffer, &capture, &clock, INTERNET_PEER, 2);
    assert_eq!(told(&sniffer), [new_peer(GOOGLE)]);
    heard(&sniffer, &capture, &clock, INTERNET_PEER, 2);
    assert_eq!(told(&sniffer), []);
    assert_eq!(sniffer.stop(), Ok(()));
}

#[test]
fn tells_a_hidden_peer_as_new_once_its_hide_rule_goes() {
    let scratch = Scratch::new();
    switched_on(&scratch, &[AlertKind::NewPeer], &[]);
    let clock = ManualClock::default();
    let capture = TestCapture::opened();
    let sniffer = engine(&scratch, &clock, &capture)
        .build()
        .expect("the services start");
    ready(&sniffer);
    sniffer
        .hide(vec![Target::Address(INTERNET_PEER.into())], &[])
        .expect("the hide rule saves");
    heard(&sniffer, &capture, &clock, INTERNET_PEER, 1);
    assert_eq!(told(&sniffer), []);
    let rules = sniffer.rules().expect("the rules read");
    let [rule] = rules.as_slice() else {
        panic!("one rule, not {rules:?}");
    };
    assert_eq!(sniffer.remove_rule(rule.id), Ok(()));
    assert_eq!(told(&sniffer), [new_peer(INTERNET_PEER)]);
    assert_eq!(told(&sniffer), []);
    assert_eq!(sniffer.stop(), Ok(()));
}

#[test]
fn tells_when_a_peer_on_one_of_your_lists_joins_with_the_lists_it_is_on() {
    let scratch = Scratch::new();
    switched_on(
        &scratch,
        &[AlertKind::ListedPeer],
        &[
            ("Friends", FRIEND),
            ("Avoid", FRIEND),
            ("Avoid", INTERNET_PEER),
        ],
    );
    let clock = ManualClock::default();
    let capture = TestCapture::opened();
    let sniffer = engine(&scratch, &clock, &capture)
        .build()
        .expect("the services start");
    ready(&sniffer);
    heard(&sniffer, &capture, &clock, GOOGLE, 1);
    assert_eq!(told(&sniffer), []);
    heard(&sniffer, &capture, &clock, FRIEND, 2);
    assert_eq!(
        told(&sniffer),
        [Alert::ListedPeer {
            address: FRIEND.into(),
            lists: vec!["Avoid".to_owned(), "Friends".to_owned()],
        }]
    );
    heard(&sniffer, &capture, &clock, INTERNET_PEER, 3);
    assert_eq!(
        told(&sniffer),
        [Alert::ListedPeer {
            address: INTERNET_PEER.into(),
            lists: vec!["Avoid".to_owned()],
        }]
    );
    heard(&sniffer, &capture, &clock, FRIEND, 3);
    assert_eq!(told(&sniffer), []);
    assert_eq!(sniffer.stop(), Ok(()));
}

#[test]
fn names_only_unmuted_lists_and_tells_nothing_of_a_peer_whose_lists_are_all_muted() {
    let scratch = Scratch::new();
    switched_on(
        &scratch,
        &[AlertKind::ListedPeer],
        &[
            ("Friends", FRIEND),
            ("Avoid", FRIEND),
            ("Avoid", INTERNET_PEER),
        ],
    );
    let storage = StorageOnly::open(Ok(scratch.folders())).expect("the storage starts");
    assert_eq!(
        storage.edit(Edit::MuteList {
            list: ListName::parse("Avoid").expect("a list name"),
            is_muted: true,
        }),
        Ok(())
    );
    assert_eq!(storage.stop(), Ok(()));
    let clock = ManualClock::default();
    let capture = TestCapture::opened();
    let sniffer = engine(&scratch, &clock, &capture)
        .build()
        .expect("the services start");
    ready(&sniffer);
    heard(&sniffer, &capture, &clock, FRIEND, 1);
    assert_eq!(
        told(&sniffer),
        [Alert::ListedPeer {
            address: FRIEND.into(),
            lists: vec!["Friends".to_owned()],
        }]
    );
    heard(&sniffer, &capture, &clock, INTERNET_PEER, 2);
    assert_eq!(told(&sniffer), []);
    assert_eq!(sniffer.stop(), Ok(()));
}

#[test]
fn tells_a_listed_peer_beside_the_new_peer_only_when_both_alerts_are_on() {
    let scratch = Scratch::new();
    switched_on(
        &scratch,
        &[AlertKind::NewPeer, AlertKind::ListedPeer],
        &[("Friends", FRIEND)],
    );
    let clock = ManualClock::default();
    let capture = TestCapture::opened();
    let sniffer = engine(&scratch, &clock, &capture)
        .build()
        .expect("the services start");
    ready(&sniffer);
    heard(&sniffer, &capture, &clock, GOOGLE, 1);
    heard(&sniffer, &capture, &clock, FRIEND, 2);
    let alerts = told(&sniffer);
    assert_eq!(
        alerts,
        [
            new_peer(GOOGLE),
            new_peer(FRIEND),
            Alert::ListedPeer {
                address: FRIEND.into(),
                lists: vec!["Friends".to_owned()],
            },
        ]
    );
    assert_eq!(
        alerts.iter().map(Alert::kind).collect::<Vec<_>>(),
        [
            AlertKind::NewPeer,
            AlertKind::NewPeer,
            AlertKind::ListedPeer
        ]
    );
    assert_eq!(sniffer.stop(), Ok(()));
}

#[test]
fn tells_a_device_that_joins_the_console_network_after_the_first_look_once() {
    let scratch = Scratch::new();
    switched_on(&scratch, &[AlertKind::NewDevice], &[]);
    let clock = ManualClock::default();
    let capture = TestCapture::with(vec![hotspot()], Opening::Holds);
    let neighbours = ScriptedNeighbours::showing(vec![row(CONSOLE_HARDWARE, CONSOLE)]);
    let sniffer = engine(&scratch, &clock, &capture)
        .naming(neighbours.clone())
        .build()
        .expect("the services start");
    ready(&sniffer);
    assert_eq!(told(&sniffer), []);
    neighbours.show(vec![
        row(CONSOLE_HARDWARE, CONSOLE),
        row(PHONE_HARDWARE, PHONE),
    ]);
    assert_eq!(
        told(&sniffer),
        [Alert::NewDevice {
            hardware: PHONE_HARDWARE,
            addresses: vec![PHONE.into()],
            maker: None,
        }]
    );
    assert_eq!(told(&sniffer), []);
    neighbours.show(vec![row(CONSOLE_HARDWARE, CONSOLE)]);
    assert_eq!(told(&sniffer), []);
    neighbours.show(vec![
        row(CONSOLE_HARDWARE, CONSOLE),
        row(PHONE_HARDWARE, PHONE),
    ]);
    assert_eq!(told(&sniffer), []);
    assert_eq!(sniffer.stop(), Ok(()));
}

#[test]
fn reads_no_neighbours_before_a_capture_runs() {
    let scratch = Scratch::new();
    switched_on(&scratch, &[AlertKind::NewDevice], &[]);
    let clock = ManualClock::default();
    let capture = TestCapture::with(vec![hotspot()], Opening::Holds);
    let neighbours = ScriptedNeighbours::showing(vec![row(CONSOLE_HARDWARE, CONSOLE)]);
    let before = engine(&scratch, &clock, &capture)
        .naming(neighbours.clone())
        .build()
        .expect("the services start");
    assert_eq!(
        before.ready(&[Need::Notebook, Need::Lists], None, &|| false),
        Readiness::Ready
    );
    assert_eq!(told(&before), []);
    assert_eq!(neighbours.asked(), Vec::<String>::new());
    assert_eq!(before.stop(), Ok(()));
}

#[test]
fn reads_no_neighbours_on_this_pcs_own_adapter() {
    let scratch = Scratch::new();
    switched_on(&scratch, &[AlertKind::NewDevice], &[]);
    let clock = ManualClock::default();
    let neighbours = ScriptedNeighbours::showing(vec![row(CONSOLE_HARDWARE, CONSOLE)]);
    let own = TestCapture::with(vec![wi_fi()], Opening::Holds);
    let sniffer = engine(&scratch, &clock, &own)
        .naming(neighbours.clone())
        .build()
        .expect("the services start");
    ready(&sniffer);
    assert_eq!(told(&sniffer), []);
    neighbours.show(vec![
        row(CONSOLE_HARDWARE, CONSOLE),
        row(PHONE_HARDWARE, PHONE),
    ]);
    assert_eq!(told(&sniffer), []);
    assert_eq!(neighbours.asked(), Vec::<String>::new());
    assert_eq!(sniffer.stop(), Ok(()));
}

#[test]
fn tells_when_the_line_loses_an_echo_after_answering_and_again_after_it_recovers() {
    let scratch = Scratch::new();
    switched_on(&scratch, &[AlertKind::LineLoss], &[]);
    let clock = ManualClock::default();
    let capture = TestCapture::opened();
    let answers = [
        Some(STEADY_DELAY),
        Some(STEADY_DELAY),
        None,
        None,
        Some(STEADY_DELAY),
        None,
    ];
    let sniffer = engine(&scratch, &clock, &capture)
        .pinging(ScriptedPinger::replying(
            answers.map(|delay| reply_after(DEFAULT_TARGET, delay)),
        ))
        .build()
        .expect("the services start");
    ready(&sniffer);
    assert!(until(&sniffer, || sniffer.line().sent == 1));
    heard(&sniffer, &capture, &clock, GOOGLE, 1);
    assert_eq!(told(&sniffer), []);
    echoed(&sniffer, &clock, 2);
    assert_eq!(told(&sniffer), []);
    echoed(&sniffer, &clock, 3);
    let third = sniffer.line().log.get(2).expect("a third echo").at;
    assert_eq!(
        told(&sniffer),
        [Alert::LineLoss {
            target: DEFAULT_TARGET,
            at: third,
            lost: 1,
            sent: 3,
        }]
    );
    echoed(&sniffer, &clock, 4);
    assert_eq!(told(&sniffer), []);
    echoed(&sniffer, &clock, 5);
    assert_eq!(told(&sniffer), []);
    echoed(&sniffer, &clock, 6);
    let sixth = sniffer.line().log.get(5).expect("a sixth echo").at;
    assert_eq!(
        told(&sniffer),
        [Alert::LineLoss {
            target: DEFAULT_TARGET,
            at: sixth,
            lost: 3,
            sent: 6,
        }]
    );
    assert_eq!(told(&sniffer), []);
    assert_eq!(sniffer.stop(), Ok(()));
}

#[test]
fn tells_nothing_while_every_alert_is_off() {
    let scratch = Scratch::new();
    switched_on(&scratch, &[], &[("Friends", FRIEND)]);
    let clock = ManualClock::default();
    let capture = TestCapture::with(vec![hotspot()], Opening::Holds);
    let neighbours = ScriptedNeighbours::showing(vec![row(CONSOLE_HARDWARE, CONSOLE)]);
    let sniffer = engine(&scratch, &clock, &capture)
        .naming(neighbours.clone())
        .pinging(ScriptedPinger::replying([
            reply_after(DEFAULT_TARGET, Some(STEADY_DELAY)),
            reply_after(DEFAULT_TARGET, None),
        ]))
        .build()
        .expect("the services start");
    ready(&sniffer);
    assert!(until(&sniffer, || sniffer.line().sent == 1));
    heard(&sniffer, &capture, &clock, FRIEND, 1);
    neighbours.show(vec![
        row(CONSOLE_HARDWARE, CONSOLE),
        row(PHONE_HARDWARE, PHONE),
    ]);
    echoed(&sniffer, &clock, 2);
    assert_eq!(told(&sniffer), []);
    assert_eq!(neighbours.asked(), Vec::<String>::new());
    assert_eq!(sniffer.stop(), Ok(()));
}

fn at(seconds: u64) -> SystemTime {
    after_epoch(Duration::from_secs(seconds))
}

fn echoes(line: &mut Quality, from: u64, answers: &[bool]) {
    for (second, &is_answered) in (from..).zip(answers) {
        line.record(
            (at(second), Second(second)),
            is_answered.then_some(STEADY_DELAY),
        );
    }
}

#[test]
fn starts_a_loss_only_where_an_echo_goes_unanswered_after_an_answered_one() {
    let mut tracker = Tracker::default();
    let mut line = Quality::default();
    echoes(&mut line, 1, &[false, false, false]);
    assert_eq!(tracker.line_losses(&line), []);
    echoes(
        &mut line,
        4,
        &[true, false, true, false, false, true, false],
    );
    assert_eq!(tracker.line_losses(&line), [at(5), at(7), at(10)]);
    assert_eq!(tracker.line_losses(&line), []);
}

#[test]
fn keeps_a_losing_line_losing_across_looks_until_it_answers() {
    let mut tracker = Tracker::default();
    let mut line = Quality::default();
    echoes(&mut line, 1, &[true, false]);
    assert_eq!(tracker.line_losses(&line), [at(2)]);
    echoes(&mut line, 3, &[false, false]);
    assert_eq!(tracker.line_losses(&line), []);
    echoes(&mut line, 5, &[true, false]);
    assert_eq!(tracker.line_losses(&line), [at(6)]);
}

#[test]
fn reads_only_the_echoes_the_log_still_holds() {
    let mut tracker = Tracker::default();
    let mut line = Quality::default();
    let answered = vec![true; 3_650];
    echoes(&mut line, 1, &answered);
    echoes(&mut line, 3_651, &[false; 50]);
    assert_eq!(line.sent, 3_700);
    assert_eq!(line.log.len(), LOG_LIMIT);
    assert_eq!(tracker.line_losses(&line), [at(3_651)]);
}

fn neighbour(hardware: [u8; 6], address: Ipv4Addr) -> Neighbour {
    Neighbour {
        hardware,
        addresses: vec![IpAddr::V4(address)],
        seen_by: SeenBy::default(),
        maker: None,
    }
}

#[test]
fn takes_the_first_look_at_the_neighbours_as_the_ones_already_there() {
    let mut tracker = Tracker::default();
    let first = Neighbourhood {
        neighbours: vec![neighbour(CONSOLE_HARDWARE, CONSOLE)],
        problems: Vec::new(),
    };
    assert_eq!(tracker.new_devices(&first), Vec::<&Neighbour>::new());
    let later = Neighbourhood {
        neighbours: vec![
            neighbour(CONSOLE_HARDWARE, CONSOLE),
            neighbour(PHONE_HARDWARE, PHONE),
        ],
        problems: Vec::new(),
    };
    let found: Vec<[u8; 6]> = tracker
        .new_devices(&later)
        .iter()
        .map(|found| found.hardware)
        .collect();
    assert_eq!(found, [PHONE_HARDWARE]);
    assert_eq!(tracker.new_devices(&later), Vec::<&Neighbour>::new());
}

#[test]
fn counts_a_line_dead_from_the_start_as_no_loss_to_tell() {
    let scratch = Scratch::new();
    switched_on(&scratch, &[AlertKind::LineLoss], &[]);
    let clock = ManualClock::default();
    let capture = TestCapture::opened();
    let sniffer = engine(&scratch, &clock, &capture)
        .pinging(ScriptedPinger::default())
        .build()
        .expect("the services start");
    ready(&sniffer);
    assert!(until(&sniffer, || sniffer.line().sent == 1));
    heard(&sniffer, &capture, &clock, GOOGLE, 1);
    echoed(&sniffer, &clock, 2);
    echoed(&sniffer, &clock, 3);
    assert_eq!(sniffer.line().lost, 3);
    assert_eq!(told(&sniffer), []);
    assert_eq!(sniffer.stop(), Ok(()));
}

fn recorded(text: &str) -> Vec<Datagram> {
    recording::entries(Cursor::new(text))
        .filter_map(|entry| {
            let Entry::Datagram(datagram) = entry.expect("the recording reads") else {
                return None;
            };
            Some(Datagram {
                remote: datagram.remote,
                ports: datagram.ports,
                direction: datagram.direction,
                bytes: datagram.bytes,
                time: datagram.time,
                ..Datagram::sample(datagram.remote)
            })
        })
        .collect()
}

fn rejoins_of(sniffer: &Sniffer, address: Ipv4Addr) -> Option<u32> {
    sniffer
        .sightings()
        .rows
        .iter()
        .find(|row| row.address == IpAddr::from(address))
        .and_then(|row| row.session)
        .map(|session| session.rejoins)
}

fn replayed(text: &str, address: Ipv4Addr) -> (Vec<Alert>, Vec<Alert>) {
    let scratch = Scratch::new();
    switched_on(
        &scratch,
        &[AlertKind::ListedRejoin],
        &[("Friends", address)],
    );
    let clock = ManualClock::default();
    let capture = TestCapture::opened();
    let sniffer = engine(&scratch, &clock, &capture)
        .with_session(
            Numbers::read(REPORT).expect("the report reads"),
            EveryAddressUnlisted,
        )
        .build()
        .expect("the services start");
    ready(&sniffer);
    let datagrams = recorded(text);
    let goodbye = datagrams
        .iter()
        .position(|datagram| datagram.bytes == GOODBYE_BYTES)
        .expect("the recording holds a goodbye");
    let (before, after) = datagrams.split_at(goodbye);
    let deliver =
        |part: &[Datagram]| {
            assert!(capture.has_delivered_together(
                0,
                part.iter().copied().map(Observation::Datagram).collect()
            ));
        };
    deliver(before);
    assert!(until(&sniffer, || rejoins_of(&sniffer, address) == Some(0)));
    let before_leaving = told(&sniffer);
    deliver(after);
    assert!(until(&sniffer, || rejoins_of(&sniffer, address) == Some(1)));
    let after_returning = told(&sniffer);
    assert_eq!(told(&sniffer), []);
    assert_eq!(sniffer.stop(), Ok(()));
    (before_leaving, after_returning)
}

#[test]
fn tells_when_a_listed_player_rejoins_after_leaving_the_session() {
    assert_eq!(
        replayed(REJOIN, REJOINER),
        (
            Vec::new(),
            vec![Alert::ListedRejoin {
                address: REJOINER.into(),
                lists: vec!["Friends".to_owned()],
                away: Duration::from_micros(236_363_642),
            }]
        )
    );
}

#[test]
fn tells_nothing_when_a_listed_player_reconnects_without_leaving() {
    assert_eq!(replayed(RECONNECT, RECONNECTER), (Vec::new(), Vec::new()));
}

#[test]
fn measurements_names_the_time_away_before_a_rejoin_alert() {
    assert_eq!(
        measurement("Away before a rejoin alert"),
        u64::try_from(SHORTEST_LEAVING_SILENCE.as_millis()).ok()
    );
}

#[test]
fn groups_the_alerts_by_kind_in_the_order_the_kinds_come_and_skips_a_kind_with_none() {
    let lost = |sent, lost| Alert::LineLoss {
        target: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
        at: SystemTime::UNIX_EPOCH,
        lost,
        sent,
    };
    let listed = Alert::ListedPeer {
        address: IpAddr::V4(FRIEND),
        lists: vec!["Avoid".to_owned()],
    };
    let alerts = [
        lost(3, 1),
        Alert::NewPeer {
            address: IpAddr::V4(GOOGLE),
        },
        listed.clone(),
        Alert::NewPeer {
            address: IpAddr::V4(FRIEND),
        },
        lost(6, 3),
    ];
    assert_eq!(
        grouped(&alerts),
        [
            (
                AlertKind::NewPeer,
                vec![
                    &Alert::NewPeer {
                        address: IpAddr::V4(GOOGLE)
                    },
                    &Alert::NewPeer {
                        address: IpAddr::V4(FRIEND)
                    }
                ]
            ),
            (AlertKind::ListedPeer, vec![&listed]),
            (AlertKind::LineLoss, vec![&lost(3, 1), &lost(6, 3)]),
        ]
    );
    assert_eq!(grouped(&[]), []);
}
