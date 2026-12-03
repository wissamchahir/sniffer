use crate::adapter::{Absence, Adapter, AdapterId, Choice, Link, ListFailure, Medium};
use crate::capture::NpcapError;
use crate::message::Message;
use crate::npcap::Defect;

use super::{Source, StartRefusal};
use crate::capturing::fixture::{
    BLUETOOTH, HOME, HOTSPOT, IDLE, SHARED, WIFI, computer_adapters, listing, named, npcap, ready,
    running,
};
use crate::capturing::run::{RunList, Transition};
use crate::capturing::{CaptureState, Capturing, Run, RunNumber, StartAnswer};

#[test]
fn starts_on_the_console_adapter_before_this_computer() {
    let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
    capturing.start();
    assert_eq!(
        running(&capturing),
        Some((RunNumber(1), HOTSPOT.to_owned()))
    );
    let mut without_console = ready(computer_adapters(HOME, IDLE, IDLE));
    without_console.start();
    assert_eq!(
        running(&without_console),
        Some((RunNumber(1), WIFI.to_owned()))
    );
}

#[test]
fn cannot_start_once_npcap_is_found_missing() {
    let mut missing = ready(computer_adapters(HOME, SHARED, IDLE));
    missing.detected(Err(Defect::Missing));
    cannot_start(&mut missing, &Source::Unchecked);
}

#[test]
fn cannot_start_before_npcap_is_checked() {
    let mut unchecked = Capturing::default();
    cannot_start(&mut unchecked, &Source::Unchecked);
}

#[test]
fn cannot_start_without_an_adapter() {
    let mut nothing = ready(Vec::new());
    cannot_start(&mut nothing, &Source::Absent(Absence::NoAdapter));
}

#[test]
fn cannot_start_on_a_chosen_adapter_that_is_not_there() {
    let mut unknown = ready(computer_adapters(HOME, SHARED, IDLE));
    unknown.choose(named("{NOT-THERE}"));
    cannot_start(
        &mut unknown,
        &Source::Absent(Absence::UnknownAdapter(AdapterId::of("{NOT-THERE}"))),
    );
}

#[test]
fn cannot_start_on_a_chosen_adapter_without_an_address() {
    let bluetooth = Adapter {
        link: Link::Unread,
        medium: Medium::Unread,
        name: BLUETOOTH.to_owned(),
        description: "Bluetooth Device (Personal Area Network)".to_owned(),
        addresses: Vec::new(),
    };
    let mut without_address = ready(vec![bluetooth]);
    without_address.choose(named(BLUETOOTH));
    cannot_start(
        &mut without_address,
        &Source::Absent(Absence::NoAddress(AdapterId::of(BLUETOOTH))),
    );
}

#[test]
fn starts_a_first_new_run_once_npcap_and_the_adapters_are_ready() {
    let mut able = ready(computer_adapters(HOME, SHARED, IDLE));
    assert!(able.can_start());
    assert!(matches!(
        able.start().as_slice(),
        [Transition::Opened {
            run: Run {
                number: RunNumber(1),
                ..
            },
            list: RunList::New
        }]
    ));
    assert!(matches!(able.state(), CaptureState::Capturing { .. }));
}

fn cannot_start(capturing: &mut Capturing, source: &Source) {
    assert_eq!(capturing.source(), *source, "{source:?}");
    assert!(!capturing.can_start(), "{source:?}");
    assert_eq!(capturing.start(), Vec::new(), "{source:?}");
    assert_eq!(capturing.state(), &CaptureState::Stopped, "{source:?}");
}

#[test]
fn settles_once_npcap_and_the_adapters_are_known() {
    assert!(!Capturing::default().is_settled());
    let mut detected = Capturing::default();
    detected.detected(Ok(npcap()));
    assert!(!detected.is_settled());
    let mut broken = Capturing::default();
    broken.detected(Err(Defect::Missing));
    assert!(broken.is_settled());
    let mut unlisted = ready(Vec::new());
    unlisted.listed(Err(ListFailure::Npcap(NpcapError::Said(Message::new(
        "access denied",
    )))));
    assert!(unlisted.is_settled());
    assert!(ready(Vec::new()).is_settled());
}

#[test]
fn answers_why_a_start_was_refused_and_which_run_it_started() {
    let mut missing = ready(computer_adapters(HOME, SHARED, IDLE));
    missing.detected(Err(Defect::Missing));
    assert_eq!(
        missing.start_refusal(),
        Some(StartRefusal::Npcap(Defect::Missing))
    );
    assert_eq!(
        missing.start_run().0,
        StartAnswer::Refused(StartRefusal::Npcap(Defect::Missing))
    );

    let mut unchecked = Capturing::default();
    assert_eq!(
        unchecked.start_run().0,
        StartAnswer::Refused(StartRefusal::Unchecked)
    );

    let mut nothing = ready(Vec::new());
    assert_eq!(
        nothing.start_run().0,
        StartAnswer::Refused(StartRefusal::NoAutomaticAdapter)
    );

    let absent_id = AdapterId::of("{00000000-0000-0000-0000-000000000000}");
    let mut unknown = ready(computer_adapters(HOME, SHARED, IDLE));
    unknown.choose(Choice::Chosen(absent_id.clone()));
    assert_eq!(
        unknown.start_run().0,
        StartAnswer::Refused(StartRefusal::UnknownAdapter(absent_id))
    );

    let wifi_id = AdapterId::of(WIFI);
    let mut addressless = ready(vec![Adapter {
        link: Link::Unread,
        medium: Medium::Unread,
        name: WIFI.to_owned(),
        description: "Bluetooth Device (Personal Area Network)".to_owned(),
        addresses: Vec::new(),
    }]);
    addressless.choose(Choice::Chosen(wifi_id.clone()));
    assert_eq!(
        addressless.start_run().0,
        StartAnswer::Refused(StartRefusal::AdapterWithoutAddress(wifi_id))
    );

    let mut unlisted = ready(Vec::new());
    unlisted.listed(Err(ListFailure::Npcap(NpcapError::Said(Message::new(
        "PacketGetAdapterNames failed",
    )))));
    assert_eq!(
        unlisted.start_run().0,
        StartAnswer::Refused(StartRefusal::Unlisted(ListFailure::Npcap(
            NpcapError::Said(Message::new("PacketGetAdapterNames failed"))
        )))
    );

    let mut started = ready(computer_adapters(HOME, SHARED, IDLE));
    assert_eq!(started.start_refusal(), None);
    assert!(matches!(
        started.start_run().0,
        StartAnswer::Started(Run { number, adapter })
            if number == RunNumber(1) && adapter.name == HOTSPOT
    ));
}

#[test]
fn says_when_it_is_settled_and_can_start() {
    let mut checking = Capturing::default();
    assert!(!checking.is_settled());
    assert!(!checking.can_start());
    assert_eq!(
        checking.snapshot().start_refusal,
        Some(StartRefusal::Unchecked)
    );
    checking.detected(Err(Defect::Missing));
    assert!(checking.is_settled());
    assert!(!checking.can_start());
    assert_eq!(
        checking.snapshot().start_refusal,
        Some(StartRefusal::Npcap(Defect::Missing))
    );
    let listed = ready(computer_adapters(HOME, SHARED, IDLE));
    assert!(listed.is_settled());
    assert!(listed.can_start());
    assert!(listed.snapshot().can_start());
    assert_eq!(listed.snapshot().start_refusal, None);
    let absent = ready(Vec::new());
    assert!(absent.is_settled());
    assert!(!absent.can_start());
    assert!(!absent.snapshot().can_start());
    assert_eq!(
        absent.snapshot().start_refusal,
        Some(StartRefusal::NoAutomaticAdapter)
    );
}

#[test]
fn lists_every_adapter_and_what_automatic_would_pick() {
    let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
    assert_eq!(capturing.adapters().len(), 3);
    assert_eq!(
        capturing.automatic().map(|picked| picked.name),
        Some(HOTSPOT.to_owned())
    );
    capturing.choose(named(WIFI));
    assert_eq!(capturing.choice(), &named(WIFI));
    assert!(matches!(capturing.source(), Source::Found(found) if found.name == WIFI));
    assert_eq!(
        capturing.automatic().map(|picked| picked.name),
        Some(HOTSPOT.to_owned())
    );
    assert_eq!(Capturing::default().adapters(), []);
    assert_eq!(Capturing::default().automatic(), None);
    let mut unlisted = Capturing::default();
    unlisted.listed(Err(ListFailure::Npcap(NpcapError::Said(Message::new(
        "access denied",
    )))));
    assert_eq!(unlisted.adapters(), []);
}

#[test]
fn pauses_when_the_chosen_adapter_goes_away_and_never_falls_back() {
    let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
    capturing.choose(named(WIFI));
    capturing.start();
    assert_eq!(running(&capturing), Some((RunNumber(1), WIFI.to_owned())));
    let mut without_wifi = computer_adapters(HOME, SHARED, IDLE);
    without_wifi.remove(0);
    capturing.listed(Ok(listing(without_wifi, SHARED)));
    assert!(matches!(capturing.state(), CaptureState::Paused { .. }));
    assert_eq!(capturing.offer(), None);
    let transitions = capturing.listed(Ok(listing(computer_adapters(HOME, SHARED, IDLE), HOME)));
    assert_eq!(running(&capturing), Some((RunNumber(2), WIFI.to_owned())));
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
fn a_named_adapter_that_is_not_there_starts_nothing() {
    let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
    capturing.choose(named("{NOT-THERE}"));
    assert_eq!(
        capturing.source(),
        Source::Absent(Absence::UnknownAdapter(AdapterId::of("{NOT-THERE}")))
    );
    capturing.start();
    assert_eq!(capturing.state(), &CaptureState::Stopped);
}

#[test]
fn a_failed_listing_changes_nothing_but_the_source() {
    let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
    assert_eq!(Capturing::default().source(), Source::Unchecked);
    assert_eq!(Capturing::default().offer(), None);
    capturing.start();
    capturing.listed(Err(ListFailure::Npcap(NpcapError::Said(Message::new(
        "access denied",
    )))));
    assert_eq!(
        running(&capturing),
        Some((RunNumber(1), HOTSPOT.to_owned()))
    );
    assert_eq!(
        capturing.source(),
        Source::Unlisted(ListFailure::Npcap(NpcapError::Said(Message::new(
            "access denied"
        ))))
    );
    assert_eq!(capturing.offer(), None);
}
