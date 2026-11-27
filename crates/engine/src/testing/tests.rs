use std::net::{IpAddr, Ipv4Addr};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::Ordering;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use super::{
    Opening, PATIENCE, Page, ServedPages, TestCapture, adapter, fixtures, standard, wi_fi,
};
use crate::adapter::{CaptureAdapter, Origin};
use crate::block::Subnet;
use crate::capture::{Conclusion, Fault, NpcapError, Observation, Unopened};
use crate::capturing::{CaptureSystem as _, LoadedCapture as _};
use crate::datagram::Datagram;
use crate::http::{
    Accept, Ceiling, Conditional, FetchError, Fetched, Http, HttpsAddress, Request, Unreached,
    Validators,
};
use crate::message::Message;
use crate::mirroring::Mirroring;
use crate::service::Sink;
use crate::special::Registry;

const OTHER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 9);
const PAGE: &str = "https://example.com/page";
const OTHER_PAGE: &str = "https://example.com/other";
const DATE: &str = "Sun, 06 Nov 1994 08:49:37 GMT";
const LATER_DATE: &str = "Mon, 07 Nov 1994 08:49:37 GMT";
const EARLIER_DATE: &str = "Sat, 05 Nov 1994 08:49:37 GMT";

fn capture() -> CaptureAdapter {
    let adapter = wi_fi();
    CaptureAdapter {
        name: adapter.name,
        description: adapter.description,
        network: Subnet::new(super::THIS_COMPUTER, 24).expect("a block"),
        origin: Origin::ThisComputer,
    }
}

fn datagram(remote: Ipv4Addr) -> Observation {
    Observation::Datagram(Datagram::sample(remote.into()))
}

fn opened(computer: &TestCapture) -> (Receiver<Observation>, Sink<Observation>) {
    let (events, heard) = mpsc::channel();
    let batches = Sink::new(move |observations: Vec<Observation>| {
        observations
            .into_iter()
            .all(|observation| events.send(observation).is_ok())
    });
    assert_eq!(
        computer.open(
            &capture(),
            Mirroring::Off,
            batches.clone(),
            Arc::new(Registry::built_in())
        ),
        Ok(())
    );
    (heard, batches.one_at_a_time())
}

#[test]
fn sends_the_first_address_reading_when_the_watch_registers() {
    let computer = TestCapture::opened();
    let (rings, heard) = mpsc::channel();
    let watch = computer.watch_addresses(
        Sink::new(move |()| rings.send(()).is_ok()),
        Sink::new(|_| true),
    );
    assert_eq!(watch.as_ref().map(drop), Some(()));
    assert_eq!(heard.recv_timeout(PATIENCE), Ok(()));
}

#[test]
fn says_when_windows_will_not_report_address_changes() {
    let computer = TestCapture {
        is_watching: false,
        ..TestCapture::opened()
    };
    assert_eq!(
        computer
            .watch_addresses(Sink::new(|()| true), Sink::new(|_| true))
            .map(drop),
        None
    );
}

#[test]
fn counts_a_capture_only_once_its_adapter_and_mirroring_are_recorded() {
    const OPENINGS: usize = 4000;
    let computer = TestCapture::opened();
    let opener = computer.clone();
    let special = Arc::new(Registry::built_in());
    let (events, _heard) = mpsc::channel();
    let sink = Sink::new(move |event| events.send(event).is_ok());
    thread::scope(|scope| {
        scope.spawn(|| {
            for _ in 0..OPENINGS {
                assert_eq!(
                    opener.open(
                        &capture(),
                        Mirroring::On,
                        sink.clone(),
                        Arc::clone(&special)
                    ),
                    Ok(())
                );
            }
        });
        while computer.open_count() < OPENINGS {
            let count = computer.open_count();
            assert!(computer.opened_mirroring().len() >= count);
            assert!(computer.opened_adapters().len() >= count);
        }
    });
}

#[test]
fn ends_every_capture_with_exactly_one_ended() {
    let computer = TestCapture::opened();
    let (heard, _sink) = opened(&computer);
    assert_eq!(computer.open_count(), 1);
    assert!(computer.has_ended(0, Conclusion::Stopped));
    assert_eq!(
        heard.try_recv(),
        Ok(Observation::Ended(Conclusion::Stopped))
    );
    assert!(!computer.has_ended(0, Conclusion::Stopped));
    assert_eq!(heard.try_recv(), Err(TryRecvError::Empty));
}

#[test]
fn queues_its_scripted_events_before_open_returns() {
    let computer = TestCapture::with(
        vec![wi_fi()],
        Opening::Delivers(vec![datagram(OTHER), datagram(super::THIS_COMPUTER)]),
    );
    let (heard, _sink) = opened(&computer);
    assert_eq!(heard.try_recv(), Ok(datagram(OTHER)));
    assert_eq!(heard.try_recv(), Ok(datagram(super::THIS_COMPUTER)));
    assert_eq!(heard.try_recv(), Err(TryRecvError::Empty));
}

#[test]
fn ends_a_capture_when_the_service_drops_it() {
    let computer = TestCapture::opened();
    let (heard, sink) = opened(&computer);
    drop(sink);
    drop(computer);
    assert_eq!(
        heard.try_recv(),
        Ok(Observation::Ended(Conclusion::Stopped))
    );
}

#[test]
fn reports_a_refused_adapter_through_ended_failed() {
    let computer = TestCapture::with(
        vec![wi_fi()],
        Opening::Fails(Fault::Npcap(NpcapError::Said(Message::new(
            "the adapter is gone",
        )))),
    );
    let (heard, _sink) = opened(&computer);
    assert_eq!(
        heard.try_recv(),
        Ok(Observation::Ended(Conclusion::Failed(Fault::Npcap(
            NpcapError::Said(Message::new("the adapter is gone"))
        ))))
    );
}

#[test]
fn fails_open_only_when_the_capture_thread_cannot_spawn() {
    let computer = TestCapture::with_spawn_failure("no thread");
    assert_eq!(
        computer.open(
            &capture(),
            Mirroring::Off,
            Sink::new(|_| true),
            Arc::new(Registry::built_in())
        ),
        Err(Unopened::Thread(Message::new("no thread")))
    );
    assert_eq!(computer.open_count(), 0);
}

#[test]
fn panics_when_the_test_asks_for_a_capture_service_that_dies() {
    let computer = TestCapture {
        opening: Opening::Panics,
        ..TestCapture::opened()
    };
    let died = catch_unwind(AssertUnwindSafe(|| {
        drop(computer.open(
            &capture(),
            Mirroring::Off,
            Sink::new(|_| true),
            Arc::new(Registry::built_in()),
        ));
    }));
    died.expect_err("the test capture panics as asked");
}

#[test]
fn holds_its_events_until_the_test_releases_them() {
    let (release, gate) = mpsc::channel();
    let computer = TestCapture::with(
        vec![wi_fi()],
        Opening::DeliversWhen(Arc::new(Mutex::new(gate)), vec![datagram(OTHER)]),
    );
    let (heard, _sink) = opened(&computer);
    assert_eq!(heard.try_recv(), Err(TryRecvError::Empty));
    assert_eq!(release.send(()), Ok(()));
    assert_eq!(heard.recv_timeout(PATIENCE), Ok(datagram(OTHER)));
}

#[test]
fn lists_the_adapters_again_after_a_change_and_rings_the_watch() {
    let computer = TestCapture::opened();
    let (rings, heard) = mpsc::channel();
    let watch = computer.watch_addresses(
        Sink::new(move |()| rings.send(()).is_ok()),
        Sink::new(|_| true),
    );
    assert_eq!(watch.as_ref().map(drop), Some(()));
    assert_eq!(heard.recv_timeout(PATIENCE), Ok(()));
    assert_eq!(computer.listing_count(), 0);
    computer.change_adapters(vec![adapter("\\Device\\NPF_OTHER", "Other adapter", OTHER)]);
    assert_eq!(heard.recv_timeout(PATIENCE), Ok(()));
    assert_eq!(
        computer.list_adapters().expect("the adapters list"),
        vec![adapter("\\Device\\NPF_OTHER", "Other adapter", OTHER)]
    );
    assert_eq!(computer.listing_count(), 1);
}

#[test]
fn stops_ringing_a_watch_after_its_guard_is_dropped() {
    let computer = TestCapture::opened();
    let (rings, heard) = mpsc::channel();
    let _keeps_the_channel_connected = rings.clone();
    let sink = Sink::new(move |()| rings.send(()).is_ok());
    let watch = computer.watch_addresses(sink, Sink::new(|_| true));
    assert_eq!(watch.as_ref().map(drop), Some(()));
    assert_eq!(heard.recv_timeout(PATIENCE), Ok(()));
    drop(watch);
    computer.change_adapters(vec![adapter("\\Device\\NPF_OTHER", "Other adapter", OTHER)]);
    assert_eq!(heard.try_recv(), Err(TryRecvError::Empty));
}

#[test]
fn lists_the_adapters_a_capture_announces_at_once() {
    let other = vec![adapter("\\Device\\NPF_OTHER", "Other adapter", OTHER)];
    let computer = TestCapture::with(vec![wi_fi()], Opening::Lists(other.clone()));
    let (rings, heard) = mpsc::channel();
    let watch = computer.watch_addresses(
        Sink::new(move |()| rings.send(()).is_ok()),
        Sink::new(|_| true),
    );
    assert_eq!(watch.as_ref().map(drop), Some(()));
    assert_eq!(heard.recv_timeout(PATIENCE), Ok(()));
    assert_eq!(
        computer.open(
            &capture(),
            Mirroring::Off,
            Sink::new(|_| true),
            Arc::new(Registry::built_in())
        ),
        Ok(())
    );
    assert_eq!(heard.try_recv(), Ok(()));
    assert_eq!(computer.list_adapters().expect("the adapters list"), other);
}

#[test]
fn says_which_npcap_it_has_and_which_address_is_the_internet() {
    let computer = TestCapture::opened();
    let (npcap, loaded) = computer.detect_npcap().expect("Npcap is detected");
    assert_eq!(npcap, standard());
    assert!(computer.touched.load(Ordering::Acquire));
    assert_eq!(
        computer.internet_address(),
        Some(IpAddr::V4(super::THIS_COMPUTER))
    );
    assert_eq!(loaded.list_adapters(), Ok(vec![wi_fi()]));
    assert!(!computer.has_delivered(0, datagram(OTHER)));
}

#[test]
fn opens_every_saved_database_fixture_as_its_own_format() {
    use crate::location::{Cities, MaxMindDatabase, MaxMindLayout};

    MaxMindDatabase::open(fixtures::COUNTRIES.to_vec(), MaxMindLayout::Countries)
        .expect("the countries fixture opens");
    MaxMindDatabase::open(fixtures::NETWORKS.to_vec(), MaxMindLayout::Networks)
        .expect("the networks fixture opens");
    for cities in [
        fixtures::CITIES,
        fixtures::CITIES_CITY_ONLY,
        fixtures::CITIES_NAMELESS,
        fixtures::CITIES_ATLAS,
    ] {
        Cities::open(cities.to_vec()).expect("the cities fixture opens");
    }
}

fn fetch(
    pages: &ServedPages,
    text: &str,
    validators: Option<&Validators>,
) -> (Result<Fetched, FetchError>, Vec<u8>) {
    let address = HttpsAddress::parse(text).expect("the test address is HTTPS");
    let conditional = match validators {
        Some(present_validators) => Conditional::IfChanged(present_validators),
        None => Conditional::Unconditional,
    };
    let mut saved = Vec::new();
    let result = Http::new(Box::new(pages.clone())).fetch(
        &Request {
            address: &address,
            conditional,
            ceiling: Ceiling(u64::MAX),
            accept: Accept::Anything,
            budget: Duration::from_secs(30),
            stop: None,
        },
        &mut saved,
    );
    (result, saved)
}

#[test]
fn serves_a_page_by_its_whole_address_or_a_part_of_it() {
    let pages = ServedPages::default();
    pages.serve(
        PAGE,
        Page::answering(200, b"exact").with_entity_tag("\"exact\""),
    );
    pages.serve_containing("/part", Page::answering(200, b"partial"));
    let (result, body) = fetch(&pages, PAGE, None);
    assert_eq!(
        result,
        Ok(Fetched::Changed {
            validators: Validators::parse(Some("\"exact\"".to_owned()), None),
        })
    );
    assert_eq!(body, b"exact");
    let (part_result, part_body) = fetch(&pages, "https://example.com/a/part", None);
    assert_eq!(
        part_result,
        Ok(Fetched::Changed {
            validators: Validators::default(),
        })
    );
    assert_eq!(part_body, b"partial");
    assert_eq!(pages.asked().len(), 2);
}

#[test]
fn answers_404_unless_the_test_says_a_missing_page_is_a_failure() {
    let pages = ServedPages::default();
    assert_eq!(
        fetch(&pages, PAGE, None).0,
        Err(FetchError::Status {
            code: 404,
            wait: None,
        })
    );
    pages.failing_missing("no such page in the fake");
    assert_eq!(
        fetch(&pages, PAGE, None).0,
        Err(FetchError::Unreachable(Unreached::Said(Message::new(
            "no such page in the fake"
        ))))
    );
}

#[test]
fn answers_not_modified_for_a_matching_entity_tag_or_a_later_date() {
    let pages = ServedPages::default();
    pages.serve(
        PAGE,
        Page::answering(200, b"list")
            .with_entity_tag("\"tag\"")
            .with_last_modified(DATE),
    );
    let tag = Validators::parse(Some("\"tag\"".to_owned()), None);
    assert_eq!(fetch(&pages, PAGE, Some(&tag)).0, Ok(Fetched::Unchanged));
    let later = Validators::parse(None, Some(LATER_DATE.to_owned()));
    assert_eq!(fetch(&pages, PAGE, Some(&later)).0, Ok(Fetched::Unchanged));
    let earlier = Validators::parse(None, Some(EARLIER_DATE.to_owned()));
    let (result, body) = fetch(&pages, PAGE, Some(&earlier));
    assert!(matches!(result, Ok(Fetched::Changed { .. })));
    assert_eq!(body, b"list");
    let unreadable = Validators::parse(None, Some("not a date".to_owned()));
    let (unreadable_result, unreadable_body) = fetch(&pages, PAGE, Some(&unreadable));
    assert!(matches!(unreadable_result, Ok(Fetched::Changed { .. })));
    assert_eq!(unreadable_body, b"list");
}

#[test]
fn follows_a_redirect_to_the_page_and_address_it_names() {
    let pages = ServedPages::default();
    pages.serve("https://example.com/old", Page::redirecting(OTHER_PAGE));
    pages.serve(OTHER_PAGE, Page::answering(200, b"new"));
    let (result, body) = fetch(&pages, "https://example.com/old", None);
    assert_eq!(
        result,
        Ok(Fetched::Changed {
            validators: Validators::default(),
        })
    );
    assert_eq!(body, b"new");
    assert_eq!(
        pages.asked(),
        [("https://example.com/old".to_owned(), Vec::new())]
    );
    pages.serve(
        "https://example.com/insecure",
        Page::redirecting("http://example.com/new"),
    );
    assert_eq!(
        fetch(&pages, "https://example.com/insecure", None).0,
        Err(FetchError::LeftHttps(Message::new(
            "http://example.com/new"
        )))
    );
    pages.serve(
        "https://example.com/loop-one",
        Page::redirecting("https://example.com/loop-two"),
    );
    pages.serve(
        "https://example.com/loop-two",
        Page::redirecting("https://example.com/loop-one"),
    );
    assert_eq!(
        fetch(&pages, "https://example.com/loop-one", None).0,
        Err(FetchError::Unreachable(Unreached::Said(Message::new(
            "the fake redirected too many times"
        ))))
    );
}

#[test]
fn sends_the_retry_after_a_page_names() {
    let pages = ServedPages::default();
    pages.serve(PAGE, Page::answering(503, b"").with_retry_after("90"));
    assert_eq!(
        fetch(&pages, PAGE, None).0,
        Err(FetchError::Status {
            code: 503,
            wait: Some(Duration::from_secs(90)),
        })
    );
}
