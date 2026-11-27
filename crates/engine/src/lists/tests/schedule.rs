use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use super::fixtures::{Computer, Refresher, unsubscribed};
use crate::capture::Observation;
use crate::capturing::{
    CaptureService, CaptureState, Capturing, Command, PauseReason, Subscription,
};
use crate::connectivity::Reach;
use crate::datagram::{Datagram, Direction};
use crate::folders::FolderError;
use crate::http::FetchError;
use crate::lists::catalogue::CATALOGUE;
use crate::lists::{Age, Failure, Hasher, Lists, ListsProblem, ListsService, Sources};
use crate::message::Message;
use crate::service::{Changes, start};
use crate::special::Registry;
use crate::testing::{self, Opening, Scratch, TestCapture, settle, until};

fn assert_the_first_launch_fetched_what_is_due(refresher: &Refresher) {
    let cloudflare = refresher.status("cloudflare");
    assert_eq!((cloudflare.records, cloudflare.error), (Some(4), None));
    assert!(matches!(cloudflare.age, Age::Updated(_)));
    let nordvpn = refresher.status("nordvpn");
    assert_eq!(nordvpn.age, Age::NotDownloadedYet);
    assert!(matches!(
        nordvpn.error,
        Some(Failure::Fetch(FetchError::Status { code: 404, .. }))
    ));
    assert_eq!(refresher.status("iana").records, Some(1));
    let ipv6 = refresher.status("iana-ipv6");
    assert_eq!((ipv6.records, ipv6.error), (Some(1), None));
    assert!(matches!(ipv6.age, Age::Updated(_)));
    assert!(
        !refresher
            .special
            .is_public(Ipv6Addr::new(0x2001, 0x0DB8, 0, 0, 0, 0, 0, 1))
    );
    assert!(
        refresher
            .special
            .is_public(Ipv6Addr::new(0x2001, 2, 0, 0, 0, 0, 0, 1))
    );
    assert!(!refresher.special.is_public(Ipv4Addr::new(10, 0, 0, 1)));
    assert_eq!(refresher.status("origin-asn").records, Some(1));
    assert_eq!(refresher.status("dbip-country-lite").records, Some(1));
}

#[test]
fn fetches_what_is_due_at_each_launch() {
    let computer = Computer::new();
    let refresher = Refresher::start(&computer, unsubscribed(), None);
    assert!(settle(
        &refresher.changes,
        &refresher.handle,
        Lists::is_idle
    ));
    assert_the_first_launch_fetched_what_is_due(&refresher);
    let asked = computer.asked();
    assert_eq!(refresher.handle.stop(), Ok(()));
    let again = Refresher::start(&computer, unsubscribed(), None);
    assert!(settle(&again.changes, &again.handle, Lists::is_idle));
    assert_eq!(again.status("cloudflare").records, Some(4));
    assert!(settle(&again.changes, &again.handle, |lists| lists
        .problem()
        .is_none()));
    let newest = computer.asked()[asked.len()..].to_vec();
    assert!(
        newest.iter().all(|(address, _)| [
            "client/v4/ips",
            "iana-ipv4-special",
            "iana-ipv6-special",
            "dbip-country-lite",
            "origin-asn",
            "nordvpn"
        ]
        .iter()
        .all(|kept| !address.contains(kept))),
        "{newest:?}"
    );
    assert!(again.network.has_delivered(Reach::Internet));
    assert!(again.handle.has_flushed());
    assert_eq!(computer.asked().len(), asked.len() + newest.len());
    assert!(
        again
            .handle
            .read(|lists| lists.statuses().iter().all(|status| !status.is_fetching))
    );
    assert_eq!(again.handle.stop(), Ok(()));
    drop(fs::remove_dir_all(computer.root.path()));
}

#[test]
fn waits_for_windows_to_report_the_network_before_downloading() {
    let computer = Computer {
        reports: None,
        ..Computer::new()
    };
    let refresher = Refresher::start(&computer, unsubscribed(), None);
    assert!(settle(
        &refresher.changes,
        &refresher.handle,
        Lists::is_loaded
    ));
    assert!(!refresher.handle.read(Lists::is_idle));
    assert_eq!(computer.asked(), Vec::new());
    assert!(refresher.network.has_delivered(Reach::Internet));
    assert!(settle(
        &refresher.changes,
        &refresher.handle,
        Lists::is_idle
    ));
    assert!(
        computer
            .asked()
            .iter()
            .any(|(address, _)| address.contains("client/v4/ips"))
    );
    assert_eq!(refresher.handle.stop(), Ok(()));
    drop(fs::remove_dir_all(computer.root.path()));
}

#[test]
fn a_wake_with_nothing_to_do_does_not_ring() {
    let computer = Computer {
        has_folders: false,
        ..Computer::new()
    };
    let refresher = Refresher::start_with(&computer, unsubscribed(), None, Duration::from_hours(1));
    assert!(settle(
        &refresher.changes,
        &refresher.handle,
        Lists::is_idle
    ));
    assert!(refresher.handle.has_flushed());
    while testing::has_rung_already(&refresher.changes) {}
    assert!(refresher.network.has_delivered(Reach::Internet));
    assert!(refresher.handle.has_flushed());
    assert!(!testing::has_rung_already(&refresher.changes));
    assert_eq!(refresher.handle.stop(), Ok(()));
    drop(fs::remove_dir_all(computer.root.path()));
}

#[test]
fn downloads_without_a_connectivity_watch() {
    let computer = Computer {
        reports: None,
        has_no_watch: true,
        ..Computer::new()
    };
    let refresher = Refresher::start(&computer, unsubscribed(), None);
    assert!(settle(
        &refresher.changes,
        &refresher.handle,
        Lists::is_idle
    ));
    assert!(
        computer
            .asked()
            .iter()
            .any(|(address, _)| address.contains("client/v4/ips"))
    );
    assert_eq!(refresher.handle.stop(), Ok(()));
    drop(fs::remove_dir_all(computer.root.path()));
}

#[test]
fn keeps_a_failed_lists_wait_at_a_launch_without_a_connectivity_watch() {
    let computer = Computer {
        reports: None,
        has_no_watch: true,
        ..Computer::new()
    };
    let refresher = Refresher::start(&computer, unsubscribed(), None);
    assert!(settle(
        &refresher.changes,
        &refresher.handle,
        Lists::is_idle
    ));
    assert!(matches!(
        refresher.status("nordvpn").error,
        Some(Failure::Fetch(FetchError::Status { code: 404, .. }))
    ));
    let asked = computer.asked().len();
    assert_eq!(refresher.handle.stop(), Ok(()));
    let again = Refresher::start(&computer, unsubscribed(), None);
    assert!(settle(&again.changes, &again.handle, Lists::is_idle));
    let newest = computer.asked()[asked..].to_vec();
    assert!(
        newest
            .iter()
            .all(|(address, _)| !address.contains("nordvpn")),
        "{newest:?}"
    );
    assert_eq!(again.handle.stop(), Ok(()));
    drop(fs::remove_dir_all(computer.root.path()));
}

#[test]
fn retries_what_failed_once_the_network_comes_back() {
    let computer = Computer::new();
    let refresher = Refresher::start(&computer, unsubscribed(), None);
    assert!(settle(
        &refresher.changes,
        &refresher.handle,
        Lists::is_idle
    ));
    let asked = computer.asked().len();
    assert!(matches!(
        refresher.status("nordvpn").error,
        Some(Failure::Fetch(FetchError::Status { code: 404, .. }))
    ));
    assert!(refresher.network.has_delivered(Reach::Offline));
    assert!(refresher.network.has_delivered(Reach::Internet));
    assert!(
        settle(&refresher.changes, &refresher.handle, Lists::is_idle)
            && until(&refresher.changes, || {
                computer.asked()[asked..]
                    .iter()
                    .any(|(address, _)| address.contains("nordvpn"))
            })
    );
    assert_eq!(refresher.handle.stop(), Ok(()));
    drop(fs::remove_dir_all(computer.root.path()));
}

#[test]
fn says_what_keeps_it_from_refreshing() {
    let mut computer = Computer::new();
    computer.has_folders = false;
    let homeless = Refresher::start(&computer, unsubscribed(), None);
    assert!(settle(&homeless.changes, &homeless.handle, |lists| {
        matches!(lists.problem(), Some(ListsProblem::Folder(_)))
            && lists.statuses().len() == CATALOGUE.len()
    }));
    assert_eq!(homeless.handle.stop(), Ok(()));
    computer.has_folders = true;
    computer.can_exchange = false;
    let offline = Refresher::start(&computer, unsubscribed(), None);
    assert!(settle(&offline.changes, &offline.handle, |lists| {
        lists.is_idle()
            && lists
                .statuses()
                .iter()
                .any(|status| matches!(status.error, Some(Failure::Fetch(FetchError::Stack(_)))))
    }));
    assert_eq!(offline.handle.stop(), Ok(()));
    computer.can_exchange = true;
    drop(fs::remove_dir_all(computer.root.path()));
    let stackless = Refresher::start(
        &Computer {
            root: Scratch::new(),
            ..computer.clone()
        },
        unsubscribed(),
        Some(1 << 50_i32),
    );
    assert!(settle(&stackless.changes, &stackless.handle, |lists| {
        lists.is_idle()
            && lists
                .statuses()
                .iter()
                .any(|status| matches!(status.error, Some(Failure::Unstarted(_))))
    }));
    assert_eq!(stackless.handle.stop(), Ok(()));
    drop(fs::remove_dir_all(computer.root.path()));
}

#[test]
fn says_when_it_cannot_watch_whether_the_pc_is_online() {
    let computer = Computer {
        has_no_watch: true,
        ..Computer::new()
    };
    let refresher = Refresher::start(&computer, unsubscribed(), None);
    assert!(settle(&refresher.changes, &refresher.handle, |lists| {
        lists.is_idle() && matches!(lists.problem(), Some(ListsProblem::Unwatched))
    }));
    assert_eq!(refresher.handle.stop(), Ok(()));
    drop(fs::remove_dir_all(computer.root.path()));
}

#[test]
fn keeps_a_cache_folder_failure_whole_for_the_screen() {
    let computer = Computer {
        folders_problem: Some("a folder said \u{1b}[31mred".to_owned()),
        ..Computer::new()
    };
    let refresher = Refresher::start(&computer, unsubscribed(), None);
    assert!(settle(&refresher.changes, &refresher.handle, |lists| lists
        .problem()
        .is_some()));
    let problem = refresher.handle.read(|lists| lists.problem().cloned());
    assert!(matches!(
        problem,
        Some(ListsProblem::Folder(FolderError::Windows(reason)))
            if reason == Message::new("a folder said \u{1b}[31mred")
    ));
    assert_eq!(refresher.handle.stop(), Ok(()));
    drop(fs::remove_dir_all(computer.root.path()));
}

#[test]
fn waits_for_a_capture_to_stop_before_a_large_download_and_stops_one_when_it_starts() {
    let changes = Changes::default();
    let capture_computer = TestCapture::with(
        vec![testing::wi_fi()],
        Opening::Delivers(vec![Observation::Datagram(Datagram {
            direction: Direction::Received,
            bytes: 120,
            time: SystemTime::now(),
            ..Datagram::sample(Ipv4Addr::new(185, 56, 65, 22).into())
        })]),
    );
    let capture = start(Capturing::default(), &changes, move |publisher, mailbox| {
        CaptureService::new(
            publisher,
            Box::new(capture_computer),
            mailbox,
            Arc::new(Registry::built_in()),
        )
    })
    .expect("the capture starts");
    assert!(capture.has_sent(Command::start()));
    assert!(until(&changes, || capture.read(|capturing| matches!(
        capturing.state(),
        CaptureState::Capturing { .. }
    ))));
    let mut trickling_computer = Computer::new();
    trickling_computer.trickles = "ipverse".to_owned();
    let commands = capture.commands();
    let refresher = Refresher::start(
        &trickling_computer,
        Box::new(move |sink| {
            assert!(commands.has_subscribed(Subscription::Feed(sink)));
        }),
        None,
    );
    assert!(settle(
        &refresher.changes,
        &refresher.handle,
        Lists::is_idle
    ));
    let waiting = refresher.status("ipverse");
    assert_eq!((waiting.is_fetching, waiting.error), (false, None));
    assert!(capture.has_sent(Command::Stop));
    assert!(until(&refresher.changes, || trickling_computer
        .asked()
        .iter()
        .any(|(address, _)| address.contains("ipverse"))));
    assert!(capture.has_sent(Command::start()));
    assert!(settle(&refresher.changes, &refresher.handle, |lists| lists
        .is_idle()
        && lists
            .statuses()
            .iter()
            .any(|status| status.key == "ipverse"
                && !status.is_fetching
                && status.error == Some(Failure::Stopped))));
    assert!(capture.has_sent(Command::Stop));
    assert!(settle(&refresher.changes, &refresher.handle, |lists| {
        lists
            .statuses()
            .iter()
            .any(|status| status.key == "ipverse" && status.is_fetching)
    }));
    assert_eq!(refresher.handle.stop(), Ok(()));
    assert_eq!(capture.stop(), Ok(()));
    drop(fs::remove_dir_all(trickling_computer.root.path()));
}

#[test]
fn keeps_a_large_download_waiting_while_you_paused_the_capture() {
    let changes = Changes::default();
    let capture_computer = TestCapture::with(
        vec![testing::wi_fi()],
        Opening::Delivers(vec![Observation::Datagram(Datagram {
            direction: Direction::Received,
            bytes: 120,
            time: SystemTime::now(),
            ..Datagram::sample(Ipv4Addr::new(185, 56, 65, 22).into())
        })]),
    );
    let capture = start(Capturing::default(), &changes, move |publisher, mailbox| {
        CaptureService::new(
            publisher,
            Box::new(capture_computer),
            mailbox,
            Arc::new(Registry::built_in()),
        )
    })
    .expect("the capture starts");
    assert!(capture.has_sent(Command::start()));
    assert!(until(&changes, || capture.read(|capturing| matches!(
        capturing.state(),
        CaptureState::Capturing { .. }
    ))));
    let mut trickling_computer = Computer::new();
    trickling_computer.trickles = "ipverse".to_owned();
    let commands = capture.commands();
    let refresher = Refresher::start(
        &trickling_computer,
        Box::new(move |sink| {
            assert!(commands.has_subscribed(Subscription::Feed(sink)));
        }),
        None,
    );
    assert!(settle(
        &refresher.changes,
        &refresher.handle,
        Lists::is_idle
    ));
    assert!(capture.has_sent(Command::pause()));
    assert!(until(&changes, || capture.read(|capturing| {
        capturing.state().pause_reason() == Some(PauseReason::You)
    })));
    assert!(capture.has_flushed());
    assert!(
        refresher.handle.has_gone_idle(),
        "the 70 MB ipverse download started while the game still runs behind your pause"
    );
    assert_eq!(
        trickling_computer
            .asked()
            .iter()
            .find(|(address, _)| address.contains("ipverse")),
        None
    );
    assert_eq!(refresher.handle.stop(), Ok(()));
    assert_eq!(capture.stop(), Ok(()));
    drop(fs::remove_dir_all(trickling_computer.root.path()));
}

#[test]
fn turns_idle_when_windows_reports_an_unknown_network() {
    let computer = Computer {
        reports: Some(Reach::Unknown),
        ..Computer::new()
    };
    let refresher = Refresher::start(&computer, unsubscribed(), None);
    assert!(settle(
        &refresher.changes,
        &refresher.handle,
        Lists::is_loaded
    ));
    assert!(
        settle(&refresher.changes, &refresher.handle, Lists::is_idle),
        "the lists never turn idle, so sniffer lists waits with no end"
    );
    assert_eq!(computer.asked(), Vec::new());
    assert!(refresher.network.has_delivered(Reach::Internet));
    assert!(until(&refresher.changes, || computer
        .asked()
        .iter()
        .any(|(address, _)| address.contains("client/v4/ips"))));
    assert_eq!(refresher.handle.stop(), Ok(()));
    drop(fs::remove_dir_all(computer.root.path()));
}

#[test]
fn prints_the_service_and_its_sources_without_what_they_hold() {
    let computer = Computer::new();
    let changes = Changes::default();
    let system: Arc<dyn Hasher> = Arc::new(computer.hashing);
    let network = Arc::new(computer.network());
    let mut printed = String::new();
    let handle = start(Lists::default(), &changes, |publisher, mailbox| {
        let service = ListsService::new(
            publisher,
            Sources {
                system,
                network,
                folders: computer.folders(),
            },
            mailbox,
            unsubscribed(),
            Arc::new(Registry::built_in()),
            false,
        );
        printed = format!("{service:?}");
        service
    })
    .expect("the lists service starts");
    assert!(printed.contains("watching: Watching { .. }"), "{printed}");
    assert_eq!(handle.stop(), Ok(()));
    drop(fs::remove_dir_all(computer.root.path()));
}

#[test]
fn downloads_the_city_file_only_while_a_place_column_is_shown() {
    let asked_for_cities = |computer: &Computer| {
        computer
            .asked()
            .iter()
            .any(|(address, _)| address.contains("dbip-city-lite"))
    };
    let hidden_computer = Computer::new();
    let hidden = Refresher::start_wanting(
        &hidden_computer,
        unsubscribed(),
        None,
        Duration::from_millis(20),
        false,
    );
    assert!(settle(&hidden.changes, &hidden.handle, Lists::is_idle));
    assert!(until(&hidden.changes, || hidden_computer
        .asked()
        .iter()
        .any(|(address, _)| address.contains("dbip-country-lite"))));
    assert!(settle(&hidden.changes, &hidden.handle, Lists::is_idle));
    assert!(!asked_for_cities(&hidden_computer));
    assert_eq!(hidden.status("dbip-city-lite").age, Age::NotDownloadedYet);
    assert!(!hidden.handle.read(Lists::is_loading_cities));
    assert_eq!(hidden.handle.stop(), Ok(()));
    drop(fs::remove_dir_all(hidden_computer.root.path()));

    let shown_computer = Computer::new();
    let shown = Refresher::start(&shown_computer, unsubscribed(), None);
    assert!(until(&shown.changes, || asked_for_cities(&shown_computer)));
    assert!(settle(&shown.changes, &shown.handle, Lists::is_idle));
    assert!(shown.handle.read(Lists::is_loading_cities));
    assert_eq!(shown.handle.stop(), Ok(()));
    drop(fs::remove_dir_all(shown_computer.root.path()));
}
