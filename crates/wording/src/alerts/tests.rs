use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, SystemTime};

use sniffer_engine::alerts::{Alert, AlertKind};
use sniffer_engine::message::Message;
use sniffer_engine::toast::{Blocker, Notice, Refusal, Step};

use super::{notice, notice_refused};

const PHONE: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 137, 31));
const PHONE_HARDWARE: [u8; 6] = [0xB2, 0xE8, 0x59, 0x76, 0x0C, 0x90];

fn plain(address: IpAddr) -> String {
    address.to_string()
}

#[test]
fn words_a_notice_by_the_kind_and_the_count_of_its_alerts() {
    let first = Alert::NewDevice {
        hardware: PHONE_HARDWARE,
        addresses: vec![PHONE],
        maker: Some("Apple, Inc.".to_owned()),
    };
    let second = Alert::NewDevice {
        hardware: [0x28, 0x6F, 0xB9, 0x01, 0x02, 0x03],
        addresses: Vec::new(),
        maker: None,
    };
    assert_eq!(
        notice(AlertKind::NewDevice, &[&first], &plain),
        Notice {
            title: "New device".to_owned(),
            body: "B2:E8:59:76:0C:90 at 192.168.137.31, Apple, Inc.".to_owned(),
        }
    );
    assert_eq!(
        notice(AlertKind::NewDevice, &[&first, &second], &plain),
        Notice {
            title: "2 new devices".to_owned(),
            body: "B2:E8:59:76:0C:90 at 192.168.137.31, Apple, Inc.; 28:6F:B9:01:02:03".to_owned(),
        }
    );
    let rejoined = Alert::ListedRejoin {
        address: PHONE,
        lists: vec!["Avoid".to_owned(), "Friends\nlist".to_owned()],
        away: Duration::from_secs(236),
    };
    assert_eq!(
        notice(AlertKind::ListedRejoin, &[&rejoined], &plain),
        Notice {
            title: "Listed peer came back".to_owned(),
            body: "192.168.137.31 (Avoid, Friends\\nlist), away 3 min 56 s".to_owned(),
        }
    );
    assert_eq!(
        notice(AlertKind::ListedRejoin, &[&rejoined, &rejoined], &plain).title,
        "2 listed peers came back"
    );
    let listed = Alert::ListedPeer {
        address: PHONE,
        lists: vec!["Avoid".to_owned()],
    };
    assert_eq!(
        notice(AlertKind::ListedPeer, &[&listed, &listed], &plain),
        Notice {
            title: "2 listed peers joined".to_owned(),
            body: "192.168.137.31 (Avoid); 192.168.137.31 (Avoid)".to_owned(),
        }
    );
    assert_eq!(
        notice(AlertKind::ListedPeer, &[&listed], &plain).title,
        "Listed peer joined"
    );
    let peers = [
        Alert::NewPeer { address: PHONE },
        Alert::NewPeer {
            address: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        },
    ];
    assert_eq!(
        notice(AlertKind::NewPeer, &[&peers[0], &peers[1]], &plain),
        Notice {
            title: "2 new peers".to_owned(),
            body: "192.168.137.31, 8.8.8.8".to_owned(),
        }
    );
    assert_eq!(
        notice(AlertKind::NewPeer, &[&peers[0]], &|_| "Hidden".to_owned()),
        Notice {
            title: "New peer".to_owned(),
            body: "Hidden".to_owned(),
        }
    );
}

#[test]
fn words_only_the_latest_line_loss_with_grouped_counts() {
    let lost = |sent, lost| Alert::LineLoss {
        target: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
        at: SystemTime::UNIX_EPOCH,
        lost,
        sent,
    };
    assert_eq!(
        notice(
            AlertKind::LineLoss,
            &[&lost(3, 1), &lost(12_000, 1_500)],
            &plain
        ),
        Notice {
            title: "Your line is losing packets".to_owned(),
            body: "An echo to 1.1.1.1 got no answer, 1,500 of 12,000 lost.".to_owned(),
        }
    );
}

#[test]
fn says_why_a_notification_did_not_show_with_the_setting_that_fixes_it() {
    let cases = [
        (
            Refusal::Off(Blocker::ThisApp),
            "Windows isn\u{2019}t showing Sniffer\u{2019}s notifications, because you turned them off for Sniffer. Turn them on in Settings > System > Notifications.",
        ),
        (
            Refusal::Off(Blocker::YourAccount),
            "Windows isn\u{2019}t showing notifications for your account. Turn them on in Settings > System > Notifications.",
        ),
        (
            Refusal::Off(Blocker::GroupPolicy),
            "Windows isn\u{2019}t showing notifications, because a group policy on this PC turns them off.",
        ),
        (
            Refusal::Off(Blocker::Manifest),
            "Windows says Sniffer can\u{2019}t show notifications.",
        ),
        (
            Refusal::Failed {
                step: Step::Send,
                why: Message::new("Element\nnot found."),
            },
            "Windows wouldn\u{2019}t show the notification, sending it: Element\\nnot found.",
        ),
        (
            Refusal::Failed {
                step: Step::Register,
                why: Message::new("Access is denied."),
            },
            "Windows wouldn\u{2019}t show the notification, saving Sniffer\u{2019}s name in the registry: Access is denied.",
        ),
        (
            Refusal::Failed {
                step: Step::Notifier,
                why: Message::new("Class not registered"),
            },
            "Windows wouldn\u{2019}t show the notification, opening the notifier: Class not registered",
        ),
        (
            Refusal::Failed {
                step: Step::Setting,
                why: Message::new("Not found"),
            },
            "Windows wouldn\u{2019}t show the notification, reading the notification setting: Not found",
        ),
        (
            Refusal::Failed {
                step: Step::Toast,
                why: Message::new("Bad XML"),
            },
            "Windows wouldn\u{2019}t show the notification, building the notification: Bad XML",
        ),
    ];
    for (refusal, sentence) in cases {
        assert_eq!(notice_refused(&refusal), sentence);
    }
}
