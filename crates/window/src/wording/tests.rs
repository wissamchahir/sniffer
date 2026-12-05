use super::{
    address, arp_warning, city_and_region, hide_anyway, hostname, import_failure, notice,
    notice_refused, rule_target, status_hint, times, unhidden,
};
use crate::choices::{Addresses, Developer, FontRole};
use crate::keymap::{Keys, Listed, Source};
use crate::menu::Hiding;
use crate::peers::Status;
use crate::settings::{Facts, Key, entries};
use sniffer_engine::alerts::{Alert, AlertKind, AlertSettings};
use sniffer_engine::arp::Warning;
use sniffer_engine::block::Subnet;
use sniffer_engine::hiding::HideError;
use sniffer_engine::hiding::{self, Target};
use sniffer_engine::lists::ip_types::CompanyNetwork;
use sniffer_engine::location::{AsNumber, Place};
use sniffer_engine::message::Message;
use sniffer_engine::storage::Problem;
use sniffer_engine::storage::{ImportFailure, SavedListProblem};
use sniffer_engine::testing::{sentences, source_files};
use sniffer_engine::toast::{Blocker, Notice, Refusal, Step};
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, SystemTime};
use strum::VariantArray as _;

const FONT_FAMILIES: [&str; 1] = ["JetBrains Mono"];

const SETTING_VERBS: [&str; 21] = [
    "Adds", "Asks", "Captures", "Changes", "Counts", "Covers", "Doubles", "Draws", "Has", "Marks",
    "Notifies", "Opens", "Places", "Plays", "Returns", "Saves", "Sends", "Sets", "Shows", "Stays",
    "Uses",
];

#[test]
fn every_sentence_the_window_shows_comes_from_wording() {
    let files = source_files(env!("CARGO_MANIFEST_DIR")).expect("the sources read");
    let found: Vec<String> = files
        .iter()
        .filter(|file| !file.is_test_code() && file.path != "wording.rs")
        .flat_map(|file| {
            sentences(&file.text)
                .into_iter()
                .filter(|(_, text)| !FONT_FAMILIES.contains(&text.as_str()))
                .map(move |(line, text)| format!("{}:{line}: \"{text}\"", file.path))
        })
        .collect();
    assert!(
        found.is_empty(),
        "{} sentences sit outside wording:\n{}",
        found.len(),
        found.join("\n")
    );
}

#[test]
fn hidden_addresses_cover_every_address_hostname_and_rule_target() {
    let four = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
    let six = IpAddr::V6(Ipv6Addr::new(0x2001, 0xDB8, 0, 0, 0, 0, 0, 1));
    assert_eq!(address(four, Addresses::Shown), "203.0.113.10");
    assert_eq!(address(six, Addresses::Shown), "2001:db8::1");
    assert_eq!(
        address(four, Addresses::Hidden),
        "\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}"
    );
    assert_eq!(
        address(six, Addresses::Hidden),
        "\u{2022}\u{2022}\u{2022}\u{2022}:\u{2022}\u{2022}\u{2022}\u{2022}:\u{2022}\u{2022}\u{2022}\u{2022}"
    );
    assert_eq!(hostname("host.example", Addresses::Shown), "host.example");
    assert_eq!(hostname("host.example", Addresses::Hidden), "Hidden");
    let block = Target::Block(Subnet::new(four, 24).expect("a block"));
    assert_eq!(
        rule_target(&block, Addresses::Shown),
        "Block 203.0.113.0/24"
    );
    assert_eq!(
        rule_target(&block, Addresses::Hidden),
        "Block \u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}/24"
    );
    assert_eq!(
        rule_target(&Target::Address(four), Addresses::Hidden),
        "Address \u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}"
    );
}

fn worded(title: &str, body: &str) -> Notice {
    Notice {
        title: title.to_owned(),
        body: body.to_owned(),
    }
}

#[test]
fn words_a_notice_for_each_kind_of_alert_and_hides_its_addresses_when_asked() {
    let friend = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
    let phone = IpAddr::V4(Ipv4Addr::new(192, 168, 137, 31));
    let avoid = vec!["Avoid".to_owned(), "Friends".to_owned()];
    let listed = Alert::ListedPeer {
        address: friend,
        lists: avoid.clone(),
    };
    let rejoined = Alert::ListedRejoin {
        address: friend,
        lists: avoid,
        away: Duration::from_secs(150),
    };
    let device = Alert::NewDevice {
        hardware: [0xB2, 0xE8, 0x59, 0x76, 0x0C, 0x90],
        addresses: vec![phone],
        maker: Some("Apple, Inc.".to_owned()),
    };
    let quiet_device = Alert::NewDevice {
        hardware: [0x28, 0x6F, 0xB9, 0x01, 0x02, 0x03],
        addresses: Vec::new(),
        maker: None,
    };
    let lost = |lost, sent| Alert::LineLoss {
        target: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
        at: SystemTime::UNIX_EPOCH,
        lost,
        sent,
    };
    let (first_loss, latest_loss) = (lost(1, 3), lost(3, 6));
    let peer = Alert::NewPeer { address: friend };
    let cases = [
        (
            AlertKind::NewPeer,
            vec![&peer],
            worded("New peer", "203.0.113.7"),
        ),
        (
            AlertKind::NewPeer,
            vec![&peer, &peer],
            worded("2 new peers", "203.0.113.7, 203.0.113.7"),
        ),
        (
            AlertKind::ListedPeer,
            vec![&listed],
            worded("Listed peer joined", "203.0.113.7 (Avoid, Friends)"),
        ),
        (
            AlertKind::ListedPeer,
            vec![&listed, &listed],
            worded(
                "2 listed peers joined",
                "203.0.113.7 (Avoid, Friends); 203.0.113.7 (Avoid, Friends)",
            ),
        ),
        (
            AlertKind::ListedRejoin,
            vec![&rejoined],
            worded(
                "Listed peer came back",
                "203.0.113.7 (Avoid, Friends), away 2 min",
            ),
        ),
        (
            AlertKind::ListedRejoin,
            vec![&rejoined, &rejoined],
            worded(
                "2 listed peers came back",
                "203.0.113.7 (Avoid, Friends), away 2 min; 203.0.113.7 (Avoid, Friends), away 2 min",
            ),
        ),
        (
            AlertKind::NewDevice,
            vec![&device],
            worded(
                "New device",
                "B2:E8:59:76:0C:90 at 192.168.137.31, Apple, Inc.",
            ),
        ),
        (
            AlertKind::NewDevice,
            vec![&device, &quiet_device],
            worded(
                "2 new devices",
                "B2:E8:59:76:0C:90 at 192.168.137.31, Apple, Inc.; 28:6F:B9:01:02:03",
            ),
        ),
        (
            AlertKind::LineLoss,
            vec![&first_loss, &latest_loss],
            worded(
                "Your line is losing packets",
                "An echo to 1.1.1.1 got no answer, 3 of 6 lost.",
            ),
        ),
    ];
    for (kind, alerts, expected) in cases {
        assert_eq!(notice(kind, &alerts, Addresses::Shown), expected);
    }
    assert_eq!(
        notice(AlertKind::NewPeer, &[&peer], Addresses::Hidden),
        worded(
            "New peer",
            "\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}"
        )
    );
}

#[test]
fn words_each_arp_warning_with_what_changed() {
    let router = Ipv4Addr::new(192, 168, 1, 1);
    let phone = Ipv4Addr::new(192, 168, 1, 31);
    assert_eq!(
        arp_warning(
            &Warning::HardwareHoldsTwo {
                hardware: [0xB2, 0xE8, 0x59, 0x76, 0x0C, 0x90],
                was: phone,
                now: router,
            },
            Addresses::Shown
        ),
        worded(
            "Someone on this network may be ARP spoofing",
            "B2:E8:59:76:0C:90 claimed 192.168.1.31 and now also claims 192.168.1.1. Sniffer only listens and changed nothing."
        )
    );
}

#[test]
fn says_why_windows_refused_a_notification_and_what_to_do() {
    let cases = [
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
                step: Step::Register,
                why: Message::Text("access denied".to_owned()),
            },
            "Windows wouldn\u{2019}t show the notification, saving Sniffer\u{2019}s name in the registry: access denied",
        ),
        (
            Refusal::Failed {
                step: Step::Notifier,
                why: Message::Kind(ErrorKind::PermissionDenied),
            },
            "Windows wouldn\u{2019}t show the notification, opening the notifier: permission denied",
        ),
        (
            Refusal::Failed {
                step: Step::Setting,
                why: Message::Text("no setting".to_owned()),
            },
            "Windows wouldn\u{2019}t show the notification, reading the notification setting: no setting",
        ),
        (
            Refusal::Failed {
                step: Step::Toast,
                why: Message::Text("bad XML".to_owned()),
            },
            "Windows wouldn\u{2019}t show the notification, building the notification: bad XML",
        ),
        (
            Refusal::Failed {
                step: Step::Send,
                why: Message::Text("no notifier".to_owned()),
            },
            "Windows wouldn\u{2019}t show the notification, sending it: no notifier",
        ),
    ];
    for (refusal, sentence) in cases {
        assert_eq!(notice_refused(&refusal), sentence);
    }
    assert!(
        notice_refused(&Refusal::Failed {
            step: Step::Send,
            why: Message::Code(5),
        })
        .starts_with("Windows wouldn\u{2019}t show the notification, sending it: "),
    );
}

#[test]
fn says_why_a_saved_list_in_a_file_is_refused() {
    assert_eq!(
        import_failure(&ImportFailure::SavedListsNotOrdered),
        "its lists aren't in an array"
    );
    for (problem, said) in [
        (SavedListProblem::NotObject, "isn't an object"),
        (SavedListProblem::NotText, "has a name that isn't text"),
        (SavedListProblem::Empty, "has an empty name"),
        (SavedListProblem::NameTooLong, "has a name that's too long"),
        (
            SavedListProblem::UnknownColor,
            "has a color Sniffer doesn't know",
        ),
        (SavedListProblem::Twice, "has the name of another list"),
    ] {
        assert_eq!(
            import_failure(&ImportFailure::SavedList { place: 0, problem }),
            format!("one of its lists {said}")
        );
    }
}

#[test]
fn the_status_hint_names_each_status_with_its_last_packet() {
    let minutes = Some(Duration::from_secs(180));
    for (status, last_packet, hint) in [
        (Status::Left, minutes, "Left 3 min ago"),
        (Status::Left, Some(Duration::ZERO), "Left 1 s ago"),
        (Status::Joined, Some(Duration::ZERO), "Joined"),
        (Status::Joined, minutes, "Joined, last packet 3 min ago"),
        (
            Status::Service,
            minutes,
            "Service or relay, last packet 3 min ago",
        ),
        (Status::Unmeasured, minutes, "Last packet 3 min ago"),
        (
            Status::Unmeasured,
            None,
            "This address isn't in the current capture.",
        ),
        (
            Status::NoDirectLink,
            minutes,
            "No direct link. Your console sent packets to this address, but it never replied.",
        ),
    ] {
        assert_eq!(status_hint(status, last_packet), hint);
    }
}

#[test]
fn the_hide_question_names_how_many_selected_addresses_are_game_servers() {
    let relay = |last: u8| Target::Address(Ipv4Addr::new(155, 133, 224, last).into());
    let quiet = Target::Address(Ipv4Addr::new(8, 8, 8, 8).into());
    let warned = |target: Target| hiding::Warning {
        target,
        networks: vec![CompanyNetwork {
            company: "Valve".to_owned(),
            network: AsNumber(32_590),
        }],
    };
    let both = Hiding::asked(
        vec![relay(1), relay(2)],
        vec![warned(relay(1)), warned(relay(2))],
    )
    .expect("a warned rule asks");
    assert_eq!(
        hide_anyway(&both, Addresses::Shown),
        "The 2 selected addresses are in Valve (AS32590), a Game server network. Game relays live there, and a player behind a relay shows only as that relay."
    );
    let some = Hiding::asked(
        vec![relay(1), quiet.clone(), relay(2)],
        vec![warned(relay(1)), warned(relay(2))],
    )
    .expect("a warned rule asks");
    assert_eq!(
        hide_anyway(&some, Addresses::Shown),
        "2 of the 3 selected addresses are in Valve (AS32590), a Game server network. Game relays live there, and a player behind a relay shows only as that relay."
    );
    assert_eq!(Hiding::asked(vec![quiet], Vec::new()), None);
    assert_eq!(
        unhidden(
            some.targets(),
            Addresses::Shown,
            &HideError::Unsaved(Problem::Stopped)
        ),
        "Sniffer didn't hide the 3 selected addresses. Sniffer's storage stopped, so your notebook is closed."
    );
}

fn every_settings_state() -> Vec<Facts> {
    let plain = Facts::default();
    let mut every_on = Facts::default();
    every_on.choices.addresses = Addresses::Hidden;
    every_on.choices.developer = Developer::On;
    every_on.alerts = AlertKind::VARIANTS
        .iter()
        .fold(AlertSettings::default(), |alerts, &kind| {
            alerts.with(kind, true)
        });
    every_on.is_motion_reduced = true;
    every_on
        .choices
        .fonts
        .set(FontRole::Interface, Some("No Such Font".to_owned()));
    every_on.missing_fonts = vec![FontRole::Interface];
    every_on.shortcuts = [
        (Source::Default, vec![]),
        (Source::Changed, vec!["Navigate back".to_owned()]),
        (Source::Removed, vec![]),
    ]
    .into_iter()
    .map(|(source, sharing)| Listed {
        keys: Keys::Palette,
        name: "Command palette".to_owned(),
        written: None,
        finding: String::new(),
        source,
        sharing,
    })
    .collect();
    vec![plain, every_on]
}

#[test]
fn every_setting_says_what_it_does_in_one_sentence_that_starts_with_a_verb() {
    let broken: Vec<String> = every_settings_state()
        .iter()
        .flat_map(entries)
        .filter(|entry| {
            !matches!(
                entry.key,
                Key::Npcap | Key::Access | Key::Version | Key::Rule(_) | Key::Credit(_)
            )
        })
        .filter(|entry| {
            let text = entry.text.as_str();
            let first = text.split(' ').next().unwrap_or_default();
            let is_one_sentence = text
                .strip_suffix('.')
                .is_some_and(|sentence| !sentence.contains(". "))
                && text.matches(['!', '?', ';']).count() == 0;
            !(is_one_sentence && SETTING_VERBS.contains(&first))
        })
        .map(|entry| format!("{}: \"{}\"", entry.name, entry.text))
        .collect();
    assert!(
        broken.is_empty(),
        "{} settings break the one-sentence rule:\n{}",
        broken.len(),
        broken.join("\n")
    );
}

#[test]
fn a_shared_shortcut_says_both_facts_in_one_sentence() {
    assert_eq!(
        super::shortcut_does(
            Source::Changed,
            &["Navigate back".to_owned(), "Find".to_owned()]
        ),
        "Uses the key you set, and shares it with Navigate back, Find."
    );
    assert_eq!(
        super::shortcut_does(Source::Default, &[]),
        "Uses its default key."
    );
}

#[test]
fn writes_the_city_then_its_region_and_either_one_alone() {
    let place = |city: Option<&str>, region: Option<&str>| {
        city_and_region(&Place {
            region: region.map(str::to_owned),
            city: city.map(str::to_owned),
        })
    };
    assert_eq!(
        place(Some("Helsinki"), Some("Uusimaa")).as_deref(),
        Some("Helsinki, Uusimaa")
    );
    assert_eq!(place(Some("Helsinki"), None).as_deref(), Some("Helsinki"));
    assert_eq!(place(None, Some("Uusimaa")).as_deref(), Some("Uusimaa"));
    assert_eq!(place(None, None), None);
}

#[test]
fn counts_the_times_a_peer_was_seen_before_in_grouped_figures() {
    assert_eq!(times(1), "1 time");
    assert_eq!(times(4), "4 times");
    assert_eq!(times(12_500), "12,500 times");
}
