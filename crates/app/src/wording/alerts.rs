use sniffer_engine::alerts::{Alert, AlertKind, grouped, switch_word};
use sniffer_engine::devices::DeviceChoice;

use super::general::{
    JSON_OPTION, OFF_DEFAULT, ON_OR_OFF, ON_OR_OFF_TAKES, addresses_text, duration, said, shown,
};
use crate::command::{
    CommandOption, CommandText, LINE_LOSS_FLAG, LISTED_PEER_FLAG, LISTED_REJOIN_FLAG,
    NEW_DEVICE_FLAG, NEW_PEER_FLAG,
};
use sniffer_engine::toast::{Blocker, Notice, Refusal, Step};

pub(crate) const ALERTS_COMMAND: CommandText = CommandText {
    usage: "sniffer alerts [--new-peer (on | off)] [--listed-peer (on | off)] [--listed-rejoin (on | off)] [--new-device (on | off)] [--line-loss (on | off)] [--json]",
    summary: "Lists your alerts, and turns each one on or off",
    options: &[
        CommandOption::new(
            NEW_PEER_FLAG,
            Some(ON_OR_OFF_TAKES),
            Some(OFF_DEFAULT),
            "Tells you when a new peer appears",
        )
        .with_values(ON_OR_OFF),
        CommandOption::new(
            LISTED_PEER_FLAG,
            Some(ON_OR_OFF_TAKES),
            Some(OFF_DEFAULT),
            "Tells you when a peer on one of your lists joins",
        )
        .with_values(ON_OR_OFF),
        CommandOption::new(
            LISTED_REJOIN_FLAG,
            Some(ON_OR_OFF_TAKES),
            Some(OFF_DEFAULT),
            "Tells you when a peer on one of your lists leaves the session and comes back",
        )
        .with_values(ON_OR_OFF),
        CommandOption::new(
            NEW_DEVICE_FLAG,
            Some(ON_OR_OFF_TAKES),
            Some(OFF_DEFAULT),
            "Tells you when a new device appears on the console's network",
        )
        .with_values(ON_OR_OFF),
        CommandOption::new(
            LINE_LOSS_FLAG,
            Some(ON_OR_OFF_TAKES),
            Some(OFF_DEFAULT),
            "Tells you when your line starts losing packets",
        )
        .with_values(ON_OR_OFF),
        JSON_OPTION,
    ],
    examples: &[
        "sniffer alerts",
        "sniffer alerts --listed-peer on --line-loss on",
        "sniffer alerts --json",
    ],
};
pub(crate) const ALERT_HEADINGS: [&str; 3] = ["Alert", "State", "Tells you when"];

pub(crate) const fn alert_state(is_enabled: bool) -> &'static str {
    switch_word(is_enabled)
}

pub(crate) const fn alert_when(kind: AlertKind) -> &'static str {
    match kind {
        AlertKind::NewPeer => "a new peer appears",
        AlertKind::ListedPeer => "a peer on one of your lists joins",
        AlertKind::ListedRejoin => "a peer on one of your lists leaves the session and comes back",
        AlertKind::NewDevice => "a new device appears on the console's network",
        AlertKind::LineLoss => "your line starts losing packets",
    }
}

pub(crate) fn alert_switched(kind: AlertKind, is_enabled: bool) -> String {
    let will = if is_enabled { "will" } else { "won't" };
    format!("Sniffer {will} tell you when {}.", alert_when(kind))
}

pub(crate) fn alert(alert: &Alert) -> String {
    match alert {
        Alert::NewPeer { address } => format!("Alert: new peer {address}."),
        Alert::ListedPeer { address, lists } => {
            let noun = list_noun(lists);
            format!(
                "Alert: {address} joined, and is on your {noun} {}.",
                list_names(lists)
            )
        }
        Alert::ListedRejoin {
            address,
            lists,
            away,
        } => {
            let noun = list_noun(lists);
            format!(
                "Alert: {address} came back after {} away, and is on your {noun} {}.",
                duration(*away),
                list_names(lists)
            )
        }
        Alert::NewDevice {
            hardware,
            addresses,
            maker,
        } => {
            let device_choice = DeviceChoice::Device(*hardware);
            let place = if addresses.is_empty() {
                "with no address yet".to_owned()
            } else {
                format!("at {}", addresses_text(addresses))
            };
            match maker {
                Some(present_maker) => format!(
                    "Alert: new device {device_choice} {place}, made by {}.",
                    shown(present_maker)
                ),
                None => format!("Alert: new device {device_choice} {place}."),
            }
        }
        Alert::LineLoss {
            target, lost, sent, ..
        } => format!("Alert: your line lost an echo to {target}, {lost} of {sent} lost."),
    }
}

pub(crate) fn notices(alerts: &[Alert]) -> Vec<Notice> {
    grouped(alerts)
        .into_iter()
        .map(|(kind, group)| notice(kind, &group))
        .collect()
}

pub(crate) fn notice(kind: AlertKind, alerts: &[&Alert]) -> Notice {
    let count = alerts.len();
    let title = match (kind, count) {
        (AlertKind::NewPeer, 1) => "New peer".to_owned(),
        (AlertKind::NewPeer, _) => format!("{count} new peers"),
        (AlertKind::ListedPeer, 1) => "Listed peer joined".to_owned(),
        (AlertKind::ListedPeer, _) => format!("{count} listed peers joined"),
        (AlertKind::ListedRejoin, 1) => "Listed peer came back".to_owned(),
        (AlertKind::ListedRejoin, _) => format!("{count} listed peers came back"),
        (AlertKind::NewDevice, 1) => "New device".to_owned(),
        (AlertKind::NewDevice, _) => format!("{count} new devices"),
        (AlertKind::LineLoss, _) => "Your line is losing packets".to_owned(),
    };
    let lines: Vec<String> = match kind {
        AlertKind::LineLoss => alerts
            .last()
            .map(|latest| notice_line(latest))
            .into_iter()
            .collect(),
        AlertKind::NewPeer
        | AlertKind::ListedPeer
        | AlertKind::ListedRejoin
        | AlertKind::NewDevice => alerts.iter().map(|alert| notice_line(alert)).collect(),
    };
    let separator = if kind == AlertKind::NewPeer {
        ", "
    } else {
        "; "
    };
    Notice {
        title,
        body: lines.join(separator),
    }
}

fn list_noun(lists: &[String]) -> &'static str {
    if lists.len() == 1 { "list" } else { "lists" }
}

fn list_names(lists: &[String]) -> String {
    let names: Vec<String> = lists.iter().map(|list| shown(list)).collect();
    names.join(", ")
}

fn notice_line(alert: &Alert) -> String {
    match alert {
        Alert::NewPeer { address } => address.to_string(),
        Alert::ListedPeer { address, lists } => {
            format!("{address} ({})", list_names(lists))
        }
        Alert::ListedRejoin {
            address,
            lists,
            away,
        } => format!(
            "{address} ({}), away {}",
            list_names(lists),
            duration(*away)
        ),
        Alert::NewDevice {
            hardware,
            addresses,
            maker,
        } => {
            let mut line = DeviceChoice::Device(*hardware).to_string();
            if !addresses.is_empty() {
                line.push_str(" at ");
                line.push_str(&addresses_text(addresses));
            }
            if let Some(present_maker) = maker {
                line.push_str(", ");
                line.push_str(&shown(present_maker));
            }
            line
        }
        Alert::LineLoss {
            target, lost, sent, ..
        } => format!("An echo to {target} got no answer, {lost} of {sent} lost."),
    }
}

pub(crate) fn notice_refused(refusal: &Refusal) -> String {
    match refusal {
        Refusal::Off(Blocker::ThisApp) => "Windows isn't showing Sniffer's notifications, because you turned them off for Sniffer. Turn them on in Settings > System > Notifications.".to_owned(),
        Refusal::Off(Blocker::YourAccount) => "Windows isn't showing notifications for your account. Turn them on in Settings > System > Notifications.".to_owned(),
        Refusal::Off(Blocker::GroupPolicy) => "Windows isn't showing notifications, because a group policy on this PC turns them off.".to_owned(),
        Refusal::Off(Blocker::Manifest) => "Windows says Sniffer can't show notifications.".to_owned(),
        Refusal::Failed { step, why } => format!(
            "Windows wouldn't show the notification, {}: {}",
            step_text(*step),
            shown(&said(why))
        ),
    }
}

const fn step_text(step: Step) -> &'static str {
    match step {
        Step::Register => "saving Sniffer's name in the registry",
        Step::Notifier => "opening the notifier",
        Step::Setting => "reading the notification setting",
        Step::Toast => "building the notification",
        Step::Send => "sending it",
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::{Duration, SystemTime};

    use sniffer_engine::alerts::{Alert, AlertKind};
    use sniffer_engine::message::Message;

    use super::{alert, notice, notice_refused, notices};
    use sniffer_engine::toast::{Blocker, Notice, Refusal, Step};

    const PHONE: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 137, 31));
    const PHONE_HARDWARE: [u8; 6] = [0xB2, 0xE8, 0x59, 0x76, 0x0C, 0x90];

    #[test]
    fn words_each_alert_with_the_facts_it_carries() {
        let cases = [
            (
                Alert::NewPeer { address: PHONE },
                "Alert: new peer 192.168.137.31.",
            ),
            (
                Alert::ListedPeer {
                    address: PHONE,
                    lists: vec!["Avoid".to_owned(), "Friends".to_owned()],
                },
                "Alert: 192.168.137.31 joined, and is on your lists Avoid, Friends.",
            ),
            (
                Alert::ListedPeer {
                    address: PHONE,
                    lists: vec!["Avoid\nlist".to_owned()],
                },
                "Alert: 192.168.137.31 joined, and is on your list Avoid\\nlist.",
            ),
            (
                Alert::ListedRejoin {
                    address: PHONE,
                    lists: vec!["Friends".to_owned()],
                    away: Duration::from_micros(236_363_642),
                },
                "Alert: 192.168.137.31 came back after 3 minutes 56 seconds away, and is on your list Friends.",
            ),
            (
                Alert::NewDevice {
                    hardware: PHONE_HARDWARE,
                    addresses: vec![PHONE, IpAddr::V4(Ipv4Addr::new(192, 168, 137, 32))],
                    maker: Some("Sony Interactive Entertainment".to_owned()),
                },
                "Alert: new device B2:E8:59:76:0C:90 at 192.168.137.31, 192.168.137.32, made by Sony Interactive Entertainment.",
            ),
            (
                Alert::NewDevice {
                    hardware: PHONE_HARDWARE,
                    addresses: Vec::new(),
                    maker: None,
                },
                "Alert: new device B2:E8:59:76:0C:90 with no address yet.",
            ),
            (
                Alert::LineLoss {
                    target: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                    at: SystemTime::UNIX_EPOCH,
                    lost: 3,
                    sent: 6,
                },
                "Alert: your line lost an echo to 1.1.1.1, 3 of 6 lost.",
            ),
        ];
        for (given, wording) in cases {
            assert_eq!(alert(&given), wording);
        }
    }

    #[test]
    fn makes_one_notice_for_each_kind_of_alert_in_the_order_the_kinds_come() {
        let google = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
        let friend = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
        let lost = |sent, lost| Alert::LineLoss {
            target: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            at: SystemTime::UNIX_EPOCH,
            lost,
            sent,
        };
        let alerts = [
            lost(3, 1),
            Alert::NewPeer { address: google },
            Alert::ListedPeer {
                address: friend,
                lists: vec!["Avoid".to_owned()],
            },
            Alert::NewPeer { address: friend },
            lost(6, 3),
        ];
        assert_eq!(
            notices(&alerts),
            [
                Notice {
                    title: "2 new peers".to_owned(),
                    body: "8.8.8.8, 203.0.113.7".to_owned(),
                },
                Notice {
                    title: "Listed peer joined".to_owned(),
                    body: "203.0.113.7 (Avoid)".to_owned(),
                },
                Notice {
                    title: "Your line is losing packets".to_owned(),
                    body: "An echo to 1.1.1.1 got no answer, 3 of 6 lost.".to_owned(),
                },
            ]
        );
        assert_eq!(notices(&[]), []);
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
            notice(AlertKind::NewDevice, &[&first]),
            Notice {
                title: "New device".to_owned(),
                body: "B2:E8:59:76:0C:90 at 192.168.137.31, Apple, Inc.".to_owned(),
            }
        );
        assert_eq!(
            notice(AlertKind::NewDevice, &[&first, &second]),
            Notice {
                title: "2 new devices".to_owned(),
                body: "B2:E8:59:76:0C:90 at 192.168.137.31, Apple, Inc.; 28:6F:B9:01:02:03"
                    .to_owned(),
            }
        );
        let rejoined = Alert::ListedRejoin {
            address: PHONE,
            lists: vec!["Avoid".to_owned(), "Friends".to_owned()],
            away: Duration::from_secs(61),
        };
        assert_eq!(
            notice(AlertKind::ListedRejoin, &[&rejoined]),
            Notice {
                title: "Listed peer came back".to_owned(),
                body: "192.168.137.31 (Avoid, Friends), away 1 minute 1 second".to_owned(),
            }
        );
        assert_eq!(
            notice(AlertKind::ListedRejoin, &[&rejoined, &rejoined]).title,
            "2 listed peers came back"
        );
        let listed = Alert::ListedPeer {
            address: PHONE,
            lists: vec!["Avoid".to_owned(), "Friends".to_owned()],
        };
        assert_eq!(
            notice(AlertKind::ListedPeer, &[&listed, &listed]),
            Notice {
                title: "2 listed peers joined".to_owned(),
                body: "192.168.137.31 (Avoid, Friends); 192.168.137.31 (Avoid, Friends)".to_owned(),
            }
        );
    }

    #[test]
    fn says_why_a_notification_did_not_show_with_the_setting_that_fixes_it() {
        let cases = [
            (
                Refusal::Off(Blocker::ThisApp),
                "Windows isn't showing Sniffer's notifications, because you turned them off for Sniffer. Turn them on in Settings > System > Notifications.",
            ),
            (
                Refusal::Off(Blocker::YourAccount),
                "Windows isn't showing notifications for your account. Turn them on in Settings > System > Notifications.",
            ),
            (
                Refusal::Off(Blocker::GroupPolicy),
                "Windows isn't showing notifications, because a group policy on this PC turns them off.",
            ),
            (
                Refusal::Off(Blocker::Manifest),
                "Windows says Sniffer can't show notifications.",
            ),
            (
                Refusal::Failed {
                    step: Step::Send,
                    why: Message::new("Element\nnot found."),
                },
                "Windows wouldn't show the notification, sending it: Element\\nnot found.",
            ),
            (
                Refusal::Failed {
                    step: Step::Register,
                    why: Message::new("Access is denied."),
                },
                "Windows wouldn't show the notification, saving Sniffer's name in the registry: Access is denied.",
            ),
            (
                Refusal::Failed {
                    step: Step::Notifier,
                    why: Message::new("Class not registered"),
                },
                "Windows wouldn't show the notification, opening the notifier: Class not registered",
            ),
            (
                Refusal::Failed {
                    step: Step::Setting,
                    why: Message::new("Not found"),
                },
                "Windows wouldn't show the notification, reading the notification setting: Not found",
            ),
            (
                Refusal::Failed {
                    step: Step::Toast,
                    why: Message::new("Bad XML"),
                },
                "Windows wouldn't show the notification, building the notification: Bad XML",
            ),
        ];
        for (refusal, sentence) in cases {
            assert_eq!(notice_refused(&refusal), sentence);
        }
    }
}
