use sniffer_engine::alerts::{Alert, AlertKind, grouped, switch_word};
use sniffer_engine::devices::DeviceChoice;
use sniffer_engine::text;

use super::general::{
    JSON_OPTION, OFF_DEFAULT, ON_OR_OFF, ON_OR_OFF_TAKES, peer_addresses_text, shown,
};
use crate::command::{
    CommandOption, CommandText, LINE_LOSS_FLAG, LISTED_PEER_FLAG, LISTED_REJOIN_FLAG,
    NEW_DEVICE_FLAG, NEW_PEER_FLAG,
};
use sniffer_engine::toast::{Notice, Refusal};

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
        Alert::NewPeer { address } => format!("Alert: new peer {}.", text::address(*address)),
        Alert::ListedPeer { address, lists } => {
            let noun = list_noun(lists);
            format!(
                "Alert: {} joined, and is on your {noun} {}.",
                text::address(*address),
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
                "Alert: {} came back after {} away, and is on your {noun} {}.",
                text::address(*address),
                text::stay(*away),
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
                format!("at {}", peer_addresses_text(addresses))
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
    sniffer_wording::notice(kind, alerts, &text::address)
}

fn list_noun(lists: &[String]) -> &'static str {
    if lists.len() == 1 { "list" } else { "lists" }
}

fn list_names(lists: &[String]) -> String {
    let names: Vec<String> = lists.iter().map(|list| shown(list)).collect();
    names.join(", ")
}

pub(crate) fn notice_refused(refusal: &Refusal) -> String {
    sniffer_wording::notice_refused(refusal)
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::{Duration, SystemTime};

    use sniffer_engine::alerts::Alert;
    use sniffer_engine::toast::Notice;

    use super::{alert, notices};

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
                "Alert: 192.168.137.31 came back after 3 min 56 s away, and is on your list Friends.",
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
}
