use std::net::IpAddr;

use sniffer_engine::alerts::{Alert, AlertKind};
use sniffer_engine::devices::DeviceChoice;
use sniffer_engine::text;
use sniffer_engine::toast::{Blocker, Notice, Refusal, Step};

use crate::general::said;

#[must_use]
pub fn notice(kind: AlertKind, alerts: &[&Alert], address: &dyn Fn(IpAddr) -> String) -> Notice {
    let count = alerts.len();
    let title = match (kind, count) {
        (AlertKind::NewPeer, 1) => "New peer".to_owned(),
        (AlertKind::NewPeer, _) => format!("{} new peers", text::grouped(counted(count))),
        (AlertKind::ListedPeer, 1) => "Listed peer joined".to_owned(),
        (AlertKind::ListedPeer, _) => {
            format!("{} listed peers joined", text::grouped(counted(count)))
        }
        (AlertKind::ListedRejoin, 1) => "Listed peer came back".to_owned(),
        (AlertKind::ListedRejoin, _) => {
            format!("{} listed peers came back", text::grouped(counted(count)))
        }
        (AlertKind::NewDevice, 1) => "New device".to_owned(),
        (AlertKind::NewDevice, _) => format!("{} new devices", text::grouped(counted(count))),
        (AlertKind::LineLoss, _) => "Your line is losing packets".to_owned(),
    };
    let shown: Vec<&Alert> = match kind {
        AlertKind::LineLoss => alerts.last().copied().into_iter().collect(),
        AlertKind::NewPeer
        | AlertKind::ListedPeer
        | AlertKind::ListedRejoin
        | AlertKind::NewDevice => alerts.to_vec(),
    };
    let separator = if kind == AlertKind::NewPeer {
        ", "
    } else {
        "; "
    };
    let lines: Vec<String> = shown
        .into_iter()
        .map(|alert| notice_line(alert, address))
        .collect();
    Notice {
        title,
        body: lines.join(separator),
    }
}

#[must_use]
pub fn notice_refused(refusal: &Refusal) -> String {
    match refusal {
        Refusal::Off(Blocker::ThisApp) => "Windows isn\u{2019}t showing Sniffer\u{2019}s notifications, because you turned them off for Sniffer. Turn them on in Settings > System > Notifications.".to_owned(),
        Refusal::Off(Blocker::YourAccount) => "Windows isn\u{2019}t showing notifications for your account. Turn them on in Settings > System > Notifications.".to_owned(),
        Refusal::Off(Blocker::GroupPolicy) => "Windows isn\u{2019}t showing notifications, because a group policy on this PC turns them off.".to_owned(),
        Refusal::Off(Blocker::Manifest) => "Windows says Sniffer can\u{2019}t show notifications.".to_owned(),
        Refusal::Failed { step, why } => format!(
            "Windows wouldn\u{2019}t show the notification, {}: {}",
            step_text(*step),
            text::shown(&said(why))
        ),
    }
}

fn counted(count: usize) -> u64 {
    u64::try_from(count).unwrap_or(u64::MAX)
}

fn notice_line(alert: &Alert, address: &dyn Fn(IpAddr) -> String) -> String {
    match alert {
        Alert::NewPeer { address: peer } => address(*peer),
        Alert::ListedPeer {
            address: peer,
            lists,
        } => format!("{} ({})", address(*peer), list_names(lists)),
        Alert::ListedRejoin {
            address: peer,
            lists,
            away,
        } => format!(
            "{} ({}), away {}",
            address(*peer),
            list_names(lists),
            text::stay(*away)
        ),
        Alert::NewDevice {
            hardware,
            addresses,
            maker,
        } => {
            let place = if addresses.is_empty() {
                String::new()
            } else {
                let shown: Vec<String> = addresses.iter().map(|&held| address(held)).collect();
                format!(" at {}", shown.join(", "))
            };
            let mut parts = vec![format!("{}{place}", DeviceChoice::Device(*hardware))];
            parts.extend(maker.as_deref().map(text::shown));
            parts.join(", ")
        }
        Alert::LineLoss {
            target, lost, sent, ..
        } => format!(
            "An echo to {} got no answer, {} of {} lost.",
            address(*target),
            text::grouped(*lost),
            text::grouped(*sent)
        ),
    }
}

fn list_names(lists: &[String]) -> String {
    let names: Vec<String> = lists.iter().map(|list| text::shown(list)).collect();
    names.join(", ")
}

const fn step_text(step: Step) -> &'static str {
    match step {
        Step::Register => "saving Sniffer\u{2019}s name in the registry",
        Step::Notifier => "opening the notifier",
        Step::Setting => "reading the notification setting",
        Step::Toast => "building the notification",
        Step::Send => "sending it",
    }
}

#[cfg(test)]
mod tests;
