#[cfg(windows)]
mod windows;

#[cfg(windows)]
pub(crate) use windows::show;

use sniffer_engine::VariantArray;
use sniffer_engine::alerts::{Alert, AlertKind};
use sniffer_engine::message::Message;

use crate::wording;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Notice {
    pub(crate) title: String,
    pub(crate) body: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Blocker {
    ThisApp,
    YourAccount,
    GroupPolicy,
    Manifest,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    Register,
    Notifier,
    Setting,
    Toast,
    Send,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    Off(Blocker),
    Failed { step: Step, why: Message },
}

pub(crate) fn notices(alerts: &[Alert]) -> Vec<Notice> {
    AlertKind::VARIANTS
        .iter()
        .filter_map(|&kind| {
            let group: Vec<&Alert> = alerts.iter().filter(|alert| alert.kind() == kind).collect();
            (!group.is_empty()).then(|| wording::notice(kind, &group))
        })
        .collect()
}

pub(crate) fn toast_xml(notice: &Notice) -> String {
    format!(
        "<toast><visual><binding template=\"ToastGeneric\"><text>{}</text><text>{}</text></binding></visual></toast>",
        escaped(&notice.title),
        escaped(&notice.body)
    )
}

fn escaped(text: &str) -> String {
    let mut xml = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '&' => xml.push_str("&amp;"),
            '<' => xml.push_str("&lt;"),
            '>' => xml.push_str("&gt;"),
            '"' => xml.push_str("&quot;"),
            '\'' => xml.push_str("&apos;"),
            '\t' | '\n' | '\r' => xml.push(character),
            character if character < ' ' || matches!(character, '\u{FFFE}' | '\u{FFFF}') => {
                xml.push('\u{FFFD}');
            }
            character => xml.push(character),
        }
    }
    xml
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::SystemTime;

    use sniffer_engine::alerts::Alert;

    use super::{Notice, notices, toast_xml};

    const GOOGLE: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    const FRIEND: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));

    fn lost(sent: u64, lost: u64) -> Alert {
        Alert::LineLoss {
            target: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            at: SystemTime::UNIX_EPOCH,
            lost,
            sent,
        }
    }

    #[test]
    fn makes_one_notice_for_each_kind_of_alert_in_the_order_the_kinds_come() {
        let alerts = [
            lost(3, 1),
            Alert::NewPeer { address: GOOGLE },
            Alert::ListedPeer {
                address: FRIEND,
                lists: vec!["Avoid".to_owned()],
            },
            Alert::NewPeer { address: FRIEND },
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
    fn writes_the_title_and_body_as_two_text_elements_of_a_generic_toast() {
        let notice = Notice {
            title: "New peer".to_owned(),
            body: "8.8.8.8".to_owned(),
        };
        assert_eq!(
            toast_xml(&notice),
            "<toast><visual><binding template=\"ToastGeneric\"><text>New peer</text><text>8.8.8.8</text></binding></visual></toast>"
        );
    }

    #[test]
    fn escapes_a_list_name_that_would_break_the_xml_and_drops_a_control_character() {
        let notice = Notice {
            title: "Listed peer joined".to_owned(),
            body: "8.8.8.8 (</text><text>x & \"y\" 'z'\u{1}\u{FFFF}\n)".to_owned(),
        };
        assert_eq!(
            toast_xml(&notice),
            "<toast><visual><binding template=\"ToastGeneric\"><text>Listed peer joined</text><text>8.8.8.8 (&lt;/text&gt;&lt;text&gt;x &amp; &quot;y&quot; &apos;z&apos;\u{FFFD}\u{FFFD}\n)</text></binding></visual></toast>"
        );
    }
}
