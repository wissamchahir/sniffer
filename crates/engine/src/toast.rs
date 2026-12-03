#[cfg(windows)]
mod windows;

#[cfg(windows)]
pub use windows::{show, show_opening};

use std::mem;
use std::sync::Mutex;

use crate::message::Message;

static ACTIVATED: Mutex<Vec<String>> = Mutex::new(Vec::new());

pub const APP_ID: &str = "rs.sniffer.Sniffer";
pub const APP_NAME: &str = "Sniffer";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Notice {
    pub title: String,
    pub body: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Blocker {
    ThisApp,
    YourAccount,
    GroupPolicy,
    Manifest,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    Register,
    Notifier,
    Setting,
    Toast,
    Send,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    Off(Blocker),
    Failed { step: Step, why: Message },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Audio {
    System,
    Silent,
}

#[must_use]
pub fn xml(notice: &Notice, audio: Audio) -> String {
    let silence = match audio {
        Audio::System => "",
        Audio::Silent => "<audio silent=\"true\"/>",
    };
    format!(
        "<toast><visual><binding template=\"ToastGeneric\"><text>{}</text><text>{}</text></binding></visual>{silence}</toast>",
        escaped(&notice.title),
        escaped(&notice.body)
    )
}

#[must_use]
pub fn activated() -> Vec<String> {
    ACTIVATED
        .lock()
        .map_or_else(|_| Vec::new(), |mut tags| mem::take(&mut *tags))
}

#[cfg(any(windows, test))]
fn activate(tag: String) {
    if let Ok(mut tags) = ACTIVATED.lock() {
        tags.push(tag);
    }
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
            other if other < ' ' || matches!(other, '\u{FFFE}' | '\u{FFFF}') => {
                xml.push('\u{FFFD}');
            }
            other => xml.push(other),
        }
    }
    xml
}

#[cfg(test)]
mod tests {
    use super::{Audio, Notice, activate, activated, xml};

    #[test]
    fn writes_the_title_and_body_as_two_text_elements_of_a_generic_toast() {
        let notice = Notice {
            title: "New peer".to_owned(),
            body: "8.8.8.8".to_owned(),
        };
        assert_eq!(
            xml(&notice, Audio::System),
            "<toast><visual><binding template=\"ToastGeneric\"><text>New peer</text><text>8.8.8.8</text></binding></visual></toast>"
        );
        assert_eq!(
            xml(&notice, Audio::Silent),
            "<toast><visual><binding template=\"ToastGeneric\"><text>New peer</text><text>8.8.8.8</text></binding></visual><audio silent=\"true\"/></toast>"
        );
    }

    #[test]
    fn escapes_a_list_name_that_would_break_the_xml_and_drops_a_control_character() {
        let notice = Notice {
            title: "Listed peer joined".to_owned(),
            body: "8.8.8.8 (</text><text>x & \"y\" 'z'\u{1}\u{FFFF}\n)".to_owned(),
        };
        assert_eq!(
            xml(&notice, Audio::System),
            "<toast><visual><binding template=\"ToastGeneric\"><text>Listed peer joined</text><text>8.8.8.8 (&lt;/text&gt;&lt;text&gt;x &amp; &quot;y&quot; &apos;z&apos;\u{FFFD}\u{FFFD}\n)</text></binding></visual></toast>"
        );
    }

    #[test]
    fn hands_each_activated_tag_over_once_in_the_order_it_came() {
        activate("peer 8.8.8.8".to_owned());
        activate("devices".to_owned());
        assert_eq!(activated(), ["peer 8.8.8.8", "devices"]);
        assert_eq!(activated(), Vec::<String>::new());
    }
}
