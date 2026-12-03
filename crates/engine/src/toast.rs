#[cfg(windows)]
mod windows;

#[cfg(windows)]
pub use windows::show;

use crate::message::Message;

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

#[must_use]
pub fn xml(notice: &Notice) -> String {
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
    use super::{Notice, xml};

    #[test]
    fn writes_the_title_and_body_as_two_text_elements_of_a_generic_toast() {
        let notice = Notice {
            title: "New peer".to_owned(),
            body: "8.8.8.8".to_owned(),
        };
        assert_eq!(
            xml(&notice),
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
            xml(&notice),
            "<toast><visual><binding template=\"ToastGeneric\"><text>Listed peer joined</text><text>8.8.8.8 (&lt;/text&gt;&lt;text&gt;x &amp; &quot;y&quot; &apos;z&apos;\u{FFFD}\u{FFFD}\n)</text></binding></visual></toast>"
        );
    }
}
