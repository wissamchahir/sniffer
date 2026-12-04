#[cfg(windows)]
mod windows;

#[cfg(windows)]
pub use windows::{show, show_opening};

#[cfg(any(windows, test))]
use std::collections::VecDeque;
use std::mem;
use std::sync::Mutex;

use crate::message::Message;

static ACTIVATED: Mutex<Vec<String>> = Mutex::new(Vec::new());

pub const APP_ID: &str = "rs.sniffer.Sniffer";
pub const APP_NAME: &str = "Sniffer";
#[cfg(any(windows, test))]
const KEPT_IN_NOTIFICATION_CENTER: usize = 20;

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

#[cfg(any(windows, test))]
struct Listening<T> {
    listeners: VecDeque<T>,
}

#[cfg(any(windows, test))]
impl<T> Listening<T> {
    const fn new() -> Self {
        Self {
            listeners: VecDeque::new(),
        }
    }

    fn keep(&mut self, listener: T) {
        if self.listeners.len() == KEPT_IN_NOTIFICATION_CENTER {
            self.listeners.pop_front();
        }
        self.listeners.push_back(listener);
    }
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
    use std::cell::RefCell;
    use std::rc::Rc;
    use std::sync::Mutex;

    use super::{Audio, KEPT_IN_NOTIFICATION_CENTER, Listening, Notice, activate, activated, xml};

    static CLICKING: Mutex<()> = Mutex::new(());

    struct Listener {
        tag: String,
        revoked: Rc<RefCell<Vec<String>>>,
    }

    impl Listener {
        fn click(&self) {
            activate(self.tag.clone());
        }
    }

    impl Drop for Listener {
        fn drop(&mut self) {
            self.revoked.borrow_mut().push(self.tag.clone());
        }
    }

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
        let _clicking = CLICKING.lock();
        activate("peer 8.8.8.8".to_owned());
        activate("devices".to_owned());
        assert_eq!(activated(), ["peer 8.8.8.8", "devices"]);
        assert_eq!(activated(), Vec::<String>::new());
    }

    #[test]
    fn listens_only_to_the_twenty_newest_notifications_and_each_still_opens_its_peer() {
        let _clicking = CLICKING.lock();
        let revoked = Rc::new(RefCell::new(Vec::new()));
        let mut listening = Listening::new();
        for peer in 1_u8..=25 {
            listening.keep(Listener {
                tag: format!("peer 203.0.113.{peer}"),
                revoked: Rc::clone(&revoked),
            });
        }
        assert_eq!(KEPT_IN_NOTIFICATION_CENTER, 20);
        assert_eq!(
            *revoked.borrow(),
            [
                "peer 203.0.113.1",
                "peer 203.0.113.2",
                "peer 203.0.113.3",
                "peer 203.0.113.4",
                "peer 203.0.113.5"
            ]
        );
        for listener in &listening.listeners {
            listener.click();
        }
        let opened: Vec<String> = (6_u8..=25)
            .map(|peer| format!("peer 203.0.113.{peer}"))
            .collect();
        assert_eq!(activated(), opened);
        assert_eq!(revoked.borrow().len(), 5);
    }
}
