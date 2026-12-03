#[cfg(test)]
mod tests;

use crate::choices::Addresses;
use crate::engine::{Control, News};
use crate::shell::Shell;
use crate::sidebar::Place;
use crate::tokens::{self, Tokens};
use crate::wording;
use gpui::{App, SharedString, WeakEntity, Window, div, prelude::*, px};
use gpui_component::WindowExt as _;
use gpui_component::button::Button;
use gpui_component::notification::Notification;
#[cfg(all(windows, not(test)))]
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use sniffer_engine::alerts::{Alert, AlertKind, AlertSettings, Delivery, Volume, grouped};
#[cfg(all(windows, not(test)))]
use sniffer_engine::badge::{self as taskbar, Badge, Colors};
use sniffer_engine::capture::Fault;
#[cfg(all(windows, not(test)))]
use sniffer_engine::sound::play;
use sniffer_engine::storage::ListName;
use sniffer_engine::toast::{Blocker, Notice, Refusal};
#[cfg(all(windows, not(test)))]
use sniffer_engine::toast::{activated as toasts_activated, show_opening};
#[cfg(all(windows, not(test)))]
use std::ffi::c_void;
use std::net::IpAddr;
#[cfg(all(windows, not(test)))]
use std::ptr;

const PEER: &str = "peer ";
const LIST: &str = "list ";
const EVERYONE: &str = "everyone";
const DEVICES: &str = "devices";
const MOST_COUNTED: usize = 99;
const NOTIFICATION_SETTINGS: &str = "ms-settings:notifications";

struct Refused;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Answer {
    Retry,
    ChooseAdapter,
    OpenNotificationSettings,
}

impl Answer {
    fn of_fault(fault: &Fault) -> Self {
        match fault {
            Fault::Vanished | Fault::Unopened(_) | Fault::UnreadableLink(_) => Self::ChooseAdapter,
            Fault::Npcap(_) | Fault::Panicked(_) | Fault::PanickedUnsaid | Fault::EndedOnItsOwn => {
                Self::Retry
            }
        }
    }

    fn of_refusal(refusal: &Refusal) -> Option<Self> {
        match refusal {
            Refusal::Off(Blocker::ThisApp | Blocker::YourAccount) => {
                Some(Self::OpenNotificationSettings)
            }
            Refusal::Off(Blocker::GroupPolicy | Blocker::Manifest) | Refusal::Failed { .. } => None,
        }
    }

    fn give(self, shell: &WeakEntity<Shell>, window: &mut Window, app: &mut App) {
        match self {
            Self::Retry => {
                let _retried = shell.update(app, |opened, shell_context| {
                    opened.act(Control::Start, shell_context);
                });
            }
            Self::ChooseAdapter => {
                let _chosen = shell.update(app, |opened, shell_context| {
                    opened.open_picker(window, shell_context);
                });
            }
            Self::OpenNotificationSettings => app.open_url(NOTIFICATION_SETTINGS),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Opens {
    Peer(IpAddr),
    Place(Place),
}

impl Opens {
    fn of(kind: AlertKind, group: &[&Alert]) -> Self {
        match (kind, group) {
            (
                AlertKind::NewPeer | AlertKind::ListedPeer | AlertKind::ListedRejoin,
                [
                    Alert::NewPeer { address }
                    | Alert::ListedPeer { address, .. }
                    | Alert::ListedRejoin { address, .. },
                ],
            ) => Self::Peer(*address),
            (AlertKind::ListedPeer | AlertKind::ListedRejoin, _) => {
                Self::Place(shared_list(group).unwrap_or(Place::Everyone))
            }
            (AlertKind::NewDevice, _) => Self::Place(Place::Devices),
            (AlertKind::NewPeer | AlertKind::LineLoss, _) => Self::Place(Place::Everyone),
        }
    }

    fn word(&self) -> String {
        match self {
            Self::Peer(address) => format!("{PEER}{address}"),
            Self::Place(Place::List(name)) => format!("{LIST}{name}"),
            Self::Place(Place::Devices) => DEVICES.to_owned(),
            Self::Place(_) => EVERYONE.to_owned(),
        }
    }

    fn tag(&self, notice: &Notice) -> String {
        format!("{}\n{}\n{}", self.word(), notice.title, notice.body)
    }

    pub(crate) fn parse(tag: &str) -> Option<Self> {
        let word = tag.split('\n').next()?;
        if let Some(address) = word.strip_prefix(PEER) {
            return address.parse().ok().map(Self::Peer);
        }
        if let Some(name) = word.strip_prefix(LIST) {
            let list = ListName::parse(name).ok()?;
            return Some(Self::Place(Place::List(list.text().to_owned().into())));
        }
        match word {
            EVERYONE => Some(Self::Place(Place::Everyone)),
            DEVICES => Some(Self::Place(Place::Devices)),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Unseen(Vec<(AlertKind, Vec<Place>)>);

impl Unseen {
    fn add(&mut self, alerts: &[Alert], looking_at: Option<&Place>) {
        self.0.extend(alerts.iter().filter_map(|alert| {
            let places = places(alert);
            (!looking_at.is_some_and(|place| places.contains(place)))
                .then_some((alert.kind(), places))
        }));
    }

    pub(crate) fn saw(&mut self, place: &Place) {
        self.0.retain(|(_, places)| !places.contains(place));
    }

    pub(crate) fn is_marked(&self, place: &Place, settings: AlertSettings) -> bool {
        self.0.iter().any(|(kind, places)| {
            settings.delivers(*kind, Delivery::Mark) && places.contains(place)
        })
    }

    pub(crate) fn is_any_marked(&self, settings: AlertSettings) -> bool {
        self.0
            .iter()
            .any(|(kind, places)| settings.delivers(*kind, Delivery::Mark) && !places.is_empty())
    }

    pub(crate) fn count(&self, settings: AlertSettings) -> usize {
        self.0
            .iter()
            .filter(|(kind, _)| settings.delivers(*kind, Delivery::Badge))
            .count()
    }
}

pub(crate) struct Reach<'shell, System, Sound> {
    pub(crate) addresses: Addresses,
    pub(crate) tokens: Tokens,
    pub(crate) settings: AlertSettings,
    pub(crate) unseen: &'shell mut Unseen,
    pub(crate) looking_at: Option<&'shell Place>,
    pub(crate) shell: WeakEntity<Shell>,
    pub(crate) system: System,
    pub(crate) sound: Sound,
}

fn shared_list(group: &[&Alert]) -> Option<Place> {
    let mut lists = group.iter().map(|alert| match alert {
        Alert::ListedPeer { lists, .. } | Alert::ListedRejoin { lists, .. } => lists.as_slice(),
        Alert::NewPeer { .. } | Alert::NewDevice { .. } | Alert::LineLoss { .. } => &[],
    });
    let first = lists.next()?;
    first
        .iter()
        .find(|name| lists.clone().all(|other| other.contains(name)))
        .map(|name| Place::List(SharedString::from(name.clone())))
}

fn places(alert: &Alert) -> Vec<Place> {
    match alert {
        Alert::NewPeer { .. } | Alert::LineLoss { .. } => vec![Place::Everyone],
        Alert::ListedPeer { lists, .. } | Alert::ListedRejoin { lists, .. } => lists
            .iter()
            .map(|name| Place::List(SharedString::from(name.clone())))
            .collect(),
        Alert::NewDevice { .. } => vec![Place::Devices],
    }
}

pub(crate) fn badge(count: usize) -> Option<String> {
    match count {
        0 => None,
        1..=MOST_COUNTED => Some(count.to_string()),
        _ => Some(format!("{MOST_COUNTED}+")),
    }
}

pub(crate) fn raise<System, Sound>(
    news: &News,
    reach: &mut Reach<'_, System, Sound>,
    window: &mut Window,
    app: &mut App,
) where
    System: Fn(&Notice, &Opens, &App) -> Result<(), Refusal>,
    Sound: Fn(Volume),
{
    let is_away = !window.is_window_active();
    let looking_at = reach.looking_at.filter(|_| !is_away);
    reach.unseen.add(&news.alerts, looking_at);
    let mut refusals: Vec<(String, Option<Answer>)> = Vec::new();
    let mut is_heard = false;
    for (kind, group) in grouped(&news.alerts) {
        let notice = wording::notice(kind, &group, reach.addresses);
        let opens = Opens::of(kind, &group);
        is_heard |= reach.settings.delivers(kind, Delivery::Sound);
        if is_away
            && reach.settings.delivers(kind, Delivery::System)
            && let Err(refusal) = (reach.system)(&notice, &opens, app)
        {
            let sentence = wording::notice_refused(&refusal);
            if !refusals.iter().any(|(said, _)| *said == sentence) {
                refusals.push((sentence, Answer::of_refusal(&refusal)));
            }
        }
        let shell = reach.shell.clone();
        window.push_notification(
            card(notice, reach.tokens).on_click(move |_, clicked_window, clicked_app| {
                let _opened = shell.update(clicked_app, |opened, shell_context| {
                    opened.open(&opens, clicked_window, shell_context);
                });
            }),
            app,
        );
    }
    if is_heard {
        (reach.sound)(reach.settings.volume());
    }
    for warning in &news.arp_warnings {
        let notice = wording::arp_warning(warning, reach.addresses);
        window.push_notification(card(notice, reach.tokens).autohide(false), app);
    }
    if let Some(fault) = &news.failure {
        let notice = Notice {
            title: wording::capture_failed(fault),
            body: String::new(),
        };
        window.push_notification(
            answered(
                card(notice, reach.tokens),
                Answer::of_fault(fault),
                &reach.shell,
            ),
            app,
        );
    }
    for (sentence, answer) in refusals {
        let notice = Notice {
            title: sentence.clone(),
            body: String::new(),
        };
        let refused = card(notice, reach.tokens)
            .id1::<Refused>(sentence)
            .autohide(false);
        window.push_notification(
            match answer {
                Some(given) => answered(refused, given, &reach.shell),
                None => refused,
            },
            app,
        );
    }
}

fn answered(notification: Notification, answer: Answer, shell: &WeakEntity<Shell>) -> Notification {
    let answering = shell.clone();
    notification.action(move |_, _, notice_context| {
        let label = wording::answer(answer);
        let notice = notice_context.weak_entity();
        let giving = answering.clone();
        Button::new(label)
            .outline()
            .child(div().debug_selector(|| label.to_owned()).child(label))
            .on_click(move |_, clicked_window, clicked_app| {
                answer.give(&giving, clicked_window, clicked_app);
                let _dismissed = notice.update(clicked_app, |shown, shown_context| {
                    shown.dismiss(clicked_window, shown_context);
                });
            })
    })
}

pub(crate) fn say(sentence: &str, tokens: Tokens, window: &mut Window, app: &mut App) {
    let notice = Notice {
        title: sentence.to_owned(),
        body: String::new(),
    };
    window.push_notification(card(notice, tokens), app);
}

fn card(notice: Notice, tokens: Tokens) -> Notification {
    Notification::new()
        .bg(tokens.background)
        .border_color(tokens.rule)
        .content(move |_, _, _| {
            let title = notice.title.clone();
            let body = notice.body.clone();
            let title_selector = title.clone();
            let body_selector = body.clone();
            div()
                .flex()
                .flex_col()
                .gap(px(tokens::FACT_INSET))
                .text_size(px(tokens::TEXT_SIZE))
                .line_height(px(tokens::LINE_HEIGHT))
                .child(
                    div()
                        .debug_selector(|| title_selector)
                        .text_color(tokens.text)
                        .child(title),
                )
                .children((!body.is_empty()).then(|| {
                    div()
                        .debug_selector(|| body_selector)
                        .text_color(tokens.muted)
                        .child(body)
                }))
                .into_any_element()
        })
}

#[cfg(all(windows, not(test)))]
pub(crate) fn system(notice: &Notice, opens: &Opens, _: &App) -> Result<(), Refusal> {
    show_opening(notice, &opens.tag(notice))
}

#[cfg(any(not(windows), test))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "only the engine's toast code reports a refusal"
)]
pub(crate) fn system(notice: &Notice, opens: &Opens, app: &App) -> Result<(), Refusal> {
    app.show_system_notification(gpui::SystemNotification {
        tag: opens.tag(notice).into(),
        title: notice.title.clone().into(),
        body: notice.body.clone().into(),
        actions: Vec::new(),
    });
    Ok(())
}

#[cfg(all(windows, not(test)))]
pub(crate) fn sound(volume: Volume) {
    let _played = play(volume);
}

#[cfg(any(not(windows), test))]
pub(crate) fn sound(_: Volume) {}

#[cfg(all(windows, not(test)))]
pub(crate) fn activated() -> Vec<String> {
    toasts_activated()
}

#[cfg(any(not(windows), test))]
pub(crate) fn activated() -> Vec<String> {
    Vec::new()
}

#[cfg(all(windows, not(test)))]
pub(crate) fn show_badge(label: Option<&str>, description: &str, tokens: Tokens, window: &Window) {
    let Ok(handle) = HasWindowHandle::window_handle(window) else {
        return;
    };
    let RawWindowHandle::Win32(win32) = handle.as_raw() else {
        return;
    };
    let drawn = label.map(|text| Badge {
        label: text,
        description,
        colors: Colors {
            fill: tokens::rgb(tokens.solid),
            ink: tokens::rgb(tokens.on_solid),
        },
    });
    let hwnd = ptr::with_exposed_provenance_mut::<c_void>(win32.hwnd.get().cast_unsigned());
    let _shown = taskbar::show(hwnd, drawn.as_ref());
}

#[cfg(any(not(windows), test))]
pub(crate) fn show_badge(_: Option<&str>, _: &str, _: Tokens, _: &Window) {}
