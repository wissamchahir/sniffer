#[cfg(test)]
mod tests;

use crate::choices::{Addresses, hex, unhex};
use crate::engine::{Control, News};
use crate::hover::Measure;
use crate::shell::Shell;
use crate::sidebar::Place;
use crate::tokens::{self, Tokens};
use crate::wording;
use gpui::{Anchor, App, Length, SharedString, WeakEntity, Window, div, prelude::*, px, relative};
use gpui_component::button::Button;
use gpui_component::notification::Notification;
use gpui_component::{ActiveTheme as _, WindowExt as _};
#[cfg(all(windows, not(test)))]
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use sniffer_engine::alerts::{Alert, AlertKind, AlertSettings, Delivery, Volume, grouped};
#[cfg(all(windows, not(test)))]
use sniffer_engine::badge::{self as taskbar, Badge, Colors};
use sniffer_engine::capture::Fault;
use sniffer_engine::setting::WindowWord;
#[cfg(all(windows, not(test)))]
use sniffer_engine::sound::play;
use sniffer_engine::storage::{ListName, SavedList};
use sniffer_engine::toast::{Blocker, Notice, Refusal};
#[cfg(all(windows, not(test)))]
use sniffer_engine::toast::{activated as toasts_activated, show_opening};
use std::collections::BTreeMap;
#[cfg(all(windows, not(test)))]
use std::ffi::c_void;
use std::mem;
use std::net::IpAddr;
#[cfg(all(windows, not(test)))]
use std::ptr;
use strum::VariantArray as _;

const PEER: &str = "peer ";
const LIST: &str = "list ";
const EVERYONE: &str = "everyone";
const DEVICES: &str = "devices";
const MOST_COUNTED: usize = 99;
const NOTIFICATION_SETTINGS: &str = "ms-settings:notifications";
const UNSEEN: &str = "unseen-";
const NONE: &str = "none";
const GROUPS_BETWEEN: char = '-';
const LIST_MARK: char = 'x';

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

#[derive(Clone, Debug, PartialEq, Eq)]
struct Unread {
    kind: AlertKind,
    places: Vec<Place>,
    count: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Unseen(Vec<Unread>);

impl Unseen {
    fn add(&mut self, alerts: &[Alert], looking_at: Option<&Place>) {
        for alert in alerts {
            let places = places(alert.kind(), lists(alert));
            if !looking_at.is_some_and(|place| places.contains(place)) {
                self.add_group(alert.kind(), places, 1);
            }
        }
    }

    fn add_group(&mut self, kind: AlertKind, places: Vec<Place>, count: usize) {
        match self
            .0
            .iter_mut()
            .find(|group| group.kind == kind && group.places == places)
        {
            Some(group) => group.count = group.count.saturating_add(count),
            None => self.0.push(Unread {
                kind,
                places,
                count,
            }),
        }
    }

    fn regroup(&mut self, moved: impl Fn(Place) -> Option<Place>) {
        for group in mem::take(&mut self.0) {
            let places: Vec<Place> = group.places.into_iter().filter_map(&moved).collect();
            if !places.is_empty() {
                self.add_group(group.kind, places, group.count);
            }
        }
    }

    pub(crate) fn rename(&mut self, from: &Place, to: &Place) {
        self.regroup(|place| Some(if place == *from { to.clone() } else { place }));
    }

    pub(crate) fn forget(&mut self, gone: &Place) {
        self.regroup(|place| (place != *gone).then_some(place));
    }

    pub(crate) fn saw(&mut self, place: &Place) {
        self.0.retain(|group| !group.places.contains(place));
    }

    pub(crate) fn is_marked(&self, place: &Place, settings: AlertSettings) -> bool {
        self.0.iter().any(|group| {
            settings.delivers(group.kind, Delivery::Mark) && group.places.contains(place)
        })
    }

    pub(crate) fn is_any_marked(&self, settings: AlertSettings) -> bool {
        self.0
            .iter()
            .any(|group| settings.delivers(group.kind, Delivery::Mark) && !group.places.is_empty())
    }

    pub(crate) fn count(&self, settings: AlertSettings) -> usize {
        self.0
            .iter()
            .filter(|group| settings.delivers(group.kind, Delivery::Badge))
            .fold(0, |count, group| count.saturating_add(group.count))
    }

    pub(crate) fn read(
        saved: &BTreeMap<WindowWord, WindowWord>,
        saved_lists: &[SavedList],
    ) -> Self {
        let mut unseen = Self::default();
        for &kind in AlertKind::VARIANTS {
            let name = unseen_name(kind);
            let Some((_, value)) = saved.iter().find(|(found, _)| found.text() == name) else {
                continue;
            };
            for group in value.text().split(GROUPS_BETWEEN) {
                let mut parts = group.split(LIST_MARK);
                let Some(count) = parts
                    .next()
                    .and_then(|counted| counted.parse::<usize>().ok())
                    .filter(|&counted| counted > 0)
                else {
                    continue;
                };
                let Some(names) = parts.map(unhex).collect::<Option<Vec<String>>>() else {
                    continue;
                };
                let kept: Vec<String> = names
                    .into_iter()
                    .filter(|list| {
                        saved_lists
                            .iter()
                            .any(|saved_list| saved_list.name.text() == list)
                    })
                    .collect();
                let places = places(kind, &kept);
                if !places.is_empty() {
                    unseen.add_group(kind, places, count);
                }
            }
        }
        unseen
    }

    pub(crate) fn words(&self) -> impl Iterator<Item = (String, String)> {
        AlertKind::VARIANTS.iter().map(|&kind| {
            let groups: Vec<String> = self
                .0
                .iter()
                .filter(|group| group.kind == kind)
                .map(|group| {
                    group
                        .places
                        .iter()
                        .filter_map(Place::list_name)
                        .map(hex)
                        .fold(group.count.to_string(), |mut word, list| {
                            word.push(LIST_MARK);
                            word.push_str(&list);
                            word
                        })
                })
                .collect();
            let value = if groups.is_empty() {
                NONE.to_owned()
            } else {
                groups.join(&GROUPS_BETWEEN.to_string())
            };
            (unseen_name(kind), value)
        })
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
    let mut named = group.iter().map(|alert| lists(alert));
    let first = named.next()?;
    first
        .iter()
        .find(|name| named.clone().all(|other| other.contains(name)))
        .map(|name| Place::List(SharedString::from(name.clone())))
}

fn lists(alert: &Alert) -> &[String] {
    match alert {
        Alert::ListedPeer { lists, .. } | Alert::ListedRejoin { lists, .. } => lists,
        Alert::NewPeer { .. } | Alert::NewDevice { .. } | Alert::LineLoss { .. } => &[],
    }
}

fn places(kind: AlertKind, lists: &[String]) -> Vec<Place> {
    match kind {
        AlertKind::NewPeer | AlertKind::LineLoss => vec![Place::Everyone],
        AlertKind::ListedPeer | AlertKind::ListedRejoin => lists
            .iter()
            .map(|name| Place::List(SharedString::from(name.clone())))
            .collect(),
        AlertKind::NewDevice => vec![Place::Devices],
    }
}

fn unseen_name(kind: AlertKind) -> String {
    format!("{UNSEEN}{}", kind.word())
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
            let sentence = sniffer_wording::notice_refused(&refusal);
            if !refusals.iter().any(|(said, _)| *said == sentence) {
                refusals.push((sentence, Answer::of_refusal(&refusal)));
            }
        }
        let shell = reach.shell.clone();
        window.push_notification(
            card(notice, reach.tokens, None).on_click(move |_, clicked_window, clicked_app| {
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
        window.push_notification(card(notice, reach.tokens, None).autohide(false), app);
    }
    if let Some(fault) = &news.failure {
        let notice = Notice {
            title: sniffer_wording::capture_stopped(fault),
            body: String::new(),
        };
        let answer = Answer::of_fault(fault);
        window.push_notification(
            answered(
                card(notice, reach.tokens, Some(answer)),
                answer,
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
        let refused = card(notice, reach.tokens, answer)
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
    window.push_notification(card(notice, tokens, None), app);
}

fn card(notice: Notice, tokens: Tokens, answer: Option<Answer>) -> Notification {
    Notification::new()
        .bg(tokens.background)
        .border_color(tokens.rule)
        .content(move |shown, window, app| {
            fit(shown, &notice, answer, window, app);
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

fn fit(
    shown: &mut Notification,
    notice: &Notice,
    answer: Option<Answer>,
    window: &Window,
    app: &App,
) {
    let rem = window.rem_size();
    let inherited = window.text_style();
    let text = Measure::plain(inherited.font(), px(tokens::TEXT_SIZE));
    let widest = [&notice.title, &notice.body]
        .into_iter()
        .map(|line| text.width(line, window))
        .fold(0.0, f32::max);
    let answered_width = answer.map_or(0.0, |given| {
        let label = Measure::plain(inherited.font(), inherited.font_size.to_pixels(rem));
        f32::from(rem)
            * 2.0f32.mul_add(
                tokens::ANSWER_PADDING_REMS,
                tokens::NOTICE_GAP_REMS + tokens::ANSWER_END_REMS,
            )
            + 2.0f32.mul_add(
                tokens::ANSWER_BORDER,
                label.width(wording::answer(given), window),
            )
    });
    let wanted = f32::from(rem).mul_add(
        2.0 * tokens::NOTICE_PADDING_REMS,
        2.0f32.mul_add(tokens::NOTICE_BORDER, widest + answered_width),
    );
    let settings = &app.theme().notification;
    let room = f32::from(window.viewport_size().width)
        - f32::from(settings.margins.left)
        - f32::from(settings.margins.right);
    let style = shown.style();
    style.size.width = Some(px(wanted.min(room).ceil()).into());
    style.max_size.width = Some(relative(1.0).into());
    match settings.placement {
        Anchor::TopRight | Anchor::BottomRight | Anchor::RightCenter => {
            style.margin.left = Some(Length::Auto);
        }
        Anchor::TopCenter | Anchor::BottomCenter => {
            style.margin.left = Some(Length::Auto);
            style.margin.right = Some(Length::Auto);
        }
        Anchor::TopLeft | Anchor::BottomLeft | Anchor::LeftCenter => {}
    }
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
