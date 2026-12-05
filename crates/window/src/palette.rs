mod action;
mod question;

use crate::assets::Icon;
use crate::choices::{Addresses, Bar, Charts, Details, Resize, Sidebar};
use crate::clearing::Clear;
use crate::columns::Pin;
use crate::details::Fact;
use crate::engine::Control;
use crate::flags::{self, Flag};
use crate::keymap::{self, Keys};
use crate::lists::Arrange;
use crate::menu;
use crate::peers::Status;
use crate::settings::{self, Category};
use crate::shell::Shell;
use crate::sidebar::Place;
use crate::tokens::{self, Tokens};
use crate::trail::Way;
use crate::transfer::Format;
use crate::wording;
use gpui::{
    Action, AnyElement, App, Context, ElementId, Entity, FocusHandle, KeyBinding, Keystroke,
    Modifiers, MouseButton, Pixels, Point, Role, ScrollHandle, SharedString, Toggled, deferred,
    div, prelude::*, px,
};
use gpui_component::input::{Input, InputState};
use sniffer_engine::storage::ListName;
use std::net::IpAddr;
use strum::VariantArray as _;

pub(crate) use action::{
    FocusNext, FocusPrevious, ListFirst, ListLast, ListNext, ListPageDown, ListPageUp,
    ListPrevious, Press, Quit,
};
pub(crate) use question::{
    Choice, Item, One, Palette, Picked, Prompt, Row, Several, Shortcut, Shown, Text, matches,
};

#[cfg(test)]
mod tests;

const PANEL_WIDTH: f32 = 520.0;
const PANEL_TOP: f32 = 96.0;
const ROW_HEIGHT: f32 = 32.0;
const ITEM_ROW_HEIGHT: f32 = 44.0;
const CONTEXT: &str = "palette";
const FIELD_CONTEXT: &str = "palette > Input";
const PICKER_FIELD_CONTEXT: &str = "picker > Input";
const MOVING_CONTEXT: &str = "window && !recording";
const ROWS_SHOWN: u16 = 12;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum System {
    Mac,
    Windows,
}

impl System {
    pub(crate) const CURRENT: Self = if cfg!(target_os = "macos") {
        Self::Mac
    } else {
        Self::Windows
    };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, strum::VariantArray)]
pub(crate) enum Step {
    Next,
    Previous,
    PageDown,
    PageUp,
    First,
    Last,
}

impl Step {
    pub(crate) fn in_table(keystroke: &Keystroke, system: System) -> Option<Self> {
        let modifiers = Modifiers {
            function: false,
            ..keystroke.modifiers
        };
        let is_bare = !modifiers.modified();
        let is_secondary = match system {
            System::Mac => modifiers.platform,
            System::Windows => modifiers.control,
        };
        let is_bare_or_secondary =
            is_bare || (is_secondary && modifiers.number_of_modifiers() == 1);
        match keystroke.key.as_str() {
            "down" if is_bare => Some(Self::Next),
            "up" if is_bare => Some(Self::Previous),
            "pagedown" if is_bare => Some(Self::PageDown),
            "pageup" if is_bare => Some(Self::PageUp),
            "home" if is_bare_or_secondary => Some(Self::First),
            "end" if is_bare_or_secondary => Some(Self::Last),
            _ => None,
        }
    }

    pub(crate) fn keys(self, system: System) -> &'static [&'static str] {
        match (self, system) {
            (Self::Next, _) => &["down", "tab"],
            (Self::Previous, _) => &["up", "shift-tab"],
            (Self::PageDown, _) => &["alt-down"],
            (Self::PageUp, _) => &["alt-up"],
            (Self::First, System::Mac) => &["cmd-up"],
            (Self::First, System::Windows) => &["ctrl-up"],
            (Self::Last, System::Mac) => &["cmd-down"],
            (Self::Last, System::Windows) => &["ctrl-down"],
        }
    }

    pub(crate) fn bindings() -> Vec<KeyBinding> {
        Self::VARIANTS
            .iter()
            .flat_map(|step| {
                step.keys(System::CURRENT).iter().flat_map(|keys| {
                    let menu = (!keys.ends_with("tab")).then_some(menu::CONTEXT);
                    [FIELD_CONTEXT, PICKER_FIELD_CONTEXT]
                        .into_iter()
                        .chain(menu)
                        .map(|context| step.binding(keys, context))
                })
            })
            .collect()
    }

    pub(crate) const CONTEXTS: [&'static str; 3] =
        [FIELD_CONTEXT, PICKER_FIELD_CONTEXT, menu::CONTEXT];

    pub(crate) fn action(self) -> Box<dyn Action> {
        match self {
            Self::Next => Box::new(ListNext),
            Self::Previous => Box::new(ListPrevious),
            Self::PageDown => Box::new(ListPageDown),
            Self::PageUp => Box::new(ListPageUp),
            Self::First => Box::new(ListFirst),
            Self::Last => Box::new(ListLast),
        }
    }

    pub(crate) fn focus_bindings() -> [KeyBinding; 2] {
        let context = Some(MOVING_CONTEXT);
        [
            KeyBinding::new("tab", FocusNext, context),
            KeyBinding::new("shift-tab", FocusPrevious, context),
        ]
    }

    fn binding(self, keys: &'static str, field: &'static str) -> KeyBinding {
        let context = Some(field);
        match self {
            Self::Next => KeyBinding::new(keys, ListNext, context),
            Self::Previous => KeyBinding::new(keys, ListPrevious, context),
            Self::PageDown => KeyBinding::new(keys, ListPageDown, context),
            Self::PageUp => KeyBinding::new(keys, ListPageUp, context),
            Self::First => KeyBinding::new(keys, ListFirst, context),
            Self::Last => KeyBinding::new(keys, ListLast, context),
        }
    }

    pub(crate) fn moved(self, chosen: usize, count: usize, page: usize) -> usize {
        let last = count.saturating_sub(1);
        match self {
            Self::Next => chosen.saturating_add(1).min(last),
            Self::Previous => chosen.saturating_sub(1),
            Self::PageDown => chosen.saturating_add(page).min(last),
            Self::PageUp => chosen.saturating_sub(page),
            Self::First => 0,
            Self::Last => last,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Command {
    Palette,
    Capture(Control),
    Find,
    Filter,
    ClearFilters,
    Clear(Clear),
    Columns,
    Copy,
    DismissNotice,
    Source,
    Import,
    Export,
    ExportTable(Format),
    NewList,
    AddToList,
    Show(Place),
    Category(Category),
    Sidebar(Sidebar),
    Details(Details),
    Charts(Charts),
    Addresses(Addresses),
    Setting(settings::Next),
    Zoom,
    TextSize(Resize),
    Navigate(Way),
    SwitchAppearance,
    ChangeColorway,
    OpenFirstRun,
    CheckCaptureSetup,
    RevealTitleBar,
    Peer(Person),
    GoTo,
    GoToPage(PageNumber),
    CopyVersion,
    CopyDebug,
    ChangeShortcut,
    Row(menu::Choice),
    RowMenu,
    Arrange(ListName, Arrange),
    Pin(Pin),
    CopyFact(Fact),
    Undo,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, strum::VariantArray)]
pub(crate) enum PageNumber {
    One,
    Two,
    Three,
    Four,
    Five,
    Six,
    Seven,
    Eight,
    Nine,
}

impl PageNumber {
    pub(crate) fn number(self) -> u8 {
        match self {
            Self::One => 1,
            Self::Two => 2,
            Self::Three => 3,
            Self::Four => 4,
            Self::Five => 5,
            Self::Six => 6,
            Self::Seven => 7,
            Self::Eight => 8,
            Self::Nine => 9,
        }
    }

    pub(crate) fn place(self, lists: impl IntoIterator<Item = Place>) -> Option<Place> {
        Place::in_order(lists).nth(usize::from(self.number().saturating_sub(1)))
    }

    pub(crate) fn keys(self) -> (&'static [&'static str], &'static [&'static str]) {
        match self {
            Self::One => (&["cmd-1"], &["ctrl-1"]),
            Self::Two => (&["cmd-2"], &["ctrl-2"]),
            Self::Three => (&["cmd-3"], &["ctrl-3"]),
            Self::Four => (&["cmd-4"], &["ctrl-4"]),
            Self::Five => (&["cmd-5"], &["ctrl-5"]),
            Self::Six => (&["cmd-6"], &["ctrl-6"]),
            Self::Seven => (&["cmd-7"], &["ctrl-7"]),
            Self::Eight => (&["cmd-8"], &["ctrl-8"]),
            Self::Nine => (&["cmd-9"], &["ctrl-9"]),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Scope {
    Everything,
    GoTo,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Fit {
    Exact,
    Start,
    WordStart,
    Inside,
    Across,
}

impl Fit {
    pub(crate) fn of(fields: &[String], typed: &str) -> Option<Self> {
        let words: Vec<String> = typed.split_whitespace().map(str::to_lowercase).collect();
        let lowered: Vec<String> = fields.iter().map(|field| field.to_lowercase()).collect();
        let joined = lowered.join(" ");
        if !words.iter().all(|word| joined.contains(word.as_str())) {
            return None;
        }
        let wanted = words.join(" ");
        Some(
            lowered
                .iter()
                .map(|field| Self::within(field, &wanted, &words))
                .min()
                .unwrap_or(Self::Across),
        )
    }

    fn within(field: &str, wanted: &str, words: &[String]) -> Self {
        let starts_a_word = |word: &String| {
            field
                .split(|letter: char| !letter.is_alphanumeric())
                .any(|part| part.starts_with(word.as_str()))
        };
        if field == wanted {
            Self::Exact
        } else if field.starts_with(wanted) {
            Self::Start
        } else if words.iter().all(starts_a_word) {
            Self::WordStart
        } else if words.iter().all(|word| field.contains(word.as_str())) {
            Self::Inside
        } else {
            Self::Across
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Group {
    Commands,
    Settings,
    Pages,
    Lists,
    Peers,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Presence {
    Here(Status),
    NotHere,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Person {
    pub(crate) address: IpAddr,
    pub(crate) shown: SharedString,
    pub(crate) label: Option<SharedString>,
    pub(crate) note: Option<SharedString>,
    pub(crate) presence: Presence,
    pub(crate) flag: Option<Flag>,
}

impl Person {
    pub(crate) fn title(&self) -> SharedString {
        self.label.clone().unwrap_or_else(|| self.shown.clone())
    }

    fn subtitle(&self) -> Option<SharedString> {
        self.label.as_ref().map(|_| self.shown.clone())
    }

    pub(crate) fn searched(&self) -> Vec<String> {
        [Some(self.address.to_string())]
            .into_iter()
            .chain([&self.label, &self.note].map(|text| text.as_ref().map(ToString::to_string)))
            .flatten()
            .collect()
    }
}

pub(crate) struct Offered<'shell> {
    pub(crate) controls: &'shell [Control],
    pub(crate) has_selection: bool,
    pub(crate) has_filters: bool,
    pub(crate) clears: &'shell [Clear],
    pub(crate) sidebar: Sidebar,
    pub(crate) bar: Bar,
    pub(crate) details: Details,
    pub(crate) charts: Charts,
    pub(crate) addresses: Addresses,
    pub(crate) lists: Vec<Place>,
    pub(crate) settings: Vec<settings::Next>,
    pub(crate) ways: Vec<Way>,
    pub(crate) people: Vec<Person>,
    pub(crate) row: Vec<menu::Choice>,
    pub(crate) arranging: Vec<(ListName, Arrange)>,
    pub(crate) pins: Vec<Pin>,
    pub(crate) facts: Vec<Fact>,
}

impl Command {
    pub(crate) fn group(&self) -> Group {
        match self {
            Self::Setting(_) | Self::Category(_) => Group::Settings,
            Self::Show(Place::AllSaved | Place::List(_)) => Group::Lists,
            Self::Show(_) => Group::Pages,
            Self::Peer(_) => Group::Peers,
            Self::Palette
            | Self::Capture(_)
            | Self::Find
            | Self::Filter
            | Self::ClearFilters
            | Self::Clear(_)
            | Self::Columns
            | Self::Copy
            | Self::DismissNotice
            | Self::Source
            | Self::Import
            | Self::Export
            | Self::ExportTable(_)
            | Self::NewList
            | Self::AddToList
            | Self::Sidebar(_)
            | Self::Details(_)
            | Self::Charts(_)
            | Self::Addresses(_)
            | Self::Zoom
            | Self::TextSize(_)
            | Self::Navigate(_)
            | Self::SwitchAppearance
            | Self::ChangeColorway
            | Self::OpenFirstRun
            | Self::CheckCaptureSetup
            | Self::RevealTitleBar
            | Self::GoTo
            | Self::GoToPage(_)
            | Self::CopyVersion
            | Self::CopyDebug
            | Self::ChangeShortcut
            | Self::Row(_)
            | Self::RowMenu
            | Self::Arrange(..)
            | Self::Pin(_)
            | Self::CopyFact(_)
            | Self::Undo => Group::Commands,
        }
    }

    pub(crate) fn asks(&self) -> bool {
        matches!(
            self,
            Self::NewList
                | Self::ChangeShortcut
                | Self::GoTo
                | Self::AddToList
                | Self::ExportTable(_)
                | Self::ChangeColorway
                | Self::Arrange(_, Arrange::Rename)
                | Self::Setting(settings::Next {
                    change: settings::Change::ChooseFont(_)
                        | settings::Change::ChooseDates
                        | settings::Change::ChooseNumbers,
                    ..
                })
        )
    }

    pub(crate) fn keys(&self) -> Option<Keys> {
        match self {
            Self::Palette => Some(Keys::Palette),
            Self::Capture(Control::Start | Control::Stop) => Some(Keys::Capture),
            Self::Capture(Control::Pause | Control::Resume) => Some(Keys::Pause),
            Self::Find => Some(Keys::Find),
            Self::Filter => Some(Keys::Filter),
            Self::ClearFilters => Some(Keys::ClearFilters),
            Self::Clear(Clear::Left) => Some(Keys::ClearLeft),
            Self::Clear(Clear::Table) => Some(Keys::ClearTable),
            Self::Columns => Some(Keys::Columns),
            Self::Copy | Self::Row(menu::Choice::Copy) => Some(Keys::Copy),
            Self::DismissNotice => Some(Keys::Dismiss),
            Self::Source => Some(Keys::Source),
            Self::Import => Some(Keys::Import),
            Self::Export => Some(Keys::Export),
            Self::ExportTable(Format::Csv) => Some(Keys::ExportCsv),
            Self::ExportTable(Format::Json) => Some(Keys::ExportJson),
            Self::NewList => Some(Keys::NewList),
            Self::AddToList | Self::Row(menu::Choice::AddToList) => Some(Keys::AddToList),
            Self::Row(menu::Choice::CopyRow) => Some(Keys::CopyRow),
            Self::Row(menu::Choice::Label) => Some(Keys::Label),
            Self::Row(menu::Choice::Hide) => Some(Keys::Hide),
            Self::RowMenu => Some(Keys::RowMenu),
            Self::Sidebar(_) => Some(Keys::Sidebar),
            Self::Details(_) => Some(Keys::Details),
            Self::Charts(_) => Some(Keys::Charts),
            Self::Addresses(_) => Some(Keys::Addresses),
            Self::Zoom => Some(Keys::Zoom),
            Self::TextSize(Resize::Increase) => Some(Keys::Larger),
            Self::TextSize(Resize::Decrease) => Some(Keys::Smaller),
            Self::TextSize(Resize::Reset) => Some(Keys::ResetText),
            Self::Navigate(Way::Back) => Some(Keys::Back),
            Self::Navigate(Way::Forward) => Some(Keys::Forward),
            Self::Show(Place::Settings) => Some(Keys::Settings),
            Self::Category(category) => Some(Keys::Category(*category)),
            Self::SwitchAppearance => Some(Keys::SwitchAppearance),
            Self::ChangeColorway => Some(Keys::ChangeColorway),
            Self::OpenFirstRun => Some(Keys::OpenFirstRun),
            Self::CheckCaptureSetup => Some(Keys::CheckCaptureSetup),
            Self::RevealTitleBar => Some(Keys::Reveal),
            Self::GoTo => Some(Keys::GoTo),
            Self::GoToPage(page) => Some(Keys::Page(*page)),
            Self::Undo => Some(Keys::Undo),
            Self::CopyVersion => Some(Keys::CopyVersion),
            Self::CopyDebug => Some(Keys::CopyDebug),
            Self::Show(_)
            | Self::ChangeShortcut
            | Self::Setting(_)
            | Self::Peer(_)
            | Self::Row(menu::Choice::ShowOnly(..) | menu::Choice::HideNetwork(_))
            | Self::Arrange(..)
            | Self::Pin(_)
            | Self::CopyFact(_) => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Hint {
    Return,
    SecondaryReturn,
    Escape,
    Delete,
}

impl Hint {
    pub(crate) fn shown(self, system: System) -> &'static str {
        match (self, system) {
            (Self::Return, System::Mac) => "\u{21A9}",
            (Self::Return, System::Windows) => "Enter",
            (Self::SecondaryReturn, System::Mac) => "\u{2318}\u{21A9}",
            (Self::SecondaryReturn, System::Windows) => "Ctrl+Enter",
            (Self::Escape, _) => "Esc",
            (Self::Delete, System::Mac) => "\u{232B}",
            (Self::Delete, System::Windows) => "Delete",
        }
    }
}

struct Drawn {
    title: SharedString,
    subtitle: Option<SharedString>,
    hint: SharedString,
    tick: Option<bool>,
    opens_step: bool,
    flag: Option<Flag>,
    selector: String,
    hint_selector: String,
}

pub(crate) fn placeholder(shown: &Shown) -> SharedString {
    match shown {
        Shown::Commands(Scope::Everything) => wording::SEARCH_COMMANDS.into(),
        Shown::Commands(Scope::GoTo) => wording::SEARCH_PLACES.into(),
        Shown::Text(_) | Shown::One(_) | Shown::Several(_) | Shown::Shortcut(_) => shown
            .prompt()
            .map_or_else(SharedString::default, |asked| asked.placeholder.clone()),
    }
}

pub(crate) fn spot(width: f32) -> Point<Pixels> {
    Point::new(px((width - PANEL_WIDTH) / 2.0), px(PANEL_TOP))
}

pub(crate) fn page() -> usize {
    usize::from(ROWS_SHOWN)
}

fn rows_height() -> f32 {
    ROW_HEIGHT * f32::from(ROWS_SHOWN)
}

pub(crate) fn commands(offered: &Offered<'_>, scope: Scope, query: &str) -> Vec<Command> {
    let places = Place::in_order(offered.lists.iter().cloned());
    let people = offered.people.iter().cloned().map(Command::Peer);
    if scope == Scope::GoTo {
        return ranked(places.map(Command::Show).chain(people), query);
    }
    let listed = offered
        .controls
        .iter()
        .copied()
        .map(Command::Capture)
        .chain([Command::GoTo, Command::Find, Command::Filter])
        .chain(offered.has_filters.then_some(Command::ClearFilters))
        .chain(offered.clears.iter().copied().map(Command::Clear))
        .chain([
            Command::Columns,
            Command::Sidebar(offered.sidebar.other()),
            Command::Details(offered.details.other()),
            Command::Charts(offered.charts.other()),
            Command::Addresses(offered.addresses.other()),
            Command::Zoom,
            Command::TextSize(Resize::Increase),
            Command::TextSize(Resize::Decrease),
            Command::TextSize(Resize::Reset),
        ])
        .chain(offered.pins.iter().copied().map(Command::Pin))
        .chain([Command::SwitchAppearance, Command::ChangeColorway])
        .chain(offered.settings.iter().cloned().map(Command::Setting))
        .chain(offered.ways.iter().copied().map(Command::Navigate))
        .chain(
            offered
                .has_selection
                .then_some([Command::Copy, Command::AddToList, Command::RowMenu])
                .into_iter()
                .flatten(),
        )
        .chain(
            offered
                .row
                .iter()
                .filter(|chosen| !matches!(chosen, menu::Choice::Copy | menu::Choice::AddToList))
                .cloned()
                .map(Command::Row),
        )
        .chain(offered.facts.iter().copied().map(Command::CopyFact))
        .chain([
            Command::DismissNotice,
            Command::Source,
            Command::Import,
            Command::Export,
            Command::ExportTable(Format::Csv),
            Command::ExportTable(Format::Json),
            Command::NewList,
            Command::Undo,
        ])
        .chain(
            offered
                .arranging
                .iter()
                .cloned()
                .map(|(list, arrange)| Command::Arrange(list, arrange)),
        )
        .chain(places.map(Command::Show))
        .chain(PageNumber::VARIANTS.iter().copied().map(Command::GoToPage))
        .chain(Category::VARIANTS.iter().copied().map(Command::Category))
        .chain([Command::OpenFirstRun, Command::CheckCaptureSetup])
        .chain((offered.bar != Bar::Always).then_some(Command::RevealTitleBar))
        .chain([
            Command::ChangeShortcut,
            Command::CopyVersion,
            Command::CopyDebug,
        ])
        .chain(people.filter(|_| !query.trim().is_empty()));
    ranked(listed, query)
}

fn ranked(listed: impl Iterator<Item = Command>, query: &str) -> Vec<Command> {
    let fitted: Vec<(Command, Fit)> = listed
        .filter_map(|command| {
            let fit = Fit::of(&wording::searched(&command), query)?;
            Some((command, fit))
        })
        .collect();
    if query.trim().is_empty() {
        return fitted.into_iter().map(|(command, _)| command).collect();
    }
    let mut groups: Vec<(Group, Fit)> = Vec::new();
    for (command, fit) in &fitted {
        let group = command.group();
        match groups.iter_mut().find(|(known, _)| *known == group) {
            Some((_, best)) => *best = (*best).min(*fit),
            None => groups.push((group, *fit)),
        }
    }
    let standing = |command: &Command, fit: Fit| {
        let group = command.group();
        groups
            .iter()
            .enumerate()
            .find(|(_, (known, _))| *known == group)
            .map(|(place, (_, best))| (*best, place, fit))
    };
    let mut sorted = fitted;
    sorted.sort_by_key(|(command, fit)| standing(command, *fit));
    sorted.into_iter().map(|(command, _)| command).collect()
}

pub(crate) fn is_confirm(keystroke: &Keystroke, system: System) -> bool {
    let modifiers = Modifiers {
        function: false,
        ..keystroke.modifiers
    };
    let is_secondary = match system {
        System::Mac => modifiers.platform,
        System::Windows => modifiers.control,
    };
    keystroke.key == "enter" && is_secondary && modifiers.number_of_modifiers() == 1
}

pub(crate) fn hints(palette: &Palette) -> [(Hint, SharedString); 2] {
    let leave = SharedString::from(if palette.is_first() {
        wording::CLOSE
    } else {
        wording::BACK
    });
    match palette.shown() {
        Shown::Commands(_) => [
            (Hint::Return, wording::RUN.into()),
            (Hint::SecondaryReturn, wording::CHANGE_SHORTCUT.into()),
        ],
        Shown::Text(text) => [(Hint::Return, text.confirm.clone()), (Hint::Escape, leave)],
        Shown::One(_) => [
            (Hint::Return, wording::CHOOSE.into()),
            (Hint::Escape, leave),
        ],
        Shown::Several(several) => [
            (Hint::Return, wording::TICK.into()),
            (Hint::SecondaryReturn, several.confirm.clone()),
        ],
        Shown::Shortcut(_) => [
            (Hint::Delete, wording::REMOVE.into()),
            (Hint::Escape, leave),
        ],
    }
}

fn drawn(row: &Row, shown: &Shown, app: &App) -> Drawn {
    let plain = |title: SharedString| Drawn {
        selector: format!("Row {title}"),
        hint_selector: String::new(),
        title,
        subtitle: None,
        hint: SharedString::default(),
        tick: None,
        opens_step: false,
        flag: None,
    };
    match (row, shown) {
        (Row::Command(Command::Peer(person)), _) => {
            let title = person.title();
            let hint = wording::presence(person.presence);
            Drawn {
                selector: format!("Peer {title}"),
                hint_selector: format!("Presence {title} {hint}"),
                title,
                subtitle: person.subtitle(),
                hint: hint.into(),
                tick: None,
                opens_step: false,
                flag: person.flag,
            }
        }
        (Row::Command(command), _) => {
            let name = wording::command(command);
            let title = if command.asks() {
                wording::asking(&name)
            } else {
                name
            };
            let hint = command
                .keys()
                .and_then(|keys| keys.shown(app))
                .unwrap_or_default();
            Drawn {
                selector: format!("Command {title}"),
                hint_selector: format!("Keys {title} {hint}"),
                title: title.into(),
                subtitle: None,
                hint: hint.into(),
                tick: None,
                opens_step: command.asks(),
                flag: None,
            }
        }
        (Row::Confirm, Shown::Several(several)) => {
            let title = several.confirm.clone();
            let hint = wording::ticked(several.ticked_count());
            Drawn {
                selector: format!("Confirm {title}"),
                hint_selector: format!("{title} {hint}"),
                title,
                subtitle: None,
                hint: hint.into(),
                tick: None,
                opens_step: false,
                flag: None,
            }
        }
        (Row::Confirm, Shown::Text(text)) => Drawn {
            selector: format!("Confirm {}", text.confirm),
            ..plain(text.confirm.clone())
        },
        (Row::Item(place), Shown::One(one)) => one.items.get(*place).map_or_else(
            || plain(SharedString::default()),
            |item| Drawn {
                subtitle: item.subtitle.clone(),
                ..plain(item.title.clone())
            },
        ),
        (Row::Item(place), Shown::Several(several)) => several.items.get(*place).map_or_else(
            || plain(SharedString::default()),
            |tickable| Drawn {
                subtitle: tickable.item.subtitle.clone(),
                tick: Some(tickable.is_ticked),
                ..plain(tickable.item.title.clone())
            },
        ),
        (Row::Offer(typed), Shown::Several(several)) => plain(
            several
                .offer
                .map_or_else(String::new, |offer| offer(typed))
                .into(),
        ),
        (Row::Key, Shown::Shortcut(shortcut)) => {
            let title = shortcut
                .keys
                .shown(app)
                .unwrap_or_else(|| wording::NO_SHORTCUT.to_owned());
            let source = wording::source(keymap::keymap(app).source(shortcut.keys));
            Drawn {
                selector: format!("Key {title}"),
                subtitle: Some(source.into()),
                ..plain(title.into())
            }
        }
        (Row::Confirm | Row::Item(_) | Row::Offer(_) | Row::Key, _) => {
            plain(SharedString::default())
        }
    }
}

fn row(
    (row, order): (&Row, u64),
    drawn: Drawn,
    is_on: bool,
    (tokens, scale): (Tokens, f32),
    context: &Context<'_, Shell>,
) -> AnyElement {
    let icon_side = tokens::icon_side(scale);
    let quiet = if is_on { tokens.on_solid } else { tokens.muted };
    let ink = if is_on { tokens.on_solid } else { tokens.text };
    let height = if drawn.subtitle.is_some() {
        ITEM_ROW_HEIGHT
    } else {
        ROW_HEIGHT
    };
    let picked = row.clone();
    let title = drawn.title.clone();
    let selector = drawn.selector;
    let hint_selector = drawn.hint_selector;
    div()
        .id(ElementId::NamedInteger("palette-row".into(), order))
        .debug_selector(|| selector)
        .role(if drawn.tick.is_some() {
            Role::MenuItemCheckBox
        } else {
            Role::MenuItem
        })
        .aria_label(drawn.title.clone())
        .aria_selected(is_on)
        .when_some(drawn.tick, |line, is_ticked| {
            line.aria_toggled(if is_ticked {
                Toggled::True
            } else {
                Toggled::False
            })
        })
        .flex()
        .flex_none()
        .items_center()
        .gap(px(tokens::GAP))
        .h(px(height))
        .px(px(tokens::HEADER_INSET))
        .cursor_pointer()
        .when(is_on, |line| {
            line.bg(tokens.solid).text_color(tokens.on_solid)
        })
        .when(!is_on, |line| {
            line.hover(move |style| style.bg(tokens.hover))
        })
        .when_some(drawn.tick, |line, is_ticked| {
            let (icon, mark) = if is_ticked {
                (Icon::Checked, format!("Ticked {title}"))
            } else {
                (Icon::Unchecked, format!("Unticked {title}"))
            };
            line.child(
                div()
                    .debug_selector(|| mark)
                    .flex_none()
                    .child(icon.draw(ink, icon_side)),
            )
        })
        .when_some(drawn.flag, |line, flag| {
            let flag_selector = format!("Flag {title} {}", flag.code());
            line.child(
                div()
                    .debug_selector(|| flag_selector)
                    .flex_none()
                    .child(flags::mark(Some(flag), scale, tokens)),
            )
        })
        .child(
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .flex_col()
                .child(div().truncate().child(drawn.title.clone()))
                .when_some(drawn.subtitle, |lines, subtitle| {
                    let subtitle_selector = format!("{} {subtitle}", drawn.title);
                    lines.child(
                        div()
                            .debug_selector(|| subtitle_selector)
                            .truncate()
                            .text_size(px(tokens::HEADING_SIZE))
                            .text_color(quiet)
                            .child(subtitle),
                    )
                }),
        )
        .when(!drawn.hint.is_empty(), |line| {
            line.child(
                div()
                    .debug_selector(|| hint_selector)
                    .flex_none()
                    .text_size(px(tokens::HEADING_SIZE))
                    .text_color(quiet)
                    .child(drawn.hint),
            )
        })
        .when(drawn.opens_step, |line| {
            line.child(Icon::ChevronRight.draw(quiet, icon_side))
        })
        .on_click(context.listener(move |shell, _, window, shell_context| {
            shell.pick_row(&picked, window, shell_context);
        }))
        .into_any_element()
}

fn footer(palette: &Palette, tokens: Tokens) -> impl IntoElement {
    div()
        .flex()
        .flex_none()
        .justify_end()
        .items_center()
        .gap(px(tokens::HEADER_INSET))
        .h(px(ROW_HEIGHT))
        .px(px(tokens::HEADER_INSET))
        .border_t_1()
        .border_color(tokens.rule)
        .text_size(px(tokens::HEADING_SIZE))
        .children(hints(palette).into_iter().map(move |(hint, label)| {
            let keys = hint.shown(System::CURRENT);
            let selector = format!("Hint {keys} {label}");
            div()
                .debug_selector(|| selector)
                .flex()
                .gap(px(tokens::FACT_INSET))
                .child(div().text_color(tokens.text).child(keys))
                .child(div().text_color(tokens.muted).child(label))
        }))
}

pub(crate) fn layer(
    palette: &Palette,
    rows: &[Row],
    (search, scroll, recorder): (&Entity<InputState>, &ScrollHandle, &FocusHandle),
    tokens: Tokens,
    scale: f32,
    context: &Context<'_, Shell>,
) -> AnyElement {
    let icon_side = tokens::icon_side(scale);
    let shown = palette.shown();
    let chosen = palette.chosen().min(rows.len().saturating_sub(1));
    let lines = rows.iter().zip(0_u64..).map(|(each, order)| {
        let is_on = usize::try_from(order).is_ok_and(|place| place == chosen);
        row(
            (each, order),
            drawn(each, shown, context),
            is_on,
            (tokens, scale),
            context,
        )
    });
    let prompt = shown.prompt();
    let placeholder = placeholder(shown);
    let is_filtering = !matches!(shown, Shown::Text(_) | Shown::Shortcut(_));
    let empty = match shown {
        Shown::Commands(Scope::Everything) => Some(wording::NO_COMMANDS_MATCH),
        Shown::Commands(Scope::GoTo) | Shown::One(_) => Some(wording::NOTHING_MATCHES),
        Shown::Text(_) | Shown::Several(_) | Shown::Shortcut(_) => None,
    };
    let field_selector = format!("Field {placeholder}");
    let panel = div()
        .id("palette")
        .key_context(CONTEXT)
        .role(Role::Dialog)
        .aria_label(prompt.map_or_else(
            || SharedString::from(wording::PALETTE),
            |asked| asked.title.clone(),
        ))
        .occlude()
        .flex()
        .flex_col()
        .w(px(PANEL_WIDTH))
        .bg(tokens.background)
        .border_1()
        .border_color(tokens.rule)
        .on_mouse_down(MouseButton::Left, |_, _, app| app.stop_propagation())
        .when_some(prompt, |panel, asked| {
            let title = asked.title.clone();
            let selector = format!("Title {title}");
            panel.child(
                div()
                    .debug_selector(|| selector)
                    .flex_none()
                    .px(px(tokens::HEADER_INSET))
                    .pt(px(tokens::GAP))
                    .text_size(px(tokens::HEADING_SIZE))
                    .text_color(tokens.muted)
                    .child(title),
            )
        })
        .child(
            div()
                .debug_selector(|| field_selector)
                .flex_none()
                .p(px(tokens::FACT_INSET))
                .border_b_1()
                .border_color(tokens.rule)
                .map(|field| match shown {
                    Shown::Shortcut(shortcut) => {
                        let name = wording::shortcut(shortcut.keys);
                        field.child(
                            div()
                                .debug_selector(|| format!("Recording {name}"))
                                .key_context(keymap::RECORDING_CONTEXT)
                                .track_focus(recorder)
                                .px(px(tokens::GAP))
                                .text_color(tokens.muted)
                                .child(placeholder.clone()),
                        )
                    }
                    Shown::Commands(_) | Shown::Text(_) | Shown::One(_) | Shown::Several(_) => {
                        field.child(
                            Input::new(search)
                                .aria_label(placeholder.clone())
                                .appearance(false)
                                .when(is_filtering, |input| {
                                    input.prefix(Icon::Search.draw(tokens.faint, icon_side))
                                }),
                        )
                    }
                }),
        )
        .when_some(
            prompt.and_then(|asked| asked.refused.clone()),
            |panel, reason| {
                let selector = format!("Refused {reason}");
                panel.child(
                    div()
                        .debug_selector(|| selector)
                        .flex_none()
                        .px(px(tokens::HEADER_INSET))
                        .py(px(tokens::GAP))
                        .border_b_1()
                        .border_color(tokens.rule)
                        .text_size(px(tokens::HEADING_SIZE))
                        .text_color(tokens.text)
                        .child(reason),
                )
            },
        )
        .child(
            div()
                .id("palette-rows")
                .track_scroll(scroll)
                .flex()
                .flex_col()
                .max_h(px(rows_height()))
                .overflow_y_scroll()
                .children(lines)
                .when_some(empty.filter(|_| rows.is_empty()), |list, said| {
                    list.child(
                        div()
                            .debug_selector(|| said.to_owned())
                            .p(px(tokens::HEADER_INSET))
                            .text_color(tokens.muted)
                            .child(said),
                    )
                }),
        )
        .child(footer(palette, tokens));
    let shade = div()
        .id("palette-shade")
        .absolute()
        .top_0()
        .left_0()
        .size_full()
        .occlude()
        .flex()
        .justify_center()
        .items_start()
        .pt(px(PANEL_TOP))
        .on_mouse_down(
            MouseButton::Left,
            context.listener(|shell, _, window, shell_context| {
                shell.close_palette(window, shell_context);
            }),
        )
        .child(panel);
    deferred(shade).with_priority(3).into_any_element()
}
