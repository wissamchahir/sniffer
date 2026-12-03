mod action;
mod question;

use crate::assets::Icon;
use crate::choices::{Addresses, Bar, Charts, Details, Resize, Sidebar};
use crate::engine::Control;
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
    AnyElement, App, Context, Div, ElementId, Entity, KeyBinding, Keystroke, Menu, MenuItem,
    Modifiers, MouseButton, Pixels, Point, Role, ScrollHandle, SharedString, Toggled, deferred,
    div, prelude::*, px,
};
use gpui_component::input::{Input, InputState};
use sniffer_engine::storage::ListName;
use std::net::IpAddr;
use strum::VariantArray as _;

pub(crate) use action::{
    CopyAddress, DecreaseTextSize, DismissNotice, ExportNotebook, ExportTableCsv, ExportTableJson,
    FilterPeers, FindPeer, GoTo, GoToPage1, GoToPage2, GoToPage3, GoToPage4, GoToPage5, GoToPage6,
    GoToPage7, GoToPage8, GoToPage9, ImportNotebook, IncreaseTextSize, ListFirst, ListLast,
    ListNext, ListPageDown, ListPageUp, ListPrevious, MoveDetails, NavigateBack, NavigateForward,
    PauseCapture, Quit, ResetTextSize, RevealTitleBar, ShowPalette, ShowSettings, ToggleAddresses,
    ToggleCapture, ToggleCharts, ToggleSidebar, Undo, ZoomTable,
};
pub(crate) use question::{
    Choice, Item, One, Palette, Picked, Prompt, Row, Several, Shown, Text, matches,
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
pub(crate) const WINDOW_CONTEXT: &str = "window";
const ROWS_SHOWN: u16 = 12;
const LARGER_WITH_SHIFT: &str = if cfg!(target_os = "macos") {
    "cmd-shift-="
} else {
    "ctrl-shift-="
};
const LARGER_AS_PLUS: &str = if cfg!(target_os = "macos") {
    "cmd-+"
} else {
    "ctrl-+"
};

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
            (Self::Next, _) => &["down", "tab", "ctrl-n", "ctrl-j"],
            (Self::Previous, _) => &["up", "shift-tab", "ctrl-p", "ctrl-k"],
            (Self::PageDown, _) => &["alt-down"],
            (Self::PageUp, _) => &["alt-up"],
            (Self::First, System::Mac) => &["cmd-up"],
            (Self::First, System::Windows) => &["ctrl-up"],
            (Self::Last, System::Mac) => &["cmd-down"],
            (Self::Last, System::Windows) => &["ctrl-down"],
        }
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
    Row(menu::Choice),
    DeleteList(ListName),
    Undo,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, strum::VariantArray)]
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

    fn keys(self) -> (&'static str, &'static str) {
        match self {
            Self::One => ("cmd-1", "ctrl-1"),
            Self::Two => ("cmd-2", "ctrl-2"),
            Self::Three => ("cmd-3", "ctrl-3"),
            Self::Four => ("cmd-4", "ctrl-4"),
            Self::Five => ("cmd-5", "ctrl-5"),
            Self::Six => ("cmd-6", "ctrl-6"),
            Self::Seven => ("cmd-7", "ctrl-7"),
            Self::Eight => ("cmd-8", "ctrl-8"),
            Self::Nine => ("cmd-9", "ctrl-9"),
        }
    }

    fn binding(self) -> KeyBinding {
        let keys = Keys::Page(self).binding(System::CURRENT);
        match self {
            Self::One => KeyBinding::new(keys, GoToPage1, None),
            Self::Two => KeyBinding::new(keys, GoToPage2, None),
            Self::Three => KeyBinding::new(keys, GoToPage3, None),
            Self::Four => KeyBinding::new(keys, GoToPage4, None),
            Self::Five => KeyBinding::new(keys, GoToPage5, None),
            Self::Six => KeyBinding::new(keys, GoToPage6, None),
            Self::Seven => KeyBinding::new(keys, GoToPage7, None),
            Self::Eight => KeyBinding::new(keys, GoToPage8, None),
            Self::Nine => KeyBinding::new(keys, GoToPage9, None),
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
    pub(crate) list: Option<ListName>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Keys {
    Palette,
    Settings,
    Find,
    Filter,
    Capture,
    Pause,
    Copy,
    Sidebar,
    Dismiss,
    Zoom,
    Larger,
    Smaller,
    ResetText,
    Back,
    Forward,
    Reveal,
    GoTo,
    Undo,
    Page(PageNumber),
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
            | Self::Row(_)
            | Self::DeleteList(_)
            | Self::Undo => Group::Commands,
        }
    }

    pub(crate) fn asks(&self) -> bool {
        matches!(
            self,
            Self::NewList
                | Self::GoTo
                | Self::AddToList
                | Self::ExportTable(_)
                | Self::ChangeColorway
                | Self::Setting(settings::Next {
                    change: settings::Change::ChooseFont(_),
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
            Self::Copy => Some(Keys::Copy),
            Self::Sidebar(_) => Some(Keys::Sidebar),
            Self::DismissNotice => Some(Keys::Dismiss),
            Self::Zoom => Some(Keys::Zoom),
            Self::TextSize(Resize::Increase) => Some(Keys::Larger),
            Self::TextSize(Resize::Decrease) => Some(Keys::Smaller),
            Self::TextSize(Resize::Reset) => Some(Keys::ResetText),
            Self::Navigate(Way::Back) => Some(Keys::Back),
            Self::Navigate(Way::Forward) => Some(Keys::Forward),
            Self::Show(Place::Settings) => Some(Keys::Settings),
            Self::RevealTitleBar => Some(Keys::Reveal),
            Self::GoTo => Some(Keys::GoTo),
            Self::GoToPage(page) => Some(Keys::Page(*page)),
            Self::Undo => Some(Keys::Undo),
            Self::ClearFilters
            | Self::Columns
            | Self::Source
            | Self::Import
            | Self::Export
            | Self::ExportTable(_)
            | Self::NewList
            | Self::AddToList
            | Self::Show(_)
            | Self::Category(_)
            | Self::Details(_)
            | Self::Charts(_)
            | Self::Addresses(_)
            | Self::Setting(_)
            | Self::SwitchAppearance
            | Self::ChangeColorway
            | Self::OpenFirstRun
            | Self::CheckCaptureSetup
            | Self::Peer(_)
            | Self::CopyVersion
            | Self::CopyDebug
            | Self::Row(_)
            | Self::DeleteList(_) => None,
        }
    }
}

impl Keys {
    pub(crate) fn binding(self, system: System) -> &'static str {
        match (self, system) {
            (Self::Palette, System::Mac) => "cmd-shift-p",
            (Self::Palette, System::Windows) => "ctrl-shift-p",
            (Self::Settings, System::Mac) => "cmd-,",
            (Self::Settings, System::Windows) => "ctrl-,",
            (Self::Find, System::Mac) => "cmd-f",
            (Self::Find, System::Windows) => "ctrl-f",
            (Self::Filter, System::Mac) => "cmd-shift-f",
            (Self::Filter, System::Windows) => "ctrl-shift-f",
            (Self::Capture, System::Mac) => "cmd-e",
            (Self::Capture, System::Windows) => "ctrl-e",
            (Self::Pause, System::Mac) => "cmd-shift-e",
            (Self::Pause, System::Windows) => "ctrl-shift-e",
            (Self::Copy, System::Mac) => "cmd-c",
            (Self::Copy, System::Windows) => "ctrl-c",
            (Self::Sidebar, System::Mac) => "cmd-/",
            (Self::Sidebar, System::Windows) => "ctrl-/",
            (Self::Dismiss, System::Mac) => "cmd-shift-.",
            (Self::Dismiss, System::Windows) => "ctrl-shift-.",
            (Self::Zoom, System::Mac) => "cmd-shift-enter",
            (Self::Zoom, System::Windows) => "ctrl-shift-enter",
            (Self::Larger, System::Mac) => "cmd-=",
            (Self::Larger, System::Windows) => "ctrl-=",
            (Self::Smaller, System::Mac) => "cmd--",
            (Self::Smaller, System::Windows) => "ctrl--",
            (Self::ResetText, System::Mac) => "cmd-0",
            (Self::ResetText, System::Windows) => "ctrl-0",
            (Self::Back, System::Mac) => "cmd-alt-[",
            (Self::Back, System::Windows) => "alt-left",
            (Self::Forward, System::Mac) => "cmd-alt-]",
            (Self::Forward, System::Windows) => "alt-right",
            (Self::Reveal, System::Mac) => "cmd-alt-t",
            (Self::Reveal, System::Windows) => "ctrl-shift-t",
            (Self::GoTo, System::Mac) => "cmd-k",
            (Self::GoTo, System::Windows) => "ctrl-k",
            (Self::Undo, System::Mac) => "cmd-z",
            (Self::Undo, System::Windows) => "ctrl-z",
            (Self::Page(page), System::Mac) => page.keys().0,
            (Self::Page(page), System::Windows) => page.keys().1,
        }
    }

    pub(crate) fn shown(self, system: System) -> String {
        written(self.binding(system), system)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Hint {
    Return,
    SecondaryReturn,
    Escape,
}

impl Hint {
    pub(crate) fn shown(self, system: System) -> &'static str {
        match (self, system) {
            (Self::Return, System::Mac) => "\u{21A9}",
            (Self::Return, System::Windows) => "Enter",
            (Self::SecondaryReturn, System::Mac) => "\u{2318}\u{21A9}",
            (Self::SecondaryReturn, System::Windows) => "Ctrl+Enter",
            (Self::Escape, _) => "Esc",
        }
    }
}

struct Drawn {
    title: SharedString,
    subtitle: Option<SharedString>,
    hint: SharedString,
    tick: Option<bool>,
    opens_step: bool,
    selector: String,
    hint_selector: String,
}

fn written(binding: &str, system: System) -> String {
    let (prefix, pressed) = binding.strip_suffix("--").map_or_else(
        || binding.rsplit_once('-').unwrap_or(("", binding)),
        |held| (held, "-"),
    );
    let held: Vec<&str> = prefix.split('-').collect();
    let modifiers = [
        ("ctrl", "\u{2303}", "Ctrl+"),
        ("alt", "\u{2325}", "Alt+"),
        ("shift", "\u{21E7}", "Shift+"),
        ("cmd", "\u{2318}", "Win+"),
    ]
    .into_iter()
    .filter(|(name, _, _)| held.contains(name))
    .map(|(_, mac, windows)| match system {
        System::Mac => mac,
        System::Windows => windows,
    });
    let key = match (pressed, system) {
        ("enter", System::Mac) => "\u{21A9}".to_owned(),
        ("enter", System::Windows) => "Enter".to_owned(),
        ("left", System::Mac) => "\u{2190}".to_owned(),
        ("left", System::Windows) => "Left".to_owned(),
        ("right", System::Mac) => "\u{2192}".to_owned(),
        ("right", System::Windows) => "Right".to_owned(),
        (other, _) => other.to_uppercase(),
    };
    modifiers.chain([key.as_str()]).collect()
}

pub(crate) fn listen_for_pages(root: Div, context: &Context<'_, Shell>) -> Div {
    fn heard<A>(root: Div, page: PageNumber, context: &Context<'_, Shell>) -> Div
    where
        A: gpui::Action,
    {
        root.on_action(
            context.listener(move |shell, _: &A, window, shell_context| {
                shell.run(Command::GoToPage(page), window, shell_context);
            }),
        )
    }
    PageNumber::VARIANTS
        .iter()
        .fold(root, |heard_so_far, &page| match page {
            PageNumber::One => heard::<GoToPage1>(heard_so_far, page, context),
            PageNumber::Two => heard::<GoToPage2>(heard_so_far, page, context),
            PageNumber::Three => heard::<GoToPage3>(heard_so_far, page, context),
            PageNumber::Four => heard::<GoToPage4>(heard_so_far, page, context),
            PageNumber::Five => heard::<GoToPage5>(heard_so_far, page, context),
            PageNumber::Six => heard::<GoToPage6>(heard_so_far, page, context),
            PageNumber::Seven => heard::<GoToPage7>(heard_so_far, page, context),
            PageNumber::Eight => heard::<GoToPage8>(heard_so_far, page, context),
            PageNumber::Nine => heard::<GoToPage9>(heard_so_far, page, context),
        })
}

pub(crate) fn placeholder(shown: &Shown) -> SharedString {
    match shown {
        Shown::Commands(Scope::Everything) => wording::SEARCH_COMMANDS.into(),
        Shown::Commands(Scope::GoTo) => wording::SEARCH_PLACES.into(),
        Shown::Text(_) | Shown::One(_) | Shown::Several(_) => shown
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

pub(crate) fn bind(app: &mut App) {
    let binding = |keys: Keys| keys.binding(System::CURRENT);
    app.bind_keys([
        KeyBinding::new(binding(Keys::Palette), ShowPalette, None),
        KeyBinding::new(binding(Keys::GoTo), GoTo, None),
        KeyBinding::new(binding(Keys::Settings), ShowSettings, None),
        KeyBinding::new(binding(Keys::Find), FindPeer, None),
        KeyBinding::new(binding(Keys::Filter), FilterPeers, None),
        KeyBinding::new(binding(Keys::Capture), ToggleCapture, None),
        KeyBinding::new(binding(Keys::Pause), PauseCapture, None),
        KeyBinding::new(binding(Keys::Copy), CopyAddress, Some(WINDOW_CONTEXT)),
        KeyBinding::new(binding(Keys::Undo), Undo, Some(WINDOW_CONTEXT)),
        KeyBinding::new(binding(Keys::Sidebar), ToggleSidebar, None),
        KeyBinding::new(binding(Keys::Dismiss), DismissNotice, None),
        KeyBinding::new(binding(Keys::Zoom), ZoomTable, None),
        KeyBinding::new(binding(Keys::Larger), IncreaseTextSize, None),
        KeyBinding::new(LARGER_WITH_SHIFT, IncreaseTextSize, None),
        KeyBinding::new(LARGER_AS_PLUS, IncreaseTextSize, None),
        KeyBinding::new(binding(Keys::Smaller), DecreaseTextSize, None),
        KeyBinding::new(binding(Keys::ResetText), ResetTextSize, None),
        KeyBinding::new(binding(Keys::Back), NavigateBack, None),
        KeyBinding::new(binding(Keys::Forward), NavigateForward, None),
        KeyBinding::new(binding(Keys::Reveal), RevealTitleBar, None),
    ]);
    app.bind_keys(PageNumber::VARIANTS.iter().map(|page| page.binding()));
    app.bind_keys(Step::VARIANTS.iter().flat_map(|step| {
        step.keys(System::CURRENT).iter().flat_map(|keys| {
            [FIELD_CONTEXT, PICKER_FIELD_CONTEXT].map(|field| step.binding(keys, field))
        })
    }));
    if System::CURRENT == System::Mac {
        app.bind_keys([KeyBinding::new("cmd-q", Quit, None)]);
        app.on_action(|_: &Quit, application| application.quit());
        app.set_menus([
            Menu::new(wording::NAME).items([
                MenuItem::action(wording::MENU_SETTINGS, ShowSettings),
                MenuItem::separator(),
                MenuItem::action(wording::MENU_QUIT, Quit),
            ]),
            Menu::new(wording::MENU_FILE).items([
                MenuItem::action(wording::MENU_IMPORT, ImportNotebook),
                MenuItem::action(wording::MENU_EXPORT, ExportNotebook),
                MenuItem::separator(),
                MenuItem::action(wording::MENU_EXPORT_CSV, ExportTableCsv),
                MenuItem::action(wording::MENU_EXPORT_JSON, ExportTableJson),
            ]),
            Menu::new(wording::MENU_CAPTURE).items([
                MenuItem::action(wording::MENU_START_OR_STOP, ToggleCapture),
                MenuItem::action(wording::MENU_PAUSE_OR_RESUME, PauseCapture),
            ]),
            Menu::new(wording::MENU_EDIT).items([
                MenuItem::action(wording::MENU_UNDO, Undo),
                MenuItem::separator(),
                MenuItem::action(wording::MENU_COPY_ADDRESS, CopyAddress),
                MenuItem::action(wording::MENU_FIND_PEER, FindPeer),
                MenuItem::action(wording::MENU_FILTER_PEERS, FilterPeers),
            ]),
            Menu::new(wording::MENU_VIEW).items([
                MenuItem::action(wording::MENU_PALETTE, ShowPalette),
                MenuItem::action(wording::MENU_GO_TO, GoTo),
                MenuItem::action(wording::MENU_SIDEBAR, ToggleSidebar),
                MenuItem::action(wording::MENU_REVEAL_TITLE_BAR, RevealTitleBar),
                MenuItem::action(wording::MENU_DETAILS, MoveDetails),
                MenuItem::action(wording::MENU_CHARTS, ToggleCharts),
                MenuItem::action(wording::MENU_ADDRESSES, ToggleAddresses),
                MenuItem::action(wording::MENU_ZOOM, ZoomTable),
                MenuItem::separator(),
                MenuItem::action(wording::MENU_LARGER, IncreaseTextSize),
                MenuItem::action(wording::MENU_SMALLER, DecreaseTextSize),
                MenuItem::action(wording::MENU_RESET_TEXT, ResetTextSize),
                MenuItem::separator(),
                MenuItem::action(wording::MENU_BACK, NavigateBack),
                MenuItem::action(wording::MENU_FORWARD, NavigateForward),
            ]),
        ]);
    }
}

pub(crate) fn shortcuts() -> Vec<(String, String)> {
    [
        Command::Palette,
        Command::GoTo,
        Command::Show(Place::Settings),
        Command::Find,
        Command::Filter,
        Command::Capture(Control::Start),
        Command::Capture(Control::Pause),
        Command::Copy,
        Command::Undo,
        Command::Sidebar(Sidebar::Hidden),
        Command::DismissNotice,
        Command::Zoom,
        Command::TextSize(Resize::Increase),
        Command::TextSize(Resize::Decrease),
        Command::TextSize(Resize::Reset),
        Command::Navigate(Way::Back),
        Command::Navigate(Way::Forward),
        Command::RevealTitleBar,
    ]
    .into_iter()
    .chain(PageNumber::VARIANTS.iter().copied().map(Command::GoToPage))
    .collect::<Vec<_>>()
    .iter()
    .filter_map(|command| {
        let keys = command.keys()?;
        Some((wording::shortcut_for(command), keys.shown(System::CURRENT)))
    })
    .collect()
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
        .chain([Command::SwitchAppearance, Command::ChangeColorway])
        .chain(offered.settings.iter().cloned().map(Command::Setting))
        .chain(offered.ways.iter().copied().map(Command::Navigate))
        .chain(
            offered
                .has_selection
                .then_some([Command::Copy, Command::AddToList])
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
        .chain(offered.list.clone().map(Command::DeleteList))
        .chain(places.map(Command::Show))
        .chain(PageNumber::VARIANTS.iter().copied().map(Command::GoToPage))
        .chain(Category::VARIANTS.iter().copied().map(Command::Category))
        .chain([Command::OpenFirstRun, Command::CheckCaptureSetup])
        .chain((offered.bar != Bar::Always).then_some(Command::RevealTitleBar))
        .chain([Command::CopyVersion, Command::CopyDebug])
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
    }
}

fn drawn(row: &Row, shown: &Shown) -> Drawn {
    let plain = |title: SharedString| Drawn {
        selector: format!("Row {title}"),
        hint_selector: String::new(),
        title,
        subtitle: None,
        hint: SharedString::default(),
        tick: None,
        opens_step: false,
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
                .map_or_else(String::new, |keys| keys.shown(System::CURRENT));
            Drawn {
                selector: format!("Command {title}"),
                hint_selector: format!("Keys {title} {hint}"),
                title: title.into(),
                subtitle: None,
                hint: hint.into(),
                tick: None,
                opens_step: command.asks(),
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
        (Row::Confirm | Row::Item(_) | Row::Offer(_), _) => plain(SharedString::default()),
    }
}

fn row(
    (row, order): (&Row, u64),
    drawn: Drawn,
    is_on: bool,
    (tokens, icon_side): (Tokens, f32),
    context: &Context<'_, Shell>,
) -> AnyElement {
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
    (search, scroll): (&Entity<InputState>, &ScrollHandle),
    tokens: Tokens,
    icon_side: f32,
    context: &Context<'_, Shell>,
) -> AnyElement {
    let shown = palette.shown();
    let chosen = palette.chosen().min(rows.len().saturating_sub(1));
    let lines = rows.iter().zip(0_u64..).map(|(each, order)| {
        let is_on = usize::try_from(order).is_ok_and(|place| place == chosen);
        row(
            (each, order),
            drawn(each, shown),
            is_on,
            (tokens, icon_side),
            context,
        )
    });
    let prompt = shown.prompt();
    let placeholder = placeholder(shown);
    let is_filtering = !matches!(shown, Shown::Text(_));
    let empty = match shown {
        Shown::Commands(Scope::Everything) => Some(wording::NO_COMMANDS_MATCH),
        Shown::Commands(Scope::GoTo) | Shown::One(_) => Some(wording::NOTHING_MATCHES),
        Shown::Text(_) | Shown::Several(_) => None,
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
                .child(
                    Input::new(search)
                        .aria_label(placeholder)
                        .appearance(false)
                        .when(is_filtering, |input| {
                            input.prefix(Icon::Search.draw(tokens.faint, icon_side))
                        }),
                ),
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
