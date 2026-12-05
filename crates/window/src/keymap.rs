use crate::choices::Resize;
use crate::choices::{hex, unhex};
use crate::clearing::Clear;
use crate::menu;
use crate::palette::{Command, PageNumber, Press, Quit, Step, System};
use crate::settings::Category;
use crate::sidebar::Place;
use crate::trail::Way;
use crate::transfer::Format;
use crate::wording;
use gpui::{
    Action, App, Global, KeyBinding, KeyBindingContextPredicate, Keystroke, Menu, MenuItem,
    Modifiers, OperatingSystem,
};
use sniffer_engine::setting::WindowWord;
use sniffer_engine::storage::SettingValue;
use std::collections::BTreeMap;
use std::rc::Rc;
use strum::VariantArray as _;

#[cfg(test)]
mod tests;

const NAME_PREFIX: &str = "shortcut-";
const DEFAULT: &str = "default";
const REMOVED: &str = "none";
const RECORDING: &str = "recording";
const OURS: &str = "sniffer::";
pub(crate) const WINDOW_CONTEXT: &str = "window";
pub(crate) const RECORDING_CONTEXT: &str = RECORDING;

const PLAIN: [Keys; 44] = [
    Keys::Palette,
    Keys::GoTo,
    Keys::Settings,
    Keys::Find,
    Keys::Filter,
    Keys::Capture,
    Keys::Pause,
    Keys::Copy,
    Keys::Undo,
    Keys::CopyRow,
    Keys::Label,
    Keys::AddToList,
    Keys::Hide,
    Keys::RowMenu,
    Keys::ClearFilters,
    Keys::ClearLeft,
    Keys::ClearTable,
    Keys::Columns,
    Keys::Sidebar,
    Keys::Details,
    Keys::Charts,
    Keys::Addresses,
    Keys::Zoom,
    Keys::Reveal,
    Keys::Larger,
    Keys::Smaller,
    Keys::ResetText,
    Keys::Back,
    Keys::Forward,
    Keys::Dismiss,
    Keys::SwitchAppearance,
    Keys::ChangeColorway,
    Keys::Source,
    Keys::NewList,
    Keys::Import,
    Keys::Export,
    Keys::ExportCsv,
    Keys::ExportJson,
    Keys::OpenFirstRun,
    Keys::CheckCaptureSetup,
    Keys::CopyVersion,
    Keys::CopyDebug,
    Keys::ListNext,
    Keys::ListPrevious,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Keys {
    Palette,
    GoTo,
    Settings,
    Find,
    Filter,
    Capture,
    Pause,
    Copy,
    Undo,
    Sidebar,
    Dismiss,
    Zoom,
    Larger,
    Smaller,
    ResetText,
    Back,
    Forward,
    Reveal,
    Page(PageNumber),
    ClearFilters,
    ClearLeft,
    ClearTable,
    Columns,
    Source,
    Import,
    Export,
    ExportCsv,
    ExportJson,
    NewList,
    AddToList,
    CopyRow,
    Label,
    Hide,
    RowMenu,
    Details,
    Charts,
    Addresses,
    SwitchAppearance,
    ChangeColorway,
    OpenFirstRun,
    CheckCaptureSetup,
    CopyVersion,
    CopyDebug,
    ListNext,
    ListPrevious,
    Category(Category),
}

impl Keys {
    pub(crate) fn all() -> Vec<Self> {
        PLAIN
            .iter()
            .copied()
            .chain(PageNumber::VARIANTS.iter().copied().map(Self::Page))
            .chain(Category::VARIANTS.iter().copied().map(Self::Category))
            .collect()
    }

    fn word(self) -> String {
        let plain = match self {
            Self::Palette => "palette",
            Self::GoTo => "go-to",
            Self::Settings => "settings",
            Self::Find => "find",
            Self::Filter => "filter",
            Self::Capture => "capture",
            Self::Pause => "pause",
            Self::Copy => "copy",
            Self::Undo => "undo",
            Self::Sidebar => "sidebar",
            Self::Dismiss => "dismiss",
            Self::Zoom => "zoom",
            Self::Larger => "larger",
            Self::Smaller => "smaller",
            Self::ResetText => "reset-text",
            Self::Back => "back",
            Self::Forward => "forward",
            Self::Reveal => "reveal",
            Self::ClearFilters => "clear-filters",
            Self::ClearLeft => "clear-left",
            Self::ClearTable => "clear-table",
            Self::Columns => "columns",
            Self::Source => "source",
            Self::Import => "import",
            Self::Export => "export",
            Self::ExportCsv => "export-csv",
            Self::ExportJson => "export-json",
            Self::NewList => "new-list",
            Self::AddToList => "add-to-list",
            Self::CopyRow => "copy-row",
            Self::Label => "label",
            Self::Hide => "hide",
            Self::RowMenu => "row-menu",
            Self::Details => "details",
            Self::Charts => "charts",
            Self::Addresses => "addresses",
            Self::SwitchAppearance => "switch-appearance",
            Self::ChangeColorway => "change-colorway",
            Self::OpenFirstRun => "open-first-run",
            Self::CheckCaptureSetup => "check-capture-setup",
            Self::CopyVersion => "copy-version",
            Self::CopyDebug => "copy-debug",
            Self::ListNext => "list-next",
            Self::ListPrevious => "list-previous",
            Self::Page(page) => return format!("page-{}", page.number()),
            Self::Category(category) => return format!("category-{}", category_word(category)),
        };
        plain.to_owned()
    }

    pub(crate) fn defaults(self, system: System) -> &'static [&'static str] {
        match (self, system) {
            (Self::Palette, System::Mac) => &["cmd-shift-p"],
            (Self::Palette, System::Windows) => &["ctrl-shift-p"],
            (Self::Settings, System::Mac) => &["cmd-,"],
            (Self::Settings, System::Windows) => &["ctrl-,"],
            (Self::Find, System::Mac) => &["cmd-f"],
            (Self::Find, System::Windows) => &["ctrl-f"],
            (Self::Filter, System::Mac) => &["cmd-shift-f"],
            (Self::Filter, System::Windows) => &["ctrl-shift-f"],
            (Self::Capture, System::Mac) => &["cmd-e"],
            (Self::Capture, System::Windows) => &["ctrl-e"],
            (Self::Pause, System::Mac) => &["cmd-shift-e"],
            (Self::Pause, System::Windows) => &["ctrl-shift-e"],
            (Self::Copy, System::Mac) => &["cmd-c"],
            (Self::Copy, System::Windows) => &["ctrl-c"],
            (Self::Undo, System::Mac) => &["cmd-z"],
            (Self::Undo, System::Windows) => &["ctrl-z"],
            (Self::Sidebar, System::Mac) => &["cmd-/"],
            (Self::Sidebar, System::Windows) => &["ctrl-/"],
            (Self::Dismiss, System::Mac) => &["cmd-shift-."],
            (Self::Dismiss, System::Windows) => &["ctrl-shift-."],
            (Self::Zoom, System::Mac) => &["cmd-shift-enter"],
            (Self::Zoom, System::Windows) => &["ctrl-shift-enter"],
            (Self::Larger, System::Mac) => &["cmd-=", "cmd-shift-=", "cmd-+"],
            (Self::Larger, System::Windows) => &["ctrl-=", "ctrl-shift-=", "ctrl-+"],
            (Self::Smaller, System::Mac) => &["cmd--"],
            (Self::Smaller, System::Windows) => &["ctrl--"],
            (Self::ResetText, System::Mac) => &["cmd-0"],
            (Self::ResetText, System::Windows) => &["ctrl-0"],
            (Self::Back, System::Mac) => &["cmd-alt-["],
            (Self::Back, System::Windows) => &["alt-left"],
            (Self::Forward, System::Mac) => &["cmd-alt-]"],
            (Self::Forward, System::Windows) => &["alt-right"],
            (Self::Reveal, System::Mac) => &["cmd-alt-t"],
            (Self::Reveal, System::Windows) => &["ctrl-shift-t"],
            (Self::RowMenu, System::Mac) => &["shift-f10"],
            (Self::RowMenu, System::Windows) => &["shift-f10", "menu"],
            (Self::GoTo, System::Mac) => &["cmd-k"],
            (Self::GoTo, System::Windows) => &["ctrl-k"],
            (Self::ListNext, _) => &["ctrl-n", "ctrl-j"],
            (Self::ListPrevious, _) => &["ctrl-p", "ctrl-k"],
            (Self::Page(page), System::Mac) => page.keys().0,
            (Self::Page(page), System::Windows) => page.keys().1,
            (
                Self::ClearFilters
                | Self::ClearLeft
                | Self::ClearTable
                | Self::Columns
                | Self::Source
                | Self::Import
                | Self::Export
                | Self::ExportCsv
                | Self::ExportJson
                | Self::NewList
                | Self::AddToList
                | Self::CopyRow
                | Self::Label
                | Self::Hide
                | Self::Details
                | Self::Charts
                | Self::Addresses
                | Self::SwitchAppearance
                | Self::ChangeColorway
                | Self::OpenFirstRun
                | Self::CheckCaptureSetup
                | Self::CopyVersion
                | Self::CopyDebug
                | Self::Category(_),
                _,
            ) => &[],
        }
    }

    #[cfg(test)]
    pub(crate) fn binding(self, system: System) -> &'static str {
        self.defaults(system).first().copied().unwrap_or_default()
    }

    pub(crate) fn shown(self, app: &App) -> Option<String> {
        match app.try_global::<Bound>() {
            Some(bound) => bound.written.get(&self).cloned(),
            None => self.written(System::CURRENT),
        }
    }

    pub(crate) fn written(self, system: System) -> Option<String> {
        self.defaults(system)
            .first()
            .and_then(|text| Combination::parse(text))
            .map(|combination| combination.written(system))
    }

    pub(crate) fn command(self) -> Option<Command> {
        Some(match self {
            Self::Palette => Command::Palette,
            Self::GoTo => Command::GoTo,
            Self::Settings => Command::Show(Place::Settings),
            Self::Find => Command::Find,
            Self::Filter => Command::Filter,
            Self::Copy => Command::Copy,
            Self::Undo => Command::Undo,
            Self::Dismiss => Command::DismissNotice,
            Self::Zoom => Command::Zoom,
            Self::Larger => Command::TextSize(Resize::Increase),
            Self::Smaller => Command::TextSize(Resize::Decrease),
            Self::ResetText => Command::TextSize(Resize::Reset),
            Self::Back => Command::Navigate(Way::Back),
            Self::Forward => Command::Navigate(Way::Forward),
            Self::Reveal => Command::RevealTitleBar,
            Self::Page(page) => Command::GoToPage(page),
            Self::ClearFilters => Command::ClearFilters,
            Self::ClearLeft => Command::Clear(Clear::Left),
            Self::ClearTable => Command::Clear(Clear::Table),
            Self::Columns => Command::Columns,
            Self::Source => Command::Source,
            Self::Import => Command::Import,
            Self::Export => Command::Export,
            Self::ExportCsv => Command::ExportTable(Format::Csv),
            Self::ExportJson => Command::ExportTable(Format::Json),
            Self::NewList => Command::NewList,
            Self::AddToList => Command::AddToList,
            Self::CopyRow => Command::Row(menu::Choice::CopyRow),
            Self::Label => Command::Row(menu::Choice::Label),
            Self::Hide => Command::Row(menu::Choice::Hide),
            Self::RowMenu => Command::RowMenu,
            Self::SwitchAppearance => Command::SwitchAppearance,
            Self::ChangeColorway => Command::ChangeColorway,
            Self::OpenFirstRun => Command::OpenFirstRun,
            Self::CheckCaptureSetup => Command::CheckCaptureSetup,
            Self::CopyVersion => Command::CopyVersion,
            Self::CopyDebug => Command::CopyDebug,
            Self::Category(category) => Command::Category(category),
            Self::Capture
            | Self::Pause
            | Self::Sidebar
            | Self::Details
            | Self::Charts
            | Self::Addresses
            | Self::ListNext
            | Self::ListPrevious => return None,
        })
    }

    fn step(self) -> Option<Step> {
        match self {
            Self::ListNext => Some(Step::Next),
            Self::ListPrevious => Some(Step::Previous),
            Self::Palette
            | Self::GoTo
            | Self::Settings
            | Self::Find
            | Self::Filter
            | Self::Capture
            | Self::Pause
            | Self::Copy
            | Self::Undo
            | Self::Sidebar
            | Self::Dismiss
            | Self::Zoom
            | Self::Larger
            | Self::Smaller
            | Self::ResetText
            | Self::Back
            | Self::Forward
            | Self::Reveal
            | Self::Page(_)
            | Self::ClearFilters
            | Self::ClearLeft
            | Self::ClearTable
            | Self::Columns
            | Self::Source
            | Self::Import
            | Self::Export
            | Self::ExportCsv
            | Self::ExportJson
            | Self::NewList
            | Self::AddToList
            | Self::CopyRow
            | Self::Label
            | Self::Hide
            | Self::RowMenu
            | Self::Details
            | Self::Charts
            | Self::Addresses
            | Self::SwitchAppearance
            | Self::ChangeColorway
            | Self::OpenFirstRun
            | Self::CheckCaptureSetup
            | Self::CopyVersion
            | Self::CopyDebug
            | Self::Category(_) => None,
        }
    }

    fn actions(self) -> Vec<(Box<dyn Action>, &'static str)> {
        match self.step() {
            Some(step) => Step::CONTEXTS
                .into_iter()
                .map(|context| (step.action(), context))
                .collect(),
            None if matches!(self, Self::Copy | Self::Undo) => {
                vec![(Box::new(Press(self)), "window && !recording")]
            }
            None => vec![(Box::new(Press(self)), "!recording")],
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Combination(String);

impl Combination {
    pub(crate) fn parse(text: &str) -> Option<Self> {
        if text.split_whitespace().count() != 1 {
            return None;
        }
        let keystroke = Keystroke::parse_with_os(text, OperatingSystem::Mac).ok()?;
        Some(Self::of(&keystroke))
    }

    pub(crate) fn of(keystroke: &Keystroke) -> Self {
        let held = [
            (keystroke.modifiers.control, "ctrl-"),
            (keystroke.modifiers.alt, "alt-"),
            (keystroke.modifiers.shift, "shift-"),
            (keystroke.modifiers.platform, "cmd-"),
        ];
        let text = held
            .into_iter()
            .filter(|(is_held, _)| *is_held)
            .map(|(_, written)| written)
            .chain([keystroke.key.as_str()])
            .collect();
        Self(text)
    }

    pub(crate) fn text(&self) -> &str {
        &self.0
    }

    fn keystroke(&self) -> Option<Keystroke> {
        Keystroke::parse_with_os(&self.0, OperatingSystem::Mac).ok()
    }

    pub(crate) fn written(&self, system: System) -> String {
        self.keystroke().map_or_else(String::new, |keystroke| {
            written(keystroke.modifiers, &keystroke.key, system)
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Choice {
    Removed,
    Changed(Combination),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Source {
    Default,
    Changed,
    Removed,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Keymap(BTreeMap<Keys, Choice>);

impl Keymap {
    pub(crate) fn read(saved: &BTreeMap<WindowWord, WindowWord>) -> Self {
        let chosen = Keys::all()
            .into_iter()
            .filter_map(|keys| {
                let name = format!("{NAME_PREFIX}{}", keys.word());
                let (_, value) = saved.iter().find(|(found, _)| found.text() == name)?;
                let choice = match value.text() {
                    DEFAULT => return None,
                    REMOVED => Choice::Removed,
                    encoded => Choice::Changed(Combination::parse(&unhex(encoded)?)?),
                };
                Some((keys, choice))
            })
            .collect();
        Self(chosen)
    }

    pub(crate) fn source(&self, keys: Keys) -> Source {
        match self.0.get(&keys) {
            None => Source::Default,
            Some(Choice::Changed(_)) => Source::Changed,
            Some(Choice::Removed) => Source::Removed,
        }
    }

    pub(crate) fn combinations(&self, keys: Keys, system: System) -> Vec<Combination> {
        match self.0.get(&keys) {
            None => keys
                .defaults(system)
                .iter()
                .filter_map(|text| Combination::parse(text))
                .collect(),
            Some(Choice::Changed(combination)) => vec![combination.clone()],
            Some(Choice::Removed) => Vec::new(),
        }
    }

    pub(crate) fn set(&mut self, keys: Keys, choice: Option<Choice>, system: System) {
        let is_default = match &choice {
            None => true,
            Some(Choice::Removed) => keys.defaults(system).is_empty(),
            Some(Choice::Changed(combination)) => {
                keys.defaults(system)
                    .first()
                    .and_then(|text| Combination::parse(text))
                    == Some(combination.clone())
            }
        };
        match choice {
            Some(chosen) if !is_default => {
                self.0.insert(keys, chosen);
            }
            _ => {
                self.0.remove(&keys);
            }
        }
    }

    pub(crate) fn saved(&self, keys: Keys) -> Option<SettingValue> {
        let value = match self.0.get(&keys) {
            None => DEFAULT.to_owned(),
            Some(Choice::Removed) => REMOVED.to_owned(),
            Some(Choice::Changed(combination)) => hex(combination.text()),
        };
        Some(SettingValue::Window {
            name: WindowWord::parse(&format!("{NAME_PREFIX}{}", keys.word()))?,
            value: WindowWord::parse(&value)?,
        })
    }

    pub(crate) fn sharing(&self, keys: Keys, system: System) -> Vec<Keys> {
        let own = self.combinations(keys, system);
        Keys::all()
            .into_iter()
            .filter(|other| *other != keys && other.step().is_some() == keys.step().is_some())
            .filter(|other| {
                self.combinations(*other, system)
                    .iter()
                    .any(|combination| own.contains(combination))
            })
            .collect()
    }

    pub(crate) fn finding(&self, keys: Keys, system: System) -> String {
        self.combinations(keys, system)
            .iter()
            .flat_map(|combination| [combination.text().to_owned(), combination.written(system)])
            .collect::<Vec<_>>()
            .join(" ")
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Listed {
    pub(crate) keys: Keys,
    pub(crate) name: String,
    pub(crate) written: Option<String>,
    pub(crate) finding: String,
    pub(crate) source: Source,
    pub(crate) sharing: Vec<String>,
}

struct Bound {
    keymap: Keymap,
    written: BTreeMap<Keys, String>,
}

impl Global for Bound {}

pub(crate) fn listed(app: &App) -> Vec<Listed> {
    let keymap = keymap(app);
    Keys::all()
        .into_iter()
        .map(|keys| {
            let written = keys.shown(app);
            let finding = [keymap.finding(keys, System::CURRENT)]
                .into_iter()
                .chain(written.clone())
                .collect::<Vec<_>>()
                .join(" ");
            Listed {
                keys,
                name: wording::shortcut(keys),
                written,
                finding,
                source: keymap.source(keys),
                sharing: keymap
                    .sharing(keys, System::CURRENT)
                    .into_iter()
                    .map(wording::shortcut)
                    .collect(),
            }
        })
        .collect()
}

pub(crate) fn keymap(app: &App) -> Keymap {
    app.try_global::<Bound>()
        .map_or_else(Keymap::default, |bound| bound.keymap.clone())
}

pub(crate) fn bind(app: &mut App, keymap: Keymap) {
    let kept: Vec<KeyBinding> = app
        .key_bindings()
        .borrow()
        .bindings()
        .filter(|binding| !binding.action().name().starts_with(OURS))
        .cloned()
        .collect();
    app.clear_key_bindings();
    app.bind_keys(kept);
    let mut shown = BTreeMap::new();
    let mut ours = Vec::new();
    let (changed, first): (Vec<Keys>, Vec<Keys>) = Keys::all()
        .into_iter()
        .partition(|keys| keymap.source(*keys) == Source::Changed);
    for keys in first.into_iter().chain(changed) {
        for (action, context) in keys.actions() {
            let predicate = KeyBindingContextPredicate::parse(context).ok().map(Rc::new);
            for combination in keymap.combinations(keys, System::CURRENT) {
                let loaded = KeyBinding::load(
                    combination.text(),
                    action.boxed_clone(),
                    predicate.clone(),
                    true,
                    None,
                    app,
                );
                let Ok(binding) = loaded else {
                    continue;
                };
                if let Some(keystroke) = binding.keystrokes().first() {
                    shown.entry(keys).or_insert_with(|| {
                        written(*keystroke.modifiers(), keystroke.key(), System::CURRENT)
                    });
                }
                ours.push(binding);
            }
        }
    }
    app.bind_keys(Step::bindings());
    app.bind_keys(ours);
    app.bind_keys(Step::focus_bindings());
    app.set_global(Bound {
        keymap,
        written: shown,
    });
    if System::CURRENT == System::Mac {
        app.bind_keys([KeyBinding::new("cmd-q", Quit, None)]);
        app.set_menus(menus());
    }
}

pub(crate) fn follow_layout(app: &App) {
    app.on_keyboard_layout_change(|changed| {
        let keymap = keymap(changed);
        bind(changed, keymap);
    })
    .detach();
}

fn menus() -> Vec<Menu> {
    vec![
        Menu::new(wording::NAME).items([
            MenuItem::action(wording::MENU_SETTINGS, Press(Keys::Settings)),
            MenuItem::separator(),
            MenuItem::action(wording::MENU_QUIT, Quit),
        ]),
        Menu::new(wording::MENU_FILE).items([
            MenuItem::action(wording::MENU_IMPORT, Press(Keys::Import)),
            MenuItem::action(wording::MENU_EXPORT, Press(Keys::Export)),
            MenuItem::separator(),
            MenuItem::action(wording::MENU_EXPORT_CSV, Press(Keys::ExportCsv)),
            MenuItem::action(wording::MENU_EXPORT_JSON, Press(Keys::ExportJson)),
        ]),
        Menu::new(wording::MENU_CAPTURE).items([
            MenuItem::action(wording::MENU_START_OR_STOP, Press(Keys::Capture)),
            MenuItem::action(wording::MENU_PAUSE_OR_RESUME, Press(Keys::Pause)),
        ]),
        Menu::new(wording::MENU_EDIT).items([
            MenuItem::action(wording::MENU_UNDO, Press(Keys::Undo)),
            MenuItem::separator(),
            MenuItem::action(wording::MENU_COPY_ADDRESS, Press(Keys::Copy)),
            MenuItem::action(wording::MENU_FIND_PEER, Press(Keys::Find)),
            MenuItem::action(wording::MENU_FILTER_PEERS, Press(Keys::Filter)),
        ]),
        Menu::new(wording::MENU_VIEW).items([
            MenuItem::action(wording::MENU_PALETTE, Press(Keys::Palette)),
            MenuItem::action(wording::MENU_GO_TO, Press(Keys::GoTo)),
            MenuItem::action(wording::MENU_SIDEBAR, Press(Keys::Sidebar)),
            MenuItem::action(wording::MENU_REVEAL_TITLE_BAR, Press(Keys::Reveal)),
            MenuItem::action(wording::MENU_DETAILS, Press(Keys::Details)),
            MenuItem::action(wording::MENU_CHARTS, Press(Keys::Charts)),
            MenuItem::action(wording::MENU_ADDRESSES, Press(Keys::Addresses)),
            MenuItem::action(wording::MENU_ZOOM, Press(Keys::Zoom)),
            MenuItem::separator(),
            MenuItem::action(wording::MENU_LARGER, Press(Keys::Larger)),
            MenuItem::action(wording::MENU_SMALLER, Press(Keys::Smaller)),
            MenuItem::action(wording::MENU_RESET_TEXT, Press(Keys::ResetText)),
            MenuItem::separator(),
            MenuItem::action(wording::MENU_BACK, Press(Keys::Back)),
            MenuItem::action(wording::MENU_FORWARD, Press(Keys::Forward)),
        ]),
    ]
}

fn category_word(category: Category) -> &'static str {
    match category {
        Category::General => "general",
        Category::Appearance => "appearance",
        Category::Interface => "interface",
        Category::Layout => "layout",
        Category::Table => "table",
        Category::Capture => "capture",
        Category::Notifications => "alerts",
        Category::Rules => "rules",
        Category::Privacy => "privacy",
        Category::Data => "data",
        Category::Shortcuts => "shortcuts",
        Category::Developer => "developer",
        Category::About => "about",
    }
}

pub(crate) fn recorded(keystroke: &Keystroke) -> Option<Combination> {
    let modifiers = Modifiers {
        function: false,
        ..keystroke.modifiers
    };
    let is_modifier = matches!(
        keystroke.key.as_str(),
        "shift" | "control" | "alt" | "platform" | "function" | ""
    );
    (!is_modifier).then(|| {
        Combination::of(&Keystroke {
            modifiers,
            key: keystroke.key.clone(),
            key_char: None,
        })
    })
}

pub(crate) fn written(modifiers: Modifiers, key: &str, system: System) -> String {
    let held = [
        (modifiers.control, "\u{2303}", "Ctrl+"),
        (modifiers.alt, "\u{2325}", "Alt+"),
        (modifiers.shift, "\u{21E7}", "Shift+"),
        (modifiers.platform, "\u{2318}", "Win+"),
    ]
    .into_iter()
    .filter(|(is_held, _, _)| *is_held)
    .map(|(_, mac, windows)| match system {
        System::Mac => mac,
        System::Windows => windows,
    });
    let pressed = wording::key_name(key, system).map_or_else(|| key.to_uppercase(), str::to_owned);
    held.chain([pressed.as_str()]).collect()
}
