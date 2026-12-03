mod action;

use crate::assets::Icon;
use crate::choices::{Addresses, Charts, Details, Sidebar};
use crate::engine::Control;
use crate::settings::Category;
use crate::shell::Shell;
use crate::sidebar::Place;
use crate::tokens::{self, Tokens};
use crate::transfer::Format;
use crate::wording;
use gpui::{
    AnyElement, App, Context, ElementId, Entity, KeyBinding, Keystroke, Menu, MenuItem, Modifiers,
    MouseButton, Role, ScrollHandle, deferred, div, prelude::*, px,
};
use gpui_component::input::{Input, InputState};
use strum::VariantArray as _;

pub(crate) use action::{
    CopyAddress, DismissNotice, ExportNotebook, ExportTableCsv, ExportTableJson, FilterPeers,
    FindPeer, ImportNotebook, ListFirst, ListLast, ListNext, ListPageDown, ListPageUp,
    ListPrevious, MoveDetails, PauseCapture, Quit, ShowPalette, ShowSettings, ToggleAddresses,
    ToggleCapture, ToggleCharts, ToggleSidebar,
};

#[cfg(test)]
mod tests;

const PANEL_WIDTH: f32 = 520.0;
const PANEL_TOP: f32 = 96.0;
const ROW_HEIGHT: f32 = 32.0;
const CONTEXT: &str = "palette";
const FIELD_CONTEXT: &str = "palette > Input";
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

    fn binding(self, keys: &'static str) -> KeyBinding {
        let context = Some(FIELD_CONTEXT);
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
    Show(Place),
    Category(Category),
    Sidebar(Sidebar),
    Details(Details),
    Charts(Charts),
    Addresses(Addresses),
}

pub(crate) struct Offered<'shell> {
    pub(crate) controls: &'shell [Control],
    pub(crate) has_selection: bool,
    pub(crate) has_filters: bool,
    pub(crate) sidebar: Sidebar,
    pub(crate) details: Details,
    pub(crate) charts: Charts,
    pub(crate) addresses: Addresses,
    pub(crate) lists: Vec<Place>,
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
}

impl Command {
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
            Self::Show(Place::Settings) => Some(Keys::Settings),
            Self::ClearFilters
            | Self::Columns
            | Self::Source
            | Self::Import
            | Self::Export
            | Self::ExportTable(_)
            | Self::NewList
            | Self::Show(_)
            | Self::Category(_)
            | Self::Details(_)
            | Self::Charts(_)
            | Self::Addresses(_) => None,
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
        }
    }

    pub(crate) fn shown(self, system: System) -> String {
        let (key, has_shift) = match self {
            Self::Palette => ("P", true),
            Self::Settings => (",", false),
            Self::Find => ("F", false),
            Self::Filter => ("F", true),
            Self::Capture => ("E", false),
            Self::Pause => ("E", true),
            Self::Copy => ("C", false),
            Self::Sidebar => ("/", false),
            Self::Dismiss => (".", true),
        };
        match (system, has_shift) {
            (System::Mac, false) => format!("\u{2318}{key}"),
            (System::Mac, true) => format!("\u{21E7}\u{2318}{key}"),
            (System::Windows, false) => format!("Ctrl+{key}"),
            (System::Windows, true) => format!("Ctrl+Shift+{key}"),
        }
    }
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
        KeyBinding::new(binding(Keys::Settings), ShowSettings, None),
        KeyBinding::new(binding(Keys::Find), FindPeer, None),
        KeyBinding::new(binding(Keys::Filter), FilterPeers, None),
        KeyBinding::new(binding(Keys::Capture), ToggleCapture, None),
        KeyBinding::new(binding(Keys::Pause), PauseCapture, None),
        KeyBinding::new(binding(Keys::Copy), CopyAddress, None),
        KeyBinding::new(binding(Keys::Sidebar), ToggleSidebar, None),
        KeyBinding::new(binding(Keys::Dismiss), DismissNotice, None),
    ]);
    app.bind_keys(Step::VARIANTS.iter().flat_map(|step| {
        step.keys(System::CURRENT)
            .iter()
            .map(|keys| step.binding(keys))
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
                MenuItem::action(wording::MENU_COPY_ADDRESS, CopyAddress),
                MenuItem::action(wording::MENU_FIND_PEER, FindPeer),
                MenuItem::action(wording::MENU_FILTER_PEERS, FilterPeers),
            ]),
            Menu::new(wording::MENU_VIEW).items([
                MenuItem::action(wording::MENU_PALETTE, ShowPalette),
                MenuItem::action(wording::MENU_SIDEBAR, ToggleSidebar),
                MenuItem::action(wording::MENU_DETAILS, MoveDetails),
                MenuItem::action(wording::MENU_CHARTS, ToggleCharts),
                MenuItem::action(wording::MENU_ADDRESSES, ToggleAddresses),
            ]),
        ]);
    }
}

pub(crate) fn shortcuts() -> Vec<(String, String)> {
    [
        Command::Palette,
        Command::Show(Place::Settings),
        Command::Find,
        Command::Filter,
        Command::Capture(Control::Start),
        Command::Capture(Control::Pause),
        Command::Copy,
        Command::Sidebar(Sidebar::Hidden),
        Command::DismissNotice,
    ]
    .iter()
    .filter_map(|command| {
        let keys = command.keys()?;
        Some((wording::shortcut_for(command), keys.shown(System::CURRENT)))
    })
    .collect()
}

pub(crate) fn commands(offered: &Offered<'_>, query: &str) -> Vec<Command> {
    let words: Vec<String> = query.split_whitespace().map(str::to_lowercase).collect();
    let places = [
        Place::Everyone,
        Place::Joined,
        Place::Left,
        Place::NoDirectLink,
        Place::Services,
        Place::Hidden,
        Place::AllSaved,
    ]
    .into_iter()
    .chain(offered.lists.iter().cloned())
    .chain([Place::History, Place::Devices, Place::Settings]);
    offered
        .controls
        .iter()
        .copied()
        .map(Command::Capture)
        .chain([Command::Find, Command::Filter])
        .chain(offered.has_filters.then_some(Command::ClearFilters))
        .chain([
            Command::Columns,
            Command::Sidebar(offered.sidebar.other()),
            Command::Details(offered.details.other()),
            Command::Charts(offered.charts.other()),
            Command::Addresses(offered.addresses.other()),
        ])
        .chain(offered.has_selection.then_some(Command::Copy))
        .chain([
            Command::DismissNotice,
            Command::Source,
            Command::Import,
            Command::Export,
            Command::ExportTable(Format::Csv),
            Command::ExportTable(Format::Json),
            Command::NewList,
        ])
        .chain(places.map(Command::Show))
        .chain(Category::VARIANTS.iter().copied().map(Command::Category))
        .filter(|command| {
            let name = wording::command(command).to_lowercase();
            words.iter().all(|word| name.contains(word.as_str()))
        })
        .collect()
}

pub(crate) fn layer(
    commands: &[Command],
    chosen: usize,
    search: &Entity<InputState>,
    scroll: &ScrollHandle,
    tokens: Tokens,
    icon_side: f32,
    context: &Context<'_, Shell>,
) -> AnyElement {
    let rows = commands.iter().zip(0_u64..).map(|(command, order)| {
        let name = wording::command(command);
        let is_on = usize::try_from(order).is_ok_and(|place| place == chosen);
        let hint = command
            .keys()
            .map_or_else(String::new, |keys| keys.shown(System::CURRENT));
        let selector = format!("Command {name}");
        let hint_selector = format!("Keys {name} {hint}");
        let run = command.clone();
        div()
            .id(ElementId::NamedInteger("command".into(), order))
            .debug_selector(|| selector)
            .role(Role::MenuItem)
            .aria_label(name.clone())
            .aria_selected(is_on)
            .flex()
            .flex_none()
            .items_center()
            .h(px(ROW_HEIGHT))
            .px(px(tokens::HEADER_INSET))
            .cursor_pointer()
            .when(is_on, |row| {
                row.bg(tokens.solid).text_color(tokens.on_solid)
            })
            .when(!is_on, |row| row.hover(move |style| style.bg(tokens.hover)))
            .child(div().flex_1().min_w_0().truncate().child(name))
            .child(
                div()
                    .debug_selector(|| hint_selector)
                    .text_size(px(tokens::HEADING_SIZE))
                    .text_color(if is_on { tokens.on_solid } else { tokens.muted })
                    .child(hint),
            )
            .on_click(context.listener(move |shell, _, window, shell_context| {
                shell.run(run.clone(), window, shell_context);
            }))
    });
    let panel = div()
        .id("palette")
        .key_context(CONTEXT)
        .role(Role::Dialog)
        .aria_label(wording::PALETTE)
        .occlude()
        .flex()
        .flex_col()
        .w(px(PANEL_WIDTH))
        .bg(tokens.background)
        .border_1()
        .border_color(tokens.rule)
        .on_mouse_down(MouseButton::Left, |_, _, app| app.stop_propagation())
        .child(
            div()
                .debug_selector(|| format!("Field {}", wording::SEARCH_COMMANDS))
                .flex_none()
                .p(px(tokens::FACT_INSET))
                .border_b_1()
                .border_color(tokens.rule)
                .child(
                    Input::new(search)
                        .aria_label(wording::SEARCH_COMMANDS)
                        .appearance(false)
                        .prefix(Icon::Search.draw(tokens.faint, icon_side)),
                ),
        )
        .child(
            div()
                .id("palette-rows")
                .track_scroll(scroll)
                .flex()
                .flex_col()
                .max_h(px(rows_height()))
                .overflow_y_scroll()
                .children(rows)
                .when(commands.is_empty(), |list| {
                    list.child(
                        div()
                            .debug_selector(|| wording::NO_COMMANDS_MATCH.to_owned())
                            .p(px(tokens::HEADER_INSET))
                            .text_color(tokens.muted)
                            .child(wording::NO_COMMANDS_MATCH),
                    )
                }),
        );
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
