use crate::activity::Activity;
use crate::assets::Icon;
use crate::attention::{self, Arrival};
use crate::bar::{self, Reveal};
use crate::charts::{self, Areas, Hover, Metric, Sources};
use crate::choices::{
    self, Animation, Bar, Charts, Choice as _, Choices, Details, FirstRun, FontRole, Reopen,
    Resize, Rules, Sidebar, SidebarSide, SidebarSize, SidebarWidth, TextSize, Toward, WheelText,
    column_saved, section_saved,
};
use crate::clearing::{self, Clear};
use crate::columns::{self, Pin};
use crate::details::{self, Fact, FactRow, Field, Fields, Section};
use crate::empty::{self, Empty, Next};
use crate::engine::{self, Control, Engine, LOOK_INTERVAL, News};
use crate::filters::{self, FilterMenu, Filters};
use crate::first_run;
use crate::fit::{self, Arrangement};
use crate::flags::Flag;
use crate::held::Held;
use crate::keymap::{self, Keymap, Keys};
use crate::lists::{self, Arrange, Attend, Dragged};
use crate::menu::{self, Choice, Effect, Hiding, Listing, Menu, Room, Stop};
use crate::notices::{self, Opens, Reach, Unseen};
use crate::number::{Number, Pull};
use crate::pages::{self, History, Remembered};
use crate::palette::{
    self, Command, Item, Offered, One, Palette, Prompt, Scope, Step, System, Text,
};
use crate::panel;
use crate::parts;
use crate::peers::{self, Column, Sort, Status};
use crate::picker::{self, Act, Pick, Picker};
use crate::resume::{Placement, Resume};
use crate::saved::{self, Row, Saved};
use crate::search::Query;
use crate::selection::{Click, Pane, Selection};
use crate::settings::{self, Category, Change, Facts, Key, Level, Spot};
use crate::sidebar::{self, Place};
use crate::sparkline::{self, Chart, Look, PeerChart, Sparkline};
use crate::table::{self, Drag, Layout, Peer, Pins, Shown};
use crate::tokens::{self, Accent, Appearance, Inks, Tokens};
use crate::trail::{Trail, Visit, Way};
use crate::transfer::{self, Format, Import, Preview};
use crate::wording;
use gpui::{
    AnimationExt as _, AnyElement, App, Bounds, ClipboardItem, Context, Div, ElementId, Entity,
    FocusHandle, IntoElement, KeyDownEvent, Keystroke, MouseButton, MouseMoveEvent, MouseUpEvent,
    PathPromptOptions, Pixels, Point, Render, ScrollDelta, ScrollEvent, ScrollHandle,
    ScrollStrategy, SharedString, Stateful, UniformListScrollHandle, Window, canvas, div,
    prelude::*, px,
};
use gpui_component::input::{InputEvent, InputState};
use gpui_component::{ActiveTheme as _, WindowExt as _};
use sniffer_engine::alerts::AlertSettings;
use sniffer_engine::devices::Neighbourhood;
use sniffer_engine::effects::{Motion, TextScale, TextScaleWatch};
use sniffer_engine::formats::{self, DateStyle, Dates, Formats, Numbers};
use sniffer_engine::hiding::Target;
use sniffer_engine::setting::{PlaceColumn, PlaceColumns, Setting};
use sniffer_engine::sightings::{Sighting, Sightings};
use sniffer_engine::sniffer::Sniffer;
use sniffer_engine::storage::{
    Edit, EditError, ImportMode, ListName, Mark, NonEmptyText, NotebookFile, PeerHistory, Pending,
    Policy, Problem, SavedFile, SavedList, SettingValue,
};
use sniffer_engine::watch::View;
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::mem;
use std::net::IpAddr;
use std::ops::Range;
use std::rc::Rc;
use std::time::{Instant, SystemTime};
use strum::VariantArray as _;

#[cfg(test)]
mod tests;

const PANEL_BORDERS: f32 = 2.0;

pub(crate) type Area = Rc<Cell<Option<Bounds<Pixels>>>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Topic {
    Import,
    Other,
}

#[derive(Clone, Debug)]
struct Message {
    text: SharedString,
    topic: Topic,
}

impl From<String> for Message {
    fn from(text: String) -> Self {
        Self {
            text: text.into(),
            topic: Topic::Other,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) enum Overlay {
    Row(Menu),
    Picker(Picker),
    Palette(Palette),
    Filter(FilterMenu),
    Columns,
    Heading(Column, Point<Pixels>),
    Clear,
    Arrange(ListName, Point<Pixels>),
    Place(Place, Point<Pixels>),
    Delete(ListName, Point<Pixels>),
    Hide(Hiding, Point<Pixels>),
    Fact(Fact, Point<Pixels>),
}

impl Overlay {
    const fn is_menu(&self) -> bool {
        match self {
            Self::Row(_)
            | Self::Picker(_)
            | Self::Filter(_)
            | Self::Columns
            | Self::Heading(..)
            | Self::Clear
            | Self::Arrange(..)
            | Self::Place(..)
            | Self::Fact(..) => true,
            Self::Palette(_) | Self::Delete(..) | Self::Hide(..) => false,
        }
    }
}

pub(crate) struct Shell {
    engine: Engine,
    system: Appearance,
    motion: Motion,
    text_scale: TextScale,
    text_watch: Option<TextScaleWatch>,
    installed_fonts: BTreeSet<String>,
    formats: Formats,
    choices: Choices,
    sidebar_opened: Option<(Instant, u64)>,
    sidebar_drag: Option<(f32, SidebarWidth)>,
    sidebar_scroll: sidebar::Scroll,
    sidebar_folding: Option<sidebar::Folding>,
    pull: Option<Pull>,
    place: Place,
    before_settings: Place,
    spot: Spot,
    settings_search: Entity<InputState>,
    line_target: Entity<InputState>,
    text_size: Entity<InputState>,
    command_search: Entity<InputState>,
    command_scroll: ScrollHandle,
    menu_scroll: ScrollHandle,
    menu_stops: Vec<FocusHandle>,
    revealed: Option<usize>,
    source_search: Entity<InputState>,
    pub(crate) activity: Activity,
    filter_search: Entity<InputState>,
    rows_scroll: UniformListScrollHandle,
    lists_area: Area,
    hovered_heading: Option<sidebar::Group>,
    renaming: Option<sidebar::Renaming>,
    selected: Option<Selection>,
    sort: Option<Sort>,
    held: Option<Held>,
    pins: Pins,
    focus: FocusHandle,
    first_run_scope: FocusHandle,
    import_scope: FocusHandle,
    recorder: FocusHandle,
    fields: Fields,
    overlay: Option<Overlay>,
    focus_before_popup: Option<FocusHandle>,
    source_area: Area,
    filters: Filters,
    filter_area: Area,
    columns_area: Area,
    clear_area: Area,
    width: f32,
    height: f32,
    history: Option<History>,
    remembered: Option<PeerHistory>,
    devices: Neighbourhood,
    search: Entity<InputState>,
    import: Option<Import>,
    message: Option<Message>,
    chart_areas: Areas,
    chart_hover: Option<Hover>,
    peer_chart_area: Area,
    peer_chart_hover: Option<f32>,
    is_zoomed: bool,
    reveal: Reveal,
    is_strip_pressed: bool,
    #[cfg(target_os = "macos")]
    is_native_bar_shown: Option<bool>,
    wheel_pixels: f32,
    trail: Trail,
    first_run: Option<first_run::Step>,
    kept: Resume,
    placement: Placement,
    unseen: Unseen,
    badged: usize,
}

impl Shell {
    pub(crate) fn new(
        engine: Engine,
        window: &mut Window,
        context: &mut Context<'_, Self>,
    ) -> Self {
        context
            .on_focus_lost(window, |shell, lost_window, shell_context| {
                lost_window.focus(&shell.focus, shell_context);
            })
            .detach();
        context
            .observe_window_appearance(window, Self::follow_system)
            .detach();
        context
            .observe_window_activation(window, Self::follow_activation)
            .detach();
        context
            .observe_window_bounds(window, |shell, bounds_window, shell_context| {
                shell.placement = Placement::of(bounds_window, shell_context);
            })
            .detach();
        let closing = context.weak_entity();
        window.on_window_should_close(context, move |_, application| {
            let _kept = closing.update(application, |shell, shell_context| {
                shell.keep_placement(shell_context);
            });
            true
        });
        context
            .on_app_quit(|shell, shell_context| {
                shell.keep_placement(shell_context);
                shell.engine.stop();
                async {}
            })
            .detach();
        context
            .spawn_in(window, async move |shell, application| {
                loop {
                    application.background_executor().timer(LOOK_INTERVAL).await;
                    let is_open =
                        shell.update_in(application, |opened, opened_window, shell_context| {
                            let has_changed = opened.engine.follow();
                            let news = opened.engine.take_news();
                            opened.mark_arrivals(&news.arrivals, shell_context);
                            opened.raise(&news, opened_window, shell_context);
                            for tag in notices::activated() {
                                if let Some(opens) = Opens::parse(&tag) {
                                    opened.open(&opens, opened_window, shell_context);
                                }
                            }
                            opened.show_badge(opened_window);
                            if let Some(scale) =
                                opened.text_watch.as_mut().and_then(TextScaleWatch::changed)
                            {
                                opened.follow_system_text(scale, shell_context);
                            }
                            let is_sampled = opened.sample_activity(Instant::now());
                            if has_changed || is_sampled || !news.alerts.is_empty() {
                                shell_context.notify();
                            }
                        });
                    if is_open.is_err() {
                        break;
                    }
                }
            })
            .detach();
        let responding = context.weak_entity();
        let responded = window.window_handle();
        context.on_system_notification_response(move |response, app| {
            let Some(opens) = Opens::parse(&response.tag) else {
                return;
            };
            let _opened = responded.update(app, |_, response_window, response_app| {
                responding.update(response_app, |shell, shell_context| {
                    shell.open(&opens, response_window, shell_context);
                })
            });
        });
        let fields = Fields::new(window, context);
        context
            .subscribe_in(
                &fields.label,
                window,
                |shell, _, event: &InputEvent, _, shell_context| {
                    if matches!(event, InputEvent::PressEnter { .. } | InputEvent::Blur) {
                        shell.save(Field::Label, shell_context);
                    }
                },
            )
            .detach();
        context
            .subscribe_in(
                &fields.note,
                window,
                |shell, _, event: &InputEvent, _, shell_context| {
                    if matches!(event, InputEvent::PressEnter { .. } | InputEvent::Blur) {
                        shell.save(Field::Note, shell_context);
                    }
                },
            )
            .detach();
        context
            .subscribe_in(
                &fields.new_list,
                window,
                |shell, _, event: &InputEvent, input_window, shell_context| {
                    if matches!(event, InputEvent::PressEnter { .. }) {
                        shell.add_to_new_list(input_window, shell_context);
                    }
                },
            )
            .detach();
        let search =
            context.new(|input| InputState::new(window, input).placeholder(wording::SEARCH));
        context
            .subscribe(&search, |_, _, event: &InputEvent, shell_context| {
                if matches!(event, InputEvent::Change) {
                    shell_context.notify();
                }
            })
            .detach();
        let settings_search = context
            .new(|input| InputState::new(window, input).placeholder(wording::SEARCH_SETTINGS));
        context
            .subscribe_in(
                &settings_search,
                window,
                |shell, _, event: &InputEvent, event_window, shell_context| {
                    if matches!(event, InputEvent::PressEnter { .. }) {
                        shell.open_first_setting(event_window, shell_context);
                    } else if matches!(event, InputEvent::Change) {
                        shell_context.notify();
                    }
                },
            )
            .detach();
        let target = engine
            .sniffer()
            .map_or_else(String::new, |sniffer| sniffer.line_target().to_string());
        let line_target = context.new(|input| {
            InputState::new(window, input)
                .placeholder(Setting::LineTarget.default_text())
                .default_value(target)
        });
        context
            .subscribe_in(
                &line_target,
                window,
                |shell, _, event: &InputEvent, _, shell_context| {
                    if matches!(event, InputEvent::PressEnter { .. } | InputEvent::Blur) {
                        shell.save_line_target(shell_context);
                    }
                },
            )
            .detach();
        let command_search = context
            .new(|input| InputState::new(window, input).placeholder(wording::SEARCH_COMMANDS));
        context
            .subscribe(
                &command_search,
                |shell, _, event: &InputEvent, shell_context| {
                    if matches!(event, InputEvent::Change) {
                        if let Some(Overlay::Palette(palette)) = &mut shell.overlay {
                            palette.retyped();
                            shell.command_scroll.scroll_to_item(palette.chosen());
                        }
                        shell_context.notify();
                    }
                },
            )
            .detach();
        let source_search = context
            .new(|input| InputState::new(window, input).placeholder(wording::SEARCH_SOURCES));
        context
            .subscribe(
                &source_search,
                |shell, _, event: &InputEvent, shell_context| {
                    if matches!(event, InputEvent::Change)
                        && let Some(Overlay::Picker(picker)) = &mut shell.overlay
                    {
                        picker.highlighted = 0;
                        shell.menu_scroll.scroll_to_item(0);
                        shell_context.notify();
                    }
                },
            )
            .detach();
        let saved = engine
            .sniffer()
            .map_or_else(BTreeMap::new, Sniffer::window_choices);
        let filter_search = context
            .new(|input| InputState::new(window, input).placeholder(wording::SEARCH_FILTERS));
        context
            .subscribe(
                &filter_search,
                |shell, _, event: &InputEvent, shell_context| {
                    if matches!(event, InputEvent::Change)
                        && let Some(Overlay::Filter(menu)) = &mut shell.overlay
                    {
                        menu.highlighted = 0;
                        shell.menu_scroll.scroll_to_item(0);
                        shell_context.notify();
                    }
                },
            )
            .detach();
        let choices = Choices::read(&saved);
        let text_size = context.new(|input| {
            InputState::new(window, input).default_value(choices.text.number().to_string())
        });
        context
            .subscribe_in(
                &text_size,
                window,
                |shell, _, event: &InputEvent, event_window, shell_context| {
                    if matches!(event, InputEvent::PressEnter { .. } | InputEvent::Blur) {
                        shell.save_text_size(event_window, shell_context);
                    }
                },
            )
            .detach();
        keymap::bind(context, Keymap::read(&saved));
        let kept = Resume::read(&saved, engine.lists(), &choices.hidden);
        let unseen = kept.unseen.clone();
        context.observe_self(Self::keep).detach();
        let opening = (choices.first_run == FirstRun::Unseen && engine.notebook().is_ok())
            .then_some(first_run::Step::Welcome);
        let (text_scale, text_watch) = choices::system_text();
        let mut shell = Self {
            engine,
            system: Appearance::of(window.appearance()),
            motion: choices::system_motion(Motion::Animated),
            text_scale,
            text_watch,
            formats: Formats::default(),
            installed_fonts: window
                .text_system()
                .all_font_names()
                .into_iter()
                .chain([tokens::SANS, tokens::MONO].map(str::to_owned))
                .collect(),
            choices,
            sidebar_opened: None,
            sidebar_drag: None,
            sidebar_scroll: sidebar::Scroll::new(),
            sidebar_folding: None,
            pull: None,
            place: Place::Everyone,
            before_settings: Place::Everyone,
            spot: Spot {
                category: kept.category,
                ..Spot::default()
            },
            settings_search,
            line_target,
            text_size,
            command_search,
            command_scroll: ScrollHandle::new(),
            menu_scroll: ScrollHandle::new(),
            menu_stops: Vec::new(),
            revealed: None,
            source_search,
            activity: Activity::default(),
            filter_search,
            rows_scroll: UniformListScrollHandle::new(),
            lists_area: Area::default(),
            hovered_heading: None,
            renaming: None,
            selected: None,
            sort: kept.sort,
            held: None,
            pins: Pins {
                pinned: kept.pinned,
                ..Pins::default()
            },
            focus: context.focus_handle(),
            first_run_scope: context.focus_handle(),
            import_scope: context.focus_handle(),
            recorder: context.focus_handle(),
            fields,
            overlay: None,
            focus_before_popup: None,
            source_area: Area::default(),
            filters: kept.filters.clone(),
            filter_area: Area::default(),
            columns_area: Area::default(),
            clear_area: Area::default(),
            width: f32::from(window.viewport_size().width),
            height: f32::from(window.viewport_size().height),
            history: None,
            remembered: None,
            devices: Neighbourhood::default(),
            search,
            import: None,
            message: None,
            chart_areas: Areas::default(),
            chart_hover: None,
            peer_chart_area: Area::default(),
            peer_chart_hover: None,
            is_zoomed: false,
            reveal: Reveal::Tucked,
            is_strip_pressed: false,
            #[cfg(target_os = "macos")]
            is_native_bar_shown: None,
            wheel_pixels: 0.0,
            trail: Trail::default(),
            first_run: opening,
            kept,
            placement: Placement::of(window, context),
            unseen,
            badged: 0,
        };
        shell.choose(shell.kept.place.clone(), context);
        shell.restyle(context);
        shell.say_missing_fonts(window, context);
        window.focus(&shell.focus, context);
        shell
    }

    fn resume(&self) -> Resume {
        Resume {
            place: if self.place == Place::Settings {
                self.before_settings.clone()
            } else {
                self.place.clone()
            },
            sort: self.sort,
            pinned: self.pins.pinned,
            filters: self.filters.clone(),
            category: self.spot.category,
            unseen: self.unseen.clone(),
        }
    }

    fn keep(&mut self, context: &mut Context<'_, Self>) {
        let now = self.resume();
        if now == self.kept || self.engine.notebook().is_err() {
            return;
        }
        let changes = now.changed_since(&self.kept);
        self.kept = now;
        self.submit(Edit::Set(changes), context);
    }

    fn keep_placement(&self, context: &Context<'_, Self>) {
        if self.choices.reopen == Reopen::InPlace && self.engine.notebook().is_ok() {
            self.submit(Edit::Set(self.placement.saved()), context);
        }
    }

    pub(crate) fn go_to_step(&mut self, step: first_run::Step, context: &mut Context<'_, Self>) {
        if step == first_run::Step::Console {
            self.devices = self.neighbourhood();
        }
        self.first_run = Some(step);
        context.notify();
    }

    pub(crate) fn next_step(&mut self, window: &mut Window, context: &mut Context<'_, Self>) {
        match self.first_run.and_then(first_run::Step::next) {
            Some(step) => self.go_to_step(step, context),
            None => self.close_first_run(window, context),
        }
    }

    pub(crate) fn close_first_run(&mut self, window: &mut Window, context: &mut Context<'_, Self>) {
        self.first_run = None;
        if self.choices.first_run != FirstRun::Seen && self.engine.notebook().is_ok() {
            self.choices.first_run = FirstRun::Seen;
            if let Some(value) = FirstRun::Seen.saved() {
                self.submit(Edit::from(value), context);
            }
        }
        window.focus(&self.focus, context);
        context.notify();
    }

    fn offered(&self) -> Vec<Control> {
        self.engine.view().map_or_else(Vec::new, |view| {
            Control::VARIANTS
                .iter()
                .copied()
                .filter(|control| {
                    control.is_offered(&view.capture) && control.can_act(&view.capture)
                })
                .collect()
        })
    }

    fn list_places(&self) -> Vec<Place> {
        self.engine
            .lists()
            .iter()
            .map(|list| Place::List(SharedString::from(list.name.text().to_owned())))
            .collect()
    }

    pub(crate) fn commands(&self, scope: Scope, context: &App) -> Vec<Command> {
        let controls = self.offered();
        let clears = self.clears();
        let lists = self.list_places();
        let pins = if self.place.is_session() {
            columns::pins(&self.layout_across(self.width), self.pins.pinned).collect()
        } else {
            Vec::new()
        };
        let offered = Offered {
            pins,
            facts: self.fact_rows().into_iter().map(|row| row.fact).collect(),
            controls: &controls,
            has_selection: self.selected.is_some(),
            has_filters: !self.filters.is_empty(),
            clears: &clears,
            sidebar: self.choices.sidebar,
            bar: self.choices.bar,
            details: self.choices.details,
            charts: self.choices.charts,
            addresses: self.choices.addresses,
            lists,
            settings: settings::commands(&self.facts(context)),
            ways: [Way::Back, Way::Forward]
                .into_iter()
                .filter(|&way| self.trail.can_go(way))
                .collect(),
            people: self.people(),
            row: self
                .selected()
                .map_or_else(Vec::new, |address| self.choices(address)),
            arranging: self
                .engine
                .lists()
                .iter()
                .find(|saved| self.place == Place::List(saved.name.text().to_owned().into()))
                .map_or_default(|saved| {
                    let held = self.engine.attention_of(saved.name.text());
                    lists::arrangements(&saved.name, (self.engine.lists(), held))
                }),
        };
        palette::commands(&offered, scope, &self.command_search.read(context).value())
    }

    fn people(&self) -> Vec<palette::Person> {
        let notebook = self.engine.notebook().ok();
        let addresses = self.choices.addresses;
        let person = |address: IpAddr, presence, flag| palette::Person {
            address,
            shown: wording::address(address, addresses).into(),
            label: notebook
                .and_then(|known| known.labels.get(&address))
                .map(|text| SharedString::from(text.clone())),
            note: notebook
                .and_then(|known| known.notes.get(&address))
                .map(|text| SharedString::from(text.clone())),
            presence,
            flag,
        };
        let flag_of = |sighting: &Sighting| Flag::of(&sighting.country.as_ref()?.code);
        let here: Vec<palette::Person> = self.engine.view().map_or_else(Vec::new, |view| {
            view.sightings
                .rows
                .iter()
                .map(|sighting| {
                    let status = Status::of(sighting, &view.sightings);
                    person(
                        sighting.address,
                        palette::Presence::Here(status),
                        flag_of(sighting),
                    )
                })
                .collect()
        });
        let saved: Vec<IpAddr> = notebook
            .into_iter()
            .flat_map(|known| {
                known
                    .labels
                    .keys()
                    .chain(known.notes.keys())
                    .chain(known.lists.keys())
                    .copied()
            })
            .filter(|address| here.iter().all(|found| found.address != *address))
            .collect::<BTreeSet<IpAddr>>()
            .into_iter()
            .collect();
        let away = self
            .engine
            .sniffer()
            .map_or_default(|sniffer| sniffer.sightings_of(&saved).rows);
        here.into_iter()
            .chain(saved.into_iter().map(|address| {
                let flag = away
                    .iter()
                    .find(|sighting| sighting.address == address)
                    .and_then(flag_of);
                person(address, palette::Presence::NotHere, flag)
            }))
            .collect()
    }

    fn go_to_peer(
        &mut self,
        address: IpAddr,
        window: &mut Window,
        context: &mut Context<'_, Self>,
    ) {
        let place = self
            .engine
            .view()
            .and_then(|view| {
                let sighting = view
                    .sightings
                    .rows
                    .iter()
                    .find(|sighting| sighting.address == address)?;
                let status = Status::of(sighting, &view.sightings);
                if self.place.holds(sighting, status) {
                    Some(self.place.clone())
                } else {
                    Place::in_session(sighting, status)
                }
            })
            .unwrap_or(Place::AllSaved);
        self.choose(place, context);
        self.select(address, window, context);
    }

    pub(crate) fn open_palette(
        &mut self,
        scope: Scope,
        window: &mut Window,
        context: &mut Context<'_, Self>,
    ) {
        self.overlay = Some(Overlay::Palette(Palette::new(palette::Shown::Commands(
            scope,
        ))));
        self.show_field(SharedString::default(), window, context);
    }

    fn toggle_palette(
        &mut self,
        scope: Scope,
        window: &mut Window,
        context: &mut Context<'_, Self>,
    ) {
        let is_open = matches!(
            &self.overlay,
            Some(Overlay::Palette(palette))
                if scope == Scope::Everything
                    || matches!(palette.shown(), palette::Shown::Commands(shown) if *shown == scope)
        );
        if is_open {
            self.close_palette(window, context);
        } else {
            self.open_palette(scope, window, context);
        }
    }

    pub(crate) fn ask(
        &mut self,
        shown: palette::Shown,
        window: &mut Window,
        context: &mut Context<'_, Self>,
    ) {
        let start = shown.start();
        match &mut self.overlay {
            Some(Overlay::Palette(palette)) => {
                let typed = self.command_search.read(context).value();
                palette.push(shown, typed);
            }
            _ => self.overlay = Some(Overlay::Palette(Palette::new(shown))),
        }
        self.show_field(start, window, context);
    }

    fn show_field(
        &self,
        typed: SharedString,
        window: &mut Window,
        context: &mut Context<'_, Self>,
    ) {
        let Some(Overlay::Palette(palette)) = &self.overlay else {
            return;
        };
        let placeholder = palette::placeholder(palette.shown());
        let is_recording = matches!(palette.shown(), palette::Shown::Shortcut(_));
        self.command_scroll.scroll_to_item(palette.chosen());
        self.command_search.update(context, |input, input_context| {
            input.set_placeholder(placeholder, window, input_context);
            input.set_value(typed, window, input_context);
            if !is_recording {
                input.focus(window, input_context);
            }
        });
        if is_recording {
            window.focus(&self.recorder, context);
        }
        context.notify();
    }

    fn back(&mut self, window: &mut Window, context: &mut Context<'_, Self>) {
        let Some(Overlay::Palette(palette)) = &mut self.overlay else {
            return;
        };
        match palette.back() {
            Some(typed) => self.show_field(typed, window, context),
            None => self.close_palette(window, context),
        }
    }

    pub(crate) fn palette_rows(&self, context: &App) -> Vec<palette::Row> {
        let Some(Overlay::Palette(palette)) = &self.overlay else {
            return Vec::new();
        };
        match palette.shown() {
            palette::Shown::Commands(scope) => self
                .commands(*scope, context)
                .into_iter()
                .map(palette::Row::Command)
                .collect(),
            step @ (palette::Shown::Text(_)
            | palette::Shown::One(_)
            | palette::Shown::Several(_)
            | palette::Shown::Shortcut(_)) => step.rows(&self.command_search.read(context).value()),
        }
    }

    pub(crate) fn highlighted(&self, context: &App) -> Option<palette::Row> {
        let Some(Overlay::Palette(palette)) = &self.overlay else {
            return None;
        };
        let rows = self.palette_rows(context);
        rows.get(palette.chosen().min(rows.len().saturating_sub(1)))
            .cloned()
    }

    pub(crate) fn pick_row(
        &mut self,
        row: &palette::Row,
        window: &mut Window,
        context: &mut Context<'_, Self>,
    ) {
        let typed = self.command_search.read(context).value();
        let Some(Overlay::Palette(palette)) = &mut self.overlay else {
            return;
        };
        match (palette.shown_mut(), row) {
            (_, palette::Row::Command(command)) => {
                self.run(command.clone(), window, context);
            }
            (palette::Shown::Several(several), palette::Row::Item(place)) => {
                several.toggle(*place);
                context.notify();
            }
            (palette::Shown::Several(several), palette::Row::Offer(_)) => {
                several.add(&typed);
                palette.retyped();
                self.show_field(SharedString::default(), window, context);
            }
            (palette::Shown::Text(_) | palette::Shown::Several(_), palette::Row::Confirm)
            | (palette::Shown::One(_), palette::Row::Item(_)) => {
                self.reply(row, typed.to_string(), window, context);
            }
            _ => {}
        }
    }

    fn confirm_ticked(&mut self, window: &mut Window, context: &mut Context<'_, Self>) {
        if let Some(Overlay::Palette(palette)) = &self.overlay
            && matches!(palette.shown(), palette::Shown::Several(_))
        {
            self.reply(&palette::Row::Confirm, String::new(), window, context);
        }
    }

    fn reply(
        &mut self,
        row: &palette::Row,
        typed: String,
        window: &mut Window,
        context: &mut Context<'_, Self>,
    ) {
        let Some(Overlay::Palette(mut palette)) = self.overlay.take() else {
            return;
        };
        let given = match (palette.shown(), row) {
            (palette::Shown::Text(text), palette::Row::Confirm) => {
                text.reply.clone().give(self, typed, window, context)
            }
            (palette::Shown::One(one), palette::Row::Item(place)) => {
                one.reply.clone().give(self, *place, window, context)
            }
            (palette::Shown::Several(several), palette::Row::Confirm) => several
                .reply
                .clone()
                .give(self, several.ticked(), window, context),
            _ => Ok(()),
        };
        match given {
            Ok(()) if self.overlay.is_none() => window.focus(&self.focus, context),
            Ok(()) => {}
            Err(reason) => {
                palette.refuse(reason);
                self.overlay = Some(Overlay::Palette(palette));
            }
        }
        context.notify();
    }

    pub(crate) fn ask_list_name(&mut self, window: &mut Window, context: &mut Context<'_, Self>) {
        let question = Text::new(
            Prompt::new(wording::NEW_LIST, wording::LIST_NAME),
            "",
            wording::CREATE_LIST,
            |shell, typed, _, shell_context| shell.make_list(&typed, shell_context),
        );
        self.ask(palette::Shown::Text(question), window, context);
    }

    fn ask_lists(&mut self, window: &mut Window, context: &mut Context<'_, Self>) {
        let Some(peers) = self.selected.as_ref().map(Selection::peers) else {
            return;
        };
        let choices: Vec<palette::Choice<ListName>> = self
            .engine
            .lists()
            .iter()
            .map(|list| palette::Choice {
                item: Item::new(list.name.text().to_owned()),
                value: list.name.clone(),
                is_ticked: self.are_all_on(&peers, list.name.text()),
            })
            .collect();
        let held: Vec<ListName> = choices
            .iter()
            .filter(|choice| choice.is_ticked)
            .map(|choice| choice.value.clone())
            .collect();
        let question = palette::Several::new(
            (
                Prompt::new(wording::ADD_TO_LIST, wording::FILTER_LISTS),
                wording::SAVE_LISTS,
            ),
            choices,
            Some(wording::new_list_named),
            move |shell, picked, _, shell_context| {
                shell.put_on_lists(&peers, &held, picked, shell_context)
            },
        );
        self.ask(palette::Shown::Several(question), window, context);
    }

    fn put_on_lists(
        &self,
        peers: &BTreeSet<IpAddr>,
        held: &[ListName],
        picked: palette::Picked<ListName>,
        context: &Context<'_, Self>,
    ) -> Result<(), SharedString> {
        let mut ticked = picked.ticked;
        for typed in &picked.typed {
            ticked.push(ListName::parse(typed).map_err(|error| wording::edit_error(&error))?);
        }
        let removals = held
            .iter()
            .filter(|list| !ticked.contains(list))
            .map(|list| Edit::RemoveFromList {
                list: list.clone(),
                peers: peers.clone(),
            });
        let additions = ticked
            .iter()
            .filter(|list| !held.contains(list))
            .map(|list| Edit::AddToList {
                list: list.clone(),
                peers: peers.clone(),
            });
        let edits: Vec<Edit> = removals.chain(additions).collect();
        if !edits.is_empty()
            && let Some(pending) = self.engine.edit_together(edits)
        {
            Self::answer(pending, context);
        }
        Ok(())
    }

    fn session_people(&self) -> Vec<palette::Choice<IpAddr>> {
        let Some(view) = self.engine.view() else {
            return Vec::new();
        };
        let notebook = self.engine.notebook().ok();
        let addresses = self.choices.addresses;
        view.sightings
            .rows
            .iter()
            .filter(|sighting| {
                Place::Everyone.holds(sighting, Status::of(sighting, &view.sightings))
            })
            .map(|sighting| {
                let address = sighting.address;
                let shown = wording::address(address, addresses);
                let label = notebook.and_then(|known| known.labels.get(&address));
                let item = match label {
                    Some(text) => Item::new(text.clone()).with_subtitle(shown),
                    None => Item::new(shown),
                };
                palette::Choice {
                    item,
                    value: address,
                    is_ticked: false,
                }
            })
            .collect()
    }

    pub(crate) fn ask_add_from_session(
        &mut self,
        list: ListName,
        window: &mut Window,
        context: &mut Context<'_, Self>,
    ) {
        let question = palette::Several::new(
            (
                Prompt::new(wording::add_to_named(list.text()), wording::FILTER_PEOPLE),
                wording::ADD_PEOPLE,
            ),
            self.session_people(),
            None,
            move |shell, picked, _, shell_context| {
                let peers: BTreeSet<IpAddr> = picked.ticked.into_iter().collect();
                if !peers.is_empty() {
                    shell.submit(
                        Edit::AddToList {
                            list: list.clone(),
                            peers,
                        },
                        shell_context,
                    );
                }
                Ok(())
            },
        );
        self.ask(palette::Shown::Several(question), window, context);
    }

    fn ask_rename(&mut self, list: ListName, window: &mut Window, context: &mut Context<'_, Self>) {
        let start = list.text().to_owned();
        let question = Text::new(
            Prompt::new(wording::RENAME_LIST, wording::LIST_NAME),
            start,
            wording::RENAME_LIST,
            move |shell, typed, _, shell_context| shell.rename_list(&list, &typed, shell_context),
        );
        self.ask(palette::Shown::Text(question), window, context);
    }

    pub(crate) fn rename_in_place(
        &mut self,
        list: ListName,
        window: &mut Window,
        context: &mut Context<'_, Self>,
    ) {
        let start = list.text().to_owned();
        let field = context.new(|input| InputState::new(window, input));
        field.update(context, |input, input_context| {
            input.set_value(start, window, input_context);
            input.focus(window, input_context);
            input.select_all(window, input_context);
        });
        context
            .subscribe_in(
                &field,
                window,
                |shell, typed, event: &InputEvent, event_window, shell_context| match event {
                    InputEvent::PressEnter { .. } => {
                        shell.finish_renaming(typed, true, event_window, shell_context);
                    }
                    InputEvent::Blur => {
                        shell.finish_renaming(typed, false, event_window, shell_context);
                    }
                    InputEvent::Change | InputEvent::Focus => {}
                },
            )
            .detach();
        self.overlay = None;
        self.renaming = Some(sidebar::Renaming {
            list,
            field,
            refusal: None,
        });
        context.notify();
    }

    fn keep_renaming(&mut self, context: &Context<'_, Self>) {
        if let Some(renaming) = self.renaming.take() {
            let _kept = self.renamed(&renaming.list, &renaming.field, context);
        }
    }

    fn renamed(
        &mut self,
        list: &ListName,
        field: &Entity<InputState>,
        context: &Context<'_, Self>,
    ) -> Result<(), SharedString> {
        let text = field.read(context).value().to_string();
        if text == list.text() {
            Ok(())
        } else {
            self.rename_list(list, &text, context)
        }
    }

    fn finish_renaming(
        &mut self,
        typed: &Entity<InputState>,
        is_confirmed: bool,
        window: &mut Window,
        context: &mut Context<'_, Self>,
    ) {
        let Some(renaming) = self.renaming.as_ref().filter(|shown| shown.field == *typed) else {
            return;
        };
        let list = renaming.list.clone();
        let outcome = self.renamed(&list, typed, context);
        match outcome {
            Err(refusal) if is_confirmed => {
                if let Some(shown) = &mut self.renaming {
                    shown.refusal = Some(refusal);
                }
            }
            Ok(()) | Err(_) => {
                self.renaming = None;
                if is_confirmed {
                    window.focus(&self.focus, context);
                }
            }
        }
        context.notify();
    }

    fn rename_list(
        &mut self,
        list: &ListName,
        typed: &str,
        context: &Context<'_, Self>,
    ) -> Result<(), SharedString> {
        let to = ListName::parse(typed).map_err(|error| wording::edit_error(&error))?;
        if to != *list && self.engine.lists().iter().any(|saved| saved.name == to) {
            return Err(wording::edit_error(&EditError::ListExists).into());
        }
        let from = Place::List(list.text().to_owned().into());
        let renamed = Place::List(to.text().to_owned().into());
        if self.place == from {
            self.place = renamed.clone();
        }
        self.unseen.rename(&from, &renamed);
        self.submit(
            Edit::RenameList {
                list: list.clone(),
                to,
            },
            context,
        );
        Ok(())
    }

    fn make_list(&self, typed: &str, context: &Context<'_, Self>) -> Result<(), SharedString> {
        let name = ListName::parse(typed).map_err(|error| wording::edit_error(&error))?;
        if self.engine.lists().iter().any(|list| list.name == name) {
            return Err(wording::edit_error(&EditError::ListExists).into());
        }
        self.submit(Edit::MakeList(name), context);
        Ok(())
    }

    pub(crate) fn close_palette(&mut self, window: &mut Window, context: &mut Context<'_, Self>) {
        self.overlay = None;
        window.focus(&self.focus, context);
        context.notify();
    }

    pub(crate) fn run(
        &mut self,
        command: Command,
        window: &mut Window,
        context: &mut Context<'_, Self>,
    ) {
        match self.overlay {
            Some(Overlay::Palette(_)) if !command.asks() => self.close_palette(window, context),
            Some(Overlay::Heading(..) | Overlay::Clear) => self.overlay = None,
            Some(_) | None => {}
        }
        match command {
            Command::Palette => self.open_palette(Scope::Everything, window, context),
            Command::GoTo => self.ask(palette::Shown::Commands(Scope::GoTo), window, context),
            Command::Row(choice) => {
                if let Some(address) = self.selected() {
                    let position = palette::spot(self.width);
                    self.choose_from_menu(Menu { address, position }, &choice, window, context);
                }
            }
            Command::Arrange(list, arrange) => self.arrange(&list, arrange, window, context),
            Command::Pin(pin) => self.pin(pin, context),
            Command::CopyFact(fact) => self.copy_fact(fact, window, context),
            Command::ChangeShortcut => self.ask_which_shortcut(window, context),
            Command::CopyVersion => {
                context.write_to_clipboard(ClipboardItem::new_string(wording::version_info()));
            }
            Command::CopyDebug => {
                let saved = self
                    .engine
                    .notebook()
                    .map_or(0, |notebook| saved::count(notebook, None));
                let info = wording::debug_info(
                    self.engine.view(),
                    (self.engine.lists().len(), saved),
                    self.choices.addresses,
                );
                context.write_to_clipboard(ClipboardItem::new_string(info));
            }
            Command::GoToPage(page) => {
                if let Some(place) = page.place(self.list_places()) {
                    self.choose(place, context);
                }
            }
            Command::Capture(control) => self.act(control, context),
            Command::Find => self.find(window, context),
            Command::Filter => {
                if !self.place.is_session() {
                    self.place = Place::Everyone;
                }
                self.open_filter(None, window, context);
            }
            Command::ClearFilters => self.clear_filter(None, context),
            Command::Clear(clear) => self.clear(clear, context),
            Command::Columns => {
                if !self.place.is_session() {
                    self.place = Place::Everyone;
                }
                self.open_columns(window, context);
            }
            Command::Undo => self.undo(window, context),
            Command::Copy => {
                if let Some(address) = self.selected() {
                    context.write_to_clipboard(ClipboardItem::new_string(address.to_string()));
                }
            }
            Command::DismissNotice => {
                if let Some(newest) = window.notifications(context).last() {
                    newest.update(context, |notice, notice_context| {
                        notice.dismiss(window, notice_context);
                    });
                } else {
                    self.message = None;
                }
            }
            Command::Source => self.open_picker(window, context),
            Command::Import => self.choose_import(context),
            Command::Export => self.export(context),
            Command::ExportTable(format) => self.export_table(format, window, context),
            Command::NewList => self.ask_list_name(window, context),
            Command::AddToList => self.ask_lists(window, context),
            Command::Show(place) => self.choose(place, context),
            Command::Category(category) => {
                self.choose(Place::Settings, context);
                self.choose_category(category, window, context);
            }
            Command::Sidebar(sidebar) => {
                self.change_setting(Change::Sidebar(sidebar), window, context);
            }
            Command::Details(details) => {
                self.change_setting(Change::Details(details), window, context);
            }
            Command::Charts(charts) => {
                self.change_setting(Change::Charts(charts), window, context);
            }
            Command::Addresses(addresses) => {
                self.change_setting(Change::Addresses(addresses), window, context);
            }
            Command::Setting(next) => self.change_setting(next.change, window, context),
            Command::Zoom => self.is_zoomed = !self.is_zoomed,
            Command::RowMenu => self.open_row_menu(window, context),
            Command::Navigate(way) => self.navigate(way, window, context),
            Command::TextSize(resize) => {
                let text = self.choices.text.after(resize);
                self.change_setting(Change::TextSize(text), window, context);
            }
            Command::SwitchAppearance => {
                let theme = match self.appearance() {
                    Appearance::Light => choices::Theme::Dark,
                    Appearance::Dark => choices::Theme::Light,
                };
                self.change_setting(Change::Theme(theme), window, context);
            }
            Command::ChangeColorway => self.ask_colorway(window, context),
            Command::OpenFirstRun => self.go_to_step(first_run::Step::Welcome, context),
            Command::CheckCaptureSetup => self.go_to_step(first_run::Step::Capture, context),
            Command::RevealTitleBar => {
                if self.choices.bar != Bar::Always {
                    self.reveal = match self.reveal {
                        Reveal::Tucked => Reveal::Out,
                        Reveal::Out => Reveal::Tucked,
                    };
                }
            }
            Command::Peer(person) => self.go_to_peer(person.address, window, context),
        }
        context.notify();
    }

    fn visit(&self) -> Visit {
        Visit {
            place: self.place.clone(),
            peer: self.selected(),
            filters: self.filters.clone(),
        }
    }

    fn navigate(&mut self, way: Way, window: &mut Window, context: &mut Context<'_, Self>) {
        let Some(visit) = self.trail.go(way) else {
            return;
        };
        self.overlay = None;
        self.choose(visit.place, context);
        self.filters = visit.filters;
        match visit.peer {
            Some(peer) => self.select(peer, window, context),
            None => self.close_details(window, context),
        }
    }

    fn listing(&self, window: &Window) -> Option<Listing> {
        Some(match self.overlay.as_ref()? {
            Overlay::Row(shown) => menu::row(*shown, self.choices(shown.address)),
            Overlay::Fact(fact, position) => menu::fact(*fact, *position),
            Overlay::Place(place, position) => {
                sidebar::place_menu((place, *position), &self.list_places())
            }
            Overlay::Arrange(list, position) => lists::arrange_menu(
                (list, *position),
                (self.engine.lists(), self.engine.attention_of(list.text())),
            ),
            Overlay::Heading(column, position) => {
                columns::heading_menu((*column, *position), &self.layout(window), self.pins.pinned)
            }
            Overlay::Clear => clearing::menu(
                self.clear_area
                    .get()
                    .map_or_else(Point::default, |area| area.bottom_left()),
                &self.clears(),
            ),
            Overlay::Picker(_)
            | Overlay::Palette(_)
            | Overlay::Filter(_)
            | Overlay::Columns
            | Overlay::Delete(..)
            | Overlay::Hide(..) => return None,
        })
    }

    pub(crate) fn carry_out(
        &mut self,
        effect: Effect,
        window: &mut Window,
        context: &mut Context<'_, Self>,
    ) {
        match effect {
            Effect::Row(shown, choice) => self.choose_from_menu(shown, &choice, window, context),
            Effect::Fact(fact) => self.copy_fact(fact, window, context),
            Effect::Command(command) => {
                self.close_overlay(context);
                self.run(command, window, context);
            }
            Effect::Arrange(list, arrange) => self.arrange(&list, arrange, window, context),
            Effect::Pin(pin) => self.pin(pin, context),
        }
    }

    pub(crate) fn press(
        &mut self,
        keys: Keys,
        window: &mut Window,
        context: &mut Context<'_, Self>,
    ) {
        let keymap = keymap::keymap(context);
        let picked = self.listing(window).and_then(|listing| {
            listing
                .answering(keys, &keymap)
                .map(|entry| entry.effect.clone())
        });
        if let Some(effect) = picked {
            self.carry_out(effect, window, context);
            return;
        }
        match (keys, keys.command()) {
            (Keys::Palette, _) => self.toggle_palette(Scope::Everything, window, context),
            (Keys::GoTo, _) => self.toggle_palette(Scope::GoTo, window, context),
            (Keys::Settings, _) if self.place == Place::Settings => {
                self.leave_settings(window, context);
            }
            (Keys::Capture, _) => self.run_first([Control::Start, Control::Stop], window, context),
            (Keys::Pause, _) => self.run_first([Control::Pause, Control::Resume], window, context),
            (Keys::Sidebar, _) => {
                let other = self.choices.sidebar.other();
                self.run(Command::Sidebar(other), window, context);
            }
            (Keys::Details, _) => {
                let other = self.choices.details.other();
                self.run(Command::Details(other), window, context);
            }
            (Keys::Charts, _) => {
                let other = self.choices.charts.other();
                self.run(Command::Charts(other), window, context);
            }
            (Keys::Addresses, _) => {
                let other = self.choices.addresses.other();
                self.run(Command::Addresses(other), window, context);
            }
            (_, Some(command)) => self.run(command, window, context),
            (_, None) => {}
        }
    }

    fn run_first(
        &mut self,
        wanted: [Control; 2],
        window: &mut Window,
        context: &mut Context<'_, Self>,
    ) {
        let offered = self.offered();
        if let Some(control) = wanted.into_iter().find(|control| offered.contains(control)) {
            self.run(Command::Capture(control), window, context);
        }
    }

    fn find(&mut self, window: &mut Window, context: &mut Context<'_, Self>) {
        if self.place == Place::Settings {
            self.overlay = None;
            self.settings_search
                .update(context, |input, input_context| {
                    input.focus(window, input_context);
                });
            context.notify();
            return;
        }
        if self.place == Place::Devices {
            self.place = Place::Everyone;
        }
        self.overlay = None;
        self.search.update(context, |input, input_context| {
            input.focus(window, input_context);
        });
        context.notify();
    }

    fn order(&self, context: &App) -> Vec<IpAddr> {
        let query = self.query(context);
        if let Some(saved) = self.saved(&query) {
            return saved
                .rows()
                .into_iter()
                .filter_map(|row| match row {
                    Row::Person(address) => Some(address),
                    Row::Heading(..) => None,
                })
                .collect();
        }
        let notebook = self.engine.notebook().ok();
        if self.place == Place::History {
            return self.history.as_ref().map_or_else(Vec::new, |history| {
                history
                    .rows(&query, notebook)
                    .into_iter()
                    .map(|summary| summary.address)
                    .collect()
            });
        }
        let Some(view) = self.engine.view() else {
            return Vec::new();
        };
        self.peer_rows_shown(view, &query)
            .into_iter()
            .filter_map(|index| view.sightings.rows.get(index))
            .map(|sighting| sighting.address)
            .collect()
    }

    fn count(&self, context: &App) -> Option<String> {
        let all = match &self.place {
            Place::AllSaved => saved::count(self.engine.notebook().ok()?, None),
            Place::List(name) => saved::count(self.engine.notebook().ok()?, Some(name)),
            Place::Everyone
            | Place::Joined
            | Place::Left
            | Place::NoDirectLink
            | Place::Services
            | Place::Hidden => peers::count(&self.engine.view()?.sightings, &self.place),
            Place::History | Place::Devices | Place::Settings => return None,
        };
        (all > 0).then(|| wording::shown_of(self.order(context).len(), all))
    }

    fn peer_rows_shown(&self, view: &View, query: &Query) -> Vec<usize> {
        let rows = table::rows(
            view,
            (&self.place, self.sort),
            query,
            (self.engine.notebook().ok(), &self.filters),
        );
        match self
            .held
            .as_ref()
            .filter(|held| self.selected.is_some() && held.is_for(&self.place, self.sort))
        {
            Some(held) => held.arrange(rows, |index| {
                view.sightings
                    .rows
                    .get(index)
                    .map(|sighting| sighting.address)
            }),
            None => rows,
        }
    }

    fn hold_order(&mut self) {
        self.held = self.engine.view().map(|view| {
            let order: Vec<IpAddr> = peers::rows(
                &view.sightings,
                &self.place,
                self.sort,
                (view.now, view.places),
            )
            .into_iter()
            .filter_map(|index| view.sightings.rows.get(index))
            .map(|sighting| sighting.address)
            .collect();
            Held::of(self.place.clone(), self.sort, &order)
        });
    }

    fn selected_text(&self, address: IpAddr, window: &Window, context: &App) -> String {
        let Some(view) = self.engine.view() else {
            return String::new();
        };
        let layout = self.layout(window);
        self.peer_rows_shown(view, &self.query(context))
            .into_iter()
            .filter_map(|index| view.sightings.rows.get(index))
            .filter(|sighting| sighting.address == address || self.is_selected(sighting.address))
            .map(|sighting| table::text(sighting, view, (&layout, self.choices.addresses)))
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn step(&mut self, step: Step, window: &mut Window, context: &mut Context<'_, Self>) {
        let order = self.order(context);
        let current = self
            .selected()
            .and_then(|selected| order.iter().position(|address| *address == selected));
        let at = match current {
            Some(found) => step.moved(found, order.len(), self.page()),
            None if step == Step::Last => order.len().saturating_sub(1),
            None => 0,
        };
        let Some(&address) = order.get(at) else {
            return;
        };
        self.select(address, window, context);
        if let Some(row) = self.shown_row(address, context) {
            self.rows_scroll
                .scroll_to_item(row, ScrollStrategy::Nearest);
        }
    }

    fn shown_row(&self, address: IpAddr, context: &App) -> Option<usize> {
        let query = self.query(context);
        match self.saved(&query) {
            Some(saved) => saved
                .rows()
                .iter()
                .position(|row| *row == Row::Person(address)),
            None => self
                .order(context)
                .iter()
                .position(|shown| *shown == address),
        }
    }

    fn below_row(&self, row: usize) -> Point<Pixels> {
        let Ok(state) = self.rows_scroll.0.try_borrow() else {
            return Point::default();
        };
        let bounds = state.base_handle.bounds();
        let top = f32::from(bounds.top());
        let row_height = self.row_height();
        let rows_above = f32::from(u16::try_from(row.saturating_add(1)).unwrap_or(u16::MAX));
        let bottom = top + f32::from(state.base_handle.offset().y) + row_height * rows_above;
        Point::new(
            px(f32::from(bounds.left()) + row_height),
            px(bottom.min(f32::from(bounds.bottom())).max(top)),
        )
    }

    fn open_row_menu(&mut self, window: &mut Window, context: &mut Context<'_, Self>) {
        if matches!(self.place, Place::Devices | Place::Settings) {
            return;
        }
        let Some(address) = self.selected() else {
            return;
        };
        let Some(row) = self.shown_row(address, context) else {
            return;
        };
        let position = self.below_row(row);
        self.open_menu(address, position, window, context);
    }

    fn page(&self) -> usize {
        let height = self.rows_scroll.0.try_borrow().map_or(0.0, |state| {
            f32::from(state.base_handle.bounds().size.height)
        });
        let row_height = self.row_height();
        let mut rows = 0_usize;
        let mut edge = row_height;
        while edge <= height {
            rows = rows.saturating_add(1);
            edge += row_height;
        }
        rows.max(1)
    }

    fn capture_key(
        &mut self,
        event: &KeyDownEvent,
        window: &mut Window,
        context: &mut Context<'_, Self>,
    ) {
        let keystroke = &event.keystroke;
        let key = keystroke.key.as_str();
        if key == "escape" && context.has_active_drag() {
            context.stop_active_drag(window);
            context.stop_propagation();
            context.notify();
            return;
        }
        if self.record(keystroke, window, context) {
            context.stop_propagation();
            context.notify();
            return;
        }
        if let Some(Overlay::Picker(_) | Overlay::Filter(_)) = &self.overlay {
            let is_bare = !keystroke.modifiers.modified();
            let is_empty = self.filter_search.read(context).value().is_empty();
            match (key, &self.overlay) {
                ("escape", _) if is_bare => self.close_picker(window, context),
                (
                    "left",
                    Some(Overlay::Filter(FilterMenu {
                        field: Some(field), ..
                    })),
                ) if is_bare && is_empty => {
                    self.back_to_filters(*field, window, context);
                }
                ("right", Some(Overlay::Filter(menu)))
                    if is_bare && is_empty && menu.field.is_none() =>
                {
                    self.act_on_filter(*menu, window, context);
                }
                ("enter", Some(Overlay::Filter(menu))) if is_bare => {
                    self.act_on_filter(*menu, window, context);
                }
                ("enter", _) if is_bare => self.act_on_highlighted(window, context),
                _ => return,
            }
            context.stop_propagation();
            context.notify();
            return;
        }
        if let Some(Overlay::Palette(palette)) = &self.overlay {
            let is_bare = !keystroke.modifiers.modified();
            let is_empty = self.command_search.read(context).value().is_empty();
            let can_go_back = !palette.is_first() && is_empty;
            match key {
                "escape" if is_bare => self.back(window, context),
                "left" if is_bare && can_go_back => self.back(window, context),
                "enter" if is_bare => {
                    if let Some(row) = self.highlighted(context) {
                        self.pick_row(&row, window, context);
                    }
                }
                _ if palette::is_confirm(keystroke, System::CURRENT) => {
                    self.confirm_ticked(window, context);
                    self.ask_shortcut(window, context);
                }
                _ => return,
            }
            context.stop_propagation();
            context.notify();
            return;
        }
        let stops = self.stops(window);
        if !stops.is_empty() {
            if let Some(step) = Step::in_table(keystroke, System::CURRENT) {
                self.move_highlight(step, window, context);
                context.stop_propagation();
                return;
            }
            if self.type_in_menu(keystroke, &stops, window, context) {
                context.stop_propagation();
                return;
            }
        }
        let is_typing = !self.focus.is_focused(window);
        let can_step = !is_typing && self.overlay.is_none() && self.import.is_none();
        let is_bare = !keystroke.modifiers.modified();
        if self.first_run.is_some() && self.overlay.is_none() && self.import.is_none() {
            let is_on_control = window
                .focused(context)
                .is_some_and(|focused| focused != self.focus && focused != self.first_run_scope);
            match key {
                "enter" | "space" if is_bare && !is_on_control => self.next_step(window, context),
                "escape" if is_bare => self.close_first_run(window, context),
                _ => return,
            }
            context.stop_propagation();
            return;
        }
        match (key, &self.overlay) {
            ("escape", _) if is_bare => self.escape(is_typing, window, context),
            ("enter", Some(Overlay::Delete(asked, _))) if is_bare => {
                let list = asked.clone();
                self.delete_list(&list, context);
            }
            ("enter", None) if is_bare && can_step && self.selected.is_some() => {
                self.open_details(window, context);
            }
            (_, _) => match Step::in_table(keystroke, System::CURRENT) {
                Some(step) if can_step => self.step(step, window, context),
                _ => return,
            },
        }
        context.stop_propagation();
    }

    fn ask_shortcut(&mut self, window: &mut Window, context: &mut Context<'_, Self>) {
        let Some(Overlay::Palette(palette)) = &self.overlay else {
            return;
        };
        if !matches!(palette.shown(), palette::Shown::Commands(_)) {
            return;
        }
        let Some(palette::Row::Command(command)) = self.highlighted(context) else {
            return;
        };
        if let Some(keys) = command.keys() {
            self.ask_shortcut_for(keys, window, context);
        }
    }

    fn ask_which_shortcut(&mut self, window: &mut Window, context: &mut Context<'_, Self>) {
        let choices = Keys::all()
            .into_iter()
            .map(|keys| {
                let written = keys
                    .shown(context)
                    .unwrap_or_else(|| wording::NO_SHORTCUT.to_owned());
                (
                    Item::new(wording::shortcut(keys)).with_subtitle(written),
                    keys,
                )
            })
            .collect();
        let question = One::new(
            Prompt::new(wording::CHANGE_SHORTCUT, wording::FILTER_COMMANDS),
            choices,
            |shell, keys, chosen_window, shell_context| {
                shell.ask_shortcut_for(keys, chosen_window, shell_context);
                Ok(())
            },
        );
        self.ask(palette::Shown::One(question), window, context);
    }

    fn ask_shortcut_for(
        &mut self,
        keys: Keys,
        window: &mut Window,
        context: &mut Context<'_, Self>,
    ) {
        let name = wording::shortcut(keys);
        let prompt = Prompt::new(wording::changing_shortcut(&name), wording::PRESS_SHORTCUT);
        let shortcut = palette::Shortcut { prompt, keys };
        self.ask(palette::Shown::Shortcut(shortcut), window, context);
    }

    fn record(
        &mut self,
        keystroke: &Keystroke,
        window: &mut Window,
        context: &mut Context<'_, Self>,
    ) -> bool {
        let in_palette = match &self.overlay {
            Some(Overlay::Palette(palette)) => match palette.shown() {
                palette::Shown::Shortcut(shortcut) => Some(shortcut.keys),
                palette::Shown::Commands(_)
                | palette::Shown::Text(_)
                | palette::Shown::One(_)
                | palette::Shown::Several(_) => None,
            },
            Some(_) | None => None,
        };
        let Some(keys) = in_palette.or(self.spot.recording) else {
            return false;
        };
        if !self.recorder.is_focused(window) {
            self.spot.recording = None;
            return false;
        }
        let is_bare = !keystroke.modifiers.modified();
        let is_escape = keystroke.key == "escape" && is_bare;
        let is_removal = in_palette.is_some()
            && is_bare
            && matches!(keystroke.key.as_str(), "backspace" | "delete");
        let choice = if is_removal {
            Some(keymap::Choice::Removed)
        } else {
            keymap::recorded(keystroke)
                .filter(|_| !is_escape)
                .map(keymap::Choice::Changed)
        };
        if choice.is_none() && !is_escape {
            return true;
        }
        if let Some(chosen) = choice {
            self.change_setting(Change::Shortcut(keys, Some(chosen)), window, context);
        }
        if in_palette.is_some() {
            self.back(window, context);
        } else {
            self.spot.recording = None;
            window.focus(&self.focus, context);
        }
        true
    }

    fn move_focus(&mut self, step: Step, window: &mut Window, context: &mut Context<'_, Self>) {
        if self.overlay.is_some() {
            self.move_highlight(step, window, context);
            return;
        }
        let scope = if self.import.is_some() {
            Some(&self.import_scope)
        } else {
            self.first_run.map(|_| &self.first_run_scope)
        };
        let mut passed = Vec::new();
        loop {
            if step == Step::Previous {
                window.focus_prev(context);
            } else {
                window.focus_next(context);
            }
            let focused = window.focused(context);
            let is_inside = scope.is_none_or(|inside| inside.contains_focused(window, context));
            if is_inside || passed.contains(&focused) {
                return;
            }
            passed.push(focused);
        }
    }

    fn move_highlight(&mut self, step: Step, window: &mut Window, context: &mut Context<'_, Self>) {
        let stops = self.stops(window).len();
        if stops > 0 {
            let next = match (menu::focused(&self.menu_stops, window), step) {
                (Some(focused), _) => step.moved(focused, stops, palette::page()),
                (None, Step::Previous | Step::PageUp | Step::Last) => stops.saturating_sub(1),
                (None, Step::Next | Step::PageDown | Step::First) => 0,
            };
            self.focus_stop(next, window, context);
            return;
        }
        if let Some(Overlay::Filter(menu)) = &self.overlay {
            let count = self.filter_offered(*menu, context).len();
            if let Some(Overlay::Filter(moved)) = &mut self.overlay {
                moved.highlighted = step.moved(moved.highlighted, count, palette::page());
                self.menu_scroll.scroll_to_item(moved.highlighted);
            }
            context.notify();
            return;
        }
        if let Some(Overlay::Picker(picker)) = &self.overlay {
            let sections = self.picker_sections(picker, context);
            let next = step.moved(
                picker.highlighted,
                picker::acts(&sections).len(),
                palette::page(),
            );
            self.menu_scroll
                .scroll_to_item(picker::row_of(&sections, next));
            if let Some(Overlay::Picker(moved)) = &mut self.overlay {
                moved.highlighted = next;
            }
            context.notify();
            return;
        }
        let count = self.palette_rows(context).len();
        if let Some(Overlay::Palette(palette)) = &mut self.overlay {
            let next = step.moved(palette.chosen(), count, palette::page());
            palette.choose(next);
            self.command_scroll.scroll_to_item(next);
            context.notify();
        }
    }

    fn escape(&mut self, is_typing: bool, window: &mut Window, context: &mut Context<'_, Self>) {
        if self.renaming.take().is_some() {
            window.focus(&self.focus, context);
        } else if self.import.is_some() {
            self.cancel_import(context);
        } else if self.overlay.is_some() {
            self.close_overlay(context);
        } else if is_typing {
            window.focus(&self.focus, context);
        } else if self.place == Place::Settings {
            self.leave_settings(window, context);
        } else if let Some(selection) = &self.selected {
            match selection.pane() {
                Pane::Open => self.hide_details(window, context),
                Pane::Closed => self.close_details(window, context),
            }
        }
        context.notify();
    }

    fn appearance(&self) -> Appearance {
        self.choices.theme.appearance(self.system)
    }

    pub(crate) fn leave_settings(&mut self, window: &mut Window, context: &mut Context<'_, Self>) {
        self.place = mem::replace(&mut self.before_settings, Place::Everyone);
        self.see_open_list(context);
        window.focus(&self.focus, context);
        context.notify();
    }

    pub(crate) fn choose_category(
        &mut self,
        category: Category,
        window: &mut Window,
        context: &mut Context<'_, Self>,
    ) {
        self.spot = Spot {
            category,
            ..Spot::default()
        };
        self.settings_search
            .update(context, |input, input_context| {
                input.set_value("", window, input_context);
            });
        context.notify();
    }

    pub(crate) fn open_setting(
        &mut self,
        key: Key,
        window: &mut Window,
        context: &mut Context<'_, Self>,
    ) {
        self.choose_category(key.category(), window, context);
        self.spot.highlighted = Some(key);
        self.spot.is_advanced_shown = key.level() == Level::Advanced;
    }

    pub(crate) fn show_advanced(&mut self, context: &mut Context<'_, Self>) {
        self.spot.is_advanced_shown = true;
        context.notify();
    }

    pub(crate) fn hover_setting(
        &mut self,
        key: Key,
        is_hovered: bool,
        context: &mut Context<'_, Self>,
    ) {
        if is_hovered {
            self.spot.hovered = Some(key);
        } else if self.spot.hovered == Some(key) {
            self.spot.hovered = None;
        }
        context.notify();
    }

    fn open_first_setting(&mut self, window: &mut Window, context: &mut Context<'_, Self>) {
        let query = self.settings_search.read(context).value().to_string();
        let first = settings::found(
            settings::entries(&self.facts(context)),
            self.spot.category,
            &query,
        )
        .first()
        .map(|entry| entry.key);
        if let Some(key) = first {
            self.open_setting(key, window, context);
        }
    }

    fn facts(&self, app: &App) -> Facts {
        let Some(sniffer) = self.engine.sniffer() else {
            return Facts {
                choices: self.choices.clone(),
                is_motion_reduced: self.motion == Motion::Reduced,
                missing_fonts: self.missing_fonts(),
                shortcuts: keymap::listed(app),
                ..Facts::default()
            };
        };
        Facts {
            choices: self.choices.clone(),
            formats: self.formats.clone(),
            is_motion_reduced: self.motion == Motion::Reduced,
            missing_fonts: self.missing_fonts(),
            is_lookups_enabled: sniffer.is_lookups_enabled(),
            places: sniffer.columns(),
            alerts: sniffer.alert_settings(),
            npcap: sniffer.capture().npcap,
            mirroring: sniffer.mirroring(),
            line_target: Some(sniffer.line_target()),
            rules: sniffer.rules().unwrap_or_default(),
            shortcuts: keymap::listed(app),
        }
    }

    pub(crate) fn change_setting(
        &mut self,
        change: Change,
        window: &mut Window,
        context: &mut Context<'_, Self>,
    ) {
        self.message = None;
        let saved = match change {
            Change::Theme(theme) => {
                self.choices.theme = theme;
                theme.saved()
            }
            Change::Colorway(mode, accent) => {
                self.choices.colorways.set(mode, accent);
                self.choices.colorways.saved(mode)
            }
            Change::Font(role, family) => {
                self.choices.fonts.set(role, family);
                self.choices.fonts.saved(role)
            }
            Change::ChooseFont(role) => {
                self.ask_font(role, window, context);
                None
            }
            Change::Clock(clock) => Some(SettingValue::Clock(clock)),
            Change::Dates(dates) => Some(SettingValue::Dates(dates)),
            Change::Numbers(numbers) => Some(SettingValue::Numbers(numbers)),
            Change::DateZone(zone) => Some(SettingValue::DateZone(zone)),
            Change::ChooseDates => {
                self.ask_dates(window, context);
                None
            }
            Change::ChooseNumbers => {
                self.ask_numbers(window, context);
                None
            }
            Change::Animation(animation) => {
                self.choices.animation = animation;
                animation.saved()
            }
            Change::Bar(chosen) => {
                self.choices.bar = chosen;
                self.reveal = Reveal::Tucked;
                chosen.saved()
            }
            Change::Rules(rules) => {
                self.choices.rules = rules;
                rules.saved()
            }
            Change::Reopen(reopen) => {
                self.choices.reopen = reopen;
                reopen.saved()
            }
            Change::Scrollbars(scrollbars) => {
                self.choices.scrollbars = scrollbars;
                scrollbars.saved()
            }
            Change::SidebarSide(side) => {
                self.choices.sidebar_side = side;
                side.saved()
            }
            Change::SidebarText(text) => {
                self.choices.sidebar_text = text;
                text.saved()
            }
            Change::Rows(rows) => {
                self.choices.rows = rows;
                rows.saved()
            }
            Change::TextSize(text) => {
                self.choices.text = text;
                self.show_text_size(window, context);
                text.saved()
            }
            Change::Wheel(wheel) => {
                self.choices.wheel = wheel;
                wheel.saved()
            }
            Change::Sidebar(sidebar) => {
                if sidebar == Sidebar::Shown && self.choices.sidebar == Sidebar::Hidden {
                    let count = self
                        .sidebar_opened
                        .map_or(0, |(_, count)| count.wrapping_add(1));
                    self.sidebar_opened = Some((Instant::now(), count));
                }
                self.choices.sidebar = sidebar;
                sidebar.saved()
            }
            Change::Details(details) => {
                self.is_zoomed = false;
                self.choices.details = details;
                details.saved()
            }
            Change::Charts(charts) => {
                self.is_zoomed = false;
                self.choices.charts = charts;
                charts.saved()
            }
            Change::Addresses(addresses) => {
                self.choices.addresses = addresses;
                Some(SettingValue::Addresses(addresses.shared()))
            }
            Change::OwnAddresses(own_addresses) => {
                self.choices.own_addresses = own_addresses;
                Some(SettingValue::OwnAddresses(own_addresses.shared()))
            }
            Change::Developer(developer) => {
                self.choices.developer = developer;
                developer.saved()
            }
            Change::Sources(sources) => {
                self.choices.sources = sources;
                sources.saved()
            }
            Change::ResetLayout => {
                let first = Choices::default();
                self.choices.sidebar = first.sidebar;
                self.choices.sidebar_width = first.sidebar_width;
                self.choices.sidebar_side = first.sidebar_side;
                self.choices.details = first.details;
                self.choices.charts = first.charts;
                let values = [
                    first.sidebar.saved(),
                    first.sidebar_width.saved(),
                    first.sidebar_side.saved(),
                    first.details.saved(),
                    first.charts.saved(),
                ];
                self.submit(Edit::Set(values.into_iter().flatten().collect()), context);
                None
            }
            Change::Lookups(is_enabled) => Some(SettingValue::Lookups(is_enabled)),
            Change::LineTarget(target) => {
                self.line_target.update(context, |input, input_context| {
                    input.set_value(target.to_string(), window, input_context);
                });
                Some(SettingValue::LineTarget(target))
            }
            Change::Place(column, is_shown) => Some(SettingValue::Column { column, is_shown }),
            Change::Alert(kind, is_enabled) => Some(SettingValue::Alert { kind, is_enabled }),
            Change::Delivery(kind, delivery, is_on) => Some(SettingValue::Delivery {
                kind,
                delivery,
                is_on,
            }),
            Change::Volume(volume) => Some(SettingValue::Volume(volume)),
            Change::Position(position) => {
                self.choices.notices = position;
                position.saved()
            }
            Change::Mirroring(mirroring) => {
                if let Some(sniffer) = self.engine.sniffer() {
                    let _chosen = sniffer.choose_mirroring(mirroring);
                }
                Some(SettingValue::Mirroring(mirroring))
            }
            Change::RuleOn(target) => {
                self.hide(&[target], window.mouse_position());
                None
            }
            Change::RuleOff(id) => {
                self.answer_now(
                    self.engine
                        .sniffer()
                        .map(|sniffer| sniffer.turn_rule_off(id)),
                );
                None
            }
            Change::RemoveRule(id) => {
                self.answer_now(self.engine.sniffer().map(|sniffer| sniffer.remove_rule(id)));
                None
            }
            Change::ChooseColumns => {
                self.open_columns(window, context);
                None
            }
            Change::ChooseSource => {
                self.open_picker(window, context);
                None
            }
            Change::Import => {
                self.choose_import(context);
                None
            }
            Change::Export => {
                self.export(context);
                None
            }
            Change::ExportTable(format) => {
                self.export_table(format, window, context);
                None
            }
            Change::Record(keys) => {
                self.spot.recording = Some(keys);
                window.focus(&self.recorder, context);
                None
            }
            Change::Shortcut(keys, choice) => {
                let mut changed = keymap::keymap(context);
                changed.set(keys, choice, System::CURRENT);
                let saved = changed.saved(keys);
                keymap::bind(context, changed);
                saved
            }
        };
        if let Some(value) = saved {
            self.submit(Edit::from(value), context);
        }
        self.restyle(context);
        self.engine.refresh();
        context.notify();
    }

    fn answer_now(&mut self, answered: Option<Result<(), Problem>>) {
        if let Some(Err(problem)) = answered {
            self.message = Some(wording::unsaved(&problem).into());
        }
    }

    fn hide(&mut self, targets: &[Target], position: Point<Pixels>) {
        let warnings = self
            .engine
            .sniffer()
            .map_or_else(Vec::new, |sniffer| sniffer.warnings(targets));
        if let Some(hiding) = Hiding::asked(targets.to_vec(), warnings) {
            self.overlay = Some(Overlay::Hide(hiding, position));
        } else if let Err(error) = self.engine.hide(targets.to_vec(), &[]) {
            self.message = Some(wording::unhidden(targets, self.choices.addresses, &error).into());
        }
    }

    pub(crate) fn hide_anyway(&mut self, hiding: &Hiding, context: &mut Context<'_, Self>) {
        self.overlay = None;
        let targets = hiding.targets().to_vec();
        if let Err(error) = self.engine.hide(targets, &hiding.confirmations()) {
            self.message =
                Some(wording::unhidden(hiding.targets(), self.choices.addresses, &error).into());
        }
        context.notify();
    }

    fn save_text_size(&mut self, window: &mut Window, context: &mut Context<'_, Self>) {
        let typed = self.text_size.read(context).value().to_string();
        match TextSize::typed(&typed) {
            Some(text) if text != self.choices.text => {
                self.change_setting(Change::TextSize(text), window, context);
            }
            Some(_) | None => self.show_text_size(window, context),
        }
    }

    fn show_text_size(&self, window: &mut Window, context: &mut Context<'_, Self>) {
        let shown = self.choices.text.number().to_string();
        self.text_size.update(context, |input, input_context| {
            if input.value() != shown.as_str() {
                input.set_value(shown, window, input_context);
            }
        });
    }

    pub(crate) fn grab_number(&mut self, number: Number, y: f32, context: &mut Context<'_, Self>) {
        self.pull = Some(Pull::from(number, y));
        context.notify();
    }

    fn pull_number(
        &mut self,
        event: &MouseMoveEvent,
        window: &mut Window,
        context: &mut Context<'_, Self>,
    ) -> bool {
        let Some(mut pull) = self.pull else {
            return false;
        };
        if event.pressed_button != Some(MouseButton::Left) {
            self.pull = None;
            return true;
        }
        let steps = pull.steps_to(f32::from(event.position.y), f32::from(window.line_height()));
        self.pull = Some(pull);
        if steps != 0 {
            self.step_number(pull.number, steps, window, context);
        }
        true
    }

    pub(crate) fn step_number(
        &mut self,
        number: Number,
        steps: i64,
        window: &mut Window,
        context: &mut Context<'_, Self>,
    ) {
        let stepped = match number {
            Number::TextSize => {
                let typed = self.text_size.read(context).value().to_string();
                TextSize::typed(&typed)
                    .unwrap_or(self.choices.text)
                    .stepped(steps)
            }
        };
        if stepped == self.choices.text {
            self.show_text_size(window, context);
        } else {
            self.change_setting(Change::TextSize(stepped), window, context);
        }
    }

    fn save_line_target(&mut self, context: &mut Context<'_, Self>) {
        let typed = self.line_target.read(context).value().to_string();
        let Some(sniffer) = self.engine.sniffer() else {
            return;
        };
        if typed.trim() == sniffer.line_target().to_string() {
            return;
        }
        if let Some(edit) = Setting::LineTarget.edit(&typed) {
            self.submit(edit, context);
        } else {
            self.message = Some(wording::not_an_address(&typed).into());
            context.notify();
        }
    }

    fn raise(&mut self, news: &News, window: &mut Window, context: &mut Context<'_, Self>) {
        let tokens = self.tokens();
        let settings = self.alert_settings();
        notices::raise(
            news,
            &mut Reach {
                addresses: self.choices.addresses,
                tokens,
                settings,
                unseen: &mut self.unseen,
                looking_at: Some(&self.place),
                shell: context.weak_entity(),
                system: notices::system,
                sound: notices::sound,
            },
            window,
            context,
        );
    }

    fn is_sidebar_unseen(&self) -> bool {
        self.engine.attention().values().any(|held| held.is_unseen)
            || self.unseen.is_any_marked(self.alert_settings())
    }

    fn alert_settings(&self) -> AlertSettings {
        self.engine
            .sniffer()
            .map_or_else(AlertSettings::default, Sniffer::alert_settings)
    }

    #[cfg(test)]
    pub(crate) fn badge(&self) -> Option<String> {
        notices::badge(self.unseen.count(self.alert_settings()))
    }

    fn show_badge(&mut self, window: &Window) {
        let count = self.unseen.count(self.alert_settings());
        if count != self.badged {
            self.badged = count;
            notices::show_badge(
                notices::badge(count).as_deref(),
                &wording::badge(count),
                self.tokens(),
                window,
            );
        }
    }

    pub(crate) fn open(
        &mut self,
        opens: &Opens,
        window: &mut Window,
        context: &mut Context<'_, Self>,
    ) {
        window.activate_window();
        match opens {
            Opens::Peer(address) => {
                if !self.place.is_session() {
                    self.choose(Place::Everyone, context);
                }
                self.select(*address, window, context);
            }
            Opens::Place(place) => self.choose(place.clone(), context),
        }
    }

    pub(crate) fn choose(&mut self, place: Place, context: &mut Context<'_, Self>) {
        self.keep_renaming(context);
        self.unseen.saw(&place);
        match place {
            Place::History => self.load_history(context),
            Place::Devices => self.devices = self.neighbourhood(),
            Place::Everyone
            | Place::Joined
            | Place::Left
            | Place::NoDirectLink
            | Place::Services
            | Place::Hidden
            | Place::AllSaved
            | Place::List(_)
            | Place::Settings => {}
        }
        if place == Place::Settings && self.place != Place::Settings {
            self.before_settings = mem::replace(&mut self.place, Place::Settings);
        }
        self.place = place;
        self.sidebar_scroll.reveal_chosen();
        self.see_open_list(context);
        context.notify();
    }

    fn mark_arrivals(&self, arrivals: &[Arrival], context: &Context<'_, Self>) {
        let Ok(notebook) = self.engine.notebook() else {
            return;
        };
        let open = self.place.list_name();
        let edits = attention::marks(arrivals, notebook, self.engine.attention(), open);
        if edits.is_empty() {
            return;
        }
        if let Some(pending) = self.engine.edit_together(edits) {
            Self::answer(pending, context);
        }
    }

    fn see_open_list(&self, context: &Context<'_, Self>) {
        let Some(name) = self.place.list_name() else {
            return;
        };
        let Ok(list) = ListName::parse(name) else {
            return;
        };
        let held = self.engine.attention_of(name);
        if let Some(mark) = attention::seen(held, self.engine.latest_arrival(name)) {
            self.submit(Edit::MarkList { list, mark }, context);
        }
    }

    fn attend(&self, list: &ListName, attend: Attend, context: &Context<'_, Self>) {
        let edit = match attend {
            Attend::MarkSeen => Edit::MarkList {
                list: list.clone(),
                mark: Mark::Seen {
                    through: self.engine.latest_arrival(list.text()),
                },
            },
            Attend::MarkUnseen => Edit::MarkList {
                list: list.clone(),
                mark: Mark::Unseen,
            },
            Attend::Mute | Attend::Unmute => Edit::MuteList {
                list: list.clone(),
                is_muted: attend == Attend::Mute,
            },
        };
        self.submit(edit, context);
    }

    fn neighbourhood(&self) -> Neighbourhood {
        self.engine
            .sniffer()
            .and_then(|sniffer| {
                let capture = sniffer.capture();
                let adapter = capture.source.found()?;
                Some(sniffer.neighbours(adapter))
            })
            .unwrap_or_default()
    }

    fn load_history(&mut self, context: &Context<'_, Self>) {
        let Some(pending) = self.engine.sniffer().map(Sniffer::everyone) else {
            self.history = Some(History::default());
            return;
        };
        context
            .spawn(async move |shell, application| {
                let found = application
                    .background_executor()
                    .spawn(async move { pending.wait() })
                    .await;
                let _shown = shell.update(application, |opened, shell_context| {
                    match found {
                        Ok(summaries) => {
                            let addresses: Vec<IpAddr> =
                                summaries.iter().map(|summary| summary.address).collect();
                            let sightings = opened
                                .engine
                                .sniffer()
                                .map_or_else(Sightings::default, |sniffer| {
                                    sniffer.sightings_of(&addresses)
                                });
                            opened.history = Some(History {
                                summaries,
                                sightings,
                            });
                        }
                        Err(problem) => {
                            opened.message = Some(wording::notebook_problem(&problem).into());
                        }
                    }
                    shell_context.notify();
                });
            })
            .detach();
    }

    pub(crate) fn peek_bar(&mut self, context: &mut Context<'_, Self>) {
        if self.choices.bar == Bar::OnHover && self.reveal == Reveal::Tucked {
            self.reveal = Reveal::Out;
            context.notify();
        }
    }

    pub(crate) fn tuck_bar(&mut self, context: &mut Context<'_, Self>) {
        if self.reveal == Reveal::Out && !matches!(self.overlay, Some(Overlay::Picker(_))) {
            self.reveal = Reveal::Tucked;
            context.notify();
        }
    }

    pub(crate) fn press_strip(&mut self) {
        self.is_strip_pressed = true;
    }

    pub(crate) fn let_go_of_strip(&mut self) -> bool {
        mem::replace(&mut self.is_strip_pressed, false)
    }

    pub(crate) fn hover_heading(
        &mut self,
        group: sidebar::Group,
        is_hovered: bool,
        context: &mut Context<'_, Self>,
    ) {
        if is_hovered {
            self.hovered_heading = Some(group);
        } else if self.hovered_heading == Some(group) {
            self.hovered_heading = None;
        }
        context.notify();
    }

    pub(crate) fn fold_group(&mut self, group: sidebar::Group, context: &mut Context<'_, Self>) {
        let is_folded = !self.choices.folded.remove(&group);
        if is_folded {
            self.choices.folded.insert(group);
        }
        if let Some(value) = choices::group_saved(group, is_folded) {
            self.submit(Edit::from(value), context);
        }
        if let Some(slide) = self.slide(context) {
            let count = self
                .sidebar_folding
                .map_or(0, |folding| folding.count.wrapping_add(1));
            self.sidebar_folding = Some(sidebar::Folding { group, count });
            context
                .spawn(async move |shell, application| {
                    application
                        .background_executor()
                        .timer(slide.duration)
                        .await;
                    let _ended = shell.update(application, |opened, shell_context| {
                        if opened
                            .sidebar_folding
                            .is_some_and(|folding| folding.count == count)
                        {
                            opened.sidebar_folding = None;
                            shell_context.notify();
                        }
                    });
                })
                .detach();
        }
        context.notify();
    }

    pub(crate) fn hover_chart(&mut self, hover: Option<Hover>, context: &mut Context<'_, Self>) {
        if self.chart_hover != hover {
            self.chart_hover = hover;
            context.notify();
        }
    }

    pub(crate) fn hover_peer_chart(&mut self, hover: Option<f32>, context: &mut Context<'_, Self>) {
        if self.peer_chart_hover != hover {
            self.peer_chart_hover = hover;
            context.notify();
        }
    }

    pub(crate) fn leave_chart(&mut self, metric: Metric, context: &mut Context<'_, Self>) {
        if self.chart_hover.is_some_and(|hover| hover.metric == metric) {
            self.hover_chart(None, context);
        }
    }

    pub(crate) fn sort_by(&mut self, column: Column, context: &mut Context<'_, Self>) {
        self.sort = Sort::after_click(self.sort, column);
        if self.selected.is_some() {
            self.hold_order();
        }
        context.notify();
    }

    pub(crate) fn select(
        &mut self,
        address: IpAddr,
        window: &mut Window,
        context: &mut Context<'_, Self>,
    ) {
        self.show_selection(Selection::one(address), window, context);
    }

    pub(crate) fn click_row(
        &mut self,
        address: IpAddr,
        click: Click,
        window: &mut Window,
        context: &mut Context<'_, Self>,
    ) {
        let order = self.order(context);
        match Selection::after_click(self.selected.clone(), address, click, &order) {
            Some(selection) => self.show_selection(selection, window, context),
            None => self.close_details(window, context),
        }
    }

    fn show_selection(
        &mut self,
        selection: Selection,
        window: &mut Window,
        context: &mut Context<'_, Self>,
    ) {
        self.save_all(context);
        let is_held = self.selected.is_some()
            && self
                .held
                .as_ref()
                .is_some_and(|held| held.is_for(&self.place, self.sort));
        if !is_held {
            self.hold_order();
        }
        let address = selection.focus();
        self.selected = Some(selection);
        self.remembered = match self
            .engine
            .sniffer()
            .map(|sniffer| sniffer.history(address))
        {
            Some(Ok(found)) => found,
            Some(Err(problem)) => {
                self.message = Some(wording::notebook_problem(&problem).into());
                None
            }
            None => None,
        };
        self.fill_fields(address, window, context);
        window.focus(&self.focus, context);
        context.notify();
    }

    fn fill_fields(&self, address: IpAddr, window: &mut Window, context: &mut Context<'_, Self>) {
        let notebook = self.engine.notebook().ok();
        let text = |texts: Option<&BTreeMap<IpAddr, String>>| {
            texts
                .and_then(|known| known.get(&address))
                .cloned()
                .unwrap_or_default()
        };
        let label = text(notebook.map(|known| &known.labels));
        let note = text(notebook.map(|known| &known.notes));
        self.fields.fill([&label, &note], window, context);
    }

    fn undo(&self, window: &Window, context: &Context<'_, Self>) {
        self.save_all(context);
        let Some(pending) = self.engine.undo() else {
            return;
        };
        context
            .spawn_in(window, async move |shell, application| {
                let undone = application
                    .background_executor()
                    .spawn(async move { pending.wait() })
                    .await;
                let _answered =
                    shell.update_in(application, |opened, opened_window, shell_context| {
                        if let Err(problem) = undone {
                            opened.message = Some(wording::unsaved(&problem).into());
                        }
                        opened.engine.refresh();
                        if let Some(address) = opened.shown().map(Selection::focus) {
                            opened.fill_fields(address, opened_window, shell_context);
                        }
                        shell_context.notify();
                    });
            })
            .detach();
    }

    fn open_details(&mut self, window: &mut Window, context: &mut Context<'_, Self>) {
        if let Some(selection) = self.selected.clone() {
            self.show_selection(selection.with_pane(Pane::Open), window, context);
        }
    }

    fn hide_details(&mut self, window: &mut Window, context: &mut Context<'_, Self>) {
        self.save_all(context);
        self.selected = self
            .selected
            .take()
            .map(|selection| selection.with_pane(Pane::Closed));
        window.focus(&self.focus, context);
        context.notify();
    }

    pub(crate) fn close_details(&mut self, window: &mut Window, context: &mut Context<'_, Self>) {
        self.save_all(context);
        self.selected = None;
        window.focus(&self.focus, context);
        context.notify();
    }

    pub(crate) fn toggle_list(&self, name: &str, context: &Context<'_, Self>) {
        let Some(peers) = self.selected.as_ref().map(Selection::peers) else {
            return;
        };
        let Ok(list) = ListName::parse(name) else {
            return;
        };
        let edit = if self.are_all_on(&peers, name) {
            Edit::RemoveFromList { list, peers }
        } else {
            Edit::AddToList { list, peers }
        };
        self.submit(edit, context);
    }

    fn are_all_on(&self, peers: &BTreeSet<IpAddr>, name: &str) -> bool {
        self.engine.notebook().is_ok_and(|notebook| {
            peers.iter().all(|peer| {
                notebook
                    .lists
                    .get(peer)
                    .is_some_and(|lists| lists.contains(name))
            })
        })
    }

    fn add_to_new_list(&mut self, window: &mut Window, context: &mut Context<'_, Self>) {
        let Some(peers) = self.selected.as_ref().map(Selection::peers) else {
            return;
        };
        let name = self.fields.new_list.read(context).value();
        match ListName::parse(&name) {
            Ok(list) => {
                self.submit(Edit::AddToList { list, peers }, context);
                self.fields
                    .new_list
                    .update(context, |input, input_context| {
                        input.set_value("", window, input_context);
                    });
            }
            Err(error) => {
                self.message = Some(wording::unsaved(&error.into()).into());
                context.notify();
            }
        }
    }

    fn save_all(&self, context: &Context<'_, Self>) {
        self.save(Field::Label, context);
        self.save(Field::Note, context);
    }

    fn save(&self, field: Field, context: &Context<'_, Self>) {
        let Some(peer) = self.shown().map(Selection::focus) else {
            return;
        };
        let Ok(notebook) = self.engine.notebook() else {
            return;
        };
        let typed = self.fields.typed(field, context);
        let texts = match field {
            Field::Label => &notebook.labels,
            Field::Note => &notebook.notes,
        };
        let text = NonEmptyText::parse(&typed);
        if texts.get(&peer).map(String::as_str) == text.as_ref().map(NonEmptyText::text) {
            return;
        }
        let edit = match field {
            Field::Label => Edit::Label { peer, text },
            Field::Note => Edit::Note { peer, text },
        };
        self.submit(edit, context);
    }

    fn submit(&self, edit: Edit, context: &Context<'_, Self>) {
        if let Some(pending) = self.engine.edit(edit) {
            Self::answer(pending, context);
        }
    }

    fn answer(pending: Pending<()>, context: &Context<'_, Self>) {
        context
            .spawn(async move |shell, application| {
                let saved = application
                    .background_executor()
                    .spawn(async move { pending.wait() })
                    .await;
                let _answered = shell.update(application, |opened, shell_context| {
                    if let Err(problem) = saved {
                        opened.message = Some(wording::unsaved(&problem).into());
                    }
                    opened.engine.refresh();
                    shell_context.notify();
                });
            })
            .detach();
    }

    pub(crate) fn open_menu(
        &mut self,
        address: IpAddr,
        position: Point<Pixels>,
        window: &mut Window,
        context: &mut Context<'_, Self>,
    ) {
        if !self
            .selected
            .as_ref()
            .is_some_and(|selection| selection.contains(address))
        {
            self.select(address, window, context);
        }
        self.open_popup(Overlay::Row(Menu { address, position }), window, context);
        context.notify();
    }

    pub(crate) fn open_picker(&mut self, window: &mut Window, context: &mut Context<'_, Self>) {
        let neighbourhood = self.neighbourhood();
        self.open_popup(
            Overlay::Picker(Picker {
                neighbourhood,
                highlighted: 0,
            }),
            window,
            context,
        );
        self.source_search.update(context, |input, input_context| {
            input.set_value("", window, input_context);
            input.focus(window, input_context);
        });
        context.notify();
    }

    fn picker_sections(&self, picker: &Picker, context: &App) -> Vec<picker::Section> {
        self.source(picker.neighbourhood.clone()).shown(
            self.choices.own(),
            &self.source_search.read(context).value(),
        )
    }

    fn close_picker(&mut self, window: &mut Window, context: &mut Context<'_, Self>) {
        self.close_overlay(context);
        window.focus(&self.focus, context);
    }

    fn act_on_highlighted(&mut self, window: &mut Window, context: &mut Context<'_, Self>) {
        let Some(Overlay::Picker(picker)) = &self.overlay else {
            return;
        };
        let acts = picker::acts(&self.picker_sections(picker, context));
        if let Some(act) = acts.get(picker.highlighted.min(acts.len().saturating_sub(1))) {
            self.act_on_source(act.clone(), window, context);
        }
    }

    pub(crate) fn act_on_source(
        &mut self,
        act: Act,
        window: &mut Window,
        context: &mut Context<'_, Self>,
    ) {
        window.focus(&self.focus, context);
        match act {
            Act::Pick(pick) => self.pick(pick, context),
            Act::Mirroring(mirroring) => {
                self.close_overlay(context);
                self.change_setting(Change::Mirroring(mirroring), window, context);
            }
        }
    }

    pub(crate) fn source(&self, neighbourhood: Neighbourhood) -> picker::Source {
        picker::Source {
            activity: self.activity.clone(),
            ..picker::Source::read(self.engine.sniffer(), neighbourhood)
        }
    }

    fn sample_activity(&mut self, now: Instant) -> bool {
        if !self.activity.is_due(now) {
            return false;
        }
        self.activity.record(now, engine::packet_counts());
        matches!(self.overlay, Some(Overlay::Picker(_)))
    }

    pub(crate) fn pick(&mut self, pick: Pick, context: &mut Context<'_, Self>) {
        self.overlay = None;
        let value = match pick {
            Pick::Adapter(choice) => {
                if let Some(sniffer) = self.engine.sniffer() {
                    let _chosen = sniffer.choose(choice.clone());
                }
                SettingValue::Adapter(choice)
            }
            Pick::Device(device) => {
                if let Some(sniffer) = self.engine.sniffer() {
                    let _chosen = sniffer.choose_device(device);
                }
                SettingValue::Device(device)
            }
        };
        self.submit(Edit::from(value), context);
        self.engine.refresh();
        context.notify();
    }

    pub(crate) fn open_filter(
        &mut self,
        field: Option<filters::Field>,
        window: &mut Window,
        context: &mut Context<'_, Self>,
    ) {
        self.open_popup(Overlay::Filter(FilterMenu::at(field)), window, context);
        self.filter_search.update(context, |input, input_context| {
            input.set_value("", window, input_context);
            input.focus(window, input_context);
        });
        context.notify();
    }

    pub(crate) fn back_to_filters(
        &mut self,
        field: filters::Field,
        window: &mut Window,
        context: &mut Context<'_, Self>,
    ) {
        self.open_filter(None, window, context);
        let filters::Listed::Fields(fields) = self.filter_offered(FilterMenu::at(None), context)
        else {
            return;
        };
        if let Some(at) = fields.iter().position(|offered| *offered == field)
            && let Some(Overlay::Filter(menu)) = &mut self.overlay
        {
            menu.highlighted = at;
        }
    }

    fn filter_offered(&self, menu: FilterMenu, context: &App) -> filters::Listed {
        let query = Query::new(&self.filter_search.read(context).value());
        filters::Listed::of(menu, &query, |field| {
            self.engine.view().map_or_else(Vec::new, |view| {
                filters::counts(
                    field,
                    &view.sightings,
                    &self.place,
                    self.engine.notebook().ok(),
                    &self.filters,
                )
            })
        })
    }

    fn act_on_filter(
        &mut self,
        menu: FilterMenu,
        window: &mut Window,
        context: &mut Context<'_, Self>,
    ) {
        let highlighted = menu.highlighted;
        match self.filter_offered(menu, context) {
            filters::Listed::Fields(fields) => {
                if let Some(&field) = fields.get(highlighted) {
                    self.open_filter(Some(field), window, context);
                }
            }
            filters::Listed::Values(field, values) => {
                if let Some((value, _)) = values.into_iter().nth(highlighted) {
                    self.show_only_filter(field, value, context);
                }
            }
        }
    }

    pub(crate) fn show_only_filter(
        &mut self,
        field: filters::Field,
        value: String,
        context: &mut Context<'_, Self>,
    ) {
        self.filters.show_only(field, value);
        context.notify();
    }

    pub(crate) fn toggle_filter(
        &mut self,
        field: filters::Field,
        value: String,
        context: &mut Context<'_, Self>,
    ) {
        self.filters.toggle(field, value);
        context.notify();
    }

    pub(crate) fn clear_filter(
        &mut self,
        field: Option<filters::Field>,
        context: &mut Context<'_, Self>,
    ) {
        match field {
            Some(chosen) => self.filters.clear_field(chosen),
            None => self.filters.clear(),
        }
        context.notify();
    }

    pub(crate) fn open_columns(&mut self, window: &mut Window, context: &mut Context<'_, Self>) {
        self.open_popup(Overlay::Columns, window, context);
        context.notify();
    }

    pub(crate) fn open_clear(&mut self, window: &mut Window, context: &mut Context<'_, Self>) {
        self.open_popup(Overlay::Clear, window, context);
        context.notify();
    }

    pub(crate) fn open_heading(
        &mut self,
        column: Column,
        position: Point<Pixels>,
        window: &mut Window,
        context: &mut Context<'_, Self>,
    ) {
        self.open_popup(Overlay::Heading(column, position), window, context);
        context.notify();
    }

    pub(crate) fn pin(&mut self, pin: Pin, context: &mut Context<'_, Self>) {
        self.pins.pinned = match pin {
            Pin::UpTo(count, _) => count,
            Pin::None => 0,
        };
        self.overlay = None;
        context.notify();
    }

    pub(crate) fn toggle_column(
        &mut self,
        column: Column,
        window: &mut Window,
        context: &mut Context<'_, Self>,
    ) {
        if column == Column::City {
            let is_shown = self.engine.places().is_shown(PlaceColumn::City);
            self.change_setting(Change::Place(PlaceColumn::City, !is_shown), window, context);
            self.overlay = Some(Overlay::Columns);
            return;
        }
        let is_hidden = !self.choices.hidden.remove(&column);
        if is_hidden {
            self.choices.hidden.insert(column);
        }
        if self.sort.is_some_and(|sorted| sorted.column == column) {
            self.sort = None;
        }
        if let Some(value) = column_saved(column, is_hidden) {
            self.submit(Edit::from(value), context);
        }
        context.notify();
    }

    pub(crate) fn toggle_section(&mut self, section: Section, context: &mut Context<'_, Self>) {
        let is_closed = !self.choices.closed.remove(&section);
        if is_closed {
            self.choices.closed.insert(section);
        }
        if let Some(value) = section_saved(section, is_closed) {
            self.submit(Edit::from(value), context);
        }
        context.notify();
    }

    pub(crate) fn show_all_columns(&mut self, context: &mut Context<'_, Self>) {
        let values: Vec<SettingValue> = self
            .choices
            .hidden
            .iter()
            .filter_map(|&column| column_saved(column, false))
            .collect();
        self.choices.hidden.clear();
        if !values.is_empty() {
            self.submit(Edit::Set(values), context);
        }
        context.notify();
    }

    pub(crate) fn reset_columns(&mut self, context: &mut Context<'_, Self>) {
        self.choices.order = choices::Order::default();
        let values: Vec<SettingValue> = Column::VARIANTS
            .iter()
            .filter_map(|&column| column_saved(column, column.is_hidden_at_first()))
            .chain(self.choices.order.saved())
            .collect();
        self.choices.hidden = choices::hidden_at_first();
        self.sort = None;
        self.pins = Pins::default();
        self.submit(Edit::Set(values), context);
        context.notify();
    }

    pub(crate) fn open_arrange(
        &mut self,
        list: ListName,
        position: Point<Pixels>,
        window: &mut Window,
        context: &mut Context<'_, Self>,
    ) {
        self.open_popup(Overlay::Arrange(list, position), window, context);
        context.notify();
    }

    pub(crate) fn open_place_menu(
        &mut self,
        place: Place,
        position: Point<Pixels>,
        window: &mut Window,
        context: &mut Context<'_, Self>,
    ) {
        self.open_popup(Overlay::Place(place, position), window, context);
        context.notify();
    }

    pub(crate) fn arrange(
        &mut self,
        list: &ListName,
        arrange: Arrange,
        window: &mut Window,
        context: &mut Context<'_, Self>,
    ) {
        let position = match &self.overlay {
            &Some(Overlay::Arrange(_, shown)) => {
                self.overlay = None;
                shown
            }
            _ => palette::spot(self.width),
        };
        let place = self
            .engine
            .lists()
            .iter()
            .position(|saved| saved.name == *list)
            .unwrap_or_default();
        let moved = |to: usize| Edit::MoveList {
            list: list.clone(),
            to,
        };
        match arrange {
            Arrange::Rename => self.ask_rename(list.clone(), window, context),
            Arrange::Color(color) => self.submit(
                Edit::ColorList {
                    list: list.clone(),
                    color,
                },
                context,
            ),
            Arrange::MoveUp => self.submit(moved(place.saturating_sub(1)), context),
            Arrange::MoveDown => self.submit(moved(place.saturating_add(1)), context),
            Arrange::Attend(attend) => self.attend(list, attend, context),
            Arrange::Delete => self.ask_delete(list, position, window, context),
        }
        context.notify();
    }

    fn ask_delete(
        &mut self,
        list: &ListName,
        position: Point<Pixels>,
        window: &mut Window,
        context: &mut Context<'_, Self>,
    ) {
        let people = self
            .engine
            .notebook()
            .map_or(0, |notebook| saved::count(notebook, Some(list.text())));
        if people == 0 {
            self.delete_list(list, context);
        } else {
            self.overlay = Some(Overlay::Delete(list.clone(), position));
            window.focus(&self.focus, context);
        }
    }

    pub(crate) fn delete_list(&mut self, list: &ListName, context: &mut Context<'_, Self>) {
        self.submit(Edit::DeleteList(list.clone()), context);
        let deleted = Place::List(list.text().to_owned().into());
        self.unseen.forget(&deleted);
        if self.place == deleted {
            self.place = Place::AllSaved;
        }
        if self.before_settings == deleted {
            self.before_settings = Place::AllSaved;
        }
        self.overlay = None;
        context.notify();
    }

    fn stops(&self, window: &Window) -> Vec<Stop> {
        if matches!(self.overlay, Some(Overlay::Columns)) {
            columns::stops(self.choices.order.columns())
        } else {
            self.listing(window)
                .map_or_else(Vec::new, |listing| listing.stops())
        }
    }

    fn grow_stops(&mut self, count: usize, context: &Context<'_, Self>) {
        for _ in self.menu_stops.len()..count {
            self.menu_stops
                .push(context.focus_handle().tab_index(0).tab_stop(true));
        }
    }

    fn reveal_focused(&mut self, stops: &[Stop], window: &Window) {
        let focused = menu::focused(&self.menu_stops, window);
        if focused == self.revealed {
            return;
        }
        self.revealed = focused;
        if let Some(found) = focused.and_then(|stop| stops.get(stop)) {
            self.menu_scroll.scroll_to_item(found.row);
        }
    }

    fn focus_stop(&self, stop: usize, window: &mut Window, context: &mut Context<'_, Self>) {
        if let Some(handle) = self.menu_stops.get(stop) {
            handle.focus(window, context);
        }
    }

    fn type_in_menu(
        &self,
        keystroke: &Keystroke,
        stops: &[Stop],
        window: &mut Window,
        context: &mut Context<'_, Self>,
    ) -> bool {
        let Some(letter) = menu::letter(keystroke) else {
            return false;
        };
        let after = menu::focused(&self.menu_stops, window);
        if let Some(stop) = menu::starting(stops, after, letter) {
            self.focus_stop(stop, window, context);
        }
        true
    }

    fn open_popup(
        &mut self,
        overlay: Overlay,
        window: &mut Window,
        context: &mut Context<'_, Self>,
    ) {
        if self.focus_before_popup.is_none() {
            self.focus_before_popup = window.focused(context);
        }
        window.focus(&self.focus, context);
        self.menu_scroll = ScrollHandle::new();
        self.revealed = None;
        self.overlay = Some(overlay);
    }

    fn give_back_focus(
        &self,
        before: &FocusHandle,
        window: &mut Window,
        context: &mut Context<'_, Self>,
    ) {
        let is_resting = window
            .focused(context)
            .is_none_or(|focused| focused == self.focus || !focused.is_rendered(window));
        if is_resting && before.is_rendered(window) {
            window.focus(before, context);
        }
    }

    pub(crate) fn close_overlay(&mut self, context: &mut Context<'_, Self>) {
        self.overlay = None;
        context.notify();
    }

    fn choices(&self, address: IpAddr) -> Vec<Choice> {
        let notebook = self.engine.notebook().ok();
        let sighting = self.engine.view().and_then(|view| {
            view.sightings
                .rows
                .iter()
                .find(|sighting| sighting.address == address)
        });
        let is_hidden = sighting.is_some_and(Sighting::is_hidden);
        let copy_row = (self.place.is_session() && sighting.is_some()).then_some(Choice::CopyRow);
        let only = sighting.into_iter().flat_map(|found| {
            [filters::Field::Country, filters::Field::Network]
                .into_iter()
                .filter_map(move |field| {
                    let value = field.values(found, notebook).into_iter().next()?;
                    Some(Choice::ShowOnly(field, value))
                })
        });
        let network = sighting
            .filter(|_| !is_hidden)
            .and_then(|found| found.network.as_ref())
            .map(|network| Choice::HideNetwork(network.number));
        [Choice::Copy]
            .into_iter()
            .chain(copy_row)
            .chain([Choice::Label, Choice::AddToList])
            .chain(only)
            .chain((!is_hidden).then_some(Choice::Hide))
            .chain(network)
            .collect()
    }

    fn shown_peers_chosen(&self, address: IpAddr) -> Vec<IpAddr> {
        let chosen = self
            .selected
            .as_ref()
            .filter(|selection| selection.contains(address))
            .map_or_else(|| BTreeSet::from([address]), Selection::peers);
        let hidden: BTreeSet<IpAddr> = self.engine.view().map_or_else(BTreeSet::new, |view| {
            view.sightings
                .rows
                .iter()
                .filter(|sighting| sighting.is_hidden())
                .map(|sighting| sighting.address)
                .collect()
        });
        chosen.difference(&hidden).copied().collect()
    }

    pub(crate) fn choose_from_menu(
        &mut self,
        Menu { address, position }: Menu,
        choice: &Choice,
        window: &mut Window,
        context: &mut Context<'_, Self>,
    ) {
        self.overlay = None;
        window.focus(&self.focus, context);
        match choice {
            Choice::Copy => {
                context.write_to_clipboard(ClipboardItem::new_string(address.to_string()));
            }
            Choice::Label => self.fields.label.update(context, |input, input_context| {
                input.focus(window, input_context);
            }),
            Choice::AddToList => self.ask_lists(window, context),
            Choice::CopyRow => {
                let text = self.selected_text(address, window, context);
                context.write_to_clipboard(ClipboardItem::new_string(text));
            }
            Choice::ShowOnly(field, value) => {
                if !self.place.is_session() {
                    self.place = Place::Everyone;
                }
                self.filters.show_only(*field, value.clone());
            }
            Choice::Hide => {
                let targets: Vec<Target> = self
                    .shown_peers_chosen(address)
                    .into_iter()
                    .map(Target::Address)
                    .collect();
                self.hide(&targets, position);
            }
            Choice::HideNetwork(network) => self.hide(&[Target::Network(*network)], position),
        }
        context.notify();
    }

    pub(crate) fn choose_import(&mut self, context: &mut Context<'_, Self>) {
        self.message = None;
        let chosen = context.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some(wording::CHOOSE.into()),
        });
        context
            .spawn(async move |shell, application| {
                let first = match chosen.await {
                    Ok(Ok(Some(paths))) => paths.into_iter().next(),
                    Ok(Err(_)) => {
                        let _told = shell.update(application, |opened, shell_context| {
                            opened.tell_import(wording::NO_OPEN_WINDOW.to_owned(), shell_context);
                        });
                        None
                    }
                    Ok(Ok(None)) | Err(_) => None,
                };
                let Some(path) = first else {
                    return;
                };
                let name = transfer::name_of(&path);
                let found = application
                    .background_executor()
                    .spawn(async move { transfer::read(&path) })
                    .await;
                let _previewed = shell.update(application, |opened, shell_context| match found {
                    Ok(file) => {
                        opened.overlay = None;
                        opened.import = Some(Import {
                            name,
                            file,
                            mode: ImportMode::KeepExisting,
                        });
                        shell_context.notify();
                    }
                    Err(unread) => {
                        opened.tell_import(wording::unread(&name, &unread), shell_context);
                    }
                });
            })
            .detach();
        context.notify();
    }

    pub(crate) fn choose_mode(&mut self, mode: ImportMode, context: &mut Context<'_, Self>) {
        if let Some(import) = &mut self.import {
            import.mode = mode;
        }
        context.notify();
    }

    pub(crate) fn cancel_import(&mut self, context: &mut Context<'_, Self>) {
        self.import = None;
        context.notify();
    }

    pub(crate) fn finish_import(&mut self, context: &mut Context<'_, Self>) {
        let Some(Import { name, file, mode }) = self.import.take() else {
            return;
        };
        let Some(pending) = self.engine.import(file, mode) else {
            return;
        };
        context
            .spawn(async move |shell, application| {
                let imported = application
                    .background_executor()
                    .spawn(async move { pending.wait() })
                    .await;
                let _told = shell.update(application, |opened, shell_context| {
                    opened.engine.refresh();
                    let text = match imported {
                        Ok(report) => wording::imported(&name, &report),
                        Err(problem) => wording::unsaved(&problem),
                    };
                    opened.tell_import(text, shell_context);
                });
            })
            .detach();
        context.notify();
    }

    pub(crate) fn export(&mut self, context: &mut Context<'_, Self>) {
        self.message = None;
        let export = match self.engine.export() {
            Ok(export) => export,
            Err(failure) => {
                self.tell(wording::unexported(&failure), context);
                return;
            }
        };
        let chosen =
            context.prompt_for_new_path(&transfer::folder(), Some(transfer::SUGGESTED_NAME));
        context
            .spawn(async move |shell, application| {
                let path = match chosen.await {
                    Ok(Ok(Some(path))) => path,
                    Ok(Err(_)) => {
                        let _told = shell.update(application, |opened, shell_context| {
                            opened.tell(wording::NO_SAVE_WINDOW.to_owned(), shell_context);
                        });
                        return;
                    }
                    Ok(Ok(None)) | Err(_) => return,
                };
                let name = transfer::name_of(&path);
                let contents = export.contents();
                let saved = application
                    .background_executor()
                    .spawn(async move {
                        SavedFile::at(&path, Policy::Replace).save(export.text().as_bytes())
                    })
                    .await;
                let _told = shell.update(application, |opened, shell_context| {
                    let text = match saved {
                        Ok(()) => wording::exported(&name, contents),
                        Err(failure) => wording::unsaved_file(&name, &failure),
                    };
                    opened.tell(text, shell_context);
                });
            })
            .detach();
        context.notify();
    }

    fn export_table(
        &mut self,
        format: Format,
        window: &mut Window,
        context: &mut Context<'_, Self>,
    ) {
        self.message = None;
        if self.engine.view().is_none() {
            self.tell(wording::NO_TABLE.to_owned(), context);
            return;
        }
        let places = self.engine.places();
        let choices = self
            .choices
            .order
            .columns()
            .iter()
            .copied()
            .filter(|column| !column.fields().is_empty())
            .map(|column| palette::Choice {
                item: Item::new(wording::heading(column)),
                value: column,
                is_ticked: column.is_shown(places, &self.choices.hidden),
            })
            .collect();
        let question = palette::Several::new(
            (
                Prompt::new(wording::export_table(format), wording::FILTER_COLUMNS),
                wording::EXPORT,
            ),
            choices,
            None,
            move |shell, picked, _, shell_context| {
                if picked.ticked.is_empty() {
                    return Err(wording::NO_COLUMN_TICKED.into());
                }
                shell.save_table(format, &picked.ticked, shell_context);
                Ok(())
            },
        );
        self.ask(palette::Shown::Several(question), window, context);
    }

    fn save_table(&mut self, format: Format, columns: &[Column], context: &mut Context<'_, Self>) {
        let Some(view) = self.engine.view() else {
            self.tell(wording::NO_TABLE.to_owned(), context);
            return;
        };
        let place = if self.place.is_session() {
            self.place.clone()
        } else {
            Place::Everyone
        };
        let rows: Vec<Sighting> = table::rows(
            view,
            (&place, self.sort),
            &self.query(context),
            (self.engine.notebook().ok(), &self.filters),
        )
        .into_iter()
        .filter_map(|index| view.sightings.rows.get(index).cloned())
        .collect();
        let peers = rows.iter().filter(|sighting| sighting.is_shown()).count();
        let text = format.text(
            &Sightings {
                rows,
                ..Sightings::default()
            },
            (view.now, self.choices.addresses),
            columns,
        );
        let chosen =
            context.prompt_for_new_path(&transfer::folder(), Some(format.suggested_name()));
        context
            .spawn(async move |shell, application| {
                let path = match chosen.await {
                    Ok(Ok(Some(path))) => path,
                    Ok(Err(_)) => {
                        let _told = shell.update(application, |opened, shell_context| {
                            opened.tell(wording::NO_SAVE_WINDOW.to_owned(), shell_context);
                        });
                        return;
                    }
                    Ok(Ok(None)) | Err(_) => return,
                };
                let name = transfer::name_of(&path);
                let saved = application
                    .background_executor()
                    .spawn(
                        async move { SavedFile::at(&path, Policy::Replace).save(text.as_bytes()) },
                    )
                    .await;
                let _told = shell.update(application, |opened, shell_context| {
                    let told = match saved {
                        Ok(()) => wording::exported_table(&name, peers),
                        Err(failure) => wording::unsaved_file(&name, &failure),
                    };
                    opened.tell(told, shell_context);
                });
            })
            .detach();
        context.notify();
    }

    fn tell(&mut self, text: String, context: &mut Context<'_, Self>) {
        self.message = Some(text.into());
        context.notify();
    }

    fn tell_import(&mut self, text: String, context: &mut Context<'_, Self>) {
        self.message = Some(Message {
            text: text.into(),
            topic: Topic::Import,
        });
        context.notify();
    }

    fn preview(&self) -> Option<Preview<'_>> {
        let import = self.import.as_ref()?;
        let report = self.engine.check_import(&import.file, import.mode).ok()?;
        let replaced = self
            .engine
            .check_import(&import.file, ImportMode::Replace)
            .ok()?;
        Some(Preview {
            import,
            report,
            has_differences: [replaced.labels, replaced.notes, replaced.saved_lists]
                .iter()
                .any(|counts| counts.replaced > 0),
        })
    }

    fn close_message(&mut self, context: &mut Context<'_, Self>) {
        self.message = None;
        context.notify();
    }

    pub(crate) fn start_divider(&mut self, context: &mut Context<'_, Self>) {
        self.pins.start_divider();
        context.notify();
    }

    pub(crate) fn start_thumb(&mut self, x: f32, window: &Window, context: &mut Context<'_, Self>) {
        let layout = self.layout(window);
        self.pins.start_thumb(x - self.table_left(), &layout);
        context.notify();
    }

    pub(crate) fn start_width(
        &mut self,
        (column, x): (Column, f32),
        window: &Window,
        context: &mut Context<'_, Self>,
    ) {
        let room = self.table_room(f32::from(window.viewport_size().width));
        let from_width = self.choices.widths.of(column, room, self.choices.text);
        self.pins
            .start_width(column, x - self.table_left(), from_width);
        context.notify();
    }

    pub(crate) fn nudge_column(
        &mut self,
        column: Column,
        toward: Toward,
        context: &mut Context<'_, Self>,
    ) {
        self.choices.order.nudge(column, toward);
        self.submit(Edit::Set(self.choices.order.saved()), context);
        context.notify();
    }

    pub(crate) fn put_column(
        &mut self,
        column: Column,
        onto: Column,
        context: &mut Context<'_, Self>,
    ) {
        self.choices.order.put(column, onto);
        self.submit(Edit::Set(self.choices.order.saved()), context);
        context.notify();
    }

    pub(crate) fn grab_sidebar_edge(&mut self, x: f32, context: &mut Context<'_, Self>) {
        self.sidebar_drag = Some((x, self.choices.sidebar_width));
        context.notify();
    }

    pub(crate) fn grab_sidebar_thumb(&mut self, y: f32, context: &mut Context<'_, Self>) {
        self.sidebar_scroll.grab(y);
        context.notify();
    }

    fn drag_sidebar_thumb(
        &mut self,
        event: &MouseMoveEvent,
        context: &mut Context<'_, Self>,
    ) -> bool {
        let is_held = if event.pressed_button == Some(MouseButton::Left) {
            self.sidebar_scroll.drag(f32::from(event.position.y))
        } else {
            self.sidebar_scroll.let_go()
        };
        if is_held {
            context.notify();
        }
        is_held
    }

    fn drag_sidebar(&mut self, event: &MouseMoveEvent, context: &mut Context<'_, Self>) -> bool {
        let Some((from_x, from_width)) = self.sidebar_drag else {
            return false;
        };
        if event.pressed_button == Some(MouseButton::Left) {
            let moved = f32::from(event.position.x) - from_x;
            let toward = match self.choices.sidebar_side {
                SidebarSide::Left => moved,
                SidebarSide::Right => -moved,
            };
            self.choices.sidebar_width =
                SidebarWidth::dragged_to(from_width.pixels(self.sidebar_size()) + toward);
        } else {
            self.let_go_of_sidebar(context);
        }
        context.notify();
        true
    }

    fn let_go_of_sidebar(&mut self, context: &Context<'_, Self>) {
        if let Some((_, from_width)) = self.sidebar_drag.take()
            && from_width != self.choices.sidebar_width
            && let Some(value) = self.choices.sidebar_width.saved()
        {
            self.submit(Edit::from(value), context);
        }
    }

    pub(crate) fn drag_table(
        &mut self,
        event: &MouseMoveEvent,
        window: &mut Window,
        context: &mut Context<'_, Self>,
    ) {
        if self.pull_number(event, window, context)
            || self.drag_sidebar(event, context)
            || self.drag_sidebar_thumb(event, context)
        {
            return;
        }
        let layout = self.layout(window);
        let at = f32::from(event.position.x) - self.table_left();
        let before = self.pins.drag;
        if self
            .pins
            .drag(event, at, (&layout, &mut self.choices.widths))
        {
            if self.pins.drag.is_none() {
                self.finish_drag(before, context);
            }
            context.notify();
        }
    }

    fn end_drag(&mut self, context: &mut Context<'_, Self>) {
        self.pull = None;
        self.let_go_of_sidebar(context);
        self.sidebar_scroll.let_go();
        let ended = self.pins.drag.take();
        self.finish_drag(ended, context);
        context.notify();
    }

    fn finish_drag(&self, ended: Option<Drag>, context: &Context<'_, Self>) {
        if let Some(Drag::Width { column, .. }) = ended
            && let Some(value) = self.choices.widths.saved(column)
        {
            self.submit(Edit::from(value), context);
        }
    }

    pub(crate) fn resize_by_wheel(
        &mut self,
        event: &ScrollEvent,
        window: &mut Window,
        context: &mut Context<'_, Self>,
    ) -> bool {
        let is_secondary = match System::CURRENT {
            System::Mac => event.modifiers.platform,
            System::Windows => event.modifiers.control,
        };
        if !is_secondary
            || event.modifiers.number_of_modifiers() != 1
            || self.choices.wheel == WheelText::Off
        {
            return false;
        }
        let line = f32::from(window.line_height());
        self.wheel_pixels = match event.delta {
            ScrollDelta::Lines(lines) => lines.y.signum() * line,
            ScrollDelta::Pixels(pixels) => {
                let turned = f32::from(pixels.y);
                if turned * self.wheel_pixels < 0.0 {
                    turned
                } else {
                    self.wheel_pixels + turned
                }
            }
        };
        let mut text = self.choices.text;
        while self.wheel_pixels >= line {
            self.wheel_pixels -= line;
            text = text.after(Resize::Increase);
        }
        while self.wheel_pixels <= -line {
            self.wheel_pixels += line;
            text = text.after(Resize::Decrease);
        }
        if text != self.choices.text {
            self.change_setting(Change::TextSize(text), window, context);
        }
        true
    }

    pub(crate) fn scroll_across(
        &mut self,
        event: &ScrollEvent,
        window: &Window,
        context: &mut Context<'_, Self>,
    ) {
        let layout = self.layout(window);
        if self.pins.scroll(event, window.line_height(), &layout) {
            context.notify();
        }
    }

    fn has_sidebar(&self) -> bool {
        self.choices.sidebar == Sidebar::Shown || self.place == Place::Settings
    }

    fn has_details_beside(&self) -> bool {
        self.details_shown().is_some() && self.arranged().details == Details::Right
    }

    fn arranged(&self) -> Arrangement {
        Arrangement {
            details: self.choices.details,
            sidebar: self.choices.sidebar_width,
            charts: self.choices.charts,
        }
        .within(self.room(), self.details_shown().is_some())
    }

    fn room(&self) -> fit::Room {
        fit::Room {
            width: self.width,
            height: self.height,
        }
    }

    fn sidebar_room(&self) -> f32 {
        if self.place == Place::Settings {
            tokens::SIDEBAR_WIDTH
        } else if self.has_sidebar() {
            self.arranged().sidebar.pixels(self.sidebar_size())
        } else {
            tokens::GAP
        }
    }

    fn table_left(&self) -> f32 {
        let left = match self.choices.sidebar_side {
            SidebarSide::Left => self.sidebar_room(),
            SidebarSide::Right => tokens::GAP,
        };
        left + PANEL_BORDERS / 2.0
    }

    fn table_room(&self, width: f32) -> f32 {
        let details = if self.has_details_beside() {
            tokens::DETAILS_WIDTH + tokens::GAP
        } else {
            0.0
        };
        let right = match self.choices.sidebar_side {
            SidebarSide::Left => tokens::GAP,
            SidebarSide::Right => self.sidebar_room(),
        };
        width - self.table_left() - right - PANEL_BORDERS / 2.0 - details
    }

    fn layout(&self, window: &Window) -> Layout {
        self.layout_across(f32::from(window.viewport_size().width))
    }

    fn layout_across(&self, width: f32) -> Layout {
        let room = self.table_room(width);
        Layout::of(
            Column::shown(
                self.choices.order.columns(),
                self.engine.places(),
                &self.choices.hidden,
            )
            .into_iter()
            .map(|column| {
                (
                    column,
                    self.choices.widths.of(column, room, self.choices.text),
                )
            })
            .collect(),
            self.pins.pinned,
            (room, self.has_details_beside()),
            (self.row_height(), self.choices.text),
        )
    }

    fn row_height(&self) -> f32 {
        self.choices.text.sized(self.choices.rows.height())
    }

    fn saved<'shell>(&'shell self, query: &'shell Query) -> Option<Saved<'shell>> {
        let list = match &self.place {
            Place::AllSaved => None,
            Place::List(name) => Some(name.as_ref()),
            Place::Everyone
            | Place::Joined
            | Place::Left
            | Place::NoDirectLink
            | Place::Services
            | Place::Hidden
            | Place::History
            | Place::Devices
            | Place::Settings => return None,
        };
        Some(Saved {
            notebook: self.engine.notebook().ok()?,
            lists: self.engine.lists(),
            sightings: self.engine.saved(),
            view: self.engine.view(),
            list,
            places: shown_places(&self.engine),
            query,
            row_height: self.row_height(),
            text: self.choices.text,
            room: self.table_room(self.width),
            addresses: self.choices.addresses,
        })
    }

    fn actions(
        &self,
        tokens: Tokens,
        icon_side: f32,
        context: &Context<'_, Self>,
    ) -> Vec<AnyElement> {
        if self.place.is_session() {
            let tracked = Rc::clone(&self.filter_area);
            let columns_tracked = Rc::clone(&self.columns_area);
            let clear_tracked = Rc::clone(&self.clear_area);
            return vec![
                parts::icon_button(wording::FILTER, Icon::Filter, icon_side, tokens)
                    .tooltip(parts::tooltip(
                        wording::FILTER,
                        Command::Filter.keys(),
                        tokens,
                    ))
                    .relative()
                    .child(
                        canvas(
                            move |bounds, _, _| tracked.set(Some(bounds)),
                            |_, (), _, _| {},
                        )
                        .absolute()
                        .size_full(),
                    )
                    .on_click(context.listener(|shell, _, window, shell_context| {
                        shell.open_filter(None, window, shell_context);
                    }))
                    .into_any_element(),
                parts::icon_button(wording::COLUMNS, Icon::Columns, icon_side, tokens)
                    .tooltip(parts::tooltip(
                        wording::COLUMNS,
                        Command::Columns.keys(),
                        tokens,
                    ))
                    .relative()
                    .child(
                        canvas(
                            move |bounds, _, _| columns_tracked.set(Some(bounds)),
                            |_, (), _, _| {},
                        )
                        .absolute()
                        .size_full(),
                    )
                    .on_click(context.listener(|shell, _, window, shell_context| {
                        shell.open_columns(window, shell_context);
                    }))
                    .into_any_element(),
                parts::icon_button(wording::CLEAR, Icon::Trash, icon_side, tokens)
                    .tooltip(parts::tooltip(wording::CLEAR, None, tokens))
                    .relative()
                    .child(
                        canvas(
                            move |bounds, _, _| clear_tracked.set(Some(bounds)),
                            |_, (), _, _| {},
                        )
                        .absolute()
                        .size_full(),
                    )
                    .on_click(context.listener(|shell, _, window, shell_context| {
                        shell.open_clear(window, shell_context);
                    }))
                    .into_any_element(),
            ];
        }
        if !matches!(self.place, Place::AllSaved | Place::List(_)) {
            return Vec::new();
        }
        vec![
            parts::button(wording::IMPORT, tokens)
                .on_click(context.listener(|shell, _, _, shell_context| {
                    shell.choose_import(shell_context);
                }))
                .into_any_element(),
            parts::button(wording::EXPORT, tokens)
                .on_click(context.listener(|shell, _, _, shell_context| {
                    shell.export(shell_context);
                }))
                .into_any_element(),
        ]
    }

    fn query(&self, context: &App) -> Query {
        Query::new(&self.search.read(context).value())
    }

    fn table(
        &self,
        window: &Window,
        tokens: Tokens,
        context: &Context<'_, Self>,
    ) -> Option<Stateful<Div>> {
        match &self.place {
            Place::History => {
                return pages::history(
                    &Remembered {
                        history: self.history.as_ref(),
                        notebook: self.engine.notebook().ok(),
                        addresses: self.choices.addresses,
                        query: &self.query(context),
                        selection: self.selected.as_ref(),
                    },
                    window.scale_factor(),
                    tokens,
                    context,
                );
            }
            Place::Devices => {
                let chosen = self.engine.view()?.capture.device_choice;
                let icon_side = tokens::icon_side(window.scale_factor());
                return Some(pages::devices(
                    (&self.devices, self.choices.own()),
                    (chosen, self.empty_state((tokens, icon_side), context)),
                    (tokens, Inks::of(self.appearance())),
                    icon_side,
                    context,
                ));
            }
            Place::Everyone
            | Place::Joined
            | Place::Left
            | Place::NoDirectLink
            | Place::Services
            | Place::Hidden
            | Place::AllSaved
            | Place::List(_)
            | Place::Settings => {}
        }
        let query = self.query(context);
        if let Some(saved) = self.saved(&query) {
            return saved::table(&saved, &self.rows_scroll, tokens, context);
        }
        table::table(
            Shown {
                rows: self.peer_rows_shown(self.engine.view()?, &query),
                scroll: self.rows_scroll.clone(),
                layout: self.layout(window),
                sort: self.sort,
                pins: self.pins,
                scale: window.scale_factor(),
                scrollbars: self.choices.scrollbars,
            },
            tokens,
            context,
        )
    }

    pub(crate) fn saved_rows(
        &self,
        rows: &[Row],
        (range, scale): (Range<usize>, f32),
        context: &Context<'_, Self>,
    ) -> Vec<AnyElement> {
        let query = self.query(context);
        let Some(saved) = self.saved(&query) else {
            return Vec::new();
        };
        let tokens = self.tokens();
        rows.get(range.clone())
            .unwrap_or_default()
            .iter()
            .zip(range)
            .map(|(&row, place)| {
                let (is_selected, carried) = match row {
                    Row::Person(address) => (self.is_selected(address), self.carried(address)),
                    Row::Heading(..) => (false, BTreeSet::new()),
                };
                saved::row(
                    &saved,
                    (row, place),
                    (is_selected, carried),
                    (tokens, scale),
                    context,
                )
            })
            .collect()
    }

    pub(crate) fn peer_rows(
        &self,
        rows: &[usize],
        range: Range<usize>,
        window: &Window,
        context: &Context<'_, Self>,
    ) -> Vec<Stateful<Div>> {
        let Some(view) = self.engine.view() else {
            return Vec::new();
        };
        let tokens = self.tokens();
        let inks = Inks::of(self.appearance());
        let layout = self.layout(window);
        let across = self.pins.across(&layout);
        let scale = window.scale_factor();
        let sparkline_scale = self.engine.scale().filter(|_| layout.has_traffic());
        let notebook = self.engine.notebook().ok();
        rows.get(range)
            .unwrap_or_default()
            .iter()
            .filter_map(|&index| {
                let sighting = view.sightings.rows.get(index)?;
                let is_selected = self.is_selected(sighting.address);
                let sparkline = sparkline_scale.and_then(|(now, busiest)| {
                    let timeline = sparkline::stay_seconds(self.engine.sniffer()?, sighting)?;
                    let status = Status::of(sighting, &view.sightings);
                    let look = Look::of(sighting, status, view.now);
                    Some(Sparkline::of(look, &timeline, now, busiest))
                });
                let peer = Peer {
                    view,
                    index,
                    place: &self.place,
                    is_selected,
                    has_card: self.overlay.is_none(),
                    addresses: self.choices.addresses,
                    sparkline,
                    lists: lists_of(sighting.address, notebook, self.engine.lists()),
                    carried: self.carried(sighting.address),
                };
                table::row(
                    &peer,
                    &layout,
                    (across, scale),
                    (tokens, inks),
                    (window, context),
                )
            })
            .collect()
    }

    pub(crate) fn act(&mut self, control: Control, context: &mut Context<'_, Self>) {
        self.engine.act(control);
        context.notify();
    }

    pub(crate) fn clear(&mut self, clear: Clear, context: &mut Context<'_, Self>) {
        self.engine.clear(clear);
        context.notify();
    }

    fn clears(&self) -> Vec<Clear> {
        self.engine.view().map_or_else(Vec::new, clearing::offered)
    }

    fn follow_system(&mut self, window: &mut Window, context: &mut Context<'_, Self>) {
        self.follow(Appearance::of(window.appearance()), context);
    }

    pub(crate) fn follow(&mut self, appearance: Appearance, context: &mut Context<'_, Self>) {
        self.system = appearance;
        self.restyle(context);
        context.notify();
    }

    fn follow_activation(&mut self, window: &mut Window, context: &mut Context<'_, Self>) {
        if window.is_window_active() {
            self.unseen.saw(&self.place);
            self.follow_system_motion(choices::system_motion(self.motion), context);
        } else if self.overlay.as_ref().is_some_and(Overlay::is_menu) {
            window.focus(&self.focus, context);
            self.close_overlay(context);
        }
    }

    pub(crate) fn follow_system_motion(&mut self, motion: Motion, context: &mut Context<'_, Self>) {
        self.motion = motion;
        self.restyle(context);
        context.notify();
    }

    pub(crate) fn follow_system_text(&mut self, scale: TextScale, context: &mut Context<'_, Self>) {
        self.text_scale = scale;
        context.notify();
    }

    fn sidebar_size(&self) -> SidebarSize {
        self.choices.sidebar_text.size(self.text_scale)
    }

    fn family(&self, role: FontRole) -> &str {
        self.choices
            .fonts
            .of(role)
            .filter(|family| self.installed_fonts.contains(*family))
            .unwrap_or_else(|| tokens::shipped(role))
    }

    fn missing_fonts(&self) -> Vec<FontRole> {
        FontRole::VARIANTS
            .iter()
            .copied()
            .filter(|&role| {
                self.choices
                    .fonts
                    .of(role)
                    .is_some_and(|family| !self.installed_fonts.contains(family))
            })
            .collect()
    }

    fn say_missing_fonts(&self, window: &Window, context: &mut Context<'_, Self>) {
        let tokens = self.tokens();
        let sentences: Vec<String> = self
            .missing_fonts()
            .into_iter()
            .filter_map(|role| {
                let family = self.choices.fonts.of(role)?;
                Some(wording::font_missing(family, tokens::shipped(role)))
            })
            .collect();
        if sentences.is_empty() {
            return;
        }
        window.defer(context, move |deferred, app| {
            for sentence in &sentences {
                notices::say(sentence, tokens, deferred, app);
            }
        });
    }

    fn ask_colorway(&mut self, window: &mut Window, context: &mut Context<'_, Self>) {
        let mode = self.appearance();
        let chosen = self.choices.colorways.of(mode);
        let choices = Accent::VARIANTS
            .iter()
            .map(|&accent| {
                let item = Item::new(wording::accent(accent));
                let shown = if accent == chosen {
                    item.with_subtitle(wording::CURRENT)
                } else {
                    item
                };
                (shown, accent)
            })
            .collect();
        let question = One::new(
            Prompt::new(wording::colorway(mode), wording::FILTER_COLORWAYS),
            choices,
            move |shell, accent, chosen_window, shell_context| {
                shell.change_setting(Change::Colorway(mode, accent), chosen_window, shell_context);
                Ok(())
            },
        );
        self.ask(palette::Shown::One(question), window, context);
    }

    fn ask_font(&mut self, role: FontRole, window: &mut Window, context: &mut Context<'_, Self>) {
        let shipped = tokens::shipped(role);
        let text = window.text_system();
        let size = px(tokens::TEXT_SIZE);
        let is_monospaced = |family: &str| {
            let id = text.resolve_font(&gpui::font(family.to_owned()));
            match (text.advance(id, size, 'i'), text.advance(id, size, 'M')) {
                (Ok(narrow), Ok(wide)) => narrow.width == wide.width,
                _ => false,
            }
        };
        let mut installed: Vec<(bool, &String)> = self
            .installed_fonts
            .iter()
            .filter(|family| family.as_str() != shipped)
            .map(|family| (role == FontRole::Figures && is_monospaced(family), family))
            .collect();
        installed.sort_by_key(|&(is_mono, family)| (!is_mono, family));
        let choices = [(
            Item::new(shipped).with_subtitle(wording::SHIPPED_FONT),
            None,
        )]
        .into_iter()
        .chain(installed.into_iter().map(|(is_mono, family)| {
            let plain = Item::new(family.clone());
            let item = if is_mono {
                plain.with_subtitle(wording::MONOSPACED)
            } else {
                plain
            };
            (item, Some(family.clone()))
        }))
        .collect();
        let question = One::new(
            Prompt::new(wording::font(role), wording::FILTER_FONTS),
            choices,
            move |shell, family, chosen_window, shell_context| {
                shell.change_setting(Change::Font(role, family), chosen_window, shell_context);
                Ok(())
            },
        );
        self.ask(palette::Shown::One(question), window, context);
    }

    fn ask_dates(&mut self, window: &mut Window, context: &mut Context<'_, Self>) {
        let chosen = self.formats.choices().clone();
        let sample = |dates: Dates| {
            wording::sample_date(&self.formats.with(formats::FormatChoices {
                dates,
                ..chosen.clone()
            }))
        };
        let choices = DateStyle::VARIANTS
            .iter()
            .map(|&style| {
                (
                    Item::new(sample(Dates::Style(style)))
                        .with_subtitle(wording::date_style(style)),
                    Some(Dates::Style(style)),
                )
            })
            .chain([(
                Item::new(wording::CUSTOM_DATES).with_subtitle(wording::CUSTOM_DATES_DOES),
                None,
            )])
            .collect();
        let question = One::new(
            Prompt::new(wording::DATES, wording::FILTER_DATES),
            choices,
            move |shell, picked, chosen_window, shell_context| {
                match picked {
                    Some(dates) => {
                        shell.change_setting(Change::Dates(dates), chosen_window, shell_context);
                    }
                    None => shell.ask_date_pattern(chosen_window, shell_context),
                }
                Ok(())
            },
        );
        self.ask(palette::Shown::One(question), window, context);
    }

    fn ask_date_pattern(&mut self, window: &mut Window, context: &mut Context<'_, Self>) {
        let start = match &self.formats.choices().dates {
            Dates::Custom(pattern) => pattern.text().to_owned(),
            Dates::Style(_) => String::new(),
        };
        let question = Text::new(
            Prompt::new(wording::DATE_PATTERN, wording::DATE_PATTERN_EXAMPLE),
            start,
            wording::USE_PATTERN,
            |shell, typed, typed_window, shell_context| {
                let dates = Dates::parse(&typed)
                    .ok_or_else(|| SharedString::from(wording::NOT_A_DATE_PATTERN))?;
                shell.change_setting(Change::Dates(dates), typed_window, shell_context);
                Ok(())
            },
        );
        self.ask(palette::Shown::Text(question), window, context);
    }

    fn ask_numbers(&mut self, window: &mut Window, context: &mut Context<'_, Self>) {
        let chosen = self.formats.choices().clone();
        let choices = Numbers::VARIANTS
            .iter()
            .map(|&numbers| {
                let sample = wording::sample_number(&self.formats.with(formats::FormatChoices {
                    numbers,
                    ..chosen.clone()
                }));
                (
                    Item::new(sample).with_subtitle(wording::numbers(numbers)),
                    numbers,
                )
            })
            .collect();
        let question = One::new(
            Prompt::new(wording::NUMBERS, wording::FILTER_NUMBERS),
            choices,
            |shell, numbers, chosen_window, shell_context| {
                shell.change_setting(Change::Numbers(numbers), chosen_window, shell_context);
                Ok(())
            },
        );
        self.ask(palette::Shown::One(question), window, context);
    }

    fn adopt_formats(&mut self) {
        let Some(sniffer) = self.engine.sniffer() else {
            return;
        };
        let saved = sniffer.formats();
        if saved != self.formats {
            let chosen = saved.choices();
            self.choices.addresses = choices::Addresses::of(chosen.addresses);
            self.choices.own_addresses = choices::OwnAddresses::of(chosen.own_addresses);
            formats::adopt(saved.clone());
            self.formats = saved;
        }
    }

    fn restyle(&self, context: &mut Context<'_, Self>) {
        self.tokens()
            .apply(self.appearance(), self.choices.notices.anchor(), context);
        context.set_reduce_motion(self.animation() == Animation::Off);
    }

    fn animation(&self) -> Animation {
        self.choices.animation.under(self.motion)
    }

    fn slide(&self, context: &App) -> Option<gpui::Animation> {
        let motion = context.theme().motion_tokens();
        let (duration, easing) = match self.animation() {
            Animation::Snappy => (motion.duration_fast, motion.easing_enter.clone()),
            Animation::Natural => (motion.duration_slow, motion.easing_move.clone()),
            Animation::Off => return None,
        };
        Some(gpui::Animation::new(duration).with_easing(move |progress| easing.sample(progress)))
    }

    fn opening(&self, drawn: Div, context: &Context<'_, Self>) -> AnyElement {
        let Some(mut slide) = self.slide(context) else {
            return drawn.into_any_element();
        };
        let width = self.arranged().sidebar.pixels(self.sidebar_size());
        let Some((at, count)) = self
            .sidebar_opened
            .filter(|(at, _)| at.elapsed() < slide.duration)
        else {
            return drawn.into_any_element();
        };
        slide.duration = slide.duration.saturating_sub(at.elapsed());
        div()
            .debug_selector(|| "sidebar-opening".to_owned())
            .flex_none()
            .h_full()
            .overflow_hidden()
            .child(drawn)
            .with_animation(
                ElementId::NamedInteger("sidebar-opening".into(), count),
                slide,
                move |panel, progress| panel.w(px(width * progress)),
            )
            .into_any_element()
    }

    fn tokens(&self) -> Tokens {
        let appearance = self.appearance();
        let tokens = Tokens::of(appearance, self.choices.colorways.of(appearance)).with_fonts(
            self.family(FontRole::Interface),
            self.family(FontRole::Figures),
        );
        match self.choices.rules {
            Rules::Thin => tokens,
            Rules::Stronger => tokens.stronger(),
        }
    }

    pub(crate) fn selected(&self) -> Option<IpAddr> {
        self.selected.as_ref().map(Selection::focus)
    }

    fn shown(&self) -> Option<&Selection> {
        self.selected
            .as_ref()
            .filter(|selection| selection.pane() == Pane::Open)
    }

    fn sighting_of(&self, address: IpAddr) -> Option<&Sighting> {
        self.engine
            .view()
            .and_then(|view| known_in(&view.sightings, address))
            .or_else(|| known_in(self.engine.saved()?, address))
            .or_else(|| self.history.as_ref()?.sighting(address))
    }

    fn fact_text(&self, fact: Fact) -> Option<String> {
        self.fact_rows()
            .into_iter()
            .find(|row| row.fact == fact)
            .map(|row| row.value)
    }

    fn fact_rows(&self) -> Vec<FactRow> {
        let Some(address) = self.shown().map(Selection::focus) else {
            return Vec::new();
        };
        let now = self
            .engine
            .view()
            .map_or_else(SystemTime::now, |known| known.now);
        let history = self
            .remembered
            .as_ref()
            .filter(|history| history.summary.address == address);
        let peer_time = self
            .engine
            .sniffer()
            .and_then(|sniffer| sniffer.local_time(address));
        self.sighting_of(address)
            .map_or_default(|sighting| {
                details::facts(
                    sighting,
                    now,
                    (
                        shown_places(&self.engine),
                        choices::Addresses::Shown,
                        peer_time.as_ref(),
                    ),
                )
            })
            .into_iter()
            .chain(history.map_or_default(details::remembered))
            .collect()
    }

    pub(crate) fn open_fact_menu(
        &mut self,
        fact: Fact,
        position: Point<Pixels>,
        window: &mut Window,
        context: &mut Context<'_, Self>,
    ) {
        self.open_popup(Overlay::Fact(fact, position), window, context);
        context.notify();
    }

    pub(crate) fn copy_fact(
        &mut self,
        fact: Fact,
        window: &mut Window,
        context: &mut Context<'_, Self>,
    ) {
        self.overlay = None;
        window.focus(&self.focus, context);
        if let Some(text) = self.fact_text(fact) {
            context.write_to_clipboard(ClipboardItem::new_string(text));
        }
        context.notify();
    }

    fn details_shown(&self) -> Option<&Selection> {
        self.shown().filter(|_| !self.is_zoomed)
    }

    fn empty_state(
        &self,
        (tokens, icon_side): (Tokens, f32),
        context: &Context<'_, Self>,
    ) -> Option<AnyElement> {
        let query = self.query(context);
        let shown = self.facts_of_empty(&query).empty()?;
        Some(empty::view(shown, (tokens, icon_side), context))
    }

    fn console_step_empty(
        &self,
        (tokens, icon_side): (Tokens, f32),
        context: &Context<'_, Self>,
    ) -> Option<AnyElement> {
        let query = self.query(context);
        let found = self.facts_of_empty(&query).devices()?;
        let shown = Empty {
            next: Next::LookAgain,
            ..found
        };
        Some(empty::view(shown, (tokens, icon_side), context))
    }

    fn facts_of_empty<'shell>(&'shell self, query: &'shell Query) -> empty::Facts<'shell> {
        empty::Facts {
            place: &self.place,
            engine: &self.engine,
            query,
            history: self.history.as_ref(),
            devices: &self.devices,
        }
    }

    pub(crate) fn take_next_step(
        &mut self,
        next: Next,
        window: &mut Window,
        context: &mut Context<'_, Self>,
    ) {
        match next {
            Next::Run(command) => self.run(command, window, context),
            Next::AddFromSession(list) => self.ask_add_from_session(list, window, context),
            Next::ClearSearch => {
                let field = if self.place == Place::Settings {
                    &self.settings_search
                } else {
                    &self.search
                };
                field.update(context, |input, input_context| {
                    input.set_value("", window, input_context);
                });
                context.notify();
            }
            Next::LookAgain => {
                self.devices = self.neighbourhood();
                context.notify();
            }
            Next::Quit => context.quit(),
        }
    }

    fn carried(&self, address: IpAddr) -> BTreeSet<IpAddr> {
        self.selected
            .as_ref()
            .filter(|selection| selection.contains(address))
            .map_or_else(|| BTreeSet::from([address]), Selection::peers)
    }

    pub(crate) fn drop_on_list(
        &self,
        list: ListName,
        dragged: &Dragged,
        context: &Context<'_, Self>,
    ) {
        self.submit(
            Edit::AddToList {
                list,
                peers: dragged.peers().clone(),
            },
            context,
        );
    }

    pub(crate) fn move_list_onto(
        &self,
        list: &ListName,
        onto: &ListName,
        context: &Context<'_, Self>,
    ) {
        let lists = self.engine.lists();
        let is_listed = lists.iter().any(|saved| saved.name == *list);
        if let Some(to) = lists.iter().position(|saved| saved.name == *onto)
            && is_listed
            && list != onto
        {
            self.submit(
                Edit::MoveList {
                    list: list.clone(),
                    to,
                },
                context,
            );
        }
    }

    fn is_selected(&self, address: IpAddr) -> bool {
        self.selected
            .as_ref()
            .is_some_and(|selection| selection.contains(address))
    }
}

#[cfg(test)]
impl Shell {
    pub(crate) fn engine_mut(&mut self) -> &mut Engine {
        &mut self.engine
    }

    pub(crate) fn pinned(&self) -> usize {
        self.pins.pinned
    }

    pub(crate) fn place(&self) -> &Place {
        &self.place
    }

    pub(crate) fn window_choices(&self) -> Choices {
        self.choices.clone()
    }

    pub(crate) fn engine(&self) -> &Engine {
        &self.engine
    }
}

impl Render for Shell {
    fn render(&mut self, window: &mut Window, context: &mut Context<'_, Self>) -> impl IntoElement {
        self.adopt_formats();
        if self.overlay.is_none()
            && let Some(before) = self.focus_before_popup.take()
        {
            context.defer_in(window, move |shell, deferred_window, shell_context| {
                shell.give_back_focus(&before, deferred_window, shell_context);
            });
        }
        self.width = f32::from(window.viewport_size().width);
        self.height = f32::from(window.viewport_size().height);
        let arranged = self.arranged();
        self.trail.see(self.visit());
        let tokens = self.tokens();
        let icon_side = tokens::icon_side(window.scale_factor());
        let current = self.engine.view();
        let details = self.details_shown().map(|selection| {
            let address = selection.focus();
            let in_capture = current.and_then(|known| {
                known
                    .sightings
                    .rows
                    .iter()
                    .find(|row| row.address == address)
            });
            let chart = current.zip(in_capture).and_then(|(known, sighting)| {
                let (now, _) = self.engine.scale()?;
                let timeline = sparkline::stay_seconds(self.engine.sniffer()?, sighting)?;
                let look = Look::of(sighting, Status::of(sighting, &known.sightings), known.now);
                let rates = sighting.traffic.map(|traffic| {
                    (
                        traffic.received_rates.at(known.now).packets,
                        traffic.sent_rates.at(known.now).packets,
                    )
                });
                Some(Chart {
                    drawn: PeerChart::of(look, &timeline, now)?,
                    area: Rc::clone(&self.peer_chart_area),
                    hover: self.peer_chart_hover,
                    label: wording::peer_chart(rates.unwrap_or_default()),
                })
            });
            details::details(
                &details::Shown {
                    address,
                    sighting: self.sighting_of(address),
                    history: self
                        .remembered
                        .as_ref()
                        .filter(|history| history.summary.address == address),
                    is_in_capture: in_capture.is_some(),
                    now: current.map_or_else(SystemTime::now, |known| known.now),
                    places: shown_places(&self.engine),
                    peer_time: self
                        .engine
                        .sniffer()
                        .and_then(|sniffer| sniffer.local_time(address)),
                    notebook: self.engine.notebook(),
                    lists: self.engine.lists(),
                    peers: selection.peers(),
                    fields: &self.fields,
                    scale: window.scale_factor(),
                    placement: arranged.details,
                    sources: self.choices.sources,
                    addresses: self.choices.addresses,
                    closed: &self.choices.closed,
                },
                chart,
                (tokens, Inks::of(self.appearance())),
                context,
            )
        });
        let message = self.message.clone().map(|Message { text, .. }| {
            let selector = text.to_string();
            div()
                .flex()
                .flex_none()
                .items_center()
                .gap(px(tokens::GAP))
                .min_h(px(tokens::HEADER_HEIGHT))
                .pl(px(tokens::HEADER_INSET))
                .pr(px(tokens::GAP))
                .bg(tokens.background)
                .border_1()
                .border_color(tokens.rule)
                .child(
                    div()
                        .debug_selector(|| selector)
                        .flex_1()
                        .min_w_0()
                        .child(text),
                )
                .child(
                    parts::icon_button(
                        wording::CLOSE_MESSAGE,
                        Icon::WindowClose,
                        icon_side,
                        tokens,
                    )
                    .tooltip(parts::tooltip(
                        wording::CLOSE_MESSAGE,
                        Some(Keys::Dismiss),
                        tokens,
                    ))
                    .on_click(context.listener(
                        |shell, _, _, shell_context| {
                            shell.close_message(shell_context);
                        },
                    )),
                )
        });
        let is_settings = self.place == Place::Settings;
        let has_charts = arranged.charts == Charts::Shown
            && !self.is_zoomed
            && !matches!(
                self.place,
                Place::History | Place::Devices | Place::Settings
            );
        let strip = self
            .engine
            .charts()
            .map(|(charts, line)| Sources { charts, line })
            .filter(|sources| has_charts && sources.has_data())
            .map(|sources| {
                charts::strip(
                    &sources,
                    self.chart_hover,
                    &self.chart_areas,
                    (tokens, Inks::of(self.appearance())),
                    context,
                )
            });
        let facts = self.facts(context);
        let query = self.settings_search.read(context).value().to_string();
        let settings_shown = settings::Shown {
            spot: self.spot,
            query: &query,
            facts: &facts,
            line_target: &self.line_target,
            text_size: &self.text_size,
            recorder: &self.recorder,
            icon_side,
            small_icon_side: tokens::small_icon_side(window.scale_factor()),
        };
        let main_panel = div()
            .flex()
            .flex_col()
            .flex_1()
            .min_w_0()
            .h_full()
            .gap(px(tokens::GAP))
            .map(|panel| {
                let is_beside = self.has_sidebar();
                match self.choices.sidebar_side {
                    SidebarSide::Left => panel
                        .when(!is_beside, |bare| bare.pl(px(tokens::GAP)))
                        .pr(px(tokens::GAP)),
                    SidebarSide::Right => panel
                        .pl(px(tokens::GAP))
                        .when(!is_beside, |bare| bare.pr(px(tokens::GAP))),
                }
            })
            .pb(px(tokens::GAP))
            .children(message)
            .children(strip)
            .when(is_settings, |panel| {
                panel.child(settings::page(&settings_shown, tokens, context))
            })
            .when(!is_settings, |panel| {
                panel.child(
                    div()
                        .flex()
                        .flex_1()
                        .min_h_0()
                        .gap(px(tokens::GAP))
                        .when(arranged.details == Details::Below, Styled::flex_col)
                        .child({
                            let table = self.table(window, tokens, context);
                            let empty = table
                                .is_none()
                                .then(|| self.empty_state((tokens, icon_side), context))
                                .flatten();
                            panel::panel(
                                panel::Shown {
                                    place: &self.place,
                                    search: &self.search,
                                    actions: self.actions(tokens, icon_side, context),
                                    chips: filters::chips(
                                        &self.filters,
                                        tokens,
                                        icon_side,
                                        context,
                                    )
                                    .filter(|_| self.place.is_session()),
                                    count: self.count(context),
                                    icon_side,
                                    empty,
                                },
                                table,
                                tokens,
                            )
                        })
                        .children(details),
                )
            });
        let slide = self
            .sidebar_folding
            .zip(self.slide(context))
            .map(|(folding, animation)| sidebar::Slide { folding, animation });
        let sidebar = if !self.has_sidebar() {
            None
        } else if is_settings {
            Some(
                settings::sidebar(
                    &settings_shown,
                    &self.settings_search,
                    tokens,
                    icon_side,
                    context,
                )
                .into_any_element(),
            )
        } else {
            Some(self.opening(
                sidebar::sidebar(
                    &sidebar::Shown {
                        chosen: &self.place,
                        lists_area: &self.lists_area,
                        hovered: self.hovered_heading,
                        folded: &self.choices.folded,
                        width: arranged.sidebar,
                        can_resize: self.room().is_large(),
                        renaming: self.renaming.as_ref(),
                        side: self.choices.sidebar_side,
                        text: self.sidebar_size(),
                        scroll: &self.sidebar_scroll,
                        scrollbars: self.choices.scrollbars,
                        slide,
                    },
                    (
                        self.engine.notebook().ok(),
                        self.engine.lists(),
                        self.engine.attention(),
                    ),
                    (
                        self.engine.view().map(|view| &view.sightings),
                        &self.unseen,
                        self.alert_settings(),
                    ),
                    (
                        tokens,
                        tokens::sized_icon_side(
                            window.scale_factor(),
                            self.sidebar_size().factor(),
                        ),
                    ),
                    window,
                    context,
                ),
                context,
            ))
        };
        let first_run_layer = self.first_run.map(|step| {
            let body = match step {
                first_run::Step::Console => self.engine.view().map(|view| {
                    pages::devices(
                        (&self.devices, self.choices.own()),
                        (
                            view.capture.device_choice,
                            self.console_step_empty((tokens, icon_side), context),
                        ),
                        (tokens, Inks::of(self.appearance())),
                        icon_side,
                        context,
                    )
                    .into_any_element()
                }),
                first_run::Step::Appearance => Some(
                    settings::rows_of(
                        &[Key::Theme, Key::Colorway(self.appearance())],
                        &settings_shown,
                        tokens,
                        context,
                    )
                    .into_any_element(),
                ),
                first_run::Step::Welcome
                | first_run::Step::Capture
                | first_run::Step::Import
                | first_run::Step::Finish => None,
            };
            first_run::layer(
                first_run::Shown {
                    step,
                    capture: self.engine.view().map(|view| &view.capture),
                    unstarted: self.engine.unstarted(),
                    imported: self
                        .message
                        .as_ref()
                        .filter(|told| told.topic == Topic::Import)
                        .map(|told| told.text.clone()),
                    body,
                    icon_side,
                    scope: &self.first_run_scope,
                },
                tokens,
                context,
            )
        });
        let import_layer = self
            .preview()
            .map(|preview| transfer::layer(&preview, &self.import_scope, tokens, context));
        let stops = self.stops(window);
        self.grow_stops(stops.len(), context);
        self.reveal_focused(&stops, window);
        let listing = self.listing(window);
        let room = Room::of(window, &self.menu_scroll, &self.menu_stops);
        let menu_layer = self.overlay.as_ref().and_then(|overlay| {
            Some(match overlay {
                Overlay::Row(_)
                | Overlay::Fact(..)
                | Overlay::Place(..)
                | Overlay::Arrange(..)
                | Overlay::Heading(..)
                | Overlay::Clear => {
                    menu::layer(listing.as_ref()?, room, (tokens, icon_side), context)
                }
                Overlay::Hide(hiding, position) => menu::hide_layer(
                    (hiding, *position),
                    (tokens, self.choices.addresses),
                    context,
                ),
                Overlay::Delete(list, position) => lists::delete_layer(
                    (list, *position),
                    self.engine
                        .notebook()
                        .map_or(0, |notebook| saved::count(notebook, Some(list.text()))),
                    tokens,
                    context,
                ),
                Overlay::Palette(shown) => palette::layer(
                    shown,
                    &self.palette_rows(context),
                    (&self.command_search, &self.command_scroll, &self.recorder),
                    tokens,
                    window.scale_factor(),
                    context,
                ),
                Overlay::Filter(menu) => menu::popover(
                    self.filter_area
                        .get()
                        .map_or_else(Point::default, |area| area.bottom_left()),
                    filters::panel(
                        (*menu, self.filter_offered(*menu, context)),
                        (&self.filters, &self.filter_search),
                        room,
                        tokens,
                        window.scale_factor(),
                        context,
                    ),
                    tokens,
                    context,
                ),
                Overlay::Columns => menu::popover(
                    self.columns_area
                        .get()
                        .map_or_else(Point::default, |area| area.bottom_left()),
                    columns::chooser(
                        (
                            self.engine.places(),
                            &self.choices.hidden,
                            self.choices.order.columns(),
                        ),
                        room,
                        tokens,
                        icon_side,
                        context,
                    ),
                    tokens,
                    context,
                ),
                Overlay::Picker(shown) => menu::popover(
                    self.source_area
                        .get()
                        .map_or_else(Point::default, |area| area.bottom_left()),
                    picker::panel(
                        (
                            &self.source(shown.neighbourhood.clone()),
                            &self.picker_sections(shown, context),
                            shown.highlighted,
                        ),
                        &self.source_search,
                        room,
                        tokens,
                        icon_side,
                        context,
                    ),
                    tokens,
                    context,
                ),
            })
        });
        let context_of_window = if stops.is_empty() {
            keymap::WINDOW_CONTEXT.to_owned()
        } else {
            format!("{} {}", keymap::WINDOW_CONTEXT, menu::CONTEXT)
        };
        let (top, floating) = bar::placed(
            bar::bar(
                &self.engine,
                (
                    (!is_settings).then_some(self.choices.sidebar),
                    self.is_sidebar_unseen(),
                ),
                &self.source_area,
                tokens,
                icon_side,
                context,
            ),
            self.choices.bar,
            self.reveal,
            tokens,
            context,
        );
        #[cfg(target_os = "macos")]
        {
            let is_shown = self.reveal.is_shown(self.choices.bar);
            if self.is_native_bar_shown != Some(is_shown) {
                window.set_native_titlebar_visibility(is_shown);
                self.is_native_bar_shown = Some(is_shown);
            }
        }
        div()
            .key_context(context_of_window.as_str())
            .track_focus(&self.focus)
            .capture_key_down(context.listener(Self::capture_key))
            .on_action(context.listener(
                |shell, _: &palette::FocusNext, step_window, shell_context| {
                    shell.move_focus(Step::Next, step_window, shell_context);
                },
            ))
            .on_action(context.listener(
                |shell, _: &palette::FocusPrevious, step_window, shell_context| {
                    shell.move_focus(Step::Previous, step_window, shell_context);
                },
            ))
            .on_action(context.listener(
                |shell, _: &palette::ListNext, step_window, shell_context| {
                    shell.move_highlight(Step::Next, step_window, shell_context);
                },
            ))
            .on_action(context.listener(
                |shell, _: &palette::ListPrevious, step_window, shell_context| {
                    shell.move_highlight(Step::Previous, step_window, shell_context);
                },
            ))
            .on_action(context.listener(
                |shell, _: &palette::ListPageDown, step_window, shell_context| {
                    shell.move_highlight(Step::PageDown, step_window, shell_context);
                },
            ))
            .on_action(context.listener(
                |shell, _: &palette::ListPageUp, step_window, shell_context| {
                    shell.move_highlight(Step::PageUp, step_window, shell_context);
                },
            ))
            .on_action(context.listener(
                |shell, _: &palette::ListFirst, step_window, shell_context| {
                    shell.move_highlight(Step::First, step_window, shell_context);
                },
            ))
            .on_action(context.listener(
                |shell, _: &palette::ListLast, step_window, shell_context| {
                    shell.move_highlight(Step::Last, step_window, shell_context);
                },
            ))
            .on_action(context.listener(
                |shell, pressed: &palette::Press, action_window, shell_context| {
                    shell.press(pressed.0, action_window, shell_context);
                },
            ))
            .relative()
            .children(first_run_layer)
            .children(menu_layer)
            .children(import_layer)
            .flex()
            .flex_col()
            .size_full()
            .bg(tokens.panel)
            .text_color(tokens.text)
            .font_family(tokens.sans)
            .font_features(tokens::tabular())
            .text_size(px(tokens::TEXT_SIZE))
            .line_height(px(tokens::LINE_HEIGHT))
            .on_mouse_move(context.listener(
                |shell, event: &MouseMoveEvent, event_window, shell_context| {
                    shell.drag_table(event, event_window, shell_context);
                },
            ))
            .on_mouse_up(
                MouseButton::Left,
                context.listener(|shell, _: &MouseUpEvent, _, shell_context| {
                    shell.end_drag(shell_context);
                }),
            )
            .child(top)
            .child(
                div()
                    .flex()
                    .flex_1()
                    .min_h_0()
                    .map(|body| match self.choices.sidebar_side {
                        SidebarSide::Left => body.children(sidebar).child(main_panel),
                        SidebarSide::Right => body.child(main_panel).children(sidebar),
                    }),
            )
            .children(floating)
    }
}

fn known_in(sightings: &Sightings, address: IpAddr) -> Option<&Sighting> {
    sightings.rows.iter().find(|row| row.address == address)
}

fn shown_places(engine: &Engine) -> Option<PlaceColumns> {
    (!engine.is_loading_cities()).then(|| engine.places())
}

fn lists_of<'shell>(
    address: IpAddr,
    notebook: Option<&NotebookFile>,
    lists: &'shell [SavedList],
) -> Vec<&'shell SavedList> {
    let Some(names) = notebook.and_then(|known| known.lists.get(&address)) else {
        return Vec::new();
    };
    lists
        .iter()
        .filter(|list| names.contains(list.name.text()))
        .collect()
}
