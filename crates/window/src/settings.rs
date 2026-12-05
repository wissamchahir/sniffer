use crate::assets::Icon;
use crate::choices::{
    Addresses, Animation, Bar, Charts, Choices, Colorways, Details, Developer, FontRole,
    OwnAddresses, Position, Reopen, Rows, Rules, Scrollbars, Sidebar, SidebarSide, SidebarText,
    SourceLines, TextSize, Theme, WheelText,
};
use crate::empty::{self, Empty};
use crate::keymap::{Choice, Keys, Listed, RECORDING_CONTEXT, Source};
use crate::number::{self, Number, Steps};
use crate::palette::Command;
use crate::parts;
use crate::shell::Shell;
use crate::sidebar::Place;
use crate::tokens::{self, Accent, Appearance, Tokens};
use crate::transfer::Format;
use crate::wording;
use gpui::{
    AnyElement, Context, Div, ElementId, Entity, FocusHandle, FontWeight, Role, SharedString,
    Stateful, Toggled, div, prelude::*, px,
};
use gpui_component::input::{Input, InputState};
use sniffer_engine::alerts::switch_of;
use sniffer_engine::alerts::{AlertKind, AlertSettings, Delivery, Volume};
use sniffer_engine::formats::{Clock, DateZone, Dates, FormatChoices, Formats, Numbers};
use sniffer_engine::hiding::{Rule, RuleId, Target};
use sniffer_engine::line::DEFAULT_TARGET;
use sniffer_engine::mirroring::Mirroring;
use sniffer_engine::npcap::{Defect, Npcap};
use sniffer_engine::setting::Setting;
use sniffer_engine::setting::{PlaceColumn, PlaceColumns};
use std::net::IpAddr;
use strum::VariantArray;

#[cfg(test)]
mod tests;

const PAGE_WIDTH: f32 = 760.0;
const PAGE_INSET: f32 = 24.0;
const TITLE_SIZE: f32 = 20.0;
const TITLE_LINE_HEIGHT: f32 = 24.0;
const ROW_GAP: f32 = 24.0;
const ROW_HEIGHT: f32 = 48.0;
const TEXT_SIZE: f32 = 12.0;
const SEGMENT_INSET: f32 = 12.0;
const PREVIEW_WIDTH: f32 = 80.0;
const PREVIEW_HEIGHT: f32 = 52.0;
const PREVIEW_BAR: f32 = 10.0;
const PREVIEW_BUTTON: f32 = 12.0;
const PREVIEW_LINE: f32 = 3.0;
const PREVIEW_INSET: f32 = 4.0;
const DIAGRAM_COLUMNS: usize = 3;
const DIAGRAM_NOTICE_WIDTH: f32 = 20.0;
const PREVIEW_SIDEBAR_SHARE: f32 = 0.25;
const FIELD_WIDTH: f32 = 220.0;
const VOLUMES: [u8; 5] = [0, 25, 50, 75, 100];
const LICENSE_WIDTH: f32 = 380.0;
const LICENSE_HEIGHT: f32 = 160.0;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, VariantArray)]
pub(crate) enum Category {
    #[default]
    General,
    Appearance,
    Interface,
    Layout,
    Table,
    Capture,
    Notifications,
    Rules,
    Privacy,
    Data,
    Shortcuts,
    Developer,
    About,
}

impl Category {
    pub(crate) fn word(self) -> &'static str {
        match self {
            Self::General => "general",
            Self::Appearance => "appearance",
            Self::Interface => "interface",
            Self::Layout => "layout",
            Self::Table => "table",
            Self::Capture => "capture",
            Self::Notifications => "alerts",
            Self::Rules => "rules",
            Self::Privacy => "privacy",
            Self::Data => "data",
            Self::Shortcuts => "shortcuts",
            Self::Developer => "developer",
            Self::About => "about",
        }
    }

    fn icon(self) -> Icon {
        match self {
            Self::General => Icon::Gear,
            Self::Appearance => Icon::Theme,
            Self::Interface => Icon::Play,
            Self::Layout => Icon::Sidebar,
            Self::Table => Icon::Columns,
            Self::Capture => Icon::Radar,
            Self::Notifications => Icon::Bell,
            Self::Rules => Icon::EyeOff,
            Self::Privacy => Icon::Eye,
            Self::Data => Icon::Data,
            Self::Shortcuts => Icon::Command,
            Self::Developer => Icon::Computer,
            Self::About => Icon::Notebook,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Spot {
    pub(crate) category: Category,
    pub(crate) highlighted: Option<Key>,
    pub(crate) hovered: Option<Key>,
    pub(crate) is_advanced_shown: bool,
    pub(crate) recording: Option<Keys>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Level {
    Basic,
    Advanced,
    Developer,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Key {
    Theme,
    Colorway(Appearance),
    Font(FontRole),
    Clock,
    Dates,
    Numbers,
    DateZone,
    Animation,
    Bar,
    Rules,
    Scrollbars,
    SidebarSide,
    SidebarText,
    Sidebar,
    Details,
    Charts,
    Reopen,
    ResetLayout,
    Rows,
    TextSize,
    WheelText,
    Columns,
    Sources,
    Addresses,
    OwnAddresses,
    Place(PlaceColumn),
    Source,
    Lookups,
    Mirroring,
    Npcap,
    Access,
    LineTarget,
    Position,
    Alert(AlertKind),
    Delivery(AlertKind, Delivery),
    Volume,
    Rule(RuleId),
    Lookup(Lookup),
    Import,
    Export,
    ExportTable(Format),
    Shortcut(Keys),
    Developer,
    Version,
    Credit(Credit),
}

impl Key {
    pub(crate) fn level(self) -> Level {
        match self {
            Self::Sources | Self::LineTarget => Level::Advanced,
            Self::Mirroring => Level::Developer,
            Self::Theme
            | Self::Colorway(_)
            | Self::Font(_)
            | Self::Clock
            | Self::Dates
            | Self::Numbers
            | Self::DateZone
            | Self::Animation
            | Self::Bar
            | Self::Rules
            | Self::Scrollbars
            | Self::SidebarSide
            | Self::SidebarText
            | Self::Sidebar
            | Self::Details
            | Self::Charts
            | Self::Reopen
            | Self::ResetLayout
            | Self::Rows
            | Self::TextSize
            | Self::WheelText
            | Self::Columns
            | Self::Addresses
            | Self::OwnAddresses
            | Self::Place(_)
            | Self::Source
            | Self::Lookups
            | Self::Npcap
            | Self::Access
            | Self::Position
            | Self::Alert(_)
            | Self::Delivery(..)
            | Self::Volume
            | Self::Rule(_)
            | Self::Lookup(_)
            | Self::Import
            | Self::Export
            | Self::ExportTable(_)
            | Self::Shortcut(_)
            | Self::Developer
            | Self::Version
            | Self::Credit(_) => Level::Basic,
        }
    }

    pub(crate) fn category(self) -> Category {
        match self {
            Self::Source | Self::Lookups | Self::Addresses | Self::OwnAddresses => {
                Category::General
            }
            Self::Theme
            | Self::Colorway(_)
            | Self::Font(_)
            | Self::Clock
            | Self::Dates
            | Self::Numbers
            | Self::DateZone => Category::Appearance,
            Self::Animation
            | Self::Bar
            | Self::Rules
            | Self::Scrollbars
            | Self::SidebarSide
            | Self::SidebarText => Category::Interface,
            Self::Sidebar | Self::Details | Self::Charts | Self::Reopen | Self::ResetLayout => {
                Category::Layout
            }
            Self::Rows
            | Self::TextSize
            | Self::WheelText
            | Self::Columns
            | Self::Sources
            | Self::Place(_) => Category::Table,
            Self::Npcap | Self::Access | Self::LineTarget => Category::Capture,
            Self::Position | Self::Alert(_) | Self::Delivery(..) | Self::Volume => {
                Category::Notifications
            }
            Self::Rule(_) => Category::Rules,
            Self::Lookup(_) => Category::Privacy,
            Self::Import | Self::Export | Self::ExportTable(_) => Category::Data,
            Self::Shortcut(_) => Category::Shortcuts,
            Self::Developer | Self::Mirroring => Category::Developer,
            Self::Version | Self::Credit(_) => Category::About,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, VariantArray)]
pub(crate) enum Lookup {
    Rdap,
    ReverseDns,
    Ping,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, VariantArray)]
pub(crate) enum Credit {
    Flags,
    Inter,
    JetBrainsMono,
}

impl Credit {
    fn license(self) -> &'static str {
        match self {
            Self::Flags => include_str!("../assets/flags/flag-icons-LICENSE.txt"),
            Self::Inter => include_str!("../assets/fonts/Inter-LICENSE.txt"),
            Self::JetBrainsMono => include_str!("../assets/fonts/JetBrainsMono-LICENSE.txt"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Next {
    pub(crate) key: Key,
    pub(crate) name: String,
    pub(crate) change: Change,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Change {
    Theme(Theme),
    Colorway(Appearance, Accent),
    Font(FontRole, Option<String>),
    ChooseFont(FontRole),
    Clock(Clock),
    Dates(Dates),
    Numbers(Numbers),
    DateZone(DateZone),
    ChooseDates,
    ChooseNumbers,
    Animation(Animation),
    Bar(Bar),
    Rules(Rules),
    Scrollbars(Scrollbars),
    SidebarSide(SidebarSide),
    SidebarText(SidebarText),
    Rows(Rows),
    TextSize(TextSize),
    Wheel(WheelText),
    Sidebar(Sidebar),
    Details(Details),
    Charts(Charts),
    Reopen(Reopen),
    ResetLayout,
    LineTarget(IpAddr),
    Sources(SourceLines),
    Addresses(Addresses),
    OwnAddresses(OwnAddresses),
    Developer(Developer),
    Lookups(bool),
    Place(PlaceColumn, bool),
    Position(Position),
    Alert(AlertKind, bool),
    Delivery(AlertKind, Delivery, bool),
    Volume(Volume),
    Mirroring(Mirroring),
    RuleOn(Target),
    RuleOff(RuleId),
    RemoveRule(RuleId),
    ChooseSource,
    ChooseColumns,
    Import,
    Export,
    ExportTable(Format),
    Record(Keys),
    Shortcut(Keys, Option<Choice>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Control {
    Segments(Vec<(SharedString, bool, Change)>),
    Number(Number, Steps),
    Themes(Colorways, Vec<(Theme, bool)>),
    Swatches(Appearance, Vec<(Accent, bool)>),
    Position(Position),
    Switch(bool, Change),
    Button(&'static str, Change),
    Choose(String, Change),
    LineTarget,
    Rule(Rule),
    Value(String),
    License(&'static str),
    Shortcut(Listed),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Entry {
    pub(crate) key: Key,
    pub(crate) name: SharedString,
    pub(crate) text: SharedString,
    pub(crate) control: Control,
    pub(crate) reset: Option<Change>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Facts {
    pub(crate) choices: Choices,
    pub(crate) formats: Formats,
    pub(crate) is_motion_reduced: bool,
    pub(crate) missing_fonts: Vec<FontRole>,
    pub(crate) is_lookups_enabled: bool,
    pub(crate) places: PlaceColumns,
    pub(crate) alerts: AlertSettings,
    pub(crate) npcap: Option<Result<Npcap, Defect>>,
    pub(crate) mirroring: Mirroring,
    pub(crate) line_target: Option<IpAddr>,
    pub(crate) rules: Vec<Rule>,
    pub(crate) shortcuts: Vec<Listed>,
}

pub(crate) struct Shown<'shell> {
    pub(crate) spot: Spot,
    pub(crate) query: &'shell str,
    pub(crate) facts: &'shell Facts,
    pub(crate) line_target: &'shell Entity<InputState>,
    pub(crate) text_size: &'shell Entity<InputState>,
    pub(crate) recorder: &'shell FocusHandle,
    pub(crate) icon_side: f32,
    pub(crate) small_icon_side: f32,
}

pub(crate) fn entries(facts: &Facts) -> Vec<Entry> {
    let entry = |key, name: &str, text: &str, control| Entry {
        key,
        name: SharedString::from(name.to_owned()),
        text: SharedString::from(text.to_owned()),
        control,
        reset: reset(key, facts),
    };
    let segments = |choices: &[(&'static str, bool, Change)]| {
        Control::Segments(
            choices
                .iter()
                .map(|(name, is_on, change)| (SharedString::from(*name), *is_on, change.clone()))
                .collect(),
        )
    };
    let choices = &facts.choices;
    let rows = Rows::VARIANTS
        .iter()
        .map(|&rows| {
            (
                wording::rows(rows),
                rows == choices.rows,
                Change::Rows(rows),
            )
        })
        .collect::<Vec<_>>();
    let sidebar = Sidebar::VARIANTS
        .iter()
        .map(|&sidebar| {
            (
                wording::shown(sidebar == Sidebar::Shown),
                sidebar == choices.sidebar,
                Change::Sidebar(sidebar),
            )
        })
        .collect::<Vec<_>>();
    let sides = SidebarSide::VARIANTS
        .iter()
        .map(|&side| {
            (
                wording::sidebar_side(side),
                side == choices.sidebar_side,
                Change::SidebarSide(side),
            )
        })
        .collect::<Vec<_>>();
    let sidebar_texts = SidebarText::VARIANTS
        .iter()
        .map(|&text| {
            (
                wording::sidebar_text(text),
                text == choices.sidebar_text,
                Change::SidebarText(text),
            )
        })
        .collect::<Vec<_>>();
    let details = Details::VARIANTS
        .iter()
        .map(|&details| {
            (
                wording::details(details),
                details == choices.details,
                Change::Details(details),
            )
        })
        .collect::<Vec<_>>();
    let charts = Charts::VARIANTS
        .iter()
        .map(|&charts| {
            (
                wording::shown(charts == Charts::Shown),
                charts == choices.charts,
                Change::Charts(charts),
            )
        })
        .collect::<Vec<_>>();
    let mut all = vec![
        entry(
            Key::Source,
            wording::ADAPTER_AND_DEVICE,
            wording::ADAPTER_AND_DEVICE_DOES,
            Control::Button(wording::CHOOSE, Change::ChooseSource),
        ),
        entry(
            Key::Lookups,
            wording::LOOK_UP_PEERS,
            wording::LOOK_UP_PEERS_DOES,
            Control::Switch(
                facts.is_lookups_enabled,
                Change::Lookups(!facts.is_lookups_enabled),
            ),
        ),
        entry(
            Key::Addresses,
            wording::HIDE_ADDRESSES,
            wording::HIDE_ADDRESSES_DOES,
            Control::Switch(
                choices.addresses == Addresses::Hidden,
                Change::Addresses(choices.addresses.other()),
            ),
        ),
    ];
    if choices.addresses == Addresses::Hidden {
        all.push(entry(
            Key::OwnAddresses,
            wording::HIDE_OWN_ADDRESSES,
            wording::HIDE_OWN_ADDRESSES_DOES,
            Control::Switch(
                choices.own_addresses == OwnAddresses::Hidden,
                Change::OwnAddresses(choices.own_addresses.other()),
            ),
        ));
    }
    all.extend([entry(
        Key::Theme,
        wording::THEME,
        wording::THEME_DOES,
        Control::Themes(
            choices.colorways,
            Theme::VARIANTS
                .iter()
                .map(|&theme| (theme, theme == choices.theme))
                .collect(),
        ),
    )]);
    all.extend(Appearance::VARIANTS.iter().map(|&mode| {
        let chosen = choices.colorways.of(mode);
        entry(
            Key::Colorway(mode),
            wording::colorway(mode),
            wording::colorway_does(mode),
            Control::Swatches(
                mode,
                Accent::VARIANTS
                    .iter()
                    .map(|&accent| (accent, accent == chosen))
                    .collect(),
            ),
        )
    }));
    all.extend(FontRole::VARIANTS.iter().map(|&role| {
        let shipped = tokens::shipped(role);
        let chosen = choices.fonts.of(role);
        let (family, text) = match chosen {
            Some(family) if facts.missing_fonts.contains(&role) => {
                (shipped, wording::font_missing(family, shipped))
            }
            Some(family) => (family, wording::font_does(role).to_owned()),
            None => (shipped, wording::font_does(role).to_owned()),
        };
        entry(
            Key::Font(role),
            wording::font(role),
            &text,
            Control::Choose(family.to_owned(), Change::ChooseFont(role)),
        )
    }));
    let chosen = facts.formats.choices();
    let clocks = Clock::VARIANTS
        .iter()
        .map(|&clock| {
            (
                wording::clock(clock),
                clock == chosen.clock,
                Change::Clock(clock),
            )
        })
        .collect::<Vec<_>>();
    let is_utc = chosen.zone == DateZone::Utc;
    all.extend([
        entry(
            Key::Clock,
            wording::CLOCK,
            wording::CLOCK_DOES,
            segments(&clocks),
        ),
        entry(
            Key::Dates,
            wording::DATES,
            wording::DATES_DOES,
            Control::Choose(wording::sample_date(&facts.formats), Change::ChooseDates),
        ),
        entry(
            Key::Numbers,
            wording::NUMBERS,
            wording::NUMBERS_DOES,
            Control::Choose(
                wording::sample_number(&facts.formats),
                Change::ChooseNumbers,
            ),
        ),
        entry(
            Key::DateZone,
            wording::USE_UTC,
            wording::USE_UTC_DOES,
            Control::Switch(
                is_utc,
                Change::DateZone(if is_utc {
                    DateZone::Local
                } else {
                    DateZone::Utc
                }),
            ),
        ),
    ]);
    let animation = if facts.is_motion_reduced {
        entry(
            Key::Animation,
            wording::ANIMATION,
            wording::ANIMATION_REDUCED,
            Control::Value(wording::animation(Animation::Off).to_owned()),
        )
    } else {
        let animations = Animation::VARIANTS
            .iter()
            .map(|&animation| {
                (
                    wording::animation(animation),
                    animation == choices.animation,
                    Change::Animation(animation),
                )
            })
            .collect::<Vec<_>>();
        entry(
            Key::Animation,
            wording::ANIMATION,
            wording::ANIMATION_DOES,
            segments(&animations),
        )
    };
    let volumes = VOLUMES
        .iter()
        .filter_map(|&percent| Volume::new(percent))
        .map(|volume| {
            (
                wording::volume(volume),
                volume == facts.alerts.volume(),
                Change::Volume(volume),
            )
        })
        .collect::<Vec<_>>();
    let bars = Bar::VARIANTS
        .iter()
        .map(|&bar| (wording::bar(bar), bar == choices.bar, Change::Bar(bar)))
        .collect::<Vec<_>>();
    all.extend([
        animation,
        entry(
            Key::Bar,
            wording::TITLE_BAR,
            wording::TITLE_BAR_DOES,
            segments(&bars),
        ),
        entry(
            Key::Rules,
            wording::STRONGER_RULES,
            wording::STRONGER_RULES_DOES,
            Control::Switch(
                choices.rules == Rules::Stronger,
                Change::Rules(choices.rules.other()),
            ),
        ),
        entry(
            Key::Scrollbars,
            wording::WIDER_SCROLLBARS,
            wording::WIDER_SCROLLBARS_DOES,
            Control::Switch(
                choices.scrollbars == Scrollbars::Wider,
                Change::Scrollbars(choices.scrollbars.other()),
            ),
        ),
        entry(
            Key::SidebarSide,
            wording::SIDEBAR_SIDE,
            wording::SIDEBAR_SIDE_DOES,
            segments(&sides),
        ),
        entry(
            Key::SidebarText,
            wording::SIDEBAR_TEXT,
            wording::SIDEBAR_TEXT_DOES,
            segments(&sidebar_texts),
        ),
        entry(
            Key::Sidebar,
            wording::SIDEBAR,
            wording::SIDEBAR_DOES,
            segments(&sidebar),
        ),
        entry(
            Key::Details,
            wording::DETAILS,
            wording::DETAILS_DOES,
            segments(&details),
        ),
        entry(
            Key::Charts,
            wording::CHARTS,
            wording::CHARTS_DOES,
            segments(&charts),
        ),
        entry(
            Key::Reopen,
            wording::REOPEN,
            wording::REOPEN_DOES,
            Control::Switch(
                choices.reopen == Reopen::InPlace,
                Change::Reopen(choices.reopen.other()),
            ),
        ),
        entry(
            Key::ResetLayout,
            wording::RESET_LAYOUT,
            wording::RESET_LAYOUT_DOES,
            Control::Button(wording::RESET, Change::ResetLayout),
        ),
        entry(
            Key::Rows,
            wording::ROWS,
            wording::ROWS_DOES,
            segments(&rows),
        ),
        entry(
            Key::TextSize,
            wording::TEXT_SIZE,
            wording::TEXT_SIZE_DOES,
            Control::Number(
                Number::TextSize,
                Steps {
                    larger: step(choices.text, 1),
                    smaller: step(choices.text, -1),
                },
            ),
        ),
        entry(
            Key::WheelText,
            wording::WHEEL_TEXT,
            wording::WHEEL_TEXT_DOES,
            Control::Switch(
                choices.wheel == WheelText::On,
                Change::Wheel(choices.wheel.other()),
            ),
        ),
        entry(
            Key::Columns,
            wording::COLUMNS,
            wording::COLUMNS_DOES,
            Control::Button(wording::CHOOSE, Change::ChooseColumns),
        ),
        entry(
            Key::Sources,
            wording::SHOW_SOURCES,
            wording::SHOW_SOURCES_DOES,
            Control::Switch(
                choices.sources == SourceLines::Shown,
                Change::Sources(choices.sources.other()),
            ),
        ),
    ]);
    all.extend(PlaceColumn::VARIANTS.iter().map(|&column| {
        let is_shown = facts.places.is_shown(column);
        entry(
            Key::Place(column),
            wording::place_column(column),
            wording::place_column_does(column),
            Control::Switch(is_shown, Change::Place(column, !is_shown)),
        )
    }));
    let is_mirroring = facts.mirroring == Mirroring::On;
    let other_mirroring = if is_mirroring {
        Mirroring::Off
    } else {
        Mirroring::On
    };
    let (npcap_value, npcap_text) = wording::npcap_version(facts.npcap);
    let (access_value, access_text) = wording::capture_access(facts.npcap);
    all.extend([
        entry(
            Key::Npcap,
            wording::NPCAP_VERSION,
            &npcap_text,
            Control::Value(npcap_value),
        ),
        entry(
            Key::Access,
            wording::CAPTURE_ACCESS,
            access_text,
            Control::Value(access_value.to_owned()),
        ),
        entry(
            Key::LineTarget,
            wording::LINE_TARGET,
            wording::LINE_TARGET_DOES,
            Control::LineTarget,
        ),
    ]);
    all.push(entry(
        Key::Position,
        wording::POSITION,
        wording::POSITION_DOES,
        Control::Position(facts.choices.notices),
    ));
    for &kind in AlertKind::VARIANTS {
        let is_on = facts.alerts.is_enabled(kind);
        all.push(entry(
            Key::Alert(kind),
            wording::alert(kind),
            &wording::alert_does(kind),
            Control::Switch(is_on, Change::Alert(kind, !is_on)),
        ));
        if is_on {
            all.extend(Delivery::VARIANTS.iter().map(|&delivery| {
                let is_delivered = facts.alerts.is_delivery_on(kind, delivery);
                entry(
                    Key::Delivery(kind, delivery),
                    &wording::delivery(kind, delivery),
                    &wording::delivery_does(kind, delivery),
                    Control::Switch(
                        is_delivered,
                        Change::Delivery(kind, delivery, !is_delivered),
                    ),
                )
            }));
        }
    }
    all.push(entry(
        Key::Volume,
        wording::VOLUME,
        wording::VOLUME_DOES,
        Control::Segments(volumes),
    ));
    all.extend(facts.rules.iter().map(|rule| {
        entry(
            Key::Rule(rule.id),
            &wording::rule_target(&rule.target, choices.addresses),
            &wording::rule_number(rule.id),
            Control::Rule(rule.clone()),
        )
    }));
    all.extend(Lookup::VARIANTS.iter().map(|&lookup| {
        entry(
            Key::Lookup(lookup),
            wording::lookup(lookup),
            wording::lookup_does(lookup),
            Control::Value(wording::lookup_runs(lookup, facts.is_lookups_enabled).to_owned()),
        )
    }));
    all.extend([
        entry(
            Key::Import,
            wording::IMPORT_TITLE,
            wording::IMPORT_DOES,
            Control::Button(wording::IMPORT, Change::Import),
        ),
        entry(
            Key::Export,
            wording::EXPORT_TITLE,
            wording::EXPORT_DOES,
            Control::Button(wording::EXPORT, Change::Export),
        ),
    ]);
    all.extend([Format::Csv, Format::Json].map(|format| {
        entry(
            Key::ExportTable(format),
            wording::export_table(format),
            wording::EXPORT_TABLE_DOES,
            Control::Button(wording::EXPORT, Change::ExportTable(format)),
        )
    }));
    all.extend(facts.shortcuts.iter().map(|listed| {
        let text = wording::shortcut_does(listed.source, &listed.sharing);
        entry(
            Key::Shortcut(listed.keys),
            &listed.name,
            &text,
            Control::Shortcut(listed.clone()),
        )
    }));
    all.push(entry(
        Key::Developer,
        wording::DEVELOPER_MODE,
        wording::DEVELOPER_MODE_DOES,
        Control::Switch(
            choices.developer == Developer::On,
            Change::Developer(choices.developer.other()),
        ),
    ));
    if choices.developer == Developer::On {
        all.push(entry(
            Key::Mirroring,
            wording::MIRRORING,
            wording::MIRRORING_DOES,
            Control::Switch(is_mirroring, Change::Mirroring(other_mirroring)),
        ));
    }
    all.push(entry(
        Key::Version,
        wording::VERSION,
        "",
        Control::Value(env!("CARGO_PKG_VERSION").to_owned()),
    ));
    all.extend(Credit::VARIANTS.iter().map(|&credit| {
        entry(
            Key::Credit(credit),
            wording::credit(credit),
            wording::credit_does(credit),
            Control::License(credit.license()),
        )
    }));
    all
}

pub(crate) fn commands(facts: &Facts) -> Vec<Next> {
    entries(facts)
        .into_iter()
        .filter(|entry| {
            !matches!(
                entry.key,
                Key::Sidebar | Key::Details | Key::Charts | Key::Addresses
            )
        })
        .filter_map(|entry| {
            let (name, change) = match entry.control {
                Control::Switch(is_on, change) => (wording::turn(&entry.name, !is_on), change),
                Control::Segments(choices) => {
                    let (text, _, change) = following(&choices, |(_, is_on, _)| *is_on)?;
                    (wording::set_to(&entry.name, &text), change)
                }
                Control::Themes(_, themes) => {
                    let (theme, _) = following(&themes, |(_, is_on)| *is_on)?;
                    (
                        wording::set_to(&entry.name, wording::theme(theme)),
                        Change::Theme(theme),
                    )
                }
                Control::Swatches(mode, accents) => {
                    let (accent, _) = following(&accents, |(_, is_on)| *is_on)?;
                    (
                        wording::set_to(&entry.name, wording::accent(accent)),
                        Change::Colorway(mode, accent),
                    )
                }
                Control::Position(chosen) => {
                    let position = following(Position::VARIANTS, |&position| position == chosen)?;
                    (
                        wording::set_to(&entry.name, wording::position(position)),
                        Change::Position(position),
                    )
                }
                Control::Rule(rule) => (
                    wording::turn(&entry.name, !rule.is_on),
                    if rule.is_on {
                        Change::RuleOff(rule.id)
                    } else {
                        Change::RuleOn(rule.target)
                    },
                ),
                Control::Choose(_, change) => (wording::choose_setting(&entry.name), change),
                Control::Button(_, Change::ResetLayout) => {
                    (entry.name.to_string(), Change::ResetLayout)
                }
                Control::Button(..)
                | Control::Number(..)
                | Control::LineTarget
                | Control::Value(_)
                | Control::License(_)
                | Control::Shortcut(_) => return None,
            };
            Some(Next {
                key: entry.key,
                name,
                change,
            })
        })
        .collect()
}

fn step(text: TextSize, steps: i64) -> Option<Change> {
    let stepped = text.stepped(steps);
    (stepped != text).then_some(Change::TextSize(stepped))
}

fn following<Item, Chosen>(choices: &[Item], is_chosen: Chosen) -> Option<Item>
where
    Item: Clone,
    Chosen: Fn(&Item) -> bool,
{
    let chosen = choices.iter().position(is_chosen)?;
    choices
        .iter()
        .cycle()
        .nth(chosen.saturating_add(1))
        .cloned()
}

fn reset(key: Key, facts: &Facts) -> Option<Change> {
    let first = Choices::default();
    let formats = FormatChoices::default();
    let choices = &facts.choices;
    let differs = |is_changed: bool, change: Change| is_changed.then_some(change);
    match key {
        Key::Theme => differs(choices.theme != first.theme, Change::Theme(first.theme)),
        Key::Colorway(mode) => {
            let accent = first.colorways.of(mode);
            differs(
                choices.colorways.of(mode) != accent,
                Change::Colorway(mode, accent),
            )
        }
        Key::Sidebar => differs(
            choices.sidebar != first.sidebar,
            Change::Sidebar(first.sidebar),
        ),
        Key::SidebarSide => differs(
            choices.sidebar_side != first.sidebar_side,
            Change::SidebarSide(first.sidebar_side),
        ),
        Key::SidebarText => differs(
            choices.sidebar_text != first.sidebar_text,
            Change::SidebarText(first.sidebar_text),
        ),
        Key::Details => differs(
            choices.details != first.details,
            Change::Details(first.details),
        ),
        Key::Charts => differs(choices.charts != first.charts, Change::Charts(first.charts)),
        Key::Reopen => differs(choices.reopen != first.reopen, Change::Reopen(first.reopen)),
        Key::Rows => differs(choices.rows != first.rows, Change::Rows(first.rows)),
        Key::TextSize => differs(choices.text != first.text, Change::TextSize(first.text)),
        Key::WheelText => differs(choices.wheel != first.wheel, Change::Wheel(first.wheel)),
        Key::Font(role) => differs(choices.fonts.of(role).is_some(), Change::Font(role, None)),
        Key::Clock => differs(
            facts.formats.choices().clock != formats.clock,
            Change::Clock(formats.clock),
        ),
        Key::Dates => differs(
            facts.formats.choices().dates != formats.dates,
            Change::Dates(formats.dates),
        ),
        Key::Numbers => differs(
            facts.formats.choices().numbers != formats.numbers,
            Change::Numbers(formats.numbers),
        ),
        Key::DateZone => differs(
            facts.formats.choices().zone != formats.zone,
            Change::DateZone(formats.zone),
        ),
        Key::Animation => differs(
            choices.animation != first.animation,
            Change::Animation(first.animation),
        ),
        Key::Bar => differs(choices.bar != first.bar, Change::Bar(first.bar)),
        Key::Rules => differs(choices.rules != first.rules, Change::Rules(first.rules)),
        Key::Scrollbars => differs(
            choices.scrollbars != first.scrollbars,
            Change::Scrollbars(first.scrollbars),
        ),
        Key::Sources => differs(
            choices.sources != first.sources,
            Change::Sources(first.sources),
        ),
        Key::Addresses => differs(
            choices.addresses != first.addresses,
            Change::Addresses(first.addresses),
        ),
        Key::OwnAddresses => differs(
            choices.own_addresses != first.own_addresses,
            Change::OwnAddresses(first.own_addresses),
        ),
        Key::Place(column) => {
            let is_shown = PlaceColumns::default().is_shown(column);
            differs(
                facts.places.is_shown(column) != is_shown,
                Change::Place(column, is_shown),
            )
        }
        Key::Lookups => {
            let is_enabled = switch_of(&Setting::LookupsEnabled.default_text())?;
            differs(
                facts.is_lookups_enabled != is_enabled,
                Change::Lookups(is_enabled),
            )
        }
        Key::Developer => differs(
            choices.developer != first.developer,
            Change::Developer(first.developer),
        ),
        Key::Mirroring => differs(
            facts.mirroring != Mirroring::default(),
            Change::Mirroring(Mirroring::default()),
        ),
        Key::Alert(kind) => {
            let is_enabled = AlertSettings::default().is_enabled(kind);
            differs(
                facts.alerts.is_enabled(kind) != is_enabled,
                Change::Alert(kind, is_enabled),
            )
        }
        Key::Delivery(kind, delivery) => {
            let is_on = AlertSettings::default().is_delivery_on(kind, delivery);
            differs(
                facts.alerts.is_delivery_on(kind, delivery) != is_on,
                Change::Delivery(kind, delivery, is_on),
            )
        }
        Key::Volume => {
            let loudest = AlertSettings::default().volume();
            differs(facts.alerts.volume() != loudest, Change::Volume(loudest))
        }
        Key::Position => differs(
            choices.notices != first.notices,
            Change::Position(first.notices),
        ),
        Key::LineTarget => differs(
            facts
                .line_target
                .is_some_and(|target| target != DEFAULT_TARGET),
            Change::LineTarget(DEFAULT_TARGET),
        ),
        Key::ResetLayout
        | Key::Columns
        | Key::Source
        | Key::Npcap
        | Key::Access
        | Key::Rule(_)
        | Key::Lookup(_)
        | Key::Import
        | Key::Export
        | Key::ExportTable(_)
        | Key::Version
        | Key::Credit(_) => None,
        Key::Shortcut(keys) => facts
            .shortcuts
            .iter()
            .find(|listed| listed.keys == keys && listed.source != Source::Default)
            .map(|_| Change::Shortcut(keys, None)),
    }
}

pub(crate) fn found(entries: Vec<Entry>, category: Category, query: &str) -> Vec<Entry> {
    let words: Vec<String> = query.split_whitespace().map(str::to_lowercase).collect();
    entries
        .into_iter()
        .filter(|entry| {
            if words.is_empty() {
                return entry.key.category() == category;
            }
            let keys = if let Control::Shortcut(listed) = &entry.control {
                listed.finding.as_str()
            } else {
                ""
            };
            let text = format!(
                "{} {} {} {} {keys}",
                wording::category(entry.key.category()),
                entry.name,
                entry.text,
                wording::synonyms(entry.key).join(" ")
            )
            .to_lowercase();
            words.iter().all(|word| text.contains(word.as_str()))
        })
        .collect()
}

pub(crate) fn sidebar(
    shown: &Shown<'_>,
    search: &Entity<InputState>,
    tokens: Tokens,
    icon_side: f32,
    context: &Context<'_, Shell>,
) -> Div {
    let is_searching = !shown.query.trim().is_empty();
    let back = item(
        ElementId::Name("settings-back".into()),
        wording::BACK,
        Icon::ChevronLeft,
        false,
        tokens,
        icon_side,
    )
    .on_click(context.listener(|shell, _, window, shell_context| {
        shell.leave_settings(window, shell_context);
    }));
    let categories =
        Category::VARIANTS
            .iter()
            .zip(0_u64..)
            .enumerate()
            .map(|(index, (&category, order))| {
                let is_on = !is_searching && category == shown.spot.category;
                let drawn = item(
                    ElementId::NamedInteger("category".into(), order),
                    wording::category(category),
                    category.icon(),
                    is_on,
                    tokens,
                    icon_side,
                )
                .on_click(context.listener(
                    move |shell, _, window, shell_context| {
                        shell.choose_category(category, window, shell_context);
                    },
                ));
                parts::choice(drawn, (index, Category::VARIANTS.len()))
            });
    div()
        .flex()
        .flex_col()
        .flex_none()
        .w(px(tokens::SIDEBAR_WIDTH))
        .h_full()
        .pb(px(tokens::GAP))
        .child(back)
        .child(
            div()
                .debug_selector(|| format!("Field {}", wording::SEARCH_SETTINGS))
                .flex_none()
                .m(px(tokens::GAP))
                .border_1()
                .border_color(tokens.rule)
                .bg(tokens.background)
                .child(
                    Input::new(search)
                        .aria_label(wording::SEARCH_SETTINGS)
                        .appearance(false)
                        .prefix(
                            Icon::Search
                                .draw(tokens.faint, icon_side)
                                .debug_selector(|| format!("Mark {}", wording::SEARCH_SETTINGS)),
                        ),
                ),
        )
        .children(categories)
}

fn item(
    id: ElementId,
    name: &'static str,
    icon: Icon,
    is_on: bool,
    tokens: Tokens,
    icon_side: f32,
) -> Stateful<Div> {
    let drawn = div()
        .id(id)
        .debug_selector(|| name.to_owned())
        .role(Role::Button)
        .aria_label(name)
        .aria_selected(is_on)
        .tab_index(0)
        .flex()
        .flex_none()
        .items_center()
        .gap(px(tokens::GAP))
        .h(px(tokens::ITEM_HEIGHT))
        .mx(px(tokens::GAP))
        .px(px(tokens::GAP))
        .cursor_pointer()
        .when(is_on, |chosen| chosen.bg(tokens.selected))
        .when(!is_on, |other| {
            other.hover(move |style| style.bg(tokens.hover))
        })
        .child(icon.draw(tokens.muted, icon_side))
        .child(div().flex_1().min_w_0().truncate().child(name));
    parts::ringed(drawn, tokens)
}

pub(crate) fn page(shown: &Shown<'_>, tokens: Tokens, context: &Context<'_, Shell>) -> Div {
    let is_searching = !shown.query.trim().is_empty();
    let rows = found(entries(shown.facts), shown.spot.category, shown.query);
    let nothing = match (rows.is_empty(), is_searching) {
        (false, _) => None,
        (true, true) => Some(Empty::new(
            wording::NO_SETTINGS_MATCH,
            empty::Next::ClearSearch,
        )),
        (true, false) => Some(Empty::new(
            wording::NO_RULES,
            empty::Next::Run(Command::Show(Place::Everyone)),
        )),
    };
    let (advanced, basic): (Vec<Entry>, Vec<Entry>) = rows
        .into_iter()
        .partition(|entry| !is_searching && entry.key.level() == Level::Advanced);
    let has_advanced = !advanced.is_empty();
    let first_advanced = u64::try_from(basic.len()).unwrap_or(u64::MAX);
    let title = if is_searching {
        wording::SEARCH_RESULTS
    } else {
        wording::category(shown.spot.category)
    };
    div()
        .flex()
        .flex_col()
        .flex_1()
        .min_h_0()
        .bg(tokens.background)
        .border_1()
        .border_color(tokens.rule)
        .child(
            div()
                .id("settings-scroll")
                .flex()
                .flex_col()
                .size_full()
                .items_center()
                .overflow_y_scroll()
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .w_full()
                        .max_w(px(PAGE_WIDTH))
                        .p(px(PAGE_INSET))
                        .child(
                            div()
                                .debug_selector(|| format!("Title {title}"))
                                .pb(px(PAGE_INSET / 2.0 + tokens::FACT_INSET))
                                .text_size(px(TITLE_SIZE))
                                .line_height(px(TITLE_LINE_HEIGHT))
                                .font_weight(FontWeight::MEDIUM)
                                .child(title),
                        )
                        .children(basic.iter().zip(0_u64..).map(|(entry, order)| {
                            row(entry, order, (shown, is_searching), tokens, context)
                        }))
                        .children((has_advanced && !shown.spot.is_advanced_shown).then(|| {
                            div()
                                .id("advanced-settings")
                                .debug_selector(|| wording::ADVANCED_SETTINGS.to_owned())
                                .role(Role::Link)
                                .aria_label(wording::ADVANCED_SETTINGS)
                                .tab_index(0)
                                .flex_none()
                                .mt(px(PAGE_INSET / 2.0))
                                .cursor_pointer()
                                .text_color(tokens.accent_text)
                                .hover(Styled::underline)
                                .focus_visible(Styled::underline)
                                .child(wording::ADVANCED_SETTINGS)
                                .on_click(context.listener(|shell, _, _, shell_context| {
                                    shell.show_advanced(shell_context);
                                }))
                        }))
                        .children(shown.spot.is_advanced_shown.then(|| {
                            div()
                                .debug_selector(|| format!("Heading {}", wording::ADVANCED))
                                .flex_none()
                                .pt(px(PAGE_INSET))
                                .pb(px(tokens::FACT_INSET))
                                .font_weight(FontWeight::MEDIUM)
                                .child(wording::ADVANCED)
                        }))
                        .children(
                            advanced
                                .iter()
                                .filter(|_| shown.spot.is_advanced_shown)
                                .zip(first_advanced..)
                                .map(|(entry, order)| {
                                    row(entry, order, (shown, is_searching), tokens, context)
                                }),
                        )
                        .children(nothing.map(|shown_empty| {
                            empty::view(shown_empty, (tokens, shown.icon_side), context)
                        })),
                ),
        )
}

pub(crate) fn rows_of(
    keys: &[Key],
    shown: &Shown<'_>,
    tokens: Tokens,
    context: &Context<'_, Shell>,
) -> Div {
    div().flex().flex_col().children(
        entries(shown.facts)
            .iter()
            .filter(|entry| keys.contains(&entry.key))
            .zip(0_u64..)
            .map(|(entry, order)| row(entry, order, (shown, false), tokens, context)),
    )
}

fn row(
    entry: &Entry,
    order: u64,
    (shown, is_searching): (&Shown<'_>, bool),
    tokens: Tokens,
    context: &Context<'_, Shell>,
) -> Stateful<Div> {
    let name_selector = format!("Setting {}", entry.name);
    let control = control(entry, order, shown, tokens, context);
    let key = entry.key;
    let is_highlighted = !is_searching && shown.spot.highlighted == Some(key);
    let place = wording::place(key);
    let place_selector = format!("Place {} {place}", entry.name);
    let words = div()
        .id(ElementId::NamedInteger("setting-words".into(), order))
        .flex_1()
        .min_w_0()
        .when(is_searching, |linked| {
            linked
                .role(Role::Link)
                .aria_label(format!("{place} {}", entry.name))
                .cursor_pointer()
                .on_click(context.listener(move |shell, _, window, shell_context| {
                    shell.open_setting(key, window, shell_context);
                }))
                .child(
                    div()
                        .debug_selector(|| place_selector)
                        .text_size(px(TEXT_SIZE))
                        .text_color(tokens.muted)
                        .child(place),
                )
        });
    let reset = entry
        .reset
        .clone()
        .filter(|_| shown.spot.hovered == Some(key))
        .map(|change| {
            parts::named_icon_button(
                ElementId::NamedInteger("reset-setting".into(), order),
                wording::reset_setting(&entry.name).into(),
                Icon::Reset,
                (shown.icon_side, tokens),
            )
            .on_click(context.listener(move |shell, _, window, shell_context| {
                shell.change_setting(change.clone(), window, shell_context);
            }))
        });
    div()
        .id(ElementId::NamedInteger("setting-row".into(), order))
        .flex()
        .flex_none()
        .items_center()
        .gap(px(ROW_GAP))
        .min_h(px(ROW_HEIGHT))
        .py(px(tokens::GAP))
        .border_b_1()
        .border_color(tokens.rule)
        .when(is_highlighted, |row| {
            row.bg(tokens.selected)
                .debug_selector(|| format!("Highlighted {}", entry.name))
        })
        .child(
            words
                .child(
                    div()
                        .debug_selector(|| name_selector)
                        .font_weight(FontWeight::MEDIUM)
                        .child(entry.name.clone()),
                )
                .when(!entry.text.is_empty(), |described| {
                    let text = entry.text.clone();
                    let selector = text.to_string();
                    described.child(
                        div()
                            .debug_selector(|| selector)
                            .text_size(px(TEXT_SIZE))
                            .text_color(tokens.muted)
                            .child(text),
                    )
                }),
        )
        .child(div().flex_none().w(px(tokens::ITEM_HEIGHT)).children(reset))
        .child(control)
        .on_hover(
            context.listener(move |shell, is_hovered: &bool, _, shell_context| {
                shell.hover_setting(key, *is_hovered, shell_context);
            }),
        )
}

fn control(
    entry: &Entry,
    order: u64,
    shown: &Shown<'_>,
    tokens: Tokens,
    context: &Context<'_, Shell>,
) -> AnyElement {
    let name = entry.name.clone();
    match &entry.control {
        Control::Segments(choices) => div()
            .flex()
            .flex_none()
            .border_1()
            .border_color(tokens.rule)
            .children(choices.iter().zip(0_u64..).enumerate().flat_map(
                |(index, ((text, is_on, change), place))| {
                    let selector = format!("{name} {text}");
                    let chosen = change.clone();
                    let divider = (place > 0).then(|| {
                        div()
                            .w(px(tokens::RULE_WIDTH))
                            .bg(tokens.rule)
                            .into_any_element()
                    });
                    let segment = div()
                        .id(ElementId::NamedInteger(
                            format!("segment {order}").into(),
                            place,
                        ))
                        .debug_selector(|| selector)
                        .role(Role::RadioButton)
                        .aria_label(format!("{name}: {text}"))
                        .aria_selected(*is_on)
                        .tab_index(0)
                        .flex()
                        .items_center()
                        .h(px(tokens::ITEM_HEIGHT))
                        .px(px(SEGMENT_INSET))
                        .cursor_pointer()
                        .text_color(if *is_on { tokens.text } else { tokens.muted })
                        .when(*is_on, |segment| segment.bg(tokens.selected))
                        .hover(move |style| style.text_color(tokens.text))
                        .child(text.clone())
                        .on_click(context.listener(move |shell, _, window, shell_context| {
                            shell.change_setting(chosen.clone(), window, shell_context);
                        }));
                    divider.into_iter().chain([parts::choice(
                        parts::ringed(segment, tokens),
                        (index, choices.len()),
                    )
                    .into_any_element()])
                },
            ))
            .into_any_element(),
        Control::Number(number, steps) => number::field(
            &number::Shown {
                number: *number,
                name: &name,
                typed: match number {
                    Number::TextSize => shown.text_size,
                },
                steps,
            },
            (tokens, shown.small_icon_side),
            context,
        ),
        Control::Themes(colorways, themes) => div()
            .flex()
            .flex_none()
            .gap(px(tokens::FACT_INSET))
            .children(themes.iter().zip(0_u64..).enumerate().map(
                |(index, (&(theme, is_on), place))| {
                    let theme_name = wording::theme(theme);
                    let modes = match theme {
                        Theme::System => [Some(Appearance::Light), Some(Appearance::Dark)],
                        Theme::Light => [Some(Appearance::Light), None],
                        Theme::Dark => [Some(Appearance::Dark), None],
                    };
                    let parts = modes.iter().flatten().count();
                    let width = PREVIEW_WIDTH / f32::from(u8::try_from(parts).unwrap_or(1));
                    let drawn = div()
                        .flex()
                        .children(modes.into_iter().flatten().map(|mode| {
                            preview(
                                &format!("{theme_name} {}", wording::appearance(mode)),
                                Tokens::of(mode, colorways.of(mode)),
                                width,
                            )
                        }));
                    let chosen = card(
                        ElementId::NamedInteger("theme".into(), place),
                        (format!("{name} {theme_name}"), theme_name),
                        is_on,
                        tokens,
                        drawn,
                    )
                    .on_click(context.listener(
                        move |shell, _, window, shell_context| {
                            shell.change_setting(Change::Theme(theme), window, shell_context);
                        },
                    ));
                    parts::choice(chosen, (index, themes.len()))
                },
            ))
            .into_any_element(),
        Control::Position(chosen) => diagram(&name, *chosen, tokens, context).into_any_element(),
        Control::Swatches(drawn, accents) => div()
            .flex()
            .flex_none()
            .gap(px(tokens::FACT_INSET))
            .children(accents.iter().zip(0_u64..).enumerate().map(
                |(index, (&(accent, is_on), place))| {
                    let accent_name = wording::accent(accent);
                    let mode = *drawn;
                    let chosen = card(
                        ElementId::NamedInteger(format!("swatch {order}").into(), place),
                        (format!("{name} {accent_name}"), accent_name),
                        is_on,
                        tokens,
                        preview(
                            &format!("{name} {accent_name}"),
                            Tokens::of(mode, accent),
                            PREVIEW_WIDTH,
                        ),
                    )
                    .on_click(context.listener(
                        move |shell, _, window, shell_context| {
                            shell.change_setting(
                                Change::Colorway(mode, accent),
                                window,
                                shell_context,
                            );
                        },
                    ));
                    parts::choice(chosen, (index, accents.len()))
                },
            ))
            .into_any_element(),
        Control::Switch(is_on, change) => {
            let chosen = change.clone();
            switch(
                ElementId::NamedInteger("switch".into(), order),
                &name,
                *is_on,
                (tokens, shown.icon_side),
            )
            .on_click(context.listener(move |shell, _, window, shell_context| {
                shell.change_setting(chosen.clone(), window, shell_context);
            }))
            .into_any_element()
        }
        Control::Choose(text, change) => {
            let chosen = change.clone();
            parts::named_button(
                ElementId::NamedInteger("setting-choose".into(), order),
                name,
                text.clone().into(),
                tokens,
            )
            .on_click(context.listener(move |shell, _, window, shell_context| {
                shell.change_setting(chosen.clone(), window, shell_context);
            }))
            .into_any_element()
        }
        Control::Button(text, change) => {
            let chosen = change.clone();
            parts::named_button(
                ElementId::NamedInteger("setting-button".into(), order),
                name,
                (*text).into(),
                tokens,
            )
            .on_click(context.listener(move |shell, _, window, shell_context| {
                shell.change_setting(chosen.clone(), window, shell_context);
            }))
            .into_any_element()
        }
        Control::LineTarget => div()
            .debug_selector(|| format!("Field {}", wording::LINE_TARGET))
            .flex_none()
            .w(px(FIELD_WIDTH))
            .border_1()
            .border_color(tokens.rule)
            .child(
                Input::new(shown.line_target)
                    .aria_label(wording::LINE_TARGET)
                    .appearance(false),
            )
            .into_any_element(),
        Control::Value(text) => value(&name, text, tokens).into_any_element(),
        Control::Shortcut(listed) => shortcut(listed, (order, shown), tokens, context),
        Control::License(text) => div()
            .id(ElementId::NamedInteger("license".into(), order))
            .debug_selector(|| format!("License {name}"))
            .flex_none()
            .w(px(LICENSE_WIDTH))
            .h(px(LICENSE_HEIGHT))
            .overflow_y_scroll()
            .p(px(tokens::GAP))
            .border_1()
            .border_color(tokens.rule)
            .font_family(tokens.mono)
            .text_size(px(tokens::COUNT_SIZE))
            .text_color(tokens.muted)
            .child(*text)
            .into_any_element(),
        Control::Rule(rule) => {
            let (id, target, is_on) = (rule.id, rule.target.clone(), rule.is_on);
            let change = if is_on {
                Change::RuleOff(id)
            } else {
                Change::RuleOn(target)
            };
            div()
                .flex()
                .flex_none()
                .items_center()
                .gap(px(tokens::GAP))
                .child(
                    switch(
                        ElementId::NamedInteger("rule".into(), id.0),
                        &name,
                        is_on,
                        (tokens, shown.icon_side),
                    )
                    .on_click(context.listener(
                        move |shell, _, window, shell_context| {
                            shell.change_setting(change.clone(), window, shell_context);
                        },
                    )),
                )
                .child(
                    parts::named_button(
                        ElementId::NamedInteger("remove-rule".into(), id.0),
                        format!("{} {name}", wording::DELETE_RULE).into(),
                        wording::DELETE_RULE.into(),
                        tokens,
                    )
                    .on_click(context.listener(
                        move |shell, _, window, shell_context| {
                            shell.change_setting(Change::RemoveRule(id), window, shell_context);
                        },
                    )),
                )
                .into_any_element()
        }
    }
}

fn diagram(name: &str, chosen: Position, tokens: Tokens, context: &Context<'_, Shell>) -> Div {
    let rows = Position::VARIANTS.chunks(DIAGRAM_COLUMNS).map(|row| {
        div()
            .flex()
            .justify_between()
            .children(row.iter().map(|&position| {
                let label = wording::position(position);
                let selector = format!("{name} {label}");
                let is_on = position == chosen;
                div()
                    .id(ElementId::Name(selector.clone().into()))
                    .debug_selector(|| selector)
                    .role(Role::RadioButton)
                    .aria_label(format!("{name}: {label}"))
                    .aria_selected(is_on)
                    .tab_index(0)
                    .flex_none()
                    .w(px(DIAGRAM_NOTICE_WIDTH))
                    .h(px(PREVIEW_BAR))
                    .border_1()
                    .border_color(if is_on { tokens.accent } else { tokens.rule })
                    .when(is_on, |notice| notice.bg(tokens.accent))
                    .cursor_pointer()
                    .hover(move |style| style.border_color(tokens.text))
                    .focus_visible(move |style| tokens.focus_ring(style))
                    .on_click(context.listener(move |shell, _, window, shell_context| {
                        shell.change_setting(Change::Position(position), window, shell_context);
                    }))
            }))
    });
    div()
        .flex()
        .flex_col()
        .flex_none()
        .justify_between()
        .w(px(PREVIEW_WIDTH))
        .h(px(PREVIEW_HEIGHT))
        .p(px(PREVIEW_INSET))
        .border_1()
        .border_color(tokens.rule)
        .children(rows)
}

fn card(
    id: ElementId,
    (selector, label): (String, &'static str),
    is_on: bool,
    tokens: Tokens,
    drawn: impl IntoElement,
) -> Stateful<Div> {
    let label_selector = format!("Label {selector}");
    div()
        .id(id)
        .debug_selector(|| selector)
        .role(Role::RadioButton)
        .aria_label(label)
        .aria_selected(is_on)
        .tab_index(0)
        .flex()
        .flex_col()
        .flex_none()
        .gap(px(tokens::FACT_INSET))
        .p(px(tokens::FACT_INSET))
        .border_1()
        .border_color(if is_on { tokens.accent } else { tokens.rule })
        .cursor_pointer()
        .hover(move |style| style.border_color(tokens.muted))
        .focus_visible(move |style| tokens.focus_ring(style))
        .child(drawn)
        .child(
            div()
                .debug_selector(|| label_selector)
                .text_size(px(TEXT_SIZE))
                .text_color(if is_on { tokens.text } else { tokens.muted })
                .child(label),
        )
}

fn preview(name: &str, look: Tokens, width: f32) -> Div {
    let sidebar = width * PREVIEW_SIDEBAR_SHARE;
    let content = width - sidebar - 2.0 * PREVIEW_INSET;
    let line = |color, share: f32| {
        div()
            .flex_none()
            .w(px(content * share))
            .h(px(PREVIEW_LINE))
            .bg(color)
    };
    let solid = format!("{name} solid");
    let accent = format!("{name} accent");
    div()
        .flex()
        .flex_col()
        .flex_none()
        .w(px(width))
        .h(px(PREVIEW_HEIGHT))
        .overflow_hidden()
        .bg(look.background)
        .child(
            div()
                .flex()
                .flex_none()
                .items_center()
                .justify_end()
                .h(px(PREVIEW_BAR))
                .px(px(PREVIEW_INSET))
                .bg(look.panel)
                .border_b_1()
                .border_color(look.rule)
                .child(
                    div()
                        .debug_selector(|| solid)
                        .w(px(PREVIEW_BUTTON))
                        .h(px(PREVIEW_LINE))
                        .bg(look.solid),
                ),
        )
        .child(
            div()
                .flex()
                .flex_1()
                .child(
                    div()
                        .flex_none()
                        .w(px(sidebar))
                        .h_full()
                        .p(px(PREVIEW_INSET))
                        .bg(look.panel)
                        .border_r_1()
                        .border_color(look.rule)
                        .child(div().h(px(PREVIEW_LINE)).bg(look.selected)),
                )
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .flex_1()
                        .gap(px(PREVIEW_INSET))
                        .p(px(PREVIEW_INSET))
                        .child(line(look.text, 0.7))
                        .child(line(look.accent, 0.45).debug_selector(|| accent))
                        .child(line(look.muted, 0.6))
                        .child(line(look.faint, 0.5)),
                ),
        )
}

fn shortcut(
    listed: &Listed,
    (order, shown): (u64, &Shown<'_>),
    tokens: Tokens,
    context: &Context<'_, Shell>,
) -> AnyElement {
    let keys = listed.keys;
    let name = &listed.name;
    let is_recording = shown.spot.recording == Some(keys);
    let held = if is_recording {
        div()
            .debug_selector(|| format!("Recording {name}"))
            .key_context(RECORDING_CONTEXT)
            .track_focus(shown.recorder)
            .flex_none()
            .px(px(tokens::GAP))
            .border_1()
            .border_color(tokens.solid)
            .text_color(tokens.text)
            .child(wording::PRESS_SHORTCUT)
    } else {
        let written = listed
            .written
            .clone()
            .unwrap_or_else(|| wording::NO_SHORTCUT.to_owned());
        value(&SharedString::from(name.clone()), &written, tokens)
    };
    div()
        .flex()
        .flex_none()
        .items_center()
        .gap(px(tokens::GAP))
        .child(held)
        .child(
            parts::named_button(
                ElementId::NamedInteger("record-shortcut".into(), order),
                format!("{} {name}", wording::RECORD).into(),
                wording::RECORD.into(),
                tokens,
            )
            .on_click(context.listener(move |shell, _, window, shell_context| {
                shell.change_setting(Change::Record(keys), window, shell_context);
            })),
        )
        .when(listed.written.is_some(), |removable| {
            removable.child(
                parts::named_button(
                    ElementId::NamedInteger("remove-shortcut".into(), order),
                    format!("{} {name}", wording::REMOVE).into(),
                    wording::REMOVE.into(),
                    tokens,
                )
                .on_click(context.listener(
                    move |shell, _, window, shell_context| {
                        let removed = Change::Shortcut(keys, Some(Choice::Removed));
                        shell.change_setting(removed, window, shell_context);
                    },
                )),
            )
        })
        .into_any_element()
}

fn value(name: &SharedString, text: &str, tokens: Tokens) -> Div {
    let selector = format!("{name} {text}");
    div()
        .debug_selector(|| selector)
        .flex_none()
        .text_color(tokens.muted)
        .child(text.to_owned())
}

fn switch(
    id: ElementId,
    name: &SharedString,
    is_on: bool,
    (tokens, icon_side): (Tokens, f32),
) -> Stateful<Div> {
    let state = wording::switch(is_on);
    let selector = format!("{name} {state}");
    let mark = format!("Mark {name} {state}");
    let drawn = div()
        .id(id)
        .debug_selector(|| selector)
        .role(Role::Switch)
        .aria_label(name.clone())
        .aria_toggled(if is_on { Toggled::True } else { Toggled::False })
        .tab_index(0)
        .flex()
        .flex_none()
        .items_center()
        .justify_end()
        .gap(px(tokens::GAP))
        .w(px(tokens::SWITCH_WIDTH))
        .h(px(tokens::ITEM_HEIGHT))
        .cursor_pointer()
        .text_color(if is_on { tokens.text } else { tokens.muted })
        .hover(move |style| style.text_color(tokens.text))
        .child(state)
        .child(
            div().debug_selector(|| mark).child(
                (if is_on {
                    Icon::Checked
                } else {
                    Icon::Unchecked
                })
                .draw(if is_on { tokens.accent } else { tokens.faint }, icon_side),
            ),
        );
    parts::ringed(drawn, tokens)
}
