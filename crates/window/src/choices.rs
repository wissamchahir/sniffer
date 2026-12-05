use crate::details::Section;
use crate::peers::Column;
use crate::sidebar::Group;
use crate::table;
use crate::tokens::{self, Accent, Appearance};
use gpui::Anchor;
#[cfg(not(test))]
use sniffer_engine::effects;
use sniffer_engine::effects::{Motion, TextScale, TextScaleWatch};
use sniffer_engine::formats;
use sniffer_engine::setting::WindowWord;
use sniffer_engine::storage::SettingValue;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use strum::VariantArray;

#[cfg(test)]
mod tests;

const CLOSED: &str = "closed";
const HIDDEN: &str = "hidden";
const OPEN: &str = "open";
const NARROWEST: f32 = 48.0;
const WIDEST: f32 = 600.0;
const SHOWN: &str = "shown";
const TEXT_SIZE: &str = "text-size";
const THIN: &str = "thin";
const SHIPPED: &str = "shipped";
const HEX: u32 = 16;
const ICONS: &str = "icons";
const SIDEBAR_WIDTH: &str = "sidebar-width";
const SYSTEM: &str = "system";

pub(crate) trait Choice: Copy + PartialEq + Default + VariantArray + 'static {
    const NAME: &'static str;

    fn word(self) -> &'static str;

    fn read(saved: &BTreeMap<WindowWord, WindowWord>) -> Self {
        Self::read_as(saved, Self::NAME).unwrap_or_default()
    }

    fn read_as(saved: &BTreeMap<WindowWord, WindowWord>, wanted: &str) -> Option<Self> {
        let (_, value) = saved.iter().find(|(name, _)| name.text() == wanted)?;
        Self::VARIANTS
            .iter()
            .copied()
            .find(|choice| choice.word() == value.text())
    }

    fn saved(self) -> Option<SettingValue> {
        Some(SettingValue::Window {
            name: WindowWord::parse(Self::NAME)?,
            value: WindowWord::parse(self.word())?,
        })
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, VariantArray)]
pub(crate) enum Theme {
    #[default]
    System,
    Light,
    Dark,
}

impl Theme {
    pub(crate) fn appearance(self, system: Appearance) -> Appearance {
        match self {
            Self::System => system,
            Self::Light => Appearance::Light,
            Self::Dark => Appearance::Dark,
        }
    }
}

impl Choice for Theme {
    const NAME: &'static str = "theme";

    fn word(self) -> &'static str {
        match self {
            Self::System => SYSTEM,
            Self::Light => "light",
            Self::Dark => "dark",
        }
    }
}

impl Choice for Accent {
    const NAME: &'static str = "accent";

    fn word(self) -> &'static str {
        match self {
            Self::Ultramarine => "ultramarine",
            Self::Ember => "ember",
            Self::Acid => "acid",
            Self::Marble => "marble",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Colorways {
    light: Accent,
    dark: Accent,
}

impl Colorways {
    fn read(saved: &BTreeMap<WindowWord, WindowWord>) -> Self {
        let both = Accent::read(saved);
        Self {
            light: Accent::read_as(saved, &colorway_name(Appearance::Light)).unwrap_or(both),
            dark: Accent::read_as(saved, &colorway_name(Appearance::Dark)).unwrap_or(both),
        }
    }

    pub(crate) fn of(self, appearance: Appearance) -> Accent {
        match appearance {
            Appearance::Light => self.light,
            Appearance::Dark => self.dark,
        }
    }

    pub(crate) fn set(&mut self, appearance: Appearance, accent: Accent) {
        match appearance {
            Appearance::Light => self.light = accent,
            Appearance::Dark => self.dark = accent,
        }
    }

    pub(crate) fn saved(self, appearance: Appearance) -> Option<SettingValue> {
        Some(SettingValue::Window {
            name: WindowWord::parse(&colorway_name(appearance))?,
            value: WindowWord::parse(self.of(appearance).word())?,
        })
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, VariantArray)]
pub(crate) enum Rows {
    #[default]
    Compact,
    Comfortable,
}

impl Rows {
    pub(crate) fn height(self) -> f32 {
        match self {
            Self::Compact => 28.0,
            Self::Comfortable => 34.0,
        }
    }
}

impl Choice for Rows {
    const NAME: &'static str = "rows";

    fn word(self) -> &'static str {
        match self {
            Self::Compact => "compact",
            Self::Comfortable => "comfortable",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TextSize(u8);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Resize {
    Increase,
    Decrease,
    Reset,
}

impl Default for TextSize {
    fn default() -> Self {
        Self(tokens::TABLE_TEXT)
    }
}

impl TextSize {
    fn read(saved: &BTreeMap<WindowWord, WindowWord>) -> Self {
        saved
            .iter()
            .find(|(name, _)| name.text() == TEXT_SIZE)
            .and_then(|(_, value)| value.text().parse::<u8>().ok())
            .map_or_else(Self::default, |size| Self::within(i64::from(size)))
    }

    pub(crate) fn typed(text: &str) -> Option<Self> {
        text.trim().parse::<i64>().ok().map(Self::within)
    }

    pub(crate) fn stepped(self, steps: i64) -> Self {
        Self::within(i64::from(self.0).saturating_add(steps))
    }

    fn within(size: i64) -> Self {
        let bounded = size.clamp(
            i64::from(tokens::SMALLEST_TABLE_TEXT),
            i64::from(tokens::LARGEST_TABLE_TEXT),
        );
        u8::try_from(bounded).map_or_else(|_| Self::default(), Self)
    }

    pub(crate) fn number(self) -> u8 {
        self.0
    }

    pub(crate) fn after(self, resize: Resize) -> Self {
        match resize {
            Resize::Increase => self.stepped(1),
            Resize::Decrease => self.stepped(-1),
            Resize::Reset => Self::default(),
        }
    }

    pub(crate) fn sized(self, size: f32) -> f32 {
        size * f32::from(self.0) / f32::from(tokens::TABLE_TEXT)
    }

    pub(crate) fn saved(self) -> Option<SettingValue> {
        Some(SettingValue::Window {
            name: WindowWord::parse(TEXT_SIZE)?,
            value: WindowWord::parse(&self.0.to_string())?,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, VariantArray)]
pub(crate) enum FontRole {
    Interface,
    Figures,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Fonts {
    interface: Option<String>,
    figures: Option<String>,
}

impl Fonts {
    fn read(saved: &BTreeMap<WindowWord, WindowWord>) -> Self {
        let named = |role: FontRole| {
            let wanted = font_name(role);
            let (_, value) = saved.iter().find(|(name, _)| name.text() == wanted)?;
            unhex(value.text())
        };
        Self {
            interface: named(FontRole::Interface),
            figures: named(FontRole::Figures),
        }
    }

    pub(crate) fn of(&self, role: FontRole) -> Option<&str> {
        match role {
            FontRole::Interface => self.interface.as_deref(),
            FontRole::Figures => self.figures.as_deref(),
        }
    }

    pub(crate) fn set(&mut self, role: FontRole, family: Option<String>) {
        match role {
            FontRole::Interface => self.interface = family,
            FontRole::Figures => self.figures = family,
        }
    }

    pub(crate) fn saved(&self, role: FontRole) -> Option<SettingValue> {
        let value = self.of(role).map_or_else(|| SHIPPED.to_owned(), hex);
        Some(SettingValue::Window {
            name: WindowWord::parse(&font_name(role))?,
            value: WindowWord::parse(&value)?,
        })
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, VariantArray)]
pub(crate) enum WheelText {
    #[default]
    On,
    Off,
}

impl WheelText {
    pub(crate) fn other(self) -> Self {
        match self {
            Self::On => Self::Off,
            Self::Off => Self::On,
        }
    }
}

impl Choice for WheelText {
    const NAME: &'static str = "wheel-text-size";

    fn word(self) -> &'static str {
        match self {
            Self::On => "on",
            Self::Off => "off",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, VariantArray)]
pub(crate) enum Animation {
    Snappy,
    #[default]
    Natural,
    Off,
}

impl Animation {
    pub(crate) fn under(self, system: Motion) -> Self {
        match system {
            Motion::Animated => self,
            Motion::Reduced => Self::Off,
        }
    }
}

impl Choice for Animation {
    const NAME: &'static str = "animation";

    fn word(self) -> &'static str {
        match self {
            Self::Snappy => "snappy",
            Self::Natural => "natural",
            Self::Off => "off",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, VariantArray)]
pub(crate) enum Bar {
    #[default]
    Always,
    OnHover,
    Hidden,
}

impl Choice for Bar {
    const NAME: &'static str = "title-bar";

    fn word(self) -> &'static str {
        match self {
            Self::Always => "always",
            Self::OnHover => "hover",
            Self::Hidden => HIDDEN,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, VariantArray)]
pub(crate) enum Position {
    TopLeft,
    TopCenter,
    TopRight,
    BottomLeft,
    BottomCenter,
    #[default]
    BottomRight,
}

impl Position {
    pub(crate) fn anchor(self) -> Anchor {
        match self {
            Self::TopLeft => Anchor::TopLeft,
            Self::TopCenter => Anchor::TopCenter,
            Self::TopRight => Anchor::TopRight,
            Self::BottomLeft => Anchor::BottomLeft,
            Self::BottomCenter => Anchor::BottomCenter,
            Self::BottomRight => Anchor::BottomRight,
        }
    }
}

impl Choice for Position {
    const NAME: &'static str = "notices";

    fn word(self) -> &'static str {
        match self {
            Self::TopLeft => "top-left",
            Self::TopCenter => "top-center",
            Self::TopRight => "top-right",
            Self::BottomLeft => "bottom-left",
            Self::BottomCenter => "bottom-center",
            Self::BottomRight => "bottom-right",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, VariantArray)]
pub(crate) enum Rules {
    #[default]
    Thin,
    Stronger,
}

impl Rules {
    pub(crate) fn other(self) -> Self {
        match self {
            Self::Thin => Self::Stronger,
            Self::Stronger => Self::Thin,
        }
    }
}

impl Choice for Rules {
    const NAME: &'static str = "rules";

    fn word(self) -> &'static str {
        match self {
            Self::Thin => THIN,
            Self::Stronger => "stronger",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, VariantArray)]
pub(crate) enum Scrollbars {
    #[default]
    Thin,
    Wider,
}

impl Scrollbars {
    pub(crate) fn other(self) -> Self {
        match self {
            Self::Thin => Self::Wider,
            Self::Wider => Self::Thin,
        }
    }

    pub(crate) fn thumb(self) -> f32 {
        match self {
            Self::Thin => 5.0,
            Self::Wider => 10.0,
        }
    }

    pub(crate) fn track(self) -> f32 {
        match self {
            Self::Thin => 12.0,
            Self::Wider => 18.0,
        }
    }
}

impl Choice for Scrollbars {
    const NAME: &'static str = "scrollbars";

    fn word(self) -> &'static str {
        match self {
            Self::Thin => THIN,
            Self::Wider => "wider",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, VariantArray)]
pub(crate) enum Sidebar {
    #[default]
    Shown,
    Hidden,
}

impl Sidebar {
    pub(crate) fn other(self) -> Self {
        match self {
            Self::Shown => Self::Hidden,
            Self::Hidden => Self::Shown,
        }
    }
}

impl Choice for Sidebar {
    const NAME: &'static str = "sidebar";

    fn word(self) -> &'static str {
        match self {
            Self::Shown => SHOWN,
            Self::Hidden => HIDDEN,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, VariantArray)]
pub(crate) enum SidebarSide {
    #[default]
    Left,
    Right,
}

impl Choice for SidebarSide {
    const NAME: &'static str = "sidebar-side";

    fn word(self) -> &'static str {
        match self {
            Self::Left => "left",
            Self::Right => "right",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, VariantArray)]
pub(crate) enum SidebarSize {
    #[default]
    Small,
    Medium,
    Large,
}

impl SidebarSize {
    fn following(system: TextScale) -> Self {
        let wanted = system.scaled(u16::from(Self::Small.points()));
        Self::VARIANTS
            .iter()
            .copied()
            .min_by_key(|size| u16::from(size.points()).abs_diff(wanted))
            .unwrap_or_default()
    }

    pub(crate) fn points(self) -> u8 {
        match self {
            Self::Small => 13,
            Self::Medium => 14,
            Self::Large => 15,
        }
    }

    pub(crate) fn factor(self) -> f32 {
        f32::from(self.points()) / f32::from(Self::Small.points())
    }

    pub(crate) fn sized(self, size: f32) -> f32 {
        (size * self.factor()).round()
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum SidebarText {
    #[default]
    System,
    Picked(SidebarSize),
}

impl SidebarText {
    pub(crate) fn size(self, system: TextScale) -> SidebarSize {
        match self {
            Self::System => SidebarSize::following(system),
            Self::Picked(size) => size,
        }
    }
}

impl VariantArray for SidebarText {
    const VARIANTS: &'static [Self] = &[
        Self::System,
        Self::Picked(SidebarSize::Small),
        Self::Picked(SidebarSize::Medium),
        Self::Picked(SidebarSize::Large),
    ];
}

impl Choice for SidebarText {
    const NAME: &'static str = "sidebar-text-size";

    fn word(self) -> &'static str {
        match self {
            Self::System => SYSTEM,
            Self::Picked(SidebarSize::Small) => "13",
            Self::Picked(SidebarSize::Medium) => "14",
            Self::Picked(SidebarSize::Large) => "15",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SidebarWidth {
    Icons,
    Names(u16),
}

impl Default for SidebarWidth {
    fn default() -> Self {
        Self::Names(sidebar_pixels(tokens::SIDEBAR_WIDTH))
    }
}

impl SidebarWidth {
    fn read(saved: &BTreeMap<WindowWord, WindowWord>) -> Self {
        let Some((_, value)) = saved.iter().find(|(name, _)| name.text() == SIDEBAR_WIDTH) else {
            return Self::default();
        };
        if value.text() == ICONS {
            return Self::Icons;
        }
        value.text().parse::<u16>().map_or_else(
            |_| Self::default(),
            |width| Self::dragged_to(f32::from(width)),
        )
    }

    pub(crate) fn dragged_to(pixels: f32) -> Self {
        if pixels < f32::midpoint(tokens::SIDEBAR_ICONS_WIDTH, tokens::SIDEBAR_NARROWEST) {
            Self::Icons
        } else {
            Self::Names(sidebar_pixels(pixels))
        }
    }

    pub(crate) fn pixels(self, text: SidebarSize) -> f32 {
        match self {
            Self::Icons => text.sized(tokens::SIDEBAR_ICONS_WIDTH),
            Self::Names(width) => f32::from(width),
        }
    }

    pub(crate) fn saved(self) -> Option<SettingValue> {
        let value = match self {
            Self::Icons => ICONS.to_owned(),
            Self::Names(width) => width.to_string(),
        };
        Some(SettingValue::Window {
            name: WindowWord::parse(SIDEBAR_WIDTH)?,
            value: WindowWord::parse(&value)?,
        })
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, VariantArray)]
pub(crate) enum Details {
    #[default]
    Right,
    Below,
}

impl Details {
    pub(crate) fn other(self) -> Self {
        match self {
            Self::Right => Self::Below,
            Self::Below => Self::Right,
        }
    }
}

impl Choice for Details {
    const NAME: &'static str = "details";

    fn word(self) -> &'static str {
        match self {
            Self::Right => "right",
            Self::Below => "below",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, VariantArray)]
pub(crate) enum Charts {
    #[default]
    Shown,
    Hidden,
}

impl Charts {
    pub(crate) fn other(self) -> Self {
        match self {
            Self::Shown => Self::Hidden,
            Self::Hidden => Self::Shown,
        }
    }
}

impl Choice for Charts {
    const NAME: &'static str = "charts";

    fn word(self) -> &'static str {
        match self {
            Self::Shown => SHOWN,
            Self::Hidden => HIDDEN,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, VariantArray)]
pub(crate) enum SourceLines {
    #[default]
    Hidden,
    Shown,
}

impl SourceLines {
    pub(crate) fn other(self) -> Self {
        match self {
            Self::Hidden => Self::Shown,
            Self::Shown => Self::Hidden,
        }
    }
}

impl Choice for SourceLines {
    const NAME: &'static str = "sources";

    fn word(self) -> &'static str {
        match self {
            Self::Hidden => HIDDEN,
            Self::Shown => SHOWN,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, VariantArray)]
pub(crate) enum Addresses {
    #[default]
    Shown,
    Hidden,
}

impl Addresses {
    pub(crate) fn other(self) -> Self {
        match self {
            Self::Shown => Self::Hidden,
            Self::Hidden => Self::Shown,
        }
    }

    pub(crate) const fn shared(self) -> formats::Addresses {
        match self {
            Self::Shown => formats::Addresses::Shown,
            Self::Hidden => formats::Addresses::Hidden,
        }
    }

    pub(crate) const fn of(shared: formats::Addresses) -> Self {
        match shared {
            formats::Addresses::Shown => Self::Shown,
            formats::Addresses::Hidden => Self::Hidden,
        }
    }
}

impl Choice for Addresses {
    const NAME: &'static str = "addresses";

    fn word(self) -> &'static str {
        match self {
            Self::Shown => SHOWN,
            Self::Hidden => HIDDEN,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, VariantArray)]
pub(crate) enum OwnAddresses {
    #[default]
    Shown,
    Hidden,
}

impl OwnAddresses {
    pub(crate) fn other(self) -> Self {
        match self {
            Self::Shown => Self::Hidden,
            Self::Hidden => Self::Shown,
        }
    }

    pub(crate) const fn shared(self) -> formats::Addresses {
        match self {
            Self::Shown => formats::Addresses::Shown,
            Self::Hidden => formats::Addresses::Hidden,
        }
    }

    pub(crate) const fn of(shared: formats::Addresses) -> Self {
        match shared {
            formats::Addresses::Shown => Self::Shown,
            formats::Addresses::Hidden => Self::Hidden,
        }
    }
}

impl Choice for OwnAddresses {
    const NAME: &'static str = "own-addresses";

    fn word(self) -> &'static str {
        match self {
            Self::Shown => SHOWN,
            Self::Hidden => HIDDEN,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, VariantArray)]
pub(crate) enum Reopen {
    #[default]
    InPlace,
    Centered,
}

impl Reopen {
    pub(crate) fn other(self) -> Self {
        match self {
            Self::InPlace => Self::Centered,
            Self::Centered => Self::InPlace,
        }
    }
}

impl Choice for Reopen {
    const NAME: &'static str = "reopen";

    fn word(self) -> &'static str {
        match self {
            Self::InPlace => "in-place",
            Self::Centered => "centered",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, VariantArray)]
pub(crate) enum FirstRun {
    #[default]
    Unseen,
    Seen,
}

impl Choice for FirstRun {
    const NAME: &'static str = "first-run";

    fn word(self) -> &'static str {
        match self {
            Self::Unseen => "unseen",
            Self::Seen => "seen",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, VariantArray)]
pub(crate) enum Developer {
    #[default]
    Off,
    On,
}

impl Developer {
    pub(crate) fn other(self) -> Self {
        match self {
            Self::Off => Self::On,
            Self::On => Self::Off,
        }
    }
}

impl Choice for Developer {
    const NAME: &'static str = "developer";

    fn word(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::On => "on",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Choices {
    pub(crate) theme: Theme,
    pub(crate) colorways: Colorways,
    pub(crate) fonts: Fonts,
    pub(crate) rows: Rows,
    pub(crate) text: TextSize,
    pub(crate) wheel: WheelText,
    pub(crate) animation: Animation,
    pub(crate) bar: Bar,
    pub(crate) notices: Position,
    pub(crate) rules: Rules,
    pub(crate) scrollbars: Scrollbars,
    pub(crate) sidebar: Sidebar,
    pub(crate) sidebar_width: SidebarWidth,
    pub(crate) sidebar_side: SidebarSide,
    pub(crate) sidebar_text: SidebarText,
    pub(crate) details: Details,
    pub(crate) charts: Charts,
    pub(crate) sources: SourceLines,
    pub(crate) addresses: Addresses,
    pub(crate) own_addresses: OwnAddresses,
    pub(crate) developer: Developer,
    pub(crate) reopen: Reopen,
    pub(crate) first_run: FirstRun,
    pub(crate) hidden: BTreeSet<Column>,
    pub(crate) closed: BTreeSet<Section>,
    pub(crate) folded: BTreeSet<Group>,
    pub(crate) widths: Widths,
    pub(crate) order: Order,
}

impl Choices {
    pub(crate) fn own(&self) -> Addresses {
        match (self.addresses, self.own_addresses) {
            (Addresses::Hidden, OwnAddresses::Hidden) => Addresses::Hidden,
            (Addresses::Shown, _) | (_, OwnAddresses::Shown) => Addresses::Shown,
        }
    }

    pub(crate) fn read(saved: &BTreeMap<WindowWord, WindowWord>) -> Self {
        let hidden = Column::VARIANTS
            .iter()
            .copied()
            .filter(|column| {
                saved
                    .iter()
                    .find(|(name, _)| name.text() == column_name(*column))
                    .map_or_else(
                        || column.is_hidden_at_first(),
                        |(_, value)| value.text() == HIDDEN,
                    )
            })
            .collect();
        Self {
            theme: Theme::read(saved),
            colorways: Colorways::read(saved),
            fonts: Fonts::read(saved),
            rows: Rows::read(saved),
            text: TextSize::read(saved),
            wheel: WheelText::read(saved),
            animation: Animation::read(saved),
            bar: Bar::read(saved),
            notices: Position::read(saved),
            rules: Rules::read(saved),
            scrollbars: Scrollbars::read(saved),
            sidebar: Sidebar::read(saved),
            sidebar_width: SidebarWidth::read(saved),
            sidebar_side: SidebarSide::read(saved),
            sidebar_text: SidebarText::read(saved),
            details: Details::read(saved),
            charts: Charts::read(saved),
            sources: SourceLines::read(saved),
            addresses: Addresses::read(saved),
            own_addresses: OwnAddresses::read(saved),
            developer: Developer::read(saved),
            reopen: Reopen::read(saved),
            first_run: FirstRun::read(saved),
            hidden,
            closed: Section::VARIANTS
                .iter()
                .copied()
                .filter(|section| {
                    saved.iter().any(|(name, value)| {
                        name.text() == section_name(*section) && value.text() == CLOSED
                    })
                })
                .collect(),
            folded: Group::VARIANTS
                .iter()
                .copied()
                .filter(|group| {
                    saved.iter().any(|(name, value)| {
                        name.text() == group_name(*group) && value.text() == CLOSED
                    })
                })
                .collect(),
            widths: Widths::read(saved),
            order: Order::read(saved),
        }
    }
}

impl Default for Choices {
    fn default() -> Self {
        Self::read(&BTreeMap::new())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Order(Vec<Column>);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Toward {
    Start,
    End,
}

impl Default for Order {
    fn default() -> Self {
        Self(Column::VARIANTS.to_vec())
    }
}

impl Order {
    fn read(saved: &BTreeMap<WindowWord, WindowWord>) -> Self {
        let place = |column: Column| {
            let name = place_name(column);
            let (_, value) = saved.iter().find(|(found, _)| found.text() == name)?;
            value.text().parse::<usize>().ok()
        };
        let mut columns: Vec<(usize, usize, Column)> = Column::VARIANTS
            .iter()
            .copied()
            .enumerate()
            .map(|(first, column)| (place(column).unwrap_or(first), first, column))
            .collect();
        columns.sort_unstable();
        Self(columns.into_iter().map(|(_, _, column)| column).collect())
    }

    pub(crate) fn columns(&self) -> &[Column] {
        &self.0
    }

    pub(crate) fn nudge(&mut self, column: Column, toward: Toward) {
        let Some(from) = self.0.iter().position(|found| *found == column) else {
            return;
        };
        let to = match toward {
            Toward::Start => from.checked_sub(1),
            Toward::End => from.checked_add(1).filter(|&next| next < self.0.len()),
        };
        if let Some(neighbour) = to {
            self.0.swap(from, neighbour);
        }
    }

    pub(crate) fn put(&mut self, column: Column, onto: Column) {
        let place = |wanted: Column| self.0.iter().position(|found| *found == wanted);
        if let (Some(from), Some(to)) = (place(column), place(onto)) {
            let moved = self.0.remove(from);
            self.0.insert(to, moved);
        }
    }

    pub(crate) fn saved(&self) -> Vec<SettingValue> {
        self.0
            .iter()
            .enumerate()
            .filter_map(|(place, &column)| {
                Some(SettingValue::Window {
                    name: WindowWord::parse(&place_name(column))?,
                    value: WindowWord::parse(&place.to_string())?,
                })
            })
            .collect()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Widths(BTreeMap<Column, u16>);

impl Widths {
    fn read(saved: &BTreeMap<WindowWord, WindowWord>) -> Self {
        Self(
            Column::VARIANTS
                .iter()
                .filter_map(|&column| {
                    let name = width_name(column);
                    let (_, value) = saved.iter().find(|(found, _)| found.text() == name)?;
                    let width = value.text().parse::<u16>().ok()?;
                    Some((column, whole(f32::from(width))))
                })
                .collect(),
        )
    }

    pub(crate) fn of(&self, column: Column, room: f32, text: TextSize) -> f32 {
        self.0.get(&column).map_or_else(
            || {
                let width = table::width(column, room);
                if column == Column::Traffic {
                    width
                } else {
                    text.sized(width)
                }
            },
            |&width| f32::from(width),
        )
    }

    pub(crate) fn set(&mut self, column: Column, width: f32) {
        self.0.insert(column, whole(width));
    }

    pub(crate) fn saved(&self, column: Column) -> Option<SettingValue> {
        let width = self.0.get(&column)?;
        Some(SettingValue::Window {
            name: WindowWord::parse(&width_name(column))?,
            value: WindowWord::parse(&width.to_string())?,
        })
    }
}

#[expect(
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "the width is clamped to 48 through 600 pixels first, which a u16 holds exactly"
)]
fn whole(width: f32) -> u16 {
    width.clamp(NARROWEST, WIDEST).round() as u16
}

#[expect(
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "the width is clamped to the sidebar's narrowest and widest first, which a u16 holds exactly"
)]
fn sidebar_pixels(width: f32) -> u16 {
    width
        .clamp(tokens::SIDEBAR_NARROWEST, tokens::SIDEBAR_WIDEST)
        .round() as u16
}

/// The system's animation setting, or `known` when the system doesn't say.
#[cfg(not(test))]
pub(crate) fn system_motion(known: Motion) -> Motion {
    effects::motion().unwrap_or(known)
}

/// Tests keep `known`, so the machine's own animation setting can't move them.
#[cfg(test)]
pub(crate) const fn system_motion(known: Motion) -> Motion {
    known
}

#[cfg(all(windows, not(test)))]
pub(crate) fn system_text() -> (TextScale, Option<TextScaleWatch>) {
    (
        effects::text_scale().unwrap_or(TextScale::NORMAL),
        TextScaleWatch::start().ok(),
    )
}

#[cfg(any(not(windows), test))]
pub(crate) fn system_text() -> (TextScale, Option<TextScaleWatch>) {
    (TextScale::NORMAL, None)
}

fn colorway_name(appearance: Appearance) -> String {
    let mode = match appearance {
        Appearance::Light => "light",
        Appearance::Dark => "dark",
    };
    format!("colorway-{mode}")
}

fn font_name(role: FontRole) -> String {
    let word = match role {
        FontRole::Interface => "interface",
        FontRole::Figures => "figures",
    };
    format!("font-{word}")
}

pub(crate) fn hex(family: &str) -> String {
    family.bytes().fold(String::new(), |mut text, byte| {
        let _written = write!(text, "{byte:02x}");
        text
    })
}

pub(crate) fn unhex(text: &str) -> Option<String> {
    let bytes = text
        .as_bytes()
        .chunks(2)
        .map(|pair| {
            let digits = str::from_utf8(pair)
                .ok()
                .filter(|digits| digits.len() == 2)?;
            u8::from_str_radix(digits, HEX).ok()
        })
        .collect::<Option<Vec<u8>>>()?;
    String::from_utf8(bytes)
        .ok()
        .filter(|family| !family.is_empty())
}

fn width_name(column: Column) -> String {
    format!("column-width-{}", column.word())
}

pub(crate) fn hidden_at_first() -> BTreeSet<Column> {
    Column::VARIANTS
        .iter()
        .copied()
        .filter(|column| column.is_hidden_at_first())
        .collect()
}

pub(crate) fn column_saved(column: Column, is_hidden: bool) -> Option<SettingValue> {
    Some(SettingValue::Window {
        name: WindowWord::parse(&column_name(column))?,
        value: WindowWord::parse(if is_hidden { HIDDEN } else { SHOWN })?,
    })
}

fn column_name(column: Column) -> String {
    format!("column-{}", column.word())
}

fn place_name(column: Column) -> String {
    format!("column-place-{}", column.word())
}

pub(crate) fn section_saved(section: Section, is_closed: bool) -> Option<SettingValue> {
    Some(SettingValue::Window {
        name: WindowWord::parse(&section_name(section))?,
        value: WindowWord::parse(if is_closed { CLOSED } else { OPEN })?,
    })
}

fn section_name(section: Section) -> String {
    format!("details-group-{}", section.word())
}

pub(crate) fn group_saved(group: Group, is_folded: bool) -> Option<SettingValue> {
    Some(SettingValue::Window {
        name: WindowWord::parse(&group_name(group))?,
        value: WindowWord::parse(if is_folded { CLOSED } else { OPEN })?,
    })
}

fn group_name(group: Group) -> String {
    format!("sidebar-group-{}", group.word())
}
