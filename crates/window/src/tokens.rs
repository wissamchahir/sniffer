use crate::choices::FontRole;
use gpui::{
    Anchor, App, FontFeatures, Global, Hsla, Rgba, StyleRefinement, Styled as _, WindowAppearance,
    px,
};
use gpui_component::{Theme, ThemeMode};
use sniffer_engine::storage::ListColor;
use std::borrow::Cow;
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use strum::VariantArray;

#[cfg(test)]
mod tests;

pub(crate) const SANS: &str = "Inter";
pub(crate) const MONO: &str = "JetBrains Mono";
pub(crate) const TEXT_SIZE: f32 = 13.0;
pub(crate) const TABLE_TEXT: u8 = 13;
pub(crate) const SMALLEST_TABLE_TEXT: u8 = 10;
pub(crate) const LARGEST_TABLE_TEXT: u8 = 29;
pub(crate) const LINE_HEIGHT: f32 = 18.0;
pub(crate) const HEADING_SIZE: f32 = 12.0;
pub(crate) const FIGURES_SIZE: f32 = 12.0;
pub(crate) const COUNT_SIZE: f32 = 11.0;
pub(crate) const UNSEEN_MARK: f32 = 6.0;
pub(crate) const SOLID_HOVER_OPACITY: f32 = 0.9;
pub(crate) const BAR_HEIGHT: f32 = 44.0;
pub(crate) const BAR_STRIP_HEIGHT: f32 = GAP;
pub(crate) const GAP: f32 = 8.0;
pub(crate) const SMALLEST_WINDOW_WIDTH: f32 = 500.0;
pub(crate) const SMALLEST_WINDOW_HEIGHT: f32 = 500.0;
pub(crate) const LARGE_WINDOW: f32 = 1008.0;
pub(crate) const SMALL_WINDOW: f32 = 640.0;
pub(crate) const SIDEBAR_WIDTH: f32 = 224.0;
pub(crate) const SIDEBAR_NARROWEST: f32 = 160.0;
pub(crate) const SIDEBAR_WIDEST: f32 = 400.0;
pub(crate) const SIDEBAR_ICONS_WIDTH: f32 = ITEM_HEIGHT + 2.0 * GAP;
pub(crate) const SIDEBAR_EDGE: f32 = 6.0;
pub(crate) const SHORTEST_THUMB: f32 = 32.0;
pub(crate) const ITEM_HEIGHT: f32 = 28.0;
pub(crate) const SWITCH_WIDTH: f32 = 72.0;
pub(crate) const BUTTON_INSET: f32 = 10.0;
pub(crate) const MARK_GAP: f32 = 6.0;
pub(crate) const HEADING_HEIGHT: f32 = 26.0;
pub(crate) const HEADING_INSET: f32 = 16.0;
pub(crate) const HEADER_HEIGHT: f32 = 40.0;
pub(crate) const HEADER_INSET: f32 = 12.0;
pub(crate) const EMPTY_TITLE_SIZE: f32 = 18.0;
pub(crate) const EMPTY_TITLE_LINE_HEIGHT: f32 = 24.0;
pub(crate) const EMPTY_INSET: f32 = 24.0;
pub(crate) const EMPTY_GAP: f32 = 16.0;
pub(crate) const DETAILS_WIDTH: f32 = 336.0;
pub(crate) const DETAILS_HEIGHT: f32 = 300.0;
pub(crate) const FACT_INSET: f32 = 4.0;
pub(crate) const NOTICE_PADDING_REMS: f32 = 1.0;
pub(crate) const NOTICE_BORDER: f32 = 1.0;
pub(crate) const NOTICE_GAP_REMS: f32 = 0.75;
pub(crate) const ANSWER_PADDING_REMS: f32 = 0.5;
pub(crate) const ANSWER_BORDER: f32 = 1.0;
pub(crate) const ANSWER_END_REMS: f32 = 0.875;
pub(crate) const CHARTS_HEIGHT: f32 = 130.0;
pub(crate) const CHART_INSET: f32 = 12.0;
pub(crate) const CHART_LABEL_SIZE: f32 = 12.0;
pub(crate) const CHART_VALUE_SIZE: f32 = 18.0;
pub(crate) const CHART_VALUE_LINE_HEIGHT: f32 = 24.0;
pub(crate) const CHART_TIP_WIDTH: f32 = 152.0;
pub(crate) const CARD_WIDTH: f32 = 280.0;
pub(crate) const CHART_TIP_TIME_SIZE: f32 = 11.0;
pub(crate) const CHART_DOT: f32 = 2.0;
pub(crate) const CHART_HAIRLINE: f32 = 1.0;
pub(crate) const RULE_WIDTH: f32 = 1.0;
pub(crate) const NO_RING: Hsla = Hsla {
    h: 0.0,
    s: 0.0,
    l: 0.0,
    a: 0.0,
};
pub(crate) const SPARKLINE_HEIGHT: f32 = 20.0;
pub(crate) const SPARKLINE_WIDE: f32 = 148.0;
pub(crate) const SPARKLINE_NARROW: f32 = 100.0;
pub(crate) const SPARKLINE_END: f32 = 4.0;
pub(crate) const SPARKLINE_STROKE: f32 = 1.25;
pub(crate) const SPARKLINE_SPOT: f32 = 3.0;
pub(crate) const SPARKLINE_TRACK_STEP: f32 = 4.0;
pub(crate) const SPARKLINE_TICK: f32 = 6.0;
pub(crate) const SPARKLINE_SHADE: f32 = 0.5;
pub(crate) const STRIP_HEIGHT: f32 = 3.0;
pub(crate) const STRIP_STEP: f32 = 3.0;
pub(crate) const STRIP_WIDTH: f32 = 132.0;
pub(crate) const PEER_CHART_HEIGHT: f32 = 96.0;
pub(crate) const PEER_CHART_TICK: f32 = 10.0;
const ICON_DOTS: f32 = 12.0;
const DARK_LISTS: [(f32, f32); 6] = [
    (240.0, 0.1),
    (75.0, 0.14),
    (315.0, 0.16),
    (25.0, 0.16),
    (150.0, 0.14),
    (350.0, 0.14),
];
const LIGHT_LISTS: [(f32, f32); 6] = [
    (245.0, 0.12),
    (65.0, 0.13),
    (315.0, 0.2),
    (25.0, 0.19),
    (150.0, 0.13),
    (350.0, 0.18),
];
const ICON_SIDE: f32 = 18.0;
const READABLE: f32 = 4.5;
const SHADE_STEPS: u16 = 200;
const SMALL_ICON_SIDE: f32 = 12.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq, VariantArray)]
pub(crate) enum Appearance {
    Light,
    Dark,
}

impl Appearance {
    pub(crate) fn of(appearance: WindowAppearance) -> Self {
        match appearance {
            WindowAppearance::Light | WindowAppearance::VibrantLight => Self::Light,
            WindowAppearance::Dark | WindowAppearance::VibrantDark => Self::Dark,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, VariantArray)]
pub(crate) enum Accent {
    #[default]
    Ultramarine,
    Ember,
    Acid,
    Marble,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Tokens {
    pub(crate) background: Hsla,
    pub(crate) panel: Hsla,
    pub(crate) hover: Hsla,
    pub(crate) selected: Hsla,
    pub(crate) rule: Hsla,
    pub(crate) text: Hsla,
    pub(crate) muted: Hsla,
    pub(crate) faint: Hsla,
    pub(crate) accent: Hsla,
    pub(crate) accent_text: Hsla,
    pub(crate) solid: Hsla,
    pub(crate) on_solid: Hsla,
    pub(crate) unlinked: Hsla,
    pub(crate) sans: &'static str,
    pub(crate) mono: &'static str,
    appearance: Appearance,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Inks {
    appearance: Appearance,
    pub(crate) strong: Hsla,
    pub(crate) received: Hsla,
    pub(crate) sent: Hsla,
    pub(crate) players: Hsla,
    pub(crate) trail: Hsla,
    pub(crate) answered: Hsla,
    pub(crate) lost: Hsla,
}

impl Inks {
    pub(crate) fn of(appearance: Appearance) -> Self {
        let lightness = match appearance {
            Appearance::Dark => 0.8,
            Appearance::Light => 0.54,
        };
        Self {
            appearance,
            strong: strong(appearance),
            received: oklch(lightness, 0.12, 195.0),
            sent: oklch(lightness - 0.08, 0.14, 262.0),
            players: oklch(lightness - 0.04, 0.17, 312.0),
            trail: oklch(lightness, 0.12, 345.0),
            answered: oklch(lightness, 0.16, 145.0),
            lost: oklch(lightness - 0.1, 0.2, 25.0),
        }
    }

    pub(crate) fn departed(self, warmth: f32) -> Hsla {
        let lightness = match self.appearance {
            Appearance::Dark => 0.7,
            Appearance::Light => 0.55,
        };
        oklch(lightness, 0.22 * warmth.clamp(0.0, 1.0), 35.0)
    }
}

impl Global for Tokens {}

impl Tokens {
    pub(crate) fn focus_ring(self, style: StyleRefinement) -> StyleRefinement {
        style.border_color(self.text)
    }

    pub(crate) fn of(appearance: Appearance, accent: Accent) -> Self {
        let accent_color = match (accent, appearance) {
            (Accent::Ultramarine, Appearance::Dark) => oklch(0.86, 0.13, 200.0),
            (Accent::Ultramarine, Appearance::Light) => oklch(0.48, 0.26, 266.0),
            (Accent::Ember, Appearance::Dark) => oklch(0.72, 0.18, 18.0),
            (Accent::Ember, Appearance::Light) => oklch(0.5, 0.2, 20.0),
            (Accent::Acid, Appearance::Dark) => oklch(0.86, 0.2, 128.0),
            (Accent::Acid, Appearance::Light) => oklch(0.5, 0.15, 135.0),
            (Accent::Marble, Appearance::Dark) => gray(0.95),
            (Accent::Marble, Appearance::Light) => gray(0.2),
        };
        let (solid, on_solid) = match (accent, appearance) {
            (Accent::Ultramarine, _) => (oklch(0.5, 0.27, 266.0), gray(1.0)),
            (Accent::Ember, _) => (oklch(0.54, 0.21, 20.0), gray(1.0)),
            (Accent::Acid, _) => (oklch(0.86, 0.2, 128.0), gray(0.15)),
            (Accent::Marble, Appearance::Dark) => (gray(0.95), gray(0.15)),
            (Accent::Marble, Appearance::Light) => (gray(0.2), gray(1.0)),
        };
        let tokens = match appearance {
            Appearance::Dark => Self {
                background: gray(0.15),
                panel: gray(0.2),
                hover: gray(0.24),
                selected: gray(0.28),
                rule: gray(1.0).opacity(0.1),
                text: gray(0.95),
                muted: gray(0.76),
                faint: gray(0.65),
                accent: accent_color,
                accent_text: accent_color,
                solid,
                on_solid,
                unlinked: oklch(0.74, 0.1, 240.0),
                sans: SANS,
                mono: MONO,
                appearance,
            },
            Appearance::Light => Self {
                background: gray(1.0),
                panel: gray(0.962),
                hover: gray(0.94),
                selected: gray(0.905),
                rule: gray(0.0).opacity(0.12),
                text: gray(0.18),
                muted: gray(0.4),
                faint: gray(0.5),
                accent: accent_color,
                accent_text: accent_color,
                solid,
                on_solid,
                unlinked: oklch(0.52, 0.12, 245.0),
                sans: SANS,
                mono: MONO,
                appearance,
            },
        };
        let surfaces = tokens.surfaces();
        Self {
            text: readable(tokens.text, &surfaces),
            muted: readable(tokens.muted, &surfaces),
            faint: readable(tokens.faint, &surfaces),
            accent_text: readable(tokens.accent, &surfaces),
            on_solid: readable(tokens.on_solid, &[tokens.solid]),
            ..tokens
        }
    }

    fn surfaces(self) -> [Hsla; 4] {
        [self.background, self.panel, self.hover, self.selected]
    }

    pub(crate) fn with_fonts(self, sans: &str, mono: &str) -> Self {
        Self {
            sans: interned(sans),
            mono: interned(mono),
            ..self
        }
    }

    pub(crate) fn stronger(self) -> Self {
        Self {
            rule: self.strong(),
            ..self
        }
    }

    pub(crate) fn strong(self) -> Hsla {
        strong(self.appearance)
    }

    pub(crate) fn paused(self) -> Hsla {
        match self.appearance {
            Appearance::Dark => oklch(0.8, 0.14, 75.0),
            Appearance::Light => oklch(0.56, 0.13, 65.0),
        }
    }

    pub(crate) fn lists(self) -> [Hsla; 6] {
        match self.appearance {
            Appearance::Dark => DARK_LISTS.map(|(hue, chroma)| oklch(0.76, chroma, hue)),
            Appearance::Light => LIGHT_LISTS.map(|(hue, chroma)| oklch(0.54, chroma, hue)),
        }
    }

    pub(crate) fn list(self, color: ListColor) -> Hsla {
        let [blue, amber, violet, red, green, pink] = self.lists();
        match color {
            ListColor::Blue => blue,
            ListColor::Amber => amber,
            ListColor::Violet => violet,
            ListColor::Red => red,
            ListColor::Green => green,
            ListColor::Pink => pink,
        }
    }

    pub(crate) fn applied(self, app: &App) -> Self {
        app.try_global::<Self>().copied().unwrap_or(self)
    }

    pub(crate) fn apply(self, appearance: Appearance, notices: Anchor, app: &mut App) {
        app.set_global(self);
        let mode = match appearance {
            Appearance::Light => ThemeMode::Light,
            Appearance::Dark => ThemeMode::Dark,
        };
        Theme::change(mode, None, app);
        Theme::update(app, |theme| {
            theme.font_family = self.sans.into();
            theme.mono_font_family = self.mono.into();
            theme.radius = px(0.0);
            theme.radius_lg = px(0.0);
            theme.shadow = false;
            theme.background = self.background;
            theme.foreground = self.text;
            theme.muted_foreground = self.faint;
            theme.border = self.rule;
            theme.input = self.rule;
            theme.ring = self.text;
            theme.caret = self.accent;
            theme.title_bar = self.panel;
            theme.title_bar_border = self.panel;
            theme.notification.placement = notices;
        });
    }
}

pub(crate) fn dot_pixels(scale: f32) -> f32 {
    dots_for(ICON_SIDE, scale)
}

pub(crate) fn icon_side(scale: f32) -> f32 {
    dot_pixels(scale) * ICON_DOTS / scale
}

pub(crate) fn sized_icon_side(scale: f32, factor: f32) -> f32 {
    dots_for(ICON_SIDE * factor, scale) * ICON_DOTS / scale
}

pub(crate) fn small_icon_side(scale: f32) -> f32 {
    dots_for(SMALL_ICON_SIDE, scale) * ICON_DOTS / scale
}

fn dots_for(side: f32, scale: f32) -> f32 {
    (side * scale / ICON_DOTS).round().max(1.0)
}

pub(crate) fn tabular() -> FontFeatures {
    FontFeatures(Arc::new(vec![("tnum".into(), 1)]))
}

pub(crate) fn fonts() -> Vec<Cow<'static, [u8]>> {
    vec![
        Cow::Borrowed(include_bytes!("../assets/fonts/Inter-Regular.otf").as_slice()),
        Cow::Borrowed(include_bytes!("../assets/fonts/Inter-Medium.otf").as_slice()),
        Cow::Borrowed(include_bytes!("../assets/fonts/JetBrainsMono-Regular.ttf").as_slice()),
    ]
}

pub(crate) fn shipped(role: FontRole) -> &'static str {
    match role {
        FontRole::Interface => SANS,
        FontRole::Figures => MONO,
    }
}

fn interned(family: &str) -> &'static str {
    static FAMILIES: OnceLock<Mutex<BTreeSet<&'static str>>> = OnceLock::new();
    let mut families = FAMILIES
        .get_or_init(Mutex::default)
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    if let Some(&known) = families.get(family) {
        return known;
    }
    let kept: &'static str = Box::leak(family.to_owned().into_boxed_str());
    families.insert(kept);
    kept
}

pub(crate) fn readable(color: Hsla, surfaces: &[Hsla]) -> Hsla {
    let is_readable = |shade: Hsla| {
        surfaces
            .iter()
            .all(|surface| contrast(shade, *surface) >= READABLE)
    };
    if is_readable(color) {
        return color;
    }
    let (lightness, chroma, hue) = lightness_chroma_hue(color);
    (1..=SHADE_STEPS)
        .flat_map(|step| {
            let away = f32::from(step) / f32::from(SHADE_STEPS);
            [lightness - away, lightness + away]
        })
        .filter(|shade| (0.0..=1.0).contains(shade))
        .map(|shade| oklch(shade, chroma, hue))
        .find(|shade| is_readable(*shade))
        .unwrap_or_else(|| {
            [gray(0.0), gray(1.0)]
                .into_iter()
                .max_by(|one, two| weakest(*one, surfaces).total_cmp(&weakest(*two, surfaces)))
                .unwrap_or(color)
        })
}

fn weakest(color: Hsla, surfaces: &[Hsla]) -> f32 {
    surfaces
        .iter()
        .map(|surface| contrast(color, *surface))
        .fold(f32::INFINITY, f32::min)
}

pub(crate) fn contrast(first: Hsla, second: Hsla) -> f32 {
    let (one, two) = (luminance(first), luminance(second));
    (one.max(two) + 0.05) / (one.min(two) + 0.05)
}

#[cfg_attr(
    all(not(windows), not(test)),
    expect(dead_code, reason = "only the taskbar badge draws in bytes")
)]
pub(crate) fn rgb(color: Hsla) -> [u8; 3] {
    let rgba = Rgba::from(color);
    [rgba.r, rgba.g, rgba.b].map(|channel| {
        let wanted = channel.clamp(0.0, 1.0) * f32::from(u8::MAX);
        (0..=u8::MAX)
            .find(|&value| f32::from(value) + 0.5 > wanted)
            .unwrap_or(u8::MAX)
    })
}

fn luminance(color: Hsla) -> f32 {
    let [red, green, blue] = linear(color);
    0.2126 * red + 0.7152 * green + 0.0722 * blue
}

fn linear(color: Hsla) -> [f32; 3] {
    let rgba = Rgba::from(color);
    [rgba.r, rgba.g, rgba.b].map(|channel| {
        if channel <= 0.040_45 {
            channel / 12.92
        } else {
            ((channel + 0.055) / 1.055).powf(2.4)
        }
    })
}

fn lightness_chroma_hue(color: Hsla) -> (f32, f32, f32) {
    let [red, green, blue] = linear(color);
    let long = (0.412_221_46 * red + 0.536_332_55 * green + 0.051_445_995 * blue).cbrt();
    let medium = (0.211_903_5 * red + 0.680_699_5 * green + 0.107_396_96 * blue).cbrt();
    let short = (0.088_302_46 * red + 0.281_718_85 * green + 0.629_978_7 * blue).cbrt();
    let lightness = 0.210_454_26 * long + 0.793_617_8 * medium - 0.004_072_047 * short;
    let green_red = 1.977_998_5 * long - 2.428_592_2 * medium + 0.450_593_7 * short;
    let blue_yellow = 0.025_904_037 * long + 0.782_771_77 * medium - 0.808_675_77 * short;
    (
        lightness,
        green_red.hypot(blue_yellow),
        blue_yellow.atan2(green_red).to_degrees(),
    )
}

fn strong(appearance: Appearance) -> Hsla {
    match appearance {
        Appearance::Dark => gray(1.0).opacity(0.26),
        Appearance::Light => gray(0.0).opacity(0.34),
    }
}

fn gray(lightness: f32) -> Hsla {
    oklch(lightness, 0.0, 0.0)
}

fn oklch(lightness: f32, chroma: f32, hue: f32) -> Hsla {
    let (sine, cosine) = hue.to_radians().sin_cos();
    let (green_red, blue_yellow) = (chroma * cosine, chroma * sine);
    let long = (lightness + 0.396_337_78 * green_red + 0.215_803_76 * blue_yellow).powi(3);
    let medium = (lightness - 0.105_561_346 * green_red - 0.063_854_17 * blue_yellow).powi(3);
    let short = (lightness - 0.089_484_18 * green_red - 1.291_485_5 * blue_yellow).powi(3);
    Rgba {
        r: encode(4.076_741_7 * long - 3.307_711_6 * medium + 0.230_969_94 * short),
        g: encode(-1.268_438 * long + 2.609_757_4 * medium - 0.341_319_4 * short),
        b: encode(-0.004_196_086 * long - 0.703_418_6 * medium + 1.707_614_7 * short),
        a: 1.0,
    }
    .into()
}

fn encode(linear: f32) -> f32 {
    let clamped = linear.clamp(0.0, 1.0);
    if clamped <= 0.003_130_8 {
        clamped * 12.92
    } else {
        1.055 * clamped.powf(1.0 / 2.4) - 0.055
    }
}
