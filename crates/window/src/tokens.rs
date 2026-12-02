use gpui::{App, FontFeatures, Hsla, Rgba, WindowAppearance, px};
use gpui_component::{Theme, ThemeMode};
use std::borrow::Cow;
use std::sync::Arc;
use strum::VariantArray;

#[cfg(test)]
mod tests;

pub(crate) const SANS: &str = "Inter";
pub(crate) const MONO: &str = "JetBrains Mono";
pub(crate) const TEXT_SIZE: f32 = 13.0;
pub(crate) const LINE_HEIGHT: f32 = 18.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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
    pub(crate) rule: Hsla,
    pub(crate) text: Hsla,
    pub(crate) faint: Hsla,
    pub(crate) accent: Hsla,
}

impl Tokens {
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
        match appearance {
            Appearance::Dark => Self {
                background: gray(0.15),
                panel: gray(0.2),
                rule: gray(1.0).opacity(0.1),
                text: gray(0.95),
                faint: gray(0.65),
                accent: accent_color,
            },
            Appearance::Light => Self {
                background: gray(1.0),
                panel: gray(0.962),
                rule: gray(0.0).opacity(0.12),
                text: gray(0.18),
                faint: gray(0.5),
                accent: accent_color,
            },
        }
    }

    pub(crate) fn apply(self, appearance: Appearance, app: &mut App) {
        let mode = match appearance {
            Appearance::Light => ThemeMode::Light,
            Appearance::Dark => ThemeMode::Dark,
        };
        Theme::change(mode, None, app);
        Theme::update(app, |theme| {
            theme.font_family = SANS.into();
            theme.mono_font_family = MONO.into();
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
        });
    }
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
