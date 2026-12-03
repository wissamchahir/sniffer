use super::{Accent, Appearance, Tokens};
use gpui::{Hsla, Rgba, WindowAppearance};
use sniffer_engine::storage::ListColor;
use strum::VariantArray as _;

fn luminance(color: Hsla) -> f32 {
    let rgba = Rgba::from(color);
    let linear = |channel: f32| {
        if channel <= 0.040_45 {
            channel / 12.92
        } else {
            ((channel + 0.055) / 1.055).powf(2.4)
        }
    };
    0.2126 * linear(rgba.r) + 0.7152 * linear(rgba.g) + 0.0722 * linear(rgba.b)
}

fn contrast(first: Hsla, second: Hsla) -> f32 {
    let (one, two) = (luminance(first), luminance(second));
    (one.max(two) + 0.05) / (one.min(two) + 0.05)
}

#[test]
fn a_dark_system_appearance_gives_the_dark_tokens() {
    let appearances = [
        WindowAppearance::Light,
        WindowAppearance::VibrantLight,
        WindowAppearance::Dark,
        WindowAppearance::VibrantDark,
    ]
    .map(Appearance::of);
    assert_eq!(
        appearances,
        [
            Appearance::Light,
            Appearance::Light,
            Appearance::Dark,
            Appearance::Dark
        ]
    );
}

#[test]
fn text_and_icons_stay_readable_in_every_theme_and_accent() {
    for appearance in [Appearance::Light, Appearance::Dark] {
        for accent in Accent::VARIANTS {
            let tokens = Tokens::of(appearance, *accent);
            let words = [
                ("text", tokens.text),
                ("muted", tokens.muted),
                ("faint", tokens.faint),
            ];
            for (name, color) in words {
                let ratio = contrast(color, tokens.panel);
                assert!(ratio >= 4.5, "{name} in {appearance:?} is {ratio}:1");
            }
            let marks = [
                ("accent", tokens.accent),
                ("unlinked", tokens.unlinked),
                ("muted", tokens.muted),
                ("faint", tokens.faint),
            ]
            .into_iter()
            .chain(tokens.lists().map(|color| ("list", color)));
            for (name, color) in marks {
                for (under, background) in [("panel", tokens.panel), ("selected", tokens.selected)]
                {
                    let ratio = contrast(color, background);
                    assert!(
                        ratio >= 3.0,
                        "{name} on {under} with {accent:?} in {appearance:?} is {ratio}:1"
                    );
                }
            }
        }
    }
}

#[test]
fn text_on_the_solid_color_stays_readable_in_every_theme_and_accent() {
    for appearance in [Appearance::Light, Appearance::Dark] {
        for accent in Accent::VARIANTS {
            let tokens = Tokens::of(appearance, *accent);
            let ratio = contrast(tokens.on_solid, tokens.solid);
            assert!(
                ratio >= 4.5,
                "text on {accent:?} in {appearance:?} is {ratio}:1"
            );
        }
    }
}

#[test]
fn each_list_color_draws_its_own_list_token() {
    for appearance in [Appearance::Light, Appearance::Dark] {
        let tokens = Tokens::of(appearance, Accent::default());
        let colors: Vec<_> = ListColor::VARIANTS
            .iter()
            .map(|color| tokens.list(*color))
            .collect();
        assert_eq!(colors, tokens.lists());
    }
}
