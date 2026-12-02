use super::{Accent, Appearance, Tokens};
use gpui::{Hsla, Rgba, WindowAppearance};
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
fn text_and_the_accent_stay_readable_on_the_panel_in_every_theme() {
    for appearance in [Appearance::Light, Appearance::Dark] {
        for accent in Accent::VARIANTS {
            let tokens = Tokens::of(appearance, *accent);
            for (name, color) in [("text", tokens.text), ("faint", tokens.faint)] {
                let ratio = contrast(color, tokens.panel);
                assert!(ratio >= 4.5, "{name} in {appearance:?} is {ratio}:1");
            }
            let ratio = contrast(tokens.accent, tokens.panel);
            assert!(ratio >= 3.0, "{accent:?} in {appearance:?} is {ratio}:1");
        }
    }
}
