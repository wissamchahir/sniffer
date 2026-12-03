use super::{
    Accent, Appearance, Tokens, contrast, gray, lightness_chroma_hue, oklch, readable, rgb,
};
use gpui::WindowAppearance;
use sniffer_engine::storage::ListColor;
use strum::VariantArray as _;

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
                ("paused", tokens.paused()),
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

#[test]
fn readable_text_keeps_its_color_and_unreadable_text_moves_to_the_nearest_readable_shade() {
    let white = gray(1.0);
    let readable_blue = oklch(0.48, 0.2, 266.0);
    assert_eq!(readable(readable_blue, white), readable_blue);
    let pale_green = oklch(0.86, 0.1, 128.0);
    assert!(contrast(pale_green, white) < 4.5);
    let moved = readable(pale_green, white);
    assert!(contrast(moved, white) >= 4.5, "the shade is readable");
    let (lightness, _, hue) = lightness_chroma_hue(moved);
    let (_, _, first_hue) = lightness_chroma_hue(pale_green);
    assert!((hue - first_hue).abs() < 3.0, "the shade keeps its hue");
    assert!(lightness < 0.86, "the shade darkens on white");
    let (_, chroma, _) = lightness_chroma_hue(moved);
    let lighter = oklch(lightness + 0.01, chroma, hue);
    assert!(
        contrast(lighter, white) < 4.5,
        "no readable shade sits nearer the color"
    );
    let dark = gray(0.15);
    let deep_blue = oklch(0.3, 0.15, 266.0);
    let raised = readable(deep_blue, dark);
    assert!(contrast(raised, dark) >= 4.5);
    assert!(
        lightness_chroma_hue(raised).0 > 0.3,
        "the shade brightens on dark"
    );
}

#[test]
fn accent_text_is_readable_on_the_background_in_every_theme_and_accent() {
    for appearance in [Appearance::Light, Appearance::Dark] {
        for accent in Accent::VARIANTS {
            let tokens = Tokens::of(appearance, *accent);
            let ratio = contrast(tokens.accent_text, tokens.background);
            assert!(
                ratio >= 4.5,
                "{accent:?} text in {appearance:?} is {ratio}:1"
            );
        }
    }
}

#[test]
fn a_color_turns_into_the_bytes_of_its_red_green_and_blue() {
    assert_eq!(rgb(gray(1.0)), [255, 255, 255]);
    assert_eq!(rgb(gray(0.0)), [0, 0, 0]);
    assert_eq!(
        rgb(gpui::Rgba {
            r: 0.5,
            g: 0.2,
            b: 1.0,
            a: 1.0
        }
        .into()),
        [128, 51, 255]
    );
}
