use super::{
    Accent, Appearance, READABLE, Tokens, contrast, gray, lightness_chroma_hue, oklch, readable,
    rgb,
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
fn icons_stay_readable_in_every_theme_and_accent() {
    for appearance in [Appearance::Light, Appearance::Dark] {
        for accent in Accent::VARIANTS {
            let tokens = Tokens::of(appearance, *accent);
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
    assert_eq!(readable(readable_blue, &[white]), readable_blue);
    let pale_green = oklch(0.86, 0.1, 128.0);
    assert!(contrast(pale_green, white) < 4.5);
    let moved = readable(pale_green, &[white]);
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
    let raised = readable(deep_blue, &[dark]);
    assert!(contrast(raised, dark) >= 4.5);
    assert!(
        lightness_chroma_hue(raised).0 > 0.3,
        "the shade brightens on dark"
    );
}

#[test]
fn every_text_color_is_readable_on_every_surface_it_sits_on_in_every_theme_and_accent() {
    for appearance in Appearance::VARIANTS {
        for accent in Accent::VARIANTS {
            let tokens = Tokens::of(*appearance, *accent);
            let on_surfaces = [
                ("text", tokens.text),
                ("muted", tokens.muted),
                ("faint", tokens.faint),
                ("accent text", tokens.accent_text),
            ]
            .into_iter()
            .flat_map(|(name, color)| {
                [
                    ("background", tokens.background),
                    ("panel", tokens.panel),
                    ("hover", tokens.hover),
                    ("selected", tokens.selected),
                ]
                .map(|(under, surface)| (name, color, under, surface))
            });
            let on_solid = [("text on solid", tokens.on_solid, "solid", tokens.solid)];
            for (name, color, under, surface) in on_surfaces.chain(on_solid) {
                let ratio = contrast(color, surface);
                assert!(
                    ratio >= READABLE,
                    "{name} on {under} with {accent:?} in {appearance:?} is {ratio}:1"
                );
            }
        }
    }
}

#[test]
fn a_shade_moves_until_it_reads_on_every_surface_it_sits_on() {
    let (white, gray_surface) = (gray(1.0), gray(0.9));
    let mid_gray = gray(0.6);
    let on_white = readable(mid_gray, &[white]);
    assert!(contrast(on_white, white) >= READABLE);
    assert!(
        contrast(on_white, gray_surface) < READABLE,
        "white alone moves it less"
    );
    let on_both = readable(mid_gray, &[white, gray_surface]);
    assert!(contrast(on_both, white) >= READABLE);
    assert!(contrast(on_both, gray_surface) >= READABLE);
    assert!(lightness_chroma_hue(on_both).0 < lightness_chroma_hue(on_white).0);
}

#[test]
fn a_color_with_no_readable_shade_turns_to_whichever_of_black_and_white_reads_best() {
    let surfaces = [gray(0.6), gray(0.0)];
    let red = oklch(0.6, 0.2, 25.0);
    let moved = readable(red, &surfaces);
    assert_eq!(moved, gray(1.0));
    assert!(
        contrast(moved, gray(0.6)) < READABLE,
        "no shade reaches the rule"
    );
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
