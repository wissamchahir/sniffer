use super::{Assets, Icon};
use crate::tokens::{icon_side, small_icon_side};
use gpui::{AssetSource as _, TestAppContext};
use std::fs;
use std::path::Path;
use strum::VariantArray as _;

fn icon_files() -> Vec<(String, String)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("assets/icons");
    let mut files = Vec::new();
    for folder in [root.clone(), root.join("solid")] {
        for entry in fs::read_dir(&folder).expect("the icons folder reads") {
            let path = entry.expect("an icon entry reads").path();
            if path.extension().is_some_and(|extension| extension == "svg") {
                let text = fs::read_to_string(&path).expect("an icon is text");
                files.push((path.display().to_string(), text));
            }
        }
    }
    files
}

#[gpui::test]
fn every_icon_the_window_asks_for_loads_and_draws(app: &TestAppContext) {
    let renderer = app.update(|opened| opened.svg_renderer());
    for icon in Icon::VARIANTS {
        let bytes = Assets
            .load(icon.path())
            .expect("loading never fails")
            .expect("the icon is embedded");
        assert!(
            renderer.render_single_frame(&bytes, 1.0).is_ok(),
            "{icon:?} draws"
        );
    }
    assert!(
        Assets
            .load("icons/solid/missing.svg")
            .expect("loading never fails")
            .is_none()
    );
}

#[test]
fn the_title_bar_finds_its_window_buttons_under_the_names_gpui_component_asks_for() {
    let listed = Assets.list("icons/window-").expect("listing never fails");
    assert_eq!(
        listed,
        [
            "icons/window-close.svg",
            "icons/window-maximize.svg",
            "icons/window-minimize.svg",
            "icons/window-restore.svg"
        ]
    );
}

#[test]
fn every_icon_is_drawn_on_twelve_whole_dots() {
    let files = icon_files();
    assert_eq!(files.len(), 50 + 4, "the Solid set and the window buttons");
    for (path, text) in files {
        assert!(
            text.contains("viewBox=\"0 0 12 12\""),
            "{path} is drawn on 12 dots"
        );
        for drawing in text.split(" d=\"").skip(1) {
            let data = drawing.split('"').next().unwrap_or("");
            let is_whole = data
                .chars()
                .all(|letter| "MhvzH V-0123456789".contains(letter));
            assert!(is_whole, "{path} has a dot off the grid: {data}");
        }
    }
}

#[test]
fn every_icon_dot_covers_whole_screen_pixels_at_every_scale() {
    for scale in [1.0, 1.25, 1.5, 1.75, 2.0, 2.25, 2.5, 3.0] {
        for side in [icon_side(scale), small_icon_side(scale)] {
            let dot = side * scale / 12.0;
            assert!(
                (dot - dot.round()).abs() < 0.001 && dot >= 1.0,
                "a dot of a {side} icon at {scale} is {dot} pixels"
            );
        }
    }
    let sides = [1.0, 1.25, 1.5, 1.75, 2.0].map(|scale| (icon_side(scale) * 10.0).round() / 10.0);
    assert_eq!(sides, [24.0, 19.2, 16.0, 20.6, 18.0]);
}
