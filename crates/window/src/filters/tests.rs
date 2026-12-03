use super::{Field, Filters, counts};
use crate::keymap::Keys;
use crate::palette::System;
use crate::sidebar::Place;
use crate::tests::{capturing, click, engine_keeping, hearing, is_drawn};
use gpui::{TestAppContext, VisualTestContext};
use sniffer_engine::testing::Scratch;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const GOOGLE: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
const QUAD: IpAddr = IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9));
const GOOGLE_V6: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888));
const GOOGLE_ROW: &str = "Address of 8.8.8.8: 8.8.8.8";
const QUAD_ROW: &str = "Address of 9.9.9.9: 9.9.9.9";
const GOOGLE_V6_ROW: &str = "Address of 2001:4860:4860::8888: 2001:4860:4860::8888";

fn shown(window: &mut VisualTestContext) -> [bool; 3] {
    [GOOGLE_ROW, QUAD_ROW, GOOGLE_V6_ROW].map(|row| is_drawn(window, row))
}

#[gpui::test]
fn each_field_counts_the_values_of_the_view_once_for_each_peer(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = capturing(
        app,
        engine_keeping(&scratch, hearing(&[GOOGLE, QUAD, GOOGLE_V6])),
        3,
    );
    shell.read_with(window, |view, _| {
        let sightings = &view.engine().view().expect("a view").sightings;
        let counted = |field| {
            counts(
                field,
                sightings,
                &Place::Everyone,
                None,
                &Filters::default(),
            )
        };
        let owned = |pairs: &[(&str, usize)]| -> Vec<(String, usize)> {
            pairs
                .iter()
                .map(|(value, count)| ((*value).to_owned(), *count))
                .collect()
        };
        assert_eq!(
            counted(Field::Country),
            owned(&[("United States", 2), ("Canada", 1)])
        );
        assert_eq!(
            counted(Field::Network),
            owned(&[
                ("Google LLC (AS15169)", 1),
                ("Quad9 (AS19281)", 1),
                ("Unknown", 1)
            ])
        );
        assert_eq!(counted(Field::Version), owned(&[("IPv4", 2), ("IPv6", 1)]));
        assert_eq!(counted(Field::Port), owned(&[("3074", 3)]));
        assert_eq!(counted(Field::List), owned(&[("No list", 3)]));
        assert_eq!(counted(Field::Seen), owned(&[("No", 3)]));
    });
}

#[gpui::test]
fn values_in_one_field_match_any_and_different_fields_must_all_match(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (_, window) = capturing(
        app,
        engine_keeping(&scratch, hearing(&[GOOGLE, QUAD, GOOGLE_V6])),
        3,
    );
    assert_eq!(shown(window), [true, true, true]);
    click(window, "Filter");
    click(window, "Filter IP version");
    click(window, "IP version IPv6 1 Off");
    assert_eq!(shown(window), [false, false, true]);
    assert!(is_drawn(window, "Chip IP version IPv6"));
    click(window, "Check IP version IPv4");
    assert_eq!(shown(window), [true, true, true]);
    assert!(is_drawn(window, "Chip IP version IPv4 or IPv6"));
    click(window, "IP version IPv4 2 On");
    assert_eq!(shown(window), [true, true, false]);
    assert!(is_drawn(window, "Chip IP version IPv4"));
    click(window, "Check IP version IPv6");
    click(window, "back IP version");
    click(window, "Filter Network");
    click(window, "Network Quad9 (AS19281) 1 Off");
    assert_eq!(shown(window), [false, true, false]);
    click(window, "Network Unknown 1 Off");
    assert_eq!(shown(window), [false, false, true]);
    assert!(is_drawn(window, "Chip Network Unknown"));
    window.simulate_keystrokes("escape");
    window.run_until_parked();
    click(window, "Remove IP version");
    assert!(!is_drawn(window, "Chip IP version IPv4 or IPv6"));
    assert_eq!(shown(window), [false, false, true]);
    click(window, "Clear filters");
    assert_eq!(shown(window), [true, true, true]);
    assert!(!is_drawn(window, "Chip Network Unknown"));
}

#[gpui::test]
fn filters_that_match_no_one_say_how_to_see_everyone(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (_, window) = capturing(
        app,
        engine_keeping(&scratch, hearing(&[GOOGLE, QUAD, GOOGLE_V6])),
        3,
    );
    window.simulate_keystrokes(Keys::Filter.binding(System::CURRENT));
    window.run_until_parked();
    click(window, "Filter Country");
    click(window, "Country Canada 1 Off");
    assert_eq!(shown(window), [false, false, true]);
    click(window, "back Country");
    click(window, "Filter IP version");
    click(window, "IP version IPv4 2 Off");
    window.simulate_keystrokes("escape");
    window.run_until_parked();
    assert_eq!(shown(window), [false, false, false]);
    assert!(is_drawn(window, "No one in this view matches the filters."));
    assert!(!is_drawn(window, "No capture is running."));
    click(window, "Action Clear filters");
    assert_eq!(shown(window), [true, true, true]);
    assert!(!is_drawn(
        window,
        "No one in this view matches the filters."
    ));
}

#[gpui::test]
fn the_filter_menu_takes_typing_moves_its_highlight_and_picks_with_enter(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (_, window) = capturing(
        app,
        engine_keeping(&scratch, hearing(&[GOOGLE, QUAD, GOOGLE_V6])),
        3,
    );
    window.simulate_keystrokes(Keys::Filter.binding(System::CURRENT));
    window.run_until_parked();
    assert!(is_drawn(window, "Field Search filters"));
    assert!(is_drawn(window, "Highlighted Country"));
    window.simulate_input("net");
    window.run_until_parked();
    assert!(is_drawn(window, "Filter Network"));
    assert!(!is_drawn(window, "Filter Country"));
    window.simulate_input("x");
    window.run_until_parked();
    assert!(is_drawn(window, "Nothing matches."));
    window.simulate_keystrokes("backspace backspace backspace backspace");
    window.simulate_keystrokes("down down");
    window.run_until_parked();
    assert!(is_drawn(window, "Highlighted IP type"));
    window.simulate_keystrokes("up");
    window.simulate_keystrokes("enter");
    window.run_until_parked();
    assert!(is_drawn(window, "back Network"));
    window.simulate_input("quad");
    window.run_until_parked();
    assert!(is_drawn(window, "Highlighted Quad9 (AS19281)"));
    assert!(!is_drawn(window, "Network Unknown 1 Off"));
    window.simulate_keystrokes("enter");
    window.run_until_parked();
    assert_eq!(shown(window), [false, true, false]);
    assert!(is_drawn(window, "Chip Network Quad9 (AS19281)"));
    window.simulate_keystrokes("escape");
    window.run_until_parked();
    assert!(!is_drawn(window, "Field Search filters"));
}

#[gpui::test]
fn right_opens_a_filter_field_and_left_goes_back_to_that_field(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (_, window) = capturing(
        app,
        engine_keeping(&scratch, hearing(&[GOOGLE, QUAD, GOOGLE_V6])),
        3,
    );
    window.simulate_keystrokes(Keys::Filter.binding(System::CURRENT));
    window.simulate_keystrokes("down right");
    window.run_until_parked();
    assert!(is_drawn(window, "back Network"));
    window.simulate_input("q");
    window.simulate_keystrokes("left");
    window.run_until_parked();
    assert!(
        is_drawn(window, "back Network"),
        "left moves the caret in typed text"
    );
    window.simulate_keystrokes("right backspace left");
    window.run_until_parked();
    assert!(!is_drawn(window, "back Network"));
    assert!(is_drawn(window, "Highlighted Network"));
    window.simulate_keystrokes("down right");
    window.run_until_parked();
    assert!(is_drawn(window, "back IP type"));
    click(window, "back IP type");
    assert!(is_drawn(window, "Highlighted IP type"));
}
