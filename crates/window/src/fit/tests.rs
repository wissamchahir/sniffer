use super::{Arrangement, Room};
use crate::choices::{Charts, Details, SidebarWidth};
use crate::keymap::Keys;
use crate::palette::System;
use crate::tests::{capturing, click, drag_edge, engine, hearing, is_drawn};
use gpui::{TestAppContext, VisualTestContext, px, size};
use std::net::{IpAddr, Ipv4Addr};

const NAMES: SidebarWidth = SidebarWidth::Names(224);
const ROW: &str = "Address of 8.8.8.8: 8.8.8.8";

#[derive(Debug, PartialEq, Eq)]
struct Seen {
    details: Option<Details>,
    has_names: bool,
    has_charts: bool,
    can_resize_sidebar: bool,
}

fn chosen(details: Details) -> Arrangement {
    Arrangement {
        details,
        sidebar: NAMES,
        charts: Charts::Shown,
    }
}

fn drawn(details: Details, (width, height): (f32, f32)) -> Arrangement {
    chosen(details).within(Room { width, height }, true)
}

#[test]
fn parts_give_way_one_by_one_as_the_window_narrows() {
    let steps = [
        (1352.0, Details::Right, NAMES, Charts::Shown),
        (1351.0, Details::Below, NAMES, Charts::Shown),
        (1008.0, Details::Below, NAMES, Charts::Shown),
        (1007.0, Details::Below, SidebarWidth::Icons, Charts::Shown),
        (641.0, Details::Below, SidebarWidth::Icons, Charts::Shown),
        (640.0, Details::Below, SidebarWidth::Icons, Charts::Hidden),
        (500.0, Details::Below, SidebarWidth::Icons, Charts::Hidden),
    ];
    for (width, details, sidebar, charts) in steps {
        assert_eq!(
            drawn(Details::Right, (width, 1000.0)),
            Arrangement {
                details,
                sidebar,
                charts
            },
            "{width} pixels wide"
        );
    }
}

#[test]
fn parts_give_way_charts_first_as_the_window_shortens() {
    let steps = [
        (946.0, Details::Below, Charts::Shown),
        (945.0, Details::Below, Charts::Hidden),
        (808.0, Details::Below, Charts::Hidden),
        (807.0, Details::Right, Charts::Shown),
        (638.0, Details::Right, Charts::Shown),
        (637.0, Details::Right, Charts::Hidden),
        (500.0, Details::Right, Charts::Hidden),
    ];
    for (height, details, charts) in steps {
        assert_eq!(
            drawn(Details::Below, (1440.0, height)),
            Arrangement {
                details,
                sidebar: NAMES,
                charts
            },
            "{height} pixels tall"
        );
    }
}

#[test]
fn a_pane_with_no_room_either_way_shows_below_the_table() {
    for details in [Details::Right, Details::Below] {
        assert_eq!(drawn(details, (1000.0, 600.0)).details, Details::Below);
    }
}

#[test]
fn the_charts_keep_their_room_while_no_details_pane_shows() {
    let room = Room {
        width: 1300.0,
        height: 900.0,
    };
    assert_eq!(
        chosen(Details::Below).within(room, false).charts,
        Charts::Shown
    );
    assert_eq!(
        chosen(Details::Below).within(room, true).charts,
        Charts::Hidden
    );
}

#[test]
fn hidden_charts_and_an_icon_sidebar_stay_as_chosen_in_a_large_window() {
    let icons = Arrangement {
        details: Details::Below,
        sidebar: SidebarWidth::Icons,
        charts: Charts::Hidden,
    };
    assert_eq!(
        icons.within(
            Room {
                width: 1920.0,
                height: 1080.0
            },
            true
        ),
        icons
    );
}

fn seen(window: &mut VisualTestContext, (width, height): (f32, f32)) -> Seen {
    window.simulate_resize(size(px(width), px(height)));
    window.run_until_parked();
    let row = window.debug_bounds(ROW).expect("the table is drawn");
    assert!(
        f32::from(row.bottom()) <= height && f32::from(row.right()) <= width,
        "the row fits {width} by {height}"
    );
    let details = window.debug_bounds("Section Location").map(|section| {
        if section.left() > row.right() {
            Details::Right
        } else {
            Details::Below
        }
    });
    Seen {
        details,
        has_names: is_drawn(window, "Session"),
        has_charts: is_drawn(window, "Packets/s"),
        can_resize_sidebar: is_drawn(window, "Resize sidebar"),
    }
}

fn showing(details: Details, has_names: bool, has_charts: bool) -> Seen {
    Seen {
        details: Some(details),
        has_names,
        has_charts,
        can_resize_sidebar: has_names,
    }
}

#[gpui::test]
fn the_window_gives_way_as_it_narrows_and_brings_each_part_back(app: &mut TestAppContext) {
    let peer = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    let (_, window) = capturing(app, engine(hearing(&[peer])), 1);
    click(window, ROW);
    let steps = [
        ((1440.0, 1000.0), showing(Details::Right, true, true)),
        ((1300.0, 1000.0), showing(Details::Below, true, true)),
        ((1000.0, 1000.0), showing(Details::Below, false, true)),
        ((600.0, 1000.0), showing(Details::Below, false, false)),
        ((500.0, 500.0), showing(Details::Below, false, false)),
    ];
    for (room, expected) in steps.iter().chain(steps.iter().rev()) {
        assert_eq!(&seen(window, *room), expected, "{room:?}");
    }
}

#[gpui::test]
fn a_shorter_window_hides_the_charts_first_then_moves_the_details_beside(app: &mut TestAppContext) {
    let peer = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    let (_, window) = capturing(app, engine(hearing(&[peer])), 1);
    click(window, ROW);
    window.simulate_keystrokes(Keys::Palette.binding(System::CURRENT));
    window.simulate_input("move details");
    window.simulate_keystrokes("enter");
    window.run_until_parked();
    let steps = [
        ((1440.0, 1000.0), showing(Details::Below, true, true)),
        ((1440.0, 900.0), showing(Details::Below, true, false)),
        ((1440.0, 700.0), showing(Details::Right, true, true)),
        ((1440.0, 600.0), showing(Details::Right, true, false)),
    ];
    for (room, expected) in steps.iter().chain(steps.iter().rev()) {
        assert_eq!(&seen(window, *room), expected, "{room:?}");
    }
}

#[gpui::test]
fn a_narrow_window_offers_no_sidebar_edge_even_for_an_icon_sidebar(app: &mut TestAppContext) {
    let peer = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    let (_, window) = capturing(app, engine(hearing(&[peer])), 1);
    drag_edge(window, -200.0);
    assert!(!is_drawn(window, "Session"), "the sidebar shows icons");
    window.simulate_resize(size(px(1000.0), px(900.0)));
    window.run_until_parked();
    assert!(!is_drawn(window, "Resize sidebar"));
    window.simulate_resize(size(px(1440.0), px(900.0)));
    window.run_until_parked();
    assert!(is_drawn(window, "Resize sidebar"));
}
