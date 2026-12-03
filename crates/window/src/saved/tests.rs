use crate::tests::{
    capturing, click, engine_keeping, hearing, is_drawn, label, listed, note, save,
};
use gpui::{TestAppContext, VisualTestContext, px, size};
use sniffer_engine::storage::{Edit, ListColor, ListName};
use sniffer_engine::testing::Scratch;
use std::net::{IpAddr, Ipv4Addr};

const HERE: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
const AWAY: IpAddr = IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9));
const UNLABELLED: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));

fn top(window: &mut VisualTestContext, text: &'static str) -> f32 {
    f32::from(
        window
            .debug_bounds(text)
            .unwrap_or_else(|| panic!("{text} is drawn"))
            .top(),
    )
}

#[gpui::test]
fn all_saved_groups_who_is_here_now_and_who_is_not(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = capturing(app, engine_keeping(&scratch, hearing(&[HERE])), 1);
    save(
        &shell,
        window,
        vec![
            label(HERE, "Resolver"),
            label(AWAY, "Quad"),
            note(UNLABELLED, "Seen once"),
            listed(AWAY, "Friends"),
        ],
    );
    assert!(is_drawn(window, "All saved 3"));
    assert!(is_drawn(window, "Friends 1"));
    click(window, "All saved");
    let order = [
        "Here now 1",
        "Label of 8.8.8.8: Resolver",
        "Not here 2",
        "Label of 9.9.9.9: Quad",
        "Note of 203.0.113.9: Seen once",
    ];
    let tops: Vec<f32> = order.iter().map(|text| top(window, text)).collect();
    assert!(tops.is_sorted(), "the rows go down in order: {tops:?}");
    for cell in [
        "Country of 8.8.8.8: United States",
        "Network of 8.8.8.8: Google LLC (AS15169)",
        "Country of 9.9.9.9: United States",
        "Lists of 9.9.9.9: Friends",
        "Country of 203.0.113.9: ",
        "heading Lists",
    ] {
        assert!(is_drawn(window, cell), "{cell} is drawn");
    }
    assert!(!is_drawn(window, "heading City"));
}

#[gpui::test]
fn a_list_shows_its_members_and_only_the_other_lists_they_are_in(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = capturing(app, engine_keeping(&scratch, hearing(&[HERE])), 1);
    save(
        &shell,
        window,
        vec![
            listed(HERE, "Friends"),
            listed(AWAY, "Friends"),
            listed(AWAY, "Crew"),
            listed(UNLABELLED, "Avoid"),
        ],
    );
    click(window, "Friends 2");
    assert!(is_drawn(window, "heading Also in"));
    assert!(is_drawn(window, "Also in of 9.9.9.9: Crew"));
    assert!(is_drawn(window, "Also in of 8.8.8.8: "));
    assert!(!is_drawn(window, "Address of 203.0.113.9: 203.0.113.9"));
    click(window, "Avoid 1");
    assert!(is_drawn(window, "Not here 1"));
    assert!(!is_drawn(window, "heading Also in"));
    assert!(!is_drawn(window, "heading Lists"));
}

#[gpui::test]
fn a_list_color_marks_it_in_the_sidebar_the_lists_column_and_the_details(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = capturing(app, engine_keeping(&scratch, hearing(&[HERE])), 1);
    save(
        &shell,
        window,
        vec![
            listed(AWAY, "Friends"),
            listed(AWAY, "Crew"),
            listed(HERE, "Crew"),
            Edit::ColorList {
                list: ListName::parse("Crew").expect("a list name"),
                color: ListColor::Green,
            },
        ],
    );
    assert!(
        is_drawn(window, "Mark 8.8.8.8 Crew green"),
        "a session row marks its lists before the label"
    );
    click(window, "All saved");
    for mark in [
        "Sidebar Friends blue",
        "Sidebar Crew green",
        "Mark 9.9.9.9 Friends blue",
        "Mark 9.9.9.9 Crew green",
        "Lists of 9.9.9.9: Friends, Crew",
    ] {
        assert!(is_drawn(window, mark), "{mark}");
    }
    let [sidebar, table] = ["Sidebar Friends blue", "Mark 9.9.9.9 Friends blue"].map(|mark| {
        window
            .debug_bounds(mark)
            .unwrap_or_else(|| panic!("{mark} is drawn"))
            .size
            .width
    });
    assert!(
        table < sidebar,
        "a row's list mark is smaller than the sidebar's"
    );
    click(window, "Address of 9.9.9.9: 9.9.9.9");
    let details = window
        .debug_bounds("Details Friends blue")
        .expect("the details mark Friends")
        .size
        .width;
    assert!(
        details < sidebar,
        "a details list mark is smaller than the sidebar's"
    );
    assert!(is_drawn(window, "Details Crew green"));
}

#[gpui::test]
fn clicking_a_saved_person_who_is_not_here_opens_their_details(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = capturing(app, engine_keeping(&scratch, hearing(&[HERE])), 1);
    save(&shell, window, vec![label(AWAY, "Quad")]);
    click(window, "All saved");
    click(window, "Label of 9.9.9.9: Quad");
    assert!(is_drawn(
        window,
        "This address isn't in the current capture."
    ));
    assert!(is_drawn(window, "Details Country: United States"));
    assert!(!is_drawn(window, "Section Traffic"));
}

#[gpui::test]
fn a_narrow_saved_table_hides_the_note_then_the_network(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = capturing(app, engine_keeping(&scratch, hearing(&[HERE])), 1);
    save(
        &shell,
        window,
        vec![label(HERE, "Resolver"), note(AWAY, "Quad")],
    );
    click(window, "All saved");
    assert!(is_drawn(window, "heading Note"));
    assert!(is_drawn(window, "heading Network"));
    click(window, "Label of 8.8.8.8: Resolver");
    assert!(!is_drawn(window, "heading Note"));
    assert!(is_drawn(window, "heading Network"));
    window.simulate_resize(size(px(1080.0), px(680.0)));
    window.run_until_parked();
    assert!(!is_drawn(window, "heading Network"));
    window.simulate_keystrokes("escape");
    window.run_until_parked();
    assert!(is_drawn(window, "heading Network"));
    assert!(!is_drawn(window, "heading Note"));
}
