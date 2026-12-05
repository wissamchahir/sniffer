use crate::tests::{
    capturing, click, engine, engine_keeping, hearing, is_drawn, refresh, right_click,
};
use gpui::{Entity, TestAppContext, VisualTestContext};
use sniffer_engine::capture::Observation;
use sniffer_engine::datagram::{Datagram, Direction, Header};
use sniffer_engine::local_time::{LocalTime, PeerTime, Weekday};
use sniffer_engine::location::Zone;
use sniffer_engine::setting::WindowWord;
use sniffer_engine::setting::{PlaceColumn, PlaceColumns};
use sniffer_engine::source::{Origin, Source, Sourced, built_at};
use sniffer_engine::storage::PeerNotes;
use sniffer_engine::testing::{Opening, Scratch, TestCapture, TestEngine, wi_fi};
use sniffer_engine::text;
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

use crate::choices::Addresses;
use crate::details::{Fact, facts};
use crate::engine::Engine;
use crate::keymap::Keys;
use crate::palette::System;
use crate::shell::Shell;

const RESOLVER: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
const ROW: &str = "Address of 8.8.8.8: 8.8.8.8";

const UNDO_KEYS: &str = if cfg!(target_os = "macos") {
    "Keys Undo \u{2318}Z"
} else {
    "Keys Undo Ctrl+Z"
};

fn notes(shell: &Entity<Shell>, window: &VisualTestContext) -> PeerNotes {
    shell.read_with(window, |view, _| {
        view.engine()
            .sniffer()
            .expect("the engine runs")
            .notes(RESOLVER)
            .expect("the notebook reads")
    })
}

fn type_into(window: &mut VisualTestContext, field: &'static str, text: &str) {
    click(window, field);
    window.simulate_input(text);
    window.simulate_keystrokes("enter");
    window.run_until_parked();
}

#[gpui::test]
fn selecting_a_row_shows_the_engines_facts_with_their_sources(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (_, window) = capturing(app, engine_keeping(&scratch, hearing(&[RESOLVER])), 1);
    assert!(!is_drawn(window, "Close details"));
    click(window, ROW);
    for fact in [
        "Section Location",
        "Details Country: United States",
        "Section Network",
        "Details Network: Google LLC (AS15169)",
        "Details IP type: Hosting",
        "Details IP version: IPv4",
        "Details Port: UDP 3074",
        "Section Traffic",
        "Details Received: 100 B",
        "Details Sent: 100 B",
        "Details Seen before: Never",
        "Section Your notes",
        "Field Label",
        "Field Note",
        "Field New list",
    ] {
        assert!(is_drawn(window, fact), "{fact} is drawn");
    }
    assert!(!is_drawn(
        window,
        "This address isn't in the current capture."
    ));
}

#[gpui::test]
fn a_fact_shows_its_source_only_while_show_sources_is_on(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = capturing(app, engine_keeping(&scratch, hearing(&[RESOLVER])), 1);
    click(window, ROW);
    let source: &'static str = format!(
        "Source Country: From DB-IP dbip-country-lite, {}",
        text::date(built_at())
    )
    .leak();
    assert!(is_drawn(window, "Details Country: United States"));
    assert!(!is_drawn(window, source));
    click(window, "Settings");
    click(window, "Table");
    click(window, "Advanced settings");
    click(window, "Show sources Off");
    assert!(is_drawn(window, "Show sources On"));
    click(window, "Back");
    assert!(is_drawn(window, source), "{source} is drawn");
    assert!(is_drawn(window, "Source IP version: From the IP header"));
    assert!(is_drawn(
        window,
        "Source Port: From the UDP header of the newest packet"
    ));
    let saved = shell.update(window, |view, _| {
        let choices = view
            .engine()
            .sniffer()
            .expect("the engine runs")
            .window_choices();
        view.engine_mut().stop();
        choices
    });
    let word = |text| WindowWord::parse(text).expect("a word");
    assert_eq!(saved.get(&word("sources")), Some(&word("shown")));
    let (_, again) = capturing(app, engine_keeping(&scratch, hearing(&[RESOLVER])), 1);
    click(again, ROW);
    assert!(is_drawn(again, source), "{source} is drawn after a restart");
}

fn received_with_hop_limits(limits: &[u8]) -> TestCapture {
    let sent = Observation::Datagram(Datagram::sample(RESOLVER));
    let received = limits.iter().map(|&hop_limit| {
        Observation::Datagram(Datagram {
            direction: Direction::Received,
            header: Some(Header {
                hop_limit,
                differentiated_services: 0,
                congestion: 0,
                fragmentation: None,
            }),
            ..Datagram::sample(RESOLVER)
        })
    });
    let packets = [sent].into_iter().chain(received).collect();
    TestCapture::with(vec![wi_fi()], Opening::Delivers(packets))
}

#[gpui::test]
fn the_hops_come_from_the_hop_limit_of_received_packets(app: &mut TestAppContext) {
    let (_, window) = capturing(app, engine(received_with_hop_limits(&[52])), 1);
    click(window, ROW);
    assert!(is_drawn(window, "Details Hops: 12"));
}

#[gpui::test]
fn the_hops_count_each_change_of_route(app: &mut TestAppContext) {
    let (_, window) = capturing(app, engine(received_with_hop_limits(&[52, 51])), 1);
    click(window, ROW);
    assert!(is_drawn(window, "Details Hops: 13, 1 change"));
}

#[gpui::test]
fn a_closed_group_hides_its_facts_and_stays_closed_after_a_restart(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = capturing(app, engine_keeping(&scratch, hearing(&[RESOLVER])), 1);
    click(window, ROW);
    click(window, "Section Network");
    assert!(!is_drawn(window, "Details IP version: IPv4"));
    assert!(is_drawn(window, "Details Country: United States"));
    click(window, "Section Your notes");
    assert!(!is_drawn(window, "Field Label"));
    click(window, "Section Your notes");
    assert!(is_drawn(window, "Field Label"));
    refresh(&shell, window);
    let saved = shell.update(window, |view, _| {
        let choices = view
            .engine()
            .sniffer()
            .expect("the engine runs")
            .window_choices();
        view.engine_mut().stop();
        choices
    });
    let word = |text| WindowWord::parse(text).expect("a word");
    assert_eq!(
        saved.get(&word("details-group-network")),
        Some(&word("closed"))
    );
    assert_eq!(saved.get(&word("details-group-notes")), Some(&word("open")));
    let (_, again) = capturing(app, engine_keeping(&scratch, hearing(&[RESOLVER])), 1);
    click(again, ROW);
    assert!(is_drawn(again, "Section Network"));
    assert!(!is_drawn(again, "Details IP version: IPv4"));
    assert!(is_drawn(again, "Field Label"));
    click(again, "Section Network");
    assert!(is_drawn(again, "Details IP version: IPv4"));
}

fn copied(window: &VisualTestContext) -> Option<String> {
    let item = window.read_from_clipboard()?;
    item.text()
}

#[gpui::test]
fn copy_in_a_values_menu_copies_that_value(app: &mut TestAppContext) {
    let (_, window) = capturing(app, engine(hearing(&[RESOLVER])), 1);
    click(window, ROW);
    right_click(window, "Details Network: Google LLC (AS15169)");
    click(window, "Menu Copy network");
    assert_eq!(copied(window).as_deref(), Some("Google LLC (AS15169)"));
    assert!(!is_drawn(window, "Menu Copy network"));
    right_click(window, "Details Port: UDP 3074");
    click(window, "Menu Copy port");
    assert_eq!(copied(window).as_deref(), Some("UDP 3074"));
}

#[gpui::test]
fn the_palette_copies_each_value_of_the_shown_peer(app: &mut TestAppContext) {
    let (_, window) = capturing(app, engine(hearing(&[RESOLVER])), 1);
    click(window, ROW);
    for (typed, value) in [("Copy port", "UDP 3074"), ("Copy IP version", "IPv4")] {
        window.simulate_keystrokes(Keys::Palette.binding(System::CURRENT));
        window.run_until_parked();
        window.simulate_input(typed);
        window.run_until_parked();
        window.simulate_keystrokes("enter");
        window.run_until_parked();
        assert_eq!(copied(window).as_deref(), Some(value));
    }
}

#[gpui::test]
fn the_more_button_opens_the_row_menu_for_the_shown_peer(app: &mut TestAppContext) {
    let (shell, window) = capturing(app, engine(hearing(&[RESOLVER])), 1);
    click(window, ROW);
    click(window, "More actions");
    for entry in [
        "Menu Copy address",
        "Menu Copy row",
        "Menu Label",
        "Menu Hide this address",
    ] {
        assert!(is_drawn(window, entry), "{entry} is drawn");
    }
    click(window, "Menu Copy address");
    assert_eq!(copied(window).as_deref(), Some("8.8.8.8"));
    assert_eq!(
        shell.read_with(window, |view, _| view.selected()),
        Some(RESOLVER)
    );
}

#[gpui::test]
fn the_copy_keys_copy_the_selected_row_but_text_in_a_field(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (_, window) = capturing(app, engine_keeping(&scratch, hearing(&[RESOLVER])), 1);
    click(window, ROW);
    window.simulate_keystrokes(Keys::Copy.binding(System::CURRENT));
    window.run_until_parked();
    assert_eq!(copied(window).as_deref(), Some("8.8.8.8"));
    click(window, "Field Label");
    window.simulate_input("Rival");
    window.simulate_keystrokes(match System::CURRENT {
        System::Mac => "cmd-a",
        System::Windows => "ctrl-a",
    });
    window.simulate_keystrokes(Keys::Copy.binding(System::CURRENT));
    window.run_until_parked();
    assert_eq!(copied(window).as_deref(), Some("Rival"));
}

#[gpui::test]
fn escape_closes_the_details(app: &mut TestAppContext) {
    let (_, window) = capturing(app, engine(hearing(&[RESOLVER])), 1);
    click(window, ROW);
    assert!(is_drawn(window, "Close details"));
    window.simulate_keystrokes("escape");
    window.run_until_parked();
    assert!(!is_drawn(window, "Close details"));
}

#[gpui::test]
fn the_close_button_closes_the_details(app: &mut TestAppContext) {
    let (shell, window) = capturing(app, engine(hearing(&[RESOLVER])), 1);
    click(window, ROW);
    click(window, "Close details");
    assert!(!is_drawn(window, "Section Your notes"));
    assert_eq!(shell.read_with(window, |view, _| view.selected()), None);
}

#[gpui::test]
fn copy_address_copies_the_address(app: &mut TestAppContext) {
    let (_, window) = capturing(app, engine(hearing(&[RESOLVER])), 1);
    click(window, ROW);
    click(window, "Copy address");
    assert_eq!(
        window.read_from_clipboard().and_then(|item| item.text()),
        Some("8.8.8.8".to_owned())
    );
}

#[gpui::test]
fn typing_a_label_and_a_note_saves_them(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = capturing(app, engine_keeping(&scratch, hearing(&[RESOLVER])), 1);
    click(window, ROW);
    type_into(window, "Field Label", "Rival");
    type_into(window, "Field Note", "Sends a lot");
    shell.update(window, |view, view_context| {
        view.show_all_columns(view_context);
    });
    refresh(&shell, window);
    let saved = notes(&shell, window);
    assert_eq!(saved.label.as_deref(), Some("Rival"));
    assert_eq!(saved.note.as_deref(), Some("Sends a lot"));
    assert!(is_drawn(window, "Label of 8.8.8.8: Rival"));
    assert!(is_drawn(window, "Note of 8.8.8.8: Sends a lot"));
}

#[gpui::test]
fn a_long_note_wraps_over_as_many_lines_as_it_needs(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = capturing(app, engine_keeping(&scratch, hearing(&[RESOLVER])), 1);
    click(window, ROW);
    let height = |drawn: &mut VisualTestContext| {
        f32::from(
            drawn
                .debug_bounds("Field Note")
                .expect("the note is drawn")
                .size
                .height,
        )
    };
    let empty = height(window);
    let long = "Joins every lobby we play in, always on the same port, and leaves right after the first heist finale every single time.";
    type_into(window, "Field Note", long);
    refresh(&shell, window);
    assert_eq!(notes(&shell, window).note.as_deref(), Some(long));
    assert!(
        height(window) > empty * 2.0,
        "the note grew from {empty} to {}",
        height(window)
    );
}

#[gpui::test]
fn a_new_list_adds_the_peer_and_its_toggle_takes_it_off(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = capturing(app, engine_keeping(&scratch, hearing(&[RESOLVER])), 1);
    click(window, ROW);
    type_into(window, "Field New list", "Friends");
    refresh(&shell, window);
    assert_eq!(
        notes(&shell, window).lists,
        BTreeSet::from(["Friends".to_owned()])
    );
    click(window, "List Friends");
    refresh(&shell, window);
    assert_eq!(notes(&shell, window).lists, BTreeSet::new());
}

#[gpui::test]
fn a_window_without_a_notebook_says_why_in_your_notes(app: &mut TestAppContext) {
    let sniffer = TestEngine::default()
        .capturing(hearing(&[RESOLVER]))
        .build()
        .expect("the engine starts");
    let (_, window) = capturing(app, Engine::running(sniffer), 1);
    click(window, ROW);
    assert!(is_drawn(
        window,
        "Sniffer can't find its folders, so it can't open your notebook."
    ));
    assert!(!is_drawn(window, "Field Label"));
}

#[test]
fn traffic_figures_and_the_hostname_read_in_figures_while_words_do_not() {
    let facts = [
        Fact::Country,
        Fact::City,
        Fact::Network,
        Fact::Organization,
        Fact::Type,
        Fact::Version,
        Fact::Hostname,
        Fact::Port,
        Fact::Hops,
        Fact::Received,
        Fact::Sent,
        Fact::LastPacket,
        Fact::Stayed,
        Fact::SeenBefore,
        Fact::Sniffs,
        Fact::PastDay,
        Fact::PastWeek,
        Fact::PastMonth,
        Fact::PastYear,
        Fact::FirstSeen,
        Fact::LastSeen,
    ];
    let figures: Vec<Fact> = facts.into_iter().filter(|fact| fact.is_figures()).collect();
    assert_eq!(
        figures,
        [
            Fact::Hostname,
            Fact::Port,
            Fact::Hops,
            Fact::Received,
            Fact::Sent,
            Fact::LastPacket,
            Fact::Stayed,
        ]
    );
}

fn undo_from_the_palette(shell: &Entity<Shell>, window: &mut VisualTestContext) {
    window.simulate_keystrokes(Keys::Palette.binding(System::CURRENT));
    window.simulate_input("undo");
    window.run_until_parked();
    assert!(is_drawn(window, UNDO_KEYS));
    window.simulate_keystrokes("enter");
    window.run_until_parked();
    refresh(shell, window);
}

#[gpui::test]
fn undo_brings_back_the_note_then_the_label_and_then_does_nothing(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = capturing(app, engine_keeping(&scratch, hearing(&[RESOLVER])), 1);
    click(window, ROW);
    type_into(window, "Field Label", "Rival");
    type_into(window, "Field Note", "Sends a lot");
    refresh(&shell, window);
    assert_eq!(notes(&shell, window).note.as_deref(), Some("Sends a lot"));
    undo_from_the_palette(&shell, window);
    let saved = notes(&shell, window);
    assert_eq!(saved.label.as_deref(), Some("Rival"));
    assert_eq!(saved.note, None);
    undo_from_the_palette(&shell, window);
    assert_eq!(notes(&shell, window), PeerNotes::default());
    undo_from_the_palette(&shell, window);
    assert_eq!(notes(&shell, window), PeerNotes::default());
    window.simulate_keystrokes("escape");
    window.run_until_parked();
    refresh(&shell, window);
    assert_eq!(
        notes(&shell, window),
        PeerNotes::default(),
        "closing the details saves the emptied fields, not the undone text"
    );
}

#[gpui::test]
fn the_undo_keys_in_a_field_undo_its_typing_and_leave_the_notebook(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = capturing(app, engine_keeping(&scratch, hearing(&[RESOLVER])), 1);
    click(window, ROW);
    type_into(window, "Field Label", "Rival");
    refresh(&shell, window);
    window.simulate_input(" two");
    window.simulate_keystrokes(Keys::Undo.binding(System::CURRENT));
    window.run_until_parked();
    refresh(&shell, window);
    assert_eq!(notes(&shell, window).label.as_deref(), Some("Rival"));
    window.simulate_keystrokes("enter");
    window.run_until_parked();
    refresh(&shell, window);
    assert_eq!(notes(&shell, window).label.as_deref(), Some("Rival"));
    window.simulate_keystrokes(Keys::Palette.binding(System::CURRENT));
    window.run_until_parked();
    window.simulate_keystrokes("escape");
    window.run_until_parked();
    window.simulate_keystrokes(Keys::Undo.binding(System::CURRENT));
    window.run_until_parked();
    refresh(&shell, window);
    assert_eq!(notes(&shell, window).label, None);
}

#[gpui::test]
fn the_details_name_the_peers_time_zone_and_local_time_only_while_its_column_is_on(
    app: &mut TestAppContext,
) {
    let scratch = Scratch::new();
    let (shell, window) = capturing(app, engine_keeping(&scratch, hearing(&[RESOLVER])), 1);
    let (sighting, now) = shell.read_with(window, |view, _| {
        let current = view.engine().view().expect("the engine shows a view");
        (
            current
                .sightings
                .rows
                .iter()
                .find(|row| row.address == RESOLVER)
                .cloned()
                .expect("the resolver is in the capture"),
            current.now,
        )
    });
    let peer_time = PeerTime {
        zone: Sourced {
            value: Zone::named("Europe/Helsinki"),
            source: Source {
                origin: Origin::Rdap,
                as_of: now,
            },
        },
        time: Some(LocalTime {
            weekday: Weekday::Saturday,
            hour: 22,
            minute: 5,
            utc_offset_minutes: 120,
        }),
    };
    let worded = |columns: PlaceColumns| -> Vec<(Fact, String)> {
        facts(
            &sighting,
            now,
            (Some(columns), Addresses::Shown, Some(&peer_time)),
        )
        .into_iter()
        .filter(|row| matches!(row.fact, Fact::Zone | Fact::LocalTime))
        .map(|row| (row.fact, row.value))
        .collect()
    };
    assert_eq!(
        worded(PlaceColumns::default().with(PlaceColumn::Zone, true)),
        [
            (Fact::Zone, "Europe/Helsinki".to_owned()),
            (Fact::LocalTime, "Saturday 22:05, UTC+2".to_owned()),
        ]
    );
    assert_eq!(worded(PlaceColumns::default()), []);
}
