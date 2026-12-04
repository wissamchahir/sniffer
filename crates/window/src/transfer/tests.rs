use crate::engine::{Engine, Unstarted};
use crate::keymap::Keys;
use crate::palette::Press;
use crate::tests::{
    activate, capturing, click, engine_keeping, hearing, is_drawn, label, listed, note, open_on,
    refresh, save,
};
use gpui::{Entity, Modifiers, MouseButton, TestAppContext, VisualTestContext};
use sniffer_engine::export::Fields;
use sniffer_engine::storage::{Edit, ListColor, ListName, NotebookFile, PeerNotes};
use sniffer_engine::testing::{Scratch, TestCapture};
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use strum::VariantArray as _;

use crate::choices::Toward;
use crate::peers::Column;
use crate::shell::Shell;

const RESOLVER: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
const FRIEND: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
const RIVAL: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 4));
const DOCUMENTATION: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
const FILE: &str = "{\"format\":\"sniffer-notebook\",\"version\":1,\
    \"labels\":{\"203.0.113.7\":\"Teammate\",\"198.51.100.4\":\"Rival\"},\
    \"notes\":{},\"lists\":{\"198.51.100.4\":[\"Avoid\"]}}";

fn notes(shell: &Entity<Shell>, window: &VisualTestContext, peer: IpAddr) -> PeerNotes {
    shell.read_with(window, |view, _| {
        view.engine()
            .sniffer()
            .expect("the engine runs")
            .notes(peer)
            .expect("the notebook reads")
    })
}

fn choose_file(window: &mut VisualTestContext, path: &Path) {
    click(window, "Import");
    let chosen = path.to_path_buf();
    window.simulate_path_prompt_response(move |_| Some(vec![chosen]));
    window.run_until_parked();
}

fn written(scratch: &Scratch) -> PathBuf {
    let path = scratch.path().join("notebook.json");
    fs::write(&path, FILE).expect("the test file saves");
    path
}

fn opened_with_a_friend<'app>(
    app: &'app mut TestAppContext,
    scratch: &Scratch,
) -> (Entity<Shell>, &'app mut VisualTestContext) {
    let (shell, window) = capturing(app, engine_keeping(scratch, hearing(&[RESOLVER])), 1);
    save(&shell, window, vec![label(FRIEND, "Friend")]);
    click(window, "All saved 1");
    (shell, window)
}

#[gpui::test]
fn an_import_shows_what_it_adds_and_keeps_yours_by_default(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = opened_with_a_friend(app, &scratch);
    choose_file(window, &written(&scratch));
    for cell in [
        "Import saved people",
        "Labels Add: 1",
        "Labels Keep: 1",
        "Labels Replace: 0",
        "List entries Add: 1",
        "Labels, notes and list colors that differ",
        "Keep mine",
        "Use the file\u{2019}s",
    ] {
        assert!(is_drawn(window, cell), "{cell} is drawn");
    }
    assert_eq!(
        notes(&shell, window, RIVAL).label,
        None,
        "a preview changes nothing"
    );
    click(window, "Import");
    refresh(&shell, window);
    assert!(is_drawn(
        window,
        "Imported notebook.json. Sniffer added 2 entries, kept 1 and replaced 0."
    ));
    assert_eq!(
        notes(&shell, window, FRIEND).label.as_deref(),
        Some("Friend")
    );
    assert_eq!(notes(&shell, window, RIVAL).label.as_deref(), Some("Rival"));
    assert!(is_drawn(window, "Avoid 1"));
}

#[gpui::test]
fn tab_moves_through_the_import_preview_alone(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = opened_with_a_friend(app, &scratch);
    choose_file(window, &written(&scratch));
    let mut passed = Vec::new();
    loop {
        window.simulate_keystrokes("tab");
        window.run_until_parked();
        let focused = window.update(|drawn, shown| drawn.focused(shown));
        if passed.contains(&focused) {
            break;
        }
        passed.push(focused);
    }
    assert_eq!(
        passed.len(),
        4,
        "Keep mine, Use the file\u{2019}s, Cancel and Import"
    );
    window.simulate_keystrokes("tab tab");
    activate(window, "space");
    assert!(!is_drawn(window, "Import saved people"));
    assert_eq!(notes(&shell, window, RIVAL).label, None);
}

#[gpui::test]
fn an_import_can_use_the_files_labels(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = opened_with_a_friend(app, &scratch);
    choose_file(window, &written(&scratch));
    click(window, "Use the file\u{2019}s");
    assert!(is_drawn(window, "Labels Replace: 1"));
    assert!(is_drawn(window, "Labels Keep: 0"));
    click(window, "Import");
    refresh(&shell, window);
    assert!(is_drawn(
        window,
        "Imported notebook.json. Sniffer added 2 entries, kept 0 and replaced 1."
    ));
    assert_eq!(
        notes(&shell, window, FRIEND).label.as_deref(),
        Some("Teammate")
    );
}

#[gpui::test]
fn an_import_with_nothing_new_says_so_and_escape_cancels_it(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = opened_with_a_friend(app, &scratch);
    save(
        &shell,
        window,
        vec![
            label(FRIEND, "Teammate"),
            label(RIVAL, "Rival"),
            listed(RIVAL, "Avoid"),
        ],
    );
    choose_file(window, &written(&scratch));
    assert!(is_drawn(
        window,
        "This file has nothing to add to your saved people."
    ));
    assert!(!is_drawn(
        window,
        "Labels, notes and list colors that differ"
    ));
    window.simulate_keystrokes("escape");
    window.run_until_parked();
    assert!(!is_drawn(window, "Import saved people"));
}

#[gpui::test]
fn a_file_that_is_not_a_notebook_is_refused(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (_, window) = opened_with_a_friend(app, &scratch);
    let path = scratch.path().join("peers.csv");
    fs::write(&path, "address,label").expect("the test file saves");
    choose_file(window, &path);
    assert!(is_drawn(
        window,
        "Sniffer couldn't import peers.csv, because it isn't JSON."
    ));
    assert!(!is_drawn(window, "Import saved people"));
}

#[gpui::test]
fn an_export_saves_a_file_that_imports_as_the_same_notebook(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = opened_with_a_friend(app, &scratch);
    save(
        &shell,
        window,
        vec![note(FRIEND, "Plays at night"), listed(RIVAL, "Avoid")],
    );
    click(window, "Export");
    let path = scratch.path().join("export.json");
    let chosen = path.clone();
    window.simulate_new_path_selection(move |_| Some(chosen));
    window.run_until_parked();
    assert!(is_drawn(
        window,
        "Exported 1 label, 1 note, 1 list and 1 list entry to export.json."
    ));
    let read = NotebookFile::read_limited(fs::File::open(&path).expect("the export exists"))
        .expect("the export reads as a notebook");
    let saved = shell.read_with(window, |view, _| {
        view.engine()
            .sniffer()
            .expect("the engine runs")
            .notebook_file()
            .expect("the notebook reads")
    });
    assert_eq!(read, saved);
}

fn notebook_file(shell: &Entity<Shell>, window: &VisualTestContext) -> NotebookFile {
    shell.read_with(window, |view, _| {
        view.engine()
            .sniffer()
            .expect("the engine runs")
            .notebook_file()
            .expect("the notebook reads")
    })
}

#[gpui::test]
fn an_export_imported_into_an_empty_notebook_gives_back_each_list_in_order_with_its_color(
    app: &mut TestAppContext,
) {
    let scratch = Scratch::new();
    let (shell, window) = opened_with_a_friend(app, &scratch);
    let name = |text: &str| ListName::parse(text).expect("a list name");
    save(
        &shell,
        window,
        vec![
            listed(RIVAL, "Avoid"),
            Edit::MakeList(name("Crew")),
            Edit::ColorList {
                list: name("Avoid"),
                color: ListColor::Green,
            },
            Edit::MoveList {
                list: name("Crew"),
                to: 0,
            },
        ],
    );
    click(window, "Export");
    let path = scratch.path().join("export.json");
    export_to(window, &path);
    assert!(is_drawn(
        window,
        "Exported 1 label, 0 notes, 2 lists and 1 list entry to export.json."
    ));
    let exported = notebook_file(&shell, window);
    shell.update(window, |view, _| view.engine_mut().stop());

    let empty = Scratch::new();
    let (fresh, again) = open_on(app, engine_keeping(&empty, TestCapture::opened()));
    run_command(again, "import");
    again.simulate_path_prompt_response(move |_| Some(vec![path]));
    again.run_until_parked();
    assert!(is_drawn(again, "Lists Add: 2"));
    assert!(is_drawn(again, "List entries Add: 1"));
    click(again, "Import");
    refresh(&fresh, again);
    assert!(is_drawn(
        again,
        "Imported export.json. Sniffer added 4 entries, kept 0 and replaced 0."
    ));
    assert_eq!(notebook_file(&fresh, again), exported);
    assert!(is_drawn(again, "Sidebar Crew amber"));
    assert!(is_drawn(again, "Sidebar Avoid green"));
}

#[gpui::test]
fn use_the_files_gives_a_list_the_files_color_and_keeps_its_place(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = opened_with_a_friend(app, &scratch);
    save(
        &shell,
        window,
        vec![listed(FRIEND, "Mates"), listed(RIVAL, "Avoid")],
    );
    let path = scratch.path().join("notebook.json");
    fs::write(
        &path,
        FILE.replace(
            "}}",
            "},\"saved_lists\":[{\"name\":\"Avoid\",\"color\":\"pink\"}]}",
        ),
    )
    .expect("the test file saves");
    choose_file(window, &path);
    assert!(is_drawn(window, "Lists Keep: 1"));
    assert!(is_drawn(
        window,
        "Labels, notes and list colors that differ"
    ));
    click(window, "Use the file\u{2019}s");
    assert!(is_drawn(window, "Lists Replace: 1"));
    click(window, "Import");
    refresh(&shell, window);
    assert!(is_drawn(window, "Sidebar Avoid pink"));
    assert!(is_drawn(window, "Sidebar Mates blue"));
    let names: Vec<String> = notebook_file(&shell, window)
        .saved_lists
        .iter()
        .map(|saved| saved.name.text().to_owned())
        .collect();
    assert_eq!(names, ["Mates", "Avoid"]);
}

#[gpui::test]
fn a_file_with_a_list_of_an_unknown_color_is_refused(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (_, window) = opened_with_a_friend(app, &scratch);
    let path = scratch.path().join("notebook.json");
    fs::write(
        &path,
        FILE.replace(
            "}}",
            "},\"saved_lists\":[{\"name\":\"Avoid\",\"color\":\"teal\"}]}",
        ),
    )
    .expect("the test file saves");
    choose_file(window, &path);
    assert!(is_drawn(
        window,
        "Sniffer couldn't import notebook.json, because one of its lists has a color Sniffer doesn't know."
    ));
    assert!(!is_drawn(window, "Import saved people"));
}

fn export_to(window: &VisualTestContext, path: &Path) {
    let chosen = path.to_path_buf();
    window.simulate_new_path_selection(move |_| Some(chosen));
    window.run_until_parked();
}

fn confirm(window: &mut VisualTestContext) {
    window.simulate_keystrokes("secondary-enter");
    window.run_until_parked();
}

fn run_command(window: &mut VisualTestContext, typed: &str) {
    window.dispatch_action(Press(Keys::Palette));
    window.run_until_parked();
    window.simulate_input(typed);
    window.run_until_parked();
    window.simulate_keystrokes("enter");
    window.run_until_parked();
}

#[gpui::test]
fn export_table_as_csv_asks_for_the_columns_with_the_shown_ones_ticked(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (_, window) = capturing(
        app,
        engine_keeping(&scratch, hearing(&[RESOLVER, DOCUMENTATION])),
        2,
    );
    run_command(window, "table as csv");
    for ticked in [
        "Ticked Address",
        "Ticked Label",
        "Ticked Country",
        "Ticked Network",
        "Ticked Received/s",
        "Ticked Sent/s",
        "Ticked Stayed",
        "Ticked Last packet",
        "Ticked Seen before",
    ] {
        assert!(is_drawn(window, ticked), "{ticked}");
    }
    for unticked in [
        "Unticked City",
        "Unticked Type",
        "Unticked Received",
        "Unticked Sent",
        "Unticked Note",
    ] {
        assert!(is_drawn(window, unticked), "{unticked}");
    }
    assert!(!is_drawn(window, "Ticked Traffic"));
    assert!(!is_drawn(window, "Unticked Traffic"));
    assert!(is_drawn(window, "Export 9 ticked"));
    confirm(window);
    let path = scratch.path().join("table.csv");
    export_to(window, &path);
    assert!(is_drawn(window, "Exported 2 peers to table.csv."));
    let text = fs::read_to_string(&path).expect("the export exists");
    let lines: Vec<&str> = text.split("\r\n").filter(|line| !line.is_empty()).collect();
    assert_eq!(lines.len(), 3, "a heading line and one line for each peer");
    assert_eq!(
        lines.first().copied(),
        Some(
            "address,label,country,network_number,network_name,received_rate_packets,\
             sent_rate_packets,session_stayed_seconds,last_packet,seen_before"
        )
    );
    let mut addresses: Vec<&str> = lines
        .iter()
        .skip(1)
        .filter_map(|line| line.split(',').next())
        .collect();
    addresses.sort_unstable();
    assert_eq!(addresses, ["203.0.113.9", "8.8.8.8"]);
}

#[gpui::test]
fn export_table_writes_only_the_ticked_columns_in_the_tables_order(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = capturing(app, engine_keeping(&scratch, hearing(&[RESOLVER])), 1);
    save(&shell, window, vec![note(RESOLVER, "Met in a lobby")]);
    shell.update(window, |view, view_context| {
        for _ in 0_u8..3 {
            view.nudge_column(Column::Country, Toward::Start, view_context);
        }
    });
    window.run_until_parked();
    let mut left = |text: &'static str| {
        window
            .debug_bounds(text)
            .unwrap_or_else(|| panic!("{text} is drawn"))
            .left()
    };
    assert!(left("heading Country") < left("heading Address"));
    run_command(window, "table as json");
    window.simulate_input("note");
    window.run_until_parked();
    window.simulate_keystrokes("enter");
    window.run_until_parked();
    assert!(is_drawn(window, "Ticked Note"));
    window.simulate_keystrokes("backspace backspace backspace backspace");
    window.simulate_input("label");
    window.run_until_parked();
    window.simulate_keystrokes("enter");
    window.run_until_parked();
    assert!(is_drawn(window, "Unticked Label"));
    confirm(window);
    let path = scratch.path().join("table.json");
    export_to(window, &path);
    assert!(is_drawn(window, "Exported 1 peer to table.json."));
    let text = fs::read_to_string(&path).expect("the export exists");
    let keys = [
        "country",
        "address",
        "network_number",
        "network_name",
        "received_rate_packets",
        "sent_rate_packets",
        "session_stayed_seconds",
        "last_packet",
        "seen_before",
        "note",
    ];
    let places: Vec<Option<usize>> = keys
        .iter()
        .map(|key| text.find(&format!("\"{key}\":")))
        .collect();
    assert!(places.iter().all(Option::is_some), "{text}");
    assert!(places.is_sorted(), "{text}");
    assert_eq!(text.matches("\":").count(), keys.len(), "{text}");
    assert!(text.starts_with("[{\"country\":"), "{text}");
    assert!(text.ends_with(",\"note\":\"Met in a lobby\"}]"), "{text}");
}

#[gpui::test]
fn export_table_refuses_when_no_column_is_ticked(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (_, window) = capturing(app, engine_keeping(&scratch, hearing(&[RESOLVER])), 1);
    run_command(window, "table as csv");
    window.simulate_keystrokes(
        "enter down enter down enter down down enter down down enter down enter \
         down down down enter down enter down enter",
    );
    window.run_until_parked();
    assert!(is_drawn(window, "Export 0 ticked"));
    confirm(window);
    assert!(is_drawn(
        window,
        "Refused Tick at least one column to export."
    ));
    assert!(is_drawn(window, "Confirm Export"));
    window.simulate_keystrokes("escape");
    window.run_until_parked();
    assert!(!is_drawn(window, "Confirm Export"));
}

#[gpui::test]
fn export_table_as_json_keeps_only_the_filtered_rows(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (_, window) = capturing(
        app,
        engine_keeping(&scratch, hearing(&[RESOLVER, DOCUMENTATION])),
        2,
    );
    let row = window
        .debug_bounds("Address of 8.8.8.8: 8.8.8.8")
        .expect("the row is drawn")
        .center();
    window.simulate_mouse_down(row, MouseButton::Right, Modifiers::none());
    window.simulate_mouse_up(row, MouseButton::Right, Modifiers::none());
    window.run_until_parked();
    click(window, "Menu Show only this country");
    run_command(window, "table as json");
    confirm(window);
    let path = scratch.path().join("table.json");
    export_to(window, &path);
    assert!(is_drawn(window, "Exported 1 peer to table.json."));
    let text = fs::read_to_string(&path).expect("the export exists");
    assert!(text.starts_with("[{\"address\":\"8.8.8.8\","));
    assert!(!text.contains("203.0.113.9"));
}

#[gpui::test]
fn export_table_covers_the_addresses_while_hide_addresses_is_on(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (_, window) = capturing(app, engine_keeping(&scratch, hearing(&[RESOLVER])), 1);
    click(window, "Settings");
    click(window, "Hide addresses Off");
    click(window, "Back");
    run_command(window, "table as csv");
    confirm(window);
    let csv = scratch.path().join("table.csv");
    export_to(window, &csv);
    let saved_csv = fs::read_to_string(&csv).expect("the export exists");
    assert!(saved_csv.contains("\r\n\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022},"));
    assert!(!saved_csv.contains("8.8.8.8"));
    run_command(window, "table as json");
    confirm(window);
    let json = scratch.path().join("table.json");
    export_to(window, &json);
    let saved_json = fs::read_to_string(&json).expect("the export exists");
    assert!(saved_json.starts_with("[{\"address\":\"\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}\","));
    assert!(!saved_json.contains("8.8.8.8"));
}

#[gpui::test]
fn export_table_in_settings_saves_the_table_even_when_it_is_empty(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (_, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    window.dispatch_action(Press(Keys::Settings));
    window.run_until_parked();
    click(window, "Data");
    click(window, "Export table as JSON");
    confirm(window);
    let path = scratch.path().join("empty.json");
    export_to(window, &path);
    assert!(is_drawn(window, "Exported 0 peers to empty.json."));
    assert_eq!(fs::read_to_string(&path).expect("the export exists"), "[]");
}

#[gpui::test]
fn export_table_says_why_when_sniffer_isnt_running(app: &mut TestAppContext) {
    let (_, window) = open_on(app, Engine::Unstarted(Unstarted::OnlyOnWindows));
    window.dispatch_action(Press(Keys::ExportCsv));
    window.run_until_parked();
    assert!(is_drawn(
        window,
        "Sniffer can't export the table, because it isn't running."
    ));
}

#[test]
fn every_column_with_text_names_fields_the_engine_writes() {
    for &column in Column::VARIANTS {
        let fields = column.fields();
        assert_eq!(
            Fields::named(fields.iter().copied())
                .names()
                .collect::<Vec<_>>(),
            fields,
            "{column:?}"
        );
        assert_eq!(fields.is_empty(), column == Column::Traffic, "{column:?}");
    }
}
