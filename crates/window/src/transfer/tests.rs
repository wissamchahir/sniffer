use crate::tests::{
    capturing, click, engine_keeping, hearing, is_drawn, label, listed, note, refresh, save,
};
use gpui::{Entity, TestAppContext, VisualTestContext};
use sniffer_engine::storage::{NotebookFile, PeerNotes};
use sniffer_engine::testing::Scratch;
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};

use crate::shell::Shell;

const RESOLVER: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
const FRIEND: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
const RIVAL: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 4));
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
        "Labels and notes that differ",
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
    assert!(!is_drawn(window, "Labels and notes that differ"));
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
        "Exported 1 label, 1 note and 1 list entry to export.json."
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
