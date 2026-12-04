use super::{Choice, Combination, Keymap, Keys, Source, recorded, written};
use crate::palette::System;
use crate::settings::Category;
use crate::sidebar::Place;
use crate::tests::{click, engine_keeping, is_drawn, open_on};
use crate::wording;
use gpui::{Keystroke, Modifiers, TestAppContext, VisualTestContext};
use sniffer_engine::setting::WindowWord;
use sniffer_engine::storage::SettingValue;
use sniffer_engine::testing::{Scratch, TestCapture};
use std::collections::BTreeMap;
use strum::VariantArray as _;

const ARCHITECTURE: &str = include_str!("../../../../docs/development/architecture.md");
const KEYS_HEADING: &str = "### Commands and keys";
const CATEGORIES_LEAD: &str = "Settings replaces the sidebar with";
const BACK_KEYS: &str = if cfg!(target_os = "macos") {
    "cmd-alt-["
} else {
    "alt-left"
};
const PALETTE_KEYS: &str = if cfg!(target_os = "macos") {
    "cmd-shift-p"
} else {
    "ctrl-shift-p"
};
const PALETTE_AT_FIRST: &str = if cfg!(target_os = "macos") {
    "Command palette \u{21E7}\u{2318}P"
} else {
    "Command palette Ctrl+Shift+P"
};
const NEXT_ROW_AT_FIRST: &str = if cfg!(target_os = "macos") {
    "Highlight the next row in a list \u{2303}N"
} else {
    "Highlight the next row in a list Ctrl+N"
};
const NEXT_ROW_CHANGED: &str = "Highlight the next row in a list F2";
const PALETTE_CHANGED: &str = if cfg!(target_os = "macos") {
    "Command palette \u{2325}\u{2318}["
} else {
    "Command palette Alt+Left"
};
const PALETTE_FIELD: &str = "Field Search commands, settings, pages, lists and peers";
const ZOOM_AT_FIRST: &str = if cfg!(target_os = "macos") {
    "Zoom table \u{21E7}\u{2318}\u{21A9}"
} else {
    "Zoom table Ctrl+Shift+Enter"
};
const GO_TO_WRITTEN: &str = if cfg!(target_os = "macos") {
    "\u{2318}K"
} else {
    "Ctrl+K"
};

const CONFIRM_KEYS: &str = if cfg!(target_os = "macos") {
    "cmd-enter"
} else {
    "ctrl-enter"
};
const ZOOM_ROW_AT_FIRST: &str = if cfg!(target_os = "macos") {
    "Keys Zoom table \u{21E7}\u{2318}\u{21A9}"
} else {
    "Keys Zoom table Ctrl+Shift+Enter"
};
const ZOOM_ROW_CHANGED: &str = if cfg!(target_os = "macos") {
    "Keys Zoom table \u{2325}\u{2318}["
} else {
    "Keys Zoom table Alt+Left"
};
const ZOOM_KEY_AT_FIRST: &str = if cfg!(target_os = "macos") {
    "Key \u{21E7}\u{2318}\u{21A9}"
} else {
    "Key Ctrl+Shift+Enter"
};
const ZOOM_SOURCE: &str = if cfg!(target_os = "macos") {
    "\u{21E7}\u{2318}\u{21A9} Uses its default key."
} else {
    "Ctrl+Shift+Enter Uses its default key."
};
const REMOVE_HINT: &str = if cfg!(target_os = "macos") {
    "Hint \u{232B} Remove"
} else {
    "Hint Delete Remove"
};

const ZOOM_ROW_ON_PAGE_UP: &str = if cfg!(target_os = "macos") {
    "Keys Zoom table \u{21DE}"
} else {
    "Keys Zoom table Page Up"
};

fn combination(text: &str) -> Combination {
    Combination::parse(text).expect("a key GPUI reads")
}

fn words(keymap: &Keymap, keys: &[Keys]) -> BTreeMap<WindowWord, WindowWord> {
    keys.iter()
        .filter_map(|&each| {
            let SettingValue::Window { name, value } = keymap.saved(each)? else {
                return None;
            };
            Some((name, value))
        })
        .collect()
}

fn word(text: &str) -> WindowWord {
    WindowWord::parse(text).expect("a word")
}

fn type_into(window: &mut VisualTestContext, field: &'static str, text: &str) {
    click(window, field);
    window.simulate_keystrokes(&["backspace"; 24].join(" "));
    window.simulate_input(text);
    window.run_until_parked();
}

#[test]
fn a_changed_or_removed_key_is_saved_as_a_window_choice_and_read_back() {
    let mut keymap = Keymap::default();
    keymap.set(
        Keys::Find,
        Some(Choice::Changed(combination("cmd-shift-["))),
        System::Mac,
    );
    keymap.set(Keys::Zoom, Some(Choice::Removed), System::Mac);
    let saved = words(&keymap, &[Keys::Find, Keys::Zoom, Keys::Palette]);
    assert_eq!(
        saved,
        BTreeMap::from([
            (word("shortcut-find"), word("73686966742d636d642d5b")),
            (word("shortcut-palette"), word("default")),
            (word("shortcut-zoom"), word("none")),
        ])
    );
    let read = Keymap::read(&saved);
    assert_eq!(read, keymap);
    assert_eq!(
        [Keys::Find, Keys::Zoom, Keys::Palette].map(|keys| read.source(keys)),
        [Source::Changed, Source::Removed, Source::Default]
    );
    assert_eq!(
        read.combinations(Keys::Find, System::Mac),
        [combination("cmd-shift-[")]
    );
    assert_eq!(read.combinations(Keys::Zoom, System::Mac), []);
}

#[test]
fn a_key_set_back_to_its_default_is_no_longer_a_change() {
    let mut keymap = Keymap::default();
    keymap.set(
        Keys::Find,
        Some(Choice::Changed(combination("cmd-f"))),
        System::Mac,
    );
    keymap.set(Keys::Columns, Some(Choice::Removed), System::Mac);
    assert_eq!(keymap, Keymap::default());
    keymap.set(Keys::Zoom, Some(Choice::Removed), System::Mac);
    keymap.set(Keys::Zoom, None, System::Mac);
    assert_eq!(keymap.source(Keys::Zoom), Source::Default);
    assert_eq!(
        keymap.combinations(Keys::Larger, System::Windows),
        [
            combination("ctrl-="),
            combination("ctrl-shift-="),
            combination("ctrl-+")
        ]
    );
}

#[test]
fn two_commands_on_one_key_name_each_other() {
    let mut keymap = Keymap::default();
    keymap.set(
        Keys::Columns,
        Some(Choice::Changed(combination("ctrl-k"))),
        System::Windows,
    );
    assert_eq!(keymap.sharing(Keys::Columns, System::Windows), [Keys::GoTo]);
    assert_eq!(keymap.sharing(Keys::GoTo, System::Windows), [Keys::Columns]);
    assert_eq!(keymap.sharing(Keys::GoTo, System::Mac), []);
}

#[test]
fn a_list_key_shares_its_key_only_with_the_other_list_key() {
    let mut keymap = Keymap::default();
    assert_eq!(keymap.sharing(Keys::ListPrevious, System::Windows), []);
    assert_eq!(keymap.sharing(Keys::GoTo, System::Windows), []);
    keymap.set(
        Keys::ListNext,
        Some(Choice::Changed(combination("ctrl-p"))),
        System::Windows,
    );
    assert_eq!(
        keymap.sharing(Keys::ListNext, System::Windows),
        [Keys::ListPrevious]
    );
}

#[gpui::test]
fn a_key_recorded_for_the_next_row_moves_the_palette_highlight(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    click(window, "Settings");
    type_into(window, "Field Search settings", "next row");
    assert!(is_drawn(window, NEXT_ROW_AT_FIRST));
    click(window, "Record Highlight the next row in a list");
    window.simulate_keystrokes("f2");
    window.run_until_parked();
    assert!(is_drawn(window, NEXT_ROW_CHANGED));
    for (pressed, expected) in [("ctrl-n", Place::History), ("f2", Place::Devices)] {
        window.simulate_keystrokes(PALETTE_KEYS);
        window.run_until_parked();
        window.simulate_input("open");
        window.run_until_parked();
        window.simulate_keystrokes(pressed);
        window.simulate_keystrokes("enter");
        window.run_until_parked();
        assert_eq!(
            shell.read_with(window, |view, _| view.place().clone()),
            expected,
            "{pressed}"
        );
    }
}

#[test]
fn a_recorded_key_keeps_its_modifiers_drops_fn_and_skips_a_lone_modifier() {
    let page_up = Keystroke {
        modifiers: Modifiers {
            function: true,
            ..Modifiers::none()
        },
        key: "pageup".to_owned(),
        key_char: None,
    };
    assert_eq!(recorded(&page_up), Some(combination("pageup")));
    let bracket = Keystroke {
        modifiers: Modifiers::command_shift(),
        key: "[".to_owned(),
        key_char: Some("{".to_owned()),
    };
    assert_eq!(recorded(&bracket), Some(combination("shift-cmd-[")));
    let shift = Keystroke {
        modifiers: Modifiers::shift(),
        key: "shift".to_owned(),
        key_char: None,
    };
    assert_eq!(recorded(&shift), None);
}

#[test]
fn each_system_writes_a_named_key_its_own_way() {
    let none = Modifiers::none();
    assert_eq!(written(none, "pageup", System::Mac), "\u{21DE}");
    assert_eq!(written(none, "pageup", System::Windows), "Page Up");
    assert_eq!(
        written(Modifiers::control(), "end", System::Windows),
        "Ctrl+End"
    );
    assert_eq!(written(Modifiers::command(), "[", System::Mac), "\u{2318}[");
}

#[gpui::test]
fn a_recorded_key_takes_over_a_command_stays_after_a_restart_and_warns_of_a_shared_key(
    app: &mut TestAppContext,
) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    click(window, "Settings");
    click(window, "Shortcuts");
    assert!(is_drawn(window, PALETTE_AT_FIRST));
    assert!(is_drawn(window, "Uses its default key."));
    click(window, "Record Command palette");
    assert!(is_drawn(window, "Recording Command palette"));
    window.simulate_keystrokes(BACK_KEYS);
    window.run_until_parked();
    assert_eq!(
        shell.read_with(window, |view, _| view.place().clone()),
        Place::Settings,
        "recording takes the key instead of going back"
    );
    assert!(!is_drawn(window, "Recording Command palette"));
    assert!(is_drawn(window, PALETTE_CHANGED));
    assert!(is_drawn(
        window,
        "Uses the key you set, and shares it with Navigate back."
    ));
    window.simulate_keystrokes("escape");
    window.run_until_parked();
    window.simulate_keystrokes(PALETTE_KEYS);
    window.run_until_parked();
    assert!(!is_drawn(window, PALETTE_FIELD), "the old key does nothing");
    window.simulate_keystrokes(BACK_KEYS);
    window.run_until_parked();
    assert!(is_drawn(window, PALETTE_FIELD), "the new key wins");
    let saved = shell.update(window, |view, _| {
        let choices = view
            .engine()
            .sniffer()
            .expect("the engine runs")
            .window_choices();
        view.engine_mut().stop();
        choices
    });
    let stored = if cfg!(target_os = "macos") {
        "616c742d636d642d5b"
    } else {
        "616c742d6c656674"
    };
    assert_eq!(saved.get(&word("shortcut-palette")), Some(&word(stored)));
    let (_, again) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    again.simulate_keystrokes(BACK_KEYS);
    again.run_until_parked();
    assert!(
        is_drawn(again, PALETTE_FIELD),
        "the key stays after a restart"
    );
}

#[gpui::test]
fn escape_stops_recording_and_a_row_removes_and_resets_its_key(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (_, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    click(window, "Settings");
    type_into(window, "Field Search settings", "zoom table");
    assert!(is_drawn(window, ZOOM_AT_FIRST));
    click(window, "Record Zoom table");
    window.simulate_keystrokes("escape");
    window.run_until_parked();
    assert!(!is_drawn(window, "Recording Zoom table"));
    assert!(is_drawn(window, ZOOM_AT_FIRST), "escape changes nothing");
    click(window, "Remove Zoom table");
    assert!(is_drawn(window, "Zoom table No shortcut"));
    assert!(is_drawn(window, "Has no key, because you removed it."));
    assert!(!is_drawn(window, "Remove Zoom table"));
    let middle = window
        .debug_bounds("Setting Zoom table")
        .expect("the row is drawn")
        .center();
    window.simulate_mouse_move(middle, None, Modifiers::none());
    window.run_until_parked();
    click(window, "Reset Zoom table");
    assert!(is_drawn(window, ZOOM_AT_FIRST));
}

#[gpui::test]
fn the_shortcuts_filter_by_a_written_key(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (_, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    click(window, "Settings");
    type_into(window, "Field Search settings", GO_TO_WRITTEN);
    assert!(is_drawn(window, "Setting Go to"));
    assert!(!is_drawn(window, "Setting Find a peer"));
}

fn open_step(window: &mut VisualTestContext) {
    window.simulate_keystrokes(CONFIRM_KEYS);
    window.run_until_parked();
    assert!(is_drawn(window, "Title Change shortcut for Zoom table"));
    assert!(is_drawn(window, "Recording Zoom table"));
}

#[gpui::test]
fn the_palette_records_or_removes_a_commands_key_from_its_row(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    window.simulate_keystrokes(PALETTE_KEYS);
    window.simulate_input("zoom table");
    window.run_until_parked();
    assert!(is_drawn(window, ZOOM_ROW_AT_FIRST));
    open_step(window);
    assert!(is_drawn(window, ZOOM_KEY_AT_FIRST));
    assert!(is_drawn(window, ZOOM_SOURCE));
    assert!(is_drawn(window, REMOVE_HINT));
    assert!(is_drawn(window, "Hint Esc Back"));
    window.simulate_keystrokes("escape");
    window.run_until_parked();
    assert!(
        is_drawn(window, ZOOM_ROW_AT_FIRST),
        "escape changes nothing"
    );
    open_step(window);
    window.simulate_keystrokes(BACK_KEYS);
    window.run_until_parked();
    assert_eq!(
        shell.read_with(window, |view, _| view.place().clone()),
        Place::Everyone,
        "the step takes the key instead of going back"
    );
    assert!(is_drawn(window, ZOOM_ROW_CHANGED));
    open_step(window);
    window.simulate_keystrokes("backspace");
    window.run_until_parked();
    assert!(is_drawn(window, "Command Zoom table"));
    assert!(!is_drawn(window, ZOOM_ROW_CHANGED));
    assert!(!is_drawn(window, ZOOM_ROW_AT_FIRST));
}

#[gpui::test]
fn change_shortcut_asks_which_command_and_records_page_up(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (_, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    window.simulate_keystrokes(PALETTE_KEYS);
    window.simulate_input("change shortcut");
    window.run_until_parked();
    assert!(is_drawn(window, "Command Change shortcut\u{2026}"));
    window.simulate_keystrokes("enter");
    window.run_until_parked();
    assert!(is_drawn(window, "Title Change shortcut"));
    window.simulate_input("zoom table");
    window.run_until_parked();
    window.simulate_keystrokes("enter");
    window.run_until_parked();
    assert!(is_drawn(window, "Title Change shortcut for Zoom table"));
    window.simulate_keystrokes("pageup");
    window.run_until_parked();
    assert!(!is_drawn(window, "Recording Zoom table"));
    window.simulate_keystrokes(PALETTE_KEYS);
    window.simulate_input("zoom table");
    window.run_until_parked();
    assert!(is_drawn(window, ZOOM_ROW_ON_PAGE_UP));
}

fn cells(line: &str) -> Vec<String> {
    line.trim()
        .trim_matches('|')
        .split('|')
        .map(|cell| cell.trim().to_owned())
        .collect()
}

fn documented_keys() -> Vec<Vec<String>> {
    ARCHITECTURE
        .lines()
        .skip_while(|line| *line != KEYS_HEADING)
        .skip(1)
        .take_while(|line| !line.starts_with('#'))
        .filter(|line| line.starts_with('|') && !line.starts_with("| -"))
        .skip(1)
        .map(cells)
        .collect()
}

fn defaults_written(keys: Keys, system: System) -> String {
    keys.defaults(system)
        .iter()
        .map(|text| {
            Combination::parse(text)
                .expect("a default key parses")
                .written(system)
        })
        .collect::<Vec<_>>()
        .join(", ")
}

#[test]
fn the_architecture_doc_lists_every_command_with_its_default_keys() {
    let expected: Vec<Vec<String>> = Keys::all()
        .into_iter()
        .map(|keys| {
            vec![
                wording::shortcut(keys),
                defaults_written(keys, System::Mac),
                defaults_written(keys, System::Windows),
            ]
        })
        .collect();
    let table: Vec<String> = expected
        .iter()
        .map(|row| format!("| {} |", row.join(" | ")))
        .collect();
    assert_eq!(
        documented_keys(),
        expected,
        "{KEYS_HEADING} in docs/development/architecture.md needs these rows:\n{}",
        table.join("\n")
    );
}

#[test]
fn the_architecture_doc_names_every_settings_category_in_order() {
    let line = ARCHITECTURE
        .lines()
        .find(|line| line.starts_with(CATEGORIES_LEAD))
        .expect("the doc names the Settings categories");
    let places: Vec<Option<usize>> = Category::VARIANTS
        .iter()
        .map(|category| line.find(wording::category(*category)))
        .collect();
    assert!(places.iter().all(Option::is_some), "{line}");
    assert!(places.is_sorted(), "{line}");
}
