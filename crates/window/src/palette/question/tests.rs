use super::{Choice, Item, One, Picked, Prompt, Row, Several, Shown, Text};
use crate::keymap::Keys;
use crate::palette::{Command, System};
use crate::shell::Shell;
use crate::tests::{engine, is_drawn, open_on};
use gpui::{Entity, SharedString, TestAppContext, VisualTestContext};
use sniffer_engine::testing::TestCapture;
use std::cell::RefCell;
use std::rc::Rc;

const RETURN_RUNS: &str = if cfg!(target_os = "macos") {
    "Hint \u{21A9} Run"
} else {
    "Hint Enter Run"
};
const SECONDARY_CHANGES: &str = if cfg!(target_os = "macos") {
    "Hint \u{2318}\u{21A9} Change shortcut"
} else {
    "Hint Ctrl+Enter Change shortcut"
};
const RETURN_TICKS: &str = if cfg!(target_os = "macos") {
    "Hint \u{21A9} Tick"
} else {
    "Hint Enter Tick"
};
const SECONDARY_ADDS: &str = if cfg!(target_os = "macos") {
    "Hint \u{2318}\u{21A9} Add"
} else {
    "Hint Ctrl+Enter Add"
};
const RETURN_CREATES: &str = if cfg!(target_os = "macos") {
    "Hint \u{21A9} Create list"
} else {
    "Hint Enter Create list"
};

const TO_THE_END: &str = if cfg!(target_os = "macos") {
    "cmd-down"
} else {
    "ctrl-down"
};

const TO_THE_START: &str = if cfg!(target_os = "macos") {
    "cmd-up"
} else {
    "ctrl-up"
};

fn key(window: &mut VisualTestContext, name: &str) {
    window.simulate_keystrokes(name);
    window.run_until_parked();
}

fn typed(window: &mut VisualTestContext, text: &str) {
    window.simulate_input(text);
    window.run_until_parked();
}

fn ask(shell: &Entity<Shell>, window: &mut VisualTestContext, shown: Shown) {
    window.update(|opened, application| {
        shell.update(application, |view, view_context| {
            view.ask(shown, opened, view_context);
        });
    });
    window.run_until_parked();
}

fn highlighted(shell: &Entity<Shell>, window: &VisualTestContext) -> Option<Row> {
    shell.read_with(window, Shell::highlighted)
}

fn fruit(answers: &Rc<RefCell<Vec<u8>>>) -> Shown {
    let heard = Rc::clone(answers);
    Shown::One(One::new(
        Prompt::new("Fruit", "Filter fruit"),
        vec![
            (Item::new("Apple").with_subtitle("Red or green"), 1_u8),
            (Item::new("Banana").with_subtitle("Yellow"), 2_u8),
            (Item::new("Cherry"), 3_u8),
        ],
        move |_, chosen, _, _| {
            heard.borrow_mut().push(chosen);
            Ok(())
        },
    ))
}

fn baskets(answers: &Rc<RefCell<Vec<Picked<u8>>>>, is_refused: bool) -> Shown {
    let heard = Rc::clone(answers);
    let choice = |title: &str, value: u8, is_ticked: bool| Choice {
        item: Item::new(title.to_owned()),
        value,
        is_ticked,
    };
    Shown::Several(Several::new(
        (Prompt::new("Baskets", "Filter baskets"), "Add"),
        vec![choice("Picnic", 1_u8, true), choice("Market", 2_u8, false)],
        Some(|typed: &str| format!("New basket \u{201C}{typed}\u{201D}")),
        move |_, picked, _, _| {
            if is_refused {
                return Err(SharedString::from("That basket is full."));
            }
            heard.borrow_mut().push(picked);
            Ok(())
        },
    ))
}

#[gpui::test]
fn a_step_goes_back_to_the_row_the_user_was_on_and_escape_then_closes(app: &mut TestAppContext) {
    let (shell, window) = open_on(app, engine(TestCapture::opened()));
    key(window, Keys::Palette.binding(System::CURRENT));
    assert!(is_drawn(window, RETURN_RUNS));
    assert!(is_drawn(window, SECONDARY_CHANGES));
    typed(window, "new");
    for _ in 0_u8..8 {
        if highlighted(&shell, &*window) == Some(Row::Command(Command::NewList)) {
            break;
        }
        key(window, "down");
    }
    assert_eq!(
        highlighted(&shell, &*window),
        Some(Row::Command(Command::NewList))
    );
    assert!(is_drawn(window, "Command New list\u{2026}"));
    key(window, "enter");
    assert!(is_drawn(window, "Title New list"));
    assert!(is_drawn(window, "Field List name"));
    assert!(is_drawn(window, "Confirm Create list"));
    assert!(is_drawn(window, RETURN_CREATES));
    assert!(is_drawn(window, "Hint Esc Back"));
    assert!(!is_drawn(window, "Command New list\u{2026}"));
    key(window, "left");
    assert!(is_drawn(window, "Command New list\u{2026}"));
    assert!(!is_drawn(window, "Command Start capture"));
    assert_eq!(
        highlighted(&shell, &*window),
        Some(Row::Command(Command::NewList))
    );
    key(window, "enter");
    typed(window, "Cr");
    key(window, "left");
    assert!(is_drawn(window, "Field List name"));
    key(window, "escape");
    assert!(is_drawn(window, "Command New list\u{2026}"));
    assert_eq!(
        highlighted(&shell, &*window),
        Some(Row::Command(Command::NewList))
    );
    key(window, "escape");
    assert!(!is_drawn(window, "Command New list\u{2026}"));
    assert!(shell.read_with(window, |view, _| view.engine().lists().is_empty()));
}

#[gpui::test]
fn a_text_step_starts_with_its_value_and_shows_a_refusal_under_the_field(app: &mut TestAppContext) {
    let (shell, window) = open_on(app, engine(TestCapture::opened()));
    let answers = Rc::new(RefCell::new(Vec::new()));
    let heard = Rc::clone(&answers);
    let question = Text::new(
        Prompt::new("Nickname", "Nickname"),
        "Ada",
        "Save nickname",
        move |_, typed: String, _, _| {
            if typed.len() < 4 {
                return Err(SharedString::from("A nickname needs four letters."));
            }
            heard.borrow_mut().push(typed);
            Ok(())
        },
    );
    ask(&shell, window, Shown::Text(question));
    assert!(is_drawn(window, "Title Nickname"));
    assert!(is_drawn(window, "Confirm Save nickname"));
    assert!(is_drawn(window, "Hint Esc Close"));
    key(window, "enter");
    assert!(is_drawn(window, "Refused A nickname needs four letters."));
    assert!(answers.borrow().is_empty());
    typed(window, "m");
    assert!(!is_drawn(window, "Refused A nickname needs four letters."));
    key(window, "enter");
    assert_eq!(*answers.borrow(), ["Adam"]);
    assert!(!is_drawn(window, "Title Nickname"));
}

#[gpui::test]
fn choosing_one_filters_the_rows_and_answers_with_the_chosen_value(app: &mut TestAppContext) {
    let (shell, window) = open_on(app, engine(TestCapture::opened()));
    let answers = Rc::new(RefCell::new(Vec::new()));
    ask(&shell, window, fruit(&answers));
    assert!(is_drawn(window, "Title Fruit"));
    assert!(is_drawn(window, "Field Filter fruit"));
    assert!(is_drawn(window, "Row Apple"));
    assert!(is_drawn(window, "Apple Red or green"));
    assert!(is_drawn(window, "Banana Yellow"));
    assert!(is_drawn(window, "Row Cherry"));
    typed(window, "zzz");
    assert!(is_drawn(window, "Nothing matches."));
    key(window, "backspace backspace backspace");
    key(window, "ctrl-n ctrl-n");
    key(window, "ctrl-p");
    typed(window, "an");
    assert!(!is_drawn(window, "Row Apple"));
    assert!(is_drawn(window, "Row Banana"));
    key(window, "enter");
    assert_eq!(*answers.borrow(), [2]);
    assert!(!is_drawn(window, "Row Banana"));
    ask(&shell, window, fruit(&answers));
    key(window, TO_THE_END);
    key(window, "escape");
    assert!(!is_drawn(window, "Row Cherry"));
    assert_eq!(*answers.borrow(), [2]);
}

#[gpui::test]
fn choosing_several_ticks_rows_offers_typed_text_and_confirms_with_the_secondary_return(
    app: &mut TestAppContext,
) {
    let (shell, window) = open_on(app, engine(TestCapture::opened()));
    let answers = Rc::new(RefCell::new(Vec::new()));
    ask(&shell, window, baskets(&answers, false));
    assert!(is_drawn(window, "Confirm Add"));
    assert!(is_drawn(window, "Add 1 ticked"));
    assert!(is_drawn(window, "Ticked Picnic"));
    assert!(is_drawn(window, "Unticked Market"));
    assert!(is_drawn(window, RETURN_TICKS));
    assert!(is_drawn(window, SECONDARY_ADDS));
    assert_eq!(highlighted(&shell, &*window), Some(Row::Item(0)));
    key(window, "enter");
    assert!(is_drawn(window, "Unticked Picnic"));
    assert!(is_drawn(window, "Add 0 ticked"));
    key(window, "down enter");
    assert!(is_drawn(window, "Ticked Market"));
    typed(window, "market");
    assert!(!is_drawn(window, "Row New basket \u{201C}market\u{201D}"));
    key(
        window,
        "backspace backspace backspace backspace backspace backspace",
    );
    typed(window, "Beach");
    assert!(!is_drawn(window, "Row Picnic"));
    assert!(is_drawn(window, "Row New basket \u{201C}Beach\u{201D}"));
    key(window, "enter");
    assert!(is_drawn(window, "Ticked Beach"));
    assert!(is_drawn(window, "Row Picnic"));
    assert!(is_drawn(window, "Add 2 ticked"));
    assert!(answers.borrow().is_empty());
    key(window, "secondary-enter");
    assert_eq!(
        *answers.borrow(),
        [Picked {
            ticked: vec![2],
            typed: vec!["Beach".to_owned()],
        }]
    );
    assert!(!is_drawn(window, "Confirm Add"));
}

#[gpui::test]
fn a_refused_choice_keeps_the_step_open_with_its_reason(app: &mut TestAppContext) {
    let (shell, window) = open_on(app, engine(TestCapture::opened()));
    let answers = Rc::new(RefCell::new(Vec::new()));
    ask(&shell, window, baskets(&answers, true));
    key(window, TO_THE_START);
    key(window, "enter");
    assert!(is_drawn(window, "Refused That basket is full."));
    assert!(is_drawn(window, "Confirm Add"));
    assert!(answers.borrow().is_empty());
}
