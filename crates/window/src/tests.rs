use crate::engine::Engine;
use crate::shell::Shell;
use crate::tokens::{Accent, Appearance, Tokens};
use gpui::{
    AppContext as _, Background, Entity, Hsla, KeyDownEvent, KeyUpEvent, Keystroke, Modifiers,
    MouseButton, TestAppContext, VisualTestContext, point, px, size,
};
use gpui_component::Root;
use sniffer_engine::capture::Observation;
use sniffer_engine::datagram::{Datagram, Direction};
use sniffer_engine::storage::{Edit, ListName, NonEmptyText};
use sniffer_engine::testing::{Opening, Scratch, TestCapture, TestEngine, wi_fi};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

pub(crate) const SESSION_NUMBERS: &str = "## Session numbers\n\n\
    - Recording: synthetic.recording, 60 s, 900 packets\n\
    - Goodbye size: 67 bytes, from 9 players' last packets from the console, of a test, the game's goodbye\n\
    - Sends before an answer: 8 packets, from 9 peers, of a test, before their first answer\n\
    - Stream gap: 1 s, from 9 gaps, of a test, relay\n\
    - Stream lasts: 5 s, from 9 bursts, of a test, relay\n\
    - Voice smallest: not measured, no party chat\n\
    - Voice largest: not measured, no party chat\n\
    - Relaying above: not measured, no peer relay\n";

pub(crate) fn engine(capture: TestCapture) -> Engine {
    Engine::running(
        TestEngine::default()
            .capturing(capture)
            .build()
            .expect("the engine starts"),
    )
}

pub(crate) fn hearing(addresses: &[IpAddr]) -> TestCapture {
    let packets = addresses
        .iter()
        .flat_map(|&address| {
            [Direction::Sent, Direction::Received].map(|direction| {
                Observation::Datagram(Datagram {
                    direction,
                    ..Datagram::sample(address)
                })
            })
        })
        .collect();
    TestCapture::with(vec![wi_fi()], Opening::Delivers(packets))
}

pub(crate) fn engine_keeping(scratch: &Scratch, capture: TestCapture) -> Engine {
    Engine::running(
        TestEngine::default()
            .keeping(scratch)
            .capturing(capture)
            .build()
            .expect("the engine starts"),
    )
}

pub(crate) fn open_on(
    app: &mut TestAppContext,
    engine: Engine,
) -> (Entity<Shell>, &mut VisualTestContext) {
    let (shell, window) = open_first(app, engine);
    past_first_run(&shell, window);
    (shell, window)
}

pub(crate) fn past_first_run(shell: &Entity<Shell>, window: &mut VisualTestContext) {
    shell.update_in(window, |view, drawn, view_context| {
        view.close_first_run(drawn, view_context);
    });
    window.run_until_parked();
}

pub(crate) fn open_first(
    app: &mut TestAppContext,
    engine: Engine,
) -> (Entity<Shell>, &mut VisualTestContext) {
    let root = app
        .update(|opened| crate::open(opened, engine))
        .expect("the window opens");
    let shell = root
        .update(app, |opened: &mut Root, _, _| {
            opened.view().clone().downcast::<Shell>()
        })
        .expect("the window is there")
        .expect("the window shows the shell");
    let window = VisualTestContext::from_window(root.into(), app).into_mut();
    shell.update(window, |view, view_context| {
        view.engine_mut().settle();
        view_context.notify();
    });
    window.run_until_parked();
    (shell, window)
}

pub(crate) fn capturing(
    app: &mut TestAppContext,
    engine: Engine,
    peers: usize,
) -> (Entity<Shell>, &mut VisualTestContext) {
    let (shell, window) = open_on(app, engine);
    click(window, "Start");
    let has_heard = shell.update(window, |view, _| {
        view.engine_mut()
            .wait_for(|capture| capture.peer_count == peers)
    });
    assert!(has_heard, "the capture kept every peer");
    refresh(&shell, window);
    (shell, window)
}

pub(crate) fn refresh(shell: &Entity<Shell>, window: &mut VisualTestContext) {
    shell.update(window, |view, view_context| {
        view.engine_mut().settle();
        view_context.notify();
    });
    window.run_until_parked();
}

pub(crate) fn save(shell: &Entity<Shell>, window: &mut VisualTestContext, edits: Vec<Edit>) {
    shell.update(window, |view, _| {
        let sniffer = view.engine().sniffer().expect("the engine runs");
        for edit in edits {
            assert_eq!(sniffer.edit(edit).wait(), Ok(()), "the notebook saves");
        }
    });
    refresh(shell, window);
}

pub(crate) fn label(peer: IpAddr, text: &str) -> Edit {
    Edit::Label {
        peer,
        text: NonEmptyText::parse(text),
    }
}

pub(crate) fn note(peer: IpAddr, text: &str) -> Edit {
    Edit::Note {
        peer,
        text: NonEmptyText::parse(text),
    }
}

pub(crate) fn listed(peer: IpAddr, name: &str) -> Edit {
    Edit::AddToList {
        list: ListName::parse(name).expect("a list name"),
        peers: BTreeSet::from([peer]),
    }
}

pub(crate) fn hover(window: &mut VisualTestContext, text: &'static str) {
    let middle = window
        .debug_bounds(text)
        .unwrap_or_else(|| panic!("{text} is drawn"))
        .center();
    window.simulate_mouse_move(middle, None, Modifiers::none());
    window.run_until_parked();
}

pub(crate) fn click(window: &mut VisualTestContext, text: &'static str) {
    let middle = window
        .debug_bounds(text)
        .unwrap_or_else(|| panic!("{text} is drawn"))
        .center();
    window.simulate_click(middle, Modifiers::none());
    window.run_until_parked();
}

pub(crate) fn right_click(window: &mut VisualTestContext, text: &'static str) {
    let middle = window
        .debug_bounds(text)
        .unwrap_or_else(|| panic!("{text} is drawn"))
        .center();
    window.simulate_mouse_down(middle, MouseButton::Right, Modifiers::none());
    window.simulate_mouse_up(middle, MouseButton::Right, Modifiers::none());
    window.run_until_parked();
}

pub(crate) fn drag_edge(window: &mut VisualTestContext, by: f32) {
    let start = window
        .debug_bounds("Resize sidebar")
        .expect("the sidebar's edge is drawn")
        .center();
    let end = point(px(f32::from(start.x) + by), start.y);
    window.simulate_mouse_down(start, MouseButton::Left, Modifiers::none());
    window.simulate_mouse_move(end, MouseButton::Left, Modifiers::none());
    window.simulate_mouse_up(end, MouseButton::Left, Modifiers::none());
    window.run_until_parked();
}

pub(crate) fn search(window: &mut VisualTestContext, text: &str) {
    click(window, "Field Search");
    window.simulate_keystrokes("end");
    window.simulate_keystrokes(&["backspace"; 16].join(" "));
    window.simulate_input(text);
    window.run_until_parked();
}

pub(crate) fn activate(window: &mut VisualTestContext, key: &'static str) {
    let keystroke = Keystroke::parse(key).expect("a key GPUI reads");
    window.simulate_event(KeyDownEvent {
        keystroke: keystroke.clone(),
        is_held: false,
        prefer_character_input: false,
    });
    window.simulate_event(KeyUpEvent { keystroke });
    window.run_until_parked();
}

pub(crate) fn is_drawn(window: &mut VisualTestContext, text: &'static str) -> bool {
    window.debug_bounds(text).is_some()
}
#[gpui::test]
fn the_window_opens_at_1440_by_900(app: &mut TestAppContext) {
    app.update(|opened| crate::open(opened, engine(TestCapture::opened())))
        .expect("the window opens");
    let windows = app.windows();
    assert_eq!(windows.len(), 1, "one window opens");
    let viewport = app
        .update_window(windows[0], |_, window, _| window.viewport_size())
        .expect("the window is there");
    assert_eq!(viewport, size(px(1440.0), px(900.0)));
}

#[gpui::test]
fn start_is_the_solid_main_button_until_the_capture_runs(app: &mut TestAppContext) {
    let address = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    let (_, window) = open_on(app, engine(hearing(&[address])));
    assert!(is_drawn(window, "Mark Start"), "Start shows its play mark");
    click(window, "Start");
    assert!(
        !is_drawn(window, "Mark Start"),
        "a running capture offers no Start"
    );
}

#[gpui::test]
fn the_empty_view_starts_a_capture_from_its_own_button(app: &mut TestAppContext) {
    let address = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    let (shell, window) = open_on(app, engine(hearing(&[address])));
    assert!(is_drawn(window, "No capture is running."));
    click(window, "Action Start capture");
    let has_heard = shell.update(window, |view, _| {
        view.engine_mut()
            .wait_for(|capture| capture.peer_count == 1)
    });
    assert!(has_heard, "the capture started");
    refresh(&shell, window);
    assert!(!is_drawn(window, "Action Start capture"));
}

pub(crate) fn is_painted(window: &mut VisualTestContext, text: &'static str, color: Hsla) -> bool {
    let bounds = window
        .debug_bounds(text)
        .unwrap_or_else(|| panic!("{text} is drawn"));
    window.update(|drawn, _| {
        let scale = drawn.scale_factor();
        let wanted = bounds.scale(scale);
        drawn
            .painted_quads()
            .iter()
            .any(|quad| quad.bounds == wanted && quad.background == Background::from(color))
    })
}

pub(crate) fn is_ringed(window: &mut VisualTestContext, text: &'static str, color: Hsla) -> bool {
    let bounds = window
        .debug_bounds(text)
        .unwrap_or_else(|| panic!("{text} is drawn"));
    window.update(|drawn, _| {
        let wanted = bounds.scale(drawn.scale_factor());
        drawn
            .painted_quads()
            .iter()
            .any(|quad| quad.bounds == wanted && quad.border_color == color)
    })
}

pub(crate) fn tab_to(window: &mut VisualTestContext, text: &'static str, ring: Hsla) {
    let mut passed = Vec::new();
    while !is_ringed(window, text, ring) {
        let focused = window.update(|drawn, app| drawn.focused(app));
        assert!(!passed.contains(&focused), "Tab never reaches {text}");
        passed.push(focused);
        window.simulate_keystrokes("tab");
        window.run_until_parked();
    }
}

pub(crate) fn ring_of(appearance: Appearance) -> Hsla {
    Tokens::of(appearance, Accent::default()).text
}
