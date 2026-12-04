use super::{Next, paused, refused};
use crate::engine::{Control, Engine, Unstarted};
use crate::palette::{Command, System};
use crate::shell::Shell;
use crate::tests::{
    SESSION_NUMBERS, capturing, click, engine, engine_keeping, hearing, is_drawn, open_first,
    open_on, refresh, save, search,
};
use crate::wording;
use gpui::{Entity, TestAppContext, VisualTestContext};
use sniffer_engine::adapter::{AdapterId, ListFailure, NetmaskProblem};
use sniffer_engine::capture::Fault;
use sniffer_engine::capturing::{CaptureState, PauseReason, StartRefusal};
use sniffer_engine::datagram::{Datagram, Direction, Ports};
use sniffer_engine::devices::{NeighbourProblem, NeighbourRow, NeighbourState};
use sniffer_engine::hiding::Target;
use sniffer_engine::message::Message;
use sniffer_engine::npcap::Defect;
use sniffer_engine::session::{Numbers, Owner};
use sniffer_engine::storage::{Edit, ListName};
use sniffer_engine::testing::{
    CONSOLE, FRIEND, Opening, Scratch, ScriptedNeighbours, ScriptedOwners, TestCapture, TestEngine,
    wi_fi,
};
use std::net::{IpAddr, Ipv4Addr};

const START_KEY: &str = if cfg!(target_os = "macos") {
    "Key Start capture \u{2318}E"
} else {
    "Key Start capture Ctrl+E"
};

const RESUME_KEY: &str = if cfg!(target_os = "macos") {
    "Key Resume capture \u{21E7}\u{2318}E"
} else {
    "Key Resume capture Ctrl+Shift+E"
};

const NO_DEVICES: &str = if cfg!(target_os = "macos") {
    "The capture has heard no device, and on a Mac Sniffer hears only a recording."
} else {
    "Windows knows no device on the capture adapter\u{2019}s network, and the capture has heard none."
};

const SERVICE: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);
const CONSOLE_HARDWARE: [u8; 6] = [0, 0, 0x5E, 0, 0x53, 1];

fn wait_until(
    shell: &Entity<Shell>,
    window: &mut VisualTestContext,
    is_done: impl Fn(&CaptureState) -> bool,
) {
    let has_happened = shell.update(window, |view, _| {
        view.engine_mut()
            .wait_for(|capture| is_done(&capture.state))
    });
    assert!(has_happened, "the capture changed");
    refresh(shell, window);
}

fn started(
    app: &mut TestAppContext,
    capture: TestCapture,
    peers: usize,
) -> (Entity<Shell>, &mut VisualTestContext, Scratch) {
    let scratch = Scratch::new();
    let (shell, window) = capturing(app, engine_keeping(&scratch, capture), peers);
    (shell, window, scratch)
}

fn measured<'window>(
    app: &'window mut TestAppContext,
    scratch: &Scratch,
    address: Ipv4Addr,
) -> (Entity<Shell>, &'window mut VisualTestContext) {
    let sniffer = TestEngine::default()
        .keeping(scratch)
        .capturing(TestCapture::delivering(
            [Direction::Sent, Direction::Received]
                .map(|direction| Datagram {
                    direction,
                    ports: Ports {
                        local: 6672,
                        remote: if address == SERVICE { 27_015 } else { 6672 },
                    },
                    ..Datagram::sample(address.into())
                })
                .to_vec(),
        ))
        .with_session(
            Numbers::read(SESSION_NUMBERS).expect("the numbers read"),
            ScriptedOwners::answering(|found| {
                if found == IpAddr::V4(SERVICE) {
                    Owner::Company
                } else {
                    Owner::Unlisted
                }
            }),
        )
        .build()
        .expect("the engine starts");
    capturing(app, Engine::running(sniffer), 1)
}

#[gpui::test]
fn before_a_capture_every_session_view_offers_start_capture_with_its_shortcut(
    app: &mut TestAppContext,
) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, hearing(&[FRIEND.into()])));
    for place in [
        "Joined",
        "Left",
        "No direct link",
        "Services and relays",
        "Hidden",
        "Everyone",
    ] {
        click(window, place);
        assert!(is_drawn(window, "No capture is running."), "{place}");
        assert!(is_drawn(window, "Action Start capture"), "{place}");
        assert!(is_drawn(window, START_KEY), "{place}");
        assert!(is_drawn(window, "Mark Start capture"), "{place}");
    }
    click(window, "Action Start capture");
    wait_until(&shell, window, |state| {
        matches!(state, CaptureState::Capturing { .. })
    });
    assert!(!is_drawn(window, "No capture is running."));
}

#[gpui::test]
fn a_running_capture_without_peers_offers_the_setup_check_and_a_paused_one_resume(
    app: &mut TestAppContext,
) {
    let (shell, window, _scratch) = started(app, TestCapture::opened(), 0);
    wait_until(&shell, window, |state| {
        matches!(state, CaptureState::Capturing { .. })
    });
    assert!(is_drawn(
        window,
        "No peer has appeared yet, so join a game on your console."
    ));
    assert!(!is_drawn(window, "No capture is running."));
    click(window, "Pause");
    wait_until(&shell, window, |state| {
        matches!(state, CaptureState::Paused { .. })
    });
    assert!(is_drawn(window, "The capture is paused."));
    assert!(is_drawn(window, RESUME_KEY));
    click(window, "Action Resume capture");
    wait_until(&shell, window, |state| {
        matches!(state, CaptureState::Capturing { .. })
    });
    click(window, "Action Check capture setup\u{2026}");
    assert!(is_drawn(window, "Current step Capture"));
}

#[gpui::test]
fn a_capture_paused_by_a_missing_adapter_offers_another_adapter(app: &mut TestAppContext) {
    let capture = TestCapture::opened();
    let (shell, window, _scratch) = started(app, capture.clone(), 0);
    wait_until(&shell, window, |state| {
        matches!(state, CaptureState::Capturing { .. })
    });
    capture.unplug();
    wait_until(&shell, window, |state| {
        matches!(state, CaptureState::Paused { .. })
    });
    assert!(is_drawn(
        window,
        "The capture is paused until the adapter comes back."
    ));
    click(window, "Action Change adapter\u{2026}");
    assert!(is_drawn(window, "Field Search devices and adapters"));
}

#[gpui::test]
fn a_failed_capture_says_why_and_offers_start_capture(app: &mut TestAppContext) {
    let failing = TestCapture::with(vec![wi_fi()], Opening::Fails(Fault::Vanished));
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, failing));
    click(window, "Action Start capture");
    wait_until(&shell, window, |state| {
        matches!(state, CaptureState::Failed { .. })
    });
    assert!(is_drawn(
        window,
        "The capture failed because the adapter went away."
    ));
    assert!(is_drawn(window, "Action Start capture"));
}

#[gpui::test]
fn a_missing_npcap_says_why_no_capture_can_start(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let missing = TestCapture::opened().refusing(Defect::Missing);
    let (_, window) = open_on(app, engine_keeping(&scratch, missing));
    assert!(is_drawn(
        window,
        "No capture can start because Npcap isn't ready."
    ));
    assert!(!is_drawn(window, "Action Start capture"));
    click(window, "Action Check capture setup\u{2026}");
    assert!(is_drawn(window, "Current step Capture"));
}

#[gpui::test]
fn a_pc_without_an_adapter_offers_another_adapter(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let nowhere = TestCapture::with(Vec::new(), Opening::Holds);
    let (_, window) = open_on(app, engine_keeping(&scratch, nowhere));
    assert!(is_drawn(
        window,
        "No capture can start because Sniffer found no adapter to capture on."
    ));
    click(window, "Devices");
    assert!(is_drawn(
        window,
        "No device is listed because there\u{2019}s no capture adapter."
    ));
    click(window, "Action Change adapter\u{2026}");
    assert!(is_drawn(window, "Field Search devices and adapters"));
}

#[test]
fn a_capture_waiting_for_its_program_says_so_and_offers_resume() {
    let empty = paused(PauseReason::Process);
    assert_eq!(
        empty.why.as_ref(),
        "The capture is paused until the program starts."
    );
    assert_eq!(empty.next, Next::Run(Command::Capture(Control::Resume)));
}

#[test]
fn a_failed_adapter_list_says_why_and_offers_the_setup_check() {
    let unlisted = ListFailure::ConsoleNetmask {
        adapter: "Ethernet".to_owned(),
        host: Ipv4Addr::new(192, 168, 137, 1),
        problem: NetmaskProblem::Missing,
    };
    let empty = refused(&StartRefusal::Unlisted(unlisted));
    assert_eq!(
        empty.why.as_ref(),
        "No capture can start because Sniffer can't list the adapters."
    );
    assert_eq!(empty.next, Next::Run(Command::CheckCaptureSetup));
}

#[test]
fn every_refusal_says_why_no_capture_can_start() {
    let adapter = AdapterId::of("{00000000-0000-0000-0000-000000000001}");
    let said = [
        StartRefusal::Stopped,
        StartRefusal::Unchecked,
        StartRefusal::UnknownAdapter(adapter.clone()),
        StartRefusal::AdapterWithoutAddress(adapter),
    ]
    .map(|refusal| {
        let empty = refused(&refusal);
        (empty.why.to_string(), format!("{:?}", empty.next))
    });
    let expected = [
        (
            "No capture can start because the capture service stopped.",
            "Run(CheckCaptureSetup)",
        ),
        (
            "No capture can start until Sniffer has checked Npcap and the adapters.",
            "Run(CheckCaptureSetup)",
        ),
        (
            "No capture can start because the chosen adapter is missing.",
            "Run(Source)",
        ),
        (
            "No capture can start because the chosen adapter has no address.",
            "Run(Source)",
        ),
    ]
    .map(|(why, next)| (why.to_owned(), next.to_owned()));
    assert_eq!(said, expected);
}

#[gpui::test]
fn a_view_without_session_numbers_says_it_can_t_sort_and_shows_everyone(app: &mut TestAppContext) {
    let (_, window, _scratch) = started(app, hearing(&[FRIEND.into()]), 1);
    for place in ["Joined", "Left", "No direct link", "Services and relays"] {
        click(window, place);
        assert!(
            is_drawn(
                window,
                "Sniffer sorts peers into this view only with session numbers."
            ),
            "{place}"
        );
    }
    click(window, "Hidden");
    assert!(is_drawn(window, "Nothing in this session is hidden."));
    click(window, "Action Show Everyone");
    assert!(!is_drawn(window, "Nothing in this session is hidden."));
    assert!(is_drawn(window, "Count 1"));
}

#[gpui::test]
fn a_measured_view_says_what_it_misses(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = measured(app, &scratch, Ipv4Addr::new(203, 0, 113, 7));
    click(window, "Left");
    assert!(is_drawn(window, "No peer has left."));
    click(window, "Services and relays");
    assert!(is_drawn(window, "No service or relay has appeared."));
    click(window, "Everyone");
    shell.update(window, |view, _| {
        assert!(
            view.engine_mut()
                .hide(vec![Target::Address(FRIEND.into())], &[])
                .is_ok()
        );
    });
    refresh(&shell, window);
    assert!(is_drawn(
        window,
        "Every address in this session is hidden or belongs to a service or relay."
    ));
    click(window, "Joined");
    assert!(is_drawn(window, "No peer is joined."));
    click(window, "No direct link");
    assert!(is_drawn(window, "No peer is without a direct link."));
    click(window, "Everyone");
    click(window, "Action Show Hidden");
    assert!(is_drawn(window, "Count 1"));
}

#[gpui::test]
fn everyone_with_only_services_offers_to_show_them(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (_, window) = measured(app, &scratch, SERVICE);
    assert!(is_drawn(
        window,
        "Every address in this session is hidden or belongs to a service or relay."
    ));
    click(window, "Action Show Services and relays");
    assert!(is_drawn(window, "Count 1"));
}

#[gpui::test]
fn a_search_that_matches_no_one_offers_to_clear_it(app: &mut TestAppContext) {
    let (_, window, _scratch) = started(app, hearing(&[FRIEND.into()]), 1);
    search(window, "zzz");
    assert!(is_drawn(window, "No one matches \u{201C}zzz\u{201D}."));
    click(window, "Action Clear search");
    assert!(!is_drawn(window, "No one matches \u{201C}zzz\u{201D}."));
    assert!(is_drawn(window, "Count 1"));
}

#[gpui::test]
fn all_saved_without_anyone_shows_the_session(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (_, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    click(window, "All saved");
    assert!(is_drawn(
        window,
        "No one is saved until you give them a label or a note, or add them to a list."
    ));
    click(window, "Action Show Everyone");
    assert!(is_drawn(window, "No capture is running."));
}

#[gpui::test]
fn an_empty_list_during_a_capture_without_peers_shows_the_session(app: &mut TestAppContext) {
    let (shell, window, _scratch) = started(app, TestCapture::opened(), 0);
    let crew = ListName::parse("Crew").expect("a list name");
    save(&shell, window, vec![Edit::MakeList(crew)]);
    click(window, "Crew");
    assert!(is_drawn(
        window,
        "Crew is empty until you drag someone onto it, or right-click them and select Add to list."
    ));
    click(window, "Action Show Everyone");
    assert!(is_drawn(
        window,
        "No peer has appeared yet, so join a game on your console."
    ));
}

#[gpui::test]
fn a_notebook_that_didn_t_open_says_so_instead_of_claiming_no_one(app: &mut TestAppContext) {
    let (_, window) = open_on(app, engine(TestCapture::opened()));
    for place in ["All saved", "History"] {
        click(window, place);
        assert!(
            is_drawn(
                window,
                "Sniffer can't find its folders, so it can't open your notebook."
            ),
            "{place}"
        );
    }
    click(window, "Action Show Everyone");
    assert!(is_drawn(window, "No capture is running."));
}

#[gpui::test]
fn history_offers_start_capture_and_while_one_runs_the_session(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    click(window, "History");
    assert!(is_drawn(
        window,
        "A peer appears here once you meet them in a second sniff."
    ));
    click(window, "Action Start capture");
    wait_until(&shell, window, |state| {
        matches!(state, CaptureState::Capturing { .. })
    });
    click(window, "Action Show Everyone");
    assert!(is_drawn(
        window,
        "No peer has appeared yet, so join a game on your console."
    ));
}

#[gpui::test]
fn devices_offers_start_capture_and_then_another_look(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let neighbours = ScriptedNeighbours::showing(Vec::new());
    let sniffer = TestEngine::default()
        .keeping(&scratch)
        .capturing(TestCapture::opened())
        .naming(neighbours.clone())
        .build()
        .expect("the engine starts");
    let (shell, window) = open_on(app, Engine::running(sniffer));
    click(window, "Devices");
    assert!(is_drawn(window, "Watching All devices"));
    assert!(is_drawn(window, NO_DEVICES));
    click(window, "Action Start capture");
    wait_until(&shell, window, |state| {
        matches!(state, CaptureState::Capturing { .. })
    });
    neighbours.show(vec![NeighbourRow {
        hardware: CONSOLE_HARDWARE,
        addresses: vec![CONSOLE.into()],
        state: NeighbourState::Usable,
    }]);
    assert!(!is_drawn(window, "Watch 00:00:5E:00:53:01"));
    click(window, "Action Look again");
    assert!(is_drawn(window, "Watch 00:00:5E:00:53:01"));
    assert!(!is_drawn(window, NO_DEVICES));
}

#[gpui::test]
fn the_console_step_without_a_device_offers_another_look(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let neighbours = ScriptedNeighbours::showing(Vec::new());
    let sniffer = TestEngine::default()
        .keeping(&scratch)
        .capturing(TestCapture::opened())
        .naming(neighbours.clone())
        .build()
        .expect("the engine starts");
    let (_, window) = open_first(app, Engine::running(sniffer));
    click(window, "Step Console");
    assert!(is_drawn(window, NO_DEVICES));
    neighbours.show(vec![NeighbourRow {
        hardware: CONSOLE_HARDWARE,
        addresses: vec![CONSOLE.into()],
        state: NeighbourState::Usable,
    }]);
    click(window, "Action Look again");
    assert!(is_drawn(window, "Watch 00:00:5E:00:53:01"));
}

#[test]
fn the_devices_words_name_only_the_system_they_run_on() {
    let unlisted = [NeighbourProblem::Table(Message::new("refused"))];
    assert_eq!(
        wording::no_devices(System::Mac, &[]),
        "The capture has heard no device, and on a Mac Sniffer hears only a recording."
    );
    assert_eq!(
        wording::no_devices(System::Windows, &[]),
        "Windows knows no device on the capture adapter\u{2019}s network, and the capture has heard none."
    );
    assert_eq!(
        wording::no_devices(System::Windows, &unlisted),
        "Windows didn\u{2019}t list every device on the capture adapter\u{2019}s network, and the capture has heard none."
    );
}

#[gpui::test]
fn a_window_without_an_engine_offers_to_quit_on_every_page(app: &mut TestAppContext) {
    let (_, window) = open_on(app, Engine::Unstarted(Unstarted::OnlyOnWindows));
    for place in ["All saved", "History", "Devices", "Everyone"] {
        click(window, place);
        assert!(
            is_drawn(
                window,
                "Sniffer captures on Windows 11 only. To see a recording, open the window with --replay FILE."
            ),
            "{place}"
        );
        assert!(is_drawn(window, "Action Quit Sniffer"), "{place}");
    }
    click(window, "Action Quit Sniffer");
}

#[gpui::test]
fn settings_empty_pages_offer_a_next_step(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (_, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    click(window, "Settings");
    click(window, "Field Search settings");
    window.simulate_input("zzz");
    window.run_until_parked();
    assert!(is_drawn(window, "No settings match."));
    click(window, "Action Clear search");
    assert!(!is_drawn(window, "No settings match."));
    click(window, "Hide rules");
    assert!(is_drawn(
        window,
        "There are no hide rules until you right-click a peer and select Hide this address."
    ));
    click(window, "Action Show Everyone");
    assert!(is_drawn(window, "No capture is running."));
}
