use crate::engine::Engine;
use crate::shell::Shell;
use crate::tests::{SESSION_NUMBERS, click, engine, is_drawn, open_on, refresh};
use gpui::{Entity, TestAppContext, VisualTestContext};
use sniffer_engine::capture::{Observation, STATISTICS_INTERVAL};
use sniffer_engine::datagram::{Datagram, Direction, Ports};
use sniffer_engine::session::{Numbers, Owner};
use sniffer_engine::testing::{NOW, Opening, ScriptedOwners, TestCapture, TestEngine, wi_fi};
use std::net::Ipv4Addr;
use std::time::{Duration, SystemTime};

const PLAYER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 10);
const LEAVER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 20);
const NEWCOMER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 40);
const GOODBYE: u16 = 67;
const PLAYER_ROW: &str = "Address of 203.0.113.10: 203.0.113.10";
const LEAVER_ROW: &str = "Address of 203.0.113.20: 203.0.113.20";
const NEWCOMER_ROW: &str = "Address of 203.0.113.40: 203.0.113.40";
const CLEAR_LEFT: &str = "Menu Clear left peers";
const CLEAR_TABLE: &str = "Menu Clear table";
const NOTHING: &str = "Nothing to clear yet.";

fn packet(remote: Ipv4Addr, direction: Direction, milliseconds: u64, bytes: u16) -> Observation {
    let started = SystemTime::UNIX_EPOCH
        .checked_add(Duration::from_secs(NOW.saturating_sub(120)))
        .expect("a time");
    Observation::Datagram(Datagram {
        ports: Ports {
            local: 6672,
            remote: 6672,
        },
        direction,
        bytes,
        time: started
            .checked_add(Duration::from_millis(milliseconds))
            .expect("a time"),
        ..Datagram::sample(remote.into())
    })
}

fn both_ways(remote: Ipv4Addr, milliseconds: u64) -> [Observation; 2] {
    [
        packet(remote, Direction::Sent, milliseconds, 120),
        packet(
            remote,
            Direction::Received,
            milliseconds.saturating_add(10),
            120,
        ),
    ]
}

fn lobby() -> Vec<Observation> {
    let mut events = Vec::new();
    events.extend(both_ways(PLAYER, 0));
    events.extend(both_ways(LEAVER, 100));
    events.extend(both_ways(PLAYER, 1_000));
    events.push(packet(LEAVER, Direction::Received, 5_000, GOODBYE));
    events.extend(both_ways(PLAYER, 9_000));
    events
}

fn open(
    app: &mut TestAppContext,
    opening: Opening,
) -> (Entity<Shell>, &mut VisualTestContext, TestCapture) {
    let capture = TestCapture::with(vec![wi_fi()], opening);
    let sniffer = TestEngine::default()
        .capturing(capture.clone())
        .with_session(
            Numbers::read(SESSION_NUMBERS).expect("the numbers read"),
            ScriptedOwners::answering(|_| Owner::Unlisted),
        )
        .build()
        .expect("the engine starts");
    let (shell, window) = open_on(app, Engine::running(sniffer));
    click(window, "Start");
    let has_heard = shell.update(window, |view, _| {
        view.engine_mut()
            .wait_for(|snapshot| snapshot.peer_count == 2)
    });
    assert!(has_heard, "the capture kept both peers");
    settle(&shell, window);
    (shell, window, capture)
}

fn settle(shell: &Entity<Shell>, window: &mut VisualTestContext) {
    refresh(shell, window);
    window.executor().advance_clock(STATISTICS_INTERVAL);
    window.run_until_parked();
}

#[gpui::test]
fn clear_left_peers_takes_away_only_the_peers_that_left(app: &mut TestAppContext) {
    let (shell, window, _) = open(app, Opening::Delivers(lobby()));
    assert!(is_drawn(window, PLAYER_ROW));
    assert!(is_drawn(window, LEAVER_ROW));
    click(window, "Clear");
    click(window, CLEAR_LEFT);
    assert!(is_drawn(window, PLAYER_ROW));
    assert!(!is_drawn(window, LEAVER_ROW), "the left peer is cleared");
    settle(&shell, window);
    assert!(!is_drawn(window, LEAVER_ROW), "it stays cleared");
    click(window, "Clear");
    assert!(
        !is_drawn(window, CLEAR_LEFT),
        "no one is left to clear, so the menu no longer offers it"
    );
    assert!(is_drawn(window, CLEAR_TABLE));
}

#[gpui::test]
fn a_cleared_peer_shows_again_when_it_comes_back(app: &mut TestAppContext) {
    let (shell, window, capture) = open(app, Opening::Delivers(lobby()));
    click(window, "Clear");
    click(window, CLEAR_LEFT);
    assert!(!is_drawn(window, LEAVER_ROW));
    assert!(capture.has_delivered_together(0, both_ways(LEAVER, 20_000).to_vec()));
    settle(&shell, window);
    assert!(is_drawn(window, LEAVER_ROW), "it came back");
    assert!(capture.has_delivered_together(
        0,
        vec![packet(LEAVER, Direction::Received, 25_000, GOODBYE)]
    ));
    settle(&shell, window);
    assert!(
        is_drawn(window, LEAVER_ROW),
        "it left again after the clear, so it shows until the next one"
    );
}

#[gpui::test]
fn clear_table_starts_a_new_list_on_the_same_capture(app: &mut TestAppContext) {
    let (shell, window, capture) = open(
        app,
        Opening::Replays {
            first: lobby(),
            later: both_ways(NEWCOMER, 0).to_vec(),
        },
    );
    click(window, "Clear");
    click(window, CLEAR_TABLE);
    let has_heard = shell.update(window, |view, _| {
        view.engine_mut()
            .wait_for(|snapshot| snapshot.peer_count == 1)
    });
    assert!(has_heard, "the new list holds only the newcomer");
    settle(&shell, window);
    assert_eq!(capture.open_count(), 2, "the capture opened again");
    assert!(!is_drawn(window, PLAYER_ROW));
    assert!(!is_drawn(window, LEAVER_ROW));
    assert!(is_drawn(window, NEWCOMER_ROW));
    assert!(is_drawn(window, "Pause"), "the capture still runs");
}

#[gpui::test]
fn clear_offers_nothing_before_a_capture(app: &mut TestAppContext) {
    let (_, window) = open_on(
        app,
        engine(TestCapture::with(vec![wi_fi()], Opening::Holds)),
    );
    click(window, "Clear");
    assert!(is_drawn(window, NOTHING));
    assert!(!is_drawn(window, CLEAR_LEFT));
    assert!(!is_drawn(window, CLEAR_TABLE));
}
