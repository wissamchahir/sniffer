use super::raise;
use crate::choices::Addresses;
use crate::engine::{Control, LOOK_INTERVAL, News};
use crate::keymap::Keys;
use crate::palette::System;
use crate::shell::Shell;
use crate::tests::{engine_keeping, hearing, is_drawn, open_on, refresh, save};
use crate::tokens::{Accent, Appearance, Tokens};
use gpui::{Entity, Modifiers, TestAppContext, VisualTestContext, point, px};
use sniffer_engine::alerts::{Alert, AlertKind};
use sniffer_engine::arp::Claim;
use sniffer_engine::capture::Observation;
use sniffer_engine::storage::{Edit, SettingValue};
use sniffer_engine::testing::{Opening, Scratch, TestCapture, wi_fi};
use sniffer_engine::toast::{Blocker, Refusal};
use std::cell::Cell;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, SystemTime};

const GOOGLE: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
const ROUTER: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 1);
const ROUTER_HARDWARE: [u8; 6] = [0x28, 0x6F, 0xB9, 0x01, 0x02, 0x03];
const PHONE_HARDWARE: [u8; 6] = [0xB2, 0xE8, 0x59, 0x76, 0x0C, 0x90];
const LONGER_THAN_A_NOTICE: Duration = Duration::from_secs(6);
const SETTLED: Duration = Duration::from_secs(1);

fn new_peers_on(shell: &Entity<Shell>, window: &mut VisualTestContext) {
    save(
        shell,
        window,
        vec![Edit::Set(vec![SettingValue::Alert {
            kind: AlertKind::NewPeer,
            is_enabled: true,
        }])],
    );
}

fn start(shell: &Entity<Shell>, window: &mut VisualTestContext, peers: usize) {
    shell.update(window, |view, view_context| {
        view.act(Control::Start, view_context);
    });
    let has_heard = shell.update(window, |view, _| {
        view.engine_mut()
            .wait_for(|capture| capture.peer_count == peers)
    });
    assert!(has_heard, "the capture kept every peer");
    refresh(shell, window);
    tick(window, LOOK_INTERVAL);
}

fn tick(window: &VisualTestContext, length: Duration) {
    window.executor().advance_clock(length);
    window.run_until_parked();
}

fn told(app: &TestAppContext) -> Vec<(String, String)> {
    app.shown_system_notifications()
        .into_iter()
        .map(|notification| {
            (
                notification.title.to_string(),
                notification.body.to_string(),
            )
        })
        .collect()
}

#[gpui::test]
fn an_alert_rises_in_the_window_and_in_the_system_while_the_window_is_in_the_background(
    app: &mut TestAppContext,
) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, hearing(&[GOOGLE])));
    new_peers_on(&shell, window);
    window.deactivate_window();
    start(&shell, window, 1);
    assert!(is_drawn(window, "New peer"));
    assert!(is_drawn(window, "8.8.8.8"));
    assert_eq!(told(app), [("New peer".to_owned(), "8.8.8.8".to_owned())]);
}

#[gpui::test]
fn an_alert_rises_only_in_the_window_while_the_window_is_active(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, hearing(&[GOOGLE])));
    new_peers_on(&shell, window);
    window.update(|opened, _| opened.activate_window());
    window.run_until_parked();
    assert!(window.update(|opened, _| opened.is_window_active()));
    start(&shell, window, 1);
    assert!(is_drawn(window, "New peer"));
    assert_eq!(told(app), []);
}

#[gpui::test]
fn no_alert_rises_while_its_switch_is_off(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, hearing(&[GOOGLE])));
    window.deactivate_window();
    start(&shell, window, 1);
    assert!(!is_drawn(window, "New peer"));
    assert_eq!(told(app), []);
}

#[gpui::test]
fn an_alert_in_the_window_waits_while_the_pointer_is_on_it_and_then_goes(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, hearing(&[GOOGLE])));
    new_peers_on(&shell, window);
    start(&shell, window, 1);
    tick(window, SETTLED);
    let notice = window
        .debug_bounds("New peer")
        .expect("the alert is drawn")
        .center();
    window.simulate_mouse_move(notice, None, Modifiers::none());
    tick(window, LONGER_THAN_A_NOTICE);
    assert!(is_drawn(window, "New peer"));
    window.simulate_mouse_move(point(px(1.0), px(1.0)), None, Modifiers::none());
    tick(window, LONGER_THAN_A_NOTICE);
    assert!(!is_drawn(window, "New peer"));
}

#[gpui::test]
fn an_arp_warning_stays_in_the_window_after_an_alert_would_go(app: &mut TestAppContext) {
    let claims = [ROUTER_HARDWARE, PHONE_HARDWARE]
        .into_iter()
        .map(|hardware| {
            Observation::Arp(Claim::new(ROUTER, hardware).expect("a claim of a device"))
        })
        .collect();
    let scratch = Scratch::new();
    let (shell, window) = open_on(
        app,
        engine_keeping(
            &scratch,
            TestCapture::with(vec![wi_fi()], Opening::Delivers(claims)),
        ),
    );
    start(&shell, window, 0);
    assert!(is_drawn(
        window,
        "Someone on this network may be ARP spoofing"
    ));
    assert!(is_drawn(
        window,
        "192.168.1.1 was at 28:6F:B9:01:02:03 and now answers from B2:E8:59:76:0C:90. Sniffer only listens and changed nothing."
    ));
    tick(window, LONGER_THAN_A_NOTICE);
    assert!(is_drawn(
        window,
        "Someone on this network may be ARP spoofing"
    ));
}

#[gpui::test]
fn a_refused_system_notification_says_why_in_the_window(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (_, window) = open_on(app, engine_keeping(&scratch, hearing(&[GOOGLE])));
    window.deactivate_window();
    let news = News {
        alerts: vec![
            Alert::NewPeer { address: GOOGLE },
            Alert::LineLoss {
                target: GOOGLE,
                at: SystemTime::UNIX_EPOCH,
                lost: 1,
                sent: 3,
            },
        ],
        arp_warnings: Vec::new(),
        arrivals: Vec::new(),
    };
    let asked = Cell::new(0_u32);
    window.update(|opened, opened_app| {
        raise(
            &news,
            Addresses::Hidden,
            Tokens::of(Appearance::Dark, Accent::default()),
            |_, _| {
                asked.set(asked.get().saturating_add(1));
                Err(Refusal::Off(Blocker::ThisApp))
            },
            opened,
            opened_app,
        );
    });
    window.run_until_parked();
    assert_eq!(asked.get(), 2);
    assert!(is_drawn(
        window,
        "Windows isn\u{2019}t showing Sniffer\u{2019}s notifications, because you turned them off for Sniffer. Turn them on in Settings > System > Notifications."
    ));
    assert!(is_drawn(
        window,
        "\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}"
    ));
}

#[gpui::test]
fn the_dismiss_key_closes_a_notice_that_would_stay(app: &mut TestAppContext) {
    let claims = [ROUTER_HARDWARE, PHONE_HARDWARE]
        .into_iter()
        .map(|hardware| {
            Observation::Arp(Claim::new(ROUTER, hardware).expect("a claim of a device"))
        })
        .collect();
    let scratch = Scratch::new();
    let (shell, window) = open_on(
        app,
        engine_keeping(
            &scratch,
            TestCapture::with(vec![wi_fi()], Opening::Delivers(claims)),
        ),
    );
    start(&shell, window, 0);
    tick(window, SETTLED);
    assert!(is_drawn(
        window,
        "Someone on this network may be ARP spoofing"
    ));
    window.simulate_keystrokes(Keys::Dismiss.binding(System::CURRENT));
    tick(window, SETTLED);
    assert!(!is_drawn(
        window,
        "Someone on this network may be ARP spoofing"
    ));
}
