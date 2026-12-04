use super::{Opens, Reach, Unseen, badge as badge_label, raise};
use crate::choices::Addresses;
use crate::engine::{Control, LOOK_INTERVAL, News};
use crate::keymap::Keys;
use crate::palette::System;
use crate::shell::Shell;
use crate::sidebar::Place;
use crate::tests::{
    click, engine_keeping, hearing, is_drawn, listed, open_on, refresh, right_click, save,
};
use crate::tokens::{self, Accent, Appearance, Tokens};
use gpui::{
    App, Entity, Modifiers, SystemNotificationResponse, TestAppContext, VisualTestContext, point,
    px,
};
use sniffer_engine::alerts::{Alert, AlertKind, AlertSettings, Delivery, Volume};
use sniffer_engine::arp::Claim;
use sniffer_engine::capture::{Fault, Observation};
use sniffer_engine::capturing::CaptureState;
use sniffer_engine::setting::WindowWord;
use sniffer_engine::storage::{Edit, ListColor, ListName, SavedList, SettingValue};
use sniffer_engine::testing::{Opening, Scratch, TestCapture, wi_fi};
use sniffer_engine::toast::{Blocker, Notice, Refusal};
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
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
    let (shell, window) = open_on(app, engine_keeping(&scratch, hearing(&[GOOGLE])));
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
        failure: None,
    };
    let asked = Cell::new(0_u32);
    let mut unseen = Unseen::default();
    window.update(|opened, opened_app| {
        raise(
            &news,
            &mut Reach {
                addresses: Addresses::Hidden,
                tokens: Tokens::of(Appearance::Dark, Accent::default()),
                settings: AlertSettings::default()
                    .with(AlertKind::NewPeer, true)
                    .with(AlertKind::LineLoss, true),
                unseen: &mut unseen,
                looking_at: None,
                shell: shell.downgrade(),
                system: |_: &Notice, _: &Opens, _: &App| {
                    asked.set(asked.get().saturating_add(1));
                    Err(Refusal::Off(Blocker::ThisApp))
                },
                sound: |_| {},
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

fn deliveries_off(shell: &Entity<Shell>, window: &mut VisualTestContext, ways: &[Delivery]) {
    save(
        shell,
        window,
        vec![Edit::Set(
            ways.iter()
                .map(|&delivery| SettingValue::Delivery {
                    kind: AlertKind::NewPeer,
                    delivery,
                    is_on: false,
                })
                .collect(),
        )],
    );
}

fn badge(shell: &Entity<Shell>, window: &VisualTestContext) -> Option<String> {
    shell.read_with(window, |view, _| view.badge())
}

#[gpui::test]
fn an_alert_in_the_background_marks_its_place_and_counts_until_you_come_back(
    app: &mut TestAppContext,
) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, hearing(&[GOOGLE])));
    new_peers_on(&shell, window);
    window.deactivate_window();
    start(&shell, window, 1);
    assert!(is_drawn(window, "Unseen Everyone"));
    assert_eq!(badge(&shell, window).as_deref(), Some("1"));
    window.update(|opened, _| opened.activate_window());
    window.run_until_parked();
    assert!(!is_drawn(window, "Unseen Everyone"));
    assert_eq!(badge(&shell, window), None);
}

#[gpui::test]
fn an_alert_marks_the_hidden_sidebars_button_until_you_come_back(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, hearing(&[GOOGLE])));
    new_peers_on(&shell, window);
    window.simulate_keystrokes(Keys::Sidebar.binding(System::CURRENT));
    window.run_until_parked();
    assert!(is_drawn(window, "Show sidebar"));
    assert!(!is_drawn(window, "Unseen in the sidebar"));
    window.deactivate_window();
    start(&shell, window, 1);
    assert!(is_drawn(window, "Unseen in the sidebar"));
    window.update(|opened, _| opened.activate_window());
    window.run_until_parked();
    assert!(!is_drawn(window, "Unseen in the sidebar"));
}

#[gpui::test]
fn an_unseen_alert_keeps_its_mark_and_count_after_a_restart(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, hearing(&[GOOGLE])));
    new_peers_on(&shell, window);
    window.update(|opened, _| opened.activate_window());
    click(window, "Devices");
    start(&shell, window, 1);
    assert!(is_drawn(window, "Unseen Everyone"));
    assert_eq!(badge(&shell, window).as_deref(), Some("1"));
    shell.update(window, |view, _| view.engine_mut().stop());
    let (again, reopened) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    assert!(is_drawn(reopened, "Unseen Everyone"));
    assert_eq!(badge(&again, reopened).as_deref(), Some("1"));
    click(reopened, "Everyone");
    assert!(!is_drawn(reopened, "Unseen Everyone"));
    assert_eq!(badge(&again, reopened), None);
}

#[gpui::test]
fn an_alert_seen_before_a_restart_stays_seen_after_it(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, hearing(&[GOOGLE])));
    new_peers_on(&shell, window);
    window.update(|opened, _| opened.activate_window());
    click(window, "Devices");
    start(&shell, window, 1);
    assert!(is_drawn(window, "Unseen Everyone"));
    click(window, "Everyone");
    click(window, "Devices");
    assert!(!is_drawn(window, "Unseen Everyone"));
    shell.update(window, |view, _| view.engine_mut().stop());
    let (again, reopened) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    assert!(is_drawn(reopened, "Devices"));
    assert!(!is_drawn(reopened, "Unseen Everyone"));
    assert_eq!(badge(&again, reopened), None);
}

#[gpui::test]
fn an_unseen_alert_follows_its_renamed_list_through_a_restart(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, hearing(&[GOOGLE])));
    save(
        &shell,
        window,
        vec![
            listed(GOOGLE, "Friends"),
            Edit::Set(vec![SettingValue::Alert {
                kind: AlertKind::ListedPeer,
                is_enabled: true,
            }]),
        ],
    );
    window.update(|opened, _| opened.activate_window());
    click(window, "Devices");
    start(&shell, window, 1);
    assert!(is_drawn(window, "Unseen Friends"));
    assert_eq!(badge(&shell, window).as_deref(), Some("1"));
    right_click(window, "Friends");
    click(window, "Menu Rename list");
    window.simulate_input(" 2");
    window.simulate_keystrokes("enter");
    window.run_until_parked();
    refresh(&shell, window);
    assert!(is_drawn(window, "Unseen Friends 2"));
    assert_eq!(badge(&shell, window).as_deref(), Some("1"));
    shell.update(window, |view, _| view.engine_mut().stop());
    let (again, reopened) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    assert!(is_drawn(reopened, "Devices"));
    assert!(is_drawn(reopened, "Unseen Friends 2"));
    assert!(!is_drawn(reopened, "Unseen Friends"));
    assert_eq!(badge(&again, reopened).as_deref(), Some("1"));
    click(reopened, "Friends 2");
    assert!(!is_drawn(reopened, "Unseen Friends 2"));
    assert_eq!(badge(&again, reopened), None);
}

#[gpui::test]
fn a_deleted_list_takes_its_unseen_mark_and_count_along(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, hearing(&[GOOGLE])));
    save(
        &shell,
        window,
        vec![
            listed(GOOGLE, "Friends"),
            listed(GOOGLE, "Crew"),
            Edit::Set(vec![SettingValue::Alert {
                kind: AlertKind::ListedPeer,
                is_enabled: true,
            }]),
        ],
    );
    window.update(|opened, _| opened.activate_window());
    click(window, "Devices");
    start(&shell, window, 1);
    assert!(is_drawn(window, "Unseen Friends"));
    assert!(is_drawn(window, "Unseen Crew"));
    assert_eq!(badge(&shell, window).as_deref(), Some("1"));
    for list in ["Friends", "Crew"] {
        right_click(window, list);
        click(window, "Menu Delete list");
        click(window, "Delete list");
        refresh(&shell, window);
        if list == "Friends" {
            assert!(is_drawn(window, "Unseen Crew"));
            assert_eq!(badge(&shell, window).as_deref(), Some("1"));
        }
    }
    assert_eq!(badge(&shell, window), None);
    save(&shell, window, vec![listed(GOOGLE, "Friends")]);
    assert!(is_drawn(window, "Friends"));
    assert!(!is_drawn(window, "Unseen Friends"));
    assert_eq!(badge(&shell, window), None);
}

#[test]
fn a_rename_moves_only_the_renamed_list_and_keeps_one_group_per_place() {
    let alert = |lists: &[&str]| Alert::ListedPeer {
        address: GOOGLE,
        lists: lists.iter().map(|&list| list.to_owned()).collect(),
    };
    let mut unseen = Unseen::default();
    unseen.add(
        &[
            alert(&["Friends", "Crew"]),
            alert(&["Friends"]),
            alert(&["Mates"]),
        ],
        None,
    );
    unseen.rename(&Place::List("Friends".into()), &Place::List("Mates".into()));
    let words: BTreeMap<String, String> = unseen.words().collect();
    assert_eq!(
        words.get("unseen-listed-peer").map(String::as_str),
        Some("1x4d61746573x43726577-2x4d61746573")
    );
}

#[test]
fn unseen_alerts_read_back_from_their_words_without_a_list_that_is_gone() {
    let listed = || Alert::ListedPeer {
        address: GOOGLE,
        lists: vec!["Friends".to_owned(), "Crew".to_owned()],
    };
    let mut unseen = Unseen::default();
    unseen.add(
        &[listed(), Alert::NewPeer { address: GOOGLE }, listed()],
        None,
    );
    let words: BTreeMap<String, String> = unseen.words().collect();
    assert_eq!(
        words,
        BTreeMap::from(
            [
                ("unseen-line-loss", "none"),
                ("unseen-listed-peer", "2x467269656e6473x43726577"),
                ("unseen-listed-rejoin", "none"),
                ("unseen-new-device", "none"),
                ("unseen-new-peer", "1"),
            ]
            .map(|(name, value)| (name.to_owned(), value.to_owned()))
        )
    );
    let mut saved: BTreeMap<WindowWord, WindowWord> = words
        .iter()
        .chain([
            (
                &"unseen-line-loss".to_owned(),
                &"zz-3x4-0-99999999999999999999999".to_owned(),
            ),
            (&"unseen-listed-rejoin".to_owned(), &"5x43726577".to_owned()),
        ])
        .map(|(name, value)| {
            (
                WindowWord::parse(name).expect("a word"),
                WindowWord::parse(value).expect("a word"),
            )
        })
        .collect();
    let friends = [SavedList {
        name: ListName::parse("Friends").expect("a name"),
        color: ListColor::Blue,
    }];
    let mut only_friends = Unseen::default();
    let in_friends = Alert::ListedPeer {
        address: GOOGLE,
        lists: vec!["Friends".to_owned()],
    };
    only_friends.add(
        &[
            Alert::NewPeer { address: GOOGLE },
            in_friends.clone(),
            in_friends,
        ],
        None,
    );
    assert_eq!(Unseen::read(&saved, &friends), only_friends);
    saved.clear();
    assert_eq!(Unseen::read(&saved, &friends), Unseen::default());
}

#[gpui::test]
fn an_alert_about_another_place_stays_marked_until_you_open_that_place(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, hearing(&[GOOGLE])));
    new_peers_on(&shell, window);
    window.update(|opened, _| opened.activate_window());
    click(window, "Devices");
    start(&shell, window, 1);
    assert!(is_drawn(window, "Unseen Everyone"));
    assert_eq!(badge(&shell, window).as_deref(), Some("1"));
    click(window, "Everyone");
    assert!(!is_drawn(window, "Unseen Everyone"));
    assert_eq!(badge(&shell, window), None);
}

#[gpui::test]
fn an_alert_on_the_place_you_look_at_is_already_seen(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, hearing(&[GOOGLE])));
    new_peers_on(&shell, window);
    window.update(|opened, _| opened.activate_window());
    start(&shell, window, 1);
    assert!(is_drawn(window, "New peer"));
    assert!(!is_drawn(window, "Unseen Everyone"));
    assert_eq!(badge(&shell, window), None);
}

#[gpui::test]
fn each_delivery_switched_off_leaves_out_only_its_own_way(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, hearing(&[GOOGLE])));
    new_peers_on(&shell, window);
    deliveries_off(
        &shell,
        window,
        &[Delivery::Mark, Delivery::System, Delivery::Sound],
    );
    window.deactivate_window();
    start(&shell, window, 1);
    assert!(is_drawn(window, "New peer"));
    assert!(!is_drawn(window, "Unseen Everyone"));
    assert_eq!(told(window), []);
    assert_eq!(badge(&shell, window).as_deref(), Some("1"));
    deliveries_off(&shell, window, &[Delivery::Badge]);
    assert_eq!(badge(&shell, window), None);
}

#[gpui::test]
fn clicking_a_system_notification_opens_the_peer_it_names(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, hearing(&[GOOGLE])));
    new_peers_on(&shell, window);
    click(window, "Devices");
    window.deactivate_window();
    start(&shell, window, 1);
    let tag = window
        .shown_system_notifications()
        .first()
        .map(|notification| notification.tag.clone())
        .expect("a system notification");
    assert!(!is_drawn(window, "Details Country: United States"));
    window.simulate_system_notification_response(SystemNotificationResponse {
        tag,
        action_id: None,
    });
    window.run_until_parked();
    assert!(is_drawn(window, "Details Country: United States"));
    assert_eq!(
        shell.read_with(window, |view, _| view.place().clone()),
        Place::Everyone
    );
    assert!(!is_drawn(window, "Unseen Everyone"));
}

#[test]
fn a_notification_names_what_it_opens_in_its_tag_and_reads_it_back() {
    let notice = Notice {
        title: "2 listed peers joined".to_owned(),
        body: "8.8.8.8 (Crew); 1.1.1.1 (Crew, Rivals)".to_owned(),
    };
    for opens in [
        Opens::Peer(GOOGLE),
        Opens::Place(Place::List("Crew".into())),
        Opens::Place(Place::Everyone),
        Opens::Place(Place::Devices),
    ] {
        assert_eq!(Opens::parse(&opens.tag(&notice)), Some(opens));
    }
    assert_eq!(
        Opens::Peer(GOOGLE).tag(&notice),
        "peer 8.8.8.8\n2 listed peers joined\n8.8.8.8 (Crew); 1.1.1.1 (Crew, Rivals)"
    );
    assert_eq!(Opens::parse("gpui-component/notification/Id"), None);
    assert_eq!(Opens::parse("peer 8.8.8"), None);
}

#[test]
fn a_group_opens_its_one_peer_the_list_all_share_or_everyone() {
    let crew = |address| Alert::ListedPeer {
        address,
        lists: vec!["Crew".to_owned(), "Rivals".to_owned()],
    };
    let rivals = Alert::ListedPeer {
        address: GOOGLE,
        lists: vec!["Rivals".to_owned()],
    };
    let other = Alert::ListedPeer {
        address: GOOGLE,
        lists: vec!["Other".to_owned()],
    };
    let one = crew(GOOGLE);
    let two = crew(IpAddr::V4(ROUTER));
    assert_eq!(
        Opens::of(AlertKind::ListedPeer, &[&one]),
        Opens::Peer(GOOGLE)
    );
    assert_eq!(
        Opens::of(AlertKind::ListedPeer, &[&one, &two, &rivals]),
        Opens::Place(Place::List("Rivals".into()))
    );
    assert_eq!(
        Opens::of(AlertKind::ListedPeer, &[&one, &other]),
        Opens::Place(Place::Everyone)
    );
    let device = Alert::NewDevice {
        hardware: PHONE_HARDWARE,
        addresses: Vec::new(),
        maker: None,
    };
    assert_eq!(
        Opens::of(AlertKind::NewDevice, &[&device]),
        Opens::Place(Place::Devices)
    );
}

#[test]
fn the_badge_counts_to_99_and_then_says_99_and_more() {
    assert_eq!(badge_label(0), None);
    assert_eq!(badge_label(1).as_deref(), Some("1"));
    assert_eq!(badge_label(99).as_deref(), Some("99"));
    assert_eq!(badge_label(100).as_deref(), Some("99+"));
}

#[gpui::test]
fn clicking_a_notice_in_the_window_opens_the_peer_it_names(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, hearing(&[GOOGLE])));
    new_peers_on(&shell, window);
    window.update(|opened, _| opened.activate_window());
    click(window, "Devices");
    start(&shell, window, 1);
    tick(window, SETTLED);
    click(window, "New peer");
    assert!(is_drawn(window, "Details Country: United States"));
    assert_eq!(
        shell.read_with(window, |view, _| view.place().clone()),
        Place::Everyone
    );
}

fn fail(shell: &Entity<Shell>, window: &mut VisualTestContext) {
    shell.update(window, |view, view_context| {
        view.act(Control::Start, view_context);
    });
    let has_failed = shell.update(window, |view, _| {
        view.engine_mut()
            .wait_for(|capture| matches!(capture.state, CaptureState::Failed { .. }))
    });
    assert!(has_failed, "the capture failed");
    refresh(shell, window);
    tick(window, LOOK_INTERVAL);
}

#[gpui::test]
fn a_capture_whose_adapter_went_away_offers_choose_adapter(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(
        app,
        engine_keeping(
            &scratch,
            TestCapture::with(vec![wi_fi()], Opening::Fails(Fault::Vanished)),
        ),
    );
    fail(&shell, window);
    assert!(is_drawn(
        window,
        "The capture stopped because the adapter went away."
    ));
    assert!(!is_drawn(window, "Retry"));
    tick(window, LONGER_THAN_A_NOTICE);
    click(window, "Choose adapter");
    tick(window, SETTLED);
    assert!(is_drawn(window, "Heading Adapter"));
    assert!(!is_drawn(
        window,
        "The capture stopped because the adapter went away."
    ));
}

#[gpui::test]
fn a_capture_that_ended_on_its_own_offers_retry_which_starts_it_again(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let capture = TestCapture::with(vec![wi_fi()], Opening::Fails(Fault::EndedOnItsOwn));
    let (shell, window) = open_on(app, engine_keeping(&scratch, capture.clone()));
    fail(&shell, window);
    assert!(is_drawn(
        window,
        "The capture stopped because the capture ended on its own."
    ));
    assert!(!is_drawn(window, "Choose adapter"));
    assert_eq!(capture.open_count(), 1);
    tick(window, SETTLED);
    click(window, "Retry");
    let has_reopened = shell.update(window, |view, _| {
        view.engine_mut().wait_for(|_| capture.open_count() == 2)
    });
    assert!(has_reopened, "Retry opened the capture again");
}

#[gpui::test]
fn a_notification_turned_off_for_sniffer_offers_its_settings(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, hearing(&[GOOGLE])));
    window.deactivate_window();
    let news = News {
        alerts: vec![Alert::NewPeer { address: GOOGLE }],
        arp_warnings: Vec::new(),
        arrivals: Vec::new(),
        failure: None,
    };
    let mut unseen = Unseen::default();
    window.update(|opened, opened_app| {
        raise(
            &news,
            &mut Reach {
                addresses: Addresses::Hidden,
                tokens: Tokens::of(Appearance::Dark, Accent::default()),
                settings: AlertSettings::default().with(AlertKind::NewPeer, true),
                unseen: &mut unseen,
                looking_at: None,
                shell: shell.downgrade(),
                system: |_: &Notice, _: &Opens, _: &App| Err(Refusal::Off(Blocker::YourAccount)),
                sound: |_| {},
            },
            opened,
            opened_app,
        );
    });
    window.run_until_parked();
    assert!(is_drawn(
        window,
        "Windows isn\u{2019}t showing notifications for your account. Turn them on in Settings > System > Notifications."
    ));
    tick(window, SETTLED);
    click(window, "Open notification settings");
    assert_eq!(
        app.opened_url().as_deref(),
        Some("ms-settings:notifications")
    );
}

#[gpui::test]
fn a_notification_a_group_policy_turned_off_offers_no_answer(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, hearing(&[GOOGLE])));
    window.deactivate_window();
    let news = News {
        alerts: vec![Alert::NewPeer { address: GOOGLE }],
        arp_warnings: Vec::new(),
        arrivals: Vec::new(),
        failure: None,
    };
    let mut unseen = Unseen::default();
    window.update(|opened, opened_app| {
        raise(
            &news,
            &mut Reach {
                addresses: Addresses::Hidden,
                tokens: Tokens::of(Appearance::Dark, Accent::default()),
                settings: AlertSettings::default().with(AlertKind::NewPeer, true),
                unseen: &mut unseen,
                looking_at: None,
                shell: shell.downgrade(),
                system: |_: &Notice, _: &Opens, _: &App| Err(Refusal::Off(Blocker::GroupPolicy)),
                sound: |_| {},
            },
            opened,
            opened_app,
        );
    });
    window.run_until_parked();
    assert!(is_drawn(
        window,
        "Windows isn\u{2019}t showing notifications, because a group policy on this PC turns them off."
    ));
    assert!(!is_drawn(window, "Open notification settings"));
}

#[gpui::test]
fn a_batch_of_alerts_plays_the_sound_once_at_the_volume_unless_every_sound_is_off(
    app: &mut TestAppContext,
) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, hearing(&[GOOGLE])));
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
        failure: None,
    };
    let quieter = Volume::new(25).expect("25 is a volume");
    let on = AlertSettings::default()
        .with(AlertKind::NewPeer, true)
        .with(AlertKind::LineLoss, true)
        .with_volume(quieter);
    let silent = on
        .with_delivery(AlertKind::NewPeer, Delivery::Sound, false)
        .with_delivery(AlertKind::LineLoss, Delivery::Sound, false);
    for (settings, expected) in [(on, vec![quieter]), (silent, Vec::new())] {
        let played = RefCell::new(Vec::new());
        let mut unseen = Unseen::default();
        window.update(|opened, opened_app| {
            raise(
                &news,
                &mut Reach {
                    addresses: Addresses::Hidden,
                    tokens: Tokens::of(Appearance::Dark, Accent::default()),
                    settings,
                    unseen: &mut unseen,
                    looking_at: None,
                    shell: shell.downgrade(),
                    system: |_: &Notice, _: &Opens, _: &App| Ok(()),
                    sound: |volume| played.borrow_mut().push(volume),
                },
                opened,
                opened_app,
            );
        });
        assert_eq!(played.into_inner(), expected);
    }
}

fn push(
    shell: &Entity<Shell>,
    window: &mut VisualTestContext,
    title: &str,
    answer: Option<super::Answer>,
) {
    let reach = shell.downgrade();
    let notice = Notice {
        title: title.to_owned(),
        body: String::new(),
    };
    window.update(|drawn, app| {
        let card = super::card(
            notice,
            Tokens::of(Appearance::Dark, Accent::default()),
            answer,
        );
        let shown = match answer {
            Some(given) => super::answered(card, given, &reach),
            None => card,
        };
        gpui_component::WindowExt::push_notification(drawn, shown, app);
    });
    tick(window, SETTLED);
}

fn bounds_of(window: &mut VisualTestContext, text: &'static str) -> gpui::Bounds<gpui::Pixels> {
    window.debug_bounds(text).expect("the notice is drawn")
}

#[gpui::test]
fn a_short_notice_is_only_as_wide_as_its_line_and_a_long_one_is_wider(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    push(&shell, window, "Copied.", None);
    let short = bounds_of(window, "Copied.");
    assert_eq!(short.size.height, px(tokens::LINE_HEIGHT));
    let right =
        f32::from(window.update(|drawn, _| drawn.viewport_size().width)) - (16.0 + 16.0 + 1.0);
    assert!(
        (f32::from(short.right()) - right).abs() <= 1.0,
        "the short notice keeps to the right edge"
    );
    push(
        &shell,
        window,
        "The capture stopped because the adapter went away, so choose another one.",
        None,
    );
    let long = bounds_of(
        window,
        "The capture stopped because the adapter went away, so choose another one.",
    );
    assert!(f32::from(short.size.width) * 4.0 < f32::from(long.size.width));
}

#[gpui::test]
fn a_short_notice_with_an_answer_keeps_its_one_line(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    push(
        &shell,
        window,
        "The capture stopped.",
        Some(super::Answer::Retry),
    );
    let title = bounds_of(window, "The capture stopped.");
    let answer = bounds_of(window, "Retry");
    assert_eq!(title.size.height, px(tokens::LINE_HEIGHT));
    assert!(title.right() < answer.left());
}

#[gpui::test]
fn a_long_notice_wraps_inside_a_narrow_window(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(
        app,
        engine_keeping(
            &scratch,
            TestCapture::with(vec![wi_fi()], Opening::Fails(Fault::Vanished)),
        ),
    );
    window.simulate_resize(gpui::size(px(300.0), px(500.0)));
    tick(window, SETTLED);
    fail(&shell, window);
    let title = bounds_of(window, "The capture stopped because the adapter went away.");
    let answer = bounds_of(window, "Choose adapter");
    assert!(
        title.size.height > px(tokens::LINE_HEIGHT),
        "the notice wraps"
    );
    assert!(
        title.left() >= px(16.0),
        "the notice starts inside the window"
    );
    assert!(
        answer.right() <= px(300.0 - 16.0),
        "the answer ends inside the window"
    );
}
