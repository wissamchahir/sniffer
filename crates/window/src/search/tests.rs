use crate::tests::{
    capturing, click, engine_keeping, hearing, is_drawn, label, listed, note, save,
};
use gpui::{TestAppContext, VisualTestContext};
use sniffer_engine::testing::Scratch;
use std::net::{IpAddr, Ipv4Addr};

const GOOGLE: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
const QUAD: IpAddr = IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9));
const UNLISTED: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));

fn search(window: &mut VisualTestContext, text: &str) {
    click(window, "Field Search");
    window.simulate_keystrokes(&["backspace"; 16].join(" "));
    window.simulate_input(text);
    window.run_until_parked();
}

#[gpui::test]
fn search_narrows_a_session_view_by_network_label_list_and_address(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = capturing(app, engine_keeping(&scratch, hearing(&[GOOGLE, QUAD])), 2);
    save(
        &shell,
        window,
        vec![label(QUAD, "Resolver"), listed(GOOGLE, "Servers")],
    );
    let google = "Address of 8.8.8.8: 8.8.8.8";
    let quad = "Address of 9.9.9.9: 9.9.9.9";
    assert!(is_drawn(window, google) && is_drawn(window, quad));
    for (text, is_google_shown) in [
        ("google llc", true),
        ("resolver", false),
        ("servers", true),
        ("9.9.9", false),
    ] {
        search(window, text);
        assert_eq!(
            is_drawn(window, google),
            is_google_shown,
            "{text} shows Google"
        );
        assert_eq!(
            is_drawn(window, quad),
            !is_google_shown,
            "{text} shows Quad9"
        );
    }
    search(window, "united states");
    assert!(is_drawn(window, google) && is_drawn(window, quad));
}

#[gpui::test]
fn search_narrows_a_saved_view_and_says_when_no_one_matches(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = capturing(app, engine_keeping(&scratch, hearing(&[GOOGLE])), 1);
    save(
        &shell,
        window,
        vec![label(QUAD, "Quad"), note(UNLISTED, "Met in a heist")],
    );
    click(window, "All saved");
    search(window, "heist");
    assert!(is_drawn(window, "Note of 203.0.113.9: Met in a heist"));
    assert!(!is_drawn(window, "Label of 9.9.9.9: Quad"));
    assert!(is_drawn(window, "Not here 1"));
    search(window, "zzz");
    assert!(is_drawn(window, "No one matches \u{201C}zzz\u{201D}"));
    assert!(is_drawn(
        window,
        "Search looks through labels, notes, lists, addresses, countries and networks."
    ));
    assert!(!is_drawn(window, "No one is saved"));
}
