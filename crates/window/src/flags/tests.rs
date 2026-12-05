use super::{FLAGS, Flag};
use crate::assets::Assets;
use crate::tests::{capturing, click, engine_keeping, hearing, is_drawn};
use gpui::{AssetSource as _, TestAppContext, size};
use sniffer_engine::location::Country;
use sniffer_engine::testing::Scratch;
use std::net::{IpAddr, Ipv4Addr};

const RESOLVER: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
const DOCUMENTATION: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
const NAVY: [u8; 4] = [0x5D, 0x2F, 0x19, 0xFF];
const WHITE: [u8; 4] = [0xFF, 0xFF, 0xFF, 0xFF];

#[test]
fn db_ip_country_lite_names_exactly_the_codes_that_have_a_flag() {
    let letters = || b'A'..=b'Z';
    let mut flagged = 0;
    for first in letters() {
        for second in letters() {
            let code = String::from_utf8(vec![first, second]).expect("two letters");
            let is_named = Country { code: code.clone() }.name().is_some();
            assert_eq!(Flag::of(&code).is_some(), is_named, "{code}");
            flagged += usize::from(is_named);
        }
    }
    assert_eq!(flagged, 250, "DB-IP Country Lite answers 250 codes");
    assert_eq!(Flag::of("us"), Flag::of("US"));
    assert_eq!(Flag::named("United States"), Flag::of("US"));
    assert_eq!(Flag::named("Unknown"), None);
}

#[gpui::test]
fn a_known_code_draws_whole_screen_pixels_per_dot_and_an_unknown_one_draws_nothing(
    app: &TestAppContext,
) {
    let renderer = app.update(|opened| opened.svg_renderer());
    for pixels in [1_usize, 2, 3, 4, 5] {
        let bytes = Assets
            .load(&format!("flags/{pixels}/US.svg"))
            .expect("loading never fails")
            .expect("the United States has a flag");
        let image = renderer
            .render_single_frame(&bytes, 1.0)
            .expect("the flag draws");
        let wide = pixels.saturating_mul(16);
        assert_eq!(
            image.size(0),
            size(wide, pixels.saturating_mul(12))
                .map(|side| i32::try_from(side).expect("small").into()),
            "{pixels} pixels a dot"
        );
        let drawn = image.as_bytes(0).expect("one frame");
        let at = |column: usize, row: usize| {
            drawn
                .as_chunks::<4>()
                .0
                .get(row.saturating_mul(wide).saturating_add(column))
                .copied()
                .expect("inside the flag")
        };
        let last = pixels.saturating_sub(1);
        assert_eq!(at(last, last), NAVY, "{pixels} pixels a dot");
        assert_eq!(at(pixels, pixels), WHITE, "{pixels} pixels a dot");
    }
    for (code, _) in FLAGS {
        let bytes = Assets
            .load(&format!("flags/2/{code}.svg"))
            .expect("loading never fails")
            .expect("every flag in the table loads");
        let image = renderer
            .render_single_frame(&bytes, 1.0)
            .expect("every flag draws");
        assert_eq!(image.size(0), size(32_i32.into(), 24_i32.into()), "{code}");
    }
    assert_eq!(Flag::of("ZZ"), None);
    for missing in [
        "flags/3/ZZ.svg",
        "flags/0/US.svg",
        "flags/1.5/US.svg",
        "flags/US.svg",
    ] {
        assert!(
            Assets.load(missing).expect("loading never fails").is_none(),
            "{missing} has no drawing"
        );
    }
}

#[gpui::test]
fn a_peer_shows_its_country_flag_and_a_country_filter_value_without_one_the_globe(
    app: &mut TestAppContext,
) {
    let scratch = Scratch::new();
    let (_, window) = capturing(
        app,
        engine_keeping(&scratch, hearing(&[RESOLVER, DOCUMENTATION])),
        2,
    );
    assert!(is_drawn(window, "Country of 8.8.8.8: United States"));
    assert!(is_drawn(window, "flag US"));
    assert!(is_drawn(window, "Country of 203.0.113.9: Unknown"));
    assert!(
        !is_drawn(window, "globe"),
        "a peer with no country has no mark"
    );
    click(window, "Filter");
    click(window, "Filter Country");
    assert!(is_drawn(window, "Country Unknown 1 Off"));
    assert!(is_drawn(window, "globe"));
}
