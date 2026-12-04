use super::{
    Addresses, Animation, Bar, Charts, Choice as _, Choices, Colorways, Details, Developer,
    FirstRun, FontRole, Fonts, Order, OwnAddresses, Position, Reopen, Resize, Rows, Rules,
    Scrollbars, Sidebar, SidebarSide, SidebarSize, SidebarText, SidebarWidth, SourceLines,
    TextSize, Theme, Toward, WheelText, Widths, column_saved, hidden_at_first,
};
use crate::details::Section;
use crate::peers::Column;
use crate::sidebar::Group;
use crate::tokens::{Accent, Appearance};
use sniffer_engine::effects::Motion;
use sniffer_engine::setting::WindowWord;
use sniffer_engine::storage::SettingValue;
use std::collections::{BTreeMap, BTreeSet};

const ROOM: f32 = 1_200.0;

fn saved(pairs: &[(&str, &str)]) -> BTreeMap<WindowWord, WindowWord> {
    pairs
        .iter()
        .map(|(name, value)| {
            (
                WindowWord::parse(name).expect("a word"),
                WindowWord::parse(value).expect("a word"),
            )
        })
        .collect()
}

#[test]
fn reads_each_saved_choice_and_the_default_for_a_missing_or_unknown_one() {
    let first = Choices {
        theme: Theme::System,
        colorways: Colorways {
            light: Accent::Ultramarine,
            dark: Accent::Ultramarine,
        },
        fonts: Fonts::default(),
        rows: Rows::Compact,
        text: TextSize::default(),
        wheel: WheelText::On,
        animation: Animation::Natural,
        bar: Bar::Always,
        notices: Position::BottomRight,
        rules: Rules::Thin,
        scrollbars: Scrollbars::Thin,
        sidebar: Sidebar::Shown,
        sidebar_width: SidebarWidth::Names(224),
        sidebar_side: SidebarSide::Left,
        sidebar_text: SidebarText::System,
        details: Details::Right,
        charts: Charts::Shown,
        sources: SourceLines::Hidden,
        addresses: Addresses::Shown,
        own_addresses: OwnAddresses::Shown,
        developer: Developer::Off,
        reopen: Reopen::InPlace,
        first_run: FirstRun::Unseen,
        hidden: hidden_at_first(),
        closed: BTreeSet::new(),
        folded: BTreeSet::new(),
        widths: Widths::default(),
        order: Order::default(),
    };
    assert_eq!(Choices::read(&BTreeMap::new()), first);
    assert_eq!(Choices::default(), first);
    assert_eq!(
        Choices::read(&saved(&[
            ("theme", "dark"),
            ("accent", "ember"),
            ("rows", "comfortable"),
            ("rules", "stronger"),
            ("animation", "snappy"),
            ("title-bar", "hover"),
            ("notices", "top-center"),
            ("scrollbars", "wider"),
            ("sidebar", "hidden"),
            ("details", "below"),
            ("charts", "hidden"),
            ("sources", "shown"),
            ("addresses", "hidden"),
            ("own-addresses", "hidden"),
            ("developer", "on"),
            ("reopen", "centered"),
            ("first-run", "seen"),
            ("wheel-text-size", "off"),
            ("details-group-network", "closed"),
            ("details-group-history", "closed"),
            ("details-group-traffic", "open"),
            ("sidebar-group-saved", "closed"),
            ("sidebar-group-browse", "open"),
            ("sidebar-width", "icons"),
            ("sidebar-side", "right"),
            ("sidebar-text-size", "15")
        ])),
        Choices {
            theme: Theme::Dark,
            colorways: Colorways {
                light: Accent::Ember,
                dark: Accent::Ember,
            },
            rows: Rows::Comfortable,
            rules: Rules::Stronger,
            animation: Animation::Snappy,
            bar: Bar::OnHover,
            notices: Position::TopCenter,
            scrollbars: Scrollbars::Wider,
            sidebar: Sidebar::Hidden,
            sidebar_width: SidebarWidth::Icons,
            sidebar_side: SidebarSide::Right,
            sidebar_text: SidebarText::Picked(SidebarSize::Large),
            details: Details::Below,
            charts: Charts::Hidden,
            sources: SourceLines::Shown,
            addresses: Addresses::Hidden,
            own_addresses: OwnAddresses::Hidden,
            developer: Developer::On,
            reopen: Reopen::Centered,
            first_run: FirstRun::Seen,
            wheel: WheelText::Off,
            closed: BTreeSet::from([Section::Network, Section::History]),
            folded: BTreeSet::from([Group::Saved]),
            ..first.clone()
        }
    );
    assert_eq!(
        Choices::read(&saved(&[
            ("theme", "sepia"),
            ("accent", "acid"),
            ("sidebar", "folded"),
            ("sidebar-width", "wide"),
            ("sidebar-text-size", "16")
        ])),
        Choices {
            colorways: Colorways {
                light: Accent::Acid,
                dark: Accent::Acid,
            },
            ..first
        }
    );
}

#[test]
fn keeps_a_colorway_for_each_mode_and_seeds_both_from_an_older_accent() {
    let read = Colorways::read(&saved(&[("accent", "acid"), ("colorway-dark", "ember")]));
    assert_eq!(read.of(Appearance::Light), Accent::Acid);
    assert_eq!(read.of(Appearance::Dark), Accent::Ember);
    let mut changed = read;
    changed.set(Appearance::Light, Accent::Marble);
    assert_eq!(changed.of(Appearance::Light), Accent::Marble);
    assert_eq!(changed.of(Appearance::Dark), Accent::Ember);
    let Some(SettingValue::Window { name, value }) = changed.saved(Appearance::Light) else {
        panic!("a window choice");
    };
    assert_eq!((name.text(), value.text()), ("colorway-light", "marble"));
}

#[test]
fn animation_is_off_whatever_the_choice_while_the_system_reduces_motion() {
    for chosen in [Animation::Snappy, Animation::Natural, Animation::Off] {
        assert_eq!(chosen.under(Motion::Animated), chosen);
        assert_eq!(chosen.under(Motion::Reduced), Animation::Off);
    }
}

#[test]
fn saves_any_font_name_as_a_word_and_reads_it_back() {
    let mut fonts = Fonts::default();
    fonts.set(FontRole::Interface, Some("Segoe UI Variable".to_owned()));
    let Some(SettingValue::Window { name, value }) = fonts.saved(FontRole::Interface) else {
        panic!("a window choice");
    };
    assert_eq!(
        (name.text(), value.text()),
        ("font-interface", "5365676f65205549205661726961626c65")
    );
    let read = Fonts::read(&BTreeMap::from([(name, value)]));
    assert_eq!(read.of(FontRole::Interface), Some("Segoe UI Variable"));
    assert_eq!(read.of(FontRole::Figures), None);
    let Some(SettingValue::Window { value: shipped, .. }) =
        Fonts::default().saved(FontRole::Figures)
    else {
        panic!("a window choice");
    };
    assert_eq!(shipped.text(), "shipped");
    let odd = Fonts::read(&saved(&[
        ("font-figures", "shipped"),
        ("font-interface", "41f"),
    ]));
    assert_eq!(
        odd,
        Fonts::default(),
        "a word that isn't a whole name reads as the shipped font"
    );
}

#[test]
fn saves_a_choice_under_its_name_as_the_word_it_reads_back() {
    let value = Theme::Light.saved().expect("the words parse");
    let SettingValue::Window { name, value: word } = value else {
        panic!("a window choice");
    };
    assert_eq!((name.text(), word.text()), ("theme", "light"));
    assert_eq!(Theme::read(&BTreeMap::from([(name, word)])), Theme::Light);
}

#[test]
fn a_theme_other_than_system_wins_over_the_system_appearance() {
    assert_eq!(Theme::System.appearance(Appearance::Dark), Appearance::Dark);
    assert_eq!(Theme::Light.appearance(Appearance::Dark), Appearance::Light);
    assert_eq!(Theme::Dark.appearance(Appearance::Light), Appearance::Dark);
}

#[test]
fn reads_each_hidden_column_with_the_first_defaults_and_saves_a_column_as_hidden_or_shown() {
    assert_eq!(
        Choices::read(&saved(&[
            ("column-note", "hidden"),
            ("column-sent", "shown"),
            ("column-type", "hidden")
        ]))
        .hidden,
        BTreeSet::from([Column::Type, Column::Received, Column::Note])
    );
    assert_eq!(
        hidden_at_first(),
        BTreeSet::from([Column::Type, Column::Received, Column::Sent, Column::Note])
    );
    let Some(SettingValue::Window { name, value }) = column_saved(Column::ReceivedRate, true)
    else {
        panic!("a window choice");
    };
    assert_eq!(
        (name.text(), value.text()),
        ("column-received-rate", "hidden")
    );
}

#[test]
fn reads_each_saved_width_within_48_and_600_pixels_and_the_default_for_the_rest() {
    let widths = Choices::read(&saved(&[
        ("column-width-label", "200"),
        ("column-width-note", "9999"),
        ("column-width-city", "wide"),
    ]))
    .widths;
    assert!((widths.of(Column::Label, ROOM, TextSize::default()) - 200.0).abs() < 0.5);
    assert!((widths.of(Column::Note, ROOM, TextSize::default()) - 600.0).abs() < 0.5);
    assert!((widths.of(Column::City, ROOM, TextSize::default()) - 100.0).abs() < 0.5);
    let mut changed = widths;
    changed.set(Column::Sent, 12.4);
    let Some(SettingValue::Window { name, value }) = changed.saved(Column::Sent) else {
        panic!("a window choice");
    };
    assert_eq!((name.text(), value.text()), ("column-width-sent", "48"));
    assert_eq!(changed.saved(Column::Received), None);
}

#[test]
fn reads_the_saved_column_order_and_moves_a_column_onto_another_either_way() {
    let mut order = Choices::read(&saved(&[
        ("column-place-note", "0"),
        ("column-place-address", "1"),
        ("column-place-label", "two"),
    ]))
    .order;
    let first = |read: &Order| read.columns().get(..5).map(<[Column]>::to_vec);
    assert_eq!(
        first(&order),
        Some(vec![
            Column::Note,
            Column::Address,
            Column::Traffic,
            Column::Label,
            Column::Country
        ])
    );
    assert_eq!(order.columns().len(), 15);
    assert_eq!(order.columns().last(), Some(&Column::SeenBefore));
    order.put(Column::Note, Column::City);
    assert_eq!(
        first(&order),
        Some(vec![
            Column::Address,
            Column::Traffic,
            Column::Label,
            Column::Country,
            Column::City
        ])
    );
    assert_eq!(order.columns().get(5), Some(&Column::Note));
    order.put(Column::Note, Column::Address);
    assert_eq!(order.columns().first(), Some(&Column::Note));
    let places: Vec<(String, String)> = order
        .saved()
        .into_iter()
        .filter_map(|value| {
            let SettingValue::Window { name, value: word } = value else {
                return None;
            };
            Some((name.text().to_owned(), word.text().to_owned()))
        })
        .collect();
    assert_eq!(places.len(), 15);
    assert_eq!(
        places.first(),
        Some(&("column-place-note".to_owned(), "0".to_owned()))
    );
    assert_eq!(
        Choices::read(&saved(
            &places
                .iter()
                .map(|(name, word)| (name.as_str(), word.as_str()))
                .collect::<Vec<_>>()
        ))
        .order,
        order
    );
}

#[test]
fn the_text_size_reads_back_within_10_to_29_and_steps_by_one() {
    let read = |word: &str| Choices::read(&saved(&[("text-size", word)])).text;
    assert!((read("15").sized(13.0) - 15.0).abs() < 0.01);
    assert!((read("40").sized(13.0) - 29.0).abs() < 0.01);
    assert!((read("3").sized(13.0) - 10.0).abs() < 0.01);
    assert_eq!(read("big"), TextSize::default());
    assert!((TextSize::default().sized(28.0) - 28.0).abs() < 0.01);
    let larger = TextSize::default().after(Resize::Increase);
    assert!((larger.sized(13.0) - 14.0).abs() < 0.01);
    assert_eq!(larger.after(Resize::Reset), TextSize::default());
    assert_eq!(read("29").after(Resize::Increase), read("29"));
    assert_eq!(read("10").after(Resize::Decrease), read("10"));
    assert_eq!(
        larger.saved(),
        Some(SettingValue::Window {
            name: WindowWord::parse("text-size").expect("a word"),
            value: WindowWord::parse("14").expect("a word"),
        })
    );
}

#[test]
fn a_typed_text_size_is_clamped_to_10_to_29_and_a_step_stops_at_either_end() {
    let typed = |text: &str| TextSize::typed(text).map(TextSize::number);
    assert_eq!(typed(" 17 "), Some(17));
    assert_eq!(typed("99"), Some(29));
    assert_eq!(typed("300"), Some(29));
    assert_eq!(typed("-4"), Some(10));
    assert_eq!(typed("1"), Some(10));
    assert_eq!(typed("large"), None);
    assert_eq!(typed(""), None);
    assert_eq!(TextSize::default().stepped(3).number(), 16);
    assert_eq!(TextSize::default().stepped(-2).number(), 11);
    assert_eq!(TextSize::default().stepped(100).number(), 29);
    assert_eq!(TextSize::default().stepped(i64::MIN).number(), 10);
}

#[test]
fn nudging_swaps_a_column_with_its_neighbour_and_stops_at_either_end() {
    let mut order = Order::default();
    let first = order.columns().to_vec();
    let (Some(&start), Some(&end)) = (first.first(), first.last()) else {
        panic!("the table has columns");
    };
    order.nudge(start, Toward::Start);
    order.nudge(end, Toward::End);
    assert_eq!(order.columns(), first.as_slice());
    order.nudge(start, Toward::End);
    assert_eq!(order.columns().get(1), Some(&start));
    order.nudge(start, Toward::Start);
    assert_eq!(order.columns(), first.as_slice());
}

#[test]
fn own_addresses_are_covered_only_while_hide_addresses_is_on_too() {
    let cases = [
        (Addresses::Shown, OwnAddresses::Shown, Addresses::Shown),
        (Addresses::Shown, OwnAddresses::Hidden, Addresses::Shown),
        (Addresses::Hidden, OwnAddresses::Shown, Addresses::Shown),
        (Addresses::Hidden, OwnAddresses::Hidden, Addresses::Hidden),
    ];
    for (addresses, own_addresses, own) in cases {
        let choices = Choices {
            addresses,
            own_addresses,
            ..Choices::default()
        };
        assert_eq!(choices.own(), own, "{addresses:?} {own_addresses:?}");
    }
}

#[test]
fn a_sidebar_width_keeps_names_down_to_the_narrowest_and_snaps_to_icons_below_halfway() {
    assert_eq!(SidebarWidth::dragged_to(300.4), SidebarWidth::Names(300));
    assert_eq!(SidebarWidth::dragged_to(900.0), SidebarWidth::Names(400));
    assert_eq!(SidebarWidth::dragged_to(110.0), SidebarWidth::Names(160));
    assert_eq!(SidebarWidth::dragged_to(101.0), SidebarWidth::Icons);
    assert_eq!(SidebarWidth::dragged_to(-20.0), SidebarWidth::Icons);
    assert_eq!(SidebarWidth::Icons.pixels(SidebarSize::Small), 44.0);
    assert_eq!(
        Choices::read(&saved(&[("sidebar-width", "90")])).sidebar_width,
        SidebarWidth::Icons
    );
    assert_eq!(
        Choices::read(&saved(&[("sidebar-width", "250")])).sidebar_width,
        SidebarWidth::Names(250)
    );
}
