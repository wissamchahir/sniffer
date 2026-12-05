use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use super::{
    Addresses, Clock, DateStyle, DateZone, Dates, FormatChoices, Formats, Grouping, Numbers,
    Pattern, Region, ScriptedLocale,
};
use crate::VariantArray as _;
use crate::block::Subnet;
use crate::local_time::Weekday;
use crate::sizes::Average;
use crate::testing::after_epoch;

const SATURDAY_EVENING: u64 = 1_796_508_300;

fn saturday_evening() -> SystemTime {
    after_epoch(Duration::from_secs(SATURDAY_EVENING))
}

fn united_states() -> Region {
    let mut region = Region::fallback();
    region.short_date = Pattern::read("M/d/yyyy");
    region.long_date = Pattern::read("dddd, MMMM d, yyyy");
    region.short_time = Pattern::read("h:mm tt");
    region
}

fn american() -> ScriptedLocale {
    ScriptedLocale::default().keeping(united_states())
}

fn formats(choices: FormatChoices) -> Formats {
    Formats::new(choices, Arc::new(american()))
}

fn with_dates(dates: Dates) -> Formats {
    formats(FormatChoices {
        dates,
        ..FormatChoices::default()
    })
}

fn spanish() -> Region {
    let mut region = Region::fallback();
    region.short_date = Pattern::read("dd/MM/yyyy");
    region.long_date = Pattern::read("dddd, d' de 'MMMM' de 'yyyy");
    region.short_time = Pattern::read("H:mm");
    region.months.full = region.months.full.clone().map(|month| month.to_lowercase());
    region.months.full_genitive = region
        .months
        .full
        .clone()
        .map(|month| format!("{month}-of"));
    region.weekdays.full = region.weekdays.full.clone().map(|day| day.to_lowercase());
    region.separators.decimal = ",".to_owned();
    region.separators.thousands = ".".to_owned();
    region
}

#[test]
fn writes_a_date_in_each_style_on_the_pc_s_own_day() {
    let at = saturday_evening();
    let worded: Vec<String> = DateStyle::VARIANTS
        .iter()
        .map(|&style| with_dates(Dates::Style(style)).date(at))
        .collect();
    assert_eq!(
        worded,
        [
            "12/5/2026",
            "Saturday, December 5, 2026",
            "2026-12-05",
            "05/12/2026",
            "12/05/2026",
            "5 December 2026",
            "December 5, 2026",
            "Saturday, 5 December 2026",
        ]
    );
    let east = Formats::new(
        FormatChoices::default(),
        Arc::new(american().offset(10 * 60)),
    );
    assert_eq!(east.date(at), "12/6/2026");
    let west_in_utc = Formats::new(
        FormatChoices {
            zone: DateZone::Utc,
            ..FormatChoices::default()
        },
        Arc::new(american().offset(10 * 60)),
    );
    assert_eq!(west_in_utc.date(at), "12/5/2026");
}

#[test]
fn follows_the_names_patterns_and_separators_windows_reads_for_the_region() {
    let spain = Formats::new(
        FormatChoices::default(),
        Arc::new(ScriptedLocale::default().keeping(spanish())),
    );
    assert_eq!(spain.date(saturday_evening()), "05/12/2026");
    assert_eq!(spain.date_time(saturday_evening()), "05/12/2026 22:05");
    assert_eq!(spain.number(1_234_567), "1.234.567");
    assert_eq!(spain.size(1_540), "1,5 kB");
    assert_eq!(spain.weekday(Weekday::Saturday), "saturday");
    let long = spain.with(FormatChoices {
        dates: Dates::Style(DateStyle::WindowsLong),
        ..FormatChoices::default()
    });
    assert_eq!(
        long.date(saturday_evening()),
        "saturday, 5 de december-of de 2026"
    );
    let month_alone = spain.with(FormatChoices {
        dates: Dates::parse("MMMM yyyy").expect("a pattern"),
        ..FormatChoices::default()
    });
    assert_eq!(month_alone.date(saturday_evening()), "december 2026");
}

#[test]
fn writes_the_time_on_the_clock_chosen_and_says_when_it_is_utc() {
    let worded: Vec<String> = Clock::VARIANTS
        .iter()
        .map(|&clock| {
            formats(FormatChoices {
                clock,
                ..FormatChoices::default()
            })
            .date_time(saturday_evening())
        })
        .collect();
    assert_eq!(
        worded,
        [
            "12/5/2026 10:05 PM",
            "12/5/2026 10:05 PM",
            "12/5/2026 22:05"
        ]
    );
    let utc = formats(FormatChoices {
        clock: Clock::TwentyFourHour,
        zone: DateZone::Utc,
        ..FormatChoices::default()
    });
    assert_eq!(utc.date_time(saturday_evening()), "12/5/2026 22:05 UTC");
    assert_eq!(utc.time_of_day(0, 7), "00:07");
    assert_eq!(
        formats(FormatChoices::default()).time_of_day(0, 7),
        "12:07 AM"
    );
    assert_eq!(
        formats(FormatChoices::default()).time_of_day(12, 0),
        "12:00 PM"
    );
}

#[test]
fn groups_and_splits_numbers_in_each_style() {
    let worded: Vec<(String, String)> = Numbers::VARIANTS
        .iter()
        .map(|&numbers| {
            let chosen = formats(FormatChoices {
                numbers,
                ..FormatChoices::default()
            });
            (chosen.number(1_234_567), chosen.size(12_345_678))
        })
        .collect();
    let pairs: Vec<(&str, &str)> = worded
        .iter()
        .map(|(number, size)| (number.as_str(), size.as_str()))
        .collect();
    assert_eq!(
        pairs,
        [
            ("1,234,567", "12.3 MB"),
            ("1,234,567", "12.3 MB"),
            ("1.234.567", "12,3 MB"),
            ("1\u{a0}234\u{a0}567", "12,3 MB"),
            ("1'234'567", "12.3 MB"),
            ("1234567", "12.3 MB"),
        ]
    );
    let english = formats(FormatChoices::default());
    assert_eq!(english.number(0), "0");
    assert_eq!(english.number(999), "999");
    assert_eq!(english.size(999), "999 B");
    assert_eq!(english.size(2_500_000_000_000), "2,500.0 GB");
    assert_eq!(
        english.average_size(Average {
            whole: 87,
            tenths: 4
        }),
        "87.4 B"
    );
}

#[test]
fn reads_each_grouping_windows_writes() {
    let grouped =
        |grouping: &str| Grouping::parse(grouping).map(|parsed| parsed.apply("1234567890", ","));
    assert_eq!(grouped("3;0").as_deref(), Some("1,234,567,890"));
    assert_eq!(grouped("3").as_deref(), Some("1234567,890"));
    assert_eq!(grouped("3;2;0").as_deref(), Some("1,23,45,67,890"));
    assert_eq!(grouped("3;2").as_deref(), Some("12345,67,890"));
    assert_eq!(grouped("0;0").as_deref(), Some("1234567890"));
    assert_eq!(grouped("three"), None);
}

#[test]
fn takes_a_custom_date_pattern_with_quoted_text_and_refuses_one_without_a_date() {
    let custom =
        |text: &str| Dates::parse(text).map(|dates| with_dates(dates).date(saturday_evening()));
    assert_eq!(custom("ddd d MMM yy").as_deref(), Some("Sat 5 Dec 26"));
    assert_eq!(
        custom("'Day' d 'of' MMMM, y").as_deref(),
        Some("Day 5 of December, 26")
    );
    assert_eq!(custom("d 'o''clock' M").as_deref(), Some("5 o'clock 12"));
    assert_eq!(custom("''yyyy").as_deref(), Some("'2026"));
    assert_eq!(
        custom(" Weekday ").as_deref(),
        Some("Saturday, 5 December 2026")
    );
    assert_eq!(custom("'just text'"), None);
    assert_eq!(custom("d HH:mm"), None);
    assert_eq!(custom(&"y".repeat(79)).map(|year| year.len()), Some(4));
    assert_eq!(custom(&"y".repeat(80)), None);
    assert_eq!(
        Dates::parse(" ddd d MMM yy ").map(|dates| dates.word().to_owned()),
        Some("ddd d MMM yy".to_owned())
    );
}

#[test]
fn reads_each_choice_from_its_word_in_any_case_and_refuses_others() {
    for &clock in Clock::VARIANTS {
        assert_eq!(Clock::parse(&clock.word().to_uppercase()), Some(clock));
    }
    for &numbers in Numbers::VARIANTS {
        assert_eq!(Numbers::parse(numbers.word()), Some(numbers));
    }
    for &zone in DateZone::VARIANTS {
        assert_eq!(DateZone::parse(zone.word()), Some(zone));
    }
    for &style in DateStyle::VARIANTS {
        assert_eq!(Dates::parse(style.word()), Some(Dates::Style(style)));
    }
    assert_eq!(Clock::parse("13-hour"), None);
    assert_eq!(Numbers::parse("dots"), None);
    assert_eq!(DateZone::parse("gmt"), None);
}

#[test]
fn covers_an_address_its_block_and_a_hostname_only_while_hidden() {
    let v4 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
    let v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0xDB8, 0, 0, 0, 0, 0, 1));
    let block = Subnet::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 0)), 24).expect("a block");
    assert_eq!(Addresses::Shown.address(v4), "203.0.113.7");
    assert_eq!(Addresses::Shown.block(block), "203.0.113.0/24");
    assert_eq!(Addresses::Shown.hostname("dns\ngoogle"), "dns\\ngoogle");
    assert_eq!(
        Addresses::Hidden.address(v4),
        "\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}"
    );
    assert_eq!(
        Addresses::Hidden.address(v6),
        "\u{2022}\u{2022}\u{2022}\u{2022}:\u{2022}\u{2022}\u{2022}\u{2022}:\u{2022}\u{2022}\u{2022}\u{2022}"
    );
    assert_eq!(
        Addresses::Hidden.block(block),
        "\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}/24"
    );
    assert_eq!(Addresses::Hidden.hostname("dns.google"), "Hidden");
    assert_eq!(Addresses::Hidden.other(), Addresses::Shown);
    assert_eq!(Addresses::parse("HIDDEN"), Some(Addresses::Hidden));
    assert_eq!(Addresses::parse("covered"), None);
    let own = |addresses, own_addresses| {
        FormatChoices {
            addresses,
            own_addresses,
            ..FormatChoices::default()
        }
        .own()
    };
    assert_eq!(own(Addresses::Hidden, Addresses::Hidden), Addresses::Hidden);
    assert_eq!(own(Addresses::Hidden, Addresses::Shown), Addresses::Shown);
    assert_eq!(own(Addresses::Shown, Addresses::Hidden), Addresses::Shown);
}
