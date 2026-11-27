use std::net::Ipv4Addr;

use super::Seen;

const ADDRESS: Ipv4Addr = Ipv4Addr::new(1, 0, 0, 240);

#[test]
fn keeps_the_first_time_an_address_was_shown() {
    let mut seen = Seen::default();
    assert_eq!(seen.first_shown(ADDRESS), None);
    seen.note_first(ADDRESS, 1.25);
    seen.note_first(ADDRESS, 9.0);
    assert_eq!(seen.first_shown(ADDRESS), Some(1.25_f64));
}

#[test]
fn counts_lines_and_packets() {
    let mut seen = Seen::default();
    assert_eq!(seen.counted(ADDRESS), 0);
    seen.counts.insert(ADDRESS, 1018);
    assert_eq!(seen.counted(ADDRESS), 1018);
    seen.note_line();
    seen.note_line();
    assert_eq!(seen.lines, 2);
}

#[test]
fn summarises_like_the_scratch_harness() {
    let mut seen = Seen::default();
    seen.note_first(ADDRESS, 1.248_646_9);
    seen.counts.insert(ADDRESS, 1018);
    seen.kernel_drops = Some(0);
    seen.note_line();
    seen.note_line();
    assert_eq!(
        seen.summary().to_string(),
        "{\"counts\":{\"1.0.0.240\":1018},\"errors\":[],\"first\":{\"1.0.0.240\":1.2486469},\"kernel_drops\":0,\"lines\":2}"
    );
}

#[test]
fn shows_the_last_six_errors_newest_first() {
    let seen = Seen {
        errors: (1_i32..=8_i32)
            .map(|number| format!("line {number}"))
            .collect(),
        ..Seen::default()
    };
    assert_eq!(
        seen.summary().to_string(),
        "{\"counts\":{},\"errors\":[\"line 8\",\"line 7\",\"line 6\",\"line 5\",\"line 4\",\"line 3\"],\"first\":{},\"kernel_drops\":null,\"lines\":0}"
    );
}
