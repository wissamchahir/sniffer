use std::net::Ipv4Addr;

use super::{Counted, NewPeer, new_peer, start, steady};
use crate::arguments::{Scenario, Tool};
use crate::json::Json;
use crate::plan::Steady;
use crate::seen::Seen;
use crate::statistics::Sample;

const ADDRESS: Ipv4Addr = Ipv4Addr::new(1, 0, 0, 160);

fn samples() -> Vec<Sample> {
    [22.0, 22.5, 79.0, 560.0, 619.5]
        .into_iter()
        .enumerate()
        .map(|(index, at)| Sample {
            at,
            cpu: 0.01 * at,
            working: 50.0,
            private: 34.0,
            processes: index.saturating_add(1),
            ..Sample::default()
        })
        .collect()
}

fn seen() -> Seen {
    let mut seen = Seen::default();
    seen.note_first(ADDRESS, 20.231_433_2);
    seen.counts.insert(ADDRESS, 599_990);
    seen.kernel_drops = Some(0);
    seen.note_line();
    seen
}

fn counted(scenario: Scenario) -> Counted {
    Counted {
        tool: Tool::Sniffer,
        scenario,
        rate: 1000,
        address: ADDRESS,
        sent: 600_000,
        elapsed: 626.262_967_6,
    }
}

#[test]
fn reports_a_rate_cell_with_what_was_sent_counted_and_dropped() {
    let plan = Steady::of(Scenario::Rate).expect("a plan");
    let report = steady(&counted(Scenario::Rate), plan, &samples(), &seen());
    for field in [
        ("tool", Json::from("sniffer")),
        ("scenario", Json::from("rate")),
        ("rate", Json::from(1000_u64)),
        ("address", Json::from("1.0.0.160")),
        ("sent", Json::from(600_000_u64)),
        ("counted", Json::from(599_990_u64)),
        ("dropped", Json::from(10_i64)),
        ("elapsed", Json::from(626.262_967_6_f64)),
    ] {
        assert_eq!(report.get(field.0), Some(&field.1), "{}", field.0);
    }
    assert!(report.get("busy").is_some_and(|busy| busy != &Json::Null));
    assert_eq!(report.get("seen"), Some(&seen().summary()));
    assert_eq!(report.get("first_minute"), None);
    assert_eq!(report.get("last_minute"), None);
}

#[test]
fn reports_a_negative_drop_when_a_tool_counts_more_than_was_sent() {
    let plan = Steady::of(Scenario::Rate).expect("a plan");
    let mut crowded = seen();
    crowded.counts.insert(ADDRESS, 600_004);
    let report = steady(&counted(Scenario::Rate), plan, &samples(), &crowded);
    assert_eq!(report.get("dropped"), Some(&Json::from(-4_i64)));
}

#[test]
fn reports_the_first_and_last_minute_of_a_long_cell() {
    let plan = Steady::of(Scenario::Long).expect("a plan");
    let report = steady(&counted(Scenario::Long), plan, &samples(), &seen());
    assert!(
        report
            .get("first_minute")
            .and_then(|window| window.get("to"))
            .is_some_and(|to| to == &Json::from(79.0_f64))
    );
    assert!(
        report
            .get("last_minute")
            .and_then(|window| window.get("from"))
            .is_some_and(|from| from == &Json::from(560.0_f64))
    );
}

#[test]
fn reports_a_start_cell() {
    let report = start(Tool::Tshark, ADDRESS, Some(0.530_496_3_f64), &seen());
    assert_eq!(report.get("scenario"), Some(&Json::from("start")));
    assert_eq!(report.get("tool"), Some(&Json::from("tshark")));
    assert_eq!(
        report.get("first_shown_seconds"),
        Some(&Json::from(0.530_496_3_f64))
    );
    assert_eq!(
        start(Tool::Tshark, ADDRESS, None, &seen()).get("first_shown_seconds"),
        Some(&Json::Null)
    );
}

#[test]
fn reports_a_new_peer_cell_with_the_time_it_took_to_list() {
    let peer = NewPeer {
        tool: Tool::Sniffer,
        address: Ipv4Addr::new(1, 0, 0, 243),
        fresh: Ipv4Addr::new(1, 0, 0, 246),
        sent_at: 20.0,
        listed_at: Some(20.25_f64),
    };
    let report = new_peer(&peer, &seen());
    assert_eq!(report.get("scenario"), Some(&Json::from("newpeer")));
    assert_eq!(report.get("fresh"), Some(&Json::from("1.0.0.246")));
    assert_eq!(report.get("sent_at"), Some(&Json::from(20.0_f64)));
    assert_eq!(report.get("listed_at"), Some(&Json::from(20.25_f64)));
    assert_eq!(
        report.get("listed_after_seconds"),
        Some(&Json::from(0.25_f64))
    );
    let unlisted = new_peer(
        &NewPeer {
            listed_at: None,
            ..peer
        },
        &seen(),
    );
    assert_eq!(unlisted.get("listed_at"), Some(&Json::Null));
    assert_eq!(unlisted.get("listed_after_seconds"), Some(&Json::Null));
}
