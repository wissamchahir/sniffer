use super::{Span, Steady};
use crate::arguments::Scenario;

#[test]
fn plans_an_idle_cell_from_the_tenth_to_the_fiftieth_second() {
    let plan = Steady::of(Scenario::Idle).expect("a plan");
    assert_eq!(plan.total, 56.0_f64);
    assert_eq!(
        plan.busy,
        Span {
            from: 10.0,
            to: 50.0
        }
    );
    assert_eq!(plan.first_minute, None);
    assert_eq!(plan.last_minute, None);
    assert!(!plan.has_traffic());
}

#[test]
fn plans_a_rate_cell_from_the_twenty_second_to_the_fiftieth_second() {
    let plan = Steady::of(Scenario::Rate).expect("a plan");
    assert_eq!(plan.traffic, 30.0_f64);
    assert_eq!(plan.total, 56.0_f64);
    assert_eq!(
        plan.busy,
        Span {
            from: 22.0,
            to: 50.0
        }
    );
    assert_eq!(plan.first_minute, None);
    assert_eq!(plan.last_minute, None);
    assert!(plan.has_traffic());
}

#[test]
fn plans_a_long_cell_with_its_first_and_last_minute() {
    let plan = Steady::of(Scenario::Long).expect("a plan");
    assert_eq!(plan.traffic, 600.0_f64);
    assert_eq!(plan.total, 626.0_f64);
    assert_eq!(
        plan.busy,
        Span {
            from: 22.0,
            to: 620.0
        }
    );
    assert_eq!(
        plan.first_minute,
        Some(Span {
            from: 22.0,
            to: 80.0
        })
    );
    assert_eq!(
        plan.last_minute,
        Some(Span {
            from: 560.0,
            to: 620.0
        })
    );
    assert!(plan.has_traffic());
}

#[test]
fn leaves_start_and_new_peer_cells_to_their_own_scenarios() {
    assert_eq!(Steady::of(Scenario::Start), None);
    assert_eq!(Steady::of(Scenario::NewPeer), None);
}
