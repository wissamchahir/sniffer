use super::{Sample, exact, megabytes, seconds_of_ticks, whole, window};
use crate::json::Json;

fn sample(at: f64, cpu: f64, working: f64, private: f64, processes: usize) -> Sample {
    Sample {
        at,
        cpu,
        cycles: cpu * 1000.0_f64,
        clock_cycles: at * 2000.0_f64,
        working,
        private,
        processes,
    }
}

#[test]
fn converts_counts_to_floats_and_back() {
    assert_eq!(exact(1_500_000), 1_500_000.0_f64);
    assert_eq!(whole(12.9), 12);
    assert_eq!(whole(-3.0), 0);
    assert_eq!(whole(f64::NAN), 0);
    assert_eq!(megabytes(34_455_552), 34.455_552_f64);
    assert_eq!(seconds_of_ticks(10_000_000, 0), 1.0_f64);
    assert_eq!(seconds_of_ticks(0, 1), 429.496_729_6_f64);
}

#[test]
fn measures_a_window_like_the_scratch_harness() {
    let samples = [
        sample(9.5, 0.0, 1.0, 1.0, 1),
        sample(10.0, 1.0, 40.0, 30.0, 1),
        sample(30.0, 1.5, 45.0, 32.0, 1),
        sample(50.0, 3.0, 44.0, 31.0, 3),
        sample(50.5, 9.0, 99.0, 99.0, 3),
    ];
    let window = window(&samples, 10.0, 50.0);
    assert_eq!(
        window.to_string(),
        "{\"cpu_percent_of_one_core\":5.0,\"cycles_percent_of_one_core\":2.5,\"end_private_mb\":31.0,\"end_working_mb\":44.0,\"from\":10.0,\"peak_private_mb\":32.0,\"peak_working_mb\":45.0,\"processes\":3,\"to\":50.0}"
    );
}

#[test]
fn has_no_window_without_two_samples_inside() {
    let samples = [
        sample(10.0, 1.0, 1.0, 1.0, 1),
        sample(60.0, 2.0, 1.0, 1.0, 1),
    ];
    assert_eq!(window(&samples, 10.0, 50.0), Json::Null);
    assert_eq!(window(&samples, 70.0, 80.0), Json::Null);
    assert_eq!(window(&[], 0.0, 1.0), Json::Null);
}

#[test]
fn has_no_cycle_share_when_the_clock_did_not_move() {
    let still = Sample {
        at: 20.0,
        clock_cycles: 7.0,
        ..Sample::default()
    };
    let samples = [Sample { at: 10.0, ..still }, still];
    assert_eq!(
        window(&samples, 10.0, 50.0).to_string(),
        "{\"cpu_percent_of_one_core\":0.0,\"cycles_percent_of_one_core\":null,\"end_private_mb\":0.0,\"end_working_mb\":0.0,\"from\":10.0,\"peak_private_mb\":0.0,\"peak_working_mb\":0.0,\"processes\":0,\"to\":20.0}"
    );
}
