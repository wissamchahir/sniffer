use std::ffi::OsString;

use super::run;
use crate::failure::RivalsFailure;

fn arguments(texts: &[&str]) -> Vec<OsString> {
    texts.iter().map(OsString::from).collect()
}

#[test]
fn refuses_an_invocation_without_a_cell() {
    assert!(matches!(run(arguments(&[])), Err(RivalsFailure::Usage)));
}

#[test]
fn refuses_a_cell_with_a_bad_address_before_measuring() {
    assert!(matches!(
        run(arguments(&[
            "--tshark",
            "tshark.exe",
            "--adapter",
            "{BDB65D87-5C07-41B0-8525-48A4D0B89D94}",
            "tshark",
            "idle",
            "1.0.0"
        ])),
        Err(RivalsFailure::BadAddress(_))
    ));
}

#[cfg(not(windows))]
#[test]
fn says_it_runs_on_windows_only_for_a_valid_cell() {
    let failure = run(arguments(&[
        "--tshark",
        "tshark.exe",
        "--adapter",
        "{BDB65D87-5C07-41B0-8525-48A4D0B89D94}",
        "tshark",
        "idle",
        "1.0.0.128",
    ]));
    assert!(matches!(failure, Err(RivalsFailure::WindowsOnly)));
}
