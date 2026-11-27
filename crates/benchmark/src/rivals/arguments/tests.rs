use std::ffi::OsString;
use std::net::Ipv4Addr;
use std::path::PathBuf;

use super::{Cell, Scenario, Tool};
use crate::failure::RivalsFailure;

const ADAPTER: &str = "{BDB65D87-5C07-41B0-8525-48A4D0B89D94}";

fn parse(arguments: &[&str]) -> Result<Cell, RivalsFailure> {
    Cell::parse(arguments.iter().map(OsString::from))
}

#[test]
fn reads_a_sniffer_rate_cell() {
    let cell = parse(&[
        "--sniffer",
        r"S:\sniffer.exe",
        "--tshark",
        r"S:\tshark.exe",
        "--adapter",
        ADAPTER,
        "sniffer",
        "rate",
        "1.0.0.210",
        "1000",
    ])
    .expect("a cell");
    assert_eq!(
        cell,
        Cell {
            tool: Tool::Sniffer,
            scenario: Scenario::Rate,
            address: Ipv4Addr::new(1, 0, 0, 210),
            rate: 1000,
            second: None,
            program: PathBuf::from(r"S:\sniffer.exe"),
            adapter: Some(ADAPTER.to_owned()),
        }
    );
}

#[test]
fn takes_the_program_of_the_chosen_tool_and_flags_after_the_cell() {
    let tshark = parse(&[
        "tshark",
        "idle",
        "1.0.0.128",
        "--tshark",
        "tshark.exe",
        "--sniffer",
        "sniffer.exe",
        "--adapter",
        ADAPTER,
    ])
    .expect("a cell");
    assert_eq!(tshark.program, PathBuf::from("tshark.exe"));
    assert_eq!(tshark.rate, 0);
    let session = parse(&[
        "--session-sniffer",
        "Session_Sniffer.exe",
        "session",
        "start",
        "1.0.0.240",
    ])
    .expect("a cell");
    assert_eq!(session.program, PathBuf::from("Session_Sniffer.exe"));
    assert_eq!(session.adapter, None);
}

#[test]
fn reads_the_second_address_of_a_new_peer() {
    let cell = parse(&[
        "--sniffer",
        "sniffer.exe",
        "--adapter",
        ADAPTER,
        "sniffer",
        "newpeer",
        "1.0.0.243",
        "0",
        "1.0.0.246",
    ])
    .expect("a cell");
    assert_eq!(cell.scenario, Scenario::NewPeer);
    assert_eq!(cell.second, Some(Ipv4Addr::new(1, 0, 0, 246)));
}

#[test]
fn names_every_tool_and_scenario() {
    assert_eq!(
        [Tool::Sniffer, Tool::Tshark, Tool::Session].map(Tool::name),
        ["sniffer", "tshark", "session"]
    );
    assert_eq!(
        [Tool::Sniffer, Tool::Tshark, Tool::Session].map(Tool::flag),
        ["sniffer", "tshark", "session-sniffer"]
    );
    assert_eq!(
        [
            Scenario::Idle,
            Scenario::Rate,
            Scenario::Long,
            Scenario::Start,
            Scenario::NewPeer
        ]
        .map(Scenario::name),
        ["idle", "rate", "long", "start", "newpeer"]
    );
}

fn with_sniffer(rest: &[&str]) -> Result<Cell, RivalsFailure> {
    let mut all = vec!["--sniffer", "s.exe", "--adapter", ADAPTER];
    all.extend_from_slice(rest);
    parse(&all)
}

#[test]
fn refuses_the_wrong_number_of_positional_arguments() {
    assert!(matches!(parse(&[]), Err(RivalsFailure::Usage)));
    assert!(matches!(
        with_sniffer(&["sniffer", "idle"]),
        Err(RivalsFailure::Usage)
    ));
    assert!(matches!(
        with_sniffer(&["sniffer", "idle", "1.0.0.128", "0", "1.0.0.129", "x"]),
        Err(RivalsFailure::Usage)
    ));
}

#[test]
fn refuses_names_and_numbers_it_cannot_read() {
    assert!(matches!(
        with_sniffer(&["nothing", "idle", "1.0.0.128"]),
        Err(RivalsFailure::UnknownTool(name)) if name == "nothing"
    ));
    assert!(matches!(
        with_sniffer(&["sniffer", "never", "1.0.0.128"]),
        Err(RivalsFailure::UnknownScenario(name)) if name == "never"
    ));
    assert!(matches!(
        with_sniffer(&["sniffer", "idle", "1.0.0"]),
        Err(RivalsFailure::BadAddress(text)) if text == "1.0.0"
    ));
    assert!(matches!(
        with_sniffer(&["sniffer", "rate", "1.0.0.210", "fast"]),
        Err(RivalsFailure::BadRate(text)) if text == "fast"
    ));
    assert!(matches!(
        with_sniffer(&["sniffer", "newpeer", "1.0.0.243", "0", "x"]),
        Err(RivalsFailure::BadAddress(text)) if text == "x"
    ));
}

#[test]
fn refuses_scenarios_missing_what_they_need() {
    assert!(matches!(
        with_sniffer(&["sniffer", "rate", "1.0.0.210"]),
        Err(RivalsFailure::RateRequired)
    ));
    assert!(matches!(
        with_sniffer(&["sniffer", "long", "1.0.0.160", "0"]),
        Err(RivalsFailure::RateRequired)
    ));
    assert!(matches!(
        with_sniffer(&["sniffer", "newpeer", "1.0.0.243", "0"]),
        Err(RivalsFailure::MissingSecondAddress)
    ));
    assert!(matches!(
        with_sniffer(&["sniffer", "newpeer", "1.0.0.243", "0", "1.0.0.243"]),
        Err(RivalsFailure::SameAddress(address)) if address == Ipv4Addr::new(1, 0, 0, 243)
    ));
}

#[test]
fn refuses_missing_programs_adapters_and_flag_values() {
    assert!(matches!(
        parse(&["--adapter", ADAPTER, "tshark", "idle", "1.0.0.128"]),
        Err(RivalsFailure::MissingProgram(Tool::Tshark))
    ));
    assert!(matches!(
        parse(&["--sniffer", "s.exe", "sniffer", "idle", "1.0.0.128"]),
        Err(RivalsFailure::MissingAdapter(Tool::Sniffer))
    ));
    assert!(matches!(
        parse(&["--tshark", "t.exe", "tshark", "idle", "1.0.0.128"]),
        Err(RivalsFailure::MissingAdapter(Tool::Tshark))
    ));
    assert!(matches!(
        parse(&["sniffer", "idle", "1.0.0.128", "--adapter"]),
        Err(RivalsFailure::MissingValue(flag)) if flag == "--adapter"
    ));
    assert!(matches!(
        parse(&["--speed", "9", "sniffer", "idle", "1.0.0.128"]),
        Err(RivalsFailure::UnknownFlag(flag)) if flag == "--speed"
    ));
}

#[cfg(unix)]
#[test]
fn refuses_an_argument_that_is_not_text() {
    use std::os::unix::ffi::OsStringExt as _;

    let bytes = OsString::from_vec(vec![0xFF, 0xFE]);
    assert!(matches!(
        Cell::parse([bytes.clone()]),
        Err(RivalsFailure::NotText(argument)) if argument == bytes
    ));
    assert!(matches!(
        Cell::parse([OsString::from("--adapter"), bytes.clone()]),
        Err(RivalsFailure::NotText(argument)) if argument == bytes
    ));
}
