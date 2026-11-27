use std::net::Ipv4Addr;
use std::path::PathBuf;

use super::arguments;
use crate::arguments::{Cell, Scenario, Tool};

fn cell(tool: Tool) -> Cell {
    Cell {
        tool,
        scenario: Scenario::Rate,
        address: Ipv4Addr::new(1, 0, 0, 210),
        rate: 1000,
        second: None,
        program: PathBuf::from("tool.exe"),
        adapter: Some("{BDB65D87-5C07-41B0-8525-48A4D0B89D94}".to_owned()),
    }
}

#[test]
fn asks_sniffer_to_watch_one_adapter_for_a_time_as_json() {
    assert_eq!(
        arguments(&cell(Tool::Sniffer), 56),
        [
            "watch",
            "--adapter",
            "{BDB65D87-5C07-41B0-8525-48A4D0B89D94}",
            "--for",
            "56",
            "--json"
        ]
    );
}

#[test]
fn asks_tshark_for_one_line_a_packet_for_a_time() {
    assert_eq!(
        arguments(&cell(Tool::Tshark), 626),
        [
            "-i",
            r"\Device\NPF_{BDB65D87-5C07-41B0-8525-48A4D0B89D94}",
            "-l",
            "-a",
            "duration:626"
        ]
    );
}

#[test]
fn starts_session_sniffer_with_its_defaults() {
    assert!(arguments(&cell(Tool::Session), 56).is_empty());
}
