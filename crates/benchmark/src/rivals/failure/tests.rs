use std::error::Error as _;
use std::ffi::OsString;
use std::io::{Error, ErrorKind};
use std::net::Ipv4Addr;
use std::path::PathBuf;

use super::{RivalsFailure, USAGE};
use crate::arguments::Tool;

#[test]
fn says_what_went_wrong_in_each_case() {
    let cases = [
        (RivalsFailure::Usage, USAGE.to_owned()),
        (
            RivalsFailure::NotText(OsString::from("x")),
            "the argument x is not text".to_owned(),
        ),
        (
            RivalsFailure::UnknownFlag("--speed".to_owned()),
            format!("--speed is not a flag\n{USAGE}"),
        ),
        (
            RivalsFailure::MissingValue("--adapter".to_owned()),
            format!("--adapter needs a value\n{USAGE}"),
        ),
        (
            RivalsFailure::UnknownTool("nothing".to_owned()),
            format!("nothing is not a tool\n{USAGE}"),
        ),
        (
            RivalsFailure::UnknownScenario("never".to_owned()),
            format!("never is not a scenario\n{USAGE}"),
        ),
        (
            RivalsFailure::BadAddress("1.0.0".to_owned()),
            format!("1.0.0 is not an IPv4 address\n{USAGE}"),
        ),
        (
            RivalsFailure::BadRate("fast".to_owned()),
            format!("fast is not a rate in datagrams a second\n{USAGE}"),
        ),
        (
            RivalsFailure::MissingProgram(Tool::Session),
            "the session tool needs its program, given with --session-sniffer".to_owned(),
        ),
        (
            RivalsFailure::MissingAdapter(Tool::Tshark),
            "the tshark tool captures one adapter, given with --adapter".to_owned(),
        ),
        (
            RivalsFailure::MissingSecondAddress,
            "the newpeer scenario needs a second address".to_owned(),
        ),
        (
            RivalsFailure::RateRequired,
            "the rate and long scenarios need a rate".to_owned(),
        ),
        (
            RivalsFailure::SameAddress(Ipv4Addr::new(1, 0, 0, 243)),
            "the newpeer scenario needs two addresses, and both are 1.0.0.243".to_owned(),
        ),
        (
            RivalsFailure::Launch {
                program: PathBuf::from("tshark.exe"),
                source: ErrorKind::NotFound.into(),
            },
            "tshark.exe did not start: entity not found".to_owned(),
        ),
        (
            RivalsFailure::Bind(ErrorKind::AddrInUse.into()),
            "the sender has no socket: address in use".to_owned(),
        ),
        (
            RivalsFailure::NoLocalAppData,
            "LOCALAPPDATA is not set".to_owned(),
        ),
        (
            RivalsFailure::ThreadPanicked("sender"),
            "the sender thread panicked".to_owned(),
        ),
    ];
    for (failure, said) in cases {
        assert_eq!(failure.to_string(), said);
    }
}

#[cfg(not(windows))]
#[test]
fn says_it_runs_on_windows_only() {
    assert_eq!(
        RivalsFailure::WindowsOnly.to_string(),
        "sniffer-rivals runs on Windows only"
    );
    assert!(RivalsFailure::WindowsOnly.source().is_none());
}

#[test]
fn keeps_the_cause_of_a_launch_or_a_bind() {
    let launch = RivalsFailure::Launch {
        program: PathBuf::from("tshark.exe"),
        source: ErrorKind::NotFound.into(),
    };
    assert_eq!(
        launch.source().map(ToString::to_string),
        Some("entity not found".to_owned())
    );
    assert_eq!(
        RivalsFailure::Bind(Error::from(ErrorKind::AddrInUse))
            .source()
            .map(ToString::to_string),
        Some("address in use".to_owned())
    );
    assert!(RivalsFailure::Usage.source().is_none());
    assert!(RivalsFailure::NotText(OsString::new()).source().is_none());
    assert!(RivalsFailure::UnknownFlag(String::new()).source().is_none());
    assert!(
        RivalsFailure::MissingValue(String::new())
            .source()
            .is_none()
    );
    assert!(RivalsFailure::UnknownTool(String::new()).source().is_none());
    assert!(
        RivalsFailure::UnknownScenario(String::new())
            .source()
            .is_none()
    );
    assert!(RivalsFailure::BadAddress(String::new()).source().is_none());
    assert!(RivalsFailure::BadRate(String::new()).source().is_none());
    assert!(
        RivalsFailure::MissingProgram(Tool::Sniffer)
            .source()
            .is_none()
    );
    assert!(
        RivalsFailure::MissingAdapter(Tool::Sniffer)
            .source()
            .is_none()
    );
    assert!(RivalsFailure::MissingSecondAddress.source().is_none());
    assert!(RivalsFailure::RateRequired.source().is_none());
    assert!(
        RivalsFailure::SameAddress(Ipv4Addr::LOCALHOST)
            .source()
            .is_none()
    );
    assert!(RivalsFailure::NoLocalAppData.source().is_none());
    assert!(RivalsFailure::ThreadPanicked("sender").source().is_none());
}
