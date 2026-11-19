use std::io;
use std::process::{Command, Output};

fn sniffer(arguments: &[&str]) -> io::Result<Output> {
    Command::new(env!("CARGO_BIN_EXE_sniffer"))
        .args(arguments)
        .output()
}

#[cfg(not(windows))]
#[test]
fn refuses_to_run_outside_windows() {
    let output = sniffer(&[]).expect("the sniffer binary runs");
    assert!(!output.status.success());
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "Sniffer runs on Windows 11.\n"
    );
}

#[cfg(windows)]
#[test]
fn lists_its_commands_on_windows() {
    let output = sniffer(&["help"]).expect("the sniffer binary runs");
    assert_eq!(output.status.code(), Some(0_i32));
    let listing = String::from_utf8_lossy(&output.stdout);
    assert!(listing.starts_with("Commands:\n"));
    assert!(listing.contains("  sniffer help"));
}

#[cfg(windows)]
#[test]
fn refuses_an_unknown_command_on_windows() {
    let output = sniffer(&["sniff"]).expect("the sniffer binary runs");
    assert_eq!(output.status.code(), Some(2_i32));
    assert!(String::from_utf8_lossy(&output.stderr).starts_with("Unknown command sniff.\n"));
}

#[cfg(windows)]
#[test]
fn refuses_a_path_that_is_not_text_on_windows() {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt as _;

    let output = Command::new(env!("CARGO_BIN_EXE_sniffer"))
        .arg("record")
        .arg(OsString::from_wide(&[0xD800]))
        .output()
        .expect("the sniffer binary runs");
    assert_eq!(output.status.code(), Some(1_i32));
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "Sniffer couldn't read argument 2 because it isn't text.\n"
    );
}
