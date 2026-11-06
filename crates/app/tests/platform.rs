#[cfg(not(windows))]
#[test]
fn refuses_to_run_outside_windows() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_sniffer"))
        .output()
        .expect("the sniffer binary runs");
    assert!(!output.status.success());
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "Sniffer runs on Windows 11.\n"
    );
}
