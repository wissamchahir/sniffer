use sniffer_engine::testing::source_files;

#[test]
fn every_app_test_engine_runs_on_a_clock_its_waits_step() {
    let unstepped = concat!("ManualClock", "::default()");
    let files = source_files(env!("CARGO_MANIFEST_DIR")).expect("the sources read");
    for file in files.iter().filter(|file| file.path != "testing.rs") {
        assert!(
            !file.text.contains(unstepped),
            "{} builds an engine on {unstepped}, whose clock no wait steps, so a timed wait never ends",
            file.path
        );
    }
}

#[test]
fn every_app_test_builds_its_engine_through_test_engine() {
    let assembled = concat!("Sniffer", "::assemble(");
    let files = source_files(env!("CARGO_MANIFEST_DIR")).expect("the sources read");
    let assembling: Vec<&str> = files
        .iter()
        .filter(|file| file.text.contains(assembled))
        .map(|file| file.path.as_str())
        .collect();
    assert_eq!(
        assembling,
        ["command.rs"],
        "only a command assembles an engine from its parts, and a test builds one with TestEngine::build"
    );
}
