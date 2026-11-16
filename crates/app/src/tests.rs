use sniffer_engine::test_support::source_files;

#[test]
fn every_app_test_engine_runs_on_a_clock_its_waits_step() {
    let unstepped = [
        concat!("TestEngine", "::default()"),
        concat!("ManualClock", "::default()"),
    ];
    let files = source_files(env!("CARGO_MANIFEST_DIR")).expect("the sources read");
    for file in files.iter().filter(|file| file.path != "test_support.rs") {
        for needle in unstepped {
            assert!(
                !file.text.contains(needle),
                "{} builds an engine on {needle}, whose clock no wait steps, so a timed wait never ends",
                file.path
            );
        }
    }
}
