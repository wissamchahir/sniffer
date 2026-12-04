use super::{Engine, Launch, Unstarted};
use sniffer_engine::testing::Scratch;
use std::ffi::OsString;
use std::fs;
use std::path::PathBuf;

fn launched(arguments: &[&str]) -> Result<Launch, Unstarted> {
    Launch::read(arguments.iter().map(OsString::from))
}

fn unstarted(launch: Result<Launch, Unstarted>) -> Option<Unstarted> {
    match Engine::start(launch) {
        Engine::Unstarted(unstarted) => Some(unstarted),
        Engine::Running(_) | Engine::Stopped => None,
    }
}

#[test]
fn reads_a_replay_and_a_numbers_report_in_either_order() {
    let expected = Launch {
        replay: Some(PathBuf::from("lobby.recording")),
        numbers: Some(PathBuf::from("numbers.md")),
    };
    assert_eq!(
        launched(&["--replay", "lobby.recording", "--numbers", "numbers.md"]),
        Ok(expected.clone())
    );
    assert_eq!(
        launched(&["--numbers", "numbers.md", "--replay", "lobby.recording"]),
        Ok(expected)
    );
    assert_eq!(launched(&[]), Ok(Launch::default()));
}

#[test]
fn refuses_an_unknown_flag_a_missing_file_and_a_flag_given_twice() {
    for arguments in [
        &["--adapter", "Wi-Fi"][..],
        &["--replay"][..],
        &["--replay", "one.recording", "--replay", "two.recording"][..],
    ] {
        assert_eq!(launched(arguments), Err(Unstarted::Usage), "{arguments:?}");
    }
}

#[test]
fn says_which_file_it_could_not_use() {
    let scratch = Scratch::new();
    let missing = scratch.path().join("missing.recording");
    let notes = scratch.path().join("notes.recording");
    fs::write(&notes, "a shopping list\n").expect("the file is written");
    let lobby = scratch.path().join("lobby.recording");
    fs::write(
        &lobby,
        "sniffer-recording 4\n1794987949.512291 started 1 mobile-hotspot 192.168.137.0/24 {773F8938-E387-4C49-8973-E7E249562D55}\n",
    )
    .expect("the file is written");
    let refused_numbers = scratch.path().join("numbers.md");
    fs::write(&refused_numbers, "## Session numbers\n").expect("the file is written");
    let argument = |path: &PathBuf| path.to_string_lossy().into_owned();
    assert_eq!(
        unstarted(launched(&["--replay", &argument(&missing)])),
        Some(Unstarted::Unread(missing.clone()))
    );
    assert_eq!(
        unstarted(launched(&["--replay", &argument(&notes)])),
        Some(Unstarted::NotARecording(notes.clone()))
    );
    assert_eq!(
        unstarted(launched(&[
            "--replay",
            &argument(&lobby),
            "--numbers",
            &argument(&refused_numbers)
        ])),
        Some(Unstarted::NotNumbers(refused_numbers.clone()))
    );
    assert_eq!(unstarted(launched(&["--replay", &argument(&lobby)])), None);
}

#[cfg(not(windows))]
#[test]
fn captures_only_on_windows_without_a_replay() {
    assert_eq!(unstarted(launched(&[])), Some(Unstarted::OnlyOnWindows));
}
