use std::collections::BTreeSet;
use std::env;
use std::io::{self, Write as _};
use std::net::IpAddr;
use std::path::PathBuf;

use super::KILLED_FOLDER;
use crate::capturing::Feed;
use crate::datagram::Direction;
use crate::storage::files::File;
use crate::storage::history::HistoryRecorder;
use crate::storage::history::tests::{datagram, real_run, wall};
use crate::storage::notebook::apply;
use crate::storage::{Edit, ListName, NonEmptyText};
use crate::testing::{FRIEND, ManualClock};

#[test]
#[ignore = "runs in a child process that the parent test kills"]
#[expect(clippy::print_stdout, reason = "the test reports by printing")]
fn writes_and_waits_to_be_killed() {
    let folder = env::var_os(KILLED_FOLDER).expect("the folder of the parent test");
    let folder_path = PathBuf::from(folder);
    let notebook = File::Notebook
        .open(&folder_path)
        .expect("the notebook opens");
    let history = File::History.open(&folder_path).expect("history opens");
    for edit in [
        Edit::Label {
            peer: IpAddr::from(FRIEND),
            text: NonEmptyText::parse("Killed friend"),
        },
        Edit::AddToList {
            list: ListName::parse("Friends").expect("a list name"),
            peers: BTreeSet::from([IpAddr::from(FRIEND)]),
        },
    ] {
        apply(&notebook, &edit).expect("the edit saves");
    }
    let clock = ManualClock::starting_at(wall(0));
    let mut recorder = HistoryRecorder::default();
    recorder.feed(&Feed::Started(real_run()), &history, clock.at(0));
    recorder.feed(
        &datagram(FRIEND, Direction::Sent, 100, 1),
        &history,
        clock.at(1),
    );
    recorder.save(&history, clock.at(6)).expect("history saves");
    println!("written");
    io::stdout().flush().expect("the output flushes");
    io::copy(&mut io::stdin(), &mut io::sink()).expect("the input ends");
}
