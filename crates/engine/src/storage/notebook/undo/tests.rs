use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};
use std::slice;
use std::time::{Duration, SystemTime};

use super::{Undo, edit, undo};
use crate::storage::database::Database;
use crate::storage::files::File;
use crate::storage::notebook::{
    Attention, Edit, ListColor, ListName, Mark, NonEmptyText, Notes, PeerLists, SettingValue, load,
};
use crate::testing::{FRIEND, Scratch};

const STRANGER: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20));

fn name(text: &str) -> ListName {
    ListName::parse(text).expect("a list name")
}

fn text(words: &str) -> Option<NonEmptyText> {
    NonEmptyText::parse(words)
}

fn state(database: &Database) -> (Notes, PeerLists) {
    let loaded = load(database).expect("it reads back");
    (loaded.notes, loaded.lists)
}

fn made(database: &Database, edits: &[Edit]) -> Undo {
    edit(database, edits).expect("the edits save").value
}

fn started(scratch: &Scratch) -> Database {
    let database = File::Notebook.open(scratch.path()).expect("it opens");
    made(
        &database,
        &[
            Edit::Label {
                peer: FRIEND.into(),
                text: text("Friend"),
            },
            Edit::Note {
                peer: FRIEND.into(),
                text: text("Met in a lobby"),
            },
            Edit::AddToList {
                list: name("Crew"),
                peers: BTreeSet::from([FRIEND.into()]),
            },
            Edit::MakeList(name("Rivals")),
            Edit::ColorList {
                list: name("Rivals"),
                color: ListColor::Red,
            },
            Edit::AddToList {
                list: name("Rivals"),
                peers: BTreeSet::from([FRIEND.into(), STRANGER]),
            },
            Edit::MakeList(name("Pals")),
        ],
    );
    database
}

#[test]
fn undoes_every_kind_of_label_note_and_list_edit() {
    let cases = [
        Edit::Label {
            peer: FRIEND.into(),
            text: text("Old friend"),
        },
        Edit::Label {
            peer: FRIEND.into(),
            text: None,
        },
        Edit::Label {
            peer: STRANGER,
            text: text("Stranger"),
        },
        Edit::Note {
            peer: FRIEND.into(),
            text: text("Plays at night"),
        },
        Edit::Note {
            peer: FRIEND.into(),
            text: None,
        },
        Edit::AddToList {
            list: name("Crew"),
            peers: BTreeSet::from([FRIEND.into(), STRANGER]),
        },
        Edit::AddToList {
            list: name("New"),
            peers: BTreeSet::from([STRANGER]),
        },
        Edit::RemoveFromList {
            list: name("Rivals"),
            peers: BTreeSet::from([FRIEND.into(), STRANGER]),
        },
        Edit::MakeList(name("Empty")),
        Edit::MoveList {
            list: name("Pals"),
            to: 0,
        },
        Edit::MoveList {
            list: name("Crew"),
            to: 9,
        },
        Edit::ColorList {
            list: name("Crew"),
            color: ListColor::Green,
        },
        Edit::RenameList {
            list: name("Rivals"),
            to: name("Foes"),
        },
        Edit::DeleteList(name("Rivals")),
        Edit::DeleteList(name("Pals")),
    ];
    for case in cases {
        let scratch = Scratch::new();
        let database = started(&scratch);
        let before = state(&database);
        let reversing = made(&database, slice::from_ref(&case));
        assert_ne!(state(&database), before, "{case:?} changes the notebook");
        undo(&database, &reversing).expect("the undo saves");
        assert_eq!(state(&database), before, "{case:?} comes back");
    }
}

#[test]
fn brings_back_a_deleted_list_with_its_members_color_and_place() {
    let scratch = Scratch::new();
    let database = started(&scratch);
    let reversing = made(&database, &[Edit::DeleteList(name("Rivals"))]);
    undo(&database, &reversing).expect("the undo saves");
    let (_, lists) = state(&database);
    let saved: Vec<(&str, &str)> = lists
        .saved()
        .iter()
        .map(|list| (list.name.text(), list.color.word()))
        .collect();
    assert_eq!(
        saved,
        [("Crew", "blue"), ("Rivals", "red"), ("Pals", "violet")]
    );
    let rivals: Vec<IpAddr> = lists
        .members()
        .iter()
        .filter(|(_, names)| names.contains("Rivals"))
        .map(|(peer, _)| *peer)
        .collect();
    assert_eq!(rivals, [STRANGER, FRIEND.into()]);
}

#[test]
fn leaves_a_mute_and_a_mark_out_of_undo_and_brings_them_back_with_a_deleted_list() {
    let scratch = Scratch::new();
    let database = started(&scratch);
    let through = SystemTime::UNIX_EPOCH + Duration::from_micros(1_764_000_000_123_456);
    let attended = [
        Edit::MuteList {
            list: name("Rivals"),
            is_muted: true,
        },
        Edit::MarkList {
            list: name("Rivals"),
            mark: Mark::Seen {
                through: Some(through),
            },
        },
        Edit::MarkList {
            list: name("Rivals"),
            mark: Mark::Unseen,
        },
    ];
    for case in &attended {
        assert_eq!(
            made(&database, slice::from_ref(case)),
            Undo::default(),
            "{case:?}"
        );
    }
    let reversing = made(&database, &[Edit::DeleteList(name("Rivals"))]);
    undo(&database, &reversing).expect("the undo saves");
    let (_, lists) = state(&database);
    assert_eq!(
        lists.attention_of("Rivals"),
        Attention {
            is_muted: true,
            is_unseen: true,
            seen_through: Some(through),
        }
    );
}

#[test]
fn undoes_edits_made_together_in_one_step() {
    let scratch = Scratch::new();
    let database = started(&scratch);
    let before = state(&database);
    let reversing = made(
        &database,
        &[
            Edit::RemoveFromList {
                list: name("Crew"),
                peers: BTreeSet::from([FRIEND.into()]),
            },
            Edit::AddToList {
                list: name("Pals"),
                peers: BTreeSet::from([FRIEND.into()]),
            },
            Edit::RenameList {
                list: name("Pals"),
                to: name("Mates"),
            },
        ],
    );
    undo(&database, &reversing).expect("the undo saves");
    assert_eq!(state(&database), before);
}

#[test]
fn leaves_nothing_to_undo_after_an_edit_that_changes_nothing_or_a_setting() {
    let scratch = Scratch::new();
    let database = started(&scratch);
    let unchanged = [
        Edit::Label {
            peer: FRIEND.into(),
            text: text("Friend"),
        },
        Edit::Note {
            peer: STRANGER,
            text: None,
        },
        Edit::AddToList {
            list: name("Crew"),
            peers: BTreeSet::from([FRIEND.into()]),
        },
        Edit::RemoveFromList {
            list: name("Crew"),
            peers: BTreeSet::new(),
        },
        Edit::MoveList {
            list: name("Pals"),
            to: 7,
        },
        Edit::ColorList {
            list: name("Rivals"),
            color: ListColor::Red,
        },
        Edit::RenameList {
            list: name("Crew"),
            to: name("Crew"),
        },
        Edit::from(SettingValue::Lookups(false)),
    ];
    for case in unchanged {
        assert_eq!(
            made(&database, slice::from_ref(&case)),
            Undo::default(),
            "{case:?}"
        );
    }
}

#[test]
fn keeps_the_notebook_as_it_was_when_one_of_the_edits_fails() {
    let scratch = Scratch::new();
    let database = started(&scratch);
    let before = state(&database);
    let failed = edit(
        &database,
        &[
            Edit::Label {
                peer: FRIEND.into(),
                text: text("Changed"),
            },
            Edit::DeleteList(name("Missing")),
        ],
    );
    assert!(failed.is_err());
    assert_eq!(state(&database), before);
}
