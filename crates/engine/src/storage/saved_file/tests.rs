use std::fs;
use std::io::{self, ErrorKind};
use std::path::Path;
use std::process;
use std::sync::Mutex;

use super::{Disk, Policy, SaveFailure, SavedFile, Steps, folder_of, sweep_parts};
use crate::test_support::Scratch;

struct Faulty<Writing, Publishing> {
    write: Writing,
    publish: Publishing,
}

impl<Writing, Publishing> Steps for Faulty<Writing, Publishing>
where
    Writing: Fn(&mut fs::File, &[u8]) -> io::Result<()>,
    Publishing: Fn(&Path, &Path, Policy) -> io::Result<()>,
{
    fn write(&self, file: &mut fs::File, bytes: &[u8]) -> io::Result<()> {
        (self.write)(file, bytes)
    }

    fn publish(&self, part: &Path, target: &Path, policy: Policy) -> io::Result<()> {
        (self.publish)(part, target, policy)
    }
}

fn part_names(folder: &Path) -> Vec<String> {
    fs::read_dir(folder)
        .expect("the folder reads")
        .filter_map(|entry| {
            let name = entry.ok()?.file_name().to_string_lossy().into_owned();
            name.contains(".part").then_some(name)
        })
        .collect()
}

fn kind(saved: Result<(), SaveFailure>) -> Result<(), String> {
    saved.map_err(|failure| match failure {
        SaveFailure::DriveCannotHold => "drive cannot hold".to_owned(),
        SaveFailure::AlreadyExists => "already exists".to_owned(),
        SaveFailure::Other(error) => format!("other: {:?}", error.kind()),
    })
}

fn publishing(publish: impl Fn(&Path, &Path, Policy) -> io::Result<()>) -> impl Steps {
    Faulty {
        write: |file: &mut fs::File, bytes: &[u8]| Disk.write(file, bytes),
        publish,
    }
}

#[test]
fn writes_a_file_named_without_a_folder() {
    let name = format!("sniffer-review-{}.csv", process::id());
    let saved = SavedFile::at(Path::new(&name), Policy::Replace).save(b"new");
    let read = fs::read(&name).ok();
    drop(fs::remove_file(&name));
    assert_eq!(kind(saved), Ok(()));
    assert_eq!(read, Some(b"new".to_vec()));
}

#[test]
fn writes_a_file_named_with_forward_slashes() {
    let scratch = Scratch::new();
    let path = format!(
        "{}/review.csv",
        scratch.path().display().to_string().replace('\\', "/")
    );
    let saved = SavedFile::at(Path::new(&path), Policy::Replace).save(b"new");
    assert_eq!(kind(saved), Ok(()));
    assert_eq!(fs::read(&path).ok(), Some(b"new".to_vec()));
}

#[test]
fn replaces_an_old_file_with_the_whole_new_one_each_time() {
    let scratch = Scratch::new();
    let path = scratch.path().join("table.csv");
    fs::write(&path, "old").expect("an old file");
    let file = SavedFile::at(&path, Policy::Replace);
    assert_eq!(kind(file.save(b"one")), Ok(()));
    assert_eq!(fs::read(&path).ok(), Some(b"one".to_vec()));
    assert_eq!(kind(file.save(b"two")), Ok(()));
    assert_eq!(fs::read(&path).ok(), Some(b"two".to_vec()));
    assert_eq!(part_names(scratch.path()), Vec::<String>::new());
}

#[test]
fn writes_a_file_that_did_not_exist_under_either_policy() {
    let scratch = Scratch::new();
    for (policy, name) in [
        (Policy::Replace, "table.json"),
        (Policy::KeepExisting, "numbers.md"),
    ] {
        let path = scratch.path().join(name);
        assert_eq!(
            kind(SavedFile::at(&path, policy).save(b"[]")),
            Ok(()),
            "{policy:?}"
        );
        assert_eq!(fs::read(&path).ok(), Some(b"[]".to_vec()), "{policy:?}");
    }
    assert_eq!(part_names(scratch.path()), Vec::<String>::new());
}

#[test]
fn keeps_an_existing_file_and_its_bytes() {
    let scratch = Scratch::new();
    let path = scratch.path().join("numbers.md");
    fs::write(&path, "mine").expect("an existing file");
    let saved = SavedFile::at(&path, Policy::KeepExisting).save(b"new");
    assert_eq!(kind(saved), Err("already exists".to_owned()));
    assert_eq!(fs::read(&path).ok(), Some(b"mine".to_vec()));
    assert_eq!(part_names(scratch.path()), Vec::<String>::new());
}

#[test]
fn refuses_a_folder_where_the_file_goes() {
    let scratch = Scratch::new();
    let path = scratch.path().join("table.csv");
    fs::create_dir(&path).expect("a folder where the file goes");
    #[cfg(windows)]
    let replaced = "other: PermissionDenied";
    #[cfg(not(windows))]
    let replaced = "other: IsADirectory";
    assert_eq!(
        kind(SavedFile::at(&path, Policy::Replace).save(b"new")),
        Err(replaced.to_owned())
    );
    assert_eq!(
        kind(SavedFile::at(&path, Policy::KeepExisting).save(b"new")),
        Err("already exists".to_owned())
    );
    assert!(path.is_dir());
    assert_eq!(part_names(scratch.path()), Vec::<String>::new());
}

#[test]
fn refuses_a_path_with_no_file_name() {
    assert_eq!(
        kind(SavedFile::at(Path::new(".."), Policy::Replace).save(b"new")),
        Err("other: InvalidInput".to_owned())
    );
}

#[test]
fn refuses_a_file_another_process_creates_before_the_save_publishes() {
    let scratch = Scratch::new();
    let path = scratch.path().join("numbers.md");
    let rival = publishing(|part, target, policy| {
        fs::write(target, "a rival's numbers")?;
        Disk.publish(part, target, policy)
    });
    let saved = SavedFile::at(&path, Policy::KeepExisting).save_on(&rival, b"new");
    assert_eq!(kind(saved), Err("already exists".to_owned()));
    assert_eq!(fs::read(&path).ok(), Some(b"a rival's numbers".to_vec()));
    assert_eq!(part_names(scratch.path()), Vec::<String>::new());
}

#[test]
fn says_when_a_drive_cannot_hold_a_file_it_must_not_replace() {
    let scratch = Scratch::new();
    let path = scratch.path().join("numbers.md");
    let without_links = publishing(|_, _, _| Err(io::Error::from(ErrorKind::Unsupported)));
    let file = SavedFile::at(&path, Policy::KeepExisting);
    assert_eq!(
        kind(file.save_on(&without_links, b"new")),
        Err("drive cannot hold".to_owned())
    );
    let invalid_function = publishing(|_, _, _| Err(io::Error::from_raw_os_error(1)));
    let expected = if cfg!(windows) {
        "drive cannot hold".to_owned()
    } else {
        format!("other: {:?}", io::Error::from_raw_os_error(1).kind())
    };
    assert_eq!(kind(file.save_on(&invalid_function, b"new")), Err(expected));
    assert_eq!(
        kind(SavedFile::at(&path, Policy::Replace).save_on(&without_links, b"new")),
        Err("other: Unsupported".to_owned())
    );
    assert!(!path.exists());
    assert_eq!(part_names(scratch.path()), Vec::<String>::new());
}

#[test]
fn fails_when_the_part_disappears_before_it_is_published() {
    let scratch = Scratch::new();
    let path = scratch.path().join("numbers.md");
    let vanishing = publishing(|part, target, policy| {
        fs::remove_file(part)?;
        Disk.publish(part, target, policy)
    });
    let saved = SavedFile::at(&path, Policy::KeepExisting).save_on(&vanishing, b"new");
    let failed = kind(saved);
    assert!(
        failed
            .as_ref()
            .is_err_and(|text| text.starts_with("other: ")),
        "{failed:?}"
    );
    assert!(!path.exists());
    assert_eq!(part_names(scratch.path()), Vec::<String>::new());
}

#[test]
fn leaves_nothing_when_the_write_fails() {
    let scratch = Scratch::new();
    let path = scratch.path().join("numbers.md");
    fs::write(scratch.path().join("table.csv"), "old").expect("an old table");
    let full = Faulty {
        write: |_: &mut fs::File, _: &[u8]| Err(io::Error::from(ErrorKind::StorageFull)),
        publish: |part: &Path, target: &Path, policy| Disk.publish(part, target, policy),
    };
    for (policy, name) in [
        (Policy::KeepExisting, "numbers.md"),
        (Policy::Replace, "table.csv"),
    ] {
        let saved = SavedFile::at(&scratch.path().join(name), policy).save_on(&full, b"new");
        assert_eq!(kind(saved), Err("other: StorageFull".to_owned()), "{name}");
    }
    assert!(!path.exists());
    assert_eq!(
        fs::read(scratch.path().join("table.csv")).ok(),
        Some(b"old".to_vec())
    );
    assert_eq!(part_names(scratch.path()), Vec::<String>::new());
}

#[test]
fn sweeps_the_parts_a_killed_run_left_and_keeps_every_other_file() {
    let scratch = Scratch::new();
    let path = scratch.path().join("numbers.md");
    let left = ["numbers.md.part.4242-0", "numbers.md.part.1-17"];
    let kept = [
        "numbers.md.part.two-of-my-own-notes.txt",
        "numbers.md.part",
        "numbers.md.part.4242",
        "numbers.md.part.-5",
        "numbers.md.part.notes-2",
        "table.csv.part.4242-0",
    ];
    for name in left.iter().chain(&kept) {
        fs::write(scratch.path().join(name), "half").expect("a file beside the target");
    }
    let file = SavedFile::at(&path, Policy::KeepExisting);
    for name in left {
        assert!(!scratch.path().join(name).exists(), "{name}");
    }
    for name in kept {
        assert!(scratch.path().join(name).exists(), "{name}");
    }
    assert_eq!(kind(file.save(b"new")), Ok(()));
}

#[test]
fn keeps_a_part_its_writer_holds_open_from_a_sweep() {
    let scratch = Scratch::new();
    let path = scratch.path().join("table.csv");
    let in_flight = Mutex::new(Vec::new());
    let sweeping = Faulty {
        write: |file: &mut fs::File, bytes: &[u8]| {
            sweep_parts(&path);
            *in_flight.lock().expect("the parts in flight") = part_names(scratch.path());
            Disk.write(file, bytes)
        },
        publish: |part: &Path, target: &Path, policy| Disk.publish(part, target, policy),
    };
    for policy in [Policy::Replace, Policy::KeepExisting] {
        drop(fs::remove_file(&path));
        let saved = SavedFile::at(&path, policy).save_on(&sweeping, b"whole");
        assert_eq!(
            in_flight.lock().expect("the parts in flight").len(),
            1,
            "{policy:?}: the sweep deleted the part in flight"
        );
        assert_eq!(kind(saved), Ok(()), "{policy:?}");
        assert_eq!(fs::read(&path).ok(), Some(b"whole".to_vec()), "{policy:?}");
    }
    assert_eq!(part_names(scratch.path()), Vec::<String>::new());
}

#[test]
fn names_the_folder_of_a_bare_name_as_the_current_one() {
    assert_eq!(folder_of(Path::new("table.csv")), Path::new("."));
    assert_eq!(
        folder_of(Path::new("folder/table.csv")),
        Path::new("folder")
    );
}
