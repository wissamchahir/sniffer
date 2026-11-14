use std::ffi::OsStr;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use sniffer_engine::export;
use sniffer_engine::sightings::Sightings;
use sniffer_engine::storage::write_atomically;

use crate::command::{CommandFailure, SAVE_FLAG};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Format {
    Csv,
    Json,
}

pub(crate) struct Save {
    path: PathBuf,
    format: Format,
}

impl Save {
    pub(crate) fn new(path: &str) -> Result<Self, CommandFailure> {
        let format = match Path::new(path).extension().and_then(OsStr::to_str) {
            Some(extension) if extension.eq_ignore_ascii_case("csv") => Format::Csv,
            Some(extension) if extension.eq_ignore_ascii_case("json") => Format::Json,
            _ => {
                return Err(CommandFailure::Usage(format!(
                    "{SAVE_FLAG} takes a .csv or .json file, not {path}."
                )));
            }
        };
        let path = PathBuf::from(path);
        sweep_parts(&path);
        Ok(Self { path, format })
    }

    pub(crate) fn save(
        &self,
        sightings: &Sightings,
        now: SystemTime,
    ) -> Result<(), CommandFailure> {
        let text = match self.format {
            Format::Csv => export::csv(sightings, now),
            Format::Json => export::json(sightings, now),
        };
        write_atomically(&self.path, text.as_bytes()).map_err(|error| {
            CommandFailure::Unable(format!(
                "Sniffer couldn't save the table to {}: {error}",
                self.path.display()
            ))
        })
    }
}

pub(crate) fn sweep_parts(path: &Path) {
    let name = path.file_name().unwrap_or(path.as_os_str());
    let folder = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let prefix = format!("{}.part.", name.to_string_lossy());
    for entry in fs::read_dir(folder).into_iter().flatten().flatten() {
        let candidate = entry.file_name().to_string_lossy().into_owned();
        if is_a_part(&candidate, &prefix)
            && File::open(entry.path()).is_ok_and(|file| file.try_lock().is_ok())
        {
            let _ = fs::remove_file(entry.path());
        }
    }
}

fn is_a_part(candidate: &str, prefix: &str) -> bool {
    let Some(tail) = candidate.strip_prefix(prefix) else {
        return false;
    };
    let Some((process, stage)) = tail.split_once('-') else {
        return false;
    };
    !process.is_empty()
        && !stage.is_empty()
        && process.bytes().all(|byte| byte.is_ascii_digit())
        && stage.bytes().all(|byte| byte.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::{env, process};

    use sniffer_engine::sightings::Sightings;
    use sniffer_engine::test_support::clock as now;

    use super::Save;
    use crate::command::CommandFailure;

    fn path(name: &str) -> PathBuf {
        env::temp_dir().join(format!("sniffer-{}-{name}", process::id()))
    }

    fn part_of(path: &Path) -> PathBuf {
        let name = path.file_name().expect("a file name").to_string_lossy();
        path.with_file_name(format!("{name}.part.123-0"))
    }

    #[test]
    fn refuses_a_name_that_is_not_csv_or_json() {
        assert_eq!(
            Save::new("table.txt").err(),
            Some(CommandFailure::Usage(
                "--save takes a .csv or .json file, not table.txt.".to_owned()
            ))
        );
        assert!(Save::new("table").is_err());
    }

    #[test]
    fn writes_a_csv_file_from_the_write_it_is_given() {
        let path = path("save.csv");
        Save::new(&path.to_string_lossy())
            .expect("a CSV save")
            .save(&Sightings::default(), now())
            .expect("the CSV file");
        let text = fs::read_to_string(&path).expect("the CSV file");
        let _ = fs::remove_file(&path);
        assert!(text.starts_with("address,"), "{text}");
        assert!(text.ends_with("\r\n"), "{text}");
    }

    #[test]
    fn writes_a_json_file_from_the_write_it_is_given() {
        let path = path("save.json");
        Save::new(&path.to_string_lossy())
            .expect("a JSON save")
            .save(&Sightings::default(), now())
            .expect("the JSON file");
        assert_eq!(fs::read_to_string(&path).ok(), Some("[]".to_owned()));
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn takes_a_capitalised_extension() {
        let csv = path("upper.CSV");
        let json = path("upper.JSON");
        Save::new(&csv.to_string_lossy())
            .expect("a CSV save")
            .save(&Sightings::default(), now())
            .expect("the CSV file");
        Save::new(&json.to_string_lossy())
            .expect("a JSON save")
            .save(&Sightings::default(), now())
            .expect("the JSON file");
        assert!(
            fs::read_to_string(&csv)
                .expect("the CSV file")
                .starts_with("address,")
        );
        assert_eq!(fs::read_to_string(&json).ok(), Some("[]".to_owned()));
        let _ = fs::remove_file(&csv);
        let _ = fs::remove_file(&json);
    }

    #[test]
    fn sweeps_a_part_a_killed_run_left() {
        let path = path("sweep.csv");
        let part = part_of(&path);
        fs::write(&part, "half").expect("a leftover part");
        let _ = Save::new(&path.to_string_lossy()).expect("a CSV save");
        assert!(!part.exists());
    }

    #[test]
    fn keeps_a_file_of_yours_whose_name_only_starts_like_a_part() {
        let path = path("yours.csv");
        let yours = path.with_file_name(format!(
            "{}.part.two-of-my-own-notes.txt",
            path.file_name().expect("a name").to_string_lossy()
        ));
        fs::write(&yours, "my own notes").expect("a file of the user's");
        let _ = Save::new(&path.to_string_lossy()).expect("a CSV save");
        let is_kept = yours.exists();
        let _ = fs::remove_file(&yours);
        assert!(is_kept, "Sniffer deleted a file it never wrote");
    }

    #[test]
    fn keeps_a_file_of_yours_that_is_not_a_part_number() {
        let path = path("numbered.csv");
        let name = path
            .file_name()
            .expect("a name")
            .to_string_lossy()
            .into_owned();
        let without_stage = path.with_file_name(format!("{name}.part"));
        let without_process = path.with_file_name(format!("{name}.part.4242"));
        fs::write(&without_stage, "my own notes").expect("a file of the user's");
        fs::write(&without_process, "my own notes").expect("a file of the user's");
        let _ = Save::new(&path.to_string_lossy()).expect("a CSV save");
        let is_kept = without_stage.exists() && without_process.exists();
        let _ = fs::remove_file(&without_stage);
        let _ = fs::remove_file(&without_process);
        assert!(is_kept, "Sniffer deleted a file it never wrote");
    }

    #[test]
    fn keeps_a_file_of_yours_that_only_ends_in_a_number() {
        let path = path("ending.csv");
        let name = path
            .file_name()
            .expect("a name")
            .to_string_lossy()
            .into_owned();
        let worded = path.with_file_name(format!("{name}.part.notes-2"));
        let without_process = path.with_file_name(format!("{name}.part.-5"));
        fs::write(&worded, "my own notes").expect("a file of the user's");
        fs::write(&without_process, "my own notes").expect("a file of the user's");
        let _ = Save::new(&path.to_string_lossy()).expect("a CSV save");
        let is_kept = worded.exists() && without_process.exists();
        let _ = fs::remove_file(&worded);
        let _ = fs::remove_file(&without_process);
        assert!(is_kept, "Sniffer deleted a file it never wrote");
    }

    #[test]
    fn keeps_a_part_another_writer_holds() {
        let path = path("held.csv");
        let part = part_of(&path);
        fs::write(&part, "half").expect("a part in flight");
        let held = fs::File::open(&part).expect("the part");
        held.try_lock().expect("the lock");
        let _ = Save::new(&path.to_string_lossy()).expect("a CSV save");
        assert!(part.exists());
        drop(held);
        let _ = fs::remove_file(&part);
    }
}
