use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use sniffer_engine::export::{self, Fields};
use sniffer_engine::sightings::Sightings;
use sniffer_engine::storage::{Policy, SavedFile};
use sniffer_engine::text;

use crate::command::CommandFailure;
use crate::wording;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Format {
    Csv,
    Json,
}

pub(crate) struct Save {
    path: PathBuf,
    file: SavedFile,
    format: Format,
}

impl Save {
    pub(crate) fn new(path: &str) -> Result<Self, CommandFailure> {
        let format = match Path::new(path).extension().and_then(OsStr::to_str) {
            Some(extension) if extension.eq_ignore_ascii_case("csv") => Format::Csv,
            Some(extension) if extension.eq_ignore_ascii_case("json") => Format::Json,
            _ => {
                return Err(CommandFailure::Usage(wording::not_a_table_file(path)));
            }
        };
        let owned_path = PathBuf::from(path);
        let file = SavedFile::at(&owned_path, Policy::Replace);
        Ok(Self {
            path: owned_path,
            file,
            format,
        })
    }

    pub(crate) fn save(
        &self,
        sightings: &Sightings,
        now: SystemTime,
    ) -> Result<(), CommandFailure> {
        let text = match self.format {
            Format::Csv => export::csv_with(sightings, now, &Fields::all(), &text::address),
            Format::Json => export::json_with(sightings, now, &Fields::all(), &text::address),
        };
        self.file.save(text.as_bytes()).map_err(|failure| {
            CommandFailure::Unable(wording::table_unsaved(
                self.path.display(),
                wording::save_failure(&failure),
            ))
        })
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};

    use sniffer_engine::sightings::Sightings;
    use sniffer_engine::testing::Scratch;
    use sniffer_engine::testing::clock as now;

    use super::Save;
    use crate::command::CommandFailure;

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
        assert!(matches!(Save::new("table"), Err(CommandFailure::Usage(_))));
    }

    #[test]
    fn writes_a_csv_file_from_the_write_it_is_given() {
        let scratch = Scratch::new();
        let path = scratch.path().join("save.csv");
        Save::new(&path.to_string_lossy())
            .expect("a CSV save")
            .save(&Sightings::default(), now())
            .expect("the CSV file");
        let text = fs::read_to_string(&path).expect("the CSV file");
        assert!(text.starts_with("address,"), "{text}");
        assert!(text.ends_with("\r\n"), "{text}");
    }

    #[test]
    fn writes_a_json_file_from_the_write_it_is_given() {
        let scratch = Scratch::new();
        let path = scratch.path().join("save.json");
        Save::new(&path.to_string_lossy())
            .expect("a JSON save")
            .save(&Sightings::default(), now())
            .expect("the JSON file");
        assert_eq!(fs::read_to_string(&path).ok(), Some("[]".to_owned()));
    }

    #[test]
    fn takes_a_capitalised_extension() {
        let scratch = Scratch::new();
        let csv = scratch.path().join("upper.CSV");
        let json = scratch.path().join("upper.JSON");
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
    }

    #[test]
    fn sweeps_a_part_a_killed_run_left() {
        let scratch = Scratch::new();
        let path = scratch.path().join("sweep.csv");
        let part = part_of(&path);
        fs::write(&part, "half").expect("a leftover part");
        drop(Save::new(&path.to_string_lossy()).expect("a CSV save"));
        assert!(!part.exists());
    }
}
