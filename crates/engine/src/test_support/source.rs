use std::fs;
use std::io;
use std::path::Path;

const TEST_CODE: [&str; 4] = ["tests", "tests.rs", "test_support", "test_support.rs"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceFile {
    pub path: String,
    pub text: String,
}

impl SourceFile {
    #[must_use]
    pub fn is_test_code(&self) -> bool {
        self.path.split('/').any(|part| TEST_CODE.contains(&part))
    }
}

pub fn source_files(manifest_folder: &str) -> io::Result<Vec<SourceFile>> {
    let root = Path::new(manifest_folder).join("src");
    let mut files = Vec::new();
    collect(&root, &root, &mut files)?;
    files.sort_by(|first, second| first.path.cmp(&second.path));
    Ok(files)
}

fn collect(root: &Path, folder: &Path, files: &mut Vec<SourceFile>) -> io::Result<()> {
    for entry in fs::read_dir(folder)? {
        let path = entry?.path();
        if path.is_dir() {
            collect(root, &path, files)?;
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            let relative = path.strip_prefix(root).map_err(io::Error::other)?;
            let parts: Vec<String> = relative
                .components()
                .map(|part| part.as_os_str().to_string_lossy().into_owned())
                .collect();
            files.push(SourceFile {
                path: parts.join("/"),
                text: fs::read_to_string(&path)?,
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{SourceFile, source_files};

    fn named(path: &str) -> SourceFile {
        SourceFile {
            path: path.to_owned(),
            text: String::new(),
        }
    }

    #[test]
    fn reads_every_source_file_of_the_crate_by_its_path_under_src() {
        let files = source_files(env!("CARGO_MANIFEST_DIR")).expect("the sources read");
        let paths: Vec<&str> = files.iter().map(|file| file.path.as_str()).collect();
        assert!(paths.contains(&"lib.rs"));
        assert!(paths.contains(&"test_support/source.rs"));
        assert!(paths.contains(&"local_time/windows.rs"));
        assert!(paths.is_sorted());
        let this = files
            .iter()
            .find(|file| file.path == "test_support/source.rs")
            .expect("this file is listed");
        assert_eq!(this.text, include_str!("source.rs"));
    }

    #[test]
    fn calls_a_file_test_code_when_it_or_a_folder_above_it_is_named_for_tests() {
        let test_code: Vec<bool> = [
            "tests.rs",
            "lists/tests.rs",
            "lists/tests/fixtures.rs",
            "test_support.rs",
            "test_support/wait.rs",
            "lists.rs",
            "lists/refresh/testing.rs",
            "network/scripted.rs",
            "contests.rs",
        ]
        .iter()
        .map(|path| named(path).is_test_code())
        .collect();
        assert_eq!(
            test_code,
            [true, true, true, true, true, false, false, false, false]
        );
    }
}
