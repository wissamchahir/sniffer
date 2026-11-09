#[cfg(windows)]
mod windows;

use std::fmt;
use std::path::{Path, PathBuf};

use crate::cache::{FileName, Shelf};

#[cfg(all(windows, test))]
pub(crate) use windows::folder_dot_net_reports;
#[cfg(windows)]
pub(crate) use windows::known_folder;

const SNIFFER: &str = "Sniffer";
const NO_NAMES: &str = "Sniffer's cache files have no names";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Folders {
    roaming: PathBuf,
    local: PathBuf,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FolderError {
    Unnamed,
    Windows(String),
}

impl fmt::Display for FolderError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.reason())
    }
}

impl FolderError {
    #[must_use]
    pub fn reason(&self) -> &str {
        match self {
            Self::Unnamed => NO_NAMES,
            Self::Windows(reason) => reason,
        }
    }
}

impl Folders {
    #[must_use]
    pub fn under(roaming_application_data: &Path, local_application_data: &Path) -> Self {
        Self {
            roaming: roaming_application_data.join(SNIFFER),
            local: local_application_data.join(SNIFFER),
        }
    }

    #[must_use]
    pub fn roaming(&self) -> &Path {
        &self.roaming
    }

    #[must_use]
    pub fn local(&self) -> &Path {
        &self.local
    }

    pub(crate) fn cache(&self, owner: &str) -> Result<Shelf, FolderError> {
        let owner = FileName::new(owner).ok_or(FolderError::Unnamed)?;
        Ok(Shelf::open(self, &owner))
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{FolderError, Folders};
    use crate::cache::{FileName, LISTS_SHELF};
    use crate::database::tests::Scratch;

    #[test]
    fn keeps_each_folder_of_sniffer_under_its_own_application_data() {
        let folders = Folders::under(Path::new("roaming"), Path::new("local"));
        assert_eq!(folders.roaming(), Path::new("roaming").join("Sniffer"));
        assert_eq!(folders.local(), Path::new("local").join("Sniffer"));
    }

    #[test]
    fn names_a_shelf_under_the_local_cache_and_refuses_a_name_no_file_can_hold() {
        let scratch = Scratch::new("folders-cache");
        let folders = Folders::under(
            &scratch.path().join("Roaming"),
            &scratch.path().join("Local"),
        );
        let shelf = folders
            .cache(LISTS_SHELF)
            .expect("the lists shelf is named");
        let name = FileName::new("held").expect("a plain file name");
        shelf
            .put(&name, b"held", crate::cache::Durability::Unsynced)
            .expect("the shelf takes a file");
        assert_eq!(
            std::fs::read(
                scratch
                    .path()
                    .join("Local")
                    .join("Sniffer")
                    .join("Cache")
                    .join(LISTS_SHELF)
                    .join("held")
            )
            .expect("the file is in the local cache"),
            b"held"
        );
        assert!(matches!(
            folders.cache("lists/other"),
            Err(FolderError::Unnamed)
        ));
    }

    #[test]
    fn says_why_a_folder_has_no_name_or_windows_gave_none() {
        assert_eq!(
            FolderError::Unnamed.to_string(),
            "Sniffer's cache files have no names"
        );
        assert_eq!(
            FolderError::Windows("Element not found.".to_owned()).to_string(),
            "Element not found."
        );
        assert_eq!(
            FolderError::Windows("Element not found.".to_owned()).reason(),
            "Element not found."
        );
    }
}
