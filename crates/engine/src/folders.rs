#[cfg(windows)]
mod windows;

use std::path::{Path, PathBuf};
#[cfg(all(windows, test))]
use std::sync::OnceLock;

use crate::cache::{FileName, Shelf};
use crate::message::Message;
#[cfg(windows)]
use sniffer_bindings::{FOLDERID_LocalAppData, FOLDERID_RoamingAppData};

#[cfg(all(windows, test))]
pub(crate) use windows::folder_dot_net_reports;
#[cfg(windows)]
pub(crate) use windows::known_folder;

const SNIFFER: &str = "Sniffer";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Folders {
    roaming: PathBuf,
    local: PathBuf,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FolderError {
    Unnamed,
    Windows(Message),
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
        #[cfg(all(windows, test))]
        self.refuse_the_real_folders();
        &self.roaming
    }

    #[must_use]
    pub fn local(&self) -> &Path {
        #[cfg(all(windows, test))]
        self.refuse_the_real_folders();
        &self.local
    }

    #[cfg(all(windows, test))]
    fn refuse_the_real_folders(&self) {
        static REAL: OnceLock<Option<Folders>> = OnceLock::new();
        let real = REAL.get_or_init(|| Folders::locate().ok());
        assert!(
            real.as_ref() != Some(self),
            "a test must use scratch folders, never the real Sniffer folders"
        );
    }

    pub(crate) fn cache(&self, owner: &str) -> Result<Shelf, FolderError> {
        let owner_name = FileName::new(owner).ok_or(FolderError::Unnamed)?;
        Ok(Shelf::open(self, &owner_name))
    }

    #[cfg(windows)]
    pub fn locate() -> Result<Self, FolderError> {
        Ok(Self::under(
            &known_folder(&FOLDERID_RoamingAppData)?,
            &known_folder(&FOLDERID_LocalAppData)?,
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use super::{FolderError, Folders};
    use crate::cache::{Durability, FileName, LISTS_SHELF};
    use crate::test_support::Scratch;

    #[test]
    fn keeps_each_folder_of_sniffer_under_its_own_application_data() {
        let folders = Folders::under(Path::new("roaming"), Path::new("local"));
        assert_eq!(folders.roaming(), Path::new("roaming").join("Sniffer"));
        assert_eq!(folders.local(), Path::new("local").join("Sniffer"));
    }

    #[test]
    fn names_a_shelf_under_the_local_cache_and_refuses_a_name_no_file_can_hold() {
        let scratch = Scratch::new();
        let folders = Folders::under(
            &scratch.path().join("Roaming"),
            &scratch.path().join("Local"),
        );
        let shelf = folders
            .cache(LISTS_SHELF)
            .expect("the lists shelf is named");
        let name = FileName::new("held").expect("a plain file name");
        shelf
            .put(&name, b"held", Durability::Unsynced)
            .expect("the shelf takes a file");
        assert_eq!(
            fs::read(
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
}
