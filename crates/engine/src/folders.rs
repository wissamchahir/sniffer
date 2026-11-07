#[cfg(windows)]
mod windows;

use std::path::{Path, PathBuf};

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
pub struct FolderError(pub String);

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
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::Folders;

    #[test]
    fn keeps_each_folder_of_sniffer_under_its_own_application_data() {
        let folders = Folders::under(Path::new("roaming"), Path::new("local"));
        assert_eq!(folders.roaming(), Path::new("roaming").join("Sniffer"));
        assert_eq!(folders.local(), Path::new("local").join("Sniffer"));
    }
}
