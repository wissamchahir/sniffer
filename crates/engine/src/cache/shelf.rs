#[cfg(test)]
mod tests;

use std::fs::{self, File};
use std::io::{self, ErrorKind, Read, Seek as _, Write};
use std::path::{Path, PathBuf};
use std::process;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use super::file_name::{FileName, PARTIAL, partial_file_name};
use crate::folders::Folders;
use crate::replacing::{remove_entry, replace};

const CACHE: &str = "Cache";
pub(crate) const LISTS_SHELF: &str = "lists";
pub(crate) const LOOKUPS_SHELF: &str = "lookups";

#[derive(Clone, Debug)]
pub(crate) struct Shelf {
    sniffer: PathBuf,
    cache: PathBuf,
    folder: PathBuf,
    stages: Arc<AtomicU64>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Durability {
    Synced,
    Unsynced,
}

impl Shelf {
    #[must_use]
    pub(crate) fn open(folders: &Folders, owner: &FileName) -> Self {
        let sniffer = folders.local().to_path_buf();
        let cache = sniffer.join(CACHE);
        let folder = cache.join(owner.text());
        Self {
            sniffer,
            cache,
            folder,
            stages: Arc::new(AtomicU64::new(0)),
        }
    }

    pub(crate) fn sweep(&self) {
        if !self.is_built() {
            return;
        }
        fs::read_dir(&self.folder)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|entry| entry.file_name().to_string_lossy().ends_with(PARTIAL))
            .filter(|entry| File::open(entry.path()).is_ok_and(|file| file.try_lock().is_ok()))
            .for_each(|entry| {
                drop(fs::remove_file(entry.path()));
            });
    }

    fn folders(&self) -> [&Path; 3] {
        [&self.sniffer, &self.cache, &self.folder]
    }

    fn is_built(&self) -> bool {
        self.folders()
            .into_iter()
            .all(|folder| fs::symlink_metadata(folder).is_ok_and(|metadata| metadata.is_dir()))
    }

    fn build(&self) -> io::Result<()> {
        for folder in self.folders() {
            if fs::symlink_metadata(folder).is_ok_and(|metadata| !metadata.is_dir()) {
                remove_entry(folder)?;
            }
            fs::create_dir_all(folder)?;
        }
        Ok(())
    }

    fn open_if_present(&self, name: &FileName) -> io::Result<Option<(PathBuf, File)>> {
        if !self.is_built() {
            return Ok(None);
        }
        let path = self.path(name);
        match File::open(&path) {
            Ok(file) => Ok(Some((path, file))),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub(crate) fn read(&self, name: &FileName, longest: u64) -> io::Result<Option<Vec<u8>>> {
        self.open_if_present(name)?
            .map(|(_, file)| {
                let length = file.metadata()?.len();
                bounded(file, longest, length)
            })
            .transpose()
    }

    pub(crate) fn path(&self, name: &FileName) -> PathBuf {
        self.folder.join(name.text())
    }

    pub(crate) fn found(&self, name: &FileName, longest: u64) -> io::Result<Option<PathBuf>> {
        let Some((path, file)) = self.open_if_present(name)? else {
            return Ok(None);
        };
        if file.metadata()?.len() > longest {
            return Err(too_long());
        }
        Ok(Some(path))
    }

    pub(crate) fn names(&self) -> io::Result<Vec<FileName>> {
        if !self.is_built() {
            return Ok(Vec::new());
        }
        let mut names = Vec::new();
        for entry in fs::read_dir(&self.folder)? {
            let directory_entry = entry?;
            if directory_entry.file_type()?.is_file()
                && let Some(name) = directory_entry.file_name().to_str().and_then(FileName::new)
            {
                names.push(name);
            }
        }
        names.sort_by(|first, second| first.text().cmp(second.text()));
        Ok(names)
    }

    pub(crate) fn remove(&self, name: &FileName) -> io::Result<()> {
        if !self.is_built() {
            return Ok(());
        }
        match fs::remove_file(self.folder.join(name.text())) {
            Err(error) if error.kind() != ErrorKind::NotFound => Err(error),
            Ok(()) | Err(_) => Ok(()),
        }
    }

    pub(crate) fn put(
        &self,
        name: &FileName,
        bytes: &[u8],
        durability: Durability,
    ) -> io::Result<()> {
        let mut staged = self.stage(name)?;
        staged.write_all(bytes)?;
        match durability {
            Durability::Synced => staged.written()?.commit(),
            Durability::Unsynced => staged.finish()?.commit(),
        }
    }

    pub(crate) fn stage(&self, name: &FileName) -> io::Result<Staged> {
        self.build()?;
        let stage = self.stages.fetch_add(1, Ordering::Relaxed);
        let path = self
            .folder
            .join(partial_file_name(name.text(), process::id(), stage));
        let partial = Partial {
            file: File::options()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&path)?,
            path,
            target: self.folder.join(name.text()),
            is_committed: false,
        };
        partial.file.try_lock()?;
        Ok(Staged(partial))
    }

    pub(crate) fn hold(&self, name: &FileName) -> io::Result<Held> {
        self.build()?;
        let file = File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(self.folder.join(name.text()))?;
        file.try_lock()?;
        Ok(Held { file })
    }
}

#[derive(Debug)]
pub(crate) struct Held {
    file: File,
}

impl Drop for Held {
    fn drop(&mut self) {
        drop(self.file.unlock());
    }
}

impl Held {
    #[cfg(test)]
    fn forked(&self) -> io::Result<Self> {
        Ok(Self {
            file: self.file.try_clone()?,
        })
    }
}

struct Partial {
    file: File,
    path: PathBuf,
    target: PathBuf,
    is_committed: bool,
}

impl Drop for Partial {
    fn drop(&mut self) {
        if !self.is_committed {
            drop(fs::remove_file(&self.path));
        }
    }
}

pub(crate) struct Staged(Partial);

impl Write for Staged {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.file.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.file.flush()
    }
}

impl Staged {
    fn finish(self) -> io::Result<Written> {
        let Self(partial) = self;
        partial.file.unlock()?;
        partial.file.try_lock_shared()?;
        Ok(Written(partial))
    }

    pub(crate) fn written(self) -> io::Result<Written> {
        let Self(partial) = self;
        partial.file.sync_all()?;
        Self(partial).finish()
    }
}

pub(crate) struct Written(Partial);

impl Written {
    pub(crate) fn read(&mut self) -> io::Result<Vec<u8>> {
        self.0.file.rewind()?;
        let mut bytes = Vec::new();
        self.0.file.read_to_end(&mut bytes)?;
        Ok(bytes)
    }

    pub(crate) fn commit(mut self) -> io::Result<()> {
        replace(&self.0.path, &self.0.target)?;
        self.0.is_committed = true;
        Ok(())
    }

    #[cfg(test)]
    fn path(&self) -> &Path {
        &self.0.path
    }
}

fn bounded(reader: impl Read, longest: u64, length: u64) -> io::Result<Vec<u8>> {
    let limit = longest.saturating_add(1);
    let mut bytes = Vec::with_capacity(usize::try_from(length.min(limit)).unwrap_or_default());
    reader.take(limit).read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > longest {
        return Err(too_long());
    }
    Ok(bytes)
}

fn too_long() -> io::Error {
    io::Error::from(ErrorKind::FileTooLarge)
}
