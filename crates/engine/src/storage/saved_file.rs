#[cfg(test)]
mod tests;

use std::ffi::OsStr;
use std::fs;
use std::io::{self, ErrorKind, Write as _};
use std::path::{self, Path, PathBuf};
use std::process;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::replacing::replace;

const INVALID_FUNCTION: i32 = 1;

static PARTS: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Policy {
    Replace,
    KeepExisting,
}

#[derive(Debug)]
pub enum SaveFailure {
    DriveCannotHold,
    AlreadyExists,
    Other(io::Error),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedFile {
    path: PathBuf,
    policy: Policy,
}

impl SavedFile {
    #[must_use]
    pub fn at(path: &Path, policy: Policy) -> Self {
        sweep_parts(path);
        Self {
            path: path.to_path_buf(),
            policy,
        }
    }

    pub fn save(&self, bytes: &[u8]) -> Result<(), SaveFailure> {
        self.save_on(&Disk, bytes)
    }

    #[cfg(any(test, feature = "testing"))]
    pub fn save_cut_short(&self, bytes: &[u8]) -> Result<(), SaveFailure> {
        self.save_on(&CutShort, bytes)
    }

    fn save_on(&self, disk: &impl Steps, bytes: &[u8]) -> Result<(), SaveFailure> {
        write_through(&self.path, self.policy, disk, bytes).map_err(|error| match self.policy {
            Policy::Replace => SaveFailure::Other(error),
            Policy::KeepExisting => kept_failure(error),
        })
    }
}

trait Steps {
    fn write(&self, file: &mut fs::File, bytes: &[u8]) -> io::Result<()>;
    fn publish(&self, part: &Path, target: &Path, policy: Policy) -> io::Result<()>;
}

struct Disk;

impl Steps for Disk {
    fn write(&self, file: &mut fs::File, bytes: &[u8]) -> io::Result<()> {
        file.write_all(bytes)
    }

    fn publish(&self, part: &Path, target: &Path, policy: Policy) -> io::Result<()> {
        match policy {
            Policy::Replace => replace(part, target),
            Policy::KeepExisting => fs::hard_link(part, target),
        }
    }
}

#[cfg(any(test, feature = "testing"))]
struct CutShort;

#[cfg(any(test, feature = "testing"))]
impl Steps for CutShort {
    fn write(&self, file: &mut fs::File, bytes: &[u8]) -> io::Result<()> {
        Disk.write(file, bytes.get(..bytes.len() / 2).unwrap_or_default())?;
        Err(io::Error::from(ErrorKind::StorageFull))
    }

    fn publish(&self, part: &Path, target: &Path, policy: Policy) -> io::Result<()> {
        Disk.publish(part, target, policy)
    }
}

struct Part {
    path: PathBuf,
}

impl Drop for Part {
    fn drop(&mut self) {
        drop(fs::remove_file(&self.path));
    }
}

fn kept_failure(error: io::Error) -> SaveFailure {
    let kind = error.kind();
    let is_invalid_function = cfg!(windows) && error.raw_os_error() == Some(INVALID_FUNCTION);
    if kind == ErrorKind::Unsupported || is_invalid_function {
        SaveFailure::DriveCannotHold
    } else if kind == ErrorKind::AlreadyExists {
        SaveFailure::AlreadyExists
    } else {
        SaveFailure::Other(error)
    }
}

fn write_through(path: &Path, policy: Policy, disk: &impl Steps, bytes: &[u8]) -> io::Result<()> {
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::from(ErrorKind::InvalidInput))?;
    let absolute_path = &path::absolute(path)?;
    let part = Part {
        path: folder_of(absolute_path).join(format!(
            "{}{}-{}",
            part_prefix(name),
            process::id(),
            PARTS.fetch_add(1, Ordering::Relaxed)
        )),
    };
    let mut file = fs::File::options()
        .write(true)
        .create_new(true)
        .open(&part.path)?;
    let locked = file.try_lock();
    if policy == Policy::KeepExisting {
        locked?;
    }
    disk.write(&mut file, bytes)?;
    file.flush()?;
    file.sync_all()?;
    let published = disk.publish(&part.path, absolute_path, policy);
    drop(file);
    published
}

fn part_prefix(name: &OsStr) -> String {
    format!("{}.part.", name.to_string_lossy())
}

fn sweep_parts(path: &Path) {
    let name = path.file_name().unwrap_or(path.as_os_str());
    let prefix = part_prefix(name);
    for entry in fs::read_dir(folder_of(path))
        .into_iter()
        .flatten()
        .flatten()
    {
        let candidate = entry.file_name().to_string_lossy().into_owned();
        if is_a_part(&candidate, &prefix)
            && let Ok(part) = fs::File::open(entry.path())
            && part.try_lock().is_ok()
        {
            drop(fs::remove_file(entry.path()));
            drop(part);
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

fn folder_of(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}
