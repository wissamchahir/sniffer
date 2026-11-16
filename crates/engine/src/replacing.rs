#[cfg(windows)]
mod windows;

#[cfg(not(windows))]
use std::fs;
#[cfg(not(windows))]
use std::io;
#[cfg(not(windows))]
use std::path::Path;

#[cfg(windows)]
pub(crate) use windows::{remove_entry, replace};

#[cfg(not(windows))]
pub(crate) fn remove_entry(path: &Path) -> io::Result<()> {
    fs::remove_dir(path).or_else(|_| fs::remove_file(path))
}

#[cfg(not(windows))]
pub(crate) fn replace(source: &Path, target: &Path) -> io::Result<()> {
    fs::rename(source, target)
}
