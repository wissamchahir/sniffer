#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub(crate) use windows::{remove_entry, replace};

#[cfg(not(windows))]
pub(crate) fn remove_entry(path: &std::path::Path) -> std::io::Result<()> {
    std::fs::remove_dir(path).or_else(|_| std::fs::remove_file(path))
}

#[cfg(not(windows))]
pub(crate) fn replace(source: &std::path::Path, target: &std::path::Path) -> std::io::Result<()> {
    std::fs::rename(source, target)
}
