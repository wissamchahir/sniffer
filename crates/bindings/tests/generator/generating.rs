use std::path::{Path, PathBuf};
use std::{fs, io};

pub(crate) fn checked_in() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("src")
        .join("bindings.rs")
}

pub(crate) fn generate(output: &Path) -> io::Result<()> {
    windows_bindgen::Bindgen::new()
        .filter_file(Path::new(env!("CARGO_MANIFEST_DIR")).join("filters.txt"))
        .full()
        .output(output)
        .write();
    let generated = fs::read_to_string(output)?;
    let without_panics =
        generated.replace(".try_into().unwrap()", ".try_into().unwrap_or(u32::MAX)");
    fs::write(output, without_panics)
}
