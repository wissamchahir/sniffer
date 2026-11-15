use std::path::{Path, PathBuf};

pub(crate) fn checked_in() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("src")
        .join("bindings.rs")
}

pub(crate) fn generate(output: &Path) {
    windows_bindgen::Bindgen::new()
        .filter_file(Path::new(env!("CARGO_MANIFEST_DIR")).join("filters.txt"))
        .flat()
        .output(output)
        .write();
}
