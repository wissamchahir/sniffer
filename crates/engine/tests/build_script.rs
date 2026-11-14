use std::fs;
use std::path::Path;

#[test]
fn watches_only_files_that_exist() {
    let crate_folder = Path::new(env!("CARGO_MANIFEST_DIR"));
    let script = fs::read_to_string(crate_folder.join("build.rs")).expect("the build script");
    let watched: Vec<&str> = script
        .split("cargo::rerun-if-changed=")
        .skip(1)
        .filter_map(|rest| rest.split('"').next())
        .filter(|path| !path.contains('{'))
        .collect();
    assert!(!watched.is_empty());
    for path in watched {
        assert!(
            crate_folder.join(path).exists(),
            "build.rs watches {path}, which isn't there, so Cargo runs it on every build"
        );
    }
}
