use std::fs;
use std::io;
use std::path::{Path, PathBuf};

const ROOT_PAGES: [&str; 3] = ["README.md", "SECURITY.md", "AGENTS.md"];
const OUTSIDE: [&str; 3] = ["http", "#", "mailto:"];

fn pages() -> io::Result<Vec<PathBuf>> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut pages: Vec<PathBuf> = ROOT_PAGES.into_iter().map(|name| root.join(name)).collect();
    let mut folders = vec![root.join("docs")];
    while let Some(folder) = folders.pop() {
        for entry in fs::read_dir(&folder)? {
            let path = entry?.path();
            if path.is_dir() {
                folders.push(path);
            } else if path.extension().is_some_and(|extension| extension == "md") {
                pages.push(path);
            }
        }
    }
    Ok(pages)
}

fn relative_targets(text: &str) -> Vec<&str> {
    text.split("](")
        .skip(1)
        .filter_map(|rest| rest.split(')').next())
        .filter(|target| !OUTSIDE.iter().any(|prefix| target.starts_with(prefix)))
        .map(|target| target.split('#').next().unwrap_or(target))
        .collect()
}

fn broken_links() -> io::Result<Vec<String>> {
    let mut broken = Vec::new();
    for page in pages()? {
        let text = fs::read_to_string(&page)?;
        let folder = page.parent().unwrap_or(&page);
        for target in relative_targets(&text) {
            if !folder.join(target).exists() {
                broken.push(format!("{}: {target}", page.display()));
            }
        }
    }
    Ok(broken)
}

#[test]
fn every_relative_link_in_the_docs_names_a_file_that_exists() {
    let broken = broken_links().unwrap_or_else(|err| vec![err.to_string()]);
    assert_eq!(broken, Vec::<String>::new());
}

#[test]
fn reads_only_the_relative_target_of_a_link() {
    assert_eq!(
        relative_targets("[Testing](testing.md#rules), [Rex](https://example.com) and [Top](#top)"),
        ["testing.md"]
    );
}
