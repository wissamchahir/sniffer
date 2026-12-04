use sniffer_engine::testing::{sentences, source_files};

#[test]
fn every_sentence_the_program_shows_comes_from_wording() {
    let files = source_files(env!("CARGO_MANIFEST_DIR")).expect("the sources read");
    let found: Vec<String> = files
        .iter()
        .filter(|file| {
            !file.is_test_code() && file.path != "wording.rs" && !file.path.starts_with("wording/")
        })
        .flat_map(|file| {
            sentences(&file.text)
                .into_iter()
                .map(move |(line, text)| format!("{}:{line}: \"{text}\"", file.path))
        })
        .collect();
    assert!(
        found.is_empty(),
        "{} sentences sit outside wording:\n{}",
        found.len(),
        found.join("\n")
    );
}
