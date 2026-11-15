mod generator;

#[test]
fn the_checked_in_bindings_are_what_the_filters_generate() {
    let fresh = std::env::temp_dir().join(format!("sniffer-bindings-{}.rs", std::process::id()));
    generator::generate(&fresh).expect("the generator writes its file");
    let generated = std::fs::read_to_string(&fresh).expect("the generator writes its file");
    std::fs::remove_file(&fresh).expect("the generated file is removed");
    let checked_in =
        std::fs::read_to_string(generator::checked_in()).expect("the bindings are checked in");
    assert!(
        generated == checked_in,
        "crates/bindings/src/bindings.rs is stale: run `cargo run -p sniffer-bindings --example generate`"
    );
}

#[test]
fn the_checked_in_bindings_hold_no_unwrap() {
    let checked_in =
        std::fs::read_to_string(generator::checked_in()).expect("the bindings are checked in");
    assert!(
        !checked_in.contains(".unwrap()"),
        "a generated function panics on a slice too long for its length"
    );
}
