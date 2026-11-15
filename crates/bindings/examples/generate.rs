#[path = "../tests/generator/mod.rs"]
mod generator;

fn main() {
    generator::generate(&generator::checked_in());
}
