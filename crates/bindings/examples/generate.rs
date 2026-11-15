#[path = "../tests/generator/mod.rs"]
mod generator;

fn main() -> std::io::Result<()> {
    generator::generate(&generator::checked_in())
}
