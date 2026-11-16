use std::io;

#[path = "../tests/generator/mod.rs"]
mod generator;

fn main() -> io::Result<()> {
    generator::generate(&generator::checked_in())
}
