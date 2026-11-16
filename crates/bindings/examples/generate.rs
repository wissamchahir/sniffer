#[path = "../tests/generator/mod.rs"]
mod generator;

use std::io;

fn main() -> io::Result<()> {
    generator::generate(&generator::checked_in())
}
