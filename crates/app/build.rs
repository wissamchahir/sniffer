#[cfg(windows)]
#[path = "build/resources.rs"]
mod resources;

use std::env;
use std::error::Error;

#[cfg_attr(
    not(windows),
    expect(
        clippy::unnecessary_wraps,
        reason = "the resource step returns an error on Windows and is compiled out elsewhere"
    )
)]
fn main() -> Result<(), Box<dyn Error>> {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-changed=build/resources.rs");
    println!("cargo::rerun-if-changed=windows/sniffer.exe.manifest");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return Ok(());
    }
    #[cfg(windows)]
    resources::embed()?;
    Ok(())
}
