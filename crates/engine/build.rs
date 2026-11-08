#[path = "src/location/hex.rs"]
mod hex;

use std::error::Error;
use std::io;
use std::path::PathBuf;
use std::{env, fs};

fn main() -> Result<(), Box<dyn Error>> {
    if env::var("CARGO_CFG_TARGET_ENV").is_ok_and(|environment| environment == "msvc") {
        println!("cargo::rustc-link-arg=/DELAYLOAD:wpcap.dll");
        println!("cargo::rustc-link-arg=delayimp.lib");
    }
    let output = PathBuf::from(env::var("OUT_DIR")?);
    for name in ["user-country-ipv4", "origin-asn-ipv4"] {
        let source = format!("src/location/{name}.mmdb.hex");
        println!("cargo::rerun-if-changed={source}");
        let text = fs::read_to_string(&source)?;
        let database = hex::decode(&text).map_err(|problem| {
            io::Error::new(io::ErrorKind::InvalidData, format!("{source}: {problem}"))
        })?;
        fs::write(output.join(format!("{name}.mmdb")), database)?;
    }
    Ok(())
}
