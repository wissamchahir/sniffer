#[path = "src/location/hex.rs"]
mod hex;

use std::error::Error;
use std::io;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};
use std::{env, fs};

const SECONDS_PER_DAY: u64 = 86_400;

fn main() -> Result<(), Box<dyn Error>> {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-env-changed=SOURCE_DATE_EPOCH");
    let build_at = match env::var("SOURCE_DATE_EPOCH")
        .ok()
        .and_then(|seconds| seconds.parse().ok())
    {
        Some(seconds) => seconds,
        None => SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .map_or(0, |since| {
                since
                    .as_secs()
                    .saturating_sub(since.as_secs() % SECONDS_PER_DAY)
            }),
    };
    println!("cargo::rustc-env=SNIFFER_BUILD_AT={build_at}");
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
