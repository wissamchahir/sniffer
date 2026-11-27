#[path = "src/location/hex.rs"]
mod hex;

use std::error::Error;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use std::{env, fs};

use flate2::Compression;
use flate2::write::GzEncoder;

const SECONDS_PER_DAY: u64 = 86_400;
const PACKED_DATABASE: &str = "dbip-country-lite";

fn main() -> Result<(), Box<dyn Error>> {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-env-changed=SOURCE_DATE_EPOCH");
    println!("cargo::rustc-env=SNIFFER_BUILD_AT={}", build_at());
    let output = PathBuf::from(env::var("OUT_DIR")?);
    pack_location_databases(&output)?;
    pack_cities(&output)?;
    Ok(())
}

fn build_at() -> u64 {
    match env::var("SOURCE_DATE_EPOCH")
        .ok()
        .and_then(|seconds| seconds.parse().ok())
    {
        Some(seconds) => seconds,
        None => SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .map_or(0, start_of_day),
    }
}

fn start_of_day(since: Duration) -> u64 {
    since
        .as_secs()
        .saturating_sub(since.as_secs() % SECONDS_PER_DAY)
}

fn pack_location_databases(output: &Path) -> Result<(), Box<dyn Error>> {
    for name in [PACKED_DATABASE, "origin-asn-ipv4"] {
        let source = format!("src/location/{name}.mmdb.hex");
        println!("cargo::rerun-if-changed={source}");
        let text = fs::read_to_string(&source)?;
        let database = hex::decode(&text).map_err(|problem| {
            io::Error::new(io::ErrorKind::InvalidData, format!("{source}: {problem}"))
        })?;
        if name == PACKED_DATABASE {
            fs::write(output.join(format!("{name}.mmdb.gz")), packed(&database)?)?;
        } else {
            fs::write(output.join(format!("{name}.mmdb")), database)?;
        }
    }
    Ok(())
}

fn pack_cities(output: &Path) -> Result<(), Box<dyn Error>> {
    let cities = "src/location/geonames-cities5000.tsv";
    println!("cargo::rerun-if-changed={cities}");
    fs::write(
        output.join("geonames-cities5000.tsv.gz"),
        packed(&fs::read(cities)?)?,
    )?;
    Ok(())
}

fn packed(bytes: &[u8]) -> io::Result<Vec<u8>> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(bytes)?;
    encoder.finish()
}
