use std::error::Error;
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
        let digits: Vec<u8> = fs::read(&source)?
            .into_iter()
            .filter(u8::is_ascii_hexdigit)
            .collect();
        let mut database = Vec::with_capacity(digits.len() / 2);
        for pair in digits.chunks(2) {
            database.push(u8::from_str_radix(std::str::from_utf8(pair)?, 16)?);
        }
        fs::write(output.join(format!("{name}.mmdb")), database)?;
    }
    Ok(())
}
