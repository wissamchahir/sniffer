use std::env;
use std::error::Error;

#[allow(
    clippy::unnecessary_wraps,
    reason = "the resource step returns an error on Windows and is compiled out elsewhere"
)]
fn main() -> Result<(), Box<dyn Error>> {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-changed=windows/sniffer.exe.manifest");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return Ok(());
    }
    #[cfg(windows)]
    resources::embed()?;
    Ok(())
}

#[cfg(windows)]
mod resources {
    use std::env;
    use std::error::Error;
    use std::fs;
    use std::io;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    struct Sdk {
        numbers: [u32; 4],
        version: String,
        bin: PathBuf,
    }

    pub(super) fn embed() -> Result<(), Box<dyn Error>> {
        let manifest = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("windows")
            .join("sniffer.exe.manifest");
        let output = PathBuf::from(env::var("OUT_DIR")?);
        let definition = output.join("sniffer.rc");
        let resource = output.join("sniffer.res");
        fs::write(&definition, resource_definition(&manifest)?)?;
        let kits = kits_root()?;
        let (version, bin) = newest_version(&kits)?;
        let architecture = match env::consts::ARCH {
            "x86_64" => "x64",
            "aarch64" => "arm64",
            other => return Err(problem(format!("no resource compiler for {other}")).into()),
        };
        let compiler = bin.join(architecture).join("rc.exe");
        if !compiler.is_file() {
            return Err(problem(format!("{} is missing", compiler.display())).into());
        }
        let outcome = Command::new(&compiler)
            .arg("/nologo")
            .arg("/fo")
            .arg(&resource)
            .arg("/I")
            .arg(kits.join("Include").join(&version).join("um"))
            .arg("/I")
            .arg(kits.join("Include").join(&version).join("shared"))
            .arg(&definition)
            .status()?;
        if !outcome.success() {
            return Err(problem(format!("{} failed with {outcome}", compiler.display())).into());
        }
        println!("cargo::rustc-link-arg={}", resource.display());
        Ok(())
    }

    fn resource_definition(manifest: &Path) -> Result<String, Box<dyn Error>> {
        let major = number("CARGO_PKG_VERSION_MAJOR")?;
        let minor = number("CARGO_PKG_VERSION_MINOR")?;
        let patch = number("CARGO_PKG_VERSION_PATCH")?;
        let version = env::var("CARGO_PKG_VERSION")?;
        let flags = if env::var("PROFILE").as_deref() == Ok("release") {
            "0x0L"
        } else {
            "VS_FF_DEBUG"
        };
        Ok(format!(
            "#include <winver.h>\n\
             1 24 \"{manifest}\"\n\
             1 VERSIONINFO\n\
             FILEVERSION {major},{minor},{patch},0\n\
             PRODUCTVERSION {major},{minor},{patch},0\n\
             FILEFLAGSMASK VS_FFI_FILEFLAGSMASK\n\
             FILEFLAGS {flags}\n\
             FILEOS VOS_NT_WINDOWS32\n\
             FILETYPE VFT_APP\n\
             FILESUBTYPE VFT2_UNKNOWN\n\
             BEGIN\n\
             \x20 BLOCK \"StringFileInfo\"\n\
             \x20 BEGIN\n\
             \x20   BLOCK \"040904B0\"\n\
             \x20   BEGIN\n\
             \x20     VALUE \"CompanyName\", \"Wissam Chahir\"\n\
             \x20     VALUE \"FileDescription\", \"P2P sniffer for Windows 11\"\n\
             \x20     VALUE \"FileVersion\", \"{version}\"\n\
             \x20     VALUE \"InternalName\", \"sniffer\"\n\
             \x20     VALUE \"LegalCopyright\", \"Copyright (C) 2026 Wissam Chahir\"\n\
             \x20     VALUE \"OriginalFilename\", \"sniffer.exe\"\n\
             \x20     VALUE \"ProductName\", \"Sniffer\"\n\
             \x20     VALUE \"ProductVersion\", \"{version}\"\n\
             \x20   END\n\
             \x20 END\n\
             \x20 BLOCK \"VarFileInfo\"\n\
             \x20 BEGIN\n\
             \x20   VALUE \"Translation\", 0x409, 1200\n\
             \x20 END\n\
             END\n",
            manifest = manifest.display().to_string().replace('\\', "/")
        ))
    }

    fn number(name: &str) -> Result<u16, Box<dyn Error>> {
        let text = env::var(name)?;
        let number = text
            .parse()
            .map_err(|problem| io::Error::new(io::ErrorKind::InvalidData, problem))?;
        Ok(number)
    }

    fn kits_root() -> Result<PathBuf, Box<dyn Error>> {
        for name in ["SNIFFER_WINDOWS_KITS", "WindowsSdkDir"] {
            if let Some(root) = env::var_os(name) {
                return Ok(PathBuf::from(root));
            }
        }
        if let Some(root) = kits_root_from_registry() {
            return Ok(root);
        }
        let program_files = env::var_os("ProgramFiles(x86)")
            .ok_or_else(|| problem("neither the Windows SDK nor Program Files (x86) is present"))?;
        Ok(PathBuf::from(program_files).join("Windows Kits").join("10"))
    }

    fn kits_root_from_registry() -> Option<PathBuf> {
        let outcome = Command::new("reg")
            .args([
                "query",
                r"HKLM\SOFTWARE\Microsoft\Windows Kits\Installed Roots",
                "/v",
                "KitsRoot10",
            ])
            .output()
            .ok()?;
        let text = String::from_utf8(outcome.stdout).ok()?;
        text.lines()
            .find_map(|line| line.split_once("REG_SZ"))
            .map(|(_, root)| PathBuf::from(root.trim()))
    }

    fn newest_version(kits: &Path) -> Result<(String, PathBuf), Box<dyn Error>> {
        let entries = fs::read_dir(kits.join("bin"))?;
        let newest = entries
            .filter_map(|entry| entry.ok())
            .filter(|entry| entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false))
            .filter_map(|entry| {
                let name = entry.file_name().into_string().ok()?;
                four_numbers(&name).map(|numbers| Sdk {
                    numbers,
                    version: name,
                    bin: entry.path(),
                })
            })
            .max_by_key(|sdk| sdk.numbers);
        let sdk = newest.ok_or_else(|| problem(format!("{} holds no SDK", kits.display())))?;
        Ok((sdk.version, sdk.bin))
    }

    fn four_numbers(text: &str) -> Option<[u32; 4]> {
        let numbers = text
            .split('.')
            .map(str::parse)
            .collect::<Result<Vec<u32>, _>>()
            .ok()?;
        numbers.try_into().ok()
    }

    fn problem(message: impl Into<String>) -> io::Error {
        io::Error::new(io::ErrorKind::NotFound, message.into())
    }
}
