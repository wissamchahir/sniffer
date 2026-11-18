# Building

How to build `sniffer.exe` from the source.
How to test it is in [testing.md](testing.md).

## What you need

| Need                    | For                                                                                      |
| ----------------------- | ---------------------------------------------------------------------------------------- |
| Rust 1.100 or newer     | The workspace's edition 2024, with the MSVC toolchain on Windows                         |
| Visual Studio C++ tools | Linking each Windows target, x64 and ARM64                                               |
| Windows SDK             | The exe's version resource and manifest (`rc.exe`), and signing it (`signtool.exe`)      |

## Commands

| Task                       | Command                                                                  |
| -------------------------- | ------------------------------------------------------------------------ |
| Build for x64 Windows      | `cargo build --release --target x86_64-pc-windows-msvc`                  |
| Build for ARM64 Windows    | `cargo build --release --target aarch64-pc-windows-msvc`                 |
| Build both, as a check     | `.\scripts\build-both.ps1`                                               |
| Run the tests              | `cargo test`                                                             |
| Watch a capture on the PC  | `target\x86_64-pc-windows-msvc\release\sniffer.exe watch --for 10`       |
| Record a capture on the PC | `target\x86_64-pc-windows-msvc\release\sniffer.exe record FILE --for 10` |
| Analyse a recording        | `target\x86_64-pc-windows-msvc\release\sniffer.exe analyse FILE`         |

`build-both.ps1` adds each Rust target with `rustup target add`, builds a locked release for x64 and then ARM64, and fails unless both `sniffer.exe` files exist.
Without the ARM64 target, Rust stops on every crate with "can't find crate for `core`", so the script adds it first.

`Cargo.lock` is committed, so `--locked` builds the same versions every time, and the release profile sets `lto = "fat"` with `codegen-units = 1`.
On 2026-11-15, with rustc 1.100.0 and the generated bindings, `sniffer.exe` measured 12,949,504 bytes for x64 and 12,584,960 bytes for ARM64, and one clean build took 78.6 seconds for x64 and 82.1 seconds for ARM64, against 99.8 and 103.6 seconds with the `windows` crate the same night.

`.cargo/config.toml` sets `-C target-feature=+crt-static` for both Windows targets, so `sniffer.exe` links the C runtime in and needs no Visual C++ Redistributable.
Without it the exe imports `VCRUNTIME140.dll`, which Windows doesn't ship, and six `api-ms-win-crt-*.dll` forwarders to the Universal CRT that Windows does.
On 2026-11-16, with rustc 1.100.0 for x64, `dumpbin /dependents` listed those seven without the flag and none with it, and the exe grew from 15,840,768 to 15,945,728 bytes, 0.66% more.
A WinUI 3 app outside an MSIX package needs the Visual C++ Redistributable itself, as [Microsoft's deployment guide](https://learn.microsoft.com/windows/apps/windows-app-sdk/deploy-unpackaged-apps#prerequisites) lists, so the flag keeps Sniffer's exe independent of it.
[`/MD`, `/MT`](https://learn.microsoft.com/cpp/build/reference/md-mt-ld-use-run-time-library) describes the two linkings.

`cargo build --profile profiling --target x86_64-pc-windows-msvc` builds the same optimized code with full debug information, no stripping and no LTO, for a profiler or a benchmark, into `target\x86_64-pc-windows-msvc\profiling\sniffer.exe`.
That profile inherits `release`, so a change to the shipped settings reaches it too, and [Cargo's profiles](https://doc.rust-lang.org/cargo/reference/profiles.html) has the settings themselves.

`.cargo/config.toml` sets `registry.global-min-publish-age` to `3 days`, so Cargo skips a version published less than three days ago and prints the version it held back, as [Cargo's configuration](https://doc.rust-lang.org/cargo/reference/config.html#registryglobal-min-publish-age) describes.
Three days is the age [Rust 1.100's release notes](https://blog.rust-lang.org/2026/11/12/Rust-1.100.0/) use, and it covers the hours or days in which scanners and the community usually catch a malicious release.
`CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE=allow cargo update CRATE --precise VERSION` overrides it for one crate when a new version is needed at once.

## What the build does

- `crates/engine/src/libpcap/bindings.rs` binds the `wpcap.dll` functions Sniffer uses, resolving them from the Npcap that detection loaded, so no `wpcap` import is linked, `sniffer.exe` starts without Npcap, and the build needs no Npcap SDK.
- `crates/bindings/src/bindings.rs` is every Windows API Sniffer calls, written by windows-bindgen 0.100.0 from the names in `crates/bindings/filters.txt`, and checked in, so no build runs the generator.
  `cargo run -p sniffer-bindings --example generate` writes it again after a change to the names, and a test fails while the file differs from what the names generate.
  The generator also rewrites the three `.try_into().unwrap()` that windows-bindgen writes for a slice and its length into `.try_into().unwrap_or(u32::MAX)`, so a slice too long for its length passes a shorter one and never panics, and a test fails while the file holds an `unwrap`.
- `crates/app/build.rs` writes the exe's version resource from Cargo's own version, with the company, product and copyright strings, and compiles it with the Windows SDK's `rc.exe`.
- The same resource embeds `crates/app/windows/sniffer.exe.manifest`, which targets the Windows 10 and 11 compatibility GUID, asks for `asInvoker`, and names Sniffer's identity.
- `crates/engine/build.rs` turns the DB-IP Country Lite file and the ip-location-db `origin-asn` file, kept as hex text in `src/location/`, into `.mmdb` files built into the .exe, refusing one that holds an odd number of digits or anything but hexadecimal digits and whitespace, and records the build date that dates the data built into the .exe.
  It packs the country file with gzip at the best level and the engine inflates it into memory the first time a lookup reaches it, so a PC whose downloaded country list answers every lookup never inflates it.
  It leaves the network file as it is, because the owner of a peer's network is read from the built-in copy on purpose, as [peers.md](../concepts/peers.md) says, so every `watch` opens it, and on the laptop of 2026-11-18 inflating it added 7 MB to `watch`'s working set against 3.15 MB less in the .exe.
- That date is `SOURCE_DATE_EPOCH` when it is set, and otherwise the day the build script last ran, which Cargo runs again only when `build.rs`, a hex file or `SOURCE_DATE_EPOCH` changes.
- SQLite isn't a crate: on Windows the engine links Windows' own `winsqlite3.dll`, and elsewhere the system's SQLite, for the tests.
- `crates/engine/src/location/geonames-cities5000.tsv` is GeoNames' cities5000 file cut to four columns, the country, the latitude, the longitude and the zone, with the day it was taken on its first line, and `scripts/zones.sh` downloads it and writes it again.
  `crates/engine/build.rs` packs it with gzip at the best level, the engine builds that into the .exe with `include_bytes!`, and inflates and reads it the first time a peer's zone is asked for.
- `crates/engine/src/local_time/windows.rs` loads Windows' own `icu.dll` from System32 the first time a peer's local time is asked for, and resolves the five `ucal_` functions it calls by name, so `sniffer.exe` loads ICU for no other command and `crates/bindings` binds none of them.
- Nothing in the build downloads anything once Cargo has fetched the crates.

## Signing a release

The build gives the exe its version and manifest, and signing it comes next.
A code-signing certificate is a PFX file you get from a certificate authority.
Microsoft's [SignTool](https://learn.microsoft.com/windows/win32/seccrypto/signtool) signs the exe with that certificate.

1. In PowerShell, set the certificate's path and its password.
2. Run the signing step on each built exe.
3. Check the result with `Get-AuthenticodeSignature`.

```powershell
$env:SNIFFER_SIGN_CERTIFICATE = 'C:\keys\sniffer.pfx'
$env:SNIFFER_SIGN_PASSWORD = Read-Host -Prompt 'Certificate password'
.\scripts\sign.ps1 -File target\x86_64-pc-windows-msvc\release\sniffer.exe
Get-AuthenticodeSignature target\x86_64-pc-windows-msvc\release\sniffer.exe | Select-Object Status
```

`Status` reads `Valid` for a trusted certificate.
`scripts/sign.ps1` signs with SHA-256 and time-stamps the signature with Microsoft's public time-stamp authority at `http://timestamp.acs.microsoft.com`, so the signature stays valid after the certificate expires, as [Time Stamping Authenticode Signatures](https://learn.microsoft.com/windows/win32/seccrypto/time-stamping-authenticode-signatures) and [Set up signing integrations to use Artifact Signing](https://learn.microsoft.com/azure/artifact-signing/how-to-signing-integrations#use-signtool-to-sign-a-file) say.
It then verifies the exe with the default Authenticode policy.
Set `SNIFFER_SIGN_TIMESTAMP` to another RFC 3161 time-stamp server when the certificate's authority names one.
Set `SNIFFER_SIGNTOOL` when `signtool.exe` is somewhere other than the newest Windows SDK.
Keep the PFX and its password out of the repository.

`scripts/build-both.ps1` runs the signing step on each exe it builds.
Without `SNIFFER_SIGN_CERTIFICATE`, the step prints that Sniffer is not signed and exits 0, so a build without the certificate still packages.

## Crates

| Crate                                      | Why                                                          |
| ------------------------------------------ | ------------------------------------------------------------ |
| <https://crates.io/crates/etherparse>      | Reading Ethernet, IPv4 and UDP headers                       |
| <https://crates.io/crates/maxminddb>       | Reading the GeoIP `.mmdb` files, and mapping the city file   |
| <https://crates.io/crates/flate2>          | Unpacking downloaded lists, with its zlib-rs backend         |
| <https://crates.io/crates/foldhash>        | Hashing the peer, ARP and device tables, with a random seed  |
| <https://crates.io/crates/memchr>          | Finding where a field ends in the CSV lists                  |
| <https://crates.io/crates/windows-core>    | The types the Windows bindings use, on Windows only          |
| <https://crates.io/crates/windows-bindgen> | Writing the Windows bindings, in their test and example only |
| <https://crates.io/crates/proptest>        | Property tests of the parsers, in the tests only             |

Every other crate in `sniffer.exe` comes with these, and [notices.md](../reference/notices.md) lists them all with their licenses.

## On a Mac or Linux

Sniffer builds, and every test that isn't Windows-only runs, but `sniffer.exe` only prints that it runs on Windows 11, and leaves the engine out.
Windows-only code is still checked there, by Clippy for the `x86_64-pc-windows-msvc` target, which needs no linker.
