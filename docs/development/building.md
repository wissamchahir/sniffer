# Building

How to build `sniffer.exe` from the source.
How to test it is in [testing.md](testing.md).

## What you need

| Need                    | For                                                                                      |
| ----------------------- | ---------------------------------------------------------------------------------------- |
| Rust 1.100 or newer     | The workspace's edition 2024, with the MSVC toolchain on Windows                         |
| Visual Studio C++ tools | Linking each Windows target, x64 and ARM64                                               |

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

## What the build does

- `crates/engine/src/libpcap.rs` binds the `wpcap.dll` functions Sniffer uses, resolving them from the Npcap that detection loaded, so no `wpcap` import is linked, `sniffer.exe` starts without Npcap, and the build needs no Npcap SDK.
- `crates/bindings/src/bindings.rs` is every Windows API Sniffer calls, written by windows-bindgen 0.100.0 from the names in `crates/bindings/filters.txt`, and checked in, so no build runs the generator.
  `cargo run -p sniffer-bindings --example generate` writes it again after a change to the names, and a test fails while the file differs from what the names generate.
  The generator also rewrites the three `.try_into().unwrap()` that windows-bindgen writes for a slice and its length into `.try_into().unwrap_or(u32::MAX)`, so a slice too long for its length passes a shorter one and never panics, and a test fails while the file holds an `unwrap`.
- `crates/engine/build.rs` turns the two ip-location-db files, kept as hex text in `src/location/`, into the `.mmdb` files built into the .exe, refusing one that holds an odd number of digits or anything but hexadecimal digits and whitespace, and records the build date that dates the data built into the .exe.
- That date is `SOURCE_DATE_EPOCH` when it is set, and otherwise the day the build script last ran, which Cargo runs again only when `build.rs`, a hex file or `SOURCE_DATE_EPOCH` changes.
- SQLite isn't a crate: on Windows the engine links Windows' own `winsqlite3.dll`, and elsewhere the system's SQLite, for the tests.
- Nothing in the build downloads anything once Cargo has fetched the crates.

## Crates

| Crate                                      | Why                                                          |
| ------------------------------------------ | ------------------------------------------------------------ |
| <https://crates.io/crates/etherparse>      | Reading Ethernet, IPv4 and UDP headers                       |
| <https://crates.io/crates/maxminddb>       | Reading the GeoIP `.mmdb` files, and mapping the city file   |
| <https://crates.io/crates/flate2>          | Unpacking downloaded lists, with its zlib-rs backend         |
| <https://crates.io/crates/windows-core>    | The types the Windows bindings use, on Windows only          |
| <https://crates.io/crates/windows-bindgen> | Writing the Windows bindings, in their test and example only |
| <https://crates.io/crates/proptest>        | Property tests of the parsers, in the tests only             |

Every other crate in `sniffer.exe` comes with these, and [notices.md](../reference/notices.md) lists them all with their licenses.

## On a Mac or Linux

Sniffer builds, and every test that isn't Windows-only runs, but `sniffer.exe` only prints that it runs on Windows 11, and leaves the engine out.
Windows-only code is still checked there, by Clippy for the `x86_64-pc-windows-msvc` target, which needs no linker.
