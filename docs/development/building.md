# Building

How to build `sniffer.exe` from the source.
How to test it is in [testing.md](testing.md).

## What you need

| Need                    | For                                                                                      |
| ----------------------- | ---------------------------------------------------------------------------------------- |
| Rust 1.99 or newer      | The workspace's edition 2024, with the MSVC toolchain on Windows                         |
| Visual Studio C++ tools | Linking each Windows target, x64 and ARM64                                               |
| The Npcap SDK           | Linking `wpcap`, with `LIBPCAP_LIBDIR` set to its `Lib\x64` or `Lib\ARM64` folder        |

The [Npcap SDK](https://npcap.com/#download) is a separate download from Npcap itself.

## Commands

| Task                       | Command                                                                  |
| -------------------------- | ------------------------------------------------------------------------ |
| Build for x64 Windows      | `cargo build --release --target x86_64-pc-windows-msvc`                  |
| Build for ARM64 Windows    | `cargo build --release --target aarch64-pc-windows-msvc`                 |
| Build both, as a check     | `.\scripts\build-both.ps1 -NpcapSdk C:\path\to\npcap-sdk`              |
| Run the tests              | `cargo test`                                                             |
| Watch a capture on the PC  | `target\x86_64-pc-windows-msvc\release\sniffer.exe watch --for 10`       |
| Record a capture on the PC | `target\x86_64-pc-windows-msvc\release\sniffer.exe record FILE --for 10` |
| Analyse a recording        | `target\x86_64-pc-windows-msvc\release\sniffer.exe analyse FILE`         |

`build-both.ps1` adds each Rust target with `rustup target add`, points `LIBPCAP_LIBDIR` at that architecture's `Lib` folder, builds a locked release for x64 and then ARM64, and fails unless both `sniffer.exe` files exist.
Without the ARM64 target, Rust stops on every crate with "can't find crate for `core`", and the first crate to fail is `winapi`.

`Cargo.lock` is committed, so `--locked` builds the same versions every time, and the release profile sets `lto = "fat"` with `codegen-units = 1`.
On 2026-11-14 `sniffer.exe` measured 12,795,904 bytes, a clean build took 101.3 seconds, and the capture thread handled 5.61 to 5.78 million datagrams a second on known peers, against 13,271,552 bytes, 59.3 seconds and 5.25 to 5.43 million with Cargo's defaults.

## What the build does

- `crates/app/build.rs` delay-loads `wpcap.dll`, so `sniffer.exe` starts without Npcap, and loads it from `C:\Windows\System32\Npcap\` itself once it has checked Npcap.
- `crates/engine/build.rs` does the same for the engine's tests, turns the two ip-location-db files, kept as hex text in `src/location/`, into the `.mmdb` files built into the .exe, refusing one that holds an odd number of digits or anything but hexadecimal digits and whitespace, and records the build date that dates the data built into the .exe.
- That date is `SOURCE_DATE_EPOCH` when it is set, and otherwise the day the build script last ran, which Cargo runs again only when `build.rs`, a hex file or `SOURCE_DATE_EPOCH` changes.
- SQLite isn't a crate: on Windows the engine links Windows' own `winsqlite3.dll`, and elsewhere the system's SQLite, for the tests.
- Nothing in the build downloads anything once Cargo has fetched the crates.

## Crates

| Crate                                    | Why                                                         |
| ---------------------------------------- | ----------------------------------------------------------- |
| <https://crates.io/crates/pcap>          | Capture through Npcap                                       |
| <https://crates.io/crates/etherparse>    | Reading Ethernet, IPv4 and UDP headers                      |
| <https://crates.io/crates/maxminddb>     | Reading the GeoIP `.mmdb` files, and mapping the city file  |
| <https://crates.io/crates/flate2>        | Unpacking downloaded lists, with its Rust backend           |
| <https://crates.io/crates/windows>       | Every Windows API, on Windows only                          |
| <https://crates.io/crates/proptest>      | Property tests of the parsers, in the tests only            |

Every other crate in `sniffer.exe` comes with these, and [notices.md](../reference/notices.md) lists them all with their licenses.

## On a Mac or Linux

Sniffer builds, and every test that isn't Windows-only runs, but `sniffer.exe` only prints that it runs on Windows 11.
Windows-only code is still checked there, by Clippy for the `x86_64-pc-windows-msvc` target, which needs no linker.
