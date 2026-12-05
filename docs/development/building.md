# Building

Sniffer builds with Rust 1.100 or newer, in edition 2024.
On Windows it also needs the Visual C++ build tools for the linker, for x64 and ARM64, and the Windows SDK for `rc.exe` and `signtool.exe`.

## Commands

| Task                    | Command                                                     |
| ----------------------- | ----------------------------------------------------------- |
| Build for x64 Windows   | `cargo build --release --target x86_64-pc-windows-msvc`     |
| Build for ARM64 Windows | `cargo build --release --target aarch64-pc-windows-msvc`    |
| Build and sign both     | `.\crates\app\build-both.ps1`                               |
| Run the tests           | `cargo test`                                                |
| Run the window          | `cargo run -p sniffer-window --release`                     |
| Replay a recording in the window | `cargo run -p sniffer-window --release -- --replay FILE.recording --numbers REPORT` |
| Build for profiling     | `cargo build --profile profiling --target x86_64-pc-windows-msvc` |

`build-both.ps1` adds each Rust target with `rustup target add`, because Rust stops with "can't find crate for `core`" without it, then builds a locked release for each and runs `crates/app/sign.ps1` on each exe.
The `profiling` profile inherits `release` with full debug information, no stripping and no LTO.

## Settings that must stay

- `Cargo.lock` is committed, and the release profile sets `lto = "fat"` and `codegen-units = 1`.
- `.cargo/config.toml` sets `-C target-feature=+crt-static` for both Windows targets.
  Without it the exe imports `VCRUNTIME140.dll`, which Windows doesn't ship, so Sniffer would need the Visual C++ Redistributable.
- `.cargo/config.toml` sets `registry.global-min-publish-age` to `3 days`, so Cargo skips a version that is newer.
  `CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE=allow cargo update CRATE --precise VERSION` overrides it for one crate.
  On 2026-12-02, `CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE=allow cargo update -p gpui-pre --precise 0.3.15` locked `gpui-pre` 0.3.15 and `gpui-component` 0.12.0, which were two days old.

## What the build does

- `crates/engine/src/libpcap/bindings.rs` binds the `wpcap.dll` functions Sniffer uses and resolves them from the Npcap that detection loaded, so the exe links no `wpcap` import, starts without Npcap, and needs no Npcap SDK.
- `crates/bindings/src/bindings.rs` holds every Windows API Sniffer calls, written by windows-bindgen from `crates/bindings/filters.txt` and checked in, so no build runs the generator.
  `cargo run -p sniffer-bindings --example generate` writes it again after a change to the names, and a test fails while the file differs from what the names generate.
  The generator also replaces the `.try_into().unwrap()` that windows-bindgen writes with `.try_into().unwrap_or(u32::MAX)`, and a test fails while the file holds an `unwrap`.
- `crates/app/build.rs` writes the exe's version resource from Cargo's version, compiles it with the SDK's `rc.exe`, and embeds `crates/app/build/sniffer.exe.manifest`, which asks for `asInvoker`.
- `crates/engine/build.rs` turns the hex text files in `crates/engine/src/location/` into `.mmdb` files built into the exe, and refuses a file with anything but hexadecimal digits and whitespace.
  It packs the country file and the GeoNames cities file with gzip, and the engine inflates each the first time a lookup reaches it.
  It leaves the network file unpacked, because every `watch` opens it, and inflating it measured 7 MB more working memory than the exe saved on disk.
- The build date that dates the built-in data is `SOURCE_DATE_EPOCH` when it is set, and otherwise the start of the day the build script last ran.
- `crates/window/src/assets.rs` embeds each pixel icon the window draws from `crates/window/assets/icons/`, and the window buttons that gpui-component asks for on Windows.
- `crates/window/src/flags.rs` embeds each country flag from `crates/window/assets/flags/`, and `assets.rs` hands them to GPUI.
- `crates/window/src/tokens.rs` embeds Inter and JetBrains Mono from `crates/window/assets/fonts/`, where each font keeps its SIL Open Font License file.
- SQLite isn't a crate: on Windows the engine links Windows' own `winsqlite3.dll`, and elsewhere the system's SQLite, for the tests.
  On Windows 11 Pro 10.0.26200 on 2026-11-26, `winsqlite3.dll` is SQLite 3.51.1, the version `sqlite3_libversion()` returned in PowerShell through `Add-Type -Namespace Probe -Name Sqlite -MemberDefinition '[DllImport("winsqlite3.dll", CallingConvention = CallingConvention.Cdecl)] public static extern System.IntPtr sqlite3_libversion();'` and `[Runtime.InteropServices.Marshal]::PtrToStringAnsi([Probe.Sqlite]::sqlite3_libversion())`.
  The file's version resource, `(Get-Item C:\Windows\System32\winsqlite3.dll).VersionInfo.FileVersion`, says 3.51.1 too.
- `crates/engine/src/formats/windows.rs` reads the Region settings once when the engine starts, and converts each date to the PC's time zone with `kernel32.dll`.
- `crates/engine/src/local_time/windows.rs` loads `icu.dll` from System32 the first time a peer's local time is asked for, so no other command loads it.
- `crates/engine/zones.sh` downloads GeoNames' cities5000 file, cuts it to four columns and writes `crates/engine/src/location/geonames-cities5000.tsv`.
- Nothing in the build downloads anything once Cargo has fetched the crates.

## Signing a release

`crates/app/sign.ps1` signs an exe with SHA-256, time-stamps it with `http://timestamp.acs.microsoft.com`, and verifies it with the default Authenticode policy.
It reads these environment variables:

| Variable                     | Holds                                                                                  |
| ---------------------------- | -------------------------------------------------------------------------------------- |
| `SNIFFER_SIGN_CERTIFICATE`   | The path to the code-signing certificate's PFX file. Without it the script prints that Sniffer is not signed and exits 0. |
| `SNIFFER_SIGN_PASSWORD`      | The certificate's password                                                             |
| `SNIFFER_SIGN_TIMESTAMP`     | Another RFC 3161 time-stamp server                                                     |
| `SNIFFER_SIGNTOOL`           | The path to `signtool.exe`, when it isn't in the newest Windows SDK                    |

Keep the PFX and its password out of the repository.

## Crates

| Crate                                      | Why                                                         |
| ------------------------------------------ | ----------------------------------------------------------- |
| <https://crates.io/crates/etherparse>      | Reading Ethernet, IP and UDP headers                        |
| <https://crates.io/crates/maxminddb>       | Reading the GeoIP `.mmdb` files                             |
| <https://crates.io/crates/flate2>          | Unpacking gzip, with its zlib-rs backend                    |
| <https://crates.io/crates/foldhash>        | Hashing the peer, ARP and device tables with a random seed  |
| <https://crates.io/crates/ipnetwork>       | Networks and their masks                                    |
| <https://crates.io/crates/memchr>          | Finding where a field ends in the CSV lists                 |
| <https://crates.io/crates/strum>           | Listing every variant of an enum                            |
| <https://crates.io/crates/unicode-width>   | Padding a table column by the columns a terminal draws      |
| <https://crates.io/crates/windows-core>    | The types the Windows bindings use, on Windows only         |
| <https://crates.io/crates/windows-collections> | The collection types the Windows bindings use, on Windows only |
| <https://crates.io/crates/windows-bindgen> | Writing the Windows bindings, in their test and example only |
| <https://crates.io/crates/proptest>        | Property tests of the parsers, in the tests only            |
| <https://crates.io/crates/gpui-pre>        | Drawing the window on the GPU, with the GPUI that Zed is built on |
| <https://crates.io/crates/gpui-pre-platform> | Starting GPUI on Windows or macOS without `cfg` of its own |
| <https://crates.io/crates/gpui-component>  | The title bar, its window buttons and the theme that GPUI controls read |

On 2026-11-19, with rustc 1.100.0 on the Windows 11 PC, five challengers for four jobs were measured and none replaced a crate.

| Job                    | Challenger                 | Why the crate stays                                                                                                        |
| ---------------------- | -------------------------- | -------------------------------------------------------------------------------------------------------------------------- |
| Reading headers        | `pdu` 1.5.1                | It saves 5 ns a frame, under 1% of the 521 ns the capture service spends on a stranger's datagram                          |
| Unpacking gzip         | `libdeflater` 1.26.1       | It needs a C compiler, and its whole-buffer call sizes its output from the file's own footer, which a downloaded list controls |
| Hashing the peer table | `ahash` 0.8.12, `rustc-hash` | `ahash` is slower, and `rustc-hash` has no random seed, so a peer could choose colliding keys                            |
| Listing enum variants  | Hand-written lists         | The derive keeps each list complete when a variant is added                                                                |

On 2026-11-27, `unicode-width` 0.2.3 was measured against two Windows APIs on 13 characters, from `A` and `é` to `東`, `가`, `😀` and U+200B.

| Challenger | Why the crate wins |
| ---------- | ------------------ |
| `GetStringTypeW` with `CT_CTYPE3` | It flags `東`, `の`, `가`, `😀` and `𠀀` as not full-width and `é` as non-spacing, so 6 of 13 widths are wrong |
| `u_getIntPropertyValue` in Windows' `icu.dll` | Its East Asian Width classes are right, but it gives a combining mark and U+200B no zero width, and the Mac tests need a second way |
| A hand-written table of East Asian widths | It is the crate's generated table, kept by hand at each Unicode release |

The crate gets all 13 widths right, and it adds 20,880 bytes to a release binary without its `cjk` feature.

## On a Mac or Linux

Every test that isn't Windows-only runs, and `sniffer` only prints that it runs on Windows 11 and exits with an error.
`sniffer-window` builds and opens its window on a Mac, for development.
Clippy checks the Windows-only code for the `x86_64-pc-windows-msvc` target, which needs no linker.
Clippy for that target needs `llvm-rc` on the `PATH`, because GPUI's build script compiles the window's Windows manifest with it.
A Mac build of the window doesn't need it.
Homebrew's `llvm` puts it in `/opt/homebrew/opt/llvm/bin`.
