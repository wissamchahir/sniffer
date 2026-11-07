# Agents

Instructions for AI coding agents working on Sniffer.

## What Sniffer is

A P2P sniffer in Rust for Windows 11, for PC and consoles.
It shows who is in your game session, from your console's traffic passing through the PC.
Start with [docs/architecture.md](docs/architecture.md), which links every other doc.

## Rules that never bend

- Capture only listens, and never sends, spoofs or redirects traffic.
- Sniffer never looks up usernames.
- Labels, lists, notes and history stay on the PC.
- Only RDAP and reverse DNS lookups see a peer's address.
- No guessed numbers: every time, count or threshold comes from a source or from a real capture.
- Use the newest Windows 11 and Rust APIs, and no third-party code where Windows has a native API.

## Build and test

| Task                       | Command                                                                  |
| -------------------------- | ------------------------------------------------------------------------ |
| Build for x64 Windows      | `cargo build --release --target x86_64-pc-windows-msvc`                  |
| Build for ARM64 Windows    | `cargo build --release --target aarch64-pc-windows-msvc`                 |
| Run the tests              | `cargo test`                                                             |
| Watch a capture on the PC  | `target\x86_64-pc-windows-msvc\release\sniffer.exe watch --for 10`       |
| Record a capture on the PC | `target\x86_64-pc-windows-msvc\release\sniffer.exe record FILE --for 10` |
| Analyse a recording        | `target\x86_64-pc-windows-msvc\release\sniffer.exe analyse FILE`         |

Building needs the MSVC Rust toolchain and the Visual Studio C++ build tools for each target.
It also needs the [Npcap SDK](https://npcap.com/#download), with `LIBPCAP_LIBDIR` set to its `Lib\x64` or `Lib\ARM64` folder.
The tests on Windows need Npcap's DLLs on the search path, where Npcap's WinPcap API-compatible mode puts them.
On any other system, Sniffer builds and its tests run, but the app only says that it runs on Windows 11.

## Code

- No comments, doc comments included.
- Names use whole words, never abbreviations.
- A `bool` starts with `is_`, `has_`, `can_` or `should_`.
- No `unwrap`, `expect`, `panic!` or indexing that can panic outside tests, so a hostile packet can't crash Sniffer.
- Every line runs in a test, and no test only checks something trivial.
- Every test a report or commit names is in the diff, checked there, since a scripted edit can miss its target without an error.
- Every check passes before a change is done.

## Docs

- Markdown has one sentence per line.
- A doc arrives in the same commit as the thing it describes, never before.

## Commits

- One small change per commit.
- The title starts with a word such as `Add`, `Fix`, `Update`, `Remove`, `Refactor` or `Document`, and has no period.
- Never push, open a pull request or open an issue without the maintainer's yes for that one action.
- Never set up Internet Connection Sharing or Mobile Hotspot over a remote connection, since it can cut that connection.
