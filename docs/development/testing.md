# Testing

How Sniffer is tested, on the Mac and on a Windows PC.
How to build it is in [building.md](building.md).

## The tests

`cargo test` runs every test of both crates.
On a Mac, that is all the shared logic: adapter choice, the Npcap check, the capture filter, packet reading, peers, the session model, lists, lookups through fakes, storage, recordings, and every command's output.
The Windows-only tests sit in `cfg(windows)` modules, and need a PC with Npcap, its DLLs on the search path, where Npcap's WinPcap API-compatible mode puts them, and an internet connection for the HTTP tests.
A Windows test's name says what it needs, with `over_the_internet` or `with_npcap`, so a PC without the network fails only tests that name it.

| Rule                                                                | Why                                                                        |
| ------------------------------------------------------------------- | -------------------------------------------------------------------------- |
| Every line runs in a test                                           | Coverage is measured on the Mac, with `cargo llvm-cov`, once per milestone |
| No test checks only something trivial                               | A test fails when the behavior a user sees breaks                          |
| No `unwrap`, `expect`, `panic!` or panicking indexing outside tests | A hostile packet can't crash Sniffer                                       |
| Windows-only code stays thin, in `windows.rs` files                 | The Mac tests reach everything else through a trait the tests replace      |

## Tests that stay independent

Three ways a test once broke another test, or passed only by timing, and what to do instead:

- A test that waits for a service waits through `crate::test_support::until` or `crate::test_support::settle`, which wait before they look, so the same lines run in every run.
- A test on Windows reads a recording through `crate::capture::windows::tests::open_recording`, which opens the file without letting a child process inherit it.
- A test on Windows replaces a file the way `replace` in `crates/engine/src/replacing/windows.rs` does, opening the old copy for delete first, since the system can hold a file written a moment before.

## The checks

The maintainer's checks live in a private tooling repository, and the Windows tests run on a PC through the `sniffer-notes` scripts next to it.

| Check                  | Runs                                                                                            | When                                          |
| ---------------------- | ----------------------------------------------------------------------------------------------- | --------------------------------------------- |
| `Scripts/check --fast` | The secret scan                                                                                 | On a commit that stages no Rust or Cargo file |
| `Scripts/check`        | The secret scan, `cargo fmt --check`, Clippy for macOS and Windows, and `cargo test` on the Mac | On a commit that stages Rust or a Cargo file  |
| `pc/pc-test`           | `cargo test --workspace --locked` on the Windows PC, which runs the Windows-only tests          | Before a merge                                |
| `Scripts/coverage`     | `cargo llvm-cov`, which lists the lines no test runs                                            | By hand, once per milestone                   |
| `Scripts/mutants`      | `cargo mutants` on the Windows PC, less the mutants in `Scripts/unkillable`                     | By hand, once per milestone                   |
| `Scripts/audit`        | `cargo deny check`, for licenses, sources, yanked crates and security advisories                | By hand, before each release                  |

The Windows-only tests never run on the Mac, so `pc/pc-test` is the step before a merge that runs them.

Anyone can run the same Clippy lints:

```text
cargo clippy --workspace --all-targets --locked --target x86_64-pc-windows-msvc -- -D warnings -W clippy::expect_used -W clippy::indexing_slicing -W clippy::panic -W clippy::string_slice -W clippy::unwrap_used
```

## Mutation testing

`Scripts/mutants` copies the worktree to the Windows PC and runs `cargo mutants --workspace` there by hand once per milestone, so Windows-only code counts too, and every mutant must fail a test.
A mutant that no test on real hardware can kill is listed by name in `Scripts/unkillable`, and its reason goes in the worker's decision trail.
