# Testing

How Sniffer is tested, on the Mac and on a Windows PC.
How to build it is in [building.md](building.md).

## The tests

`cargo test` runs every test of both crates.
On a Mac, that is all the shared logic: adapter choice, the Npcap check, the capture filter, packet reading, peers, the session model, lists, lookups through fakes, storage, recordings, and every command's output.
The Windows-only tests sit in `cfg(windows)` modules, and need a PC with Npcap, its DLLs on the search path, where Npcap's WinPcap API-compatible mode puts them, and an internet connection for the HTTP tests.

| Rule                                                                | Why                                                                   |
| ------------------------------------------------------------------- | --------------------------------------------------------------------- |
| Every line runs in a test                                           | Coverage is measured on the Mac, with `cargo llvm-cov`                |
| No test checks only something trivial                               | A test fails when the behavior a user sees breaks                     |
| No `unwrap`, `expect`, `panic!` or panicking indexing outside tests | A hostile packet can't crash Sniffer                                  |
| Windows-only code stays thin, in `windows.rs` files                 | The Mac tests reach everything else through a trait the tests replace |

## Tests that stay independent

Three ways a test once broke another test, or passed only by timing, and what to do instead:

- A test that waits for a service waits through `crate::service::tests::until`, which waits before it looks, so the same lines run in every run.
- A test on Windows reads a recording through `crate::capture::windows::tests::open_recording`, which opens the file without letting a child process inherit it.
- A test on Windows replaces a file the way `replace` in `crates/engine/src/cache/windows.rs` does, opening the old copy for delete first, since the system can hold a file written a moment before.

## The checks

The maintainer's checks live in a private tooling repository, and run after each edit and on each commit.

| Check     | Runs                                                                                                    |
| --------- | ------------------------------------------------------------------------------------------------------- |
| Fast      | Formatting, the comment, name and `bool` rules, Markdown, spelling, trailing white space, and secrets   |
| On commit | The fast check, Clippy for macOS and Windows, unused crates, licenses, and coverage with every Mac test |
| Full      | The commit check, advisories, and mutation testing on the Windows PC                                    |

The Windows-only tests run in the full check's mutation run on the PC, not in the on-commit check.

Anyone can run the same Clippy lints:

```text
cargo clippy --workspace --all-targets --locked --target x86_64-pc-windows-msvc -- -D warnings -W rust_2018_idioms -W unreachable_pub -W unused_qualifications -W unsafe_op_in_unsafe_fn -W clippy::pedantic -W clippy::allow_attributes -W clippy::allow_attributes_without_reason -W clippy::dbg_macro -W clippy::expect_used -W clippy::indexing_slicing -W clippy::min_ident_chars -W clippy::mod_module_files -W clippy::panic -W clippy::string_slice -W clippy::todo -W clippy::unimplemented -W clippy::unwrap_used
```

## Mutation testing

`cargo mutants --workspace` runs on the Windows PC, so Windows-only code counts too, and every mutant must fail a test.
A mutant that no test on real hardware can kill is listed by name in the tooling's `unkillable` file, and its reason goes in the worker's decision trail.
