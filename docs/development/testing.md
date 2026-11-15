# Testing

How Sniffer is tested, on the Mac and on a Windows PC.
How to build it is in [building.md](building.md).

## The tests

`cargo test` runs every test of both crates.
On a Mac, that is all the shared logic: adapter choice, the Npcap check, the capture filter, packet reading, peers, the session model, lists, lookups through fakes, storage, recordings, and every command's output.
The Windows-only tests sit in `cfg(windows)` modules, and need a PC with Npcap installed and an internet connection for the HTTP tests.
A Windows test's name says what it needs, with `over_the_internet` or `with_npcap`, so a PC without the network fails only tests that name it.

| Rule                                                                | Why                                                                        |
| ------------------------------------------------------------------- | -------------------------------------------------------------------------- |
| Every line runs in a test                                           | Coverage is measured on the Mac, with `cargo llvm-cov`, once per milestone |
| No test checks only something trivial                               | A test fails when the behavior a user sees breaks                          |
| No `unwrap`, `expect`, `panic!` or panicking indexing outside tests | A hostile packet can't crash Sniffer                                       |
| Windows-only code stays thin, in `windows.rs` files                 | The Mac tests reach everything else through a trait the tests replace      |

## Tests that stay independent

Four ways a test once broke another test, or passed only by timing, and what to do instead:

- A test that waits for a service waits through `crate::test_support::until` or `crate::test_support::settle`, which wait before they look, so the same lines run in every run.
- A test capture from `crate::test_support::TestCapture` queues its scripted events inside `open`, so the capture service holds them before its start answer, and it sends no `Idle`; only `Opening::DeliversWhen`, behind a gate the test opens, and `Opening::ListsAfter`, after the delay the test names, deliver later.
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

How to run the benchmark, and when, is under [The benchmark](#the-benchmark).

Anyone can run the same Clippy lints:

```text
cargo clippy --workspace --all-targets --locked --target x86_64-pc-windows-msvc -- -D warnings -W clippy::expect_used -W clippy::indexing_slicing -W clippy::panic -W clippy::string_slice -W clippy::unwrap_used
```

Cargo itself refuses a dependency that no target uses, through the `[workspace.lints.cargo]` table in `Cargo.toml`, which every crate inherits.

## Fuzzing

Six readers have a fuzz target on the Mac, built with cargo-fuzz 0.13.2 and libFuzzer, which needs nightly and does not run on Windows.
The targets are `datagram` for `crates/engine/src/datagram.rs`, `json` for the JSON reader, `lists` for the list formats and the gzip step, `dns` for the decoded names and resolution of a DNS answer, `recording` for a recording file and `block` for an address block written as text.
The DNS target stops at the decoded answer because the Windows record-chain walk only builds on Windows.
The targets live in their own workspace at `fuzz/`, so neither `cargo test --workspace` nor a release build compiles them.
Their seeds are built by `fuzz/src/bin/seeds.rs` from the same shapes the existing tests use, with the test addresses only.

Install the tool once:

```text
cargo install cargo-fuzz --version 0.13.2 --locked
```

Rebuild the seeds after a change to their shapes:

```text
cargo run --manifest-path fuzz/Cargo.toml --bin seeds
```

Run one fixed campaign of ten minutes, with `datagram` or any target named above:

```text
cargo +nightly fuzz run datagram --fuzz-dir fuzz -- -max_total_time=600 -timeout=10
```

The run prints its executions and coverage as it goes and writes a crash to `fuzz/artifacts/<target>/`.
Each crash becomes a test in the reader's file and a fix, as the audit says.

## Mutation testing

`Scripts/mutants` copies the worktree to the Windows PC and runs `cargo mutants --workspace` there by hand once per milestone, so Windows-only code counts too, and every mutant must fail a test.
A mutant that no test on real hardware can kill is listed by name in `Scripts/unkillable`, and its reason goes in the worker's decision trail.

## The benchmark

`cargo run --release -p sniffer-benchmark -- FILE` replays a recording through the engine and prints one table: the floor, the rate of each mode, the most memory each mode holds, the time to its first unit, and the size of `sniffer.exe` beside it.
`FILE` is a recording the PC made with `sniffer record`, and the modes are `floor`, `parse`, `parse and table` and `whole engine`.
The floor reads the input and does nothing, and it counts the recording's lines; every other mode counts its datagrams.
`parse` reads every line through Sniffer's own recording reader, `parse and table` also records every datagram in the peer table, and `whole engine` also runs every service the app starts, with the recording in place of Npcap.
The session model is left out of `whole engine`, because it needs the numbers of a real analyser report, and no report exists for this PC's recording yet.
The file is read once before the table, so every row starts from the same text and the memory column is that mode's own growth.
The rate is the units after the first over the time after the start, so the start column carries the setup and the rate carries the throughput.
A recording holds real peers' addresses, so it stays on the PC and never enters the repository; the benchmark's tests build a recording in memory instead.

Run it once per milestone on the PC, on the same recording file and with nothing else running.
To compare two commits, build each and run the same command on the same file, because the table always describes the build it runs in.
A milestone has regressed when a number is worse than the last milestone's by more than the spread of its runs.
The benchmark waits at most 60 seconds for one step, the load measurement's own deadline, so a stuck replay ends instead of hanging.
