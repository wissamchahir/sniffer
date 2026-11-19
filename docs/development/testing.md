# Testing

`cargo test --workspace --locked` runs every test.
On macOS or Linux that is all the shared logic: adapter choice, the capture filter, packet reading, peers, sessions, lists, lookups through fakes, storage, recordings and every command's output.
The `cfg(windows)` tests need a Windows 11 PC with Npcap and an internet connection, and a test's name says which it needs with `with_npcap` or `over_the_internet`.
`.github/tests-skipped-on-github.txt` lists the tests that the GitHub workflow in `.github/workflows/checks.yml` skips because the runner has no Npcap, desktop or router.

## Rules

| Rule                                                    | How it holds                                                                                       |
| ------------------------------------------------------- | -------------------------------------------------------------------------------------------------- |
| Every line runs in a test                               | `cargo llvm-cov --workspace --locked --show-missing-lines` lists the lines no test runs, once per milestone |
| A test names the error kind or the value it expects     | An `is_err()` alone passes on the wrong error                                                      |
| No test checks only something trivial                   | A test fails when behavior a user sees breaks                                                      |
| Every sentence the program shows comes from `wording/`  | `every_sentence_the_program_shows_comes_from_wording` finds a sentence literal elsewhere            |
| The engine builds no sentence a user reads              | `displays_only_the_values_a_file_or_a_format_holds` and `builds_no_error_or_message_from_words_of_its_own` |
| Windows-only code stays thin, in `windows.rs` files     | The tests reach everything else through a trait they replace                                       |

Four source checks stay because no compiler or Clippy rule says what they say: `libpcap/bindings.rs` binds no function that sends, `Neighbours` in `devices.rs` declares only `read`, `lib.rs` keeps the modules the app never uses private, and each shared number is written once.
A check that reads a whole crate walks it through `sniffer_engine::test_support::source_files`, so a new file is checked without being listed.
A module's tests sit in its own file until they pass 400 lines, then move to a sibling `tests.rs`.
A property test takes its configuration from `test_support::fixed(cases)`, with a fixed seed and no saved failures, so every run tries the same cases.

## Tests that stay independent

- A test waits through `crates/engine/src/test_support/wait.rs`: `until` and `settle` look first and then at each ring, and `has_rung` waits for a ring.
  Each waits up to `PATIENCE`, 60 seconds, the one deadline the tests own.
  A test adapter that changes what a test waits on rings the test's `Changes`.
- A test needing the engine ready waits through `Sniffer::ready`, as a command does, and a test that starts a capture uses `test_support::has_started`.
- A test crosses `Sniffer`'s interface and never a service's handle.
  It stops, flushes or measures a capture with the test-only `stop_capture`, `has_flushed_capture` and `queues`, and holds a service at a point no intent reaches with `hold_storage_until_asked_to_stop` or `hold_capture_at_its_next_feed`.
- A test of the whole engine builds it with `test_support::TestEngine`, whose services run on a `ManualClock`, so a timer fires only when the test advances the clock.
  The app's tests use `crate::test_support::stepped`, a clock that steps itself when every service is idle, so the clock moves only when nothing else can happen.
  `every_app_test_engine_runs_on_a_clock_its_waits_step` in `crates/app/src/tests.rs` fails when an app test builds an engine on a clock no wait steps.
  A test adapter that holds on purpose waits inside `test_support::waiting_outside`, so the stepped clock counts it as idle.
- A test proves that something did not happen with `Handle::has_gone_idle`, never by waiting out a timeout.
- `service/probe.rs` holds every hook a test needs in a service's loop, and a build without tests compiles `service/unprobed.rs` in its place, so the loop a test drives is the loop a release runs.
- `Handle::has_flushed` answers once the service handled every letter queued before it, so a second flush answers only after the service came round its loop.
- A test capture from `crate::test_support::TestCapture` queues its scripted events inside `open` and sends no `Idle` until a gate opens.
- A Windows test assembles the engine over a `Scratch` folder, never over `Parts::windows()` alone, and `Folders::local` and `Folders::roaming` fail a Windows test that asks for the real `%LOCALAPPDATA%\Sniffer` or `%APPDATA%\Sniffer`.
- A Windows test reads a recording through `open_recording` in `crates/engine/src/capture/windows/tests.rs`, which stops a child process from inheriting the file.

## Test adapters

Each seam a test replaces has one scripted adapter beside it that keeps the real adapter's contract.

| Adapter                                           | Replaces                                                                           |
| ------------------------------------------------- | ---------------------------------------------------------------------------------- |
| `test_support::TestEngine`                        | The engine's `Parts`, with a scripted adapter for every seam                       |
| `test_support::Scratch`                           | A temporary folder, fresh for each test                                            |
| `crate::test_support::host`                       | The app's `Host`, with no engine and nothing typed                                 |
| `crate::test_support::TypedLines`                 | The lines a command reads from the keyboard                                        |
| `lists::KnownDigests`                             | The hashing seam, with real SHA-256 digests of fixed inputs                        |
| `local_time::ScriptedZoneClock`                   | The zone clock, so a test needs no ICU                                             |
| `test_support::ScriptedNeighbours`                | The neighbour table                                                                |
| `network::ScriptedNetwork`                        | The network, with the pages of a `ServedPages`                                     |
| `lookups::ScriptedSystem`                         | The lookup system, with each question scripted                                     |

A Windows test checks every digest of `KnownDigests` against BCrypt, and an input outside the table ends the test, so no test passes on a wrong digest.

## Checks

Each check is one command run from the repository's root.

| Check             | Command                                                                              | When                         |
| ----------------- | ------------------------------------------------------------------------------------ | ---------------------------- |
| Secret scan       | `git ls-files -z \| xargs -0 betterleaks dir --redact`                               | Before every commit          |
| Formatting        | `cargo fmt --all --check`                                                            | Before a Rust commit         |
| Clippy            | `cargo clippy --workspace --all-targets --locked --target x86_64-pc-windows-msvc -- -D warnings` | Before a Rust commit |
| Release Clippy    | The same for each crate alone with `-p`, which leaves out the engine's `testing` feature | Before a Rust commit     |
| Tests             | `cargo test --workspace --locked`                                                    | Before a Rust commit         |
| Windows tests     | The same on Windows 11 with Npcap                                                    | Before a merge               |
| Mutation testing  | `cargo mutants --workspace -- --locked` on Windows 11 with Npcap                     | By hand, once per milestone  |
| Audit             | `cargo deny --locked check`                                                          | By hand, before each release |

The release Clippy run catches code that only tests use, which passes the workspace run and fails the release build.
The lints themselves are in `Cargo.toml` under `[workspace.lints]` and in `clippy.toml`, so a plain `cargo clippy` and an editor show the same ones.
`clippy.toml` bans the standard library's UDP sends and TCP connects, because the capture only listens and lookups go through WinHTTP and the DNS API.
It can't ban Npcap's own send functions, which Windows loads by name, so a test reads the capture's source for them.
`.cargo/config.toml` sets `CLIPPY_CONF_DIR` to the repository's root, so Clippy reads this `clippy.toml` even when a caller points elsewhere.
`multiple_crate_versions` allows `syn` twice, because `strum_macros` asks for `syn` 2 while `serde_derive` and `thiserror-impl` ask for `syn` 3.

## Fuzzing

The targets in `fuzz/fuzz_targets/` are `block`, `datagram`, `dns`, `json`, `lists` and `recording`, built with cargo-fuzz and libFuzzer, which need nightly and don't run on Windows.
They live in their own workspace at `fuzz/`, so neither `cargo test --workspace` nor a release build compiles them.
The `recording` target also fails when the reader and the round trip, which formats a parsed line back and compares it, disagree on a line.
`fuzz/src/bin/seeds.rs` builds the seeds from the shapes the tests use, with test addresses only.

- `cargo run --manifest-path fuzz/Cargo.toml --bin seeds` rebuilds the seeds after a change to their shapes.
- `cargo +nightly fuzz run TARGET --fuzz-dir fuzz -- -max_total_time=600 -timeout=10` runs one ten-minute campaign, and writes a crash to `fuzz/artifacts/TARGET/`.

Each crash becomes a test in the reader's file and a fix.

## Mutation testing

Mutation testing runs on Windows 11 with Npcap, so Windows-only code counts too, and every mutant must fail a test.
A mutant no test on real hardware can kill, such as one that replaces `main`'s exit code with its default, is checked by hand and kept with its reason.

## The benchmark

`cargo run --release -p sniffer-benchmark -- FILE` replays a recording made with `sniffer record` and prints one table with the rate of each mode, the memory it holds, its time to the first unit, and the size of `sniffer.exe`.
The modes are `floor`, which reads the input and counts its lines, `parse`, which reads each line through the recording reader, `parse and table`, which also records each datagram in the peer table, and `whole engine`.
`whole engine` replays the datagrams through the engine with `Parts::offline`, which has no folder, network, lookups, list downloads or echoes, and leaves out the session model.
Its rate counts only the time after the first datagram, so it isn't comparable with `parse`.
The replay waits for room in the capture service's queue and keeps at most `WINDOW` datagrams, half of `DATAGRAM_CEILING`, ahead of the engine, and the benchmark fails with the count when the engine left any datagram behind.
A recording holds real peers' addresses, so it stays on the PC and never enters the repository.

Run it once per milestone on the same Windows 11 machine, with the same recording and nothing else running.
A milestone has regressed when a number is worse than the last milestone's by more than the spread of its runs.

## The workloads

`scripts/workloads.ps1` runs each thing a user does with the release build and prints one JSON line for each run.
It needs `-Exe` and `-Recording`, takes `-Benchmark` to run the benchmark on the same recording, and runs each workload `-Runs` times, 5 by default.
`-Only` picks workloads by name from `start`, `status`, `lists`, `analyse`, `watch`, `watch-long` and `benchmark`.
A line gives the wall time, the time to the first line of output, the processor time, the peak working set and private bytes, the threads and handles, and the bytes the run added to Sniffer's folders.
A `watch` captures on the adapter Sniffer chose, so measure the PS5 lobby with the console in a game and the quiet load without it.
